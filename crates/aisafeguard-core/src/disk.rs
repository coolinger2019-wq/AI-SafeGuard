//! 数据目录磁盘水位（T2 可观测）：分区容量采样、整数百分比与告警判定。
//!
//! 只做观测，不做归档/清理逻辑（归档在 store 启动修剪）。容量枚举走 sysinfo
//! 的 `disk` 特性（Windows FindFirstVolumeW/FindNextVolumeW +
//! GetVolumePathNamesForVolumeNameW + GetDiskFreeSpaceExW，Unix statvfs），
//! 本 crate `forbid(unsafe_code)` 不碰 FFI。测试用传入的挂载列表构造，不依赖
//! 真实磁盘布局。
//!
//! 已知盲区（不修正，交给部署约定）：
//! - Linux 下 sysinfo 默认不枚举 tmpfs/NFS/CIFS 等分区，`data_dir` 若落在这些
//!   文件系统上会回退匹配到最近的已枚举祖先（通常是 `/`）——此时指标描述的是
//!   祖先分区而非真实文件系统，只能当作「该挂载树所在物理盘」的近似。
//! - `data_dir` 为相对路径时匹配不到任何挂载点，指标全 0 且不告警（配置层
//!   没有强制绝对路径）。

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// 数据目录使用率告警阈值（百分比）：严格大于才告警。硬编码不设配置项——
/// 当前只有「磁盘快满」这一种语义，阈值过早参数化只会增加配置面。
pub const ALERT_USED_PERCENT: u64 = 85;

/// 同一磁盘告警的节流窗口：进程内计时（重启清零），1 小时内最多一条事件，
/// 避免持续高水位每轮刷屏。不落库、不新增配置项。
pub const ALERT_THROTTLE: Duration = Duration::from_secs(3600);

/// 单个分区的容量快照。与 sysinfo 解耦，测试直接构造挂载列表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskSpace {
    pub mount_point: PathBuf,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl DiskSpace {
    /// 已用字节 = 总量 - 可用量（available 是未提权进程可用的空间，
    /// 比 free 更接近「还能写多少」；极端情况下 available > total 按 0 处理）。
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }
}

/// 数据目录所在分区的水位（找不到分区时全 0：指标照常渲染、不告警）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUsage {
    pub used_bytes: u64,
    pub total_bytes: u64,
    /// 整数百分比（向下取整，钳制在 0..=100）
    pub used_percent: u64,
}

/// 整数使用率百分比：total=0（未知）返回 0；used > total 钳制为 100。
pub fn used_percent(used: u64, total: u64) -> u64 {
    if total == 0 {
        return 0;
    }
    // u128 中间量：u64::MAX * 100 会溢出，saturating 后再除会得到错误结果
    ((u128::from(used) * 100 / u128::from(total)).min(100)) as u64
}

/// 选择路径所在分区：按最长 mount point 前缀匹配。
///
/// Windows 盘符（`C:\`）与 Unix 挂载点（`/var/lib`）都走 `Path::starts_with`
/// 的组件级比较——`/var/library` 不会被 `/var/lib` 误命中；Windows 盘符前缀
/// 大小写不敏感由标准库 `Prefix` 比较保证。找不到返回 None（不 panic）。
pub fn find_disk_for_path<'a>(path: &Path, disks: &'a [DiskSpace]) -> Option<&'a DiskSpace> {
    disks
        .iter()
        .filter(|d| !d.mount_point.as_os_str().is_empty() && path.starts_with(&d.mount_point))
        .max_by_key(|d| d.mount_point.components().count())
}

/// 采样路径所在分区。枚举失败、路径为相对路径或不在任何已知分区 → 全 0。
pub fn usage(path: &Path) -> DiskUsage {
    // 只需要容量：不刷新设备类型与 IO 用量（后者要开设备句柄，纯观测不必付）
    let disks: Vec<DiskSpace> = sysinfo::Disks::new_with_refreshed_list_specifics(
        sysinfo::DiskRefreshKind::nothing().with_storage(),
    )
    .list()
    .iter()
    .map(|d| DiskSpace {
        mount_point: d.mount_point().to_path_buf(),
        total_bytes: d.total_space(),
        available_bytes: d.available_space(),
    })
    .collect();
    match find_disk_for_path(path, &disks) {
        Some(d) => DiskUsage {
            used_bytes: d.used_bytes(),
            total_bytes: d.total_bytes,
            used_percent: used_percent(d.used_bytes(), d.total_bytes),
        },
        None => DiskUsage::default(),
    }
}

/// 是否越过告警阈值：按字节精确判断 >85%（整数百分比向下取整，85.9% 若按
/// percent 比较会漏报）。容量未知（total=0）不告警。
pub fn should_alert(usage: &DiskUsage) -> bool {
    usage.total_bytes > 0
        && u128::from(usage.used_bytes) * 100
            > u128::from(ALERT_USED_PERCENT) * u128::from(usage.total_bytes)
}

/// 节流判定：从未告警或距上次告警已满 1 小时才允许再发。
pub fn alert_allowed(last_alert: Option<Instant>, now: Instant) -> bool {
    match last_alert {
        None => true,
        Some(last) => now.saturating_duration_since(last) >= ALERT_THROTTLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(mount: &str, total: u64, available: u64) -> DiskSpace {
        DiskSpace {
            mount_point: PathBuf::from(mount),
            total_bytes: total,
            available_bytes: available,
        }
    }

    #[test]
    fn percent_is_integer_floor_and_clamped() {
        assert_eq!(used_percent(0, 0), 0, "容量未知不产生百分比");
        assert_eq!(used_percent(0, 100), 0);
        assert_eq!(used_percent(1, 2), 50);
        assert_eq!(used_percent(85, 100), 85);
        assert_eq!(used_percent(859, 1000), 85, "向下取整");
        assert_eq!(used_percent(200, 100), 100, "异常口径钳制 100");
        assert_eq!(used_percent(u64::MAX, u64::MAX), 100, "不溢出");
    }

    #[test]
    fn threshold_is_strictly_over_85_percent_by_bytes() {
        let at = DiskUsage {
            used_bytes: 850,
            total_bytes: 1000,
            used_percent: 85,
        };
        assert!(!should_alert(&at), "恰好 85% 不告警");
        let just_over = DiskUsage {
            used_bytes: 851,
            total_bytes: 1000,
            used_percent: 85,
        };
        assert!(
            should_alert(&just_over),
            "85.1% 必须告警（不能按取整后的 85 比较）"
        );
        let high = DiskUsage {
            used_bytes: 86,
            total_bytes: 100,
            used_percent: 86,
        };
        assert!(should_alert(&high));
        assert!(!should_alert(&DiskUsage::default()), "0/0 未知容量不告警");
    }

    #[test]
    fn alert_throttle_waits_one_hour() {
        let now = Instant::now();
        assert!(alert_allowed(None, now), "首次告警不节流");
        assert!(!alert_allowed(Some(now), now));
        assert!(!alert_allowed(
            Some(now),
            now + ALERT_THROTTLE - Duration::from_secs(1)
        ));
        assert!(alert_allowed(Some(now), now + ALERT_THROTTLE));
    }

    #[cfg(unix)]
    #[test]
    fn picks_longest_mount_prefix_on_unix() {
        let disks = [
            space("/", 1000, 400),
            space("/var/lib", 2000, 1000),
            space("/data", 3000, 100),
        ];
        let pick =
            |p: &str| find_disk_for_path(Path::new(p), &disks).map(|d| d.mount_point.clone());
        assert_eq!(
            pick("/var/lib/aisafeguard/aisafeguard.db"),
            Some(PathBuf::from("/var/lib")),
            "最长前缀优先"
        );
        assert_eq!(
            pick("/var/library/aisafeguard.db"),
            Some(PathBuf::from("/")),
            "组件级匹配，/var/lib 不误命中 /var/library"
        );
        assert_eq!(pick("/data/x"), Some(PathBuf::from("/data")));
        assert_eq!(pick("/opt/x"), Some(PathBuf::from("/")));
        assert_eq!(pick("relative/path"), None, "相对路径不属于任何挂载点");
    }

    #[cfg(windows)]
    #[test]
    fn picks_longest_mount_prefix_on_windows() {
        let disks = [
            space(r"C:\", 1000, 400),
            space(r"D:\", 2000, 1000),
            space(r"C:\mnt\data", 3000, 100),
        ];
        let pick =
            |p: &str| find_disk_for_path(Path::new(p), &disks).map(|d| d.mount_point.clone());
        assert_eq!(
            pick(r"C:\Users\coolinger\AppData\Local\aisafeguard"),
            Some(PathBuf::from(r"C:\")),
            "盘符前缀命中"
        );
        assert_eq!(pick(r"D:\aisafeguard\data"), Some(PathBuf::from(r"D:\")));
        assert_eq!(
            pick(r"C:\mnt\data\aisafeguard"),
            Some(PathBuf::from(r"C:\mnt\data")),
            "最长挂载点优先"
        );
        assert_eq!(pick(r"E:\x"), None, "未枚举到的盘符不猜测");
    }

    /// sysinfo 真实输入形态：GetVolumePathNamesForVolumeNameW 的挂载点可带尾
    /// 反斜杠（如卷挂载目录 `C:\mnt\data\`）；Windows 盘符大小写不敏感。
    #[cfg(windows)]
    #[test]
    fn windows_trailing_separator_and_drive_case() {
        let disks = [space(r"C:\", 1000, 400), space(r"C:\mnt\data\", 2000, 1000)];
        let pick =
            |p: &str| find_disk_for_path(Path::new(p), &disks).map(|d| d.mount_point.clone());
        assert_eq!(
            pick(r"C:\mnt\data\aisafeguard"),
            Some(PathBuf::from(r"C:\mnt\data\")),
            "尾反斜杠挂载点仍是合法前缀"
        );
        assert_eq!(
            pick(r"c:\Users\coolinger\AppData\Local\aisafeguard"),
            Some(PathBuf::from(r"C:\")),
            "小写盘符命中大写挂载点"
        );
    }

    /// 空挂载点不得成为「匹配一切」的候选（防御异常枚举结果）。
    #[test]
    fn empty_mount_point_is_ignored() {
        let disks = [space("", 1, 0), space("/mnt", 100, 50)];
        let path = if cfg!(windows) {
            Path::new(r"C:\x")
        } else {
            Path::new("/x")
        };
        assert_eq!(find_disk_for_path(path, &disks), None);
    }

    /// 真实采样只断言不 panic 且字段自洽，不依赖 CI 机器的磁盘布局。
    #[test]
    fn usage_never_panics() {
        let u = usage(Path::new("aisafeguard-disk-usage-probe"));
        assert!(u.used_percent <= 100);
        assert!(
            u.total_bytes > 0 || (u.used_bytes == 0 && u.used_percent == 0),
            "未知容量必须全 0"
        );
        if u.total_bytes > 0 {
            assert!(u.used_bytes <= u.total_bytes);
        }
    }
}
