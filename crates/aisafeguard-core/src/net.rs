//! TCP 监听绑定工具：蜜罐 listener / 管理 API / 组织协同 mTLS 三个监听面
//! 统一入口，bind 前的平台化 socket 选项 + AddrInUse 分段重试（快 + 慢长窗）。
//!
//! 2026-12-02 VPS 两次事故：同一症状（重启后 RDP 3389 bind AddrInUse）、两个
//! 机理，分两步修：
//! ① TIME_WAIT：config 批处理重启服务太快，旧连接尚在 TIME_WAIT，
//!    `TcpListener::bind` 默认无 SO_REUSEADDR → AddrInUse，服务进程起来了但
//!    listener 没起来（后经 API 热启动恢复）。解法：Unix 下 bind 前设
//!    SO_REUSEADDR（TIME_WAIT 竞态的标准解）。
//! ② 孤儿态：systemd restart 杀旧进程时 3389（最高频蜜罐口，24h 数千连接）
//!    挂着大量活跃扫描连接，被杀后残留孤儿态（ESTABLISHED → FIN_WAIT_1/2/
//!    CLOSE_WAIT/LAST_ACK），内核默认 ~60s 超时才清；这类连接对 bind 是硬
//!    冲突（Linux `__inet_check_established` 不受 SO_REUSEADDR 豁免），只能等
//!    排空。当时快重试 3×500ms（总窗 1.5s）远小于排空窗口 → 耗尽 → 错误事件 +
//!    任务退出，~60s 后人工热启动才恢复。解法：快重试耗尽后转慢重试（5s 一次）
//!    直到总窗 ~120s（60s 排空 + 充分余量），期间 warn 节流；总窗耗尽仍失败才
//!    走调用方既有失败路径（错误事件 + 任务退出 + 热启动重拉，调用方零改动）。
//!
//! 取消语义：重试循环不轮询调用方的 shutdown/期望状态通道（保持公开签名与
//! 调用方零改动）。停机信号在重试期间最多滞后 ~120s 才被任务看见，但无实际
//! 影响：蜜罐 stop() 不 join 任务、进程退出走 runtime drop 直接收掉滞留任务；
//! 重试期间任务未持有端口与并发预算（信号量在 bind 成功后才创建）；蜜罐热停
//! （期望状态翻 false）若在重试窗口内发生且 bind 随后成功，accept 循环首轮
//! select 即观察到挂起的 false 变更并立即摘下监听——自愈。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpListener;

/// AddrInUse 快重试次数（首试之外再试 3 次）。写死不做配置项：绑定竞态是
/// 瞬态问题，无需运营者配置。
const BIND_FAST_RETRIES: u32 = 3;
/// 快重试间隔：500ms × 3 次共 ~1.5s，覆盖 TIME_WAIT 清理/旧进程退出的短窗口
/// （2026-12-02 事故①的节奏，保留不变）。
const BIND_FAST_INTERVAL: Duration = Duration::from_millis(500);
/// 慢重试间隔：快重试耗尽后每 5s 试一次。重试期间 bind 本身瞬时完成，
/// 5s 是「不放弃但也不空转」的平衡点（120s 窗口内约 24 次慢尝试）。
const BIND_SLOW_INTERVAL: Duration = Duration::from_secs(5);
/// AddrInUse 重试总窗口 ~120s：旧进程被杀后残留的孤儿态连接要等内核超时
/// （Linux 默认 ~60s）才排空，期间 bind 是硬冲突（见模块头事故②）。120s =
/// 60s 排空 + 充分余量；耗尽后走调用方既有失败路径，不做无限重试。
const BIND_RETRY_TOTAL: Duration = Duration::from_secs(120);
/// 慢阶段 warn 节流间隔：约每 2 次慢尝试报 1 条（120s 窗最多 ~12 条），
/// 首条在转入慢阶段时立即报（让运营者第一时间知道不再秒失败）。
const BIND_SLOW_WARN_EVERY: Duration = Duration::from_secs(10);

/// 创建 TCP 监听（bind + listen(1024)，backlog 与 tokio::net::TcpListener::bind
/// 默认一致），套接字已设非阻塞，返回后可直接 accept。
///
/// Unix 下 bind 前设 SO_REUSEADDR：Linux 上 TCP 本地地址在关闭后一段时间内
/// 不可再绑定，除非设该选项（man 7 ip 原文："A TCP local socket address that
/// has been bound is unavailable for some time after closing, unless the
/// SO_REUSEADDR flag has been set."）——重启太快旧连接尚在 TIME_WAIT，缺该
/// 选项 bind 报 AddrInUse（2026-12-02 VPS 3389 事故①根因）。
///
/// Windows 不设：其 SO_REUSEADDR 语义是「允许强制绑定其他进程正在使用的
/// 端口」（MSDN《Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE》原文：绑定后
/// 行为不确定、可被恶意程序用于端口劫持），微软对服务端的建议是改用
/// SO_EXCLUSIVEADDRUSE 防劫持；「Windows 默认即允许重绑 TIME_WAIT 端口」
/// 在 MSDN 无明文（待证），故 Windows 保持 tokio 默认行为，靠重试兜底。
///
/// `only_v6`：Some(v) → bind 前显式设 IPV6_V6ONLY=v（双栈监听必须在 bind
/// 前设，Windows 默认 v6only=1）；None → 不动该选项（纯 v4/沿用系统默认）。
/// 对 v4 地址传 Some 属未定义输入（AF_INET 套接字设 IPV6_V6ONLY 会报错），
/// 当前无调用方如此使用。
pub fn bind_tcp_listener(addr: SocketAddr, only_v6: Option<bool>) -> io::Result<TcpListener> {
    let sock = socket2::Socket::new(
        if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if let Some(v) = only_v6 {
        sock.set_only_v6(v)?;
    }
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_l: std::net::TcpListener = sock.into();
    std_l.set_nonblocking(true)?;
    TcpListener::from_std(std_l)
}

/// [`bind_tcp_listener`] + AddrInUse 分段长窗重试：仅对 AddrInUse 重试（绑定
/// 竞态是瞬态），其余错误立即上抛，由调用方走既有错误路径；重试耗尽后把最后
/// 一次的 AddrInUse 原样上抛。节奏：先快重试 3×500ms（TIME_WAIT/旧进程退出
/// 的短窗口），耗尽后转慢重试每 5s 一次直到总窗 ~120s（旧进程孤儿态连接需
/// 内核 ~60s 排空，SO_REUSEADDR 不豁免，机理见模块头）。慢重试阶段 warn 节流
/// （每 ~10s 一条，带已等待时长），避免 120s 窗口刷日志。
///
/// `ctx`：日志上下文前缀（如 `蜜罐 [rdp]`、`管理 API`、`组织协同 mTLS 面`）。
pub async fn bind_tcp_listener_retried(
    addr: SocketAddr,
    only_v6: Option<bool>,
    ctx: &str,
) -> io::Result<TcpListener> {
    bind_tcp_listener_retried_with(
        addr,
        only_v6,
        ctx,
        BIND_FAST_RETRIES,
        BIND_FAST_INTERVAL,
        BIND_SLOW_INTERVAL,
        BIND_RETRY_TOTAL,
    )
    .await
}

/// [`bind_tcp_listener_retried`] 的参数化实现：公开入口写死生产参数，单测以
/// 小参数跑三条路径（快重试内成功 / 慢重试阶段成功 / 总窗耗尽），不必等
/// 120s。公开签名不含这些参数——调用方零改动，参数也非运营者可配项。
///
/// 时序：t=0 首试，其后每次 AddrInUse 失败按快间隔重试 fast_retries 次，快
/// 次数用完转慢间隔；`start.elapsed() >= total_window` 即刻上抛最后一次的
/// AddrInUse。最后一跳 sleep 收到窗沿（min(间隔, 窗口余量)），总耗时不超过
/// total_window。
async fn bind_tcp_listener_retried_with(
    addr: SocketAddr,
    only_v6: Option<bool>,
    ctx: &str,
    fast_retries: u32,
    fast_interval: Duration,
    slow_interval: Duration,
    total_window: Duration,
) -> io::Result<TcpListener> {
    let start = std::time::Instant::now();
    let mut fast_left = fast_retries;
    // 慢阶段 warn 节流：每 ~10s 一条（慢重试 5s 一次 → 约每 2 次尝试 1 条，
    // 120s 窗口最多 ~12 条）；None = 尚未进慢阶段（转入时立即报首条，
    // 让运营者第一时间知道窗口变长、不再秒失败）
    let mut last_slow_warn: Option<std::time::Instant> = None;
    loop {
        match bind_tcp_listener(addr, only_v6) {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                let elapsed = start.elapsed();
                if elapsed >= total_window {
                    return Err(e);
                }
                let slow = fast_left == 0;
                if slow {
                    let due = last_slow_warn.is_none_or(|t| t.elapsed() >= BIND_SLOW_WARN_EVERY);
                    if due {
                        tracing::warn!(
                            "{ctx} 绑定 {addr} AddrInUse 已等待 {:.0?}（快重试已耗尽，转慢重试每 {}s 一次、总窗 {}s）：旧进程孤儿态连接需内核超时（~60s）排空",
                            elapsed,
                            slow_interval.as_secs(),
                            total_window.as_secs(),
                        );
                        last_slow_warn = Some(std::time::Instant::now());
                    }
                } else {
                    fast_left -= 1;
                    tracing::warn!(
                        "{ctx} 绑定 {addr} AddrInUse，{}ms 后重试（快重试 {}/{}）",
                        fast_interval.as_millis(),
                        fast_retries - fast_left,
                        fast_retries,
                    );
                }
                tokio::time::sleep(
                    (if slow { slow_interval } else { fast_interval }).min(total_window - elapsed),
                )
                .await;
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 小参数：快 2×50ms + 慢 150ms + 总窗 700ms。尝试时序（ms）：
    /// 0、50、100（快阶段）→ 250、400、550、700（慢阶段，窗沿收口）。
    /// 间隔相对本机计时粒度（Windows ~15ms）留足余量，判定不靠精确计时。
    const T_FAST: u32 = 2;
    const T_FAST_MS: u64 = 50;
    const T_SLOW_MS: u64 = 150;
    const T_WINDOW_MS: u64 = 700;

    async fn retried_small(addr: SocketAddr) -> io::Result<TcpListener> {
        bind_tcp_listener_retried_with(
            addr,
            None,
            "test",
            T_FAST,
            Duration::from_millis(T_FAST_MS),
            Duration::from_millis(T_SLOW_MS),
            Duration::from_millis(T_WINDOW_MS),
        )
        .await
    }

    /// 空闲端口首试即成功，且监听地址正确（公开入口默认参数冒烟）。
    #[tokio::test]
    async fn bind_first_try_succeeds() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let l = bind_tcp_listener_retried(addr, None, "test").await.unwrap();
        assert_eq!(l.local_addr().unwrap().ip().to_string(), "127.0.0.1");
    }

    /// 端口先被占（模拟重启竞态），持有方提前释放 → 快重试阶段绑定成功。
    /// 公开入口默认参数：释放 250ms 落在首试（t=0）与快重试 1（t=500ms）之间，
    /// 顺带验证公开入口把默认常量接线到参数化实现。
    #[tokio::test]
    async fn bind_retried_succeeds_after_release() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            drop(blocker);
        });
        // timeout 上界锚定默认快窗（3×500ms）：若默认参数被改坏（如间隔变 5s），
        // 绑定成功会晚于 2s，测试即红——防止默认接线退化而测试仍绿。
        let l = tokio::time::timeout(
            Duration::from_secs(2),
            bind_tcp_listener_retried(addr, None, "test"),
        )
        .await
        .expect("默认参数下快窗内应绑定成功（2s 上界）")
        .expect("持有方释放后重试应绑定成功");
        assert_eq!(l.local_addr().unwrap().port(), port);
        releaser.join().unwrap();
    }

    /// 快重试窗口内成功：占用在快重试耗尽前释放（TIME_WAIT/旧进程退出场景）。
    /// 小参数下释放 ~25ms → t=50ms（或计时偏移时 t=100ms）的快重试命中，
    /// 两次快重试都没用完即成功。
    #[tokio::test]
    async fn bind_succeeds_within_fast_phase() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            drop(blocker);
        });
        let l = retried_small(addr).await.expect("快重试窗口内应绑定成功");
        assert_eq!(l.local_addr().unwrap().port(), port);
        releaser.join().unwrap();
    }

    /// 慢重试阶段成功：占用在快重试全部失败后才释放（孤儿排空场景——生产
    /// 事故②的复现形态）。小参数下释放 ~175ms：t=0/50/100 的快重试必失败，
    /// t=250 的第一次慢重试命中。
    #[tokio::test]
    async fn bind_succeeds_in_slow_phase() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(175));
            drop(blocker);
        });
        let l = retried_small(addr).await.expect("慢重试阶段应绑定成功");
        assert_eq!(l.local_addr().unwrap().port(), port);
        releaser.join().unwrap();
    }

    /// 端口被活着的另一监听长期占用 → 总窗耗尽，返回 AddrInUse（模拟
    /// 「另一实例在跑」的最终失败，调用方走既有错误路径）。用小参数跑
    /// ~700ms 收尾——公开默认参数要 120s，不能进单测。
    #[tokio::test]
    async fn bind_retried_exhausts_and_reports_addr_in_use() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let err = retried_small(addr).await.expect_err("端口被占应最终失败");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        // 释放占用（测试自身清理，不影响断言）
        drop(blocker);
    }
}
