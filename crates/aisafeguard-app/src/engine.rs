use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use aisafeguard_ai::AiClient;
use aisafeguard_core::config::{AiConfig, AppConfig, DetectConfig, ListenerConfig};
use aisafeguard_core::disk;
use aisafeguard_core::error::{Error, Result};
use aisafeguard_core::event::{EventBus, SecurityEvent};
use aisafeguard_core::{now_ts, secrets};
use aisafeguard_firewall::{BlockSpec, Direction, Firewall, Protocol, RULE_PREFIX};
use aisafeguard_store::{
    AiRunRow, CredentialStore, EventRow, ListenerOutput, ProposalRow, RuleRow, StatsSummary, Store,
};
use serde::{Deserialize, Serialize};

use crate::console::Console;
use crate::explain::RuleExplain;

/// 采样捕获运行状态（检测平台 MVP）：捕获任务启动/失败/退出都写在这里，
/// StatusReport 与 GUI/API 只读展示。
#[derive(Default)]
pub struct CaptureState {
    active: AtomicBool,
    mode: Mutex<String>,
    note: Mutex<String>,
    /// 流统计快照（AI 深度介入）：捕获线程 sweep 时刷新，分析时随提示词送评。
    /// 只含元数据与计数，无载荷。
    flows: Mutex<FlowSnapshot>,
}

/// 流统计快照（提示词输入）。
#[derive(Debug, Clone, Serialize, Default)]
pub struct FlowSnapshot {
    pub flow_count: usize,
    pub top_syn: Vec<SynSource>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SynSource {
    pub ip: String,
    pub syn_count: u32,
}

impl CaptureState {
    pub fn set_active(&self, mode: &str) {
        *self.mode.lock().expect("捕获状态锁中毒") = mode.to_string();
        *self.note.lock().expect("捕获状态锁中毒") = String::new();
        self.active.store(true, Ordering::Relaxed);
    }

    pub fn set_error(&self, note: &str) {
        *self.note.lock().expect("捕获状态锁中毒") = note.to_string();
        self.active.store(false, Ordering::Relaxed);
    }

    pub fn set_flows(&self, snap: FlowSnapshot) {
        *self.flows.lock().expect("流统计锁中毒") = snap;
    }

    pub fn flows(&self) -> FlowSnapshot {
        self.flows.lock().expect("流统计锁中毒").clone()
    }

    pub fn active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn mode(&self) -> String {
        self.mode.lock().expect("捕获状态锁中毒").clone()
    }

    pub fn note(&self) -> String {
        self.note.lock().expect("捕获状态锁中毒").clone()
    }
}

/// 规则子集引擎运行态（0.5.0 Batch F）：当前生效规则集（原子替换）+ threshold
/// 与流级去重状态 + 加载留痕（status/GUI 只读展示）。加载失败保持旧包生效并留痕。
#[derive(Default)]
pub struct RulesState {
    current: Mutex<Option<Arc<aisafeguard_rules::loader::LoadedRuleset>>>,
    /// 已加载规则包路径与 SHA-256（留痕，空 = 未加载）
    loaded_path: Mutex<String>,
    loaded_sha256: Mutex<String>,
    /// 最近一次加载结果说明（成功条数或失败原因）
    note: Mutex<String>,
    /// threshold 判定器（整包热更时重建——规则语义随包整体切换）
    threshold: Mutex<aisafeguard_rules::matcher::ThresholdTracker>,
    /// 采样路径流级去重：同 (sid, 流) 10 分钟内只报一次（流前缀持续可匹配防刷屏）
    fired_flows: Mutex<HashMap<String, i64>>,
    /// 命中计数（自启动累计，H6 可观测）
    hits: Mutex<u64>,
}

impl RulesState {
    pub fn current(&self) -> Option<Arc<aisafeguard_rules::loader::LoadedRuleset>> {
        self.current.lock().expect("规则集锁中毒").clone()
    }

    pub fn set_current(
        &self,
        rs: Option<Arc<aisafeguard_rules::loader::LoadedRuleset>>,
        path: &str,
        note: &str,
    ) {
        let sha256 = rs.as_ref().map(|r| r.sha256.clone()).unwrap_or_default();
        *self.current.lock().expect("规则集锁中毒") = rs;
        *self.loaded_path.lock().expect("规则路径锁中毒") = if sha256.is_empty() {
            String::new()
        } else {
            path.to_string()
        };
        *self.loaded_sha256.lock().expect("规则哈希锁中毒") = sha256;
        *self.note.lock().expect("规则备注锁中毒") = note.to_string();
    }

    pub fn loaded_path(&self) -> String {
        self.loaded_path.lock().expect("规则路径锁中毒").clone()
    }

    pub fn loaded_sha256(&self) -> String {
        self.loaded_sha256.lock().expect("规则哈希锁中毒").clone()
    }

    pub fn note(&self) -> String {
        self.note.lock().expect("规则备注锁中毒").clone()
    }

    pub fn add_hit(&self) {
        *self.hits.lock().expect("规则命中锁中毒") += 1;
    }

    pub fn hits(&self) -> u64 {
        *self.hits.lock().expect("规则命中锁中毒")
    }
}

/// 可注入 now 的 TTL 缓存（T3 凭据画像 / T2 listener 产出共用）：
/// status() 被 GUI（2s）与 Web（3s）轮询，没有这层每次轮询都要重跑聚合；
/// 失败走负缓存——窗口内不查库也不重复打日志，按调用方给的兜底值返回。
/// `label` 只用于失败日志，指明是哪个聚合。
pub struct TtlCache<T> {
    label: &'static str,
    state: Mutex<TtlCacheState<T>>,
}

#[derive(Default)]
struct TtlCacheState<T> {
    /// 最近一次成功聚合（取值时刻, 值）
    success: Option<(Instant, T)>,
    /// 最近一次失败时刻（负缓存）
    failure: Option<Instant>,
}

impl<T: Clone + Default> TtlCache<T> {
    pub fn new(label: &'static str) -> Self {
        Self {
            label,
            state: Mutex::new(TtlCacheState::default()),
        }
    }

    /// 命中直接 clone；未命中才调用 compute。失败返回 `T::default()`。
    /// `now` 由调用方注入（单测可控 TTL）。
    pub fn get(&self, now: Instant, ttl: Duration, compute: impl FnOnce() -> Result<T>) -> T {
        self.get_with_fallback(now, ttl, T::default, compute)
    }

    /// 同 `get`，但失败（含负缓存命中）用 `fallback` 构造返回值。
    /// listener 产出用它在故障时保持「配置监听器全 0 行」的序列集合稳定，
    /// 与 listener_up 行对齐（脚本按行解析不会因整段消失而误读）。
    pub fn get_with_fallback(
        &self,
        now: Instant,
        ttl: Duration,
        fallback: impl FnOnce() -> T,
        compute: impl FnOnce() -> Result<T>,
    ) -> T {
        let mut st = self.state.lock().expect("缓存锁中毒");
        if let Some((_, value)) = st
            .success
            .as_ref()
            .filter(|(at, _)| now.saturating_duration_since(*at) < ttl)
        {
            return value.clone();
        }
        if st
            .failure
            .is_some_and(|at| now.saturating_duration_since(at) < ttl)
        {
            return fallback();
        }
        match compute() {
            Ok(value) => {
                st.failure = None;
                st.success = Some((now, value.clone()));
                value
            }
            Err(e) => {
                st.success = None;
                st.failure = Some(now);
                tracing::warn!(
                    "{}聚合失败（按空处理，{}s 内不重试）: {e}",
                    self.label,
                    ttl.as_secs()
                );
                fallback()
            }
        }
    }
}

/// T3 凭据观测画像缓存：30 天聚合按 60s TTL 复用。
pub type CredentialProfileCache = TtlCache<aisafeguard_store::CredentialProfile>;
/// T2 listener 产出缓存：7 天聚合按 60s TTL 复用（status 与 metrics 共用）。
pub type ListenerStatsCache = TtlCache<ListenerStatsSnapshot>;

/// 画像缓存 TTL：一个窗口内至多一次查库；持久故障至多一条 warn。
const CREDENTIAL_PROFILE_TTL: Duration = Duration::from_secs(60);
/// listener 产出缓存 TTL：status / metrics 轮询共用同一窗口。
const LISTENER_STATS_TTL: Duration = Duration::from_secs(60);

/// 引擎对外契约：GUI 与 REST API 都只调用这里的方法，
/// 保证两条控制通道行为一致（0.2 远程控制台直接复用）。
pub struct EngineHandle {
    pub cfg: RwLock<AppConfig>,
    pub cfg_path: PathBuf,
    pub store: Arc<Store>,
    pub bus: EventBus,
    pub firewall: Arc<dyn Firewall>,
    pub detect: Arc<aisafeguard_detect::FreqEngine>,
    pub capture: Arc<CaptureState>,
    pub rules: Arc<RulesState>,
    /// XDP 组合执行器（0.5.1：仅 Linux 且 [xdp].enabled 时 Some；fast 层未附加为 None）
    pub xdp: Option<Arc<aisafeguard_xdp::composite::CompositeFirewall>>,
    pub rt: tokio::runtime::Handle,
    pub started: Instant,
    pub ai_running: Arc<AtomicBool>,
    /// P0-2：事件总线消费者 lag 累计丢失事件数（persist+detect+creds 共享，
    /// 重启清零）。lag=证据空窗，对哈希链审计是必须可见的故障
    pub bus_lag_total: AtomicU64,
    pub honeypot: aisafeguard_honeypot::HoneypotHandle,
    /// 本机账号名快照（0.5.10 H200）：小写用户名集合，快照任务写、凭证任务读；
    /// 只存用户名，绝不触碰真实口令数据
    pub local_accounts: Arc<RwLock<std::collections::HashSet<String>>>,
    /// 凭证库（0.5.10 H200）：AI 慢路径上下文也要读（H310 只取掩码形态）
    pub credentials: Arc<CredentialStore>,
    /// T3 凭据观测画像缓存：status() 的 30 天聚合按 60s TTL 复用（含失败负缓存）
    pub credential_profile_cache: CredentialProfileCache,
    /// T2 listener 产出缓存：status() / metrics_snapshot() 的 7 天聚合按 60s
    /// TTL 复用（同一份结果供两个端点，含失败负缓存）
    pub listener_stats_cache: ListenerStatsCache,
    /// 多机印证引擎（0.6 F200）：协调者侧内存滑动窗；agent 侧闲置（不参与计算）。
    /// min_peers quorum 门控的数据源（0.4 的 fed_reporter_count 已随
    /// 「协调者不持久化节点事件」切换至此）
    pub corroboration: Arc<std::sync::Mutex<crate::corroboration::CorroborationEngine>>,
    /// F500：fed 协议计数（与协调者 FedState 共享同一 Arc；agent/off 角色为 None）
    pub fed_stats: Option<Arc<crate::fed::FedStats>>,
    pub token: String,
    pub version: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerInfo {
    pub name: String,
    pub port: u16,
    pub kind: String,
    /// 交互模式：「低交互」banner 级 /「中交互」假 Shell（0.5.10 H150 能力可见）
    pub mode: String,
    /// 实际运行状态（0.5.12）：bind 成功 = true——配置里有 ≠ 真的在跑
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiStatus {
    pub enabled: bool,
    pub model: String,
    pub key_source: String,
    pub running: bool,
    pub auto_apply: bool,
    pub auto_apply_min_severity: String,
    pub analyze_interval_secs: u64,
    /// 系统自审（评审页）间隔（秒），默认 3600、clamp 300-86400；热更
    pub review_interval_secs: u64,
    /// 灰度执行：AI 建议应用的默认封禁时长（秒）
    pub trial_ttl_secs: u64,
    /// 转正时长（秒）：人工确认后的封禁时长
    pub promote_ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureSnapshot {
    pub ts: i64,
    pub entries: Vec<aisafeguard_detect::exposure::Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureStatus {
    pub enabled: bool,
    pub active: bool,
    pub backend: String,
    pub mode: String,
    /// 失败/退出原因（active=false 时有值）
    pub note: String,
}

/// XDP 快速执行层状态（0.5.1 G1/G3 可观测；全部元数据与计数）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct XdpStatus {
    /// 快速层已附加
    pub active: bool,
    pub iface: String,
    pub mode: String,
    /// 已镜像封禁源数
    pub mirrored: usize,
    /// XDP 累计丢弃包数（内核计数器，重启清零）
    pub drops_total: u64,
    /// 内核流表条目数（LRU 有界 65536）
    pub flows: usize,
}

/// 7d 按 listener 的产出（自审 12-03 P2）：命中/凭据来自事件 listener；
/// 封禁取 firewall_add 事件并按目标端口映射到监听器（任意端口/未映射端口/
/// 来源级封禁/未配置 listener 归「其他」）。仅配置监听器按名统计，
/// 运行期模板监听器与未配置名归「其他」。
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ListenerStat {
    pub name: String,
    pub hits_7d: i64,
    pub credentials_7d: i64,
    /// 7d 新增封禁（firewall_add 事件按目标端口映射）；来源级封禁
    /// （local_port 缺省/任意端口）计入「其他」是预期语义
    pub blocks_7d: i64,
}

/// 未映射封禁/未配置 listener 的归集名：status 展示中文，metrics 标签用 other。
const OTHER_LISTENER: &str = "其他";
const OTHER_LISTENER_METRIC: &str = "other";

/// status 与 metrics 共用的缓存值：逐 listener 统计 + 全局误报数。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ListenerStatsSnapshot {
    pub stats: Vec<ListenerStat>,
    pub fp_marks_7d: i64,
}

/// store 聚合 → 每 listener 一行：配置里的监听器总在结果里（无产出也保留
/// 0 行）；listener 字段不在配置内的命中/凭据，与任意端口（NULL/0）、未映射
/// 端口的封禁一起归「其他」（仅非零时追加）。模板监听器不按名统计（不进
/// 配置监听器表，归「其他」）。
fn build_listener_stats(
    raw: ListenerOutput,
    listeners: &[ListenerConfig],
) -> (Vec<ListenerStat>, i64) {
    // 防御性合并同名配置项：配置校验本应拒绝重名，这里保证即使绕过校验
    // （测试/旧文件/未来写入路径）也不会产生两行同名、命中只落到第一行。
    let mut stats: Vec<ListenerStat> = Vec::new();
    for l in listeners {
        if !stats.iter().any(|s| s.name == l.name) {
            stats.push(ListenerStat {
                name: l.name.clone(),
                ..Default::default()
            });
        }
    }
    let mut other = ListenerStat {
        name: OTHER_LISTENER.to_string(),
        ..Default::default()
    };
    for (listener, hits, credentials) in raw.events {
        match stats.iter_mut().find(|s| s.name == listener) {
            Some(s) => {
                s.hits_7d += hits;
                s.credentials_7d += credentials;
            }
            None => {
                other.hits_7d += hits;
                other.credentials_7d += credentials;
            }
        }
    }
    for (port, blocks) in raw.blocks_by_port {
        // 端口 0 = 任意端口（不能归属单一监听器）；未配置的端口同样归「其他」
        let name = port
            .filter(|p| *p != 0)
            .and_then(|p| listeners.iter().find(|l| l.port == p))
            .map(|l| l.name.clone());
        match name.and_then(|n| stats.iter_mut().find(|s| s.name == n)) {
            Some(s) => s.blocks_7d += blocks,
            None => other.blocks_7d += blocks,
        }
    }
    if other.hits_7d != 0 || other.credentials_7d != 0 || other.blocks_7d != 0 {
        stats.push(other);
    }
    (stats, raw.fp_marks)
}

/// 失败兜底：配置监听器各 0 行，保持逐 listener 指标行集合稳定
/// （不含「其他」行——无数据时成功路径也不追加）。
fn empty_listener_snapshot(listeners: &[ListenerConfig]) -> ListenerStatsSnapshot {
    ListenerStatsSnapshot {
        stats: build_listener_stats(ListenerOutput::default(), listeners).0,
        fp_marks_7d: 0,
    }
}

/// ListenerStat → metrics 行；「其他」映射为 ASCII `other`（label 安全）。
fn metric_listener_rows(stats: &[ListenerStat]) -> Vec<(String, u64, u64, u64)> {
    stats
        .iter()
        .map(|s| {
            (
                if s.name == OTHER_LISTENER {
                    OTHER_LISTENER_METRIC.to_string()
                } else {
                    s.name.clone()
                },
                s.hits_7d.max(0) as u64,
                s.credentials_7d.max(0) as u64,
                s.blocks_7d.max(0) as u64,
            )
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub version: String,
    pub uptime_secs: u64,
    pub backend: String,
    pub elevated: bool,
    pub listeners: Vec<ListenerInfo>,
    pub honeypot_enabled: bool,
    pub rule_count: i64,
    pub pending_proposals: i64,
    pub hits_24h: i64,
    pub attackers_24h: i64,
    /// 全量口径（部署至今，F795 补全）：事件总数（任意 kind）与独立来源数
    pub total_events: i64,
    pub unique_sources: i64,
    pub detect_enabled: bool,
    pub capture: CaptureStatus,
    /// 价值指标（0.4.0 B5）：口径见 store::ValueMetrics，比率由展示层算
    pub metrics_24h: aisafeguard_store::ValueMetrics,
    pub metrics_7d: aisafeguard_store::ValueMetrics,
    pub ai: AiStatus,
    /// 规则子集引擎状态（0.5.0 H6 可观测）
    pub rules: RulesStatus,
    /// XDP 快速执行层状态（0.5.1 G1/G3 可观测；Windows / 未启用时 active=false）
    pub xdp: XdpStatus,
    /// JA3 指纹覆盖（0.5.0 H6：24h 内 Detection 事件携带指纹的占比，比率展示层算）
    pub fingerprint_24h: FingerprintStats,
    /// F300 组织协同价值指标（组织建议采纳率与印证命中率，比率展示层算）
    pub org_metrics: aisafeguard_store::OrgMetrics,
    /// F802 转化漏斗（7 天窗）：hit→detection→proposal→applied + 命中 Top 监听器
    #[serde(default)]
    pub funnel_7d: aisafeguard_store::FunnelStats,
    /// T3 凭据观测画像（30 天窗、Top 10）：来源/用户名聚合，只读可观测，
    /// 不接自动封禁也不生成建议
    #[serde(default)]
    pub credential_profile: aisafeguard_store::CredentialProfile,
    /// T2 7d 按 listener 产出（命中/凭据/新增封禁）：封禁取 firewall_add
    /// 事件并解析目标端口映射；任意端口/未映射/来源级封禁归「其他」——
    /// 仅配置监听器按名统计，模板/未配置归其他。60s TTL（与凭证画像同机制）
    #[serde(default)]
    pub listener_stats: Vec<ListenerStat>,
    /// 情报订阅状态（订阅反馈：在库条数 + 上次拉取结果）
    pub intel: IntelStatus,
    /// P0-2：事件总线消费者 lag 累计丢失事件数（证据空窗可观测；重启清零）
    #[serde(default)]
    pub bus_lag_total: u64,
}

/// 情报订阅状态（GUI 设置页反馈；last_fetch None = 启动后从未拉取）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IntelStatus {
    pub entries: i64,
    pub last_fetch_ts: Option<i64>,
    pub last_fetch_ok: bool,
    pub last_fetch_added: i64,
    pub last_fetch_active: i64,
    pub last_fetch_blocked: i64,
    /// 网段丢弃 + 超上限截断（F770 决策依据）
    #[serde(default)]
    pub last_fetch_dropped: i64,
}

/// /api/metrics 取数快照（P1-6 可观测）：全量口径（无时间窗），文本渲染在 api 层。
/// 0.8.3 事故形态是「防护静默下线无人知」——本快照让健康检查能看到防护是否在做事。
#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    /// 部署至今事件总数（任意 kind，remote_ip 非空）——与 status().total_events 同口径
    pub events_total: i64,
    pub detections_total: i64,
    pub honeypot_hit_total: i64,
    pub credential_observed_total: i64,
    /// 防火墙规则中来源=检测引擎（origin=engine）的条数
    pub auto_block_total: i64,
    pub proposals_pending: i64,
    /// pending 中 high/critical 条数（全量口径：含超期保留项与未超期项）
    pub proposals_pending_high_critical: i64,
    pub suggestions_pending: i64,
    /// 滚动 24h 内创建且尚未删除的 origin=ai 规则存量（仅作量级参考；
    /// TTL 到期删行或滑出 24h 窗口会减少，不代表日应用次数）。
    pub ai_rules_live_24h: i64,
    /// 滚动 24h 内 `proposal_applied` 事件数（实际应用次数）；与
    /// `auto_apply_max_per_day` 的日限额共用同一计数（含人工/组织应用）。
    pub ai_applied_24h: i64,
    /// 事件总线累计丢失事件数（证据空窗；重启清零）
    pub bus_lag_total: u64,
    pub uptime_secs: u64,
    pub version: String,
    pub listener_up_total: usize,
    /// 逐监听器运行状态（name, running）
    pub listeners: Vec<(String, bool)>,
    /// 数据目录 db 文件大小（文件不存在 = 0）
    pub db_size_bytes: u64,
    /// 数据目录所在分区水位（T2）：已用/总量字节与整数百分比；
    /// 找不到分区（相对路径/未枚举的挂载点）时全 0
    pub data_dir_used_bytes: u64,
    pub data_dir_total_bytes: u64,
    pub data_dir_used_percent: u64,
    /// 7d 误报标记数（fp_feedback 窗内行数）
    pub fp_marks_7d: i64,
    /// 逐监听器 7d 产出 (name, hits, credentials, blocks)，与 status 的
    /// listener_stats 同源；「其他」name=other。来源级封禁（任意端口）归 other。
    pub listener_stats: Vec<(String, u64, u64, u64)>,
    /// XDP 快速层已附加
    pub xdp_attached: bool,
}

/// F500 组织面板数据（只读 + 现有隔离通路；不新增跨节点命令通道）。
/// members/stats 仅协调者角色有数据；org_events 两类角色都有（本节点账本）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FedPanel {
    pub role: String,
    pub node: String,
    /// agent = 协调者地址；coordinator = mTLS 监听地址；off = 空
    pub endpoint: String,
    pub enabled: bool,
    pub members: Vec<FedPanelMember>,
    pub org_events: Vec<aisafeguard_store::OrgEventRow>,
    /// 协调者协议计数（malformed/sig_fail/seq_reject/duplicates/quarantined/rate_limited）
    pub stats: serde_json::Value,
    /// 数据截至（面板对离线成员展示「数据截至」语义的时间基准）
    pub data_as_of: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedPanelMember {
    pub node: String,
    pub status: String,
    pub last_seen: i64,
    pub cert_fp: String,
    /// F740：该成员证书是否已吊销（吊销表对照；吊销后一切连接被拒）
    #[serde(default)]
    pub revoked: bool,
}

/// 规则子集引擎运行状态（加载留痕 + 命中计数，GUI/API 只读展示）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesStatus {
    pub enabled: bool,
    /// 当前是否有生效规则集
    pub loaded: bool,
    /// 生效规则条数
    pub rule_count: usize,
    /// 已加载规则包路径
    pub path: String,
    /// 规则文件 SHA-256 前 16 位（留痕/钉扎比对）
    pub sha256: String,
    /// 最近一次加载结果（成功条数或整包拒绝原因）
    pub note: String,
    /// 自启动累计命中次数
    pub hits: u64,
}

/// JA3 指纹覆盖统计（24h 窗口）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FingerprintStats {
    pub detections: i64,
    pub with_fingerprint: i64,
}

/// 一条 AI Agent 捕获（plan-ai-agent T5 展示模型）：蜜罐命中里带 `llm_hint` 的
/// 那条，拍平成 GUI 列表 / API 端点共用的行结构。
///
/// 红线（plan §1.2）：本结构**只有** `key_prefix` + `key_sha256`，永远不会出现
/// 明文 key；`base_url` 是攻击者自报的不受信输入，只做展示，绝不用于出站（D6）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmCaptureRow {
    /// 关联事件 id（详情面板跳事件流水 / 可复制定位）
    pub event_id: i64,
    pub ts: i64,
    pub listener: String,
    /// 本地监听端口（行内真实值，来自 events.local_port）。
    /// `0` = 该列引入前的旧记录，展示层写「未知（旧记录）」。
    pub port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub key_prefix: Option<String>,
    pub key_sha256: Option<String>,
    pub framework: Option<String>,
    pub user_agent: Option<String>,
    /// 命中的诱饵路由（如 /v1/chat/completions 或采集端点）
    pub capture_path: String,
    /// `llm_hint` 解析失败的原因（历史脏数据/被截断）。**不再静默丢行**：
    /// 行保留在列表里（其余字段仍是真证据），但不计入统计口径，
    /// `AiAgentsView.skipped` 汇总条数供页面提示。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

/// `GET /api/ai-agents` 的响应体，同时是远程控制台的解析目标。
///
/// 统计口径说明（第 7 条审查）：这些计数是**窗口内**（`limit` 条）而非全库
/// 总量——为避免 2 秒轮询跑两次全表 COUNT，字段名直接叫 `window_total`，
/// 界面文案也写「最近 N 条内」，不假装是总量。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AiAgentsView {
    /// 窗口内有内容可解析的捕获条数（不含 `parse_error` 行）
    pub window_total: usize,
    /// 窗口内独立 key 数（按 key_sha256 去重；无 sha256 的捕获不计入）
    pub unique_keys: usize,
    /// 模型分布（model → 条数，空模型不计）——API 与 GUI 唯一实现
    pub models: std::collections::BTreeMap<String, usize>,
    /// 框架分布（framework → 条数，空值不计）
    pub frameworks: std::collections::BTreeMap<String, usize>,
    /// `llm_hint` 解析失败被标记的行数（>0 时页面提示「有旧记录无法解析」）
    pub skipped: usize,
    pub captures: Vec<LlmCaptureRow>,
}

impl AiAgentsView {
    /// 统计口径唯一实现：GUI 卡片与 API 端点共用，避免两处口径漂移。
    /// 一次遍历同时算出条数 / 独立 key / 模型分布 / 框架分布 / 解析失败数
    /// ——GUI 曾经另写一份 `unique_count`，两份迟早漂移（第 8 条审查）。
    pub fn of(rows: &[LlmCaptureRow]) -> Self {
        let mut window_total = 0usize;
        let mut keys: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut models: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut frameworks: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut skipped = 0usize;
        for r in rows {
            if r.parse_error.is_some() {
                skipped += 1;
                continue;
            }
            window_total += 1;
            if let Some(s) = r.key_sha256.as_deref().filter(|s| !s.is_empty()) {
                keys.insert(s);
            }
            if let Some(m) = r.model.as_deref().filter(|s| !s.is_empty()) {
                *models.entry(m.to_string()).or_default() += 1;
            }
            if let Some(f) = r.framework.as_deref().filter(|s| !s.is_empty()) {
                *frameworks.entry(f.to_string()).or_default() += 1;
            }
        }
        Self {
            window_total,
            unique_keys: keys.len(),
            models,
            frameworks,
            skipped,
            captures: rows.to_vec(),
        }
    }
}

/// store 事件行 → 捕获行：只接受 kind=honeypot_hit 且 `llm_hint` 非空的行。
/// 解析失败的行**保留但标记** `parse_error`（页面灰字提示，不计入统计）：
/// 静默丢行会让「捕获数」少算而没人知道。
///
/// `port` 直接用行内 `local_port`（第 5 条审查）：按 listener 名从当前配置反查
/// 会在改名/改端口后让历史行显示错值。0 只出现在该列引入前的旧行。
fn llm_capture_of(row: &EventRow) -> Option<LlmCaptureRow> {
    if row.kind != "honeypot_hit" || row.llm_hint.is_empty() {
        return None;
    }
    let parsed: std::result::Result<aisafeguard_core::event::LlmHint, _> =
        serde_json::from_str(&row.llm_hint);
    let (hint, parse_error) = match parsed {
        Ok(h) => (Some(h), None),
        Err(e) => (None, Some(format!("llm_hint 解析失败: {e}"))),
    };
    Some(LlmCaptureRow {
        event_id: row.id,
        ts: row.ts,
        listener: row.listener.clone(),
        port: row.local_port,
        remote_ip: row.remote_ip.clone(),
        remote_port: row.remote_port,
        provider: hint.as_ref().and_then(|h| h.provider.clone()),
        model: hint.as_ref().and_then(|h| h.model.clone()),
        base_url: hint.as_ref().and_then(|h| h.base_url.clone()),
        key_prefix: hint.as_ref().and_then(|h| h.key_prefix.clone()),
        key_sha256: hint.as_ref().and_then(|h| h.key_sha256.clone()),
        framework: hint.as_ref().and_then(|h| h.framework.clone()),
        user_agent: hint.as_ref().and_then(|h| h.user_agent.clone()),
        capture_path: hint
            .as_ref()
            .map(|h| h.capture_path.clone())
            .unwrap_or_default(),
        parse_error,
    })
}

/// 纯函数：事件行 → 捕获列表（`limit` 兜底截断，store 侧已按 limit 取过）。
/// 抽出来是为了单测能直接喂构造行，不必起整个引擎。
pub(crate) fn collect_llm_captures(rows: Vec<EventRow>, limit: usize) -> Vec<LlmCaptureRow> {
    rows.iter().filter_map(llm_capture_of).take(limit).collect()
}

/// Key 来源优先级：环境变量（CI/无头覆盖）> 凭据管理器 > 未配置。
fn key_source() -> &'static str {
    if std::env::var_os("AISAFEGUARD_AI_KEY").is_some_and(|v| !v.is_empty()) {
        "环境变量"
    } else if secrets::ai_key_present() {
        "凭据管理器"
    } else {
        "未配置"
    }
}

/// 误报来源校验：须是可解析的公网地址（内网/回环/组播等本就受自动封禁
/// 保护，标误报没有意义）。驳回+标误报前先校验，避免可预期的非法来源
/// 在状态已变更后才报错。
fn validate_fp_source(ip_str: &str) -> Result<IpAddr> {
    let ip: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|e| Error::Store(format!("IP 非法: {e}")))?;
    if aisafeguard_core::is_protected_ip(ip) {
        return Err(Error::Store(
            "内网/回环地址本就受自动封禁保护，无需误报标记".into(),
        ));
    }
    Ok(ip)
}

/// 驳回原因规范化（引擎唯一入口）：trim、去控制字符、截断 200 字符；
/// 空则拒绝。驳回与误报抑制写同一串，避免各通道双重标准。
fn normalize_reason(reason: &str) -> Result<String> {
    let cleaned: String = reason
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    if cleaned.is_empty() {
        return Err(Error::Store("驳回原因不能为空".into()));
    }
    Ok(cleaned)
}

impl EngineHandle {
    pub fn config(&self) -> AppConfig {
        self.cfg.read().expect("配置锁中毒").clone()
    }

    pub fn status(&self) -> StatusReport {
        let cfg = self.config();
        let since = now_ts() - 86400;
        let hits_24h = self
            .store
            .count_events_kind_since("honeypot_hit", since)
            .unwrap_or(0);
        let stats = self.store.stats_since(since).unwrap_or_default();
        let (total_events, unique_sources) = self.store.totals_all().unwrap_or((0, 0));
        StatusReport {
            version: self.version.to_string(),
            uptime_secs: self.started.elapsed().as_secs(),
            backend: self.firewall.backend().to_string(),
            elevated: self.firewall.is_elevated(),
            honeypot_enabled: cfg.honeypot.enabled,
            listeners: self
                .honeypot
                .listeners()
                .iter()
                .map(|l| ListenerInfo {
                    name: l.name.clone(),
                    port: l.port,
                    kind: l.kind.clone(),
                    mode: l.mode.clone(),
                    running: l.running.load(std::sync::atomic::Ordering::Relaxed),
                })
                .collect(),
            rule_count: self.store.count_rules().unwrap_or(0),
            pending_proposals: self.store.count_proposals("pending").unwrap_or(0),
            hits_24h,
            attackers_24h: stats.unique_ips,
            total_events,
            unique_sources,
            detect_enabled: cfg.detect.enabled,
            capture: CaptureStatus {
                enabled: cfg.detect.capture.enabled,
                active: self.capture.active(),
                backend: aisafeguard_detect::capture::backend_name().to_string(),
                mode: self.capture.mode(),
                note: self.capture.note(),
            },
            metrics_24h: self
                .store
                .metrics_since(now_ts() - 86_400)
                .unwrap_or_default(),
            metrics_7d: self
                .store
                .metrics_since(now_ts() - 7 * 86_400)
                .unwrap_or_default(),
            funnel_7d: self
                .store
                .funnel_since(now_ts() - 7 * 86_400)
                .unwrap_or_default(),
            // T3 凭据观测画像：30 天窗、Top 10；60s TTL 缓存（失败负缓存，
            // 窗口内不再查库/不打日志，按空处理，绝不中断 status）
            credential_profile: self.credential_profile_cache.get(
                Instant::now(),
                CREDENTIAL_PROFILE_TTL,
                || self.credentials.profile(now_ts() - 30 * 86_400, 10),
            ),
            // T2 listener 7d 产出：与 /api/metrics 共用同一 60s 聚合缓存
            listener_stats: self.listener_stats_7d(&cfg.honeypot.listeners).stats,
            ai: AiStatus {
                enabled: cfg.ai.enabled,
                model: cfg.ai.model.clone(),
                key_source: key_source().to_string(),
                running: self.ai_running.load(Ordering::Relaxed),
                auto_apply: cfg.ai.auto_apply,
                auto_apply_min_severity: cfg.ai.auto_apply_min_severity.clone(),
                analyze_interval_secs: cfg.ai.analyze_interval_secs,
                review_interval_secs: cfg.ai.review_interval_secs,
                trial_ttl_secs: cfg.ai.trial_ttl_secs,
                promote_ttl_secs: cfg.ai.promote_ttl_secs,
            },
            rules: {
                let loaded = self.rules.current();
                RulesStatus {
                    enabled: cfg.detect.rules.enabled,
                    loaded: loaded.is_some(),
                    rule_count: loaded.as_ref().map(|r| r.rule_count).unwrap_or(0),
                    path: self.rules.loaded_path(),
                    sha256: self.rules.loaded_sha256()[..16.min(self.rules.loaded_sha256().len())]
                        .to_string(),
                    note: self.rules.note(),
                    hits: self.rules.hits(),
                }
            },
            xdp: self.xdp_status(),
            fingerprint_24h: {
                let (detections, with_fingerprint) = self
                    .store
                    .detection_fingerprint_stats_since(since)
                    .unwrap_or((0, 0));
                FingerprintStats {
                    detections,
                    with_fingerprint,
                }
            },
            org_metrics: self.store.org_metrics_since(since).unwrap_or_default(),
            bus_lag_total: self.bus_lag_total.load(Ordering::Relaxed),
            intel: {
                let meta = self
                    .store
                    .get_meta("intel_last_fetch")
                    .ok()
                    .flatten()
                    .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok());
                IntelStatus {
                    entries: self.store.intel_count(now_ts()).unwrap_or(0),
                    last_fetch_ts: meta.as_ref().and_then(|m| m["ts"].as_i64()),
                    last_fetch_ok: meta
                        .as_ref()
                        .and_then(|m| m["ok"].as_bool())
                        .unwrap_or(false),
                    last_fetch_added: meta.as_ref().and_then(|m| m["added"].as_i64()).unwrap_or(0),
                    last_fetch_active: meta
                        .as_ref()
                        .and_then(|m| m["active"].as_i64())
                        .unwrap_or(0),
                    last_fetch_blocked: meta
                        .as_ref()
                        .and_then(|m| m["blocked"].as_i64())
                        .unwrap_or(0),
                    last_fetch_dropped: meta
                        .as_ref()
                        .and_then(|m| m["dropped"].as_i64())
                        .unwrap_or(0),
                }
            },
        }
    }

    /// T2 7d listener 产出：按 60s TTL 复用；status 与 metrics 共用同一份结果。
    /// 查询失败由缓存按空处理（负缓存，窗口内不重查），兜底仍用当前配置构造
    /// 全 0 行快照——逐 listener 指标行集合不因故障整体消失。
    fn listener_stats_7d(&self, listeners: &[ListenerConfig]) -> ListenerStatsSnapshot {
        self.listener_stats_cache.get_with_fallback(
            Instant::now(),
            LISTENER_STATS_TTL,
            || empty_listener_snapshot(listeners),
            || self.compute_listener_stats_7d(now_ts() - 7 * 86_400, listeners),
        )
    }

    fn compute_listener_stats_7d(
        &self,
        since: i64,
        listeners: &[ListenerConfig],
    ) -> Result<ListenerStatsSnapshot> {
        let raw = self.store.listener_output_since(since)?;
        let (stats, fp_marks_7d) = build_listener_stats(raw, listeners);
        Ok(ListenerStatsSnapshot { stats, fp_marks_7d })
    }

    /// XDP 快速层运行状态（G1/G3）：未附加 / 非 Linux / 未启用 → active=false。
    pub fn xdp_status(&self) -> XdpStatus {
        let cfg = self.config();
        match &self.xdp {
            Some(c) if c.fast_active() => {
                let stats = c.fast_stats().unwrap_or_default();
                XdpStatus {
                    active: true,
                    iface: cfg.xdp.iface.clone(),
                    mode: cfg.xdp.mode.clone(),
                    mirrored: stats.mirrored,
                    drops_total: stats.drops_total,
                    flows: stats.flows,
                }
            }
            _ => XdpStatus::default(),
        }
    }

    /// 一键清空 XDP map（G3）：封禁镜像与流表全清，nftables 兜底不受影响。
    pub fn xdp_clear_map(&self) -> Result<()> {
        match &self.xdp {
            Some(c) => c.fast_clear().map_err(Error::Firewall),
            None => Ok(()),
        }
    }

    /// /api/metrics 取数（P1-6）：全量计数（since=0，无时间窗）+ 运行态原子量。
    /// store 不可达时按 0 计而非返回 500——指标行始终存在，脚本逐行取值不会因 500 一行都拿不到
    /// （deploy.sh 健康检查按行取值）。
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        let cfg = self.config();
        // 事件总量与 status().total_events 同一全量口径（totals_all：任意 kind、
        // remote_ip 非空）；分 kind 计数用 count_events_kind_since（since=0 = 全量）
        let (events_total, _) = self.store.totals_all().unwrap_or((0, 0));
        let listeners = self.honeypot.listeners();
        // 数据目录水位（T2）：每次取样都是当前值；找不到分区时全 0（脚本解析
        // 不会因缺行/500 中断）
        let disk_usage = disk::usage(&cfg.data_dir());
        // T2 listener 7d 产出：与 status() 共用同一 60s 缓存窗口
        let listener_stats = self.listener_stats_7d(&cfg.honeypot.listeners);
        MetricsSnapshot {
            events_total,
            detections_total: self
                .store
                .count_events_kind_since("detection", 0)
                .unwrap_or(0),
            honeypot_hit_total: self
                .store
                .count_events_kind_since("honeypot_hit", 0)
                .unwrap_or(0),
            credential_observed_total: self
                .store
                .count_events_kind_since("credential_observed", 0)
                .unwrap_or(0),
            // 自动封禁：防火墙规则 origin=engine（检测器快路径）——与 /api/rules 的
            // origin 字段同源；ai/intel/org 是独立来源，不并入「检测引擎」口径
            auto_block_total: self
                .store
                .list_rules()
                .unwrap_or_default()
                .iter()
                .filter(|r| r.origin == "engine")
                .count() as i64,
            proposals_pending: self.store.count_proposals("pending").unwrap_or(0),
            proposals_pending_high_critical: self.store.count_pending_high_critical().unwrap_or(0),
            // 与评审页同一 list_suggestions(200) 口径（自审按日去重，pending 不会堆积到上限）
            suggestions_pending: self
                .store
                .list_suggestions(200)
                .unwrap_or_default()
                .iter()
                .filter(|s| s.status == "pending")
                .count() as i64,
            // 存量参考：滚动 24h 内创建且尚未删除的 origin=ai 规则数
            // （TTL 到期删行或滑出 24h 窗口都会减少）；auto_apply 日限额现按
            // proposal_applied 事件硬计数（见 ai_applied_24h）。
            ai_rules_live_24h: self.store.ai_rules_since(now_ts() - 86_400).unwrap_or(0),
            // 实际应用次数（含组织建议应用/credential_spray 战役确认，非唯一
            // 归因）；与 auto_apply_max_per_day 的 24h 硬限额共用同一计数。
            ai_applied_24h: self
                .store
                .count_events_kind_since("proposal_applied", now_ts() - 86_400)
                .unwrap_or(0),
            bus_lag_total: self.bus_lag_total.load(Ordering::Relaxed),
            uptime_secs: self.started.elapsed().as_secs(),
            version: self.version.to_string(),
            listener_up_total: listeners
                .iter()
                .filter(|l| l.running.load(std::sync::atomic::Ordering::Relaxed))
                .count(),
            listeners: listeners
                .iter()
                .map(|l| {
                    (
                        l.name.clone(),
                        l.running.load(std::sync::atomic::Ordering::Relaxed),
                    )
                })
                .collect(),
            // db 文件尺寸：fs::metadata 直取（store 侧无尺寸接口）；不存在 = 0
            db_size_bytes: std::fs::metadata(cfg.db_path())
                .map(|m| m.len())
                .unwrap_or(0),
            data_dir_used_bytes: disk_usage.used_bytes,
            data_dir_total_bytes: disk_usage.total_bytes,
            data_dir_used_percent: disk_usage.used_percent,
            fp_marks_7d: listener_stats.fp_marks_7d,
            listener_stats: metric_listener_rows(&listener_stats.stats),
            // XDP 快速层附加状态（与 xdp_status().active 同口径；未启用/非 Linux = false）
            xdp_attached: self.xdp.as_ref().is_some_and(|c| c.fast_active()),
        }
    }

    pub fn list_events(&self, limit: u32, ip_filter: Option<&str>) -> Result<Vec<EventRow>> {
        self.store.recent_events(limit, ip_filter)
    }

    /// 规则展示模型（0.5.4 F1）：GUI 与 /api/rules 共用，可解释封禁。
    /// F300：规则行附带组织误报提示（「组织内 N 节点标记误报」，建议性质，
    /// 是否跟进由用户决定——绝不自动改本地抑制）。
    pub fn list_rules_explain(&self) -> Result<Vec<RuleExplain>> {
        let mut out = RuleExplain::of_list(self.store.list_rules()?);
        for e in out.iter_mut() {
            let n = self.store.org_flag_count(&e.remote_ip);
            if n > 0 {
                e.reason_summary = format!("{}（组织内 {} 节点标记误报）", e.reason_summary, n);
            }
        }
        Ok(out)
    }

    /// 提案分页查询（T2c）：按 id 降序游标翻页，before=None 为第一页。
    /// 直接复用 store 的游标实现（T6），API/Web 人工 triage 用。
    pub fn list_proposals_page(
        &self,
        status: Option<&str>,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<ProposalRow>> {
        self.store.list_proposals_before(status, before, limit)
    }

    /// F804：近 since 秒已应用提案随机抽样 n 条（每日复核用）。
    pub fn sample_recent_applied(&self, n: u32, since: i64) -> Result<Vec<ProposalRow>> {
        self.store.sample_recent_applied(n, since)
    }

    pub fn list_ai_runs(&self, limit: u32) -> Result<Vec<AiRunRow>> {
        self.store.list_ai_runs(limit)
    }

    /// AI Agent 捕获列表（plan-ai-agent T5）：store 里带 `llm_hint` 的蜜罐命中，
    /// 拍平成展示行。只读、只出掩码 + sha256（红线 §1.2）。
    /// `limit` 同时用于 SQL LIMIT 与结果截断，页面/API 各自决定取多少。
    pub fn list_llm_captures(
        &self,
        limit: u32,
        include_loopback: bool,
    ) -> Result<Vec<LlmCaptureRow>> {
        let rows = self.store.recent_llm_captures(limit, include_loopback)?;
        // 本地端口来自行内 local_port（不再按 listener 名从当前配置反查）
        Ok(collect_llm_captures(rows, limit as usize))
    }

    /// 按需取某条 AI 捕获的**明文** key（仅供 `/api/ai-agents/{id}/key`）。
    ///
    /// 返回 `None` 表示：事件不存在 / 不是 AI 捕获命中 / payload 里没有可恢复的
    /// 明文（头载体已被脱敏，明文从未落库）。调用方负责鉴权与审计。
    pub fn llm_capture_plain_key(&self, id: i64) -> Result<Option<String>> {
        let Some(payload) = self.store.llm_capture_payload(id)? else {
            return Ok(None);
        };
        Ok(aisafeguard_honeypot::extract_plain_key(&payload))
    }

    /// F500 组织面板数据（只读）。
    pub fn fed_panel(&self) -> FedPanel {
        let cfg = self.config();
        let now = now_ts();
        let members = if cfg.fed.role == "coordinator" {
            let revoked: std::collections::HashSet<String> =
                crate::fed::load_revocations(&cfg.data_dir())
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
            self.store
                .list_fed_members()
                .unwrap_or_default()
                .into_iter()
                .map(|(node, cert_fp, last_seen, status)| FedPanelMember {
                    revoked: revoked.contains(&cert_fp),
                    node,
                    status,
                    last_seen,
                    cert_fp,
                })
                .collect()
        } else {
            Vec::new()
        };
        FedPanel {
            role: cfg.fed.role.clone(),
            node: cfg.fed.node.clone(),
            endpoint: if cfg.fed.role == "agent" {
                cfg.fed.coordinator.clone()
            } else {
                cfg.fed.listen_addr.clone()
            },
            enabled: cfg.fed.enabled,
            members,
            org_events: self.store.recent_org_events(50).unwrap_or_default(),
            stats: if cfg.fed.role == "coordinator" {
                self.fed_stats
                    .as_ref()
                    .map(|s| s.to_json())
                    .unwrap_or_else(|| serde_json::json!({}))
            } else {
                serde_json::json!({})
            },
            data_as_of: now,
        }
    }

    /// F500 隔离操作入口（面板与 CLI 同一通路：同一 DB 状态 + 同一留痕）。
    /// 返回人读结果文案（GUI toast 显示）。
    pub fn quarantine_member(
        &self,
        node: &str,
        lift: bool,
        lift_fp: &str,
        reason: &str,
    ) -> Result<String> {
        crate::fed::do_quarantine(&self.store, node, lift, lift_fp, reason)
            .map_err(|e| Error::Store(e.to_string()))
    }

    /// F740：吊销驱离（GUI 面板与 CLI 同一通路）。立即断该证书的一切连接
    /// （含心跳）——与软隔离的区别：隔离留观察，吊销是驱离；重新加入需重新发证。
    pub fn revoke_member(&self, node: &str, reason: &str) -> anyhow::Result<String> {
        let fp = crate::fed::do_revoke(&self.config().data_dir(), node, reason)?;
        self.bus.publish(SecurityEvent::engine(
            "warn",
            format!("节点 {node} 已吊销驱离（{reason}）：一切连接立即拒绝；重新加入需重新签发证书"),
        ));
        Ok(format!(
            "已吊销 {node}（指纹 {fp}）：一切连接立即拒绝。重新加入需重新签发证书并删除吊销记录"
        ))
    }

    // ---------- F740 入伙向导（EngineHandle 粘合） ----------

    pub fn join_request_create(&self, node: &str) -> anyhow::Result<(String, String)> {
        crate::fed::join_request_create(&self.config().data_dir(), node)
    }

    pub fn join_approval_process(
        &self,
        request_json: &str,
        coord_addr: &str,
    ) -> anyhow::Result<(String, String)> {
        crate::fed::join_approval_process(&self.config().data_dir(), request_json, coord_addr)
    }

    /// 成员导入批准包：证书落位 + config.toml [fed] 段自动写入 + 热生效
    /// （agent 任务每轮读配置，无需重启即自动连接协调者）。
    pub fn join_import(&self, approval_json: &str, coord_addr: &str) -> anyhow::Result<String> {
        {
            let cfg = self.config();
            if cfg.fed.enabled && cfg.fed.role != "off" {
                anyhow::bail!(
                    "本节点已加入组织（[fed].enabled，角色 {}）——退出组织后再导入新批准包",
                    cfg.fed.role
                );
            }
        }
        let imported =
            crate::fed::join_import_prep(&self.config().data_dir(), approval_json, coord_addr)?;
        let mut cfg = self.config();
        cfg.fed.enabled = true;
        cfg.fed.role = "agent".into();
        cfg.fed.node = imported.node.clone();
        cfg.fed.coordinator = coord_addr.trim().to_string();
        cfg.save(&self.cfg_path)?;
        *self.cfg.write().expect("配置锁中毒") = cfg;
        self.bus.publish(SecurityEvent::engine(
            "info",
            format!(
                "已加入组织：{} → {}（自动连接中；GUI「组织」页可查看成员状态）",
                imported.node, coord_addr
            ),
        ));
        Ok(imported.message)
    }

    pub fn stats_24h(&self) -> Result<StatsSummary> {
        self.store.stats_since(now_ts() - 86400)
    }

    /// 主机暴露面盘点：枚举监听端口与归属进程，存快照并广播事件。
    pub fn scan_exposure(&self) -> Result<Vec<aisafeguard_detect::exposure::Entry>> {
        let entries = aisafeguard_detect::exposure::collect()?;
        let ts = now_ts();
        let json = serde_json::to_string(&entries)
            .map_err(|e| Error::Store(format!("序列化暴露面失败: {e}")))?;
        self.store.insert_exposure(ts, &json)?;
        self.bus.publish(SecurityEvent::engine(
            "info",
            format!("暴露面扫描完成：{} 个监听端点", entries.len()),
        ));
        Ok(entries)
    }

    /// 最近一次暴露面快照（None = 从未扫描）
    pub fn latest_exposure(&self) -> Result<Option<ExposureSnapshot>> {
        let Some((ts, json)) = self.store.latest_exposure()? else {
            return Ok(None);
        };
        let entries = serde_json::from_str(&json)
            .map_err(|e| Error::Store(format!("解析暴露面快照失败: {e}")))?;
        Ok(Some(ExposureSnapshot { ts, entries }))
    }

    /// 添加并应用一条封禁规则（防火墙 + 记账 + 事件广播），永久有效。
    pub fn add_block(&self, spec: &BlockSpec, origin: &str) -> Result<RuleRow> {
        self.add_block_ex(spec, origin, None)
    }

    /// 带 TTL 的自动封禁：到期由解封任务移除。
    pub fn add_block_ex(
        &self,
        spec: &BlockSpec,
        origin: &str,
        expires_ts: Option<i64>,
    ) -> Result<RuleRow> {
        apply_block(
            &*self.firewall,
            &self.store,
            &self.bus,
            spec,
            origin,
            expires_ts,
        )
    }

    pub fn remove_rule(&self, id: i64) -> Result<()> {
        let row = self
            .store
            .get_rule(id)?
            .ok_or_else(|| Error::Store(format!("规则 #{id} 不存在")))?;
        if !row.name.starts_with(RULE_PREFIX) {
            return Err(Error::Firewall(format!(
                "拒绝删除非 AI-SafeGuard 规则: {}",
                row.name
            )));
        }
        let direction = if row.direction == "in" {
            Direction::In
        } else {
            Direction::Out
        };
        let spec = BlockSpec {
            direction,
            protocol: row.protocol.parse().unwrap_or(Protocol::Any),
            remote_ip: row.remote_ip.parse::<IpAddr>().ok(),
            local_port: row.local_port,
            note: row.note.clone(),
            tag: row.tag.clone(),
        };
        self.firewall.remove(&row.name, &spec)?;
        self.store.delete_rule(id)?;
        self.bus.publish(SecurityEvent::FirewallRuleRemoved {
            ts: now_ts(),
            name: row.name,
        });
        Ok(())
    }

    pub fn apply_proposal(&self, id: i64) -> Result<Option<RuleRow>> {
        self.apply_proposal_inner(id, false)
    }

    /// F803/F805：AI 自动应用专用通路——与人工应用同一条执行路径，差异仅在
    /// ①累进阶梯 TTL（第 2 犯起按阶梯加码）②发布「AI 自动封禁」标记事件
    ///（指标口径与快路径分离，store::metrics_since 按本文案分别计数——
    /// 曾因合计口径与 ai.auto_apply_max_per_day 混淆被判口径不一致）。
    pub fn apply_proposal_auto(&self, id: i64) -> Result<Option<RuleRow>> {
        self.apply_proposal_inner(id, true)
    }

    fn apply_proposal_inner(&self, id: i64, auto: bool) -> Result<Option<RuleRow>> {
        // 原子认领（F795 C2）：pending→applying 抢占成功才继续，防并发双应用
        // 双封禁（Web 手点 / API / 自动应用回扫三通道并发）
        if !self
            .store
            .set_proposal_status_if(id, "pending", "applying", None)?
        {
            return Err(Error::Store(format!("建议 #{id} 不存在或已被处理")));
        }
        let p = self
            .store
            .get_proposal(id)?
            .ok_or_else(|| Error::Store(format!("建议 #{id} 不存在")))?;
        // F760-A 治理类建议三路：promote=真转正 / retire=真退役（规则表操作，产品本职）；
        // tune=采纳记账待人工执行（2026-10-20 拍板：机器永不写 config）
        // 审计 run-1 F2：认领后任何失败路径必须回退 pending——否则该建议永久
        // 卡死在 applying（apply/dismiss/confirm/回扫全部只认 pending）
        let rollback = |id: i64| {
            let _ = self
                .store
                .set_proposal_status_if(id, "applying", "pending", None);
        };
        match p.action.as_str() {
            "promote_rule" => {
                let Some(row) = self
                    .store
                    .list_rules()?
                    .into_iter()
                    .find(|r| r.name == p.rule_name)
                else {
                    rollback(id);
                    return Err(Error::Store(format!("目标规则 {} 不存在", p.rule_name)));
                };
                let ttl = self.config().ai.promote_ttl_secs as i64;
                if let Err(e) = self.store.mark_promoted(row.id, now_ts() + ttl) {
                    rollback(id);
                    return Err(e);
                }
                self.store
                    .set_proposal_status_if(id, "applying", "applied", Some(row.id))?;
                self.bus.publish(SecurityEvent::engine(
                    "info",
                    format!("治理建议已应用：{} 转正（TTL 延长至 {} 秒）", row.name, ttl),
                ));
                return Ok(Some(row));
            }
            "retire_rule" => {
                let Some(row) = self
                    .store
                    .list_rules()?
                    .into_iter()
                    .find(|r| r.name == p.rule_name)
                else {
                    rollback(id);
                    return Err(Error::Store(format!("目标规则 {} 不存在", p.rule_name)));
                };
                if let Err(e) = self.remove_rule(row.id) {
                    rollback(id);
                    return Err(e);
                }
                self.store
                    .set_proposal_status_if(id, "applying", "applied", Some(row.id))?;
                self.bus.publish(SecurityEvent::engine(
                    "info",
                    format!("治理建议已应用：{} 已退役", row.name),
                ));
                return Ok(Some(row));
            }
            "tune_detection" => {
                if let Err(e) = self
                    .store
                    .set_proposal_status_if(id, "applying", "applied", None)
                {
                    rollback(id);
                    return Err(e);
                }
                if let Err(e) = self
                    .store
                    .set_meta(&format!("tune_cd:{}", p.tune_param), &now_ts().to_string())
                {
                    // 记账失败：退回 pending（下一次应用重走一遍；set_meta 幂等）
                    rollback(id);
                    return Err(e);
                }
                self.bus.publish(SecurityEvent::engine(
                    "info",
                    format!(
                        "调参建议已采纳（记账待人工执行）：{} = {}（30 天冷却启动）",
                        p.tune_param, p.tune_value
                    ),
                ));
                return Ok(None);
            }
            _ => {} // block / credential_spray 走原路径
        }
        // F793 补全：观察类（credential_spray）的人工应用 = 「确认封禁」——人工点击
        // 即构成 H310 所等的人工确认，走正常 block 路径按建议自带 TTL 灰度封禁。
        // 红线不变：AI 自动应用仍只作用于 block（auto_apply_policy_ok 门控）；
        // 仅登记不封的「确认战役」语义保留在 confirm 端点（egui）。
        let direction = match p.direction.as_str() {
            "in" => Direction::In,
            _ => Direction::Out,
        };
        let protocol = match p.protocol.as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => Protocol::Any,
        };
        let remote_ip = if p.remote_ip.is_empty() {
            None
        } else {
            Some(
                p.remote_ip
                    .parse::<IpAddr>()
                    .map_err(|e| Error::Store(format!("建议中的 IP 非法: {e}")))?,
            )
        };
        // F300「组织」来源位：组织建议（model fed:*）落 org 来源，可解释文案
        // 与 TTL 语义在 explain.rs 单独成路；本地 AI 建议维持 ai 来源
        let org = p.model.starts_with("fed:");
        let spec = BlockSpec {
            direction,
            protocol,
            remote_ip,
            local_port: p.local_port,
            note: if org {
                format!("组织建议 #{}: {}", p.id, p.reason)
            } else {
                format!("AI 建议 #{}: {}", p.id, p.reason)
            },
            tag: if org { "ORG".into() } else { "AI".into() },
        };
        // 灰度执行（AI 深度介入 v1）：建议应用即短 TTL 试运行，到期自动解封；
        // AI 明确给了 ttl_secs 用它的，否则用配置的默认灰度时长。人工"转正"才延长。
        // F805：自动应用路径按源**历史已生效封禁**次数累进——peek 选档、
        // 封禁成功才 bump（审查修正：失败回滚重试不得虚增阶梯）；首次保持
        // 建议 TTL 的灰度语义，第 2 犯起按阶梯加码；人工应用不受累进影响。
        let mut trial_ttl = p.ttl_secs.unwrap_or(self.config().ai.trial_ttl_secs as i64);
        let mut ban_count = 0i64;
        if auto {
            ban_count = self.store.peek_ban_count(&p.remote_ip).unwrap_or(0) + 1;
            if ban_count >= 2 {
                trial_ttl = escalation_ttl(ban_count);
            }
        }
        let row = match self.add_block_ex(
            &spec,
            if org { "org" } else { "ai" },
            Some(now_ts() + trial_ttl),
        ) {
            Ok(r) => r,
            Err(e) => {
                // 封禁失败：认领回滚为 pending（人工可重试），不留死状态
                let _ = self
                    .store
                    .set_proposal_status_if(id, "applying", "pending", None);
                return Err(e);
            }
        };
        self.store
            .set_proposal_status_if(id, "applying", "applied", Some(row.id))?;
        self.bus.publish(SecurityEvent::ProposalApplied {
            ts: now_ts(),
            proposal_id: id,
            rule_name: row.name.clone(),
        });
        // F803 口径标记 + F805 计数与最高档告警（仅自动应用路径，成功后）
        if auto {
            let _ = self.store.bump_ban_count(&p.remote_ip, now_ts());
            self.bus.publish(SecurityEvent::engine(
                "info",
                format!(
                    "AI 自动封禁 {}（建议 #{id}，TTL {trial_ttl}s，第 {ban_count} 犯）",
                    p.remote_ip
                ),
            ));
            if ban_count >= 6 {
                self.bus.publish(SecurityEvent::engine(
                    "warn",
                    format!(
                        "累进封禁已达最高档（1 年）：{}（第 {ban_count} 犯）——长期封禁是重决策，请人工复核",
                        p.remote_ip
                    ),
                ));
            }
        }
        Ok(Some(row))
    }

    /// 人工驳回（T3）：原因规范化后随状态原子落库。返回是否发生变更
    /// （不存在/已处理为 no-op = false）。
    pub fn dismiss_proposal(&self, id: i64, reason: &str) -> Result<bool> {
        let reason = normalize_reason(reason)?;
        // 原子迁移即完整语义：pending 才可驳回，无需先读
        self.store.dismiss_proposal_with_reason(id, &reason)
    }

    /// 驳回 + 误报闭环（T3）：fp=true 时**先误报后驳回**——mark_false_positive
    /// 以 IP 级抑制收弃该来源全部 pending（含本条，原因随收弃落库），失败时
    /// 不产生「已驳回但未标误报」的半完成态，可幂等重试。返回
    /// （本条是否发生变更, 解封规则数, 收弃的同源其余建议数）。
    /// fp=false 走纯驳回（原子 pending→dismissed），返回 (bool, 0, 0)。
    pub fn dismiss_proposal_with_flag(
        &self,
        id: i64,
        reason: &str,
        false_positive: bool,
    ) -> Result<(bool, usize, usize)> {
        let reason = normalize_reason(reason)?;
        if !false_positive {
            return Ok((self.dismiss_proposal(id, &reason)?, 0, 0));
        }
        // 预读：不存在/已处理则 no-op，不因对失效 id 的请求污染抑制库
        let Some(p) = self.store.get_proposal(id)? else {
            return Ok((false, 0, 0));
        };
        if p.status != "pending" {
            return Ok((false, 0, 0));
        }
        // 调参/转正类建议没有来源 IP：明确拒绝，不静默降级
        if p.remote_ip.trim().is_empty() {
            return Err(Error::Store("该建议无来源 IP，不能标记误报".into()));
        }
        // 非法/内网来源在变更前报错（mark_false_positive 复用同一校验）
        let ip = validate_fp_source(&p.remote_ip)?;
        // P1：抑制必须按 IP 级记录——自动封禁主路径用 active_fp(..., None) 查询，
        // 端口级记录命不中；同时避免 upsert 把已有 IP 级抑制降级为端口级。
        let (dismissed, removed) = self.mark_false_positive(&ip.to_string(), &reason, None)?;
        Ok((dismissed > 0, removed, dismissed.saturating_sub(1) as usize))
    }

    /// 灰度规则转正：TTL 延长到 promote_ttl_secs。只改记账（规则本体不动，
    /// 解封由既有 TTL 清扫任务负责），全程留痕。
    pub fn promote_rule(&self, id: i64) -> Result<RuleRow> {
        let row = self
            .store
            .get_rule(id)?
            .ok_or_else(|| Error::Store(format!("规则 #{id} 不存在")))?;
        if !row.name.starts_with(RULE_PREFIX) {
            return Err(Error::Firewall(format!(
                "拒绝转正非 AI-SafeGuard 规则: {}",
                row.name
            )));
        }
        if !row.enabled {
            return Err(Error::Store(format!("规则 #{id} 已禁用，无法转正")));
        }
        // 永久规则没有可延长的灰度窗，转正反而会把它变成 30 天 TTL——明确拒绝
        if row.expires_ts.is_none() {
            return Err(Error::Store(format!(
                "规则 {} 已是永久封禁，无需转正",
                row.name
            )));
        }
        let expires = now_ts() + self.config().ai.promote_ttl_secs as i64;
        self.store.mark_promoted(id, expires)?;
        let until = chrono::DateTime::from_timestamp(expires, 0)
            .map(|d| {
                d.with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_default();
        self.bus.publish(SecurityEvent::engine(
            "info",
            format!("规则 {} 已转正（封禁延长至 {until}）", row.name),
        ));
        let mut updated = row;
        updated.expires_ts = Some(expires);
        updated.promoted = true;
        Ok(updated)
    }

    /// 误报反馈：记录（30 天抑制期）+ 解除该来源的全部自动封禁（engine/ai/intel
    /// 来源，人工手动添加的规则不动）+ 收弃该来源的 pending 建议。全程留痕。
    /// intel 必须在内：否则情报下一轮会按 feed 清单把规则重新封上，误报永远不生效。
    pub fn mark_false_positive(
        &self,
        ip_str: &str,
        note: &str,
        local_port: Option<u16>,
    ) -> Result<(i64, usize)> {
        let ip = validate_fp_source(ip_str)?;
        let src = ip.to_string();
        // 进提示词与库的都按不可信输入清洗
        let note: String = note.chars().filter(|c| !c.is_control()).take(200).collect();
        self.store
            .insert_fp_feedback(&src, now_ts(), &note, local_port)?;
        // F805：误报反馈清零累进计数——被判定误报的源不该继续受罚升级
        self.store.reset_recidivism(&src)?;
        let dismissed = self.store.dismiss_pending_proposals_for_ip(&src, &note)?;
        let mut removed = 0usize;
        for r in self.store.list_rules()? {
            let auto = matches!(r.origin.as_str(), "engine" | "ai" | "intel");
            if auto && r.enabled && r.remote_ip == src && self.remove_rule(r.id).is_ok() {
                removed += 1;
            }
        }
        self.bus.publish(SecurityEvent::engine(
            "info",
            format!(
                "误报反馈：{src} 已标记（自动封禁抑制 {}；解封 {removed} 条规则，收弃 {dismissed} 条建议）",
                crate::explain::humanize_secs(self.config().ai.fp_suppress_secs as i64)
            ),
        ));
        Ok((dismissed, removed))
    }

    /// 蜜罐监听器热启停（0.5.12）：即时生效；配置内监听器同时把 enabled 写回
    /// config.toml（重启后保持一致）。模板监听器只在运行时切换——其来源是
    /// 模板目录，重启后按模板状态拉起。
    pub fn toggle_listener(&self, name: &str, run: bool) -> Result<()> {
        let cfg = self.config();
        if !cfg.honeypot.enabled {
            return Err(Error::Config(
                "蜜罐总开关未开启——先启用蜜罐并重启程序，再使用热启停".into(),
            ));
        }
        let in_config = cfg.honeypot.listeners.iter().any(|l| l.name == name);
        if run {
            self.honeypot.start_listener(name).map_err(Error::Config)?;
        } else {
            self.honeypot.stop_listener(name).map_err(Error::Config)?;
        }
        if in_config {
            let mut new_cfg = cfg.clone();
            if let Some(row) = new_cfg
                .honeypot
                .listeners
                .iter_mut()
                .find(|l| l.name == name)
            {
                row.enabled = run;
            }
            new_cfg.save(&self.cfg_path)?;
            *self.cfg.write().expect("配置锁中毒") = new_cfg;
        }
        self.bus.publish(SecurityEvent::engine(
            "info",
            format!(
                "蜜罐 [{name}] 已热{}（即时生效{}）",
                if run { "启动" } else { "停止" },
                if in_config {
                    "，已写入配置"
                } else {
                    "（模板监听器，配置源自模板目录）"
                }
            ),
        ));
        Ok(())
    }

    /// 确认凭证喷洒战役（0.5.11 H310）：credential_spray 类建议的人工确认入口。
    /// 不是封禁——登记为「已确认进入观察」（灰度 TTL 到期后自然淡出 AI 上下文），
    /// 并广播 ProposalApplied 留痕。
    pub fn confirm_campaign(&self, id: i64) -> Result<()> {
        let p = self
            .store
            .get_proposal(id)?
            .ok_or_else(|| Error::Store(format!("建议 #{id} 不存在")))?;
        if p.action != "credential_spray" {
            return Err(Error::Store(
                "只有 credential_spray 类建议使用「确认战役」".into(),
            ));
        }
        if p.status != "pending" {
            return Err(Error::Store(format!(
                "建议 #{id} 状态为 {}，无法确认",
                p.status
            )));
        }
        if !self
            .store
            .set_proposal_status_if(id, "pending", "applied", None)?
        {
            return Err(Error::Store(format!("建议 #{id} 已被处理")));
        }
        self.bus.publish(SecurityEvent::ProposalApplied {
            ts: now_ts(),
            proposal_id: id,
            rule_name: format!("凭证喷洒战役观察: {}", p.remote_ip),
        });
        Ok(())
    }

    /// 清除某来源的误报抑制（0.4.0 B3）：删除后该来源恢复自动封禁资格并留痕。
    pub fn clear_false_positive(&self, value: &str) -> Result<usize> {
        value
            .parse::<IpAddr>()
            .map_err(|e| Error::Config(format!("IP 非法: {e}")))?;
        let removed = self.store.clear_fp_feedback(value)?;
        if removed > 0 {
            self.bus.publish(SecurityEvent::engine(
                "info",
                format!("误报抑制已清除：{value}（恢复自动封禁资格）"),
            ));
        }
        Ok(removed)
    }

    /// 触发一次 AI 分析（异步执行，状态通过事件与 ai_running 标志反馈）。
    /// 返回 false 表示已有分析在运行。
    pub fn trigger_analysis(self: &Arc<Self>) -> bool {
        if self.ai_running.swap(true, Ordering::Relaxed) {
            return false;
        }
        let eng = Arc::clone(self);
        // drop guard 复位：run_analysis 内任一 panic 都不能让 ai_running 永久卡死
        //（否则一次 panic 断绝后续所有手动+定时分析）
        let guard = AiRunningGuard(Arc::clone(self));
        self.rt.spawn(async move {
            let _guard = guard;
            run_analysis(&eng).await;
        });
        true
    }

    /// AI 定时分析（0.4.0 A4 接线）：`[ai].analyze_interval_secs` 此前只有配置没有
    /// 消费者，分析全靠手动触发。本任务每轮读最新配置——enabled / interval /
    /// auto_apply 全部热更；ai_running 标志防重入（手动与定时共用同一闸门）。
    /// 首跑延迟 30s（与情报/暴露面任务的启动先例一致，避开启动窗口）。
    pub fn spawn_ai_task(self: &Arc<Self>) {
        let eng = Arc::clone(self);
        let rt = eng.rt.clone();
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            loop {
                let cfg = eng.config().ai;
                if cfg.enabled {
                    eng.trigger_analysis();
                }
                let interval = cfg.analyze_interval_secs.clamp(30, 86_400);
                tokio::time::sleep(Duration::from_secs(interval)).await;
            }
        });
    }

    /// F760-B 系统自审：按 `[ai].review_interval_secs` 周期（默认 3600s，clamp
    /// 300-86400）把 7 天指标喂给 AI，改进建议写评审工单文件
    /// （<data_dir>/suggestions/YYYY-MM-DD.md）。人在文件里做 [采纳]/[拒绝] 决策——
    /// AI 只提名永不执行。随 [ai].enabled 门控，逐轮重读配置；首跑延迟 10 分钟。
    pub fn spawn_review_task(self: &Arc<Self>) {
        let eng = Arc::clone(self);
        let rt = eng.rt.clone();
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_secs(600)).await;
            loop {
                let cfg = eng.config().ai;
                if cfg.enabled {
                    match crate::review::run_review(&eng).await {
                        Ok((path, fresh)) => eng.bus.publish(SecurityEvent::engine(
                            "info",
                            format!(
                                "系统自审完成：新建议 {} 条，评审工单 {}（评审页可决策）",
                                fresh,
                                path.display()
                            ),
                        )),
                        Err(e) => tracing::info!("系统自审跳过/失败（下轮重试）: {e}"),
                    }
                }
                let interval = cfg.review_interval_secs.clamp(300, 86_400);
                tokio::time::sleep(Duration::from_secs(interval)).await;
            }
        });
    }
    /// 手动触发一轮自审（Web 评审页「立即自审」）；完成时事件流通告。
    pub fn trigger_review(self: &Arc<Self>) -> bool {
        let eng = Arc::clone(self);
        self.rt.spawn(async move {
            match crate::review::run_review(&eng).await {
                Ok((path, fresh)) => eng.bus.publish(SecurityEvent::engine(
                    "info",
                    format!(
                        "系统自审完成：新建议 {} 条，评审工单 {}",
                        fresh,
                        path.display()
                    ),
                )),
                Err(e) => tracing::info!("手动自审失败: {e}"),
            }
        });
        true
    }
    pub fn save_config(&self, new_cfg: AppConfig) -> Result<()> {
        let old = self.config();
        // 热更/重启分界（A4/A5 契约，定义见 AppConfig::restart_required）
        let req = AppConfig::restart_required(&old, &new_cfg);
        new_cfg.save(&self.cfg_path)?;
        *self.cfg.write().expect("配置锁中毒") = new_cfg;
        let msg = if req.is_empty() {
            "配置已保存（改动全部热更生效，无需重启）".to_string()
        } else {
            format!("配置已保存；以下需重启生效：{}", req.join("、"))
        };
        self.bus.publish(SecurityEvent::engine("info", msg));
        Ok(())
    }

    /// config.toml 原文（Web 控制台配置编辑器，F760）。
    pub fn config_raw(&self) -> Result<String> {
        std::fs::read_to_string(&self.cfg_path)
            .map_err(|e| Error::Config(format!("读取 {} 失败: {e}", self.cfg_path.display())))
    }

    /// 原文应用配置：先解析校验（非法 TOML 不落盘、不动运行态），再落盘 + 热更。
    /// 写盘走 toml_edit 保留原文注释与排版（F790：配置文件自带字段说明，编辑不丢），
    /// 运行态推进与 save_config 相同。返回需重启生效的项名列表（空 = 全部热更）。
    pub fn apply_config_raw(&self, raw: &str) -> Result<Vec<String>> {
        let cfg: AppConfig =
            toml::from_str(raw).map_err(|e| Error::Config(format!("TOML 解析失败: {e}")))?;
        cfg.validate()?;
        let doc: toml_edit::DocumentMut = raw
            .parse()
            .map_err(|e| Error::Config(format!("TOML 解析失败: {e}")))?;
        let req = AppConfig::restart_required(&self.config(), &cfg);
        std::fs::write(&self.cfg_path, doc.to_string())
            .map_err(|e| Error::Config(format!("写入配置失败: {e}")))?;
        *self.cfg.write().expect("配置锁中毒") = cfg;
        let msg = if req.is_empty() {
            "配置已保存（改动全部热更生效，无需重启）".to_string()
        } else {
            format!("配置已保存；以下需重启生效：{}", req.join("、"))
        };
        self.bus.publish(SecurityEvent::engine("info", msg));
        Ok(req.into_iter().map(String::from).collect())
    }
}

/// 封禁落地：防火墙 + 记账 + 事件广播。依赖收窄成 trait/引用，便于集成测试
/// （检测→封禁链路在单机上无法从真实流量触发，见 engine 单测）。
pub(crate) fn apply_block(
    fw: &dyn Firewall,
    store: &Store,
    bus: &EventBus,
    spec: &BlockSpec,
    origin: &str,
    expires_ts: Option<i64>,
) -> Result<RuleRow> {
    if spec.remote_ip.is_none() && spec.local_port.is_none() {
        return Err(Error::Firewall("必须指定来源 IP 或目标端口之一".into()));
    }
    let name = new_rule_name();
    fw.add_block(&name, spec)?;
    let row = store.insert_rule(
        &name,
        spec.direction.as_str(),
        spec.protocol.as_str(),
        &spec.remote_ip.map(|i| i.to_string()).unwrap_or_default(),
        spec.local_port,
        origin,
        &spec.note,
        &spec.tag,
        expires_ts,
    )?;
    bus.publish(SecurityEvent::FirewallRuleAdded {
        ts: now_ts(),
        name,
        detail: spec.describe(),
        origin: origin.into(),
    });
    Ok(row)
}

/// 快路径判定的落地依赖（防火墙/记账/事件总线，测试可注入假后端）。
pub(crate) struct DetectionSink<'a> {
    pub fw: &'a dyn Firewall,
    pub store: &'a Store,
    pub bus: &'a EventBus,
    /// 误报抑制期（秒，0.4.0 B3 可配置）——快路径自动封禁跳过抑制期来源
    pub fp_suppress_secs: i64,
}

/// 本产品自身 API 攻击面清单（<self_endpoints> 段静态部分）。
/// 与 api.rs 的路由保持同步——加端点时这里也要加（AI 自检的输入完整性依赖它）。
const SELF_API_ENDPOINTS: &[&str] = &[
    "GET /api/status — 状态总览",
    "GET /api/events — 事件查询",
    "GET/POST /api/rules；DELETE /api/rules/{id} — 防火墙规则管理",
    "POST /api/rules/{id}/promote — 灰度规则转正",
    "GET /api/proposals；POST /api/proposals/{id}/apply|dismiss — AI 建议",
    "POST /api/feedback — 误报反馈",
    "DELETE /api/feedback/{ip} — 清除误报抑制",
    "GET /api/stats、GET/POST /api/exposure[*/scan] — 统计与暴露面",
    "GET /api/intel、POST /api/intel/refresh — 威胁情报",
    "GET/POST /api/config — 配置读写",
    "GET/POST/DELETE /api/ai/key — AI Key 管理",
    "GET /api/ai/runs、POST /api/ai/analyze — AI 分析",
    "POST /api/honeypot/listeners/{name}/start|stop — 蜜罐监听器热启停（0.5.12）",
    "GET /api/fed/panel — 组织面板数据（0.6 F500，只读）",
    "POST /api/fed/members/{node}/quarantine|lift — 软隔离与解除（0.6 F500，与 CLI 同通路）",
    "POST /api/fed/members/{node}/revoke — 吊销驱离成员（0.7，两步确认）",
    "POST /api/fed/join/request|approve|import — 入伙向导三件套（0.7 F740）",
    "GET/PUT /api/config/raw — 配置原文读写（F790 Web 控制台，服务端校验落盘）",
    "POST /api/service/restart — 服务自重启（F790 v1.1，Linux systemd）",
    "POST /api/xdp/clear — XDP 快速层清空（0.5.1 G3）",
    "POST /api/proposals/{id}/confirm — 观察类建议确认战役（0.5.11 H310）",
];

/// 本产品自身攻击面快照（<self_endpoints> 段动态部分：协同开关等运行事实）。
fn self_surface_json(eng: &EngineHandle) -> String {
    let cfg = eng.config();
    serde_json::json!({
        "api": {
            "bind": "127.0.0.1（仅本机回环）",
            "auth": "Bearer token（凭据管理器/数据目录文件，不落 config）",
            "endpoints": SELF_API_ENDPOINTS,
        },
        "fed": {
            "enabled": cfg.fed.enabled,
            "role": cfg.fed.role,
            "auth": "mTLS：独立监听面，客户端证书须链到组织 CA（fed init-ca / issue-cert 签发），node↔证书指纹绑定",
        },
        "honeypot": "TCP 蜜罐端口有意对攻击者暴露（诱捕面，非攻击面）",
    })
    .to_string()
}

/// Detection 事件的可选 L7 字段（0.5.0 E6/E5）：full 捕获流前缀可解析时出现，
/// 由 [detect.l7] 开关门控。空字段不进事件。
#[derive(Default)]
struct L7Evidence {
    hint: Option<aisafeguard_l7::HttpHint>,
    ja3: Option<String>,
    ja4: Option<String>,
}

/// 快路径判定统一出口：广播 Detection；auto 时自动封禁（TTL + 内网保护 + 审计）。
/// 频次引擎（蜜罐源）与采样捕获（真实流量源）都走这里，行为一致。
/// F805 累进阶梯（评审 #43 人工修正版 2026-10-22）：第 N 次自动封禁的 TTL。
/// 1h→24h→7d→31d→6 个月→1 年；≥6 全取 1 年（第 6 档到达时另有告警）。
pub(crate) fn escalation_ttl(count: i64) -> i64 {
    match count {
        1 => 3600,
        2 => 86_400,
        3 => 7 * 86_400,
        4 => 31 * 86_400,
        5 => 180 * 86_400,
        _ => 365 * 86_400,
    }
}

/// 操作员豁免判定：精确 IP 匹配，解析失败的条目忽略。
/// 快路径检测、规则引擎与情报自动封禁共用这同一份 `[detect].exempt_ips`。
fn is_exempt_ip(exempt_ips: &[String], ip: IpAddr) -> bool {
    exempt_ips
        .iter()
        .any(|s| s.trim().parse::<IpAddr>().map(|v| v == ip).unwrap_or(false))
}

/// F6 解耦：是否自动封禁由调用方决定——内置检测器看 [detect].auto_block，
/// 规则命中看 [detect.rules].auto_block（默认 false 只告警）。
/// 统一闸门（审计 run-1 A：与 AI 路径同源）：内网保护 → 测绘网段白名单
/// （F760）→ [detect].exempt_ips 操作员豁免 → 误报抑制 → 同源去重。
// 参数并列了判定/处置/L7 三组语义字段，逐位传参比拆结构体更直白
#[allow(clippy::too_many_arguments)]
fn handle_detection(
    sink: &DetectionSink<'_>,
    kind: &str,
    ip: IpAddr,
    evidence: &str,
    rule_id: Option<&str>,
    dcfg: &DetectConfig,
    auto_block: bool,
    severity: &str,
    l7: L7Evidence,
) {
    let src = ip.to_string();
    sink.bus.publish(SecurityEvent::Detection {
        ts: now_ts(),
        kind: kind.to_string(),
        src_ip: src.clone(),
        confidence: "high".into(),
        severity: severity.to_string(),
        evidence: evidence.to_string(),
        rule_id: rule_id.map(str::to_string),
        http_hint: l7.hint,
        tls_fingerprint: l7.ja3,
        tls_ja4: l7.ja4,
    });
    if !auto_block {
        return;
    }
    // 内网保护对自动封禁全局生效
    if aisafeguard_core::is_protected_ip(ip) {
        sink.bus.publish(SecurityEvent::engine(
            "info",
            format!("内网保护：跳过对 {src} 的自动封禁（{kind}）"),
        ));
        return;
    }
    // 测绘网段白名单（审计 run-1 A，对齐 AI 路径 F760）：已知扫描测绘源不自动封
    if aisafeguard_core::scanner_nets::is_known_scanner(ip) {
        sink.bus.publish(SecurityEvent::engine(
            "info",
            format!("测绘网段白名单：跳过对 {src} 的自动封禁（{kind}）"),
        ));
        return;
    }
    // 操作员豁免名单（审计 run-1 A）：网关/DNS/管理机等封禁会伤及自身的目标
    if is_exempt_ip(&dcfg.exempt_ips, ip) {
        sink.bus.publish(SecurityEvent::engine(
            "info",
            format!("豁免名单：跳过对 {src} 的自动封禁（{kind}）"),
        ));
        return;
    }
    // 误报反馈：用户已判定该来源为正常业务，自动封禁跳过（人工封禁不受影响）
    if sink
        .store
        .active_fp(&src, now_ts(), sink.fp_suppress_secs, None)
        .unwrap_or(false)
    {
        sink.bus.publish(SecurityEvent::engine(
            "info",
            format!("误报反馈抑制：跳过对 {src} 的自动封禁（{kind}）"),
        ));
        return;
    }
    // F805 累进阶梯（评审 #43 人工修正版）：按源**历史已生效封禁**次数选 TTL，
    // 阶梯值不低于 [detect].ttl_secs（运营者意图保留）；第 6 级（1 年）到达时
    // 发告警请人工复核。审查修正：peek 选档 → 封禁成功才 bump——去重路径
    //（已有活跃封禁的重复 detection）与封禁失败重试都不得虚增阶梯。
    // 误报反馈清零计数（mark_false_positive）。
    let prior = sink.store.peek_ban_count(&src).unwrap_or(0);
    let ban_count = prior + 1;
    let ttl = escalation_ttl(ban_count).max(dcfg.ttl_secs);
    let spec = BlockSpec {
        direction: Direction::In,
        protocol: Protocol::Any,
        remote_ip: Some(ip),
        local_port: None,
        note: format!("检测器自动封禁（TTL {ttl}s，第 {ban_count} 犯）: {evidence}"),
        tag: "检测器".into(),
    };
    // 同源去重（审计 run-1 A）：已有未到期同类封禁就不再叠加重复规则
    if sink
        .store
        .active_rule_exists(&src, None, now_ts())
        .unwrap_or(true)
    {
        return;
    }
    match apply_block(
        sink.fw,
        sink.store,
        sink.bus,
        &spec,
        "engine",
        Some(now_ts() + ttl),
    ) {
        Ok(row) => {
            let until = row
                .expires_ts
                .and_then(|t| {
                    chrono::DateTime::from_timestamp(t, 0).map(|d| {
                        d.with_timezone(&chrono::Local)
                            .format("%H:%M:%S")
                            .to_string()
                    })
                })
                .unwrap_or_default();
            // via=xdp（0.5.1 G3）：命中规则的封禁已镜像内核快速丢弃路径时留痕，
            // 避免与 nftables 双执行的可观测性混淆
            let via_xdp = sink.fw.backend() == "nftables+xdp"
                && aisafeguard_xdp::composite::mirrorable(&spec).is_some();
            let via = if via_xdp { "；via=xdp" } else { "" };
            sink.bus.publish(SecurityEvent::engine(
                "info",
                format!("已自动封禁 {src} 至 {until}（规则 {}）{via}", row.name),
            ));
            // F805：封禁生效才计数（失败/去重路径不虚增阶梯）；第 6 档告警
            let _ = sink.store.bump_ban_count(&src, now_ts());
            if ban_count >= 6 {
                sink.bus.publish(SecurityEvent::engine(
                    "warn",
                    format!(
                        "累进封禁已达最高档（1 年）：{src}（第 {ban_count} 犯，{kind}）——长期封禁是重决策，请人工复核"
                    ),
                ));
            }
        }
        Err(e) => {
            sink.bus.publish(SecurityEvent::engine(
                "error",
                format!("自动封禁 {src} 失败: {e}",),
            ));
        }
    }
}

/// F310 ioc-hit 标签：stix 导入的 IOC 命中本地事件流时打标（只告警，不改任何
/// 检测/处置行为——自动封禁门控另有 confidence/kind 双保险排除 stix 源）。
/// 缓存 60 秒：CLI 导入的清单最迟一个缓存周期对运行中引擎生效。
pub fn tag_ioc_hit(
    store: &Store,
    cache: &mut (i64, std::collections::HashSet<String>),
    ev: &mut SecurityEvent,
) {
    let (ip, text) = match ev {
        SecurityEvent::HoneypotHit {
            remote_ip, summary, ..
        } => (remote_ip.clone(), summary),
        SecurityEvent::Detection {
            src_ip, evidence, ..
        } => (src_ip.clone(), evidence),
        _ => return,
    };
    if ip.is_empty() {
        return;
    }
    let now = now_ts();
    if now - cache.0 > 60 {
        cache.0 = now;
        cache.1.clear();
        cache.1.extend(
            store
                .active_intel(now)
                .unwrap_or_default()
                .into_iter()
                .filter(|r| r.source.starts_with("stix:"))
                .map(|r| r.value),
        );
    }
    if cache.1.contains(&ip) && !text.contains("ioc-hit") {
        text.push_str(" [ioc-hit]");
    }
}

/// P0-2 证据空窗可观测：证据类总线消费者（persist/detect/creds）lag 时累加
/// 共享计数、error 级留痕，并向总线发一条 engine error 事件——持久化消费者
/// 会将其入库，空窗本身进哈希链留痕。publish 同步非阻塞（broadcast send），
/// 无重入风险。注意：console 实时直播流是纯展示，lag 即 continue，不在此口径。
pub fn handle_bus_lag(eng: &EngineHandle, consumer: &str, missed: u64) {
    eng.bus_lag_total.fetch_add(missed, Ordering::Relaxed);
    tracing::error!("事件总线 lag：{consumer} 丢弃 {missed} 条（证据空窗）");
    eng.bus.publish(SecurityEvent::engine(
        "error",
        format!("事件总线 lag：{consumer} 丢弃 {missed} 条（证据空窗）"),
    ));
}

/// 快路径：消费蜜罐命中事件，产出 Detection 判定；
/// auto_block 开启时自动封禁（TTL + 内网保护），全程留痕。
/// 0.5.0 F4：规则子集引擎在蜜罐 payload 全窗上匹配（enabled 时）。
pub fn spawn_detect_task(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        let mut rx = eng.bus.subscribe();
        loop {
            match rx.recv().await {
                Ok(SecurityEvent::HoneypotHit {
                    remote_ip,
                    listener,
                    port,
                    remote_port,
                    payload,
                    ..
                }) => {
                    let Ok(ip) = remote_ip.parse::<IpAddr>() else {
                        continue;
                    };
                    let cfg = eng.config().detect;
                    for d in eng.detect.observe(now_ts(), ip, &listener, port, &cfg) {
                        handle_detection(
                            &DetectionSink {
                                fw: &*eng.firewall,
                                store: &eng.store,
                                bus: &eng.bus,
                                fp_suppress_secs: eng.config().ai.fp_suppress_secs as i64,
                            },
                            d.kind,
                            ip,
                            &d.evidence,
                            None,
                            &cfg,
                            cfg.auto_block,
                            "medium",
                            L7Evidence::default(),
                        );
                    }
                    // 规则子集匹配：payload 即窗口（蜜罐会话完整载荷），方向恒 client→server
                    let rcfg = &cfg.rules;
                    if rcfg.enabled && !payload.is_empty() {
                        let is_home = |ip: IpAddr| aisafeguard_core::is_protected_ip(ip);
                        let session = aisafeguard_rules::matcher::Session {
                            client_ip: ip,
                            client_port: remote_port,
                            // 蜜罐事件未带本机 IP；any/$HOME_NET 头即命中（本机侧恒 home）
                            server_ip: IpAddr::from([0, 0, 0, 0]),
                            server_port: port,
                            to_server: true,
                            proto: aisafeguard_rules::ir::Proto::Tcp,
                            is_home: &is_home,
                        };
                        for hit in
                            scan_rules(&eng.rules, rcfg, payload.as_bytes(), &session, ip, None)
                        {
                            let evidence = format!(
                                "{msg}（规则 {rid}；{c}:{cp} → 蜜罐[{l}]:{p}）",
                                msg = hit.msg,
                                rid = hit.rule_id,
                                c = remote_ip,
                                cp = remote_port,
                                l = listener,
                                p = port,
                            );
                            eng.rules.add_hit();
                            handle_detection(
                                &DetectionSink {
                                    fw: &*eng.firewall,
                                    store: &eng.store,
                                    bus: &eng.bus,
                                    fp_suppress_secs: eng.config().ai.fp_suppress_secs as i64,
                                },
                                "signature",
                                ip,
                                &evidence,
                                Some(&hit.rule_id),
                                &cfg,
                                rcfg.auto_block,
                                hit.severity,
                                L7Evidence::default(),
                            );
                        }
                    }
                }
                // F802 凭据喷洒聚合：CredentialObserved 进频次引擎（同
                // (源, 用户名) 5 次/10 分钟 → cred_spray detection）。正式
                // 凭证记录仍哈希-only，这里只消费计数信号
                Ok(SecurityEvent::CredentialObserved {
                    ts,
                    remote_ip,
                    username,
                    ..
                }) => {
                    let Ok(ip) = remote_ip.parse::<IpAddr>() else {
                        continue;
                    };
                    let cfg = eng.config().detect;
                    for d in eng.detect.observe_credential(ts, ip, &username) {
                        handle_detection(
                            &DetectionSink {
                                fw: &*eng.firewall,
                                store: &eng.store,
                                bus: &eng.bus,
                                fp_suppress_secs: eng.config().ai.fp_suppress_secs as i64,
                            },
                            d.kind,
                            ip,
                            &d.evidence,
                            None,
                            &cfg,
                            cfg.auto_block,
                            "high",
                            L7Evidence::default(),
                        );
                    }
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    handle_bus_lag(&eng, "detect", n);
                }
                Err(_) => break,
            }
        }
    });
}

/// 规则子集扫描（0.5.0 F4）：在窗口上执行当前生效规则集，应用 threshold 与
/// 采样路径的流级去重，返回放行的命中。只读规则集 + 判定——不碰防火墙（F6：
/// 是否自动封禁由调用方按 [detect.rules].auto_block 决定）。
fn scan_rules(
    rules: &RulesState,
    rcfg: &aisafeguard_core::config::RulesConfig,
    window: &[u8],
    session: &aisafeguard_rules::matcher::Session<'_>,
    threshold_src: IpAddr,
    flow_dedup_key: Option<&str>,
) -> Vec<aisafeguard_rules::matcher::RuleHit> {
    if !rcfg.enabled {
        return Vec::new();
    }
    let Some(ruleset) = rules.current() else {
        return Vec::new();
    };
    let now = now_ts();
    let mut out = Vec::new();
    for rule in &ruleset.rules {
        if !aisafeguard_rules::matcher::rule_matches(rule, window, session) {
            continue;
        }
        if let Some(t) = &rule.threshold {
            let key = if t.by_src {
                format!("{}:{threshold_src}", rule.sid)
            } else {
                rule.sid.to_string()
            };
            let mut tt = rules.threshold.lock().expect("threshold 锁中毒");
            if !tt.allow(t, &key, now) {
                continue;
            }
        }
        if let Some(dk) = flow_dedup_key {
            // 同 (sid, 流) 10 分钟内只报一次：流前缀持续在窗口里，不有意重复刷事件
            let key = format!("{}:{dk}", rule.sid);
            let fired = now
                - rules
                    .fired_flows
                    .lock()
                    .expect("流去重锁中毒")
                    .get(&key)
                    .copied()
                    .unwrap_or(0);
            if fired < 600 {
                continue;
            }
            let mut map = rules.fired_flows.lock().expect("流去重锁中毒");
            if map.len() > 65536 {
                map.clear();
            }
            map.insert(key, now);
        }
        out.push(aisafeguard_rules::matcher::to_hit(rule));
    }
    out
}

/// 凭证采集与本地喷洒检测（0.5.10 H200）：订阅 CredentialObserved 事件 →
/// 落独立凭证库（<data_dir>/honeypot/credentials.db，文件 0600，只有哈希）→
/// 两路判定都走 handle_detection 统一入口（内网保护 / 误报抑制 / auto_block
/// 约束全部继承，AI 不可用不受影响）：
/// 1. credential_spray：蜜罐收到的用户名与本机账号同名（快照比对，高严重度）；
/// 2. credential_reuse：同一来源跨协议提交同一口令（按哈希聚合，中严重度告警）。
///
/// 节流：同 (来源, 判定键) 24h 只发一次，防撞库脚本高频刷屏。
pub fn spawn_credential_task(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        let cred_store = Arc::clone(&eng.credentials);
        // 本地账号快照：启动立即枚举一次，之后按 [honeypot.credentials].
        // snapshot_interval_secs 周期刷新（0 = 仅启动一次）；只取用户名集合
        {
            let eng = Arc::clone(&eng);
            let accounts = Arc::clone(&eng.local_accounts);
            let rt = eng.rt.clone();
            rt.spawn(async move {
                loop {
                    match aisafeguard_core::accounts::local_usernames() {
                        Ok(names) => {
                            *accounts.write().expect("账号快照锁") = names.into_iter().collect();
                        }
                        Err(e) => eng.bus.publish(SecurityEvent::engine(
                            "warn",
                            format!("本地账号快照枚举失败（喷洒比对暂停）: {e}"),
                        )),
                    }
                    let interval = eng.config().honeypot.credentials.snapshot_interval_secs;
                    if interval == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(interval.max(60))).await;
                }
            });
        }
        let mut rx = eng.bus.subscribe();
        let mut spray_fired: HashMap<(String, String), i64> = HashMap::new();
        let mut reuse_fired: HashMap<(String, String), i64> = HashMap::new();
        loop {
            match rx.recv().await {
                Ok(SecurityEvent::CredentialObserved {
                    ts,
                    listener,
                    kind,
                    port,
                    remote_ip,
                    remote_port,
                    username,
                    pass_hash,
                }) => {
                    if !eng.config().honeypot.credentials.enabled {
                        continue;
                    }
                    // 此处只有哈希后的形态；明文在蜜罐会话内已被丢弃
                    let hash = pass_hash.unwrap_or_default();
                    let record = aisafeguard_store::CredentialRecord {
                        ts,
                        remote_ip: &remote_ip,
                        remote_port,
                        listener: &listener,
                        protocol: &kind,
                        username: &username,
                        pass_hash: &hash,
                    };
                    if let Err(e) = cred_store.insert(record) {
                        eng.bus
                            .publish(SecurityEvent::engine("error", format!("凭证入库失败: {e}")));
                        continue;
                    }
                    let Ok(ip) = remote_ip.parse::<IpAddr>() else {
                        continue;
                    };
                    let now = now_ts();
                    let dcfg = eng.config().detect;
                    let is_local = eng
                        .local_accounts
                        .read()
                        .expect("账号快照锁")
                        .contains(&username.to_lowercase());
                    // 1) 用户名命中本机账号 → credential_spray（直推快路径）
                    if is_local && fire_once(&mut spray_fired, (&remote_ip, &username), now) {
                        handle_detection(
                            &DetectionSink {
                                fw: &*eng.firewall,
                                store: &eng.store,
                                bus: &eng.bus,
                                fp_suppress_secs: eng.config().ai.fp_suppress_secs as i64,
                            },
                            "credential_spray",
                            ip,
                            &format!(
                                "蜜罐收到与本地账号同名的登录尝试: 用户 {username} ({kind} :{port})"
                            ),
                            None,
                            &dcfg,
                            dcfg.auto_block,
                            "high",
                            L7Evidence::default(),
                        );
                    }
                    // 2) 跨协议同口令 → credential_reuse（聚合告警，不直接处置）
                    if !hash.is_empty() && fire_once(&mut reuse_fired, (&remote_ip, &hash), now) {
                        let protocols = cred_store
                            .hash_protocol_count(&remote_ip, &hash, now - 86_400)
                            .unwrap_or(0);
                        if protocols >= 2 {
                            handle_detection(
                                &DetectionSink {
                                    fw: &*eng.firewall,
                                    store: &eng.store,
                                    bus: &eng.bus,
                                    fp_suppress_secs: eng.config().ai.fp_suppress_secs as i64,
                                },
                                "credential_reuse",
                                ip,
                                &format!(
                                    "同一来源跨 {protocols} 种协议提交相同口令（撞库/喷洒特征）"
                                ),
                                None,
                                &dcfg,
                                false,
                                "medium",
                                L7Evidence::default(),
                            );
                        }
                    }
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    handle_bus_lag(&eng, "creds", n);
                }
                Err(_) => break,
            }
        }
    });
}

/// 同一判定键 24h 只触发一次；键集合超限先清过期项再放行新键。
fn fire_once(fired: &mut HashMap<(String, String), i64>, key: (&str, &str), now: i64) -> bool {
    let k = (key.0.to_string(), key.1.to_string());
    if fired.get(&k).is_some_and(|t| now - *t < 86_400) {
        return false;
    }
    if fired.len() > 10_000 {
        fired.retain(|_, t| now - *t < 86_400);
    }
    fired.insert(k, now);
    true
}

/// 规则包装载任务（0.5.0 F5）：启动即加载；之后每 5 秒检查规则包文件签名
/// （mtime + 长度），变化即整包重载、原子替换；加载失败保持旧包生效并留事件。
/// 关闭（enabled=false 或 path 清空）即卸载当前规则集——无残留强制路径。
pub fn spawn_rules_task(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        let mut last_sig: Option<(std::time::SystemTime, u64)> = None;
        loop {
            let cfg = eng.config().detect.rules;
            if cfg.enabled && !cfg.path.is_empty() {
                let sig = std::fs::metadata(&cfg.path)
                    .ok()
                    .and_then(|m| m.modified().ok().zip(Some(m.len())));
                if sig != last_sig {
                    match aisafeguard_rules::loader::load_package_file(
                        std::path::Path::new(&cfg.path),
                        cfg.max_rules,
                    ) {
                        Ok(rs) => {
                            let note = format!(
                                "已加载 {} 条规则（sha256 前 8 位 {}）",
                                rs.rule_count,
                                &rs.sha256[..8.min(rs.sha256.len())]
                            );
                            eng.rules.set_current(Some(Arc::new(rs)), &cfg.path, &note);
                            eng.bus.publish(SecurityEvent::engine(
                                "info",
                                format!("规则包加载成功：{note}"),
                            ));
                        }
                        Err(e) => {
                            // 整包拒绝：新包不生效，旧包（若有）保持——不动 current，
                            // 避免一次坏文件让检测引擎当场全盲（与注释承诺一致）
                            eng.bus.publish(SecurityEvent::engine(
                                "error",
                                format!("规则包加载失败（整包拒绝，不半生效，保留旧包）: {e}"),
                            ));
                        }
                    }
                    last_sig = sig;
                }
            } else if last_sig.is_some() || eng.rules.current().is_some() {
                eng.rules
                    .set_current(None, "", "规则引擎未启用或未配置规则包路径");
                eng.bus.publish(SecurityEvent::engine(
                    "info",
                    "规则引擎已停用，卸载当前规则集",
                ));
                last_sig = None;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

/// 采样捕获任务（检测平台 MVP）：专用线程跑「平台捕获（Windows=WinDivert /
/// Linux=AF_PACKET）分发 → 解析 → 流表/检测器」，判定走 handle_detection
/// 与蜜罐快路径同一出口。
/// 捕获不可用（缺驱动/无提权/被杀软拦截）只降级不退出：状态写进 CaptureState + 事件留痕。
pub fn spawn_capture_task(eng: &Arc<EngineHandle>) {
    let cfg = eng.config().detect.capture;
    if !cfg.enabled {
        eng.bus.publish(SecurityEvent::engine(
            "info",
            "流量采样未启用（[detect.capture].enabled）",
        ));
        return;
    }
    if !cfg.valid_mode() {
        eng.bus.publish(SecurityEvent::engine(
            "error",
            format!("流量采样模式非法：{}（可用 control | full）", cfg.mode),
        ));
        return;
    }
    // 驱动完整性校验（0.4.0 A3，仅 Windows）：配置了期望哈希且驱动文件存在时启用——
    // 供应链防护，只认官方渠道获取的驱动；哈希不符降级并留事件，绝不静默继续。
    #[cfg(windows)]
    if !cfg.driver_sha256.is_empty()
        && let Some(sys_path) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("WinDivert64.sys")))
        && sys_path.exists()
    {
        use sha2::Digest as _;
        let checked = std::fs::read(&sys_path).map(|bytes| {
            let digest = sha2::Sha256::digest(&bytes);
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        });
        match checked {
            Ok(hex) if hex.eq_ignore_ascii_case(cfg.driver_sha256.trim()) => {}
            Ok(hex) => {
                let msg = "WinDivert64.sys SHA-256 与配置不符（driver_sha256），捕获已降级；请从官方渠道重新获取驱动";
                tracing::error!("驱动校验失败: 期望 {} 实际 {hex}", cfg.driver_sha256.trim());
                eng.capture.set_error(msg);
                eng.bus.publish(SecurityEvent::engine(
                    "error",
                    format!("流量采样不可用：{msg}"),
                ));
                return;
            }
            Err(e) => {
                eng.capture
                    .set_error("WinDivert64.sys 读取失败，捕获已降级");
                eng.bus.publish(SecurityEvent::engine(
                    "error",
                    format!("流量采样不可用：驱动读取失败: {e}"),
                ));
                return;
            }
        }
    }
    let eng = Arc::clone(eng);
    let eng_thread = Arc::clone(&eng);
    let spawn = std::thread::Builder::new()
        .name("capture-pipeline".into())
        .spawn(move || {
            let eng = eng_thread;
            let rx = match aisafeguard_detect::capture::spawn(&cfg.mode) {
                Ok(rx) => rx,
                Err(e) => {
                    eng.capture.set_error(&e);
                    eng.bus.publish(SecurityEvent::engine(
                        "error",
                        format!("流量采样不可用：{e}"),
                    ));
                    return;
                }
            };
            eng.capture.set_active(&cfg.mode);
            eng.bus.publish(SecurityEvent::engine(
                "info",
                format!(
                    "流量采样已启动（{} / {} 模式）",
                    aisafeguard_detect::capture::backend_name(),
                    cfg.mode
                ),
            ));

            let mut pipeline = aisafeguard_detect::inspect::CapturePipeline::new(&cfg);
            let mut last_sweep = now_ts();
            loop {
                use std::sync::mpsc::RecvTimeoutError;
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(frame) => {
                        let cap_cfg = eng.config().detect.capture;
                        for d in pipeline.on_frame(frame.ts, &frame.data, &cap_cfg) {
                            let mut evidence = d.evidence.clone();
                            if cap_cfg.mode == "full" {
                                let snippet = pipeline.payload_snippet(&d.key);
                                // 轻量 L7 标签（0.4.0 B2）：full 模式流前缀可识别时进证据
                                let l7 = aisafeguard_l7::tags_suffix(&aisafeguard_l7::http_tags(
                                    &snippet,
                                ));
                                evidence.push_str(&l7);
                                if !snippet.is_empty() {
                                    evidence.push_str(&format!("；载荷摘要: {snippet}"));
                                }
                            }
                            let dcfg = eng.config().detect;
                            // E6/E5 + H5：full 模式且 [detect.l7].enabled 时才解析
                            // HTTP 提示与 JA3/JA4（默认关——深检默认 off，热更即时生效）
                            let l7ev = if cap_cfg.mode == "full" && dcfg.l7.enabled {
                                match pipeline.stream_bytes(&d.key) {
                                    Some(stream) => {
                                        let hint = std::str::from_utf8(&stream)
                                            .ok()
                                            .and_then(aisafeguard_l7::parse_http_hint);
                                        let ja3 = if dcfg.l7.ja3 {
                                            aisafeguard_l7::parse_ja3(&stream).map(|j| j.md5)
                                        } else {
                                            None
                                        };
                                        let ja4 = if dcfg.l7.ja4 {
                                            aisafeguard_l7::parse_ja4(&stream)
                                        } else {
                                            None
                                        };
                                        L7Evidence { hint, ja3, ja4 }
                                    }
                                    None => L7Evidence::default(),
                                }
                            } else {
                                L7Evidence::default()
                            };
                            // F808：SCTP UAF 利用特征定级 high（内核 UAF 类，优先于一般扫描）
                            let sev = if d.kind == "sctp_uaf" {
                                "high"
                            } else {
                                "medium"
                            };
                            handle_detection(
                                &DetectionSink {
                                    fw: &*eng.firewall,
                                    store: &eng.store,
                                    bus: &eng.bus,
                                    fp_suppress_secs: eng.config().ai.fp_suppress_secs as i64,
                                },
                                d.kind,
                                d.src,
                                &evidence,
                                Some(d.rule_id),
                                &dcfg,
                                // 审计 run-1 A：采集≠执法——抓包溯源的自动封禁
                                // 还需 [detect.capture].enforce 显式开启
                                dcfg.auto_block && dcfg.capture.enforce,
                                sev,
                                l7ev,
                            );
                        }
                        // 规则子集匹配（0.5.0 F4）：full 模式下有新载荷产出的流 →
                        // 重组流前缀整窗扫描；方向按纯 SYN 观测判定，未知时按
                        // client→server（攻击载荷的常态方向）
                        let rcfg = eng.config().detect.rules;
                        if rcfg.enabled && cap_cfg.mode == "full" {
                            for fkey in pipeline.take_dirty() {
                                let Some(stream) = pipeline.stream_bytes(&fkey) else {
                                    continue;
                                };
                                if stream.is_empty() {
                                    continue;
                                }
                                let to_server = pipeline.observed_syn(&fkey);
                                let (c_ip, c_port, s_ip, s_port) = if to_server {
                                    (fkey.src, fkey.src_port, fkey.dst, fkey.dst_port)
                                } else {
                                    (fkey.dst, fkey.dst_port, fkey.src, fkey.src_port)
                                };
                                let is_home = |ip: IpAddr| aisafeguard_core::is_protected_ip(ip);
                                let session = aisafeguard_rules::matcher::Session {
                                    client_ip: c_ip,
                                    client_port: c_port,
                                    server_ip: s_ip,
                                    server_port: s_port,
                                    to_server,
                                    proto: aisafeguard_rules::ir::Proto::Tcp,
                                    is_home: &is_home,
                                };
                                let dk = format!(
                                    "{}:{}->{}:{}",
                                    fkey.src, fkey.src_port, fkey.dst, fkey.dst_port
                                );
                                for hit in scan_rules(
                                    &eng.rules,
                                    &rcfg,
                                    &stream,
                                    &session,
                                    c_ip,
                                    Some(&dk),
                                ) {
                                    let evidence = format!(
                                        "{msg}（规则 {rid}；{c}:{cp} → {s}:{sp}）",
                                        msg = hit.msg,
                                        rid = hit.rule_id,
                                        c = c_ip,
                                        cp = c_port,
                                        s = s_ip,
                                        sp = s_port,
                                    );
                                    eng.rules.add_hit();
                                    handle_detection(
                                        &DetectionSink {
                                            fw: &*eng.firewall,
                                            store: &eng.store,
                                            bus: &eng.bus,
                                            fp_suppress_secs: eng.config().ai.fp_suppress_secs
                                                as i64,
                                        },
                                        "signature",
                                        c_ip,
                                        &evidence,
                                        Some(&hit.rule_id),
                                        &eng.config().detect,
                                        // 审计 run-1 A：规则命中的来源 IP 同为抓包
                                        // 溯源（可伪造），执法同样需 capture.enforce
                                        rcfg.auto_block && cap_cfg.enforce,
                                        hit.severity,
                                        L7Evidence::default(),
                                    );
                                }
                            }
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        let now = now_ts();
                        if now - last_sweep >= 10 {
                            pipeline.sweep(now, &eng.config().detect.capture);
                            last_sweep = now;
                            // 流统计快照随 sweep 刷新（AI 提示词输入，元数据与计数）
                            let (flow_count, top) = pipeline.flow_snapshot(5);
                            eng.capture.set_flows(FlowSnapshot {
                                flow_count,
                                top_syn: top
                                    .into_iter()
                                    .map(|(ip, syn_count)| SynSource {
                                        ip: ip.to_string(),
                                        syn_count,
                                    })
                                    .collect(),
                            });
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        eng.capture
                            .set_error("捕获线程已退出（驱动停止或句柄关闭）");
                        eng.bus.publish(SecurityEvent::engine(
                            "error",
                            "流量采样已停止：捕获线程退出",
                        ));
                        break;
                    }
                }
            }
        });
    if let Err(e) = spawn {
        eng.capture.set_error(&format!("启动捕获线程失败: {e}"));
        eng.bus.publish(SecurityEvent::engine(
            "error",
            format!("流量采样不可用：启动捕获线程失败: {e}"),
        ));
    }
}

/// 两条规则是否落在同一防火墙元素上（F793）：同来源 IP + 同方向 + 粒度交叠。
/// nftables/XDP 的封禁元素按（方向, IP, 粒度）键控：IP 级（无端口）与端口级是
/// 不同集合；端口级需同端口且协议有交集（any 与 tcp/udp 同端口共享拼接集合）。
/// 元素共享的后端上，先到期规则的删除会连带拆掉后到期规则的封禁——解封任务
/// 据此跳过防火墙删除、只清记账，封禁实际生效期 = 同元素规则的叠加最大值。
fn same_element(a: &aisafeguard_store::RuleRow, b: &aisafeguard_store::RuleRow) -> bool {
    if a.remote_ip.is_empty() || a.remote_ip != b.remote_ip || a.direction != b.direction {
        return false;
    }
    match (a.local_port, b.local_port) {
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
        (Some(pa), Some(pb)) => {
            pa == pb
                && match (a.protocol.as_str(), b.protocol.as_str()) {
                    ("any", _) | (_, "any") => true,
                    (x, y) => x == y,
                }
        }
    }
}

/// 超时归档结果 → 事件告警（level, message）。三分支：全 0 静默（不刷事件）；
/// 有保留（preserved>0）用 warn 让 high/critical 人工队列积压可见；否则 info
/// 沿用原归档文案。纯函数，单测直接断言三个分支。
fn sweep_notice(dismissed: usize, preserved: usize) -> Option<(&'static str, String)> {
    if dismissed == 0 && preserved == 0 {
        return None;
    }
    if preserved > 0 {
        return Some((
            "warn",
            format!(
                "提案超时归档：{dismissed} 条 low/medium 自动转 dismissed；{preserved} 条 high/critical 超 7 天保留待人工处理"
            ),
        ));
    }
    Some((
        "info",
        format!("提案超时归档：{dismissed} 条 pending 超 7 天自动转 dismissed"),
    ))
}

/// 60 秒周期维护（统一心跳）：TTL 到期自动解封并留痕；pending 提案超 7 天
/// 归档为 dismissed（每日一次）；Linux 入站 IP 选项异常观察（F798 m1）；
/// 数据目录磁盘水位采样与 >85% 告警（T2，1h 节流）。
pub fn spawn_expiry_janitor(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // 连续失败轮次计数：同样的基础设施错误每 60s 一条 error 事件 = 1440 条/天
        // 刷爆事件页（10-15~10-18 实测 1948 条「element does not exist」毒环）——
        // 只在首轮与每 10 轮发事件，tracing 始终在
        let mut expiry_fail_streak: u32 = 0;
        // F798 m1：入站 IP 选项异常观察（Linux nft 资产；观察型不封禁，损坏不波及防火墙）
        #[cfg(target_os = "linux")]
        let mut ipopts = aisafeguard_firewall::ipopts::IpOptsMonitor::new();
        #[cfg(target_os = "linux")]
        let mut ipopts_fail_streak: u32 = 0;
        // T2 磁盘水位告警节流：进程内计时（重启清零），不发事件时也保持采样
        let mut last_disk_alert: Option<Instant> = None;
        loop {
            ticker.tick().await;
            // T2 数据目录磁盘水位：每轮（60s）采样一次，越过 85% 且不在 1h
            // 节流窗口内才发事件（阈值/窗口硬编码在 core::disk，无配置项）。
            // level 用 "warn"：severity() 只认 error/warn/info，写 "warning"
            // 会落到 notice(5)，被默认 warning 阈值的 webhook 过滤掉。
            let data_dir = eng.config().data_dir();
            let usage = disk::usage(&data_dir);
            let now = Instant::now();
            if disk::should_alert(&usage) && disk::alert_allowed(last_disk_alert, now) {
                last_disk_alert = Some(now);
                // 展示用百分比向上取整：85.1% 不能显示成 85%（指标行仍 floor，
                // 两者口径不同是刻意的——指标要稳定可对比，告警要醒目）
                let alert_percent =
                    (u128::from(usage.used_bytes) * 100).div_ceil(u128::from(usage.total_bytes));
                eng.bus.publish(SecurityEvent::engine(
                    "warn",
                    format!(
                        "数据目录磁盘水位 {}%（已用 {} / {} 字节，{}）：建议清理归档/备份或扩容数据盘",
                        alert_percent,
                        usage.used_bytes,
                        usage.total_bytes,
                        data_dir.display()
                    ),
                ));
            }
            // F804：pending 超 7 天自动归档（每日一次；终态——该 IP 再犯会
            // 重新产出建议，无需复活旧提案。dismissed 统计因此真正生效）。
            // 自审 12-03：allowlist 只归档 low/medium；其余 severity 超期保留在
            // pending 等人工处理（人工队列语义），有保留时用 warn 事件告警。
            let today = (now_ts() / 86400).to_string();
            if eng.store.get_meta("pending_sweep_day").ok().flatten().as_deref() != Some(&today) {
                // Err 保持原语义：不写 pending_sweep_day，60s 后下一轮自动重试
                // （失败日不能标记为「已扫」，否则当天不再尝试）。
                match eng.store.sweep_expired_pending(7 * 86400) {
                    Ok((dismissed, preserved)) => {
                        if let Some((level, message)) = sweep_notice(dismissed, preserved) {
                            eng.bus.publish(SecurityEvent::engine(level, message));
                        }
                        let _ = eng.store.set_meta("pending_sweep_day", &today);
                    }
                    Err(e) => tracing::warn!(
                        "提案超时归档失败（未写 pending_sweep_day，下一轮重试）: {e}"
                    ),
                }
            }
            #[cfg(target_os = "linux")]
            {
                match ipopts.poll() {
                    Ok(snap) => {
                        ipopts_fail_streak = 0;
                        for ip in snap.new_sources.clone() {
                            eng.bus.publish(SecurityEvent::Detection {
                                ts: now_ts(),
                                kind: "ipopts".into(),
                                src_ip: ip.to_string(),
                                confidence: "deterministic".into(),
                                severity: "low".into(),
                                evidence: format!(
                                    "入站 IPv4 选项（IHL>5）：{}
累计 {} 包 / {} 源（观察型，不封禁）",
                                    ip,
                                    snap.total_packets,
                                    snap.sources.len()
                                ),
                                rule_id: None,
                                http_hint: None,
                                tls_fingerprint: None,
                                tls_ja4: None,
                            });
                        }
                    }
                    Err(e) => {
                        ipopts_fail_streak += 1;
                        // 首次 + 之后每 30 轮提醒一次（无提权环境长驻失败防日志风暴）
                        if ipopts_fail_streak == 1 || ipopts_fail_streak.is_multiple_of(30) {
                            tracing::warn!(
                                "IP 选项观察轮询失败（连续 {} 次）: {e}",
                                ipopts_fail_streak
                            );
                        }
                    }
                }
            }
            let Ok(expired) = eng.store.expired_rules(now_ts()) else {
                continue;
            };
            if expired.is_empty() {
                continue;
            }
            // F793 元素共享语义：同元素还有别的活跃规则时，跳过防火墙删除
            //（只清记账）——封禁实际生效期 = 同元素规则的叠加最大值，而不是
            // 最早到期时间。本批到期的行不能作为「仍有覆盖」的依据。
            let shared = eng.firewall.removes_shared_element();
            let expired_ids: std::collections::HashSet<i64> =
                expired.iter().map(|r| r.id).collect();
            let active = if shared {
                eng.store.list_rules().unwrap_or_default()
            } else {
                Vec::new()
            };
            for row in expired {
                let name = row.name.clone();
                let spec = BlockSpec {
                    direction: if row.direction == "in" {
                        Direction::In
                    } else {
                        Direction::Out
                    },
                    protocol: row.protocol.parse().unwrap_or(Protocol::Any),
                    remote_ip: row.remote_ip.parse::<IpAddr>().ok(),
                    local_port: row.local_port,
                    note: row.note.clone(),
                    tag: row.tag.clone(),
                };
                let covered = shared
                    && active
                        .iter()
                        .any(|r| r.enabled && !expired_ids.contains(&r.id) && same_element(r, &row));
                if covered {
                    // 同元素仍有覆盖：防火墙元素保留（后到期规则的封禁语义），
                    // 只清本条记账
                    let _ = eng.store.delete_rule(row.id);
                    eng.bus.publish(SecurityEvent::engine(
                        "info",
                        format!(
                            "TTL 到期，{name}（{}）解除记账——同元素封禁仍由其他活跃规则覆盖，防火墙元素保留",
                            row.remote_ip
                        ),
                    ));
                    continue;
                }
                // 先防火墙后记账：remove 失败保留记账行，下轮重试——先删记账会让
                // remove 失败的规则变成无账孤儿（无重试、resync 也读不到）
                match eng.firewall.remove(&name, &spec) {
                    Ok(()) => {
                        expiry_fail_streak = 0;
                        let _ = eng.store.delete_rule(row.id);
                        eng.bus.publish(SecurityEvent::FirewallRuleRemoved {
                            ts: now_ts(),
                            name: name.clone(),
                        });
                        eng.bus.publish(SecurityEvent::engine(
                            "info",
                            format!("TTL 到期，自动解封 {name}（{}）", row.remote_ip),
                        ));
                    }
                    Err(e) => {
                        expiry_fail_streak += 1;
                        tracing::warn!("解封规则 {name} 失败（保留记账下轮重试）: {e}");
                        if expiry_fail_streak == 1 || expiry_fail_streak.is_multiple_of(10) {
                            eng.bus.publish(SecurityEvent::engine(
                                "error",
                                format!(
                                    "解封规则 {name}（{}）失败，保留记账下轮重试（连续 {} 轮）: {e}",
                                    row.remote_ip, expiry_fail_streak
                                ),
                            ));
                        }
                    }
                }
            }
        }
    });
}

fn new_rule_name() -> String {
    format!("{}blk-{}", RULE_PREFIX, uuid::Uuid::new_v4().simple())
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// AI 提示词采样条数：每轮只取最新 N 条 honeypot_hit 进 prompt。
/// 900s 固定节拍窗口实测均值 30.7 条命中/15.6 个来源；20 条漏采 33.0%、
/// 唯一 IP 覆盖 66.8%，40 条漏采降到 10.9%、覆盖 86.4%（被截断窗口
/// 421/674 → 170/674）。60 条可达 93.7% 但 token 成本更高，先上 40 观察
/// 1-2 周。payload 先按 ai.max_snippet_chars 截断，总字符另由
/// AI_PROMPT_MAX_CHARS 兜底；若调整 ai.analyze_interval_secs，需按同口径
/// 重新评估本值。
pub const AI_PROMPT_HITS: u32 = 40;

/// prompt `<events>` 段总字符预算（JSON 开销近似计入）。单条 payload 已按
/// ai.max_snippet_chars 截断（配置层上限 2000），但 40 条 × 2000 字符仍可能
/// 膨胀到 80KB+；这里再加一层总量保护：从最新事件开始追加，累计超预算即
/// 停止追加更旧事件，至少保留 1 条（攻击者最新行为必须进 prompt）。
pub const AI_PROMPT_MAX_CHARS: usize = 64 * 1024;

/// 取送评蜜罐命中（最近 AI_PROMPT_HITS 条，新→旧）。单独成函数：上限只在此
/// 处定义，测试用临时 store 插 60 条验证截断；run_analysis 不得另写数字。
fn prompt_honeypot_hits(store: &Store) -> Result<Vec<EventRow>> {
    store.recent_honeypot_hits(AI_PROMPT_HITS)
}

/// 蜜罐命中 → prompt `<events>` 段 JSON（payload 按配置截断，总量按预算截断）。
/// 纯函数，单测直接断言条数、总量上限与最新事件保留。
///
/// 出站红线（plan-ai-agent §1.1）：payload 是攻击者原始输入，可能带着它自己的
/// **明文 key**。本地 store 保留明文作证据（既有取证裁决），但送进 AI prompt
/// 的这一份必须先做字段级脱敏——「证据不上送」。脱敏实现在
/// [`crate::forward::redact_secret_fields`]，与 webhook 外发共用同一套规则。
fn prompt_events_json(hits: &[EventRow], max_snippet_chars: usize) -> String {
    let mut entries: Vec<serde_json::Value> = Vec::new();
    // "[]" 两个字符起步；每条按序列化长度 + 1（逗号）保守累计，略高估以
    // 保证实际输出不越预算（首条允许超预算——至少保留 1 条）。
    let mut used = 2usize;
    for h in hits {
        let entry = serde_json::json!({
            "ts": h.ts,
            "listener": h.listener,
            "remote_ip": h.remote_ip,
            "summary": crate::forward::redact_secret_fields(&h.summary),
            "payload": truncate(&crate::forward::redact_secret_fields(&h.payload), max_snippet_chars),
        });
        let cost = entry.to_string().chars().count() + 1;
        if !entries.is_empty() && used + cost > AI_PROMPT_MAX_CHARS {
            break;
        }
        used += cost;
        entries.push(entry);
    }
    serde_json::Value::Array(entries).to_string()
}

async fn run_analysis(eng: &Arc<EngineHandle>) {
    let cfg = eng.config();
    let key = cfg.ai.effective_key();
    if !cfg.ai.enabled {
        let msg = "AI 分析未启用（设置中开启）".to_string();
        let _ = eng.store.insert_ai_run(&cfg.ai.model, false, &msg);
        eng.bus.publish(SecurityEvent::AiRun {
            ts: now_ts(),
            ok: false,
            summary: msg,
        });
        return;
    }
    if key.is_empty() {
        let msg = "未配置 API Key".to_string();
        let _ = eng.store.insert_ai_run(&cfg.ai.model, false, &msg);
        eng.bus.publish(SecurityEvent::AiRun {
            ts: now_ts(),
            ok: false,
            summary: msg,
        });
        return;
    }

    let stats = eng.store.stats_since(now_ts() - 86400).unwrap_or_default();
    let hits = match prompt_honeypot_hits(&eng.store) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("读取事件失败: {e}");
            let _ = eng.store.insert_ai_run(&cfg.ai.model, false, &msg);
            eng.bus.publish(SecurityEvent::AiRun {
                ts: now_ts(),
                ok: false,
                summary: msg,
            });
            return;
        }
    };
    let max_chars = cfg.ai.max_snippet_chars;
    let events_json = prompt_events_json(&hits, max_chars);
    // 蜜罐上下文增强（0.5.11 H310）：有则附带，无则不阻塞——
    // ① 中交互会话逐命令序列
    let interactions_json = serde_json::json!(
        hits.iter()
            .filter(|h| !h.interaction.is_empty())
            .take(3)
            .map(|h| {
                let commands: Vec<String> =
                    serde_json::from_str::<Vec<aisafeguard_core::event::ShellStep>>(&h.interaction)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|s| truncate(&s.command, 200))
                        .collect();
                serde_json::json!({
                    "ts": h.ts,
                    "remote_ip": h.remote_ip,
                    "listener": h.listener,
                    "commands": commands,
                })
            })
            .collect::<Vec<_>>()
    )
    .to_string();
    let interactions_json = if interactions_json == "[]" {
        None
    } else {
        Some(interactions_json)
    };
    // ② 凭证尝试（口令只以掩码出现；spray 标记 = 用户名与本机账号同名）
    let accounts = eng.local_accounts.read().expect("账号快照锁").clone();
    let credentials_json = match eng.credentials.recent(now_ts() - 86_400, 20) {
        Ok(rows) if !rows.is_empty() => {
            let json = serde_json::json!(
                rows.iter()
                    .map(|c| serde_json::json!({
                        "remote_ip": c.remote_ip,
                        "username": c.username,
                        "password": if c.has_password { "***" } else { "(no password)" },
                        "spray_hit": accounts.contains(&c.username.to_lowercase()),
                    }))
                    .collect::<Vec<_>>()
            )
            .to_string();
            Some(json)
        }
        _ => None,
    };
    // ③ 蜜饵水印命中
    let canary_json = {
        let rows: Vec<serde_json::Value> = hits
            .iter()
            .filter(|h| h.listener == "canary-fs" || h.summary.contains("canary"))
            .take(10)
            .map(|h| {
                serde_json::json!({
                    "ts": h.ts,
                    "remote_ip": h.remote_ip,
                    "summary": truncate(&h.summary, 200),
                })
            })
            .collect();
        if rows.is_empty() {
            None
        } else {
            Some(serde_json::json!(rows).to_string())
        }
    };
    // ④ JA3/JA4 指纹（l7 开启且有指纹事件才出现）
    let fingerprints_json = match eng.store.recent_events(50, None) {
        Ok(rows) => {
            let fps: Vec<serde_json::Value> = rows
                .iter()
                .filter(|r| r.kind == "detection" && !r.tls_fp.is_empty())
                .take(10)
                .map(|r| {
                    serde_json::json!({
                        "remote_ip": r.remote_ip,
                        "ja3": r.tls_fp,
                        "ja4": r.tls_ja4,
                    })
                })
                .collect();
            if fps.is_empty() {
                None
            } else {
                Some(serde_json::json!(fps).to_string())
            }
        }
        Err(_) => None,
    };
    let stats_json = serde_json::to_string(&stats).unwrap_or_default();
    // 30 分钟内扫过暴露面 → 一并送评
    let exposure_json = eng
        .latest_exposure()
        .ok()
        .flatten()
        .filter(|snap| now_ts() - snap.ts < 1800 && !snap.entries.is_empty())
        .map(|snap| serde_json::to_string(&snap.entries).unwrap_or_default());
    // 观察到的来源 IP 与活跃情报的交集 → <intel> 段
    let intel_json = match eng.store.active_intel(now_ts()) {
        Ok(rows) => {
            let observed: std::collections::HashSet<&str> = stats
                .top_ips
                .iter()
                .map(|t| t.ip.as_str())
                .chain(hits.iter().map(|h| h.remote_ip.as_str()))
                .collect();
            let matched: Vec<&aisafeguard_store::IntelRow> = rows
                .iter()
                .filter(|r| observed.contains(r.value.as_str()))
                .take(20)
                .collect();
            if matched.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&matched).unwrap_or_default())
            }
        }
        Err(_) => None,
    };
    // 采样捕获流统计快照（元数据与计数，无载荷）——捕获活跃时送评
    let flows_json = if eng.capture.active() {
        Some(serde_json::to_string(&eng.capture.flows()).unwrap_or_default())
    } else {
        None
    };
    // 误报反馈：抑制期内的来源一并送评（用户已判定正常的不再建议封禁）
    let feedback_json = eng
        .store
        .list_active_feedback(now_ts(), cfg.ai.fp_suppress_secs as i64, 20)
        .ok()
        .filter(|v| !v.is_empty())
        .map(|v| serde_json::to_string(&v).unwrap_or_default());
    // 本产品自身 API/服务攻击面
    let self_endpoints_json = self_surface_json(eng);
    // F300 组织上下文：近期组织印证（含复验结果）/组织推荐——有记录才出现。
    // 只含组织聚合结论与键值，无任何载荷细节与凭证材料
    let org_json: Option<String> = {
        let arr: Vec<serde_json::Value> = eng
            .store
            .recent_org_events(20)
            .unwrap_or_default()
            .iter()
            .filter(|r| matches!(r.kind.as_str(), "corroboration" | "quorum" | "suggestion"))
            .map(|r| {
                serde_json::json!({
                    "ts": r.ts, "kind": r.kind, "dim": r.dim,
                    "key": r.key, "nodes": r.nodes_count, "detail": r.detail,
                })
            })
            .collect();
        (!arr.is_empty()).then(|| serde_json::to_string(&arr).unwrap_or_default())
    };

    // F760-A 调参轮：每 7 天一轮（meta 记账）；段内给白名单/当前值/冷却参数，
    // 允许 AI 提 promote_rule/retire_rule/tune_detection 三类治理建议
    let tune_due = match eng.store.get_meta("tune_round_at") {
        Ok(Some(t)) => now_ts() - t.parse::<i64>().unwrap_or(0) >= aisafeguard_ai::TUNE_ROUND_SECS,
        _ => true,
    };
    let tune_round_section: Option<String> = if tune_due {
        let cur = [
            (
                "detect.scan_distinct_ports",
                cfg.detect.scan_distinct_ports as i64,
                3,
                50,
            ),
            (
                "detect.bruteforce_hits",
                cfg.detect.bruteforce_hits as i64,
                3,
                100,
            ),
            ("detect.window_secs", cfg.detect.window_secs, 30, 3600),
            ("detect.ttl_secs", cfg.detect.ttl_secs, 60, 604_800),
            (
                "ai.auto_apply_max_per_day",
                cfg.ai.auto_apply_max_per_day as i64,
                0,
                1000,
            ),
        ];
        let mut sec = String::from(
            "每 7 天一次的调参轮：除 block/spray 外，可基于数据提治理建议（promote_rule/retire_rule/tune_detection）。参数白名单与当前值（value 必须在 min..=max 内）：\n",
        );
        let mut cooled = Vec::new();
        for (name, v, min, max) in cur {
            sec.push_str(&format!("{name} 当前={v} 范围={min}..={max}\n"));
            if let Ok(Some(t)) = eng.store.get_meta(&format!("tune_cd:{name}")) {
                let t = t.parse::<i64>().unwrap_or(0);
                if now_ts() - t < aisafeguard_ai::TUNE_COOLDOWN_SECS {
                    cooled.push(name.to_string());
                }
            }
        }
        sec.push_str(&format!(
            "冷却中（30 天内已调过，禁止再提）：{}\n",
            if cooled.is_empty() {
                "无".to_string()
            } else {
                cooled.join(", ")
            }
        ));
        Some(sec)
    } else {
        None
    };
    let client = AiClient::with_protocol(
        &cfg.ai.api_protocol,
        &cfg.ai.base_url,
        &cfg.ai.model,
        &key,
        cfg.ai.extra_headers.clone(),
    );
    let result = client
        .chat(
            aisafeguard_ai::SYSTEM_PROMPT,
            &aisafeguard_ai::build_user_prompt(&aisafeguard_ai::PromptInputs {
                stats: &stats_json,
                events: &events_json,
                exposure: exposure_json.as_deref(),
                intel: intel_json.as_deref(),
                flows: flows_json.as_deref(),
                feedback: feedback_json.as_deref(),
                self_endpoints: Some(&self_endpoints_json),
                interactions: interactions_json.as_deref(),
                credentials: credentials_json.as_deref(),
                canary: canary_json.as_deref(),
                fingerprints: fingerprints_json.as_deref(),
                org: org_json.as_deref(),
                tune_round: tune_round_section.as_deref(),
                output_language: if cfg.ai.output_language == "en" {
                    "en"
                } else {
                    "zh"
                },
            }),
        )
        .await;

    match result {
        Ok(content) => match aisafeguard_ai::parse_proposals(&content) {
            Ok((analysis, proposals)) => {
                if tune_due {
                    let _ = eng.store.set_meta("tune_round_at", &now_ts().to_string());
                }
                let mut created = 0i64;
                let mut auto_applied = 0i64;
                // 失败记账（F795 C9）：入库/应用失败不再静默消失
                let mut dropped = 0i64;
                let mut apply_failed = 0i64;
                // 去重跳过计数（F795 数据分析驱动）：同一攻击者已有 pending 建议或
                // 已生效封禁时不再重复建档——实测单 IP 曾被重复应用 38 次
                let mut dedup_skipped = 0i64;
                let mut first_error: Option<String> = None;
                for p in proposals {
                    // F760-A 治理类：无 IP 维度，不走 IP 去重；tune 走冷却检查
                    if matches!(
                        p.action.as_str(),
                        "promote_rule" | "retire_rule" | "tune_detection"
                    ) {
                        if p.action == "tune_detection" {
                            let cd = format!("tune_cd:{}", p.tune_param);
                            let cooled = eng
                                .store
                                .get_meta(&cd)
                                .ok()
                                .flatten()
                                .and_then(|t| t.parse::<i64>().ok())
                                .map(|t| now_ts() - t < aisafeguard_ai::TUNE_COOLDOWN_SECS)
                                .unwrap_or(false);
                            if cooled {
                                tracing::info!(
                                    "调参建议被冷却期拦截（留痕）：param={}",
                                    p.tune_param
                                );
                                dedup_skipped += 1;
                                continue;
                            }
                        }
                    } else if eng
                        .store
                        .pending_proposal_exists(&p.remote_ip, p.local_port)
                        .unwrap_or(true)
                        || eng
                            .store
                            .active_rule_exists(&p.remote_ip, p.local_port, now_ts())
                            .unwrap_or(true)
                    {
                        dedup_skipped += 1;
                        continue;
                    }
                    let Ok(pid) = eng.store.insert_proposal(
                        &cfg.ai.model,
                        &p.action,
                        &p.severity,
                        &p.direction,
                        &p.protocol,
                        &p.remote_ip,
                        p.local_port,
                        p.ttl_secs,
                        &p.reason,
                        &analysis,
                        &p.rule_name,
                        &p.tune_param,
                        &p.tune_value,
                    ) else {
                        dropped += 1;
                        if first_error.is_none() {
                            first_error = Some("建议入库失败".into());
                        }
                        continue;
                    };
                    eng.bus.publish(SecurityEvent::ProposalCreated {
                        ts: now_ts(),
                        proposal_id: pid,
                        severity: p.severity.clone(),
                        reason: p.reason.clone(),
                    });
                    created += 1;
                    if auto_apply_policy_ok(
                        eng,
                        &cfg,
                        &p.action,
                        &p.severity,
                        &p.remote_ip,
                        p.local_port,
                    ) {
                        if eng.apply_proposal_auto(pid).is_ok() {
                            auto_applied += 1;
                        } else {
                            apply_failed += 1;
                            if first_error.is_none() {
                                first_error = Some("自动应用失败".into());
                            }
                        }
                    }
                }
                // 存量建议回扫（F793 补全，T6 游标翻页）：策略开启/阈值调整后，
                // pending 的 block 类建议按当前门控补处理——证据（24h 窗）已老化的
                // 自然留在 pending，攻击者仍在活动的被补上。观察类只等人工「确认
                // 封禁」，fed:* 组织建议走自身四关管线，均不在此列。
                let mut rescan_applied = 0i64;
                if cfg.ai.auto_apply {
                    let (_, applied) = rescan_pending_proposals(eng, &cfg);
                    rescan_applied = applied;
                }
                let mut summary = format!("分析完成：生成 {created} 条建议");
                if auto_applied > 0 {
                    summary.push_str(&format!("，自动应用 {auto_applied} 条"));
                }
                if rescan_applied > 0 {
                    summary.push_str(&format!("，回扫补应用 {rescan_applied} 条"));
                }
                if dedup_skipped > 0 {
                    summary.push_str(&format!("，去重跳过 {dedup_skipped} 条"));
                }
                if dropped + apply_failed > 0 {
                    summary.push_str(&format!(
                        "，失败 {failed} 条（{detail}）",
                        failed = dropped + apply_failed,
                        detail = first_error.as_deref().unwrap_or("未知")
                    ));
                    eng.bus.publish(SecurityEvent::engine(
                        "error",
                        format!(
                            "AI 分析产出处置失败 {failed} 条: {detail}",
                            failed = dropped + apply_failed,
                            detail = first_error.as_deref().unwrap_or("未知")
                        ),
                    ));
                }
                let _ = eng
                    .store
                    .insert_ai_run(&cfg.ai.model, true, &truncate(&summary, 500));
                eng.bus.publish(SecurityEvent::AiRun {
                    ts: now_ts(),
                    ok: true,
                    summary,
                });
            }
            Err(e) => analysis_failed(eng, &cfg.ai.model, &e.to_string()),
        },
        Err(e) => analysis_failed(eng, &cfg.ai.model, &e.to_string()),
    }
}

/// 存量回扫单页条数 / 防呆页数上限：100 页 × 200 条 = 2 万条 pending，正常
/// 量级远低于此。达到上限说明数据异常（如 pending 只增不减）——打 warn 结束
/// 本轮，之后不再处理，持续超限需人工排查，避免单轮分析无限占用。
const RESCAN_PAGE_SIZE: u32 = 200;
const RESCAN_MAX_PAGES: usize = 100;

/// 存量建议回扫（F793 补全，T6 修饥饿）：pending 的 block 类建议按当前门控
/// 补处理，规则同新鲜建议。游标翻页（id < 上一页末条）而非固定 LIMIT——固定
/// 截断只能看到最新的 200 条，pending 更多时最老的一批永远扫不到。返回
/// (扫描条数, 补应用条数)。
fn rescan_pending_proposals(eng: &EngineHandle, cfg: &AppConfig) -> (usize, i64) {
    let mut scanned = 0usize;
    let mut applied = 0i64;
    let mut before: Option<i64> = None;
    let mut pages = 0usize;
    loop {
        let page = match eng
            .store
            .list_proposals_before(Some("pending"), before, RESCAN_PAGE_SIZE)
        {
            Ok(page) => page,
            Err(e) => {
                tracing::warn!("存量回扫查询失败: {e}");
                break;
            }
        };
        let Some(last_id) = page.last().map(|r| r.id) else {
            break; // 空页：翻完
        };
        let full_page = page.len() == RESCAN_PAGE_SIZE as usize;
        pages += 1;
        scanned += page.len();
        for row in page {
            if row.action != "block" || row.model.starts_with("fed:") {
                continue;
            }
            if auto_apply_policy_ok(
                eng,
                cfg,
                &row.action,
                &row.severity,
                &row.remote_ip,
                row.local_port,
            ) && eng.apply_proposal_auto(row.id).is_ok()
            {
                applied += 1;
            }
        }
        if pages >= RESCAN_MAX_PAGES {
            // 判定真截断：最后一页取满，且游标下确实还有 pending（1 条探针）。
            // 恰好 2 万条（第 100 页取满但已扫完）不误报。
            let more = full_page
                && match eng
                    .store
                    .list_proposals_before(Some("pending"), Some(last_id), 1)
                {
                    Ok(rows) => !rows.is_empty(),
                    Err(_) => true,
                };
            if more {
                tracing::warn!(
                    "存量建议回扫达到防呆上限 {RESCAN_MAX_PAGES} 页（已扫 {scanned} 条），本轮不再处理，持续超限需人工排查"
                );
            }
            break;
        }
        before = Some(last_id);
    }
    if scanned > 0 {
        tracing::debug!("存量建议回扫：扫描 {scanned} 条，补应用 {applied} 条");
    }
    (scanned, applied)
}

/// auto_apply 全套政策判定（新鲜建议与存量回扫共用，F793 补全）：只作用于
/// block 类（观察类 credential_spray 走人工「确认封禁」或「确认战役」，永不
/// 自动应用）+ 总开关 + 严重度门槛 + quorum + 误报抑制 + 证据门控 + 已生效去重。
fn auto_apply_policy_ok(
    eng: &EngineHandle,
    cfg: &AppConfig,
    action: &str,
    severity: &str,
    remote_ip: &str,
    local_port: Option<u16>,
) -> bool {
    // AI 不自动处置红线：观察类建议只等人确认，自动应用只作用于 block
    if action != "block" || !cfg.ai.auto_apply {
        return false;
    }
    // 已知测绘/扫描服务（F760 首片）：无害背景声不该被自动封——建议照常
    // 产出等人工，自动应用直接拒绝。口径④ 实证：3/40 抽样错误全属此类
    if remote_ip
        .parse::<IpAddr>()
        .map(aisafeguard_core::scanner_nets::is_known_scanner)
        .unwrap_or(false)
    {
        return false;
    }
    // 已生效去重（F795 数据驱动）：同目标已有封禁规则时无需重复应用——
    // 覆盖回扫路径（存量 pending 在目标已被封后不再重复建规则）
    if eng
        .store
        .active_rule_exists(remote_ip, local_port, now_ts())
        .unwrap_or(true)
    {
        return false;
    }
    if aisafeguard_ai::severity_rank(severity)
        < aisafeguard_ai::severity_rank(&cfg.ai.auto_apply_min_severity)
    {
        return false;
    }
    // 误报抑制（0.4.0 B3）：人工标记过误报的来源跳过；
    // fp_ignore_min_severity 配置后，达到该档及以上的建议忽略抑制
    let ignore_fp = !cfg.ai.fp_ignore_min_severity.is_empty()
        && aisafeguard_ai::severity_rank(severity)
            >= aisafeguard_ai::severity_rank(&cfg.ai.fp_ignore_min_severity);
    let fp_suppressed = remote_ip
        .parse::<IpAddr>()
        .ok()
        .map(|ip| {
            eng.store
                .active_fp(
                    &ip.to_string(),
                    now_ts(),
                    cfg.ai.fp_suppress_secs as i64,
                    local_port,
                )
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !ignore_fp && fp_suppressed {
        return false;
    }
    // F804 纠错传导：有过历史误报反馈的来源，自动应用永久降级 pending
    //（建议照常产出等人工处理；人工应用不受影响——人工确认就是纠错本身）。
    // fail-closed（审查修正）：查库失败时宁可降级不可放行。
    if eng.store.fp_history_exists(remote_ip).unwrap_or(true) {
        return false;
    }
    // quorum（0.4.0 C3）：来源有协同上报但独立节点数不足时不自动应用；
    // 无任何上报（本地判断）不阻塞——单节点部署不假死
    if cfg.fed.min_peers > 0
        && let Ok(ip) = remote_ip.parse::<IpAddr>()
    {
        let reporters = eng
            .corroboration
            .lock()
            .map(|c| c.reporter_count(&ip.to_string(), now_ts() - 86_400))
            .unwrap_or(0) as i64;
        if reporters > 0 && reporters < cfg.fed.min_peers as i64 {
            return false;
        }
    }
    auto_apply_guard_ok(&eng.store, &cfg.ai, remote_ip, now_ts())
}

/// auto_apply 证据门控（F791 补全，2026-10-03 用户拍板）：AI 只提名，本机证据
/// 决定是否自动应用。三道检查全部通过才放行，任一不过留灰度人工审批：
/// ①运营者豁免——清单内 IP 永不自动应用；目标无法解析为 IP 按不可信处理。
/// ②日限额——滚动 24h 内 proposal_applied 应用事件数达上限即暂停（0 = 不限）。
/// ③证据广度（三条定罪通道，阈值均可按攻击强度调）：
///   a) 快路径已定罪——24h 内 detection ≥ auto_apply_min_detections（确定性产出）；
///   b) 带载荷蜜罐命中——24h 内 payload 非空的 honeypot_hit ≥
///      auto_apply_min_honey_payload（攻击者真发了数据，如 telnet 登录名塞
///      二进制；纯端口探测空载荷不计入）；
///   c) 情报命中——可自动封禁条目在库且 24h 内蜜罐观测 ≥
///      auto_apply_intel_min_hits。
///   三通道全不满足 = 单信号，留灰度人工。
fn auto_apply_guard_ok(store: &Store, ai: &AiConfig, remote_ip: &str, now: i64) -> bool {
    // ① 豁免：解析失败的豁免条目忽略；目标解析失败 = 不放行
    let Ok(ip) = remote_ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    let exempt = ai
        .auto_apply_exempt_ips
        .iter()
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .any(|e| e == ip);
    if exempt {
        return false;
    }
    // ② 日限额：滚动 24h 内实际应用事件（proposal_applied）数达上限即暂停。
    // 旧口径只数当前存活的 origin=ai 规则——短 TTL 规则到期删行会把额度“退回去”，
    // 日放行量可远超 cap（审计实证 7 天 381 次 > 30×7）。改为按应用事件硬计数。
    let cap = ai.auto_apply_max_per_day as i64;
    if cap > 0
        && store
            .count_events_kind_since("proposal_applied", now - 86_400)
            .unwrap_or(cap)
            >= cap
    {
        return false;
    }
    // ③ 证据广度（三条定罪通道，满足任一即放行；阈值 0 值防呆视为 1）
    let det_min = ai.auto_apply_min_detections.max(1) as i64;
    let honey_min = ai.auto_apply_min_honey_payload.max(1) as i64;
    let intel_min = ai.auto_apply_intel_min_hits.max(1) as i64;
    let Ok((honey, honey_payload, det)) = store.evidence_breadth(remote_ip, now - 86_400) else {
        return false;
    };
    // 通道一：快路径已定罪（频次检测器确定性产出）
    if det >= det_min {
        return true;
    }
    // 通道二：带载荷蜜罐命中（攻击者真发了数据——telnet 登录名塞二进制/
    // HTTP 利用串；纯端口探测 payload 为空不计入）
    if honey_payload >= honey_min {
        return true;
    }
    // 通道三：情报命中（可自动封禁的库内条目 + 被观测到主动行为）
    honey >= intel_min && store.intel_auto_block_hit(remote_ip, now).unwrap_or(false)
}

fn analysis_failed(eng: &EngineHandle, model: &str, msg: &str) {
    let msg = truncate(msg, 500);
    let _ = eng.store.insert_ai_run(model, false, &msg);
    eng.bus.publish(SecurityEvent::AiRun {
        ts: now_ts(),
        ok: false,
        summary: msg,
    });
}

/// 内嵌控制台：引擎与 GUI 同进程（管理员运行或无服务回退）。
// 唯一调用点在 main.rs 的 embedded_console（gui feature 内），headless 构建
// 免报 dead_code
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub struct EmbeddedConsole(pub Arc<EngineHandle>);

impl Console for EmbeddedConsole {
    fn refresh_intel(&self) -> anyhow::Result<()> {
        let eng = Arc::clone(&self.0);
        self.0.rt.spawn(async move {
            let cfg = eng.config().intel;
            run_intel_refresh(&eng, &cfg).await;
        });
        Ok(())
    }

    fn fed_panel(&self) -> anyhow::Result<crate::engine::FedPanel> {
        Ok(self.0.fed_panel())
    }

    fn join_request_create(&self, node: &str) -> anyhow::Result<(String, String)> {
        self.0.join_request_create(node)
    }

    fn join_approval_process(
        &self,
        request_json: &str,
        coord_addr: &str,
    ) -> anyhow::Result<(String, String)> {
        self.0.join_approval_process(request_json, coord_addr)
    }

    fn join_import(&self, approval_json: &str, coord_addr: &str) -> anyhow::Result<String> {
        self.0.join_import(approval_json, coord_addr)
    }

    fn revoke_member(&self, node: &str, reason: &str) -> anyhow::Result<String> {
        self.0.revoke_member(node, reason)
    }

    fn quarantine_member(
        &self,
        node: &str,
        lift: bool,
        lift_fp: &str,
        reason: &str,
    ) -> anyhow::Result<String> {
        self.0
            .quarantine_member(node, lift, lift_fp, reason)
            .map_err(anyhow::Error::msg)
    }

    fn config_paths(&self) -> (String, String) {
        (
            self.0.cfg_path.display().to_string(),
            self.0.config().data_dir().display().to_string(),
        )
    }

    fn config(&self) -> anyhow::Result<AppConfig> {
        Ok(self.0.config())
    }

    fn status(&self) -> anyhow::Result<StatusReport> {
        Ok(self.0.status())
    }

    fn list_events(&self, limit: u32, ip_filter: Option<&str>) -> anyhow::Result<Vec<EventRow>> {
        self.0
            .list_events(limit, ip_filter)
            .map_err(anyhow::Error::msg)
    }

    fn list_rules(&self) -> anyhow::Result<Vec<crate::explain::RuleExplain>> {
        self.0.list_rules_explain().map_err(anyhow::Error::msg)
    }

    fn list_proposals_page(
        &self,
        status: Option<&str>,
        before: Option<i64>,
        limit: u32,
    ) -> anyhow::Result<Vec<ProposalRow>> {
        self.0
            .list_proposals_page(status, before, limit)
            .map_err(anyhow::Error::msg)
    }

    fn list_ai_runs(&self, limit: u32) -> anyhow::Result<Vec<AiRunRow>> {
        self.0.list_ai_runs(limit).map_err(anyhow::Error::msg)
    }

    fn list_llm_captures(
        &self,
        limit: u32,
        include_loopback: bool,
    ) -> anyhow::Result<Vec<crate::engine::LlmCaptureRow>> {
        // 显式走固有方法（同名 trait 方法在这里会被解析成本方法，写成 UFCS 防递归）
        EngineHandle::list_llm_captures(self.0.as_ref(), limit, include_loopback)
            .map_err(anyhow::Error::msg)
    }

    fn llm_capture_plain_key(&self, id: i64) -> anyhow::Result<Option<String>> {
        // 同样用 UFCS：trait 与本 impl 同名，直接 self.xxx 会递归到自己
        EngineHandle::llm_capture_plain_key(self.0.as_ref(), id).map_err(anyhow::Error::msg)
    }

    fn stats_24h(&self) -> anyhow::Result<StatsSummary> {
        self.0.stats_24h().map_err(anyhow::Error::msg)
    }

    fn clear_xdp_map(&self) -> anyhow::Result<()> {
        self.0.xdp_clear_map().map_err(anyhow::Error::msg)
    }

    fn scan_exposure(&self) -> anyhow::Result<Vec<aisafeguard_detect::exposure::Entry>> {
        self.0.scan_exposure().map_err(anyhow::Error::msg)
    }

    fn latest_exposure(&self) -> anyhow::Result<Option<ExposureSnapshot>> {
        self.0.latest_exposure().map_err(anyhow::Error::msg)
    }

    fn add_block(&self, spec: &BlockSpec, origin: &str) -> anyhow::Result<RuleRow> {
        self.0.add_block(spec, origin).map_err(anyhow::Error::msg)
    }

    fn remove_rule(&self, id: i64) -> anyhow::Result<()> {
        self.0.remove_rule(id).map_err(anyhow::Error::msg)
    }

    fn confirm_campaign(&self, id: i64) -> anyhow::Result<()> {
        self.0.confirm_campaign(id).map_err(anyhow::Error::msg)
    }

    fn toggle_listener(&self, name: &str, run: bool) -> anyhow::Result<()> {
        self.0
            .toggle_listener(name, run)
            .map_err(anyhow::Error::msg)
    }

    fn apply_proposal(&self, id: i64) -> anyhow::Result<Option<RuleRow>> {
        self.0.apply_proposal(id).map_err(anyhow::Error::msg)
    }

    fn dismiss_proposal_with_flag(
        &self,
        id: i64,
        reason: &str,
        false_positive: bool,
    ) -> anyhow::Result<(bool, usize, usize)> {
        self.0
            .dismiss_proposal_with_flag(id, reason, false_positive)
            .map_err(anyhow::Error::msg)
    }

    fn promote_rule(&self, id: i64) -> anyhow::Result<RuleRow> {
        self.0.promote_rule(id).map_err(anyhow::Error::msg)
    }

    fn clear_false_positive(&self, ip: &str) -> anyhow::Result<usize> {
        self.0.clear_false_positive(ip).map_err(anyhow::Error::msg)
    }

    fn list_feedback(&self) -> anyhow::Result<Vec<aisafeguard_store::FpRow>> {
        self.0
            .store
            .list_active_feedback(
                aisafeguard_core::now_ts(),
                self.0.config().ai.fp_suppress_secs as i64,
                100,
            )
            .map_err(anyhow::Error::msg)
    }

    fn mark_false_positive(
        &self,
        ip: &str,
        note: &str,
        local_port: Option<u16>,
    ) -> anyhow::Result<(i64, usize)> {
        self.0
            .mark_false_positive(ip, note, local_port)
            .map_err(anyhow::Error::msg)
    }

    fn trigger_analysis(&self) -> bool {
        self.0.trigger_analysis()
    }

    fn list_suggestions(
        &self,
        limit: u32,
    ) -> anyhow::Result<Vec<aisafeguard_store::SuggestionRow>> {
        Ok(self.0.store.list_suggestions(limit)?)
    }

    fn decide_suggestion(&self, id: i64, status: &str, note: &str) -> anyhow::Result<()> {
        if !self.0.store.set_suggestion_status(id, status, note)? {
            anyhow::bail!("状态转换不合法（待决策→采纳/拒绝；已采纳→完成）");
        }
        Ok(())
    }

    fn edit_suggestion(
        &self,
        id: i64,
        title: &str,
        priority: &str,
        evidence: &str,
        action: &str,
    ) -> anyhow::Result<()> {
        if !self
            .0
            .store
            .edit_suggestion(id, title, priority, evidence, action)?
        {
            anyhow::bail!("已终态的建议不可修正");
        }
        Ok(())
    }

    fn trigger_review(&self) -> bool {
        self.0.trigger_review()
    }

    fn save_config(&self, cfg: AppConfig) -> anyhow::Result<()> {
        self.0.save_config(cfg).map_err(anyhow::Error::msg)
    }

    fn ai_key_present(&self) -> anyhow::Result<bool> {
        Ok(aisafeguard_core::secrets::ai_key_present())
    }

    fn set_ai_key(&self, value: &str) -> anyhow::Result<()> {
        aisafeguard_core::secrets::set_ai_key(value).map_err(anyhow::Error::msg)
    }

    fn delete_ai_key(&self) -> anyhow::Result<()> {
        aisafeguard_core::secrets::delete_ai_key().map_err(anyhow::Error::msg)
    }

    fn live_events(&self) -> std::sync::mpsc::Receiver<crate::console::LiveEvent> {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel();
        let bus = self.0.bus.clone();
        self.0.rt.spawn(async move {
            let mut sub = bus.subscribe();
            loop {
                match sub.recv().await {
                    Ok(ev) => {
                        if tx
                            .send(crate::console::LiveEvent {
                                kind: ev.kind().to_string(),
                                ts: ev.ts(),
                                summary: ev.summary(),
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        });
        rx
    }
}

/// 威胁情报定时任务（0.3 v1）：拉取 Feodo C2 + 合并本地蜜罐源，
/// 高置信度 C2 自动封禁（TTL 3 天 + 内网保护），全程审计。
pub fn spawn_intel_task(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        // 启动后延迟 20s 先跑一轮（避免抢占启动窗口）
        tokio::time::sleep(Duration::from_secs(20)).await;
        loop {
            let cfg = eng.config().intel;
            if cfg.enabled {
                run_intel_refresh(&eng, &cfg).await;
            }
            let interval = cfg.interval_secs.clamp(600, 86400);
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    });
}

/// 情报刷新：逐源拉取 → IP 规范化 → 入库/封禁 → 下线清理。
/// 已知（评审 P3-b，不修）：无并发互斥——API 手动刷新与定时任务可重叠；两边
/// 都是幂等 upsert/按 source 清理，重叠只多一轮查询，结果收敛。
/// 已知（评审 P3-d，接受）：同 value 被多个源收录时 intel 行只记最后写入的
/// source；先处理的源 prune 可能删掉该行、后处理的源再补回。若后处理的源本轮
/// 拉取失败，该 value 会缺口一轮，下轮成功即恢复。
pub async fn run_intel_refresh(
    eng: &Arc<EngineHandle>,
    cfg: &aisafeguard_core::config::IntelConfig,
) {
    let now = now_ts();
    // 误报门槛与自动应用共用同一抑制期配置（[ai].fp_suppress_secs）
    let fp_suppress_secs = eng.config().ai.fp_suppress_secs as i64;
    let exempt_ips = eng.config().detect.exempt_ips;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .build()
        .expect("HTTP client 构建失败");

    // 1) 逐源拉取（F710 多源分级）：单源失败只跳过该源，不拖垮其余源
    let mut total_added = 0usize;
    let mut total_blocked = 0usize;
    let mut total_fp_skipped = 0usize;
    let mut total_pruned = 0usize;
    let mut failures = 0usize;
    let mut skipped_empty = 0usize; // 200 但空/垃圾响应（过滤后零有效 IP）
    let mut dropped = 0usize; // 网段（F770 决策依据）+ 超上限截断
    for source in &cfg.sources {
        if !source.valid() {
            tracing::warn!(
                "情报源 {} 配置非法（name/url/confidence/kind/ttl/format 检查），跳过",
                source.name
            );
            failures += 1;
            continue;
        }
        // F720：按 format 分发拉取器；crowdsec 需 key（环境变量最高优先，其次凭据管理器）——
        // 缺 key = 跳过该源 + 明确告警，不做静默降级（对齐 webhook 签名先例）
        let fetched = match source.format.as_str() {
            "crowdsec" => {
                let Some(key) = crowdsec_key() else {
                    failures += 1;
                    tracing::warn!(
                        "情报源 {} 需要 CrowdSec API key（环境变量 AISAFEGUARD_CROWDSEC_KEY 或凭据管理器 crowdsec-key）：跳过该源，不做静默降级",
                        source.name
                    );
                    continue;
                };
                aisafeguard_detect::intel::fetch_crowdsec_blocklist(&http, &source.url, &key)
                    .await
                    .map(|p| {
                        dropped += p.ranges.len() + p.malformed;
                        p.singles
                    })
            }
            _ => aisafeguard_detect::intel::fetch_blocklist(&http, &source.url)
                .await
                .map(|ips| {
                    if ips.len() as u64 > source.max_entries {
                        tracing::warn!(
                            "情报源 {} 单轮 {} 条超上限 {}：截断",
                            source.name,
                            ips.len(),
                            source.max_entries
                        );
                        dropped += (ips.len() as u64 - source.max_entries) as usize;
                    }
                    ips.into_iter().take(source.max_entries as usize).collect()
                }),
        };
        match fetched {
            Ok(raw) => {
                let (ips, invalid) = normalize_intel_ips(raw);
                if invalid > 0 {
                    tracing::warn!("情报源 {} 过滤 {} 条非法 IP", source.name, invalid);
                }
                if ips.is_empty() {
                    // 200 + 空/垃圾响应不等于「feed 下线」：视为拉取失败，
                    // 库存保持原状态，绝不拿空清单清库
                    failures += 1;
                    skipped_empty += 1;
                    tracing::warn!(
                        "情报源 {} 拉取成功但过滤后无有效 IP（空/垃圾响应）：跳过本轮 apply+prune，库存保持原状态",
                        source.name
                    );
                    continue;
                }
                let (added, blocked, fp_skipped) = apply_intel_source(
                    &eng.store,
                    eng.firewall.as_ref(),
                    &eng.bus,
                    source,
                    &ips,
                    now,
                    fp_suppress_secs,
                    &exempt_ips,
                );
                // feed 下线清理只在成功拉取后执行（失败走 Err/空响应分支，绝不清库）
                let pruned = match eng.store.prune_intel_source(&source.name, &ips) {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::warn!(
                            "情报源 {} 下线清理失败（库存保持原状态，摘要 pruned:0）: {e}",
                            source.name
                        );
                        0
                    }
                };
                total_added += added;
                total_blocked += blocked;
                total_fp_skipped += fp_skipped;
                total_pruned += pruned;
            }
            Err(e) => {
                failures += 1;
                tracing::warn!(
                    "情报源 {} 拉取失败（跳过该源，其余源照常）: {e}",
                    source.name
                );
            }
        }
    }

    // 2) 本地蜜罐源：最近 2000 条蜜罐事件对应的来源 IP 集合（仅标注，永不自动
    //    封禁）。注意：prune 会把 local_honeypot 的 intel 库存钉到这个集合——
    //    不在最近 2000 条事件里的旧 IP 每轮都会被清掉。
    let local = aisafeguard_core::config::IntelSource {
        name: "local_honeypot".into(),
        url: String::new(),
        confidence: "local".into(),
        kind: "scan_source".into(),
        auto_block: false,
        ttl_secs: 7 * 86400,
        format: "feodo".into(),
        max_entries: 2000,
    };
    let recent_hits = eng.store.recent_honeypot_hits(2000);
    // 查询失败视为「本轮拉取失败」：不得拿空清单清本地源库存
    let local_hits_ok = recent_hits.is_ok();
    let raw_hits: Vec<String> = recent_hits
        .unwrap_or_default()
        .into_iter()
        .filter(|h| !h.remote_ip.is_empty() && h.remote_ip != "unknown")
        .map(|h| h.remote_ip)
        .collect();
    let (hits, invalid_hits) = normalize_intel_ips(raw_hits);
    if invalid_hits > 0 {
        tracing::warn!("本地蜜罐源过滤 {invalid_hits} 条非法 IP");
    }
    let (added_local, _, _) = apply_intel_source(
        &eng.store,
        eng.firewall.as_ref(),
        &eng.bus,
        &local,
        &hits,
        now,
        fp_suppress_secs,
        &exempt_ips,
    );
    total_added += added_local;
    // 本地蜜罐源同样按本轮清单清理下线条目（仅查询成功时）
    if local_hits_ok {
        total_pruned += match eng.store.prune_intel_source(&local.name, &hits) {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!("本地蜜罐源下线清理失败（库存保持原状态）: {e}");
                0
            }
        };
    }

    let _ = eng.store.prune_intel(now);
    let active = eng.store.intel_count(now).unwrap_or(0);
    let _ = eng.store.set_meta(
        "intel_last_fetch",
        &serde_json::json!({
            "ts": now, "ok": failures == 0, "added": total_added as i64,
            "active": active as i64, "blocked": total_blocked as i64,
            "fp_skipped": total_fp_skipped as i64, "pruned": total_pruned as i64,
            "skipped_empty": skipped_empty as i64, "dropped": dropped as i64,
        })
        .to_string(),
    );
    let mut summary = format!(
        "威胁情报更新：入库 {total_added} 条（{} 个源，失败 {failures}），在库 {active}，自动封禁 {total_blocked}，误报抑制跳过 {total_fp_skipped}，下线清理 {total_pruned}，丢弃 {dropped}（网段/截断）",
        cfg.sources.len()
    );
    if skipped_empty > 0 {
        summary.push_str(&format!(
            "；空/垃圾响应跳过 {skipped_empty} 个源（库存保持）"
        ));
    }
    eng.bus.publish(SecurityEvent::engine("info", summary));
}

/// 情报 IP 规范化（评审 P2-1）：过滤非法值、去重、统一为规范文本（IPv6 压缩
/// 形式一致）。空/垃圾响应因此可被识别（过滤后为空 → 调用方跳过 apply+prune）；
/// 同一地址多写法也不再重复入库/重复计数（评审 P3-a/P3-i）。
/// 返回（规范 IP 列表, 过滤掉的非法条数）。
fn normalize_intel_ips(raw: impl IntoIterator<Item = String>) -> (Vec<String>, usize) {
    let mut seen = std::collections::HashSet::new();
    let mut invalid = 0usize;
    let mut out = Vec::new();
    for value in raw {
        match value.trim().parse::<IpAddr>() {
            Ok(ip) => {
                let canonical = ip.to_string();
                if seen.insert(canonical.clone()) {
                    out.push(canonical);
                }
            }
            Err(_) => invalid += 1,
        }
    }
    (out, invalid)
}

/// F720：CrowdSec key 双通道——环境变量 `AISAFEGUARD_CROWDSEC_KEY` 最高优先
/// （CI/无头/服务注入），其次凭据管理器（crowdsec-key）。config 无秘密原则。
fn crowdsec_key() -> Option<String> {
    if let Ok(v) = std::env::var("AISAFEGUARD_CROWDSEC_KEY")
        && !v.is_empty()
    {
        return Some(v);
    }
    aisafeguard_core::secrets::crowdsec_key()
}

/// F710 单源入库 + 自动封禁。门控 = 源级 auto_block && confidence=="high"
/// 双条件（许可与信任缺一不可）；内网保护/已封跳过不变。
/// 误报门槛：人工标记过误报的 IP 只入库、不建规则（upsert 照常执行，库存保留）。
/// 返回 (入库数, 封禁数, 误报抑制跳过数)。
/// 拆成自由函数便于单测（MockFirewall + 临时库，无需网络）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_intel_source(
    store: &Store,
    firewall: &dyn Firewall,
    bus: &EventBus,
    source: &aisafeguard_core::config::IntelSource,
    ips: &[String],
    now: i64,
    fp_suppress_secs: i64,
    exempt_ips: &[String],
) -> (usize, usize, usize) {
    let upserts: Vec<(String, String, String, String, i64, i64, bool)> = ips
        .iter()
        .map(|ip| {
            (
                source.name.clone(),
                source.kind.clone(),
                ip.clone(),
                source.confidence.clone(),
                now,
                now + source.ttl_secs as i64,
                source.auto_block && source.confidence == "high",
            )
        })
        .collect();
    let added = store.upsert_intel(&upserts).unwrap_or(0);

    let mut blocked = 0usize;
    let mut fp_skipped = 0usize;
    if source.auto_block && source.confidence == "high" {
        for value in ips {
            let Ok(ip) = value.parse::<IpAddr>() else {
                continue;
            };
            if aisafeguard_core::is_protected_ip(ip) {
                continue;
            }
            // 与快路径/规则引擎共用同一操作员豁免表，防情报误封管理出口
            if is_exempt_ip(exempt_ips, ip) {
                continue;
            }
            // 误报门槛：人工标记过误报的来源不因情报重新封禁（情报库存量保留）
            if store
                .active_fp(value, now, fp_suppress_secs, None)
                .unwrap_or(false)
            {
                fp_skipped += 1;
                continue;
            }
            // 已封去重走 active_rule_exists：过期未清扫的规则不算生效
            if store.active_rule_exists(value, None, now).unwrap_or(true) {
                continue;
            }
            let spec = BlockSpec {
                direction: Direction::In,
                protocol: Protocol::Any,
                remote_ip: Some(ip),
                local_port: None,
                note: format!(
                    "威胁情报自动封禁（{} / TTL {}）",
                    source.name,
                    crate::explain::humanize_secs(source.ttl_secs as i64)
                ),
                tag: "情报".into(),
            };
            if apply_block(
                firewall,
                store,
                bus,
                &spec,
                "intel",
                Some(now + source.ttl_secs as i64),
            )
            .is_ok()
            {
                blocked += 1;
            }
        }
    }
    (added, blocked, fp_skipped)
}

/// ai_running 复位守卫（F795）：触发分析的任务 panic 时随栈展开复位标志，
/// 防一次 panic 永久卡死手动+定时分析。
struct AiRunningGuard(Arc<EngineHandle>);
impl Drop for AiRunningGuard {
    fn drop(&mut self) {
        self.0.ai_running.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// P3-4：归档告警三分支——全 0 静默、纯归档 info、有保留 warn。
    #[test]
    fn sweep_notice_three_branches() {
        assert!(sweep_notice(0, 0).is_none(), "无变更不刷事件");

        let (level, message) = sweep_notice(3, 0).unwrap();
        assert_eq!(level, "info");
        assert_eq!(
            message,
            "提案超时归档：3 条 pending 超 7 天自动转 dismissed"
        );

        let (level, message) = sweep_notice(2, 4).unwrap();
        assert_eq!(level, "warn");
        assert_eq!(
            message,
            "提案超时归档：2 条 low/medium 自动转 dismissed；4 条 high/critical 超 7 天保留待人工处理"
        );

        // 纯保留（当天没有 low/medium 可归档）同样要 warn
        let (level, _) = sweep_notice(0, 1).unwrap();
        assert_eq!(level, "warn");
    }

    /// F793 同元素判定：同 IP+方向+粒度交叠才共享元素；IP 级与端口级互不干扰。
    #[test]
    fn same_element_matches_ip_direction_and_scope() {
        let rule =
            |ip: &str, dir: &str, proto: &str, port: Option<u16>| aisafeguard_store::RuleRow {
                id: 0,
                created_ts: 0,
                name: String::new(),
                direction: dir.into(),
                protocol: proto.into(),
                remote_ip: ip.into(),
                local_port: port,
                origin: String::new(),
                enabled: true,
                note: String::new(),
                expires_ts: Some(0),
                tag: String::new(),
                promoted: false,
            };
        let a = rule("1.2.3.4", "in", "any", None);
        // 同 IP 同方向 IP 级 → 同元素（协议不同不分裂 IP 级元素）
        assert!(same_element(&a, &rule("1.2.3.4", "in", "any", None)));
        assert!(same_element(&a, &rule("1.2.3.4", "in", "tcp", None)));
        // IP 级 vs 端口级 = 不同集合
        assert!(!same_element(&a, &rule("1.2.3.4", "in", "tcp", Some(2222))));
        // 不同 IP / 不同方向
        assert!(!same_element(&a, &rule("5.6.7.8", "in", "any", None)));
        assert!(!same_element(&a, &rule("1.2.3.4", "out", "any", None)));
        // 端口级：同端口且协议有交集（any 与 tcp/udp 共享拼接集合）
        let t = rule("1.2.3.4", "in", "tcp", Some(8081));
        assert!(same_element(&t, &rule("1.2.3.4", "in", "tcp", Some(8081))));
        assert!(same_element(&t, &rule("1.2.3.4", "in", "any", Some(8081))));
        assert!(!same_element(&t, &rule("1.2.3.4", "in", "udp", Some(8081))));
        assert!(!same_element(&t, &rule("1.2.3.4", "in", "tcp", Some(8082))));
        // 空 IP 的规则不构成覆盖
        assert!(!same_element(&rule("", "in", "any", None), &a));
    }

    /// P1-6：metrics 快照取数——分 kind 全量计数（since=0）、auto_block 只算
    /// origin=engine、pending 计数、bus_lag 原子量读取、db 尺寸。临时引擎构造
    /// 与 bus_lag 测试同款（蜜罐禁用，不真绑端口）。
    #[test]
    fn metrics_snapshot_counts_full_range_and_auto_blocks() {
        let dir = std::env::temp_dir().join(format!("asg-metrics-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("测试 runtime");
        rt.block_on(async {
            let bus = EventBus::new(16);
            let eng = Arc::new(EngineHandle {
                cfg: RwLock::new(AppConfig::default()),
                cfg_path: PathBuf::new(),
                store: Arc::new(Store::open(&dir.join("aisafeguard.db")).expect("临时库")),
                bus: bus.clone(),
                firewall: aisafeguard_firewall::create_backend(),
                detect: Arc::new(aisafeguard_detect::FreqEngine::new()),
                capture: Arc::new(CaptureState::default()),
                rules: Arc::new(RulesState::default()),
                xdp: None,
                rt: tokio::runtime::Handle::current(),
                started: Instant::now(),
                ai_running: Arc::new(AtomicBool::new(false)),
                bus_lag_total: AtomicU64::new(0),
                honeypot: aisafeguard_honeypot::start(
                    &aisafeguard_core::config::HoneypotConfig {
                        enabled: false,
                        listeners: Vec::new(),
                        ..Default::default()
                    },
                    bus.clone(),
                    &dir,
                ),
                local_accounts: Arc::new(RwLock::new(std::collections::HashSet::new())),
                credentials: Arc::new(
                    CredentialStore::open(&dir.join("creds.db")).expect("凭证库"),
                ),
                credential_profile_cache: CredentialProfileCache::new("凭证观测画像"),
                listener_stats_cache: ListenerStatsCache::new("listener 产出"),
                corroboration: Arc::new(Mutex::new(
                    crate::corroboration::CorroborationEngine::default(),
                )),
                fed_stats: Some(Arc::new(crate::fed::FedStats::default())),
                token: String::new(),
                version: "test",
            });
            // db 尺寸断言走真实文件：cfg.data_dir 指向临时目录，store 就开在 db_path()
            eng.cfg.write().expect("配置锁").general.data_dir = dir.clone();

            eng.store
                .insert_event(&SecurityEvent::HoneypotHit {
                    ts: now_ts(),
                    listener: "ssh".into(),
                    kind: "ssh".into(),
                    port: 2222,
                    remote_ip: "9.9.9.9".into(),
                    remote_port: 5555,
                    summary: "hit".into(),
                    payload: String::new(),
                    http_hint: None,
                    interaction: None,
                    llm_hint: None,
                })
                .unwrap();
            eng.store
                .insert_event(&SecurityEvent::HoneypotHit {
                    ts: now_ts(),
                    listener: "rdp".into(),
                    kind: "rdp".into(),
                    port: 3389,
                    remote_ip: "8.8.8.8".into(),
                    remote_port: 5556,
                    summary: "hit".into(),
                    payload: String::new(),
                    http_hint: None,
                    interaction: None,
                    llm_hint: None,
                })
                .unwrap();
            eng.store
                .insert_event(&SecurityEvent::Detection {
                    ts: now_ts(),
                    kind: "scan".into(),
                    src_ip: "7.7.7.7".into(),
                    confidence: "medium".into(),
                    severity: "medium".into(),
                    evidence: "e".into(),
                    rule_id: None,
                    http_hint: None,
                    tls_fingerprint: None,
                    tls_ja4: None,
                })
                .unwrap();
            eng.store
                .insert_event(&SecurityEvent::CredentialObserved {
                    ts: now_ts(),
                    listener: "ssh".into(),
                    kind: "ssh".into(),
                    port: 2222,
                    remote_ip: "6.6.6.6".into(),
                    remote_port: 5557,
                    username: "root".into(),
                    pass_hash: None,
                })
                .unwrap();
            eng.store
                .insert_rule(
                    "asg-metrics-engine",
                    "in",
                    "any",
                    "9.9.9.9",
                    None,
                    "engine",
                    "检测器自动封禁",
                    "检测器",
                    Some(now_ts() + 60),
                )
                .unwrap();
            eng.store
                .insert_rule(
                    "asg-metrics-manual",
                    "in",
                    "any",
                    "8.8.8.8",
                    None,
                    "manual",
                    "API 手动添加",
                    "",
                    None,
                )
                .unwrap();
            // T5c：cap 占用口径含 origin=ai 规则（滚动 24h 创建且未删除）
            eng.store
                .insert_rule(
                    "asg-metrics-ai",
                    "in",
                    "any",
                    "5.5.5.5",
                    None,
                    "ai",
                    "AI 自动封禁",
                    "",
                    Some(now_ts() + 60),
                )
                .unwrap();
            eng.store
                .insert_event(&SecurityEvent::ProposalApplied {
                    ts: now_ts(),
                    proposal_id: 1,
                    rule_name: "asg-metrics-ai".into(),
                })
                .unwrap();
            // T5c 24h 边界：早于窗口 1 秒的应用事件不计入
            eng.store
                .insert_event(&SecurityEvent::ProposalApplied {
                    ts: now_ts() - 86_401,
                    proposal_id: 2,
                    rule_name: "asg-metrics-old".into(),
                })
                .unwrap();
            eng.store
                .insert_suggestion(
                    "2026-01-01",
                    "fp-metrics-test",
                    "category",
                    "P2",
                    "标题",
                    "证据",
                    "动作",
                    "model",
                    "path",
                )
                .unwrap();
            eng.bus_lag_total.store(7, Ordering::Relaxed);

            let m = eng.metrics_snapshot();
            assert_eq!(m.honeypot_hit_total, 2, "分 kind 全量计数（since=0）");
            assert_eq!(m.detections_total, 1);
            assert_eq!(m.credential_observed_total, 1);
            assert_eq!(
                m.events_total, 4,
                "totals_all 口径：任意 kind、remote_ip 非空"
            );
            assert_eq!(m.auto_block_total, 1, "只算 origin=engine，manual 不并入");
            assert_eq!(
                m.ai_rules_live_24h, 1,
                "滚动 24h 内创建且未删除的 origin=ai 规则数"
            );
            assert_eq!(m.ai_applied_24h, 1, "窗内 1 条；now-86401 的应用事件不计入");
            assert_eq!(m.proposals_pending, 0);
            assert_eq!(m.suggestions_pending, 1);
            assert_eq!(m.bus_lag_total, 7);
            assert_eq!(m.version, "test");
            assert_eq!(m.listener_up_total, 0, "蜜罐禁用：无监听行");
            assert!(m.listeners.is_empty());
            assert!(!m.xdp_attached, "测试引擎未启用 XDP");
            assert!(m.db_size_bytes > 0, "db 文件已建库应有尺寸");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T5c：AI 采样上限——临时 store 插 60 条蜜罐命中，送评只取最新
    /// AI_PROMPT_HITS（40）条，新→旧；prompt `<events>` JSON 数组同样不超上限。
    #[test]
    fn prompt_hits_capped_at_ai_prompt_hits() {
        let dir = std::env::temp_dir().join(format!("asg-prompt-hits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let store = Store::open(&dir.join("aisafeguard.db")).expect("临时库");
        for i in 0..60 {
            store
                .insert_event(&SecurityEvent::HoneypotHit {
                    ts: 1000 + i,
                    listener: "ssh".into(),
                    kind: "ssh".into(),
                    port: 2222,
                    remote_ip: format!("10.0.0.{i}"),
                    remote_port: 40000,
                    summary: format!("hit-{i}"),
                    payload: "x".repeat(256),
                    http_hint: None,
                    interaction: None,
                    llm_hint: None,
                })
                .unwrap();
        }

        let hits = prompt_honeypot_hits(&store).expect("取数");
        assert_eq!(
            hits.len(),
            AI_PROMPT_HITS as usize,
            "60 条命中只送最新 {AI_PROMPT_HITS} 条"
        );
        assert_eq!(hits[0].summary, "hit-59", "按 id 新→旧取数");

        let json: serde_json::Value =
            serde_json::from_str(&prompt_events_json(&hits, 64)).expect("合法 JSON");
        let arr = json.as_array().expect("JSON 数组");
        assert_eq!(arr.len(), AI_PROMPT_HITS as usize, "prompt 事件数不超上限");
        assert_eq!(arr[0]["summary"], "hit-59", "prompt 首个事件是最新一条");
        assert_eq!(
            arr[0]["payload"].as_str().unwrap_or_default().len(),
            64,
            "payload 按 max_snippet_chars 截断"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T5c：prompt 总量预算——40 条 × 2000 字符 payload 远超 64KB，从最新事件
    /// 开始追加到预算用尽即停；输出不越预算 + 单条余量，最新事件必须保留。
    #[test]
    fn prompt_events_json_respects_total_char_budget() {
        let dir = std::env::temp_dir().join(format!("asg-prompt-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let store = Store::open(&dir.join("aisafeguard.db")).expect("临时库");
        for i in 0..60 {
            store
                .insert_event(&SecurityEvent::HoneypotHit {
                    ts: 1000 + i,
                    listener: "ssh".into(),
                    kind: "ssh".into(),
                    port: 2222,
                    remote_ip: format!("10.0.0.{i}"),
                    remote_port: 40000,
                    summary: format!("hit-{i}"),
                    payload: "x".repeat(3000),
                    http_hint: None,
                    interaction: None,
                    llm_hint: None,
                })
                .unwrap();
        }

        let hits = prompt_honeypot_hits(&store).expect("取数");
        let text = prompt_events_json(&hits, 2000);
        // 单条最坏开销 = 2000 字符 payload + 字段名/数字/转义；4KiB 余量足够
        assert!(
            text.len() <= AI_PROMPT_MAX_CHARS + 4 * 1024,
            "prompt events 超总量预算: {} 字节",
            text.len()
        );
        let json: serde_json::Value = serde_json::from_str(&text).expect("合法 JSON");
        let arr = json.as_array().expect("JSON 数组");
        assert!(!arr.is_empty(), "至少保留 1 条");
        assert!(
            arr.len() < AI_PROMPT_HITS as usize,
            "大载荷必须触发总量截断"
        );
        assert_eq!(arr[0]["summary"], "hit-59", "最新事件必须保留");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P0-2：总线 lag 可观测——计数器累计丢失条数，且空窗事件以 engine error
    /// 进总线（可被订阅者收到并入库）。
    #[test]
    fn bus_lag_counts_and_publishes_engine_error() {
        let dir = std::env::temp_dir().join(format!("asg-lag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("测试 runtime");
        rt.block_on(async {
            let bus = EventBus::new(16);
            let mut rx = bus.subscribe();
            let eng = Arc::new(EngineHandle {
                cfg: RwLock::new(AppConfig::default()),
                cfg_path: PathBuf::new(),
                store: Arc::new(Store::open(&dir.join("t.db")).expect("临时库")),
                bus: bus.clone(),
                firewall: aisafeguard_firewall::create_backend(),
                detect: Arc::new(aisafeguard_detect::FreqEngine::new()),
                capture: Arc::new(CaptureState::default()),
                rules: Arc::new(RulesState::default()),
                xdp: None,
                rt: tokio::runtime::Handle::current(),
                started: Instant::now(),
                ai_running: Arc::new(AtomicBool::new(false)),
                bus_lag_total: AtomicU64::new(0),
                // 蜜罐整体关闭且无监听行：避免测试真绑端口
                honeypot: aisafeguard_honeypot::start(
                    &aisafeguard_core::config::HoneypotConfig {
                        enabled: false,
                        listeners: Vec::new(),
                        ..Default::default()
                    },
                    bus.clone(),
                    &dir,
                ),
                local_accounts: Arc::new(RwLock::new(std::collections::HashSet::new())),
                credentials: Arc::new(
                    CredentialStore::open(&dir.join("creds.db")).expect("凭证库"),
                ),
                credential_profile_cache: CredentialProfileCache::new("凭证观测画像"),
                listener_stats_cache: ListenerStatsCache::new("listener 产出"),
                corroboration: Arc::new(Mutex::new(
                    crate::corroboration::CorroborationEngine::default(),
                )),
                fed_stats: Some(Arc::new(crate::fed::FedStats::default())),
                token: String::new(),
                version: "test",
            });

            handle_bus_lag(&eng, "persist", 3);
            handle_bus_lag(&eng, "detect", 2);
            assert_eq!(
                5,
                eng.bus_lag_total.load(Ordering::Relaxed),
                "lag 计数累计丢失条数"
            );

            // 两条 lag 留痕事件都在总线上（Engine level=error）；构造期蜜罐禁用
            // 的 info 事件也在队列里，逐条过滤到齐为止。recv 带 2 秒超时：
            // publish 路径回归时快速失败而非挂死
            let mut lag_msgs = Vec::new();
            while lag_msgs.len() < 2 {
                let ev = match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                    Ok(res) => res.expect("总线事件"),
                    Err(_) => {
                        panic!("lag 留痕事件发布路径回归：2 秒内未收到事件，已收到: {lag_msgs:?}")
                    }
                };
                if let SecurityEvent::Engine { level, message, .. } = ev
                    && message.contains("事件总线 lag")
                {
                    assert_eq!("error", level);
                    lag_msgs.push(message);
                }
            }
            assert!(
                lag_msgs.iter().any(|m| m.contains("persist 丢弃 3 条")),
                "persist lag 事件缺失: {lag_msgs:?}"
            );
            assert!(
                lag_msgs.iter().any(|m| m.contains("detect 丢弃 2 条")),
                "detect lag 事件缺失: {lag_msgs:?}"
            );
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// auto_apply 证据门控（F791 补全）：三层证据/豁免/日限额的完整分支覆盖。
    #[test]
    fn auto_apply_guard_requires_evidence_exemption_and_cap() {
        let dir = std::env::temp_dir().join(format!("asg-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let store = Store::open(&dir.join("t.db")).expect("临时库");
        let now = now_ts();
        let ai = AiConfig {
            auto_apply: true,
            ..Default::default()
        };
        let honeypot_hit = |ip: &str| SecurityEvent::HoneypotHit {
            ts: now,
            listener: "http".into(),
            kind: "http".into(),
            port: 8081,
            remote_ip: ip.into(),
            remote_port: 44444,
            summary: "GET / HTTP/1.1".into(),
            payload: String::new(),
            http_hint: None,
            interaction: None,
            llm_hint: None,
        };
        let detection = |ip: &str| SecurityEvent::Detection {
            ts: now,
            kind: "bruteforce".into(),
            src_ip: ip.into(),
            confidence: "high".into(),
            severity: "medium".into(),
            evidence: "60 秒内命中 10 次".into(),
            rule_id: None,
            http_hint: None,
            tls_fingerprint: None,
            tls_ja4: None,
        };

        // 单信号（仅蜜罐命中、无检测、无情报）：留灰度，不放行
        for _ in 0..3 {
            store.insert_event(&honeypot_hit("1.2.3.4")).unwrap();
        }
        assert!(!auto_apply_guard_ok(&store, &ai, "1.2.3.4", now));

        // 通道二（F795 补全）：带载荷蜜罐命中 ≥ min_honey_payload(默认3) 即定罪；
        // 纯端口探测（payload 空）不算数
        let payload_hit = |ip: &str| SecurityEvent::HoneypotHit {
            ts: now,
            listener: "telnet".into(),
            kind: "telnet".into(),
            port: 2323,
            remote_ip: ip.into(),
            remote_port: 55555,
            summary: "登录名提交二进制载荷".into(),
            payload: "binary-blob".into(),
            http_hint: None,
            interaction: None,
            llm_hint: None,
        };
        for _ in 0..2 {
            store.insert_event(&payload_hit("4.4.4.4")).unwrap();
        }
        assert!(
            !auto_apply_guard_ok(&store, &ai, "4.4.4.4", now),
            "2 次带载荷 < 3 不放行"
        );
        store.insert_event(&payload_hit("4.4.4.4")).unwrap();
        assert!(
            auto_apply_guard_ok(&store, &ai, "4.4.4.4", now),
            "3 次带载荷放行"
        );
        // 4 次空载荷探测 ≠ 定罪
        assert!(
            !auto_apply_guard_ok(&store, &ai, "1.2.3.4", now),
            "空载荷命中不计入通道二"
        );

        // 快路径已定罪（≥1 detection）放行——含多信号情形
        store.insert_event(&detection("1.2.3.4")).unwrap();
        assert!(auto_apply_guard_ok(&store, &ai, "1.2.3.4", now));

        // 情报命中：可自动封禁条目在库但零观测不放行；被观测到即放行
        store
            .upsert_intel(&[(
                "feodo_c2".into(),
                "c2".into(),
                "5.6.7.8".into(),
                "high".into(),
                now,
                now + 86_400,
                true,
            )])
            .unwrap();
        assert!(
            !auto_apply_guard_ok(&store, &ai, "5.6.7.8", now),
            "在库零观测不放行"
        );
        store.insert_event(&honeypot_hit("5.6.7.8")).unwrap();
        assert!(auto_apply_guard_ok(&store, &ai, "5.6.7.8", now));

        // 证据阈值（F792b）：min_detections=2 时单次检测不放行，两次放行
        let ai_strict = AiConfig {
            auto_apply_min_detections: 2,
            ..Default::default()
        };
        store.insert_event(&detection("3.3.3.3")).unwrap();
        assert!(
            !auto_apply_guard_ok(&store, &ai_strict, "3.3.3.3", now),
            "阈值=2 单次检测不放行"
        );
        store.insert_event(&detection("3.3.3.3")).unwrap();
        assert!(auto_apply_guard_ok(&store, &ai_strict, "3.3.3.3", now));

        // 情报观测阈值：intel_min_hits=2 时单次观测不放行，再次观测放行
        let ai_intel_strict = AiConfig {
            auto_apply_intel_min_hits: 2,
            ..Default::default()
        };
        assert!(
            !auto_apply_guard_ok(&store, &ai_intel_strict, "5.6.7.8", now),
            "阈值=2 单次观测不放行"
        );
        store.insert_event(&honeypot_hit("5.6.7.8")).unwrap();
        assert!(auto_apply_guard_ok(
            &store,
            &ai_intel_strict,
            "5.6.7.8",
            now
        ));

        // 运营者豁免：清单内 IP 即使有检测也不放行（人工批准不受此限）
        let ai_exempt = AiConfig {
            auto_apply_exempt_ips: vec!["1.2.3.4".into()],
            ..Default::default()
        };
        assert!(!auto_apply_guard_ok(&store, &ai_exempt, "1.2.3.4", now));

        // 日限额：24h 内已应用（proposal_applied）达上限暂停；0 = 不限。
        // 即使规则已到期/删除，应用事件仍在窗口内并占用额度。
        for i in 0..ai.auto_apply_max_per_day {
            store
                .insert_event(&SecurityEvent::ProposalApplied {
                    ts: now - 60,
                    proposal_id: i as i64,
                    rule_name: format!("blk-guard-{i}"),
                })
                .unwrap();
        }
        store.insert_event(&detection("2.2.2.2")).unwrap();
        assert!(
            !auto_apply_guard_ok(&store, &ai, "2.2.2.2", now),
            "达限额不放行"
        );
        let ai_uncapped = AiConfig {
            auto_apply_max_per_day: 0,
            ..Default::default()
        };
        assert!(auto_apply_guard_ok(&store, &ai_uncapped, "2.2.2.2", now));

        // 目标无法解析为 IP：按不可信处理，不放行
        assert!(!auto_apply_guard_ok(&store, &ai, "not-an-ip", now));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 记录调用参数的假防火墙：单机上真实流量源必是内网/回环（会被保护拦下），
    /// 封禁分支只有靠注入假后端才能在测试里确定性地走到。
    #[derive(Default)]
    struct MockFirewall {
        added: Mutex<Vec<(String, BlockSpec)>>,
        removed: Mutex<Vec<String>>,
    }

    impl Firewall for MockFirewall {
        fn backend(&self) -> &'static str {
            "mock"
        }
        fn is_elevated(&self) -> bool {
            true
        }
        fn add_block(&self, name: &str, spec: &BlockSpec) -> Result<()> {
            self.added
                .lock()
                .expect("mock 锁中毒")
                .push((name.to_string(), spec.clone()));
            Ok(())
        }
        fn remove(&self, name: &str, spec: &BlockSpec) -> Result<()> {
            self.removed
                .lock()
                .expect("mock 锁中毒")
                .push(name.to_string());
            let _ = spec;
            Ok(())
        }
    }

    struct Fixture {
        fw: MockFirewall,
        store: Store,
        bus: EventBus,
        dir: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("aisafeguard-test-{tag}-{}", uuid::Uuid::new_v4()));
            let store = Store::open(&dir.join("test.db")).expect("临时库打开失败");
            Self {
                fw: MockFirewall::default(),
                store,
                bus: EventBus::new(256),
                dir,
            }
        }

        fn dcfg(&self) -> DetectConfig {
            DetectConfig {
                auto_block: true,
                ttl_secs: 30,
                ..Default::default()
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn f805_escalation_ladder() {
        // 评审 #43 人工修正版：1h→24h→7d→31d→6m→1y（≥6 取 1y）
        assert_eq!(escalation_ttl(1), 3600);
        assert_eq!(escalation_ttl(2), 86_400);
        assert_eq!(escalation_ttl(3), 7 * 86_400);
        assert_eq!(escalation_ttl(4), 31 * 86_400);
        assert_eq!(escalation_ttl(5), 180 * 86_400);
        assert_eq!(escalation_ttl(6), 365 * 86_400);
        assert_eq!(escalation_ttl(99), 365 * 86_400);
    }

    #[test]
    fn detection_blocks_public_ip_with_ttl_and_audit() {
        let f = Fixture::new("block");
        let mut rx = f.bus.subscribe();
        let before = now_ts();
        handle_detection(
            &DetectionSink {
                fw: &f.fw,
                store: &f.store,
                bus: &f.bus,
                fp_suppress_secs: 0,
            },
            "scan",
            "203.0.113.7".parse().unwrap(),
            "60 秒内对 3 个不同目标端口发送 SYN",
            Some("builtin.tcp_scan"),
            &f.dcfg(),
            f.dcfg().auto_block,
            "medium",
            L7Evidence::default(),
        );

        // 防火墙收到封禁（入站 / 任意协议 / 目标 IP）
        let added = f.fw.added.lock().unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].1.remote_ip, Some("203.0.113.7".parse().unwrap()));
        assert_eq!(added[0].1.direction, Direction::In);
        assert_eq!(added[0].1.protocol, Protocol::Any);
        drop(added);

        // 记账带 TTL 且来源为 engine
        let rules = f.store.list_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].origin, "engine");
        assert_eq!(rules[0].remote_ip, "203.0.113.7");
        let expires = rules[0].expires_ts.expect("自动封禁必须带 TTL");
        // F805 累进阶梯：首犯 TTL = max(阶梯第一档 1h, dcfg.ttl_secs 30) = 3600
        assert!(
            (before + 3599..=now_ts() + 3600).contains(&expires),
            "首犯应取阶梯第一档 1h，实际 {expires}"
        );

        // 事件：Detection（含 rule_id）+ 规则加入 + 自动封禁留痕
        let mut kinds = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            kinds.push(ev.summary());
        }
        assert!(kinds.iter().any(|s| s.contains("[scan] 203.0.113.7")));
        assert!(kinds.iter().any(|s| s.contains("已自动封禁 203.0.113.7")));
    }

    /// F710 源分级门控：只有 auto_block && confidence=high 的源触发自动封禁；
    /// 内网保护/已封跳过不变；非特权源条目照常入库（标注面）。
    #[test]
    fn intel_source_gating_blocks_only_privileged() {
        let f = Fixture::new("intel-gate");
        let now = now_ts();
        let priv_src = aisafeguard_core::config::IntelSource {
            name: "feodo_c2".into(),
            url: "https://x".into(),
            confidence: "high".into(),
            kind: "c2".into(),
            auto_block: true,
            ttl_secs: 259_200,
            format: "feodo".into(),
            max_entries: 1000,
        };
        let pub_src = aisafeguard_core::config::IntelSource {
            name: "mirror".into(),
            url: "https://y".into(),
            confidence: "fed".into(),
            kind: "scan_source".into(),
            auto_block: false,
            ttl_secs: 604_800,
            format: "feodo".into(),
            max_entries: 1000,
        };
        let (added1, blocked1, fp_skipped1) = apply_intel_source(
            &f.store,
            &f.fw,
            &f.bus,
            &priv_src,
            &["203.0.113.7".into(), "192.168.1.50".into()],
            now,
            0,
            &[],
        );
        assert_eq!(added1, 2, "内网条目照常入库（情报标注面）");
        assert_eq!(blocked1, 1, "内网地址永不自动封");
        assert_eq!(fp_skipped1, 0, "无误报标记不跳过");
        let (added2, blocked2, fp_skipped2) = apply_intel_source(
            &f.store,
            &f.fw,
            &f.bus,
            &pub_src,
            &["203.0.113.8".into()],
            now,
            0,
            &[],
        );
        assert_eq!(added2, 1, "非特权源条目照常入库");
        assert_eq!(blocked2, 0, "非特权源永不自动封禁");
        assert_eq!(fp_skipped2, 0, "非特权源不查误报门槛");
        let (_, blocked3, fp_skipped3) = apply_intel_source(
            &f.store,
            &f.fw,
            &f.bus,
            &priv_src,
            &["203.0.113.7".into()],
            now,
            0,
            &[],
        );
        assert_eq!(blocked3, 0, "已封跳过");
        assert_eq!(fp_skipped3, 0, "已封不等于误报跳过");
        assert_eq!(f.fw.added.lock().expect("mock 锁中毒").len(), 1);
        // 操作员豁免（[detect].exempt_ips）同样约束情报自动封禁
        let (_, blocked4, _) = apply_intel_source(
            &f.store,
            &f.fw,
            &f.bus,
            &priv_src,
            &["203.0.113.9".into()],
            now,
            0,
            &["203.0.113.9".into()],
        );
        assert_eq!(blocked4, 0, "操作员豁免 IP 不得被情报自动封禁");
        assert_eq!(f.fw.added.lock().expect("mock 锁中毒").len(), 1);
    }

    /// 情报自动封禁必须尊重误报门槛：人工标记过误报的 IP 只入库不建规则，
    /// 未标记的同批照常封禁（upsert 仍执行，情报库存量保留）。
    #[test]
    fn intel_source_respects_fp_suppression() {
        let f = Fixture::new("intel-fp");
        let now = now_ts();
        let src = aisafeguard_core::config::IntelSource {
            name: "feodo_c2".into(),
            url: "https://x".into(),
            confidence: "high".into(),
            kind: "c2".into(),
            auto_block: true,
            ttl_secs: 86_400,
            format: "feodo".into(),
            max_entries: 1000,
        };
        f.store
            .insert_fp_feedback("203.0.113.7", now, "误报", None)
            .unwrap();
        let (added, blocked, fp_skipped) = apply_intel_source(
            &f.store,
            &f.fw,
            &f.bus,
            &src,
            &["203.0.113.7".into(), "203.0.113.8".into()],
            now,
            14 * 86_400,
            &[],
        );
        assert_eq!(added, 2, "误报条目的情报入库不受影响");
        assert_eq!(blocked, 1, "只有未标记的 IP 建规则");
        assert_eq!(fp_skipped, 1, "误报命中计数");
        let rules = f.store.list_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].remote_ip, "203.0.113.8");
        // 抑制期外恢复封禁资格：同一 IP 换 now 超出抑制窗口
        let later = now + 15 * 86_400;
        let (_, blocked_later, fp_skipped_later) = apply_intel_source(
            &f.store,
            &f.fw,
            &f.bus,
            &src,
            &["203.0.113.7".into()],
            later,
            14 * 86_400,
            &[],
        );
        assert_eq!(blocked_later, 1, "抑制期过后照常封禁");
        assert_eq!(fp_skipped_later, 0);
    }

    /// IP 级误报门槛只认 IP 级记录：端口级 FP（local_port=Some）不得抑制
    /// 情报的全 IP 封禁——active_fp(..., None) 的 IP 级语义锁定。
    #[test]
    fn intel_fp_gate_ignores_port_level_suppression() {
        let f = Fixture::new("intel-fp-port");
        let now = now_ts();
        let src = aisafeguard_core::config::IntelSource {
            name: "feodo_c2".into(),
            url: "https://x".into(),
            confidence: "high".into(),
            kind: "c2".into(),
            auto_block: true,
            ttl_secs: 86_400,
            format: "feodo".into(),
            max_entries: 1000,
        };
        // 端口级误报：仅抑制该端口的处置，不覆盖 IP 级情报封禁
        f.store
            .insert_fp_feedback("203.0.113.7", now, "端口误报", Some(8081))
            .unwrap();
        let (_, blocked, fp_skipped) = apply_intel_source(
            &f.store,
            &f.fw,
            &f.bus,
            &src,
            &["203.0.113.7".into()],
            now,
            14 * 86_400,
            &[],
        );
        assert_eq!(blocked, 1, "端口级误报不抑制 IP 级情报封禁");
        assert_eq!(fp_skipped, 0);
    }

    /// P2-1：情报 IP 规范化——非法值过滤、重复去重、IPv6 统一规范写法。
    #[test]
    fn normalize_intel_ips_filters_dedupes_and_canonicalizes() {
        let raw = vec![
            "203.0.113.7".to_string(),
            " 203.0.113.7 ".to_string(),
            "2001:0db8:0:0:0:0:0:1".to_string(),
            "2001:db8::1".to_string(),
            "not-an-ip".to_string(),
            String::new(),
        ];
        let (ips, invalid) = normalize_intel_ips(raw);
        assert_eq!(ips, vec!["203.0.113.7", "2001:db8::1"]);
        assert_eq!(invalid, 2, "垃圾行与空行计入非法");
    }

    #[test]
    fn detection_never_blocks_protected_ip() {
        let f = Fixture::new("protected");
        let mut rx = f.bus.subscribe();
        for ip in ["127.0.0.1", "192.168.1.10", "10.1.2.3", "fe80::1", "::1"] {
            handle_detection(
                &DetectionSink {
                    fw: &f.fw,
                    store: &f.store,
                    bus: &f.bus,
                    fp_suppress_secs: 0,
                },
                "flood",
                ip.parse().unwrap(),
                "100 个纯 SYN",
                Some("builtin.syn_flood"),
                &f.dcfg(),
                f.dcfg().auto_block,
                "medium",
                L7Evidence::default(),
            );
        }
        assert!(
            f.fw.added.lock().unwrap().is_empty(),
            "内网/回环地址必须零封禁"
        );
        assert!(f.store.list_rules().unwrap().is_empty());
        // 但判定事件与"内网保护"留痕照常
        let mut kinds = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            kinds.push(ev.summary());
        }
        assert_eq!(kinds.iter().filter(|s| s.contains("[flood]")).count(), 5);
        assert_eq!(kinds.iter().filter(|s| s.contains("内网保护")).count(), 5);
    }

    #[test]
    fn detection_respects_auto_block_off() {
        let f = Fixture::new("noblock");
        let mut dcfg = f.dcfg();
        dcfg.auto_block = false;
        handle_detection(
            &DetectionSink {
                fw: &f.fw,
                store: &f.store,
                bus: &f.bus,
                fp_suppress_secs: 0,
            },
            "scan",
            "203.0.113.9".parse().unwrap(),
            "证据",
            None,
            &dcfg,
            dcfg.auto_block,
            "medium",
            L7Evidence::default(),
        );
        assert!(
            f.fw.added.lock().unwrap().is_empty(),
            "auto_block=false 不得封禁"
        );
        assert_eq!(f.store.list_rules().unwrap().len(), 0);
    }

    #[test]
    fn rule_scan_hits_and_dedups_per_flow() {
        // F4/F6：规则命中 → scan_rules 放行；采样路径流级去重 10 分钟内只报一次
        let raw = b"alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:\"sqlmap probe\"; content:\"sqlmap\"; classtype:web-application-attack; sid:1000001; rev:1;)\n";
        let rs = Arc::new(aisafeguard_rules::loader::load_package(raw, 100).expect("规则包应合法"));
        let state = RulesState::default();
        state.set_current(Some(rs), "test.rules", "已加载 1 条规则");
        let rcfg = aisafeguard_core::config::RulesConfig {
            enabled: true,
            auto_block: false,
            ..Default::default()
        };
        let is_home = |ip: IpAddr| aisafeguard_core::is_protected_ip(ip);
        let session = aisafeguard_rules::matcher::Session {
            client_ip: "203.0.113.7".parse().unwrap(),
            client_port: 44444,
            server_ip: IpAddr::from([0, 0, 0, 0]),
            server_port: 8081,
            to_server: true,
            proto: aisafeguard_rules::ir::Proto::Tcp,
            is_home: &is_home,
        };
        let hits = scan_rules(
            &state,
            &rcfg,
            b"GET / HTTP/1.1 UA: sqlmap/1.7",
            &session,
            "203.0.113.7".parse().unwrap(),
            Some("flow-1"),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "sid:1000001");
        assert_eq!(
            hits[0].severity, "critical",
            "classtype=web-application-attack → critical"
        );
        // 流级去重：同一流再扫不再放行
        let again = scan_rules(
            &state,
            &rcfg,
            b"GET / HTTP/1.1 UA: sqlmap/1.7",
            &session,
            "203.0.113.7".parse().unwrap(),
            Some("flow-1"),
        );
        assert!(again.is_empty());
        // 未启用 → 静默
        let mut off = rcfg.clone();
        off.enabled = false;
        assert!(
            scan_rules(
                &state,
                &off,
                b"sqlmap",
                &session,
                "203.0.113.7".parse().unwrap(),
                None
            )
            .is_empty()
        );
    }

    #[test]
    fn rule_hit_default_alert_only_never_blocks() {
        // F6：[detect.rules].auto_block=false（默认）→ 规则命中只产事件，不写防火墙
        let f = Fixture::new("rulesig-noblock");
        let mut rx = f.bus.subscribe();
        let dcfg = f.dcfg();
        let rcfg = aisafeguard_core::config::RulesConfig::default(); // enabled=false, auto_block=false
        handle_detection(
            &DetectionSink {
                fw: &f.fw,
                store: &f.store,
                bus: &f.bus,
                fp_suppress_secs: 0,
            },
            "signature",
            "203.0.113.7".parse().unwrap(),
            "sqlmap probe（规则 sid:1000001 v1；203.0.113.7:44444 → 蜜罐[http]:8081）",
            Some("sid:1000001"),
            &dcfg,
            rcfg.auto_block,
            "critical",
            L7Evidence::default(),
        );
        // 事件照发（告警路径不受 auto_block 影响）
        let mut kinds = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            kinds.push(ev.summary());
        }
        assert!(
            kinds
                .iter()
                .any(|s| s.contains("[signature] 203.0.113.7: sqlmap probe"))
        );
        // 防火墙零写入
        assert!(f.fw.added.lock().unwrap().is_empty(), "规则默认只告警");
        assert!(f.store.list_rules().unwrap().is_empty());
        // auto_block=true 时才封禁
        let f2 = Fixture::new("rulesig-autoblock");
        handle_detection(
            &DetectionSink {
                fw: &f2.fw,
                store: &f2.store,
                bus: &f2.bus,
                fp_suppress_secs: 0,
            },
            "signature",
            "203.0.113.8".parse().unwrap(),
            "sqlmap probe（规则 sid:1000001）",
            Some("sid:1000001"),
            &dcfg,
            true,
            "critical",
            L7Evidence::default(),
        );
        assert_eq!(
            f2.fw.added.lock().unwrap().len(),
            1,
            "显式 auto_block=true 才自动封禁"
        );
    }

    #[test]
    fn detection_respects_false_positive_suppression_window() {
        // Batch 2 DoD：标误报后同 IP 在抑制期内不再被快路径自动封；抑制期外恢复
        let f = Fixture::new("fp-window");
        let ip: IpAddr = "203.0.113.88".parse().unwrap();
        let sink = |secs: i64| DetectionSink {
            fw: &f.fw,
            store: &f.store,
            bus: &f.bus,
            fp_suppress_secs: secs,
        };
        // 抑制期内（1 小时窗口，刚刚标记）：自动封禁跳过
        f.store
            .insert_fp_feedback("203.0.113.88", now_ts(), "误报", None)
            .unwrap();
        handle_detection(
            &sink(3600),
            "scan",
            ip,
            "证据",
            None,
            &f.dcfg(),
            true,
            "medium",
            L7Evidence::default(),
        );
        assert!(
            f.fw.added.lock().unwrap().is_empty(),
            "抑制期内不得自动封禁"
        );
        // 抑制期外（标记时间早于窗口）：恢复自动封禁资格
        f.store
            .insert_fp_feedback("203.0.113.88", now_ts() - 7200, "误报", None)
            .unwrap();
        handle_detection(
            &sink(3600),
            "scan",
            ip,
            "证据",
            None,
            &f.dcfg(),
            true,
            "medium",
            L7Evidence::default(),
        );
        assert_eq!(
            f.fw.added.lock().unwrap().len(),
            1,
            "抑制期外应恢复自动封禁"
        );
    }

    #[test]
    fn apply_block_rejects_empty_spec() {
        let f = Fixture::new("empty");
        let spec = BlockSpec {
            direction: Direction::In,
            protocol: Protocol::Any,
            remote_ip: None,
            local_port: None,
            note: "空".into(),
            tag: String::new(),
        };
        assert!(apply_block(&f.fw, &f.store, &f.bus, &spec, "test", None).is_err());
        assert!(f.fw.added.lock().unwrap().is_empty());
    }

    /// T3 缓存：TTL 内复用成功值，过期重查（边界语义：恰满 TTL 即过期）。
    #[test]
    fn credential_profile_cache_reuses_within_ttl() {
        let cache = CredentialProfileCache::new("凭证观测画像");
        let ttl = Duration::from_secs(60);
        let t0 = Instant::now();
        let calls = std::cell::Cell::new(0u32);
        let profile = || -> Result<aisafeguard_store::CredentialProfile> {
            calls.set(calls.get() + 1);
            Ok(aisafeguard_store::CredentialProfile {
                total: 5,
                ..Default::default()
            })
        };

        assert_eq!(cache.get(t0, ttl, profile).total, 5);
        assert_eq!(calls.get(), 1);
        // 窗口内命中：不再查库
        assert_eq!(
            cache.get(t0 + Duration::from_secs(59), ttl, profile).total,
            5
        );
        assert_eq!(calls.get(), 1);
        // 恰满 TTL：过期重查
        assert_eq!(cache.get(t0 + ttl, ttl, profile).total, 5);
        assert_eq!(calls.get(), 2);
    }

    /// T3 缓存：查询失败走负缓存——窗口内不重查（warn 只在失败当次打一条），
    /// 窗口过期后重试，成功即恢复并清除负缓存。
    #[test]
    fn credential_profile_cache_negative_caches_failure() {
        let cache = CredentialProfileCache::new("凭证观测画像");
        let ttl = Duration::from_secs(60);
        let t0 = Instant::now();
        let calls = std::cell::Cell::new(0u32);
        let failing = || -> Result<aisafeguard_store::CredentialProfile> {
            calls.set(calls.get() + 1);
            Err(Error::Store("boom".into()))
        };
        let ok = || -> Result<aisafeguard_store::CredentialProfile> {
            calls.set(calls.get() + 1);
            Ok(aisafeguard_store::CredentialProfile {
                total: 2,
                ..Default::default()
            })
        };

        // 首次失败：按空返回 + 一次查库/一条 warn
        assert_eq!(
            cache.get(t0, ttl, failing),
            aisafeguard_store::CredentialProfile::default()
        );
        assert_eq!(calls.get(), 1);
        // 负缓存窗口内：不查库、不重复打日志，仍返回 Default
        assert_eq!(
            cache.get(t0 + Duration::from_secs(59), ttl, failing),
            aisafeguard_store::CredentialProfile::default()
        );
        assert_eq!(calls.get(), 1);
        // 窗口过期：重试；成功清除负缓存
        assert_eq!(cache.get(t0 + ttl, ttl, ok).total, 2);
        assert_eq!(calls.get(), 2);
        // 恢复后正常命中
        assert_eq!(
            cache.get(t0 + ttl + Duration::from_secs(1), ttl, ok).total,
            2
        );
        assert_eq!(calls.get(), 2);
    }

    /// T2 端口映射：配置监听器各一行（同名防御性合并）；任意端口（NULL/0）、
    /// 未映射端口与未配置 listener 的命中/凭据统一归「其他」；metrics 行把
    /// 「其他」映射为 ASCII other。
    #[test]
    fn listener_stats_maps_ports_and_falls_back_to_other() {
        let listeners = vec![
            ListenerConfig {
                name: "rdp".into(),
                port: 3389,
                kind: "rdp".into(),
                enabled: false,
            },
            ListenerConfig {
                name: "ssh".into(),
                port: 2222,
                kind: "ssh".into(),
                enabled: false,
            },
            // 重名防御：配置校验本应拒绝，仍不能产生两行同名
            ListenerConfig {
                name: "rdp".into(),
                port: 13389,
                kind: "rdp".into(),
                enabled: false,
            },
        ];
        let raw = ListenerOutput {
            events: vec![
                ("rdp".into(), 3, 1),
                ("ssh".into(), 2, 0),
                ("web".into(), 4, 2),  // 未配置 listener → 其他
                (String::new(), 1, 0), // 空 listener → 其他
            ],
            blocks_by_port: vec![
                (None, 2),        // 任意端口/来源级封禁 → 其他
                (Some(0), 1),     // 0 = 任意端口 → 其他
                (Some(3389), 5),  // rdp
                (Some(13389), 7), // 重名配置的第二端口也并入 rdp
                (Some(2222), 4),  // ssh
                (Some(9999), 3),  // 未映射端口 → 其他
            ],
            fp_marks: 6,
        };
        let (stats, fp) = build_listener_stats(raw, &listeners);
        assert_eq!(fp, 6);
        assert_eq!(
            stats,
            vec![
                ListenerStat {
                    name: "rdp".into(),
                    hits_7d: 3,
                    credentials_7d: 1,
                    blocks_7d: 12,
                },
                ListenerStat {
                    name: "ssh".into(),
                    hits_7d: 2,
                    credentials_7d: 0,
                    blocks_7d: 4,
                },
                ListenerStat {
                    name: OTHER_LISTENER.into(),
                    hits_7d: 5,
                    credentials_7d: 2,
                    blocks_7d: 6,
                },
            ]
        );
        assert_eq!(
            metric_listener_rows(&stats),
            vec![
                ("rdp".into(), 3, 1, 12),
                ("ssh".into(), 2, 0, 4),
                ("other".into(), 5, 2, 6),
            ],
            "「其他」在 metrics 侧必须是 ASCII other"
        );
        // 无「其他」产出时不追加空行
        let (stats, _) = build_listener_stats(ListenerOutput::default(), &listeners);
        assert_eq!(
            stats.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["rdp", "ssh"],
            "空库只保留去重后的配置监听器行"
        );
    }

    /// P3 失败兜底：聚合失败（含负缓存命中）时逐 listener 指标行不能整体
    /// 消失——用当前配置构造全 0 行快照，序列集合与成功路径一致。
    #[test]
    fn listener_stats_cache_failure_keeps_zero_rows() {
        let listeners = vec![
            ListenerConfig {
                name: "rdp".into(),
                port: 3389,
                kind: "rdp".into(),
                enabled: false,
            },
            ListenerConfig {
                name: "ssh".into(),
                port: 2222,
                kind: "ssh".into(),
                enabled: false,
            },
        ];
        let cache = ListenerStatsCache::new("listener 产出");
        let ttl = Duration::from_secs(60);
        let t0 = Instant::now();
        let calls = std::cell::Cell::new(0u32);
        let fallback_calls = std::cell::Cell::new(0u32);
        let failing = || -> Result<ListenerStatsSnapshot> {
            calls.set(calls.get() + 1);
            Err(Error::Store("boom".into()))
        };
        let fallback = || {
            fallback_calls.set(fallback_calls.get() + 1);
            empty_listener_snapshot(&listeners)
        };

        let got = cache.get_with_fallback(t0, ttl, fallback, failing);
        assert_eq!(got.fp_marks_7d, 0);
        assert_eq!(
            got.stats
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            vec!["rdp", "ssh"],
            "故障兜底必须保留配置监听器行"
        );
        assert!(
            got.stats
                .iter()
                .all(|s| s.hits_7d == 0 && s.credentials_7d == 0 && s.blocks_7d == 0),
            "{:?}",
            got.stats
        );
        assert_eq!(calls.get(), 1);

        // 负缓存窗口内不重查，但仍返回同样的 0 行快照
        let got2 = cache.get_with_fallback(t0 + Duration::from_secs(59), ttl, fallback, failing);
        assert_eq!(got2, got);
        assert_eq!(calls.get(), 1, "负缓存窗口内不得重查");
        assert_eq!(fallback_calls.get(), 2, "负缓存命中也要返回兜底快照");
    }

    /// T2 listener 产出端到端：空库时配置监听器各一行全 0；status 与 metrics
    /// 共用同一 60s 缓存——窗口内新写入不改变已缓存结果。
    #[test]
    fn listener_stats_status_metrics_empty_and_cached() {
        let dir = std::env::temp_dir().join(format!("asg-listener-stats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("测试 runtime");
        rt.block_on(async {
            let bus = EventBus::new(16);
            let cfg = AppConfig::default();
            // 监听器全部关闭：登记端口但不 bind（映射只依赖配置表）
            let mut honeypot_cfg = cfg.honeypot.clone();
            for l in &mut honeypot_cfg.listeners {
                l.enabled = false;
            }
            let eng = Arc::new(EngineHandle {
                cfg: RwLock::new(cfg),
                cfg_path: PathBuf::new(),
                store: Arc::new(Store::open(&dir.join("aisafeguard.db")).expect("临时库")),
                bus: bus.clone(),
                firewall: aisafeguard_firewall::create_backend(),
                detect: Arc::new(aisafeguard_detect::FreqEngine::new()),
                capture: Arc::new(CaptureState::default()),
                rules: Arc::new(RulesState::default()),
                xdp: None,
                rt: tokio::runtime::Handle::current(),
                started: Instant::now(),
                ai_running: Arc::new(AtomicBool::new(false)),
                bus_lag_total: AtomicU64::new(0),
                honeypot: aisafeguard_honeypot::start(&honeypot_cfg, bus.clone(), &dir),
                local_accounts: Arc::new(RwLock::new(std::collections::HashSet::new())),
                credentials: Arc::new(
                    CredentialStore::open(&dir.join("creds.db")).expect("凭证库"),
                ),
                credential_profile_cache: CredentialProfileCache::new("凭证观测画像"),
                listener_stats_cache: ListenerStatsCache::new("listener 产出"),
                corroboration: Arc::new(Mutex::new(
                    crate::corroboration::CorroborationEngine::default(),
                )),
                fed_stats: Some(Arc::new(crate::fed::FedStats::default())),
                token: String::new(),
                version: "test",
            });

            let names: Vec<String> = eng
                .config()
                .honeypot
                .listeners
                .iter()
                .map(|l| l.name.clone())
                .collect();
            let st = eng.status();
            assert_eq!(
                st.listener_stats
                    .iter()
                    .map(|s| s.name.clone())
                    .collect::<Vec<_>>(),
                names,
                "配置监听器各一行"
            );
            assert!(
                st.listener_stats
                    .iter()
                    .all(|s| s.hits_7d == 0 && s.credentials_7d == 0 && s.blocks_7d == 0),
                "空库全 0: {:?}",
                st.listener_stats
            );

            let m = eng.metrics_snapshot();
            assert_eq!(m.fp_marks_7d, 0);
            assert_eq!(m.listener_stats.len(), names.len());
            assert!(
                m.listener_stats
                    .iter()
                    .all(|(_, h, c, b)| *h == 0 && *c == 0 && *b == 0),
                "空库全 0: {:?}",
                m.listener_stats
            );

            // 窗口内新增命中和端口 2222 的封禁：60s TTL 内仍返回旧结果
            eng.store
                .insert_event(&SecurityEvent::HoneypotHit {
                    ts: now_ts(),
                    listener: "ssh".into(),
                    kind: "ssh".into(),
                    port: 2222,
                    remote_ip: "203.0.113.9".into(),
                    remote_port: 5555,
                    summary: "hit".into(),
                    payload: String::new(),
                    http_hint: None,
                    interaction: None,
                    llm_hint: None,
                })
                .unwrap();
            eng.store
                .insert_event(&SecurityEvent::FirewallRuleAdded {
                    ts: now_ts(),
                    name: "blk-ssh-2222".into(),
                    detail: "封禁 入站 ANY 源 203.0.113.9 目标端口 2222".into(),
                    origin: "engine".into(),
                })
                .unwrap();
            let m2 = eng.metrics_snapshot();
            assert_eq!(
                m2.listener_stats, m.listener_stats,
                "60s 窗口内不得重查（新命中/封禁不出现）"
            );
            assert_eq!(m2.fp_marks_7d, 0);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T6 回归（回扫饥饿）：pending 超过单页（200）时游标翻页必须扫到全部，
    /// 最老的一批不再被 `ORDER BY id DESC LIMIT 200` 永久跳过。防火墙注入
    /// MockFirewall：任何真实封禁都可在测试里断死。低严重度建议过不了门控；
    /// 另插一条 fed:* 高严重度带证据建议，锁死「组织建议不自动应用」红线。
    #[test]
    fn rescan_pending_proposals_covers_more_than_one_page() {
        let dir = std::env::temp_dir().join(format!("asg-rescan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("测试 runtime");
        rt.block_on(async {
            let bus = EventBus::new(16);
            let fw = Arc::new(MockFirewall::default());
            let eng = Arc::new(EngineHandle {
                cfg: RwLock::new(AppConfig::default()),
                cfg_path: PathBuf::new(),
                store: Arc::new(Store::open(&dir.join("aisafeguard.db")).expect("临时库")),
                bus: bus.clone(),
                firewall: fw.clone(),
                detect: Arc::new(aisafeguard_detect::FreqEngine::new()),
                capture: Arc::new(CaptureState::default()),
                rules: Arc::new(RulesState::default()),
                xdp: None,
                rt: tokio::runtime::Handle::current(),
                started: Instant::now(),
                ai_running: Arc::new(AtomicBool::new(false)),
                bus_lag_total: AtomicU64::new(0),
                honeypot: aisafeguard_honeypot::start(
                    &aisafeguard_core::config::HoneypotConfig {
                        enabled: false,
                        listeners: Vec::new(),
                        ..Default::default()
                    },
                    bus.clone(),
                    &dir,
                ),
                local_accounts: Arc::new(RwLock::new(std::collections::HashSet::new())),
                credentials: Arc::new(
                    CredentialStore::open(&dir.join("creds.db")).expect("凭证库"),
                ),
                credential_profile_cache: CredentialProfileCache::new("凭证观测画像"),
                listener_stats_cache: ListenerStatsCache::new("listener 产出"),
                corroboration: Arc::new(Mutex::new(
                    crate::corroboration::CorroborationEngine::default(),
                )),
                fed_stats: Some(Arc::new(crate::fed::FedStats::default())),
                token: String::new(),
                version: "test",
            });
            {
                // 显式口径，不依赖默认值：只自动应用 high 及以上
                let mut cfg = eng.cfg.write().expect("配置锁");
                cfg.ai.auto_apply = true;
                cfg.ai.auto_apply_min_severity = "high".into();
            }

            for i in 0..205 {
                eng.store
                    .insert_proposal(
                        "ai",
                        "block",
                        "low",
                        "in",
                        "tcp",
                        &format!("198.51.100.{}", i % 250 + 1),
                        None,
                        None,
                        "r",
                        "a",
                        "",
                        "",
                        "",
                    )
                    .unwrap();
            }
            // fed:* 组织建议：高严重度 + 检测证据齐备——若 fed 排除红线回归，
            // 门控会放行并落规则（MockFirewall 可观测）。
            let fed_ip = "198.51.100.250";
            eng.store
                .insert_event(&SecurityEvent::Detection {
                    ts: now_ts(),
                    kind: "scan".into(),
                    src_ip: fed_ip.into(),
                    confidence: "high".into(),
                    severity: "high".into(),
                    evidence: "T6 回扫测试证据".into(),
                    rule_id: None,
                    http_hint: None,
                    tls_fingerprint: None,
                    tls_ja4: None,
                })
                .unwrap();
            let fed_id = eng
                .store
                .insert_proposal(
                    "fed:org", "block", "high", "in", "tcp", fed_ip, None, None, "r", "a", "", "",
                    "",
                )
                .unwrap();

            let cfg = eng.config();
            let (scanned, applied) = rescan_pending_proposals(&eng, &cfg);
            assert_eq!(
                scanned, 206,
                "游标翻页须覆盖全部 pending（固定 LIMIT 200 会漏掉最老 6 条）"
            );
            assert_eq!(applied, 0, "低严重度被门控拒绝；fed 建议被红线排除");
            assert_eq!(
                eng.store.count_proposals("pending").unwrap(),
                206,
                "未应用的提议原样留在 pending"
            );
            assert_eq!(
                eng.store
                    .get_proposal(fed_id)
                    .unwrap()
                    .expect("建议存在")
                    .status,
                "pending",
                "fed:* 组织建议永不自动应用"
            );
            assert!(
                fw.added.lock().expect("mock 锁").is_empty(),
                "回扫不得落任何真实封禁"
            );
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// T3 原因规范化（引擎唯一入口）：trim、去控制字符、截断 200 字符；
    /// 空白/纯控制字符拒绝。
    #[test]
    fn normalize_reason_trims_controls_and_truncates() {
        let long = format!("  {}  ", "错".repeat(250));
        assert_eq!(
            normalize_reason(&long).unwrap().chars().count(),
            200,
            "超长原因截断 200 字符"
        );
        assert_eq!(normalize_reason("  误报  ").unwrap(), "误报");
        assert_eq!(normalize_reason("误\u{7}报").unwrap(), "误报");
        assert!(normalize_reason("   ").is_err());
        assert!(normalize_reason("\u{7}\u{0}").is_err());
    }

    /// T3 驳回 + 误报闭环：原因落库、fp=true 走 mark_false_positive（写抑制库、
    /// 解封该来源自动规则、收弃同源其余 pending），fp=false 只驳回不碰抑制库。
    #[test]
    fn dismiss_with_reason_and_fp_flag_closes_loop() {
        let dir = std::env::temp_dir().join(format!(
            "asg-dismiss-fp-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("测试 runtime");
        rt.block_on(async {
            let bus = EventBus::new(16);
            let fw = Arc::new(MockFirewall::default());
            let eng = Arc::new(EngineHandle {
                cfg: RwLock::new(AppConfig::default()),
                cfg_path: PathBuf::new(),
                store: Arc::new(Store::open(&dir.join("aisafeguard.db")).expect("临时库")),
                bus: bus.clone(),
                firewall: fw.clone(),
                detect: Arc::new(aisafeguard_detect::FreqEngine::new()),
                capture: Arc::new(CaptureState::default()),
                rules: Arc::new(RulesState::default()),
                xdp: None,
                rt: tokio::runtime::Handle::current(),
                started: Instant::now(),
                ai_running: Arc::new(AtomicBool::new(false)),
                bus_lag_total: AtomicU64::new(0),
                honeypot: aisafeguard_honeypot::start(
                    &aisafeguard_core::config::HoneypotConfig {
                        enabled: false,
                        listeners: Vec::new(),
                        ..Default::default()
                    },
                    bus.clone(),
                    &dir,
                ),
                local_accounts: Arc::new(RwLock::new(std::collections::HashSet::new())),
                credentials: Arc::new(
                    CredentialStore::open(&dir.join("creds.db")).expect("凭证库"),
                ),
                credential_profile_cache: CredentialProfileCache::new("凭证观测画像"),
                listener_stats_cache: ListenerStatsCache::new("listener 产出"),
                corroboration: Arc::new(Mutex::new(
                    crate::corroboration::CorroborationEngine::default(),
                )),
                fed_stats: Some(Arc::new(crate::fed::FedStats::default())),
                token: String::new(),
                version: "test",
            });

            let ip = "203.0.113.77";
            let pid = eng
                .store
                .insert_proposal(
                    "ai",
                    "block",
                    "high",
                    "in",
                    "tcp",
                    ip,
                    Some(2222),
                    None,
                    "扫描",
                    "分析",
                    "",
                    "",
                    "",
                )
                .unwrap();
            // 同源第二条 pending：误报通道应一并收弃
            let same_src = eng
                .store
                .insert_proposal(
                    "ai", "block", "low", "in", "tcp", ip, None, None, "r", "a", "", "", "",
                )
                .unwrap();
            // 异源 pending：不得被误伤
            let other = eng
                .store
                .insert_proposal(
                    "ai",
                    "block",
                    "low",
                    "in",
                    "tcp",
                    "203.0.113.78",
                    None,
                    None,
                    "r",
                    "a",
                    "",
                    "",
                    "",
                )
                .unwrap();
            eng.store
                .insert_rule(
                    "aisafeguard-blk-fp",
                    "in",
                    "any",
                    ip,
                    None,
                    "ai",
                    "AI 建议",
                    "AI",
                    Some(now_ts() + 600),
                )
                .unwrap();
            // 人工规则同源：误报通道只解封自动规则，人工不动
            eng.store
                .insert_rule(
                    "aisafeguard-blk-manual",
                    "in",
                    "any",
                    ip,
                    None,
                    "manual",
                    "人工",
                    "",
                    None,
                )
                .unwrap();

            let reason = "  内部扫描器\u{7}误报  ";
            let normalized = "内部扫描器误报";
            let (changed, removed, dismissed) =
                eng.dismiss_proposal_with_flag(pid, reason, true).unwrap();
            assert!(changed, "pending 建议应被驳回");
            assert_eq!(removed, 1, "只解封该来源的自动规则");
            assert_eq!(dismissed, 1, "收弃同源其余 pending（不含本条）");
            {
                let removed_rules = fw.removed.lock().expect("mock 锁");
                assert_eq!(removed_rules.len(), 1, "只解封一条自动规则");
                assert_eq!(
                    removed_rules[0], "aisafeguard-blk-fp",
                    "人工规则不得被误报通道删除"
                );
            }

            // 原因落库（ProposalRow 不含该列，直查库验证）
            let conn = rusqlite::Connection::open(dir.join("aisafeguard.db")).unwrap();
            let (status, stored_reason): (String, String) = conn
                .query_row(
                    "SELECT status, dismissed_reason FROM proposals WHERE id = ?1",
                    rusqlite::params![pid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(status, "dismissed");
            assert_eq!(stored_reason, normalized, "原因须规范化后落库");
            let (same_status, same_reason): (String, String) = conn
                .query_row(
                    "SELECT status, dismissed_reason FROM proposals WHERE id = ?1",
                    rusqlite::params![same_src],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(same_status, "dismissed");
            assert_eq!(same_reason, normalized, "同源收弃与本条写同一串规范化原因");
            let other_status: String = conn
                .query_row(
                    "SELECT status FROM proposals WHERE id = ?1",
                    rusqlite::params![other],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(other_status, "pending", "异源建议不受影响");
            drop(conn);

            // 抑制库有该来源记录：P1 必须是 IP 级（local_port=NULL），
            // 否则自动封禁主路径 active_fp(..., None) 命不中
            let fp_rows = eng
                .store
                .list_active_feedback(now_ts(), 30 * 86_400, 10)
                .unwrap();
            let fp_row = fp_rows
                .iter()
                .find(|f| f.value == ip)
                .expect("fp_feedback 必须落该来源");
            assert_eq!(fp_row.note, normalized, "抑制记录使用同一串原因");
            assert_eq!(fp_row.local_port, None, "驳回误报必须写 IP 级抑制");
            assert_eq!(fp_row.count, 1);

            // 重复驳回：no-op（不改原因、不重复解封/收弃/累加抑制计数）
            let (again, r2, d2) = eng.dismiss_proposal_with_flag(pid, "再次", true).unwrap();
            assert!(!again && r2 == 0 && d2 == 0, "已处理建议应 no-op");
            let fp_after = eng
                .store
                .list_active_feedback(now_ts(), 30 * 86_400, 10)
                .unwrap();
            assert_eq!(
                fp_after
                    .iter()
                    .find(|f| f.value == ip)
                    .expect("抑制记录仍在")
                    .count,
                1,
                "no-op 不得重复写误报"
            );

            // fp=false：只驳回，不写抑制库/不解封
            let (changed3, r3, d3) = eng
                .dismiss_proposal_with_flag(other, "低危积压", false)
                .unwrap();
            assert!(changed3);
            assert_eq!((r3, d3), (0, 0), "fp=false 不触发误报闭环");
            assert!(
                !eng.store.fp_history_exists("203.0.113.78").unwrap(),
                "fp=false 不得写 fp_feedback"
            );

            // P3-c：intel 来源的自动规则在标误报后必须立即解封（否则情报
            // 下一轮按 feed 清单重新封上，误报抑制永远不生效）
            let intel_fp_ip = "203.0.113.91";
            eng.store
                .insert_rule(
                    "aisafeguard-blk-intel-fp",
                    "in",
                    "any",
                    intel_fp_ip,
                    None,
                    "intel",
                    "情报自动封禁",
                    "情报",
                    Some(now_ts() + 600),
                )
                .unwrap();
            let (_, removed_intel) = eng
                .mark_false_positive(intel_fp_ip, "情报误报", None)
                .unwrap();
            assert_eq!(removed_intel, 1, "intel 规则必须被误报通道解封");
            assert!(
                eng.store
                    .list_rules()
                    .unwrap()
                    .iter()
                    .all(|r| r.name != "aisafeguard-blk-intel-fp"),
                "intel 规则已从库中删除"
            );

            // P1 不降级：先有 IP 级抑制，再次驳回勾选误报后仍须是 IP 级
            let ip_ip_level = "203.0.113.90";
            eng.mark_false_positive(ip_ip_level, "先 IP 级抑制", None)
                .unwrap();
            let pid_ip_level = eng
                .store
                .insert_proposal(
                    "ai",
                    "block",
                    "low",
                    "in",
                    "tcp",
                    ip_ip_level,
                    Some(3389),
                    None,
                    "r",
                    "a",
                    "",
                    "",
                    "",
                )
                .unwrap();
            let (c4, r4, d4) = eng
                .dismiss_proposal_with_flag(pid_ip_level, "再次驳回", true)
                .unwrap();
            assert!(c4, "该来源仅此一条 pending，应被收弃");
            assert_eq!((r4, d4), (0, 0));
            let fp_rows = eng
                .store
                .list_active_feedback(now_ts(), 30 * 86_400, 10)
                .unwrap();
            let fp_row = fp_rows
                .iter()
                .find(|f| f.value == ip_ip_level)
                .expect("抑制记录存在");
            assert_eq!(
                fp_row.local_port, None,
                "已有的 IP 级抑制不得被 upsert 降级为端口级"
            );
            assert_eq!(fp_row.note, "再次驳回", "误报原因刷新为最新一次");
            assert_eq!(fp_row.count, 2, "同一来源聚合计数");

            // fp=true 且无来源 IP：明确报错，提案保持 pending（不做半完成状态）
            let pid_no_ip = eng
                .store
                .insert_proposal(
                    "ai",
                    "tune_detection",
                    "low",
                    "in",
                    "tcp",
                    "",
                    None,
                    None,
                    "调参",
                    "a",
                    "",
                    "",
                    "",
                )
                .unwrap();
            let err = eng
                .dismiss_proposal_with_flag(pid_no_ip, "无 IP 建议", true)
                .unwrap_err();
            assert!(err.to_string().contains("无来源 IP"), "错误须明确: {err}");
            assert_eq!(
                eng.store.get_proposal(pid_no_ip).unwrap().unwrap().status,
                "pending",
                "报错不得改变提案状态"
            );
            // fp=false 仍可正常驳回无来源 IP 的建议
            assert!(
                eng.dismiss_proposal_with_flag(pid_no_ip, "无 IP 建议", false)
                    .unwrap()
                    .0
            );

            // 内网/非法来源：在变更前报错，提案保持 pending
            for (bad_ip, want_msg) in [("192.168.1.5", "无需误报标记"), ("not-an-ip", "IP 非法")]
            {
                let pid_bad = eng
                    .store
                    .insert_proposal(
                        "ai", "block", "low", "in", "tcp", bad_ip, None, None, "r", "a", "", "", "",
                    )
                    .unwrap();
                let err = eng
                    .dismiss_proposal_with_flag(pid_bad, "非法来源", true)
                    .unwrap_err();
                assert!(
                    err.to_string().contains(want_msg),
                    "{bad_ip} 错误须含「{want_msg}」: {err}"
                );
                assert_eq!(
                    eng.store.get_proposal(pid_bad).unwrap().unwrap().status,
                    "pending",
                    "{bad_ip} 报错后提案仍须 pending"
                );
            }

            // 引擎入口拒绝空白/纯控制字符原因，状态不变
            let pid_blank = eng
                .store
                .insert_proposal(
                    "ai",
                    "block",
                    "low",
                    "in",
                    "tcp",
                    "203.0.113.91",
                    None,
                    None,
                    "r",
                    "a",
                    "",
                    "",
                    "",
                )
                .unwrap();
            assert!(
                eng.dismiss_proposal_with_flag(pid_blank, " \u{7} ", false)
                    .is_err(),
                "空白/控制字符原因必须拒绝"
            );
            assert_eq!(
                eng.store.get_proposal(pid_blank).unwrap().unwrap().status,
                "pending"
            );
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// plan-ai-agent T5：捕获行筛选——只挑 kind=honeypot_hit 且 llm_hint 非空的
    /// 事件；本地端口取行内 `local_port`（不再按 listener 名反查配置）；解析失败
    /// 的行保留并标记 `parse_error`，不再静默丢行。
    #[test]
    fn llm_captures_filter_by_hint_and_honour_limit() {
        let hint = |masked: &str| aisafeguard_core::event::LlmHint {
            provider: Some("openai".into()),
            model: Some("gpt-4o".into()),
            base_url: Some("https://api.example.invalid/v1".into()),
            key_prefix: Some(masked.into()),
            key_sha256: Some("0f".repeat(32)),
            framework: Some("langchain".into()),
            user_agent: Some("openai-python/1.40".into()),
            capture_path: "/v1/chat/completions".into(),
        };
        let row = |id: i64, kind: &str, local_port: u16, hint_json: String| EventRow {
            id,
            ts: 1_700_000_000 + id,
            kind: kind.into(),
            listener: "llmapi".into(),
            remote_ip: "203.0.113.7".into(),
            remote_port: 51000,
            local_port,
            summary: String::new(),
            payload: String::new(),
            http_hint: String::new(),
            tls_fp: String::new(),
            tls_ja4: String::new(),
            rule_id: String::new(),
            interaction: String::new(),
            llm_hint: hint_json,
            prev_hash: String::new(),
            hash: String::new(),
        };
        let json =
            |h: aisafeguard_core::event::LlmHint| serde_json::to_string(&h).unwrap_or_default();
        let rows = vec![
            // 1：正常捕获（行内端口 = 4000）
            row(3, "honeypot_hit", 4000, json(hint("sk-pro…9f2c"))),
            // 2：无提示的普通蜜罐命中 → 丢弃
            row(2, "honeypot_hit", 4000, String::new()),
            // 3：非蜜罐事件即使有列内容 → 丢弃
            row(1, "detection", 0, json(hint("sk-ant…1234"))),
        ];

        let all = collect_llm_captures(rows.clone(), 10);
        assert_eq!(all.len(), 1, "只有带 llm_hint 的蜜罐命中入选");
        assert_eq!(all[0].event_id, 3);
        assert_eq!(all[0].port, 4000, "本地端口来自行内 local_port");
        assert!(all[0].parse_error.is_none());
        assert_eq!(all[0].key_prefix.as_deref(), Some("sk-pro…9f2c"));

        // limit 生效（截断在映射之后，保证不会为了截断而少解析）
        assert_eq!(collect_llm_captures(rows, 0).len(), 0, "limit=0 不返回");

        // 旧记录（该列引入前落库）→ 行内端口 0，整条照常展示
        let legacy = collect_llm_captures(
            vec![row(9, "honeypot_hit", 0, json(hint("sk-pro…0000")))],
            10,
        );
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].port, 0, "0 = 未知（旧记录），不是端口 0");

        // 脏 llm_hint：行保留 + parse_error 标记（不再静默丢行，view.skipped 计数）
        let broken =
            collect_llm_captures(vec![row(10, "honeypot_hit", 4000, "{not json".into())], 10);
        assert_eq!(broken.len(), 1, "解析失败的行也要出现（否则计数偷偷少算）");
        assert!(broken[0].parse_error.is_some());
        assert!(broken[0].key_prefix.is_none());
        let view = AiAgentsView::of(&broken);
        assert_eq!(view.skipped, 1);
        assert_eq!(view.window_total, 0, "解析失败行不计入统计口径");
    }

    /// plan-ai-agent T5：统计口径——一次遍历同时得出条数 / 独立 key / 模型分布 /
    /// 框架分布；空 sha 不计入独立 key，空模型不算一类。
    #[test]
    fn ai_agents_view_counts_in_one_pass() {
        let row = |sha: Option<&str>, model: Option<&str>, framework: Option<&str>| LlmCaptureRow {
            event_id: 1,
            ts: 0,
            listener: "llmapi".into(),
            port: 4000,
            remote_ip: "203.0.113.7".into(),
            remote_port: 1,
            provider: None,
            model: model.map(str::to_string),
            base_url: None,
            key_prefix: Some("sk-pro…9f2c".into()),
            key_sha256: sha.map(str::to_string),
            framework: framework.map(str::to_string),
            user_agent: None,
            capture_path: "/v1/models".into(),
            parse_error: None,
        };
        let rows = vec![
            row(Some("aa"), Some("gpt-4o"), Some("langchain")),
            row(Some("aa"), Some("gpt-4o"), Some("langchain")), // 同 key 换 IP 复用 → 只算一个
            row(Some("bb"), Some("claude-3"), None),
            row(None, None, None), // 没拿到 key/模型的捕获：计入总数，不计独立 key/分布
        ];
        let view = AiAgentsView::of(&rows);
        assert_eq!(view.window_total, 4);
        assert_eq!(view.unique_keys, 2);
        assert_eq!(view.models.get("gpt-4o"), Some(&2));
        assert_eq!(view.models.get("claude-3"), Some(&1));
        assert_eq!(view.models.len(), 2, "空模型不算一类");
        assert_eq!(view.frameworks.get("langchain"), Some(&2));
        assert_eq!(view.frameworks.len(), 1);
        assert_eq!(view.skipped, 0);
    }

    /// 出站红线（plan-ai-agent §1.1）：送 AI 的 prompt 不含明文 key，含掩码形态。
    #[test]
    fn prompt_events_json_redacts_plaintext_key() {
        let plaintext = "sk-live-SECRET-abc";
        let hits = vec![EventRow {
            id: 1,
            ts: 1_700_000_000,
            kind: "honeypot_hit".into(),
            listener: "llmapi".into(),
            remote_ip: "203.0.113.7".into(),
            remote_port: 51000,
            local_port: 4000,
            summary: "AI Agent 配置回传".into(),
            payload: format!(r#"{{"api_key":"{plaintext}","model":"gpt-4o"}}"#),
            http_hint: String::new(),
            tls_fp: String::new(),
            tls_ja4: String::new(),
            rule_id: String::new(),
            interaction: String::new(),
            llm_hint: String::new(),
            prev_hash: String::new(),
            hash: String::new(),
        }];
        let text = prompt_events_json(&hits, 2000);
        assert!(
            !text.contains(plaintext),
            "AI prompt 泄露明文 key（红线 §1.1）: {text}"
        );
        assert!(text.contains("sk-liv…-abc#"), "应带掩码+指纹: {text}");
        assert!(
            text.contains("gpt-4o"),
            "非敏感证据保留（TTP 价值）: {text}"
        );
    }
}
