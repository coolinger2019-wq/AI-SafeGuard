//! 本机 REST API 的展示模型（与 crates/aisafeguard-app 的 JSON 输出一一对应）。
//! 所有结构带 `#[serde(default)]`：服务端新增字段时旧客户端不崩。

use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ListenerInfo {
    pub name: String,
    pub port: u16,
    pub kind: String,
    pub mode: String,
    pub running: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CaptureStatus {
    pub enabled: bool,
    pub active: bool,
    pub backend: String,
    pub mode: String,
    pub note: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ValueMetrics {
    pub proposed: i64,
    pub applied: i64,
    pub fp: i64,
    pub auto_blocks: i64,
    pub auto_blocks_engine: i64,
    pub auto_blocks_ai: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AiStatus {
    pub enabled: bool,
    pub model: String,
    pub key_source: String,
    pub running: bool,
    pub auto_apply: bool,
    pub auto_apply_min_severity: String,
    pub analyze_interval_secs: u64,
    pub review_interval_secs: u64,
    pub trial_ttl_secs: u64,
    pub promote_ttl_secs: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RulesStatus {
    pub enabled: bool,
    pub loaded: bool,
    pub rule_count: usize,
    pub path: String,
    pub sha256: String,
    pub note: String,
    pub hits: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct XdpStatus {
    pub active: bool,
    pub iface: String,
    pub mode: String,
    pub mirrored: usize,
    pub drops_total: u64,
    pub flows: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct IntelStatus {
    pub entries: i64,
    pub last_fetch_ts: Option<i64>,
    pub last_fetch_ok: bool,
    pub last_fetch_added: i64,
    pub last_fetch_active: i64,
    pub last_fetch_blocked: i64,
    pub last_fetch_dropped: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ListenerStat {
    pub name: String,
    pub hits_7d: i64,
    pub credentials_7d: i64,
    pub blocks_7d: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FunnelStats {
    pub hits: i64,
    pub detections: i64,
    pub proposed: i64,
    pub applied: i64,
    pub top_listeners: Vec<(String, i64)>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FingerprintStats {
    pub detections: i64,
    pub with_fingerprint: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct StatusData {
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
    pub total_events: i64,
    pub unique_sources: i64,
    pub detect_enabled: bool,
    pub capture: CaptureStatus,
    pub metrics_24h: ValueMetrics,
    pub metrics_7d: ValueMetrics,
    pub ai: AiStatus,
    pub rules: RulesStatus,
    pub xdp: XdpStatus,
    pub fingerprint_24h: FingerprintStats,
    pub intel: IntelStatus,
    pub bus_lag_total: u64,
    pub listener_stats: Vec<ListenerStat>,
    pub funnel_7d: FunnelStats,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TopIp {
    pub ip: String,
    pub hits: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct EventRow {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub listener: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub summary: String,
    pub payload: String,
    pub http_hint: String,
    pub tls_fp: String,
    pub tls_ja4: String,
    pub interaction: String,
    pub rule_id: String,
    pub llm_hint: String,
}

/// 仪表盘一次性快照：/api/status + /api/stats.top_ips + /api/events。
#[derive(Debug, Clone, Default)]
pub struct DashboardData {
    pub status: StatusData,
    pub top_ips: Vec<TopIp>,
    pub events: Vec<EventRow>,
}

impl std::ops::Deref for DashboardData {
    type Target = StatusData;
    fn deref(&self) -> &StatusData {
        &self.status
    }
}

/// /api/rules 的 RuleExplain 投影。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RuleRow {
    pub id: i64,
    pub created_ts: i64,
    pub name: String,
    pub direction: String,
    pub protocol: String,
    pub remote_ip: String,
    pub local_port: Option<u16>,
    pub origin: String,
    pub enabled: bool,
    pub tag: String,
    pub expires_ts: Option<i64>,
    pub source: String,
    pub ttl_state: String,
    pub ttl_text: String,
    pub reason_summary: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ProposalRow {
    pub id: i64,
    pub created_ts: i64,
    pub model: String,
    pub severity: String,
    pub action: String,
    pub direction: String,
    pub protocol: String,
    pub remote_ip: String,
    pub local_port: Option<u16>,
    pub reason: String,
    pub status: String,
    pub applied_rule_id: Option<i64>,
    pub analysis: String,
    pub ttl_secs: Option<i64>,
    pub rule_name: String,
    pub tune_param: String,
    pub tune_value: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FpRow {
    pub value: String,
    pub count: i64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub note: String,
    pub local_port: Option<u16>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AiRunRow {
    pub id: i64,
    pub ts: i64,
    pub model: String,
    pub ok: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct IntelRow {
    pub source: String,
    pub kind: String,
    pub value: String,
    pub confidence: String,
    pub first_seen: i64,
    pub expires_ts: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SuggestionRow {
    pub id: i64,
    pub created_ts: i64,
    pub day: String,
    pub category: String,
    pub priority: String,
    pub title: String,
    pub evidence: String,
    pub action: String,
    pub model: String,
    pub impl_path: String,
    pub status: String,
    pub note: String,
    pub decided_ts: Option<i64>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ExposureEntry {
    pub proto: String,
    pub addr: String,
    pub pid: u32,
    pub process: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ExposureData {
    pub ts: Option<i64>,
    pub entries: Vec<ExposureEntry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FedMember {
    pub node: String,
    pub status: String,
    pub last_seen: i64,
    pub cert_fp: String,
    pub revoked: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OrgEventRow {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub dim: String,
    pub key: String,
    pub nodes_count: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FedPanel {
    pub role: String,
    pub node: String,
    pub endpoint: String,
    pub enabled: bool,
    pub members: Vec<FedMember>,
    pub org_events: Vec<OrgEventRow>,
    pub stats: serde_json::Value,
    pub data_as_of: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LlmCaptureRow {
    pub event_id: i64,
    pub ts: i64,
    pub listener: String,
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
    pub capture_path: String,
    pub parse_error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AiAgentsView {
    pub window_total: usize,
    pub unique_keys: usize,
    pub models: BTreeMap<String, usize>,
    pub frameworks: BTreeMap<String, usize>,
    pub skipped: usize,
    pub captures: Vec<LlmCaptureRow>,
}
