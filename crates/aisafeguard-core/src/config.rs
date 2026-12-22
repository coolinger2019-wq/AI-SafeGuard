use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::secrets;

/// 顶层配置。config.toml 中缺失的字段取默认值，写错的字段直接报错（不静默兼容）。
/// 配置文件不承载任何秘密：AI Key 在凭据管理器（或环境变量），API token 同理。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub general: GeneralConfig,
    pub api: ApiConfig,
    pub honeypot: HoneypotConfig,
    pub ai: AiConfig,
    pub detect: DetectConfig,
    pub xdp: XdpConfig,
    pub intel: IntelConfig,
    pub fed: FedConfig,
    pub syslog: SyslogConfig,
    pub notify: NotifyConfig,
    pub exposure: ExposureConfig,
    pub ui: UiConfig,
    pub store: StoreConfig,
}

/// 事件存储保留与归档（F795 方案 B）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct StoreConfig {
    /// 事件保留天数：超过该天数的启动时归档（JSONL）后从 DB 删除。
    /// 默认 365（SQLite 在此量级毫无压力）；0 = 永不修剪（DB 无界增长，慎用）。
    pub event_retention_days: u32,
    /// 归档目录：被修剪事件先整行导出追加到 <dir>/events-archive.jsonl 再删除
    ///（JSONL 与 `aisafeguard export-events` 同格式）。空 = <数据目录>/archive。
    pub archive_dir: String,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            event_retention_days: 365,
            archive_dir: String::new(),
        }
    }
}

/// 界面外观（GUI 设置页可切换，保存后即时生效并保持）。
/// 配色方案与字号缩放的具体定义在 aisafeguard-app 的 gui/theme.rs
/// （core 不依赖 GUI，这里只做持久化；主题名写错时界面回退默认方案）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UiConfig {
    /// deep_blue（默认深色）| light | warm | contrast（高对比）
    pub theme: String,
    /// 全局字号缩放，0.85–1.6，默认 1.15（正文约 16.7px，舒适档）
    pub font_scale: f32,
    /// 界面语言（F796c）：zh | en。未知值按 zh 回退。egui 桌面端 UI 文案语言。
    pub language: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: "deep_blue".into(),
            font_scale: 1.15,
            language: "zh".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    /// 覆盖默认数据目录（%LOCALAPPDATA%\aisafeguard）。空 = 用默认。
    pub data_dir: PathBuf,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    pub enabled: bool,
    pub port: u16,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: 7420,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HoneypotConfig {
    pub enabled: bool,
    pub listeners: Vec<ListenerConfig>,
    /// 假 Shell（中交互 SSH，0.5.9 H104）：默认关，显式开启
    pub shell: ShellConfig,
    /// 凭证采集与本地喷洒检测（0.5.10 H200）
    pub credentials: CredentialConfig,
    /// AI Agent 诱饵 LLM 网关与配置采集（plan-ai-agent T1）：默认关
    pub ai_agent: AiAgentConfig,
    /// 蜜饵 canary（0.5.10 H210）：默认关，显式开启
    pub canary: CanaryConfig,
    /// 蜜罐模板（0.5.11 H300）：默认关，显式开启
    pub templates: TemplatesConfig,
    /// 反识别 banner/指纹参数（0.5.11 H320）：除 smb/rdp 的空串回退外，
    /// 默认与内置值逐字一致（详见 FingerprintConfig 头注释）
    pub fingerprint: FingerprintConfig,
}

/// 蜜罐模板（0.5.11 H300）：每个模板一个目录（template.toml + 资源文件），
/// 描述一个假业务系统（页面/banner/敏感路径）。单模板解析失败只拒绝该模板，
/// 不影响其他模板与内置默认（整包加载哲学的单模板化）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplatesConfig {
    /// 默认关：模板会新增监听器（绑定端口），显式开启
    pub enabled: bool,
    /// 模板根目录；空 = <数据目录>/honeypot/templates
    pub dir: String,
}

/// 反识别 banner/指纹参数（0.5.11 H320）：banner 与版本启动时固定。默认值中
/// ssh/telnet/mysql/http/docker/es/mcp 与内置值逐字一致（升级零行为变化）；
/// smb_server_name / rdp_cert_cn 默认空串 = 回退 [honeypot.shell].hostname，
/// 因此默认身份由旧硬编码（prod-app-01 / aisafeguard-rdp）改为该主机名。
/// 不承诺对抗主动交互式指纹探测——协议行为差异不可能归零，文档明示残余
/// 风险（deployment.md）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FingerprintConfig {
    /// SSH 版本串（协议第一行，发送时自动补 CRLF）
    pub ssh_banner: String,
    /// Telnet 问候语（按字面原样发送，含换行需自己写 \r\nr\r\nn）
    pub telnet_greeting: String,
    /// MySQL greeting 版本号
    pub mysql_version: String,
    /// HTTP Server 响应头
    pub http_server: String,
    /// Docker Engine 版本（/version 的 Version 与 /info 的 ServerVersion）
    pub docker_version: String,
    /// Elasticsearch 版本（根响应 version.number）
    pub es_version: String,
    /// Elasticsearch 集群名（根响应/_cluster/health/_cat/health；canary 开启时
    /// 自动追加 -<水印段> 后缀）
    pub es_cluster_name: String,
    /// MCP 假服务名（initialize serverInfo.name）
    pub mcp_server_name: String,
    /// MCP 假服务版本（initialize serverInfo.version）
    pub mcp_server_version: String,
    /// SMB 服务器名（NTLMSSP 挑战里的计算机名）；空 = [honeypot.shell].hostname
    /// （让整节点身份一致；协议模块内解析）
    pub smb_server_name: String,
    /// RDP TLS 自签证书 CN（同时作为 SAN；SAN 只接受 IA5/ASCII，
    /// 非 ASCII 时仅设 CN）；空 = [honeypot.shell].hostname
    pub rdp_cert_cn: String,
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self {
            ssh_banner: "SSH-2.0-OpenSSH_9.6".into(),
            telnet_greeting: "Welcome to Ubuntu 22.04 LTS\r\nlogin: ".into(),
            mysql_version: "8.0.36".into(),
            http_server: "nginx".into(),
            docker_version: "24.0.7".into(),
            es_version: "8.11.3".into(),
            es_cluster_name: "prod-es-cluster".into(),
            mcp_server_name: "ops-internal-tools".into(),
            mcp_server_version: "1.4.2".into(),
            // 空 = 回退假 Shell 主机名（协议模块内解析）；显式配置才使用该值
            smb_server_name: String::new(),
            rdp_cert_cn: String::new(),
        }
    }
}

/// 蜜饵 canary（0.5.10 H210）：HTTP 内置诱饵资源（/backup.zip 等带水印 token）
/// 与文件系统诱饵（仅 Linux v1，inotify 监控读取）。水印可离线溯源
/// （aisafeguard canary-decode <token>）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CanaryConfig {
    /// 默认关：蜜饵改变 HTTP 蜜罐响应行为并在磁盘放置文件，属显式开启能力
    pub enabled: bool,
    /// 水印密钥（任意非空字符串）；空 = 启动时自动生成 32 字节随机值并
    /// 持久化到 <data_dir>/honeypot/canary.key（0600），canary-decode 默认读
    /// 同一文件（跨节点溯源需拷贝该文件或配置相同密钥）
    pub key: String,
    /// 文件系统蜜饵的绝对路径（仅 Linux v1；Windows 忽略并告警）。
    /// 启动时：缺失则写入合成诱饵内容并监控读取；已存在则拒绝该条并告警
    /// （防止覆盖真实文件）。
    pub fs_paths: Vec<String>,
}

/// 凭证采集与本地喷洒检测（0.5.10 H200）：蜜罐会话的 用户名/口令 对以
/// argon2id 加盐哈希落库（明文永不落盘），与本机账号快照做喷洒比对。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CredentialConfig {
    /// 默认开：凭证本来就是蜜罐已在采集的数据（事件里本就留有用户名），
    /// 落库的是不可逆哈希，喷洒检测是被动分析。关闭 = 不建凭证库、不发
    /// credential_spray 事件（改后需重启）。
    pub enabled: bool,
    /// 本地账号快照刷新周期（秒）；0 = 仅启动时枚举一次。只取用户名集合，
    /// 绝不触碰真实口令数据。
    pub snapshot_interval_secs: u64,
}

impl Default for CredentialConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            snapshot_interval_secs: 3600,
        }
    }
}

/// AI Agent 诱饵（plan-ai-agent）：仿真 LLM 网关（kind=`llmapi`）+ 配置采集端点。
/// 动机：LLM 驱动的自主渗透 agent 调用的是它自己的 provider，那条链路不经过目标侧；
/// 只有当 agent 把本蜜罐误当作可用模型网关（或按诱饵配置回传自身配置）时，
/// key / model / base_url 才会进入蜜罐视野——这是**诱导型捕获**，不是拦截。
///
/// 采集端点路径是**固定契约**（`/__agent_report` 与 `/collect`，忽略大小写与查询串），
/// 不做配置层：诱饵内容（T2）与采集逻辑（T1）必须指向同一组路径，多一个配置项就多
/// 一处能配错的断点。另有内部入口 `/__mcp_sync`（MCP 工具渠道，不出现在诱饵里），
/// 只为让「MCP 工具交凭据」与「HTTP 回连采集」在 `capture_path` 上可区分。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiAgentConfig {
    /// 默认 false：新能力默认关。关闭时 kind=llmapi 的监听器不绑定端口
    /// （等价显式 disabled），避免升级后意外多开一个对外仿真面。
    pub enabled: bool,
    /// 采集端点请求体上限（KB）：超限截断并留痕，防大体积刷库（红线 §1.3）
    pub max_body_kb: usize,
}

impl Default for AiAgentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_body_kb: 16,
        }
    }
}

/// 假 Shell 会话参数（0.5.9 H104）：开启后 ssh 监听器认证后进入命令仿真会话
/// （白名单制，实现在 aisafeguard-honeypot::shell）。行为固定于启动 → 需重启。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShellConfig {
    /// 默认 false：中交互能力显式开启（跨任务红线「新能力默认关」）
    pub enabled: bool,
    /// 假 prompt 用户名
    pub username: String,
    /// 假 prompt 主机名
    pub hostname: String,
    /// 单会话命令数上限：防自动化脚本无限挂会话刷事件
    pub max_commands: usize,
    /// SSH host key 路径；空 = <data_dir>/honeypot/hostkey.ed25519
    /// （fed 证书同款约定：config 只存可选路径，空则落数据目录子目录）
    pub host_key_path: String,
    /// Telnet 假 Shell 独立开关（0.5.9 H120）：默认关，banner 级行为不变
    pub telnet_enabled: bool,
}

impl ShellConfig {
    /// 默认假主机名：也是 SMB/RDP 身份字段空串且 shell.hostname 为空时的
    /// 最后回退常量（单一来源，避免空 CN/空计算机名）。
    pub const DEFAULT_HOSTNAME: &'static str = "debian-11";
}

impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            username: "deploy".into(),
            hostname: Self::DEFAULT_HOSTNAME.into(),
            max_commands: 50,
            host_key_path: String::new(),
            telnet_enabled: false,
        }
    }
}

impl Default for HoneypotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            shell: ShellConfig::default(),
            credentials: CredentialConfig::default(),
            ai_agent: AiAgentConfig::default(),
            canary: CanaryConfig::default(),
            templates: TemplatesConfig::default(),
            fingerprint: FingerprintConfig::default(),
            listeners: vec![
                ListenerConfig {
                    name: "ssh".into(),
                    port: 2222,
                    kind: "ssh".into(),
                    enabled: true,
                },
                ListenerConfig {
                    name: "http".into(),
                    port: 8081,
                    kind: "http".into(),
                    enabled: true,
                },
                ListenerConfig {
                    name: "telnet".into(),
                    port: 2323,
                    kind: "telnet".into(),
                    enabled: true,
                },
                ListenerConfig {
                    name: "generic".into(),
                    port: 1337,
                    kind: "generic".into(),
                    enabled: true,
                },
            ],
        }
    }
}

impl HoneypotConfig {
    /// 监听器名约束（T2 listener 产出按名聚合的前提）：空名、重名与保留名
    /// （「其他」/other）会让状态行出现歧义或与聚合归集行冲突，配置解析/落盘
    /// 阶段直接拒绝。只校验配置监听器；运行期模板监听器不进本表（按名统计
    /// 仅覆盖配置监听器，模板/未配置归「其他」）。
    pub fn validate_listeners(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for l in &self.listeners {
            let name = l.name.trim();
            if name.is_empty() {
                return Err(Error::Config("蜜罐监听器名不能为空".into()));
            }
            if name == "其他" || name.eq_ignore_ascii_case("other") {
                return Err(Error::Config(format!(
                    "蜜罐监听器名「{name}」为保留名（聚合统计的「其他」归集行）"
                )));
            }
            if !seen.insert(name) {
                return Err(Error::Config(format!("蜜罐监听器名重复: {name}")));
            }
        }
        Ok(())
    }
}

/// kind 取值：ssh | http | telnet | generic | mysql | redis | docker |
/// elasticsearch | mcp | rdp | smb | llmapi（未知 kind 按 generic 处理）。
/// `llmapi`（AI Agent 诱饵 LLM 网关）另受 [honeypot.ai_agent].enabled 总闸约束：
/// 总闸关闭时该行不绑定端口（见 aisafeguard-honeypot::listener）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub name: String,
    pub port: u16,
    pub kind: String,
    /// 单监听器启停（0.5.10 H130）：false = 保留配置但不绑定端口；改动需重启
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiConfig {
    pub enabled: bool,
    /// 对话端点根 URL；客户端按 api_protocol 拼具体路径。封闭内网可指向本地推理
    /// （Ollama/vLLM 的 OpenAI 兼容入口）。
    pub base_url: String,
    /// 协议模板（F797）：chat = OpenAI Chat Completions（/chat/completions）|
    /// responses = OpenAI Responses（/responses）| anthropic = Anthropic Messages
    /// （/v1/messages）。默认 chat。未知值按 chat 处理。
    pub api_protocol: String,
    /// 网关特异请求头（F797）：中转服务的准入规则各异（如 opencode Go 的
    /// 会话/身份要求）——自动 UA/会话头之外的留一个通用出口，同名覆盖自动值。
    /// TOML 写法：base_url 行内表 extra_headers = { "X-Foo" = "bar" } 或
    /// [ai.extra_headers] 独立小节。默认空。
    pub extra_headers: std::collections::BTreeMap<String, String>,
    pub model: String,
    pub auto_apply: bool,
    /// auto_apply 生效的最低严重度：low | medium | high | critical
    pub auto_apply_min_severity: String,
    pub analyze_interval_secs: u64,
    /// 系统自审（评审页改进建议）间隔（秒）：默认 3600（1 小时），clamp 300-86400。
    /// 热更；读取时为每轮重读配置。此前固定 86400（每天一次），无法调。
    pub review_interval_secs: u64,
    /// 上送给 LLM 的单条 payload 最大字符数。
    pub max_snippet_chars: usize,
    /// 误报抑制期（秒，0.5.5 F8 可配置，默认 14 天，建议 7～14 天）：用户标记过
    /// 误报的来源，自动封禁/自动应用在此期间跳过；人工手动封禁不受影响。
    pub fp_suppress_secs: u64,
    /// 高严重度忽略抑制（0.4.0 B3 可选）：设为 medium|high|critical 时，
    /// 达到该档及以上的 AI 建议自动应用不再受误报抑制约束；空 = 不忽略（默认）。
    /// 仅作用于 auto_apply——检测器快路径的自动封禁始终尊重抑制。
    pub fp_ignore_min_severity: String,
    /// auto_apply 运营者豁免清单（F791 补全）：清单内 IP 的建议永不自动应用，
    /// 人工批准不受限。用途：管理/运维出口 IP——操作者误碰蜜罐产生的建议
    /// 不该把操作者自己封出去。精确 IP 匹配，解析失败的条目忽略。
    pub auto_apply_exempt_ips: Vec<String>,
    /// auto_apply 日限额：滚动 24h 内 proposal_applied 应用事件数达到上限即暂停
    /// 自动应用（0 = 不限）。按实际应用硬计数而非存活规则数——短 TTL 规则到期
    /// 不退还额度；人工/组织应用同占额，防模型异常输出打爆防火墙。
    pub auto_apply_max_per_day: u32,
    /// auto_apply 证据阈值（F792b，按攻击强度调）：滚动 24h 内快路径 detection
    /// 次数达到该值才算「快路径已定罪」。默认 1；攻击洪水期调高降噪。
    /// 0 按防呆视为 1（不允许零证据定罪）。
    pub auto_apply_min_detections: u32,
    /// 情报命中层要求的最少蜜罐观测数（滚动 24h 内）。默认 1；0 按防呆视为 1。
    pub auto_apply_intel_min_hits: u32,
    /// auto_apply 证据阈值（F795 补全，第三条定罪通道）：滚动 24h 内「带载荷」
    /// 蜜罐命中（payload 非空 = 攻击者真发了数据，如 telnet 登录名塞二进制）
    /// 达到该值即定罪。默认 3；纯端口探测（空载荷）不计入。0 按防呆视为 1。
    pub auto_apply_min_honey_payload: u32,
    /// AI 输出语言（F796d）：zh | en——建议的 analysis/reason 文本语言，
    /// 随 UI 语言匹配。热更；未知值按 zh 处理。
    pub output_language: String,
    /// 灰度执行：AI 建议应用时的默认封禁时长（秒，AI 未给 ttl_secs 时使用）。
    /// AI 判断是概率性的——应用即短 TTL 试运行，到期自动解封，人工确认后转正。
    pub trial_ttl_secs: u64,
    /// 转正时长（秒）：灰度规则经人工"转正"后的封禁时长（默认 30 天）。
    pub promote_ttl_secs: u64,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://open.bigmodel.cn/api/paas/v4".into(),
            api_protocol: "chat".into(),
            extra_headers: Default::default(),
            model: "glm-4.7".into(),
            fp_suppress_secs: 1_209_600,
            fp_ignore_min_severity: String::new(),
            auto_apply: false,
            auto_apply_min_severity: "high".into(),
            auto_apply_exempt_ips: Vec::new(),
            auto_apply_max_per_day: 20,
            auto_apply_min_detections: 1,
            auto_apply_intel_min_hits: 1,
            auto_apply_min_honey_payload: 3,
            output_language: "zh".into(),
            analyze_interval_secs: 900,
            review_interval_secs: 3600,
            max_snippet_chars: 200,
            trial_ttl_secs: 900,
            promote_ttl_secs: 2_592_000,
        }
    }
}

impl AiConfig {
    /// Key 的优先级：环境变量 AISAFEGUARD_AI_KEY > 凭据管理器。
    pub fn effective_key(&self) -> String {
        if let Some(v) = std::env::var("AISAFEGUARD_AI_KEY")
            .ok()
            .filter(|v| !v.is_empty())
        {
            return v;
        }
        secrets::ai_key().unwrap_or_default()
    }
}

/// 本地频次检测（快路径第一块，设计见 docs/NGFW_EVOLUTION.md）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectConfig {
    pub enabled: bool,
    /// 触发后是否自动封禁（TTL 到期自动解封 + 内网保护）。
    pub auto_block: bool,
    /// 端口扫描判定：window_secs 内触达 ≥ scan_distinct_ports 个不同蜜罐端口。
    pub scan_distinct_ports: u32,
    /// 暴力探测判定：同一 (来源, 监听器) window_secs 内 ≥ bruteforce_hits 次。
    pub bruteforce_hits: u32,
    pub window_secs: i64,
    /// F809 慢速持续扫描判定：同一 (来源, 监听器) slow_scan_window_secs 内
    /// ≥ slow_scan_hits 次。快窗（window_secs）只抓快暴破；机群扫描器以
    /// ~1.5 次/分钟的速度全天打蜜罐（实测 RDP 面 24h 1.2 万次），快窗阈值
    /// 永远够不着——本判定按长窗口累计抓「慢但持续」的来犯者。
    pub slow_scan_hits: u32,
    pub slow_scan_window_secs: i64,
    /// 自动封禁 TTL（秒），到期自动解封。
    pub ttl_secs: i64,
    /// 采样捕获（检测平台 MVP，0.3 第二批）：真实流量观测。
    pub capture: CaptureConfig,
    /// 快路径自动封禁豁免来源（DNS/网关/管理机等；IPv4/IPv6 字符串，解析失败的条目忽略）。
    /// 抓包溯源基于包头源地址、可被离线伪造（审计 run-1），此处名单用于保护
    /// 封禁会伤及自身的目标；快路径检测、规则引擎与情报自动封禁共用本表。
    /// AI 自动应用路径沿用 [ai].auto_apply_exempt_ips。
    pub exempt_ips: Vec<String>,
    /// L7 解析与指纹（0.5.0 Batch E/H5）：full 捕获流前缀的 HttpHint / JA3。
    pub l7: L7Config,
    /// 开放规则子集引擎（0.5.0 Batch F，规范见 docs/RULESET_SUBSET.md）。
    pub rules: RulesConfig,
}

impl Default for DetectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_block: true,
            scan_distinct_ports: 5,
            bruteforce_hits: 10,
            window_secs: 60,
            slow_scan_hits: 30,
            slow_scan_window_secs: 1800,
            ttl_secs: 1800,
            capture: CaptureConfig::default(),
            exempt_ips: Vec::new(),
            l7: L7Config::default(),
            rules: RulesConfig::default(),
        }
    }
}

/// L7 解析门控（0.5.0 H5）。E6 的 http_hint/tls_fingerprint 只在
/// `[detect.capture].mode=full` 且本段 enabled 时产出（默认关闭——深检默认 off）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct L7Config {
    /// L7 解析总开关（HttpHint）
    pub enabled: bool,
    /// JA3 客户端指纹（TLS ClientHello 可见时）
    pub ja3: bool,
    /// JA4 客户端指纹（0.5.0 E5，默认关）
    pub ja4: bool,
}

impl Default for L7Config {
    fn default() -> Self {
        Self {
            enabled: false,
            ja3: true,
            ja4: false,
        }
    }
}

/// Suricata/ET 风格规则子集（0.5.0 Batch F）。命中只产事件；是否自动封禁
/// 由本段 auto_block 独立决定（默认 false 只告警——F6 与快路径 auto_block 解耦）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// 默认关闭：规则匹配逐窗执行，用户显式开启
    pub enabled: bool,
    /// 本地规则包路径（单文件）；空 = 不加载。默认不内置任何规则包
    pub path: String,
    /// 规则命中自动封禁（仍受内网保护 + 误报抑制约束）
    pub auto_block: bool,
    /// 规则条数上限（整包校验）
    pub max_rules: u32,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: String::new(),
            auto_block: false,
            max_rules: 5000,
        }
    }
}

/// 真实流量采样捕获（0.3 第二批，设计见 docs/NGFW_EVOLUTION.md §2.2/§3）。
/// 采集说明：control 模式只采集 TCP 纯 SYN 包头（元数据，无载荷）；
/// full 模式采集完整 TCP 段用于流重组取证，载荷仅在被判定可疑时随证据截断留存。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    /// 默认关闭：捕获需要驱动/提权，且是对本机网络面的行为，用户显式开启
    pub enabled: bool,
    /// 抓包检测的自动封禁执法开关（审计 run-1：采集≠执法，默认关）。
    /// false 时抓包检测只产事件不封禁；true 时抓包溯源的自动封禁还需
    /// [detect].auto_block 为真。注意：抓包溯源基于包头源地址、可被离线
    /// 伪造（误封第三方），开启前须理解该限制（内核级连接表校验见 ROADMAP）。
    pub enforce: bool,
    /// control = 仅 TCP 纯 SYN（默认，只看元数据）| full = 全 TCP 段（启用流重组取证）
    pub mode: String,
    /// 端口扫描判定：window_secs 内对 ≥ scan_distinct_ports 个不同目标端口发 SYN
    pub scan_distinct_ports: u32,
    /// 驱动完整性校验（Windows，0.4.0 A3）：期望的 WinDivert64.sys SHA-256（hex，小写）。
    /// 空 = 不校验（默认）；非空且驱动文件存在但哈希不符 → 捕获降级并留事件
    /// （供应链防护：只认官方渠道获取的驱动）。Linux 无驱动文件，忽略。
    pub driver_sha256: String,
    /// SYN flood 判定：同一 (来源, 目标 IP:端口) window_secs 内 ≥ syn_flood_rate 个 SYN
    pub syn_flood_rate: u32,
    pub window_secs: i64,
    /// 流表空闲回收（秒）
    pub flow_idle_secs: i64,
    /// 流表容量上限（超限驱逐最旧流）
    pub flow_table_cap: u32,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            enforce: false,
            mode: "control".into(),
            scan_distinct_ports: 15,
            driver_sha256: String::new(),
            syn_flood_rate: 100,
            window_secs: 60,
            flow_idle_secs: 120,
            flow_table_cap: 65536,
        }
    }
}

impl CaptureConfig {
    pub fn valid_mode(&self) -> bool {
        matches!(self.mode.as_str(), "control" | "full")
    }
}

/// XDP 快速执行层（0.3.7，仅 Linux；设计见 docs/NGFW_EVOLUTION.md）。
/// nftables 永远兜底，XDP 只镜像「入站 + Any 协议 + 无端口 + IPv4」的封禁规则，
/// 内核收包路径直接丢弃（微秒级生效）。附加失败自动降级为纯 nftables。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdpConfig {
    /// 默认关闭：需要 root/CAP_BPF，且是对本机数据面的行为，用户显式开启
    pub enabled: bool,
    /// 附加 XDP 程序的网卡
    pub iface: String,
    /// skb（generic XDP，所有网卡可用）| native（驱动级，更快，需网卡驱动支持）
    pub mode: String,
}

impl Default for XdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            iface: "eth0".into(),
            mode: "skb".into(),
        }
    }
}

impl XdpConfig {
    pub fn valid_mode(&self) -> bool {
        matches!(self.mode.as_str(), "skb" | "native")
    }
}

/// 威胁情报（0.3 v1：abuse.ch Feodo C2 + 本地蜜罐源）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntelConfig {
    /// 默认关闭：情报拉取是对外网络请求，用户显式开启
    pub enabled: bool,
    pub interval_secs: u64,
    /// F710 多源分级：每源自带置信度与「能否自动封禁」的显式许可——
    /// 换源不再同等信任（旧单源 feed_url/auto_block 字段已删，无兼容层）
    pub sources: Vec<IntelSource>,
}

/// 情报源（F710）：自动封禁 = auto_block && confidence=="high" 双条件；
/// 内网保护/TTL/审计是全局保险，任何源都不能放宽。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct IntelSource {
    /// 源标识（intel 表 source 列，如 feodo_c2 / crowdsec；限字母数字下划线）
    pub name: String,
    pub url: String,
    /// high | fed | local
    pub confidence: String,
    /// 拉回条目的类别标签（c2 / scan_source / ...）
    pub kind: String,
    /// 自动封禁显式许可
    pub auto_block: bool,
    pub ttl_secs: u64,
    /// 拉取格式（F720）：feodo（纯文本每行一个 IP）| crowdsec（CTI security-blocklist，
    /// 需 API key：环境变量 AISAFEGUARD_CROWDSEC_KEY 或凭据管理器 crowdsec-key）
    pub format: String,
    /// 单轮入库上限（F720 防名单爆炸）：超出截断 + 告警计数
    pub max_entries: u64,
}

impl Default for IntelSource {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            confidence: "high".into(),
            kind: "c2".into(),
            auto_block: false,
            ttl_secs: 86_400,
            format: "feodo".into(),
            max_entries: 1000,
        }
    }
}

impl IntelSource {
    pub fn valid(&self) -> bool {
        // local_honeypot 是内置本地源的保留名：同名配置会与本轮蜜罐 IP 集合
        // 互相 prune（各自清掉对方的条目），解析落盘前直接拒绝
        self.name != "local_honeypot"
            && !self.name.is_empty()
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !self.url.is_empty()
            && matches!(self.confidence.as_str(), "high" | "fed" | "local")
            && !self.kind.is_empty()
            && self.ttl_secs > 0
            && matches!(self.format.as_str(), "feodo" | "crowdsec")
            && (1..=50_000).contains(&self.max_entries)
    }
}

impl IntelConfig {
    pub fn valid(&self) -> bool {
        !self.enabled || (!self.sources.is_empty() && self.sources.iter().all(|s| s.valid()))
    }
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: 21600, // 6h
            sources: vec![IntelSource {
                name: "feodo_c2".into(),
                url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt".into(),
                confidence: "high".into(),
                kind: "c2".into(),
                auto_block: true,
                ttl_secs: 3 * 86400,
                format: "feodo".into(),
                max_entries: 1000,
            }],
        }
    }
}

/// 组织协同（0.3，设计见 docs/NGFW_EVOLUTION.md §6）。
/// 0.3.6 起鉴权 = mTLS 每节点证书（组织 CA 签发，node↔证书指纹绑定），
/// 组织共享令牌已整体移除（无兼容层）。证书文件不进配置文件本身，只记路径。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FedConfig {
    pub enabled: bool,
    /// off | coordinator | agent
    pub role: String,
    /// 节点名（上报时标识自己，[a-zA-Z0-9_-]{1,32}；需与签发证书时的节点名一致）
    pub node: String,
    /// agent 角色：协调者地址，如 https://192.168.1.10:7421
    pub coordinator: String,
    /// quorum（0.4.0 C3，默认 0 = 不启用）：>0 时，某来源若有协同节点上报
    /// 但独立节点数 < min_peers，其 AI 建议不自动应用（仅慢路径人工确认）。
    /// 该来源无任何协同上报时按本地策略照常（单节点部署不假死）。
    pub min_peers: u32,
    pub interval_secs: u64,
    /// coordinator 角色：/fed 面 mTLS 监听地址（独立于 127.0.0.1 的本地 API）
    pub listen_addr: String,
    /// 组织 CA 证书路径（agent 用于验证协调者；coordinator 用于验证 agent）。
    /// 空 = <数据目录>/fed/ca.pem
    pub ca_path: String,
    /// 本节点证书路径（coordinator 的服务端证书 = agent 的客户端证书）。
    /// 空 = <数据目录>/fed/cert.pem
    pub cert_path: String,
    /// 本节点私钥路径。空 = <数据目录>/fed/key.pem
    pub key_path: String,
    /// F300：本地误报标记是否组织共享（默认不共享）。共享 = 把误报标记作为
    /// 建议性质广播给组织（他节点仅 GUI 提示，人工决定是否跟进，绝不强制解除）
    pub share_fp: bool,
    /// F300：组织推荐升级阈值（采纳率百分比，默认 60）。零误报 + 采纳数 ≥2
    /// 且采纳率达标 → 升级为「组织推荐」（后续复验默认严重度提高，仍是建议）
    pub org_adoption_percent: u32,
    /// F400：协调者对单节点入站消息限频（条/分钟，默认 240，0 = 不限）。
    /// 超限降级「仅心跳」5 分钟——防被攻陷节点把组织当广播放大器。
    /// 正常节点每周期至多 4 类消息（interval 最小 15s ≈ 16 条/分钟），余量充足。
    pub inbound_rate_per_min: u32,
}

impl Default for FedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            role: "off".into(),
            node: String::new(),
            coordinator: String::new(),
            min_peers: 0,
            interval_secs: 60,
            listen_addr: "0.0.0.0:7421".into(),
            ca_path: String::new(),
            cert_path: String::new(),
            key_path: String::new(),
            share_fp: false,
            org_adoption_percent: 60,
            inbound_rate_per_min: 240,
        }
    }
}

impl FedConfig {
    pub fn valid_role(&self) -> bool {
        matches!(self.role.as_str(), "off" | "coordinator" | "agent")
    }
}

/// 日志远程转发 [A.8.15]（0.3.5）：事件总线 → RFC 5424 syslog（UDP / TCP 换行分帧）。
/// 事件总线是唯一数据源（解耦），转发是 best-effort：目标不可达只丢该条并留 tracing，
/// 绝不阻塞引擎；完整性校验仍以本地哈希链（verify-log / export-events）为准。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyslogConfig {
    pub enabled: bool,
    /// 收集器地址，如 127.0.0.1:514
    pub target: String,
    /// udp（RFC 5426）| tcp（RFC 6587 非透明分帧，每条一行）
    pub protocol: String,
}

impl Default for SyslogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            target: "127.0.0.1:514".into(),
            protocol: "udp".into(),
        }
    }
}

impl SyslogConfig {
    pub fn valid_protocol(&self) -> bool {
        matches!(self.protocol.as_str(), "udp" | "tcp")
    }
}

/// 告警通知 [报表/告警]（0.3.5）：事件总线 → Webhook POST JSON。
/// 只发达到 min_severity 的事件（severity 数值越小越严重）；请求失败丢弃并限频留痕。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    pub enabled: bool,
    /// 接收端 URL（http/https），如企业微信/钉钉/Slack 兼容网关或自建接收器
    pub url: String,
    /// info | notice | warning | error —— 转发的最低严重度（含更严重者）
    pub min_severity: String,
    pub timeout_secs: u64,
    /// F-webhook：HMAC-SHA256 请求签名（默认关）。密钥不入配置文件——环境变量
    /// `AISAFEGUARD_WEBHOOK_SECRET`（最高优先）或凭据管理器（webhook-secret）。
    /// 签名覆盖 "{timestamp}.{原始字节}"；开而不设密钥 = 丢弃不发送（不做静默降级）。
    /// 能力边界：HMAC 只证明传输完整性，不构成可审计证据（THREAT_MODEL 证据语义）。
    pub sign: bool,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            min_severity: "warning".into(),
            timeout_secs: 30,
            sign: false,
        }
    }
}

impl NotifyConfig {
    pub fn valid_min_severity(&self) -> bool {
        matches!(
            self.min_severity.as_str(),
            "info" | "notice" | "warning" | "error"
        )
    }
}

/// 主机暴露面盘点（0.2 已有手动扫描；0.3.5 加定时自动扫描）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExposureConfig {
    /// 定时扫描间隔（秒）；0 = 关闭自动扫描（手动扫描不受影响）。
    pub auto_scan_secs: u64,
}

/// 配置文件私有写（Unix）：创建即 0600、写入后 set_permissions 兜底 0600。
///
/// 首次创建、删除后重建、换路径都走这里——否则按远端 umask 022 会落成 0644。
/// `OpenOptionsExt::mode` 消除「write 后 chmod」的暴露窗口，set_permissions 兜底
/// 「文件此前已存在且模式不对」的场景；收紧失败即报错（静默留下同机可读的配置
/// 不可接受）。
#[cfg(unix)]
fn write_private(path: &Path, data: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::Config(format!("写入配置失败 {path:?}: {e}")))?;
    file.write_all(data.as_bytes())
        .map_err(|e| Error::Config(format!("写入配置失败 {path:?}: {e}")))?;
    drop(file);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::Config(format!("配置权限收紧失败 {path:?}: {e}")))
}

/// 非 Unix（Windows）：无 POSIX 模式位，访问控制由 ACL 承担，仅写入。
#[cfg(not(unix))]
fn write_private(path: &Path, data: &str) -> Result<()> {
    std::fs::write(path, data).map_err(|e| Error::Config(format!("写入配置失败 {path:?}: {e}")))
}

/// 建配置父目录并按需收紧（Unix）。
///
/// - 空 `parent`（`Path::new("config.toml").parent()` 为 `Some("")`，即 `--config`
///   传裸文件名）直接返回：create_dir_all/chmod 对空路径没有意义；
/// - 只对**本次新建**的目录 chmod 0700：`--config` 可指向任意路径，对既有目录
///   （如 /tmp）统一 chmod 会误伤宿主；
/// - 仅直接父目录 0700（末级阻断穿越），中间级沿用 umask。
fn ensure_private_parent(parent: &Path) -> Result<()> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    let existed = parent.exists();
    std::fs::create_dir_all(parent)
        .map_err(|e| Error::Config(format!("创建配置目录失败 {parent:?}: {e}")))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::Config(format!("配置目录权限收紧失败 {parent:?}: {e}")))?;
    }
    Ok(())
}

impl AppConfig {
    /// 配置语义校验（解析成功后、落盘/生效前）。当前约束监听器名；
    /// 后续新增跨字段约束统一挂这里，避免各写路径漏校验。
    pub fn validate(&self) -> Result<()> {
        self.honeypot.validate_listeners()
    }

    /// 返回 (配置, 文件是否为本次新建)
    pub fn load(path: &Path) -> Result<(Self, bool)> {
        if !path.exists() {
            // 建目录与 0600/0700 权限统一由 save 负责（这里不再预先建目录，
            // 否则 save 看到目录已存在就跳过 0700 收紧）
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok((cfg, true));
        }
        let raw = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("读取配置失败: {e}")))?;
        let cfg = Self::parse_with_migration(path, &raw)?;
        cfg.validate()?;
        Ok((cfg, false))
    }

    /// 0.2 迁移：0.1 配置里明文的 ai.api_key 一次性搬进凭据管理器并从文件删除。
    /// 这是数据搬迁，不是兼容层——迁移完成后配置里不再允许出现 api_key 字段。
    fn parse_with_migration(path: &Path, raw: &str) -> Result<Self> {
        let mut value: toml::Value =
            toml::from_str(raw).map_err(|e| Error::Config(format!("解析 {path:?} 失败: {e}")))?;
        let legacy_key = value
            .get("ai")
            .and_then(|ai| ai.get("api_key"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let has_legacy_field = value.get("ai").and_then(|ai| ai.get("api_key")).is_some();
        if !legacy_key.is_empty() {
            secrets::set_ai_key(&legacy_key)?;
            tracing::info!("已将配置文件中的明文 API Key 迁移到凭据管理器");
        }
        if has_legacy_field {
            // 搬完（或本就为空）即从文件物理删除——迁移完成后配置里
            // 不再允许 api_key 字段，明文无论如何不能留在盘上。
            if let Some(t) = value.get_mut("ai").and_then(|v| v.as_table_mut()) {
                t.remove("api_key");
            }
            let cleaned = toml::to_string_pretty(&value)
                .map_err(|e| Error::Config(format!("序列化配置失败: {e}")))?;
            write_private(path, &cleaned)?;
        }
        let cfg: Self = value
            .try_into()
            .map_err(|e: toml::de::Error| Error::Config(format!("解析 {path:?} 失败: {e}")))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            ensure_private_parent(parent)?;
        }
        let raw = toml::to_string_pretty(self)
            .map_err(|e| Error::Config(format!("序列化配置失败: {e}")))?;
        write_private(path, &raw)
    }

    pub fn default_path() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("aisafeguard")
            .join("config.toml")
    }

    pub fn default_data_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("aisafeguard")
    }

    pub fn data_dir(&self) -> PathBuf {
        if self.general.data_dir.as_os_str().is_empty() {
            Self::default_data_dir()
        } else {
            self.general.data_dir.clone()
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir().join("aisafeguard.db")
    }

    /// 热更/重启分界（0.4.0 A4/A5 契约）：比对保存前后配置，
    /// 返回**必须重启引擎才能生效**的项名列表。空 = 全部热更生效。
    ///
    /// 契约（与实现同源，改任何一边先改这里）：
    /// - **热更**（任务每轮/每事件读最新配置，无需重启）：[detect] 全部阈值与开关、
    ///   [detect.capture].driver_sha256、[detect.l7] 全部（解析按事件门控）、
    ///   [detect.rules] 全部（enabled/路径/上限热更，规则包文件变化整包热重载）、
    ///   [xdp].enabled（未附加时下次装配生效；已附加状态读 composite）、
    ///   [syslog] / [notify] / [exposure] 全部、[ai] 全部、
    ///   [intel]、[fed] 运行期参数（interval_secs）
    /// - **需重启**：蜜罐监听列表与开关、假 Shell 配置（端口绑定与会话语义
    ///   固定于启动）、AI Agent 诱饵（[honeypot.ai_agent]：llmapi 仿真面与采集
    ///   端点路径固定于启动）、API 端口/开关、
    ///   捕获开关与模式（后端过滤语义固定于附加时）、XDP 网卡与模式、
    ///   fed 角色与证书材料、[general].data_dir
    pub fn restart_required(old: &AppConfig, new: &AppConfig) -> Vec<&'static str> {
        let mut out = Vec::new();
        if old.honeypot.enabled != new.honeypot.enabled
            || old.honeypot.listeners != new.honeypot.listeners
            || old.honeypot.shell != new.honeypot.shell
            || old.honeypot.credentials != new.honeypot.credentials
            || old.honeypot.ai_agent != new.honeypot.ai_agent
            || old.honeypot.canary != new.honeypot.canary
            || old.honeypot.templates != new.honeypot.templates
            || old.honeypot.fingerprint != new.honeypot.fingerprint
        {
            out.push("蜜罐监听");
        }
        if old.api != new.api {
            out.push("API 服务");
        }
        if old.detect.capture.enabled != new.detect.capture.enabled
            || old.detect.capture.mode != new.detect.capture.mode
        {
            out.push("流量采样捕获");
        }
        if old.xdp != new.xdp {
            out.push("XDP 快速执行层");
        }
        if old.store != new.store {
            out.push("事件保留/归档（启动时执行）");
        }
        if old.fed.enabled != new.fed.enabled
            || old.fed.role != new.fed.role
            || old.fed.node != new.fed.node
            || old.fed.listen_addr != new.fed.listen_addr
            || old.fed.ca_path != new.fed.ca_path
            || old.fed.cert_path != new.fed.cert_path
            || old.fed.key_path != new.fed.key_path
        {
            out.push("组织协同");
        }
        if old.general.data_dir != new.general.data_dir {
            out.push("数据目录");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_roundtrips() {
        let cfg = AppConfig::default();
        let raw = toml::to_string_pretty(&cfg).unwrap();
        let back: AppConfig = toml::from_str(&raw).unwrap();
        assert_eq!(back.honeypot.listeners.len(), 4);
        assert_eq!(back.api.port, 7420);
        assert!(!back.ai.enabled);
        assert!(back.detect.enabled);
        // 配置序列化不包含任何秘密字段
        assert!(!raw.contains("api_key"));
        assert!(!raw.contains("token"));
    }

    #[test]
    fn unknown_field_rejected() {
        let raw = "[general]\nwat = 1\n";
        assert!(toml::from_str::<AppConfig>(raw).is_err());
    }

    #[test]
    fn legacy_empty_api_key_rejected_by_schema() {
        // 带 deny_unknown_fields 的结构直接拒绝 api_key 字段——
        // 明文 key 的搬移在 AppConfig::load 的 pre-pass 里完成，不靠结构体兼容
        let raw = "[ai]\napi_key = \"\"\n";
        assert!(toml::from_str::<AppConfig>(raw).is_err());
    }

    /// `--config config.toml`（裸文件名）的 parent 是空路径：必须直接放行，
    /// 不得对空路径 create_dir_all/chmod（否则 save 在写文件前就失败）。
    /// 不触碰文件系统，因此不依赖当前工作目录、可与其他用例并行。
    #[test]
    fn empty_parent_is_noop() {
        ensure_private_parent(Path::new("")).unwrap();
    }

    /// 热更/重启分界契约（0.4.0 A4/A5）：各需重启项的判定分支。
    #[test]
    fn restart_required_contract() {
        let base = AppConfig::default();
        // 无变化 → 空
        assert!(AppConfig::restart_required(&base, &base).is_empty());

        // 蜜罐：监听列表或开关变化
        let mut honeypot = base.clone();
        honeypot.honeypot.enabled = !honeypot.honeypot.enabled;
        assert_eq!(AppConfig::restart_required(&base, &honeypot), ["蜜罐监听"]);
        let mut listener = base.clone();
        listener.honeypot.listeners[0].port = 1234;
        assert_eq!(AppConfig::restart_required(&base, &listener), ["蜜罐监听"]);
        // 假 Shell 配置变化（0.5.9 H104）：会话语义固定于启动
        let mut shell = base.clone();
        shell.honeypot.shell.enabled = true;
        assert_eq!(AppConfig::restart_required(&base, &shell), ["蜜罐监听"]);
        // 指纹字段变化（T3c）：身份固定于启动 → 同样需重启
        let mut fp = base.clone();
        fp.honeypot.fingerprint.docker_version = "27.3.1".into();
        assert_eq!(AppConfig::restart_required(&base, &fp), ["蜜罐监听"]);
        let mut fp = base.clone();
        fp.honeypot.fingerprint.rdp_cert_cn = "win-rdp-01".into();
        assert_eq!(AppConfig::restart_required(&base, &fp), ["蜜罐监听"]);

        // API 端口
        let mut api = base.clone();
        api.api.port = 7999;
        assert_eq!(AppConfig::restart_required(&base, &api), ["API 服务"]);

        // 捕获开关/模式
        let mut capture = base.clone();
        capture.detect.capture.mode = "full".into();
        assert_eq!(
            AppConfig::restart_required(&base, &capture),
            ["流量采样捕获"]
        );

        // XDP
        let mut xdp = base.clone();
        xdp.xdp.enabled = true;
        assert_eq!(AppConfig::restart_required(&base, &xdp), ["XDP 快速执行层"]);

        // fed 运行期参数（interval_secs）不算需重启
        let mut fed_interval = base.clone();
        fed_interval.fed.interval_secs = 99;
        assert!(AppConfig::restart_required(&base, &fed_interval).is_empty());
        // fed 角色变化算
        let mut fed = base.clone();
        fed.fed.role = "coordinator".into();
        assert_eq!(AppConfig::restart_required(&base, &fed), ["组织协同"]);

        // 热更项不计入：detect 阈值 / syslog / notify / exposure / ai / intel
        let mut hot = base.clone();
        hot.detect.scan_distinct_ports = 9;
        hot.detect.ttl_secs = 99;
        hot.detect.l7.enabled = true;
        hot.detect.l7.ja3 = false;
        hot.detect.rules.enabled = true;
        hot.detect.rules.path = "/tmp/rules.rules".into();
        hot.detect.rules.max_rules = 100;
        hot.syslog.enabled = true;
        hot.notify.min_severity = "info".into();
        hot.exposure.auto_scan_secs = 300;
        hot.ai.auto_apply = true;
        hot.ai.analyze_interval_secs = 60;
        hot.ai.review_interval_secs = 300;
        hot.intel.interval_secs = 3600;
        assert!(
            AppConfig::restart_required(&base, &hot).is_empty(),
            "热更项不应被标为需重启：{:?}",
            AppConfig::restart_required(&base, &hot)
        );

        // 多项同时变化 → 全部列出
        let mut multi = base.clone();
        multi.api.port = 7999;
        multi.xdp.enabled = true;
        let req = AppConfig::restart_required(&base, &multi);
        assert_eq!(req, ["API 服务", "XDP 快速执行层"]);
    }

    /// 默认安全基线（0.5.0 H DoD）：深检/规则/XDP 全关、处置克制——
    /// 新增采集类配置时必须在这里补默认关断言，防止"默认安全"漂移。
    #[test]
    fn default_config_security_baseline() {
        let cfg = AppConfig::default();
        // 采样捕获与 L7 深检默认关（full 模式才有的载荷解析更不可能默认开）
        assert!(!cfg.detect.capture.enabled);
        assert!(!cfg.detect.l7.enabled);
        // 规则引擎默认关，且默认只告警（F6：与快路径 auto_block 解耦）
        assert!(!cfg.detect.rules.enabled);
        assert!(!cfg.detect.rules.auto_block);
        assert!(cfg.detect.rules.path.is_empty(), "默认不内置任何规则包");
        // XDP / 情报 / 协同 / 外发通道默认关
        assert!(!cfg.xdp.enabled);
        assert!(!cfg.intel.enabled);
        assert!(!cfg.fed.enabled);
        assert!(!cfg.syslog.enabled);
        assert!(!cfg.notify.enabled);
        // 蜜罐是唯一默认开的数据面（诱捕面，对攻击者暴露是产品语义）
        assert!(cfg.honeypot.enabled);
        // 假 Shell（中交互）默认关（0.5.9 红线：新能力默认关，显式开启）
        assert!(!cfg.honeypot.shell.enabled);
        // Telnet 假 Shell 独立开关同样默认关（0.5.9 H120）
        assert!(!cfg.honeypot.shell.telnet_enabled);
        // 新协议蜜罐不进默认监听表（0.5.9 H110）：用户显式配置 kind=mysql/redis
        // 才等于开启；默认四协议与端口逐字节不变
        let kinds: Vec<&str> = cfg
            .honeypot
            .listeners
            .iter()
            .map(|l| l.kind.as_str())
            .collect();
        assert_eq!(kinds, ["ssh", "http", "telnet", "generic"]);
        // 单监听器启停默认开（0.5.10 H130）：关掉某一行是显式动作
        assert!(cfg.honeypot.listeners.iter().all(|l| l.enabled));
        // 凭证采集默认开（0.5.10 H200）：落库的只有不可逆哈希，喷洒检测是被动
        // 分析——不属「新采集面默认关」范畴，但明文永不落盘的断言在 store 测试钉住
        assert!(cfg.honeypot.credentials.enabled);
        assert_eq!(cfg.honeypot.credentials.snapshot_interval_secs, 3600);
        // 蜜饵默认关（0.5.10 H210 红线）：改变响应行为与放置文件的能力
        assert!(!cfg.honeypot.canary.enabled);
        assert!(cfg.honeypot.canary.key.is_empty());
        assert!(cfg.honeypot.canary.fs_paths.is_empty());
        // 模板默认关（0.5.11 H300 红线）：会新增监听器
        assert!(!cfg.honeypot.templates.enabled);
        assert!(cfg.honeypot.templates.dir.is_empty());
        // 反识别参数默认：docker/es/mcp 与内置值逐字一致（升级零行为变化）；
        // smb/rdp 默认空串回退 shell.hostname（默认身份与旧固定串不同）
        assert_eq!(cfg.honeypot.fingerprint.ssh_banner, "SSH-2.0-OpenSSH_9.6");
        assert_eq!(cfg.honeypot.fingerprint.mysql_version, "8.0.36");
        assert_eq!(cfg.honeypot.fingerprint.http_server, "nginx");
        // 12-03 扩展：新协议指纹默认 = 原硬编码值（docker/es/mcp 行为不变）；
        // smb/rdp 默认空串 = 回退 shell.hostname（协议模块内解析）
        assert_eq!(cfg.honeypot.fingerprint.docker_version, "24.0.7");
        assert_eq!(cfg.honeypot.fingerprint.es_version, "8.11.3");
        assert_eq!(cfg.honeypot.fingerprint.es_cluster_name, "prod-es-cluster");
        assert_eq!(
            cfg.honeypot.fingerprint.mcp_server_name,
            "ops-internal-tools"
        );
        assert_eq!(cfg.honeypot.fingerprint.mcp_server_version, "1.4.2");
        assert!(cfg.honeypot.fingerprint.smb_server_name.is_empty());
        assert!(cfg.honeypot.fingerprint.rdp_cert_cn.is_empty());
        // AI 默认人工确认；豁免清单默认空、日限额默认 20（F791 护栏默认安全）
        assert!(!cfg.ai.enabled);
        assert!(!cfg.ai.auto_apply);
        assert!(cfg.ai.auto_apply_exempt_ips.is_empty());
        assert_eq!(cfg.ai.auto_apply_max_per_day, 20);
        assert_eq!(cfg.ai.auto_apply_min_honey_payload, 3);
        assert_eq!(cfg.ai.output_language, "zh");
    }

    /// 12-03 T3c：协议指纹扩展字段的 TOML 解析与缺省回填。
    /// 旧配置（只写 4 个既有字段）必须照常解析——serde(default) 保证。
    #[test]
    fn fingerprint_extended_fields_parse_and_default() {
        let cfg: AppConfig = toml::from_str(
            r#"
[honeypot.fingerprint]
docker_version = "27.3.1"
es_version = "8.15.0"
es_cluster_name = "edge-prod-es"
mcp_server_name = "corp-ops-tools"
mcp_server_version = "2.0.0"
smb_server_name = "win-fs-01"
rdp_cert_cn = "win-fs-01.corp.internal"
"#,
        )
        .expect("扩展指纹字段必须可解析");
        let fp = &cfg.honeypot.fingerprint;
        assert_eq!(fp.docker_version, "27.3.1");
        assert_eq!(fp.es_version, "8.15.0");
        assert_eq!(fp.es_cluster_name, "edge-prod-es");
        assert_eq!(fp.mcp_server_name, "corp-ops-tools");
        assert_eq!(fp.mcp_server_version, "2.0.0");
        assert_eq!(fp.smb_server_name, "win-fs-01");
        assert_eq!(fp.rdp_cert_cn, "win-fs-01.corp.internal");
        // 未写的旧字段取默认
        assert_eq!(fp.ssh_banner, "SSH-2.0-OpenSSH_9.6");
        assert_eq!(fp.mysql_version, "8.0.36");

        // 旧配置（仅 4 字段）继续解析，新字段回默认
        let legacy: AppConfig = toml::from_str(
            r#"
[honeypot.fingerprint]
ssh_banner = "SSH-2.0-OpenSSH_8.9"
http_server = "Apache"
"#,
        )
        .expect("旧配置必须可解析");
        let fp = &legacy.honeypot.fingerprint;
        assert_eq!(fp.ssh_banner, "SSH-2.0-OpenSSH_8.9");
        assert_eq!(fp.http_server, "Apache");
        assert_eq!(fp.docker_version, "24.0.7");
        assert_eq!(fp.es_version, "8.11.3");
        assert_eq!(fp.es_cluster_name, "prod-es-cluster");
        assert_eq!(fp.mcp_server_name, "ops-internal-tools");
        assert_eq!(fp.mcp_server_version, "1.4.2");
        assert!(fp.smb_server_name.is_empty());
        assert!(fp.rdp_cert_cn.is_empty());
    }

    /// F710 多源模型：新格式解析、旧单源字段拒绝（无兼容层）、源校验。
    #[test]
    fn intel_multisource_parse_and_legacy_reject() {
        let new_toml = r#"
[intel]
enabled = true
interval_secs = 600
[[intel.sources]]
name = "feodo_c2"
url = "https://example.com/list.txt"
confidence = "high"
kind = "c2"
auto_block = true
ttl_secs = 259200
format = "feodo"
max_entries = 1000
[[intel.sources]]
name = "mirror"
url = "https://mirror.example.com/list.txt"
confidence = "fed"
kind = "scan_source"
auto_block = false
ttl_secs = 604800
"#;
        let cfg: AppConfig = toml::from_str(new_toml).expect("新多源格式必须能解析");
        assert!(cfg.intel.enabled);
        assert_eq!(cfg.intel.sources.len(), 2);
        assert_eq!(cfg.intel.sources[0].name, "feodo_c2");
        assert!(!cfg.intel.sources[1].auto_block);
        assert!(cfg.intel.valid());

        // 旧单源字段（feed_url/auto_block）→ deny_unknown_fields 明确拒绝
        let legacy_toml = r#"
[intel]
enabled = true
feed_url = "https://example.com/list.txt"
auto_block = true
"#;
        assert!(
            toml::from_str::<AppConfig>(legacy_toml).is_err(),
            "旧单源配置必须被明确拒绝（无兼容层）"
        );

        // 源校验：confidence 枚举外 / 空名 / 零 TTL 都非法（校验只约束启用态）
        let mut bad = IntelConfig {
            enabled: true,
            ..Default::default()
        };
        bad.sources[0].confidence = "最高".into();
        assert!(!bad.valid());
        bad.sources[0].confidence = "high".into();
        bad.sources[0].name = String::new();
        assert!(!bad.valid());
        bad.sources[0].name = "feodo_c2".into();
        bad.sources[0].ttl_secs = 0;
        assert!(!bad.valid());
        // 保留名：与内置本地源同名会互相 prune，必须拒绝
        bad.sources[0].ttl_secs = 86_400;
        bad.sources[0].name = "local_honeypot".into();
        assert!(!bad.valid(), "local_honeypot 是保留名");
        assert!(IntelConfig::default().valid());
    }

    /// P3-f：情报源保留名 local_honeypot 单测——同名配置会与内置本地源
    /// 互相 prune（各自清掉对方的条目），valid() 必须拒绝。
    #[test]
    fn intel_source_reserved_name_rejected() {
        let reserved = IntelSource {
            name: "local_honeypot".into(),
            url: "https://example.com/list.txt".into(),
            ..Default::default()
        };
        assert!(!reserved.valid(), "保留名必须非法");
        let cfg = IntelConfig {
            enabled: true,
            sources: vec![reserved],
            ..Default::default()
        };
        assert!(!cfg.valid(), "启用态含保留名整组非法");
        let normal = IntelSource {
            name: "feodo_c2".into(),
            url: "https://example.com/list.txt".into(),
            ..Default::default()
        };
        assert!(normal.valid());
    }

    /// H140 示例配置防漂移：(1) docs/config.example.toml 必须能解析进
    /// AppConfig（deny_unknown_fields 拦住过时字段）；(2) 默认配置的每个叶子
    /// 字段名必须出现在示例文本里（新增字段忘了写进示例会被拦住）。
    #[test]
    fn config_example_stays_in_sync() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/config.example.toml");
        let text = std::fs::read_to_string(&path).expect("docs/config.example.toml 必须存在");
        let example: AppConfig = toml::from_str(&text).expect("示例配置必须能解析");
        assert!(
            !example.honeypot.canary.enabled && !example.detect.rules.enabled,
            "示例必须保持默认关的纪律"
        );
        let mut names = Vec::new();
        collect_leaf_keys(
            &toml::Value::try_from(AppConfig::default()).expect("默认配置可序列化"),
            &mut names,
        );
        assert!(names.len() > 40, "字段收集不应为空");
        for name in names {
            assert!(
                text.contains(&name),
                "docs/config.example.toml 缺少字段 `{name}`（新增配置字段必须同步进示例）"
            );
        }
        // 子串检查只证明「名字出现过」，证明不了「值没漂」：示例里把 enabled 写成 true
        // 或 max_body_kb 写成 0 都照样通过。默认值一致性在这里显式钉住（结构体已有
        // PartialEq）；新增带默认值的段落时按同样方式补一行。
        assert_eq!(
            example.honeypot.ai_agent,
            AiAgentConfig::default(),
            "示例里的 [honeypot.ai_agent] 必须与 AiAgentConfig::default() 逐字段一致\
             （新能力默认关、max_body_kb=16）"
        );
        assert_eq!(
            example.ai.review_interval_secs,
            AiConfig::default().review_interval_secs,
            "示例里的 [ai].review_interval_secs 必须与默认值一致"
        );
    }

    fn collect_leaf_keys(value: &toml::Value, out: &mut Vec<String>) {
        match value {
            toml::Value::Table(t) => {
                for (k, v) in t {
                    if matches!(v, toml::Value::Table(_)) {
                        collect_leaf_keys(v, out);
                    } else {
                        out.push(k.clone());
                    }
                }
            }
            toml::Value::Array(a) => {
                for v in a {
                    collect_leaf_keys(v, out);
                }
            }
            _ => {}
        }
    }

    /// H130 监听器启停字段：旧配置（无 enabled）默认 true；显式 false 可序列化
    /// roundtrip——GUI 保存的 toml 与手写完全同构（deny_unknown_fields 不炸）。
    #[test]
    fn listener_enabled_roundtrip() {
        let legacy = r#"
[[listeners]]
name = "mysql"
port = 3307
kind = "mysql"
"#;
        let cfg: HoneypotConfig = toml::from_str(legacy).expect("旧格式监听行应可解析");
        assert!(cfg.listeners[0].enabled, "缺省 enabled 应为 true");

        let disabled = HoneypotConfig {
            listeners: vec![ListenerConfig {
                name: "ssh".into(),
                port: 2222,
                kind: "ssh".into(),
                enabled: false,
            }],
            ..Default::default()
        };
        let text = toml::to_string_pretty(&disabled).expect("序列化");
        let back: HoneypotConfig = toml::from_str(&text).expect("GUI 保存的 toml 应可回读");
        assert!(!back.listeners[0].enabled);
        assert_eq!(back, disabled);
    }

    /// T2 监听器名校验：空名/重名/保留名在解析落盘前拒绝；合法配置通过。
    /// 重名会让按名聚合出现歧义，保留名会与「其他」归集行冲突。
    #[test]
    fn listener_name_validation_rejects_empty_duplicate_and_reserved() {
        let listener = |name: &str| ListenerConfig {
            name: name.into(),
            port: 2222,
            kind: "ssh".into(),
            enabled: true,
        };
        let cfg_with = |names: &[&str]| AppConfig {
            honeypot: HoneypotConfig {
                listeners: names.iter().map(|n| listener(n)).collect(),
                ..Default::default()
            },
            ..Default::default()
        };

        assert!(cfg_with(&["ssh", "http"]).validate().is_ok());
        let err = cfg_with(&[""]).validate().unwrap_err().to_string();
        assert!(err.contains("不能为空"), "{err}");
        let err = cfg_with(&["ssh", "ssh"])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("重复"), "{err}");
        // trim 后重名同样拒绝（避免 " ssh " 绕过按名对齐）
        let err = cfg_with(&["ssh", " ssh "])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("重复"), "{err}");
        for reserved in ["其他", "other", "OTHER"] {
            let err = cfg_with(&[reserved]).validate().unwrap_err().to_string();
            assert!(err.contains("保留名"), "{reserved}: {err}");
        }
    }
}

/// 配置文件/目录权限（T5d）：配置含监听面与路径等部署细节，Unix 下
/// 文件 0600、新建目录 0700，仅属主可读写（纵深防御，配置文件本身不含秘密）。
#[cfg(all(test, unix))]
mod perm_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// 每次用独立临时根目录，避免与真实配置路径或其他用例互相影响。
    fn tmp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "asg-config-perm-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// 首次保存：文件 0600，本次新建的父目录 0700。
    #[test]
    fn save_creates_0600_file_and_0700_dir() {
        let root = tmp_root("new");
        let dir = root.join("aisafeguard");
        let path = dir.join("config.toml");
        AppConfig::default().save(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600, "配置文件必须 0600");
        assert_eq!(mode_of(&dir), 0o700, "新建配置目录必须 0700");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 旧版本遗留的 0644 文件在保存时就地收紧到 0600（升级路径）。
    #[test]
    fn save_tightens_existing_0644() {
        let root = tmp_root("existing");
        let path = root.join("config.toml");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        AppConfig::default().save(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600, "已有 0644 文件保存后必须 0600");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 已有 0600 文件重复保存后模式不变（日常设置保存路径）。
    #[test]
    fn save_keeps_existing_0600() {
        let root = tmp_root("keep");
        let path = root.join("config.toml");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        AppConfig::default().save(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600, "已有 0600 文件保存后仍 0600");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 既有父目录不改模式：--config 可指向任意路径，统一 chmod 0700 会误伤宿主
    /// （如 /tmp）。该目录下的配置文件本身仍为 0600。
    #[test]
    fn save_leaves_existing_dir_mode_untouched() {
        let root = tmp_root("parent");
        let dir = root.join("shared");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("config.toml");

        AppConfig::default().save(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&dir), 0o755, "既有父目录不收紧");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 首次启动（load 自动生成默认配置）同样落在 0600/0700。
    #[test]
    fn load_creates_private_default_config() {
        let root = tmp_root("load");
        let dir = root.join("aisafeguard");
        let path = dir.join("config.toml");
        let (_, created) = AppConfig::load(&path).unwrap();
        assert!(created);
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&dir), 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }
}
