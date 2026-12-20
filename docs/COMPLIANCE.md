# ISO/IEC 27001:2022 对照矩阵

> **定位说明**：ISO 27001 认证对象是**组织**（ISMS 管理体系），不是软件产品——产品没有"持证"一说。
> 本文件回答两个实际问题：
> 1. AI-SafeGuard 的功能能为**客户的** ISMS 提供哪些控制项支撑；
> 2. **开发本产品的过程**要对齐 27001 还差什么、在哪个版本关闭。
> 本矩阵不构成认证结论或法律意见。控制项编号依据 ISO/IEC 27001:2022（Annex A 共 93 项）。

状态图例：✅ 已落地 · 🔜 排入 0.2 · 🗓 排入 0.3 · ⛔ 产品不适用（组织层面建设）

## 一、产品功能支撑的控制项（客户侧证据）

| 控制项 | 名称 | 产品支撑方式 | 状态 |
|---|---|---|---|
| A.8.15 | 日志 | 事件流水、AI 调用审计、规则变更全留痕（SQLite） | ✅ 记录；完整性（哈希链+导出校验）🔜 0.2 |
| A.8.16 | 监控活动 | 蜜罐诱捕 + 实时事件流 + AI 分析 | ✅ |
| A.8.20 | 网络安全 | 防火墙封禁规则的托管式管理 | ✅ |
| A.8.21 | 网络服务安全 | 暴露端口诱捕与来源记录 | ✅ |
| A.8.22 | 网络隔离 | 诱捕与封禁辅助细分网段管控 | ✅（辅助性） |
| A.8.8 | 技术漏洞管理 | 攻击面探测、来源画像、处置闭环 | ✅ |
| A.8.9 | 配置管理 | TOML schema 严格校验、未知字段拒绝、变更留痕 | ✅ |
| A.8.11 | 数据脱敏/隐私 | 流量采样默认关闭、默认只采 TCP SYN 包头（元数据）；流表只存计数不存载荷；full 模式载荷仅在判定可疑时截断留存（≤120 字符、控制字符清洗）；采集开关在配置中逐项注释"采什么、为什么"。设计与核对清单见 docs/NGFW_EVOLUTION.md §3、docs/WINDOWS-CAPTURE-TESTING.md §5 | ✅ 0.3.1 |

## 二、产品自身开发的差距与关闭计划（开发者侧）

**0.2 的 P0 就是下面标 🔜 的六项——它们是审计中最先被点名的硬伤。**

| 控制项 | 差距（0.1 现状） | 关闭版本 | 具体动作 |
|---|---|---|---|
| A.8.2 / A.5.15 | 特权访问与访问控制：整个程序以管理员运行，渲染攻击者内容的 GUI 与内核态操作同权限 | 🔜 0.2 P0 | 服务化拆分：提权引擎注册为 Windows 服务，GUI 以普通权限运行、经本地 API 连接 |
| A.8.24 | 密码学：AI Key 与 API token 明文落盘 | 🔜 0.2 P0 | 全部迁入 Windows 凭据管理器（keyring），config.toml 停止承载任何秘密 |
| A.8.15 | 日志完整性：本地 SQLite 可被篡改，只满足"记录"不满足"保护" | 🔜 0.2 P0 | 事件哈希链（逐条链式 SHA-256）+ 导出与校验工具；集中转发（syslog/SIEM）🗓 0.3 |
| A.8.25 / 8.28 / 8.29 | 安全开发与测试 | ✅ 0.2 | CI 门禁（audit/deny/clippy/test）+ 蜜罐解析路径与频次引擎的结构化模糊测试（首轮抓到 C1 控制字符泄漏） |
| A.5.21 | 供应链：有 Cargo.lock，无 SBOM、无依赖审计流程 | 🔜 0.2 P0 | cargo auditable（依赖清单嵌入二进制）+ cargo-deny（advisory/license/ban 三重门禁） |
| A.5.24-5.26 | 事件响应：产品帮用户做响应，自身无漏洞披露与补丁流程 | 🔜 0.2 P0 | SECURITY.md（披露渠道、响应时限、支持版本策略） |
| A.8.13 | 备份恢复：配置与数据无导出/恢复手段 | 🔜 0.2 P2 | 配置与数据导出/恢复命令 |
| A.8.24 | 传输加密与更新安全：本地回环无 TLS（可接受），无签名更新通道 | 🗓 0.3 | 跨主机管理通道 mTLS；发布物代码签名 + 更新清单签名 |
| A.8.11 / A.8.24 | 凭证存储：蜜罐采集的口令明文若落库即违规 | ✅ 0.5.10 | 凭证库：口令会话内 argon2id 加盐哈希（明文永不落盘）；独立文件 0600；事件/API 全字段扫描测试钉住「无哈希无明文」；展示层掩码 `***` 沿用 |
| A.8.16 | 监控活动覆盖诱捕面之外的主动埋雷（蜜饵水印可溯源） | ✅ 0.5.10 | canary：HTTP 内置诱饵资源 + Linux 文件蜜饵；水印 token 离线解码（canary-decode）；诱饵内容全部合成 |
| A.5.34 / A.8.21 | 多机协同的隐私与网安架构：组织共享不泄露凭证/内网拓扑，节点可问责 | ✅ 0.6 | fed 协议 v1：消息级签名（可离线验签）+ 序列号幂等 + 版本协商；凭证永不跨节点（哈希不出组织、明文不出节点）；STIX 导出脱敏断言（无内网地址/凭证材料）；协调者不持久化节点事件（有界审计日志）；软隔离/吊销/预登记/限频（docs/FEDERATION.md） |
| A.5.23 | 云服务安全：接入威胁情报源前无供应商评估流程 | 🗓 0.3 | 情报源接入时同步落地评估记录 |
| A.5.21 | 第三方组件许可：WinDivert（采样捕获）为 LGPL-3.0-or-later / GPL-2.0 双许可 | ✅ 0.3.1 已审查 | 选 LGPL 分支：用户态库静态编入（本项目以 MIT + NO CLAUDE / MITNC-1.0 公开源码、源码与构建脚本完整，满足 LGPL-3 §4 可重链接要求）；内核驱动 WinDivert64.sys 为运行期独立文件、由用户从官方渠道获取，不随本仓库分发。deny.toml 已登记 `LGPL-3.0-or-later` 并附理由 |

## 三、产品不适用、需组织自行建设的部分

- **人员控制全部（A.6.x）**：-screening、意识培训、纪律流程
- **物理控制全部（A.7.x）**：机房、工位、介质
- **组织控制大部分（A.5.x）**：ISMS 范围与方针、风险评估方法（标准 6.1.2/6.1.3）、SoA、内审（9.2）、管理评审（9.3）、持续改进（10.x）、供应商关系管理（A.5.19-5.22）
- **技术主题的运营部分**：容量管理（A.8.6）、恶意软件防护基线（A.8.7，产品本身是工具不是基线）、数据脱敏（A.8.11）、DLP（A.8.12）、时效同步（A.8.17）等

## 四、证据索引（审核/客户尽调时直接指给对方看）

| 证据 | 位置 |
|---|---|
| 全仓库零 unsafe | 各 crate `lib.rs` 的 `#![forbid(unsafe_code)]` |
| LLM 输出防线（含"非法即作废"原则） | `aisafeguard-ai/src/lib.rs` + 单测 `parses_and_validates` |
| 蜜罐输入清洗与资源防护 | `aisafeguard-honeypot/src/lib.rs`（sanitize/信号量/超时）+ 单测 |
| 防火墙操作边界（前缀校验、结构化数据） | `aisafeguard-firewall/src/lib.rs`、`aisafeguard-app/src/engine.rs` |
| 审计留痕表 | `aisafeguard-store`（events / rules / proposals / ai_runs） |
| 决策与弯路记录 | `docs/LESSONS.md` |
| 架构与安全设计 | `docs/ARCHITECTURE.md` |
| 采样捕获隐私红线与实机核对 | `docs/NGFW_EVOLUTION.md` §3、`docs/WINDOWS-CAPTURE-TESTING.md` §5 |
| 第三方许可清单与审查（含 WinDivert LGPL） | `deny.toml`（allow 列表附理由）+ 本文档第二节 |
| AI Agent 凭据的证据边界与出站脱敏 | 本文档第五节 + `aisafeguard-honeypot/src/llmapi.rs`、`app/src/forward.rs` |

## 五、凭据证据与出站边界

> 适用能力：蜜罐捕获 AI Agent 自身 LLM 配置（`[honeypot.ai_agent]`，plan-ai-agent）。
> 这一节回答审计最关心的一件事：**第三方 API key 在本产品里存在哪、从哪流出、哪条边界是刻意留的**。

### 5.1 本地存：两个泄露面，两种处理

| 位置 | 内容 | 依据 / 约束 |
|---|---|---|
| 蜜罐会话 `payload` 证据列 | **请求体原文**（含 key 明文）；请求头按路径分两种口径（见下） | 按 2026-10-20 取证裁决保留，与假 Shell 逐命令记录同一出口；受 `MAX_PAYLOAD` 截断，超限写 `[请求体超限截断]` 标记；仅本地库，**不外发**。**头载体口径**：普通诱饵页面上 `Authorization` / `Proxy-Authorization` / `X-Registry-Auth` 的值整体替换为 `***`（`redact_credential_carriers`）；**仅 LLM 采集面**（`/__agent_report`、`/collect`、`/v1/*` 网关、MCP 同步）额外保留 `Authorization: Bearer <可识别的 LLM key>` 明文（`redact_credential_carriers_keep_llm_key`），供「AI 攻击面」按需取真实 key。`Basic` / `Digest` / `X-Registry-Auth` 即使在采集面也照旧洗掉——它们装的是**真实账号密码**，不是本功能的取证对象 |
| `events.llm_hint` 结构化列 | `provider` / `model` / `base_url` / `framework` / `user_agent` / `capture_path` + **只有** `key_masked` + `key_sha256` | 掩码＝前 6 后 4（≤12 字符全掩码 `…`）；sha256 不可逆、仅用于跨事件关联；`base_url` 在**入库前**即洗掉 userinfo 与凭据类查询参数 |

`base_url` 是攻击者可控输入，清洗发生在抽取阶段（`llmapi.rs` 的 `scrub_url`），不是展示阶段补的——`user:pass@host` 只留 host，`?api_key=/token=/secret=/password=` 一律替换为 `***`。它**永远不会被用于发起任何出站请求**（否则蜜罐自身成为 SSRF 跳板 / 钓鱼基础设施）。

### 5.2 出站洗：三路都在序列化前做字段级脱敏

| 通道 | 脱敏点 | 覆盖范围 |
|---|---|---|
| Webhook | `forward::event_for_outbound` 生成副本后再序列化 | `summary` / `payload` / `Detection.evidence` 的凭据值 → `掩码#sha256前缀`；`llm_hint.base_url` 再走 `scrub_url` |
| syslog | `forward::syslog_line` 对 MSG 字段洗 | 只发 `summary`，同一套字段级脱敏 + 控制字符归空格 |
| AI 分析上送 | `engine::prompt_events_json` 组装 prompt 前逐条洗 | 只上送 `ts` / `listener` / `remote_ip` / 洗过的 `summary` / 截断并洗过的 `payload`；**`llm_hint` 整列不上送**，脱敏规则与 webhook 共用 `redact_secret_fields` |

关键点：**本地库保持原文，外发只发副本**——脱敏函数 `pub fn event_for_outbound(ev: &SecurityEvent) -> SecurityEvent` 先 `clone()` 再改，store 里的原文与哈希链不受影响。这条边界由单测钉住（`forward` 侧 `outbound_copy_is_redacted_but_local_store_keeps_plaintext`；针对采集面保留的 Bearer 明文另有 `outbound_copy_strips_bearer_key_kept_for_ai_surface` 锁住）。

**`export-events` 是另一个出站口**：它写出的 JSONL 会按外发口径再洗一遍（`cmd_export_events` 对 `payload` / `summary` 调 `redact_secret_fields`），所以导出件里没有明文凭据；需要原文请直接查本地 DB。DB 备份与 `archive/` 归档属**本地留存**，保留完整证据，不在此列。

只洗结构化记录是不够的：MCP 幽灵工具的定罪串里带参数原文，`api_key` 会随 `Detection.evidence` 走 syslog/webhook 出去——所以 `Detection` 分支单独洗，且 mcp 侧先做一次字段级脱敏（`mcp::redact_secrets`）再拼证据串。

### 5.3 明确取舍：`llm_hint` 不进哈希链 canonical

`events` 表的哈希链只覆盖 `canonical_event` 的 12 列。`llm_hint` 与 `local_port` 是**未入链证据列**：就地改写它们**不会被 `verify-log` 检出**。

这是负责人裁决（plan-ai-agent §D3）后的取舍，不是遗漏：入链就要升 chain v3，存量事件行的链会全部失效。代价被显式披露——`aisafeguard verify-log` 在打印「✓ 哈希链完整」之后固定追加 `ChainReport::OFF_CHAIN_NOTE`（「llm_hint / local_port 为未入链证据列（证据明细），被原地改写不会被本条校验检出」），否则「链完整」会被误读成「整行都没被动过」。

**提示已覆盖两条路径**：`aisafeguard verify-log` 与 `aisafeguard restore` 的成功提示都固定追加同一句 `ChainReport::OFF_CHAIN_NOTE`（`app/src/main.rs` 与 `app/src/backup.rs`），不存在「恢复后没有提示」的缺口。要防这一类改写，用 `aisafeguard export-events` 导出留档并异地比对，别指望链。

### 5.4 诱饵侧：内容 100% 合成，假凭据不可用

- 诱饵配置文件（`.env` / `config.json` / `litellm.yaml` / `mcp.json` / `AGENTS.md`…）与 MCP 诱饵工具的返回值全部为合成内容，不含任何真实 key、真实内网地址、真实业务数据。
- 假 key 固定形态 `sk-hny-<watermark>-not-a-real-key`（Anthropic 侧 `sk-ant-hny-…`）：前缀非合法 provider 形态、后缀固定拒绝，**不可用于任何真实 provider**。`<watermark>` 的溯源是**条件能力**：需 `[honeypot.canary].enabled=true`（且跨节点解码需相同密钥或拷贝密钥文件），此时可用 `canary-decode` 离线溯源到投放节点与时间；canary 关闭时该段是固定占位 `0000000000000000`，**不可溯源**——它只保证假 key 形态不合法、不可用，不提供归属信息。
- 采集侧的 `plausible_key` 把这些假 key、未展开的 `$VAR` 字面量、`Authorization: Bearer`（只有方案没有凭据）一律排除，避免把自家诱饵回显记成「捕获到第三方凭据」而污染 critical 定级。

### 5.5 与既有控制项的对应

- **A.8.11 数据脱敏**：第五节即本能力的具体脱敏设计；出站洗与本地原文保留是两个明确的边界，不是遗漏。
- **A.8.15 日志完整性**：`llm_hint` 未入链的事实已在 5.3 显式披露，CLI 每次校验都会打印边界提示。
- **A.8.24 密码学**：key 的本地指纹是单次 SHA-256（关联用途），不做口令派生——它不是口令，不需要慢哈希；明文只作为一次性取证物存在 payload 列。
