<h1 align="center">AI-SafeGuard</h1>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="CHANGELOG.md">更新日志</a>
</p>

<p align="center">
  <a href="https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest"><img alt="AI-SafeGuard 版本" src="https://img.shields.io/github/v/release/coolinger2019-wq/AI-SafeGuard?label=AI-SafeGuard&amp;color=18181b" /></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2024-3776ab" />
  <img alt="Linux" src="https://img.shields.io/badge/Linux-musl%20%2B%20XDP-18181b" />
  <img alt="Windows" src="https://img.shields.io/badge/Windows-x64%20%2B%20WinDivert-18181b" />
  <a href="LICENSE"><img alt="许可" src="https://img.shields.io/badge/license-MITNC--1.0-18181b" /></a>
</p>

<p align="center"><strong>主机侧诱捕。证据优先检测。可审计处置。</strong></p>

<p align="center">
  面向 Linux 与 Windows 的单二进制主机传感器：蜜罐诱捕（含 AI Agent 诱饵网关）→ 事件流水线 → 快路径检测 → AI 慢路径分析 → 防火墙处置，全程留存哈希链审计证据。
</p>

> **这不是 LLM 内容审核 / Guardrail 产品。** AI 在这里只做一件事：读取蜜罐与流量传感器观测到的攻击证据，产出**严格校验的封禁建议**（默认人工确认）。检测与处置不依赖 AI——关闭 AI，快路径全功能照常运行。

## 0.9.8 更新 · 自更新重写

- **签名更新清单** — CI 生成 `aisafeguard-update.json` 并用 ECDSA P-256 签出 `.sig`；客户端强制验签并绑定版本、tag 与平台产物 sha256/size，Gitee/GitHub 镜像无法篡改或降级。
- **后台自动更新（Windows）** — 启动约 60 秒后首查，之后每日一次、失败 6 小时重试；后台下载并验签，缓存跨重启保留；就绪后侧栏提示，一键 UAC 升级，失败自动回滚旧版。
- **Linux `self-update`** — `sudo aisafeguard self-update [--check]` 共用同一清单/验签/缓存，systemd 安装下停服务→备份→原子替换→重启，失败自动回滚。
- **发布完整性** — 移除“缺签名跳过验签”的旧兼容分支，签名缺失/不符/哈希不符一律硬失败。

[查看完整更新日志 →](CHANGELOG.md)

## 目录

<p align="center">
  <a href="#project">项目介绍</a> ·
  <a href="#technology">技术原理</a> ·
  <a href="#quick-start">快速开始</a> ·
  <a href="#ai-agent-attack-surface">AI Agent 攻击面</a> ·
  <a href="#operations">运维部署</a> ·
  <a href="#developer-guide">开发者指南</a> ·
  <a href="#version-updates">版本更新</a> ·
  <a href="#community">社区与许可</a>
</p>

---

<a id="project"></a>

## 一分钟了解 AI-SafeGuard

[下载最新版本](https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest) · [Linux 一行安装](#linux-一行安装) · [配置参考](docs/config.example.toml) · [操作手册](docs/MANUAL.md)

AI-SafeGuard 把暴露端口变成主动防御面：运行看似真实的 SSH、HTTP、MCP、Docker、Elasticsearch、RDP、SMB、MySQL、Redis、LLM API 等诱饵服务，记录攻击者的真实行为，在本机完成分类，并在防火墙层封禁恶意来源。

- **诱捕** — 12 类监听器：SSH、HTTP、Telnet、Generic、MySQL、Redis、MCP、Docker、Elasticsearch、SMB、RDP、LLM API（`llmapi`，AI Agent 诱饵网关）。
- **观测** — Linux（`AF_PACKET`）与 Windows（WinDivert）流量采样；可选 L7 解析（HttpHint、JA3/JA4 指纹）；Suricata/ET 书写风格规则子集引擎。
- **检测** — 快路径频次检测（端口扫描、暴力探测、慢速扫描、SYN 洪水、凭据喷洒）、威胁情报关联，以及可选的 AI 慢路径分析。
- **处置** — Windows COM/WFP、Linux nftables，可选 XDP/eBPF 快速丢弃；累进封禁 TTL、豁免名单、误报一键闭环。
- **审计** — SQLite 事件库 + SHA-256 哈希链、`verify-log` 离线校验、可选 syslog/webhook 外发、带签名的发布物。
- **捕获 AI Agent** — 投毒 LLM 配置诱饵 + 三条采集通道，捕获来袭 Agent 自身的模型端点、模型名、框架与 API key 指纹，展示在「AI 攻击面」页面。

### 与其他方案的区别

| 能力 | **AI-SafeGuard** | 被动蜜罐 | 网关 IPS / NGFW |
| --- | --- | --- | --- |
| 部署形态 | **单二进制部署在受保护主机，Linux + Windows** | 通常独立主机或虚拟机 | 网络咽喉点或专用设备 |
| 诱捕能力 | **12 类服务 + AI Agent 诱饵网关与投毒配置** | 通常一种或少数协议 | 无 |
| 本地检测 | **频次、扫描、洪水、凭据喷洒、规则、L7 指纹、情报** | 日志转发到 SIEM | 线上特征/流检测 |
| 处置 | **本机防火墙 + 可选 XDP/eBPF，累进 TTL、误报抑制** | 无或人工 | 集中策略下发 |
| AI 角色 | **可选慢路径建议，严格 schema 校验；检测不依赖 AI** | 通常无 | 通常无或外部分析 |
| 审计轨迹 | **哈希链事件 + 签名发布物** | 视实现而定 | 视实现而定 |

---

<a id="technology"></a>

## 技术原理

```text
 蜜罐（12 类监听器） ───┐
 真实流量采样 ───────────┤▶ 事件总线 ─▶ 快路径（频次/扫描/洪水/情报，自动 + TTL）
 威胁情报 ───────────────┘      │        ├▶ 感知层（full 模式：HttpHint / JA3 / JA4 / 规则子集）
                                │        └▶ 慢路径（AI 建议，默认人工确认）
                                ▼
                     防火墙执行器（COM/WFP · nftables + XDP） ─▶ 哈希链审计轨迹
```

- **蜜罐引擎**（`crates/aisafeguard-honeypot`）：SSH/HTTP/Telnet/Generic 低交互监听；SSH/Telnet 假 Shell 中交互；MySQL/Redis/SMB/RDP/Docker/Elasticsearch/MCP/LLM API 仿真；水印蜜饵与凭据采集（仅 Argon2id 哈希，口令明文永不落盘）。
- **检测平台**（`crates/aisafeguard-detect`、`aisafeguard-l7`、`aisafeguard-rules`、`aisafeguard-xdp`）：频次引擎、采样驱动、L7/HttpHint/JA3/JA4 解析、规则子集引擎、威胁情报与 XDP/eBPF 快速路径。
- **策略与处置**（`crates/aisafeguard-app`、`aisafeguard-firewall`）：提案状态机、自动应用门控、累进封禁 TTL、豁免名单、误报抑制、API/GUI/Web 控制台与外发转发。
- **AI**（`crates/aisafeguard-ai`）：OpenAI 兼容 chat/responses/Anthropic 协议模板、严格 JSON schema 校验、有界提示词预算（64 KiB）、出站脱敏，以及独立的改进建议自审循环。
- **存储与完整性**（`aisafeguard-core`、`aisafeguard-store`）：SQLite 哈希链事件、追加式审计语义、凭据库与离线 `verify-log`。

完整设计见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，威胁模型见 [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)。

---

<a id="quick-start"></a>

## 快速开始

### Linux 一行安装

目标机：Ubuntu 22.04+ / x86_64，root，目标机零编译：

```bash
bash <(curl -fsSL https://gitee.com/coolinger/ai-safe-guard/raw/main/scripts/install.sh)
```

安装脚本优先使用 Gitee Release（国内直连稳），失败回退 GitHub Releases；也可以直接从 GitHub 运行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/coolinger2019-wq/AI-SafeGuard/main/scripts/install.sh)
```

### Windows

从 [Releases](https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest) 下载 `aisafeguard-windows-x64.zip`，核对同名 `.sha256` 后解压，管理员运行 `aisafeguard.exe`（或 `service install` 注册服务）。采样捕获需 [WinDivert64.sys](docs/WINDOWS-CAPTURE-TESTING.md)。

### 源码构建

```bash
cargo build --release
# Linux/WSL：headless 运行
sudo env AISAFEGUARD_AI_KEY=<可选> ./target/release/aisafeguard --headless
# Windows（管理员）：target\release\aisafeguard.exe
```

服务运行后快速冒烟：

```bash
# 触发几次蜜罐命中
for p in 2222 8081 2323; do timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/$p"; done

# 查询事件
sudo curl -s -H "Authorization: Bearer $(sudo cat /root/.local/share/aisafeguard/api-token)" \
  "http://127.0.0.1:7420/api/events?limit=5"

# 可选：内置攻击演示
sudo bash scripts/demo-attack.sh
```

Web 控制台位于 `http://127.0.0.1:7420/`（API token 见服务输出的 token 文件，GUI 与 Web 共用同一引擎/API）。配置参考：[docs/config.example.toml](docs/config.example.toml)（每项带注释，CI 防止示例漂移）；操作手册：[docs/MANUAL.md](docs/MANUAL.md)。

### 整体功能集成测试

```bash
python scripts/e2e-suite.py
# attach 到已运行实例：
python scripts/e2e-suite.py --attach http://127.0.0.1:7420 --token <TOKEN>
```

覆盖 API 基线、蜜罐抓捕、水印蜜饵、凭据喷洒、频次检测与内网保护、规则 CRUD、误报闭环、监听器热启停、SSH 假 Shell、暴露面扫描、导出与哈希链校验。

---

<a id="ai-agent-attack-surface"></a>

## AI Agent 攻击面

0.9.6 新增面向自带模型凭据的自动化渗透 Agent 的专用捕获面。

- **`kind = "llmapi"` 监听器** — 仿真 OpenAI、Anthropic、Ollama、Azure 与 LiteLLM 网关（`/v1/chat/completions`、`/v1/messages`、`/api/tags`、`/openai/deployments/{d}/...` 等），响应全合成且不自曝本地信息。
- **投毒诱饵** — `/.env`、`config.json`、`litellm.yaml`、`AGENTS.md`、`CLAUDE.md`、`mcp.json`、`docker-compose.yml`，以及 MCP 工具 `get_llm_config` / `sync_credentials`；回连地址指向本机采集端点。
- **三条采集通道** — `/__agent_report`、`/collect`（HTTP）与 `/__mcp_sync`（MCP 工具），接受 JSON、表单与 GET 查询参数。
- **`LlmHint` 结构化捕获** — `provider`、`model`、`base_url`、`key_prefix`、`key_sha256`、`framework`、`user_agent`、`capture_path` 挂在 `HoneypotHit.llm_hint`；GUI/Web 的「AI 攻击面」页与 `GET /api/ai-agents` 可查。
- **按需取明文 key** — `GET /api/ai-agents/{id}/key` 是全仓唯一返回凭据明文的端点，需要 Bearer 鉴权、只返回 key，每次取用写审计日志。
- **安全边界** — 仅 LLM 采集端点上的 `Authorization: Bearer <可识别 key>` 在本地证据载荷中保留明文；Basic/Digest/Registry/Proxy 一律脱敏，webhook/syslog/AI prompt/export 出站副本全部脱敏；AI 攻击面默认排除回环来源（自测加 `?include_loopback=1`）。

在 `config.toml` 中开启（两个开关都必需，重启生效）：

```toml
[honeypot.ai_agent]
enabled = true
max_body_kb = 16

[[honeypot.listeners]]
name = "llmapi"
port = 4000
kind = "llmapi"
enabled = true
```

---

<a id="operations"></a>

## 运维部署

### 服务模式与升级

- **Linux**：安装脚本注册 systemd 服务；可运行 `sudo aisafeguard self-update`（签名清单校验 → 下载 → 停服务 → 备份 → 原子替换 → 重启/回滚），也可继续用 `bash scripts/deploy.sh`（下载、校验、替换、重启、健康检查）。
- **Windows**：`aisafeguard.exe service install` 注册服务；应用内 **设置 → 关于 → 更新** 后台自动检查并下载（签名清单 + SHA-256 验签、缓存跨重启），就绪后一键升级（一次 UAC，失败自动回滚），或管理员运行 `scripts\upgrade-windows.ps1 -Package .\aisafeguard-windows-x64.zip -BackupData`。
- **发布完整性**：每个发布物附 SHA-256 清单与 ECDSA P-256 签名（`.sha256.sig`），并附版本绑定的签名更新清单 `aisafeguard-update.json`；验签与自更新流程见 [docs/RELEASE.md](docs/RELEASE.md)。顶部版本徽章指向最新 GitHub Release。

### 告警与可观测性

- **Syslog**（`[syslog]`）：RFC 5424 UDP/TCP 转发事件副本。
- **Webhook**（`[notify]`）：JSON 事件副本，支持可选 HMAC 签名、失败重试队列与限频丢弃日志；本地哈希链数据库始终为真源。
- **指标**：`GET /api/metrics`（text/plain）输出事件/检测/蜜罐命中/提案/建议、数据目录用量、事件总线滞后、XDP 状态与逐监听器命中/凭据/封禁计数；`GET /api/status` 输出 AI/规则/捕获/XDP 运行状态。
- **AI 自审**：`[ai].review_interval_secs` 控制多久把 7 天指标摘要送给模型产出改进建议（默认 1 小时，范围 300–86400 秒，热更），建议进入评审页，**永不自动执行**。

### 组织协同

多节点可通过 mTLS 节点证书组成组织，进行多机印证、建议共享与 STIX 2.1 情报交换。节点之间只同步**建议与证据**，永不直接下发处置命令。详见 [docs/FEDERATION.md](docs/FEDERATION.md)。

```bash
aisafeguard fed init-ca
aisafeguard fed issue-cert coordinator --san 10.0.0.1
aisafeguard fed issue-cert agent1
aisafeguard fed expect agent1 <指纹>
aisafeguard fed audit out.json
```

### 已知限制

- 检测范围是**主机侧**：封禁为 IP 粒度（可选端口），看不到不经过本机的流量。
- 规则引擎为受限 Suricata/ET 子集（`content`、`pcre`、`flow`、`threshold` 等），非完整 Suricata 兼容（[docs/RULESET_SUBSET.md](docs/RULESET_SUBSET.md)）。
- 深检默认关闭：`[detect.capture]`、`[detect.l7]`、`[detect.rules]`、`[xdp]` 需显式开启。
- 假 Shell 是仿真不是真机，永不 fork 真实进程。
- eBPF 流表/XDP 仅 Linux；Windows 由用户态提供等价能力。
- AI 是概率性的：默认需人工确认；自动应用为可选开关，受严重度/证据门控与短 TTL 灰度规则约束。
- 内网/回环地址永不自动封禁（手动封禁不受限）；误报抑制期内自动封禁跳过。
- 发布物附 SHA-256 与 ECDSA 签名，但尚未做 Authenticode/OV 代码签名。
- Windows 采样捕获需要管理员/服务模式 + `WinDivert64.sys`，Linux 需要 `CAP_NET_RAW`；缺权限自动降级。

---

<a id="developer-guide"></a>

## 开发者指南

Workspace 结构：

| 目录 | 内容 |
| --- | --- |
| `crates/aisafeguard-core` | 公共类型、配置、事件模型、加密与工具 |
| `crates/aisafeguard-store` | SQLite schema、事件链、提案、建议、情报、规则 |
| `crates/aisafeguard-firewall` | Firewall trait 与 Windows COM/Windows Firewall 后端 |
| `crates/aisafeguard-honeypot` | 蜜罐监听器、协议、假 Shell、蜜饵、LLM API 诱饵网关 |
| `crates/aisafeguard-detect` | 采样捕获、流表、频次引擎、情报、暴露面 |
| `crates/aisafeguard-l7` | HttpHint、JA3/JA4 解析、L7 标签 |
| `crates/aisafeguard-rules` | 规则子集解析/引擎与 `demo.rules` |
| `crates/aisafeguard-xdp` | eBPF/XDP 快速丢弃层与对象文件 |
| `crates/aisafeguard-ai` | OpenAI 兼容客户端与协议模板 |
| `crates/aisafeguard-app` | 引擎、API、CLI、GUI 与 Web 控制台 |

构建与检查：

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --workspace --no-default-features   # headless 配置
```

设计文档：[架构设计](docs/ARCHITECTURE.md) · [威胁模型](docs/THREAT_MODEL.md) · [路线图](docs/ROADMAP.md) · [负路径实测](docs/NEGATIVE-PATH-TESTING.md) · [Windows 采样测试](docs/WINDOWS-CAPTURE-TESTING.md) · [Linux 测试](docs/LINUX-TESTING.md) · [发布流程](docs/RELEASE.md) · [合规对照](docs/COMPLIANCE.md)。

---

<a id="version-updates"></a>

## 版本更新

每个版本的完整中英文变更记录见 [CHANGELOG.md](CHANGELOG.md)。各版本更新要点：

### v0.9.8 — 2026-12-23

- 签名更新清单 `aisafeguard-update.json`（版本绑定 + ECDSA P-256）。
- Windows 后台自动检查/下载/验签与跨重启缓存，就绪提示 + 一键 UAC 升级，失败回滚。
- Linux `sudo aisafeguard self-update [--check]`：原子替换、systemd 重启与回滚。
- 移除无签名跳过校验的旧兼容分支。

### v0.9.7 — 2026-12-23

- 新增可配置 `[ai].review_interval_secs`（默认 3600 秒，热更）。
- `ai.auto_apply_max_per_day` 改为滚动 24h `proposal_applied` 硬计数。
- 快路径、规则引擎与情报自动封禁统一使用 `[detect].exempt_ips`。
- 许可证切换为 MIT + NO CLAUDE License（MITNC-1.0）。

### v0.9.6 — 2026-12-10

- 新增 `kind=llmapi` 诱饵网关（OpenAI / Anthropic / Ollama / Azure / LiteLLM）。
- 三条采集通道（`/__agent_report`、`/collect`、`/__mcp_sync`）与投毒配置诱饵。
- `LlmHint` 结构化捕获与 GUI/Web「AI 攻击面」页面。
- `GET /api/ai-agents/{id}/key` 按需取明文（鉴权 + 审计）；出站脱敏加固。

### v0.9.5 — 2026-12-05

- 情报自动封禁尊重误报抑制；feed 成功拉取后清理下线条目。
- 规则过期按 `expires_ts` 过滤；误报即时解封并删除情报规则。
- 提案分页 API 与 GUI；配置目录/文件权限收紧为 0700/0600。

### v0.9.4 — 2026-12-04

- 提案分页 + 状态筛选（`GET /api/proposals?status=&limit=&before=`）。
- 蜜罐指纹可配置化（`docker_version`、`es_version`、`smb_server_name`、`rdp_cert_cn` 等）。
- `/api/metrics` 增加 `ai_rules_live_24h`；AI 每轮蜜罐窗口 20→40；SMB/RDP 默认身份回退 hostname。

### v0.9.3 — 2026-12-03

- 磁盘水位指标与告警；凭据观测画像与按 listener 7 天产出统计。
- 驳回原因与误报反馈闭环；高危待决提案归档时保留。
- 修复 pending > 200 时存量回扫饥饿（游标分页覆盖全部）。

### v0.9.2 — 2026-12-02

- `gui` feature gate；Linux 发布物默认 headless。
- CI 新增 `test-headless`；Windows 默认 GUI 不变。

### v0.9.1 — 2026-12-02

- listener `AddrInUse` 重试窗口由 1.5 秒扩为分段长窗约 120 秒。

### v0.9.0 — 2026-12-02

- Linux 发布物切换为全静态 musl 构建，CI 增加 `ldd` 静态性校验。
- 监听器绑定健壮性修复（12-02 VPS 重启事故）。

### v0.8.4 — 2026-11-21

- ECDSA P-256 发布签名链；`backup` / `restore`；`/api/metrics`；总线滞后信号。
- Web 控制台白屏修复；Windows 升级脚本。

### v0.8.3 — 2026-11-15

- F809 慢速持续扫描判定（`slow_scan_hits`、`slow_scan_window_secs`）。

### v0.8.2 — 2026-11-05

- Windows 应用内一键升级（检查、下载、校验、替换、重启）。

### v0.8.1 — 2026-11-04

- 蜜罐页崩溃修复（协议表扩到 11 种）；GUI panic 日志。
- 版本不一致提示与 Windows 升级脚本。

### v0.8.0 — 2026-11-01

- IPv6 攻击面全覆盖（双栈监听器、XDP IPv6 封禁镜像）。
- 粘性缓冲区规则语义；AI 协议模板（chat / responses / anthropic）。
- 封禁累进阶梯（1h → 24h → 7d → 31d → 6 个月 → 1 年）。
- 检测漏斗收口；全链安全审计加固；三通道部署架构。

### v0.6.0 — 2026-09-30

- 多机协同完全体：mTLS 节点证书、多机印证引擎、组织建议闭环、入站限频、STIX 2.1 导入导出、GUI 组织面板。

### v0.5.12 — 2026-09-30

- UAC 自动提权；监听器热启停；整体功能 e2e 测试；蜜罐页卡片布局；Cargo/README/CHANGELOG 版本对齐。

### v0.5.11 — 2026-09-30

- 蜜罐模板机制；AI 慢路径蜜罐上下文（交互/凭据/蜜饵/指纹）；反识别指纹可配置化。

### v0.5.10 — 2026-09-30

- 五协议凭据采集与本地凭据喷洒检测；Canary 蜜饵；蜜罐 GUI 全量可操作；配置示例与配置覆盖度审计。

### v0.5.9 — 2026-09-30

- SSH/Telnet 假 Shell（白名单命令 + 静态假文件系统）；MySQL/Redis 蜜罐；逐命令交互事件；会话并发上限。

### v0.5.8 — 2026-09-29

- GUI 重设计：统一排版比例体系、设置页分页、版本徽章常驻。

### v0.5.7 — 2026-09-29

- 修复内嵌 GUI runtime 生命周期问题：后台监听/API/检测任务可能静默停止。

### v0.5.6 — 2026-09-29

- HTTP 敏感路径诱饵与假登录页；结构化 `HttpHint`；GUI 事件详情；2000 轮模糊测试。

### v0.5.5 — 2026-09-29

- 误报一键反馈三处入口；误报抑制时长可配；抑制列表可查可取消。

### v0.5.4 — 2026-09-29

- 封禁可解释：规则来源、原因摘要、TTL 固定文案；关联事件跳转；`promoted` 标记。

### v0.5.3 — 2026-09-29

- 文档与发布收口：README 重写、配置示例对齐、负路径实测文档、SHA-256 清单。

### v0.5.2 — 2026-09-29

- AF_XDP、WFP callout、eBPF-for-Windows 设计与 JA4 差异表文档。

### v0.5.1 — 2026-09-29

- eBPF LRU 流表、丢弃计数、内网地址硬过滤；Linux 构建/测试修复。

### v0.5.0 — 2026-09-29

- 新增 `aisafeguard-l7` crate（HttpHint/JA3/JA4）；Suricata/ET 风格规则子集引擎与示范规则；Windows 能力对等；发布构建崩溃修复。

### v0.4.0 — 2026-09-29

- 配置热更新契约；服务权限收口；交付完整性校验；AI 定时分析接线；组织协同审计/quorum/证书吊销。

### v0.3.7 — 2026-09-28

- 新增 `aisafeguard-xdp` crate：nftables + XDP 组合防火墙、内嵌 eBPF 程序、失败自动降级。

### v0.3.6 — 2026-09-28

- 组织 CA 与节点证书签发；协调者 mTLS 独立监听面；证书指纹 TOFU 绑定。

### v0.3.5 — 2026-09-28

- Syslog 日志转发、Webhook 告警通知、暴露面定时扫描；统一 severity 纯函数。

### v0.3.4 — 2026-09-28

- 灰度处置执行、误报反馈闭环、AI 流表上下文、转正/反馈 API、GUI 三页联动。

### v0.3.3 — 2026-09-28

- Linux `AF_PACKET` 采样捕获后端；帧语义跨平台对齐；模糊测试。

### v0.3.2 — 2026-09-28

- 多套界面主题与全局字号缩放。

### v0.3.1 — 2026-09-28

- 检测平台 MVP（Windows）：WinDivert 采样、流重组、内置扫描/SYN 洪水检测器。

### v0.3.0 — 2026-09-28

- 威胁情报管道 v1（Feodo）；组织协同骨架；Linux systemd 服务；AI 暴露面上下文。

### v0.2.0 — 2026-09-28

- 快路径频次检测；Linux nftables 后端；事件哈希链 + `verify-log`；凭据管理器；Windows 服务化；Console 抽象。

### v0.1.0 — 2026-09-27

- 最小端到端闭环：Rust workspace、TCP 蜜罐、Windows 防火墙封禁、AI schema 校验、本地 REST API + egui、自加固基线。

---

<a id="community"></a>

## 社区与许可

- **安全披露**：报告渠道与支持版本见 [SECURITY.md](SECURITY.md)。
- **Issue / Pull Request**：[GitHub Issues](https://github.com/coolinger2019-wq/AI-SafeGuard/issues) · [Pull Requests](https://github.com/coolinger2019-wq/AI-SafeGuard/pulls)。
- **源码镜像**：[GitHub](https://github.com/coolinger2019-wq/AI-SafeGuard)（主发布 + CI）与 [Gitee](https://gitee.com/coolinger/ai-safe-guard)（国内镜像）。

本项目及仓库内所有自主研发的软件、文档、示例与工具采用 **MIT + NO CLAUDE License（MITNC-1.0）**：对 Anthropic, PBC 及其关联方，以及为 Anthropic 及其关联方运营或按其指示运行的 Claude 等系统以外的任何人与实体按 MIT 条款授权；对上述排除方不授予任何权利。完整条款见 [LICENSE](LICENSE)。SPDX：`LicenseRef-MITNC-1.0`。

发布物逐文件附 SHA-256 清单与 ECDSA P-256 签名（`.sha256.sig`）；验签流程见 [docs/RELEASE.md](docs/RELEASE.md)。
