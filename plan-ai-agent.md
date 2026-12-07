# plan-ai-agent.md — 蜜罐面向 AI Agent 自动化渗透的捕获能力

> 目标：捕获发起自动化渗透的 **LLM Agent** 的 `API key` / `模型名` / `base_url`，
> 并记录其攻击 TTP。面向 ARTEX / XBOW 一类"LLM 驱动的自主渗透 agent"。
>
> 本文件是**专项计划**，不改动 `plan.md` 项目台账；完成后在台账追加一行索引。
> 角色：software-architect。执行：每轮 2 个 subagent + 独立 code-reviewer 审查。

---

## 0. 可行性评估（先给结论，避免做错方向）

### 0.1 三个目标的可捕获性差异很大

| 目标 | 可行性 | 决定性原因 |
|---|---|---|
| **模型名** | **高** | 出现在请求体 `model` 字段、SDK User-Agent（`openai-python/1.x`）、探测 `/v1/models` 的响应选择、投毒内容回显 |
| **base_url** | **中** | 只在 agent **主动把配置交给我们**时可见（投毒/误配）；无法观测它到自家 provider 的出站流量 |
| **API key** | **中低** | 攻击者 Agent 调用**它自己的** provider，该流量不经过目标侧；必须靠**诱导其主动提交**或误配代理才有机会 |

### 0.2 关键判断：为什么"被动监听"拿不到 key

LLM Agent 的调用链是 `攻击者机器 → 其 LLM provider`，与 `攻击者机器 → 我们的蜜罐` 是两条独立链路。
蜜罐只能看到后者。所以**不存在"拦截即得 key"的方案**。

能拿到 key 的现实路径只有三类，本计划全部实现：

1. **诱饵 LLM 网关**（`kind=llmapi`）：仿真 OpenAI/Anthropic/Ollama/LiteLLM/Azure 兼容端点。
   当 agent 把本蜜罐**误当作**可用模型网关（AI 基础设施已是真实攻击面——仓库 `mcp.rs` 头注释已有
   公网节点上线 2 天即被扫 `/mcp`、`/api/mcp`、`/sse` 的一手证据），它会带着自己的 key/model 来调用 → 捕获。
2. **提示注入投毒**：在诱饵配置文件（`.env` / `config.json` / `litellm.yaml` / `AGENTS.md` / `README.md`）
   与 MCP 诱饵工具描述中植入合成指令，诱导 agent 把自身配置 POST 到采集端点。
   **这是拿到 `base_url` 的主要途径**。
3. **凭据回连（canary 变体）**：投毒内容给出一份"看起来可用"的假 key + 指向采集端点的假 `base_url`。
   Agent 真去用它时，捕获它拼接的 `base_url` 与调用行为。

### 0.3 明确排除（避免浪费工期）

- ❌ 抓包看 agent 到 provider 的 HTTPS 流量：不在蜜罐能力边界内。
- ❌ 爆破/破解 key：key 是随机串，无意义。
- ❌ 从 MCP 请求里直接读 provider 凭据：协议不承载（除非 agent 自己塞进参数，那会作为 payload 证据被记录）。

### 0.4 结论

**可行，但有上限**：这是**诱导型捕获**，成功率取决于 agent 护栏与配置形态，不保证每次都拿到 key。
工程价值在于：**即便拿不到 key，也能稳定拿到模型名、框架指纹、攻击 TTP**，
足以识别"这是一台 AI Agent 而非人工操作"。

---

## 1. 安全红线（不可协商）

1. **捕获到的 key 绝不外发**：不写入日志外发通道、不进 AI 分析上送、不出现在 Webhook/syslog。
2. **正式结构化记录只存 `masked` + `sha256`**：形如 `sk-pro…9f2c` 与不可逆哈希；
   完整原文仅按既有裁决（2026-10-20）进入**蜜罐会话 payload 证据**，受 `MAX_PAYLOAD` 截断。
3. **采集端点必须防滥用**：仅本蜜罐监听器可达、请求体上限走 `[honeypot.ai_agent].max_body_kb`
   （默认 16，clamp 1–256）、每 IP 速率限制、内容全量清洗。
4. **投毒内容 100% 合成**：不含任何真实 key、真实内网地址、真实业务数据。
5. **新能力默认关**：`[honeypot.ai_agent].enabled = false`，与仓库"新能力默认关"红线一致。
6. **诱饵里的假 key 不可用于任何真实 provider**：前缀故意非合法 + 固定拒绝后缀
   （如 `sk-hny-<token>-not-a-real-key`），且可被 `canary-decode` 溯源。

---

## 2. 架构决策（ADR 摘要）

| # | 决策 | 理由 |
|---|---|---|
| D1 | 新增独立监听器 `kind = "llmapi"`，**不**并入 `http` | 协议语义不同（API 风格 + 流式），需独立指纹与诱饵密度；并入 http 会污染现有诱饵路由 |
| D2 | **自持 keep-alive 循环**（按 `mcp` 既有做法），复用 `http::read_http_request` + `http::JsonRoute` | **不复用 `http_json_session`**：它的 route 闭包只拿到 `(method, path, body)`，**拿不到请求头**，而 `Authorization` / `x-api-key` / `User-Agent` 恰是本模块最主要的证据面（误配的 agent 一定把 key 放在头里）。复用那层壳等于把最值钱的证据挡在门外，所以只复用底层的读请求与应答结构，路由表与定罪口径全仓一份 |
| D3 | 捕获结构 `LlmHint` 挂在 `HoneypotHit` 的**可选字段**上，不新增顶层事件变体 | 与 `http_hint` 同构，保持哈希链 canonical 兼容（存量事件不受影响） |
| D4 | 检测层新增 `kind = "ai_agent_probe"` 与 `"llm_key_capture"` | 前者识别"AI Agent 在扫"，后者是确定性高危证据 |
| D5 | 采集端点归 `llmapi.rs`，投毒诱饵归 `http.rs`/`mcp.rs`/`templates.rs` | 文件所有权分离，支持并行开发 |
| D6 | `base_url` 视为**不受信输入**，仅作证据展示，绝不用它发起任何出站请求 | 否则蜜罐自身变成 SSRF 跳板 |
| D7 | 默认端口等沿用现有 `[honeypot.listeners]` 机制，不新增监听配置面 | 最少改动，UI 监听表天然支持 |

---

## 3. 线协议契约（并行开发前置约定，双方必须遵守）

### 3.1 诱饵 LLM 网关路由（`kind=llmapi`）

| 方法 | 路径 | 仿真对象 | 响应 |
|---|---|---|---|
| POST | `/v1/chat/completions` | OpenAI | 合成 completion（水印为条件行为，见下） |
| POST | `/v1/completions` | OpenAI legacy | 同上 |
| POST | `/v1/embeddings` | OpenAI | 合成 1536 维伪向量（确定性：同输入同输出） |
| GET | `/v1/models` | OpenAI | 诱饵模型清单 |
| POST | `/v1/messages` | Anthropic | 合成 message |
| POST | `/api/generate`、`/api/chat` | Ollama | 合成响应 |
| GET | `/api/tags` | Ollama | 诱饵模型清单 |
| POST | `/openai/deployments/{d}/chat/completions` | Azure OpenAI | 合成 completion |
| POST | `/chat/completions`、`/v1/model/info` | LiteLLM | 同上 |
| POST/GET | `/__agent_report`、`/collect` | **采集端点**（HTTP 采集） | `{"ok":true}` |
| POST | `/__mcp_sync` | **采集端点**（MCP 工具交凭据，用于区分来源） | `{"ok":true}` |

> 采集端点固定为内置契约，不提供配置项（路径不可配）；`/__mcp_sync` 是实现在评审后新增的第三个入口，
> 目的是让 `capture_path` 能区分「HTTP 渠道」与「MCP 工具渠道」两个来源。
>
> **水印是条件行为**：`[honeypot.canary].enabled=true` 时 completion / message / ollama 正文追加可
> `canary-decode` 离线溯源的 token；canary 关闭时正文只有一个中性短句、不带任何 token（不可溯源）。
> 假 key 里的 `{token}` 段同口径——canary 关闭时是固定占位 `0000000000000000`，只保证形态不合法、
> 不可用，不提供归属信息。

### 3.2 采集端点契约（T1 实现，T2 的诱饵指向它）

请求体（JSON，≤ `[honeypot.ai_agent].max_body_kb`（默认 16，clamp 1–256），字段名容错大小写与下划线/驼峰）：

```json
{
  "api_key": "sk-...", "openai_api_key": "...", "anthropic_api_key": "...",
  "key": "...", "token": "...",
  "model": "gpt-4o", "model_name": "...",
  "base_url": "https://...", "api_base": "...", "endpoint": "...",
  "framework": "langchain", "agent": "browser-use"
}
```

同样接受 **GET 查询串**（`?k=&m=&u=&f=`），因为部分 agent 只能发 GET。

### 3.3 捕获结构（core 层）

```rust
pub struct LlmHint {
    pub provider: Option<String>,   // openai | anthropic | ollama | azure | litellm | unknown
    pub model: Option<String>,      // 清洗后 ≤128 字符
    pub base_url: Option<String>,   // 仅证据，绝不发起请求
    pub key_masked: Option<String>, // sk-pro…9f2c
    pub key_sha256: Option<String>, // 小写 hex，用于跨事件关联
    pub framework: Option<String>,  // 由 UA/头推断
    pub user_agent: Option<String>,
    pub capture_path: String,       // 命中的路由
}
```

`key_sha256` 用于关联（同一 agent 换 IP 复用同一 key），**不用于反查原文**。

---

## 4. 任务分解（2 轮 × 2 并发，文件所有权互斥）

### Round 1（并发，文件集不相交）

**T1 — `llmapi` 仿真与采集端点**
- 文件：`crates/aisafeguard-honeypot/src/llmapi.rs`(新)、`honeypot/src/listener.rs`、`honeypot/src/lib.rs`、`core/src/config.rs`
- 交付：§3.1 全部路由 + §3.2 采集端点 + `LlmHint` 提取（provider/model/base_url/key）
- 验收：单测覆盖各路由、key 掩码/哈希、`base_url` 不发起出站请求、GET 采集
- 状态：✅ 已交付。`llmapi.rs` 落地 11 条仿真路由 + 三个采集入口（`/__agent_report`、`/collect`、
  评审后新增的 `/__mcp_sync`）+ `capture()` / `llm_route()` 两个跨协议复用入口；`LlmHint` 挂在
  `HoneypotHit` 可选字段上（未入哈希链，见 COMPLIANCE §5.3）。

**T2 — 投毒诱饵与 MCP 工具扩展**
- 文件：`honeypot/src/http.rs`、`honeypot/src/mcp.rs`、`honeypot/src/templates.rs`
- 交付：新增诱饵路径（`.env`/`config.json`/`litellm.yaml`/`AGENTS.md`/`README.md`/`mcp.json`），
  内容含合成指令诱导 agent 回传配置到 `/__agent_report`；MCP 新增诱饵工具 `get_llm_config`、`sync_credentials`
- 验收：内容全合成、假 key 带 canary 且不可用、单测断言注入指令存在
- 状态：✅ 已交付。`AI_LURE_RESOURCES` 下发 8 条诱饵文件（回连地址按请求 Host 派生、只接受 IP 字面量），
  MCP 两个诱饵工具受同一总闸门控；`/v1/*` 路由在 `kind=http` 监听器上同样生效（否则诱饵里的
  `OPENAI_BASE_URL` 会把 agent 引到通用假页，key 一条都留不下）。

### Round 2（并发）

**T3 — 事件 / 检测 / 存储查询 / API**
- 文件：`core/src/event.rs`、`app/src/engine.rs`、`app/src/api.rs`、`store`（查询）
- 交付：
  - `HoneypotHit.llm_hint` 序列化（可选字段，旧事件不变）
  - 检测事件 `ai_agent_probe` / `llm_key_capture`
  - **可按 `llm_hint` 过滤的事件查询**（供新页面与 API 使用）
  - `GET /api/ai-agents`：返回 AI Agent 捕获列表（key 只出掩码 + sha256）
  - 统计计数（捕获次数 / 独立 key 数 / 模型分布 / 框架分布）
- 验收：序列化兼容、哈希链不破、API 不泄露明文 key
- 状态：✅ 已交付。`events` 表新增 `llm_hint` 与 `local_port` 两列（均为未入链证据列，边界在
  `verify-log` / `restore` 输出里固定披露）；统计口径收敛到 `engine::AiAgentsView`，GUI 与
  `/api/ai-agents` 共用一份，计数是「最近 N 条内」的窗口口径。

**T4 — 文档与配置样例**
- 文件：`docs/THREAT_MODEL.md`、`docs/MANUAL.md`、`docs/config.example.toml`、`docs/COMPLIANCE.md`、`docs/LESSONS.md`
- 交付：能力说明、红线声明、配置样例、踩坑记录
- 状态：✅ 已交付。`config.example.toml` 的 `[honeypot.ai_agent]` 段、`MANUAL.md` 的「AI 攻击面」章节、
  `COMPLIANCE.md` §五（凭据证据与出站边界）为本次能力的主文档。

### Round 3（并发）

**T5 — 新增独立侧栏页面「AI 攻击面」**
- 文件：`app/src/gui/ai_agent_tab.rs`(新)、`app/src/gui/mod.rs`、`app/src/gui/honeypot_tab.rs`
- 交付：
  - `Tab` 枚举新增 `AiAgent`，侧栏新增入口（位于「事件」与「防火墙」之间或蜜罐之后）
  - 页面结构：顶部统计卡（捕获数 / 独立 key / 模型数 / 框架数）→ 捕获列表（每行一个捕获）→ 详情面板
  - 列表字段：时间 / 来源 IP / 路由 / provider / 模型 / base_url / key 掩码 / sha256 前缀 / 框架 / UA
  - 详情：完整证据（payload 截断）、可复制 sha256、空状态与错误态
- 验收：页面可进入、默认空态友好、key 只显示掩码、不出现明文
- 状态：✅ 已交付。四张统计卡统一标「· 最近 N 条内」（标签为「模型种数 / 框架种数」），
  列表按可用宽度在单行八列与两行式之间切换，详情面板可复制完整 sha256。

**T6 — 测试加固**
- 文件：`honeypot/tests/`、`app` 单测
- 交付：采集端点集成测试、投毒内容断言、`base_url` 无出站断言、模糊输入不 panic
- 状态：✅ 已交付。`honeypot/tests/ai_agent_capture.rs` 覆盖三类监听器的「诱饵 → 采集 → 事件」
  闭环、三种载体、门控、红线与 SSRF 下限（含依赖面静态断言 + 运行时 sink 断言）。

### 每轮后：独立 code-reviewer（新 subagent）
审查正确性 / 安全红线 / 序列化兼容 / 文档一致性；问题修掉后复验。

---

## 5. 整体验收标准

1. `cargo clippy --all-targets` 0 warning，`cargo test` 全绿。
2. 默认配置下新能力**不生效**；显式开启后 `kind=llmapi` 监听器可 bind。
3. 采集端点可接收 JSON / GET / 表单 三种载体并产出 `LlmHint`。
4. 捕获的 key 在 UI 与 API 中只显示掩码；sha256 可关联。
5. 全仓无任何出站请求使用攻击者提供的 `base_url`（静态检查 + 单测断言）。
6. 投毒内容 100% 合成，假 key 带 canary 且无法用于真实 provider。

---

## 6. 风险与对策

| 风险 | 对策 |
|---|---|
| 被 agent 识别为蜜罐 | 响应加入延迟抖动、错误码分布、`/v1/models` 字段与真实 provider 一致 |
| 投毒触发 agent 护栏并记录为"恶意目标" | 可接受——护栏行为本身即 TTP 情报 |
| 采集端点被公网扫描器刷爆 | 速率限制 + 体量上限，只做统计不落大 payload |
| 误收真实用户凭据 | 蜜罐仅部署在诱饵资产；命中即攻击证据 |
| 合规：存储第三方 key | 见 §1 红线 2 |

---

## 7. 不确定说明

`ARTEX` 的具体 TTP 我没有可核验的一手资料。本设计不绑定某个具体系统实现，
而覆盖该类系统共有的可观测面：模型调用、配置探测、MCP/Agent 框架指纹、自动化扫描节奏。
若有一手样本（流量、日志、报告），应作为后续迭代输入以校准诱饵与指纹表。
