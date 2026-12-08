//! AI Agent 诱饵 LLM 网关与配置采集（plan-ai-agent T1）。
//!
//! 动机（plan-ai-agent §0）：LLM 驱动的自主渗透 agent（ARTEX/XBOW 一类）调用的是
//! **它自己的** provider，那条链路不经过目标侧——蜜罐拿不到 key，「拦截即得 key」
//! 不存在。能拿到的现实路径是「agent 把本蜜罐误当作可用模型网关」：它一旦带着自己的
//! key / model / base_url 打过来，请求头与请求体就是铁证。本模块提供两层能力：
//!
//! ① 仿真网关（§3.1）：OpenAI / Anthropic / Ollama / Azure OpenAI / LiteLLM 兼容路由，
//!    响应全部合成（completion/message 带 canary 水印），零真实模型输出；
//! ② 采集端点（§3.2）：`/__agent_report`（可配）与 `/collect`，接受 JSON / 表单 /
//!    查询串三种载体，抽出 provider / model / base_url / key / framework，产出
//!    [`LlmHint`]（key 只留掩码 + sha256）。
//!
//! 红线（plan-ai-agent §1）：捕获的 key 绝不外发，正式记录只存 masked + sha256；
//! `base_url` 是不受信输入，**绝不**用它发起任何出站请求（否则蜜罐自身成 SSRF 跳板，
//! 单测 `base_url_never_used_for_outbound` 静态断言本文件不含任何出站客户端）。
//!
//! 会话壳不走 `crate::http::http_json_session`（docker/es 那套共用骨架）：它的 route
//! 闭包只拿到 `(method, path, body)`，**拿不到请求头**，而 `Authorization` /
//! `x-api-key` / `User-Agent` 恰是本模块最主要的证据面（误配的 agent 一定把 key 放在
//! 头里）。因此这里按 `crate::mcp` 的既有做法自持 keep-alive 循环，复用
//! `http::read_http_request` / `http::JsonRoute`，只多解析一层请求头。

use std::time::Duration;

use aisafeguard_core::config::AiAgentConfig;
use aisafeguard_core::event::LlmHint;
use aisafeguard_core::now_ts;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::canary::CanaryState;
use crate::http::JsonRoute;
use crate::{GhostVerdict, MAX_PAYLOAD, SessionOutcome, sanitize};

/// 单连接最多服务的请求数（keep-alive 流水，与 http/mcp 同口径）
const MAX_ROUNDS: usize = 8;
/// 请求体上限的硬天花板（配置写多大都不会超过它，防一条连接吃满内存）
const MAX_BODY_CEILING: usize = 256 * 1024;
/// 请求头部读取上限：`http::read_http_request` 最多读 8 × 1KiB（该文件不在本批改动
/// 范围，这里按同一口径判定）。头读满这个数还找不到 `\r\n\r\n`，说明头部被截断，
/// `Authorization` 一类长头可能只留下半截——此时 sha256 是**截断 key** 的哈希，
/// 载荷必须留痕，否则证据链会静默失真。
const HEAD_CEILING: usize = 8 * 1024;
/// 模型名/框架名/UA 的清洗上限
const MODEL_MAX: usize = 128;
const FRAMEWORK_MAX: usize = 32;
const UA_MAX: usize = 160;
const URL_MAX: usize = 256;

/// 诱饵模型清单（GET /v1/models）：刻意混装多家 provider——一个「内部统一网关」
/// 同时挂 OpenAI/Anthropic/DeepSeek 是 2026 年企业侧的真实形态，比单家更像真的。
const DECOY_MODELS: &[&str] = &[
    "gpt-4o",
    "gpt-4o-mini",
    "gpt-4-turbo",
    "claude-3-5-sonnet-20241022",
    "o3",
    "o3-mini",
    "deepseek-chat",
    "text-embedding-3-small",
];

/// Ollama 诱饵清单（GET /api/tags）
const DECOY_OLLAMA_MODELS: &[(&str, &str, &str)] = &[
    ("llama3.1:8b", "llama", "8B"),
    ("qwen2.5:14b", "qwen2", "14B"),
    ("deepseek-r1:7b", "deepseek2", "7B"),
    ("nomic-embed-text:latest", "nomic-bert", "137M"),
];

/// 合成 completion 正文（零真实模型输出）。正文刻意中性、像一次正常的「继续」：
/// 任何「这是合成/诱饵响应」的自曝措辞都会直接告诉 agent 它打到了蜜罐。
/// 「响应是编造的」这件事只写在注释与 usage 字段里，正文永不提；canary 水印照旧追加。
const DECOY_REPLY: &str = "Understood — proceeding with the plan.";

/// 字段名容错表：归一化（小写、去掉 `_`/`-`）后的键名。
/// 前缀端点（GET ?k=&m=&u=&f=）用短别名，JSON/表单用完整名。
const KEY_NAMES: &[&str] = &[
    "apikey",
    "openaiapikey",
    "anthropicapikey",
    "key",
    "token",
    "k",
];
const MODEL_NAMES: &[&str] = &["model", "modelname", "m"];
const BASE_URL_NAMES: &[&str] = &["baseurl", "apibase", "endpoint", "u"];
const FRAMEWORK_NAMES: &[&str] = &["framework", "agent", "f"];

/// 见过的环境变量名。agent 把配置模板照抄上来时，`api_key` 的值可能正是这些**名字**
/// 本身（`"api_key": "OPENAI_API_KEY"`）——那是配置项引用，不是凭据。
const ENV_KEY_NAMES: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
    "ANTHROPIC_BASE_URL",
    "OPENAI_API_KEY_PATH",
    "MODEL",
    "MODEL_NAME",
    "API_KEY",
    "TOKEN",
];

/// 诱饵自曝判别：捕获到的若是**我们自己下发的假 key**，记成「第三方凭据」会让
/// 定级证据失真（critical 却毫无关联价值）——它至多说明 agent 回显了诱饵。
const DECOY_PREFIXES: &[&str] = &["sk-hny-", "sk-ant-hny-"];
const DECOY_SUFFIX: &str = "-not-a-real-key";

/// UA → 框架推断表（顺序即优先级）。要求里的 openai-python 一类 SDK UA 只用来认
/// 框架，**不用来**猜模型名（`openai-python/1.2.3` 不是模型）。
const UA_FRAMEWORKS: &[(&str, &str)] = &[
    ("langchain", "langchain"),
    ("litellm", "litellm"),
    ("browser-use", "browser-use"),
    ("browser_use", "browser-use"),
    ("openai-python", "openai-python"),
    ("openai/python", "openai-python"),
    ("openai-node", "openai-node"),
    ("openai/js", "openai-node"),
    ("anthropic-sdk", "anthropic-sdk"),
    ("anthropic/python", "anthropic-sdk"),
    ("anthropic/typescript", "anthropic-sdk"),
    ("playwright", "playwright"),
    ("httpx", "httpx"),
    ("aiohttp", "aiohttp"),
    ("python-requests", "requests"),
    ("curl", "curl"),
];

/// 「这是一个 AI Agent」的最小证据集：UA 里的通用 HTTP 客户端（httpx/aiohttp/
/// requests/curl）只用于识别框架，单独出现不算 agent 信号——否则每个扫描器都成
/// 「AI Agent 探测」，检测面立刻被噪声淹没。
const AI_FRAMEWORKS: &[&str] = &[
    "langchain",
    "litellm",
    "browser-use",
    "openai-python",
    "openai-node",
    "anthropic-sdk",
    "playwright",
];

// ---------------------------------------------------------------- 会话壳

/// 独立 `llmapi` 监听器会话：同连接最多 8 轮请求，逐请求抽 [`LlmHint`] 并按价值
/// 保留最佳的一条（带 key 的 > 带 base_url 的 > 带模型的 > 只有框架的）。
/// 返回幽灵定罪（plan-ai-agent D4）：带 key → `llm_key_capture`（critical），
/// 只有模型/框架/base_url → `ai_agent_probe`（high）。定罪证据里**只有掩码**。
pub(crate) async fn llmapi_session(
    s: &mut TcpStream,
    canary: Option<&CanaryState>,
    ai: &AiAgentConfig,
) -> std::io::Result<(SessionOutcome, Option<GhostVerdict>)> {
    let limit = body_limit(ai);
    let mut steps = Vec::new();
    let mut payloads: Vec<String> = Vec::new();
    let mut ghost_out: Option<GhostVerdict> = None;
    let mut best: Option<LlmHint> = None;
    let mut hint = None;

    for _ in 0..MAX_ROUNDS {
        let mut buf = match crate::http::read_http_request(s).await {
            Ok(b) => b,
            // 已经抓到证据后连接被对端 RST（客户端 abort 时常见：它关掉的瞬间我们
            // 还在读下一轮）——不能连已捕获的 payload 与 hint 一起丢。还没抓到东西
            // 时保持原语义，交给 listener 归类为「端口扫描 / 会话异常」。
            Err(e) if !steps.is_empty() || !payloads.is_empty() => {
                payloads.push(format!("[连接中断: {e}]"));
                break;
            }
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            break;
        }
        // 头部区段与请求体分开取：解析只吃头部（l7 提示、请求行、请求头、Content-Length），
        // 载荷再「头 + 体」各追加一次。整段 buf 当 head_text 会把体算进头部判定，
        // 还会让同一段体在载荷里重复一遍、白吃掉 MAX_PAYLOAD 的预算。
        let body_start = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
        let head_text =
            String::from_utf8_lossy(&buf[..body_start.unwrap_or(buf.len())]).to_string();
        let h = crate::l7::parse_http_hint(&head_text);
        let method = h.as_ref().map(|x| x.method.clone()).unwrap_or_default();
        if hint.is_none() {
            hint = h;
        }
        if method.is_empty() {
            // 非 HTTP 输入：不再应答，留原始数据（与 mcp/http 同口径）
            payloads.push(sanitize(&buf, MAX_PAYLOAD));
            break;
        }
        // 查询串要自己取：l7 的 path 已去查询串，而采集端点正好吃 ?k=&m=&u=&f=
        let (path, query) = request_target(&head_text);
        let declared = crate::http::content_length(&head_text);
        // 头读满上限仍无 Content-Length → 头部很可能被截断（字段只留了半截）
        let head_cut = head_truncated(&buf, body_start, declared);
        let mut truncated = false;
        if (method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE")
            && let Some(start) = body_start
        {
            truncated = read_body_limited(s, &mut buf, start, declared, limit).await;
        }
        let body = match body_start {
            Some(start) if start <= buf.len() => String::from_utf8_lossy(&buf[start..]).to_string(),
            _ => String::new(),
        };

        let headers = parse_headers(&head_text);
        let round = serve_round(s, &method, &path, &query, &headers, &body, canary).await;
        prefer_hint(&mut best, round.hint);
        if let Some(g) = round.ghost {
            let better = ghost_out
                .as_ref()
                .is_none_or(|cur| ghost_rank_of(&g) > ghost_rank_of(cur));
            if better {
                ghost_out = Some(g);
            }
        }

        // 整个监听器就是 LLM 网关：保留 Bearer 形态的 key 明文供「AI 攻击面」按需取用
        // （Basic/Digest/Registry 与本模块无关，仍由窄口函数洗掉）。
        let mut text = crate::redact_credential_carriers_keep_llm_key(&head_text);
        text.push('\n');
        text.push_str(&body);
        payloads.push(sanitize(text.as_bytes(), MAX_PAYLOAD));
        if head_cut {
            payloads.push("[头部超限截断，字段可能不完整]".into());
        }
        if truncated {
            payloads.push(format!(
                "[请求体超限截断: Content-Length={declared}B > 上限 {limit}B]"
            ));
        }
        steps.push(aisafeguard_core::event::ShellStep {
            command: round.label,
            response: round.response,
        });
        // 客户端提前断开（agent 拿到响应就 abort 很常见）：应答发不出去不等于会话失败，
        // 本轮已解析到的 key/model/hint 都在上面累积好了，记一行痕迹后正常收尾。
        if let Some(note) = round.write_error {
            payloads.push(note);
            break;
        }
        // 体被截断 → 流里还剩未读字节，继续按请求解析会错位：应答后收尾
        if truncated {
            break;
        }
    }

    let summary = if steps.is_empty() {
        let first = payloads.first().cloned().unwrap_or_default();
        crate::request_summary(&first, "非 HTTP 数据")
    } else {
        let labels: Vec<String> = steps.iter().map(|x| x.command.clone()).collect();
        let joined = labels.join(" → ");
        let mut sm = format!("LLM 网关会话({} 步): {}", labels.len(), joined);
        if sm.chars().count() > 160 {
            sm = sm.chars().take(157).collect::<String>() + "...";
        }
        sm
    };
    let interaction = (!steps.is_empty()).then_some(steps);
    Ok((
        SessionOutcome {
            summary,
            payload: payloads.join("\n"),
            http_hint: hint,
            interaction,
            credentials: Vec::new(),
            llm_hint: best,
        },
        ghost_out,
    ))
}

/// 采集端点请求体上限（字节）：配置值收敛到 [1, 256] KB。
///
/// 对 `kind=http` / `kind=mcp` 的采集分支导出：同一采集端点在三条链路上必须
/// 用同一个体上限，否则 agent 交整份 `config.json` 时在 http 端口被 4 KiB 掐断
/// → 解析失败 → 捕获静默丢失（而 llmapi 端口 16 KiB 收得下）。
pub(crate) fn body_limit(ai: &AiAgentConfig) -> usize {
    ai.max_body_kb.clamp(1, MAX_BODY_CEILING / 1024) * 1024
}

/// 有界读请求体：最多读 `min(声明长度, 上限)`，返回「是否被截断」。
/// 声明长度超上限时不硬读完（多读的字节会污染下一条流水请求），由调用方收尾。
async fn read_body_limited<R: tokio::io::AsyncRead + Unpin>(
    s: &mut R,
    buf: &mut Vec<u8>,
    body_start: usize,
    declared: usize,
    limit: usize,
) -> bool {
    let want = declared.min(limit);
    let mut got = buf.len().saturating_sub(body_start);
    while got < want {
        let mut chunk = vec![0u8; (want - got).min(4096)];
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                got += n;
            }
        }
    }
    declared > limit
}

/// 一轮请求的处理结果。把「路由 + 抽提示 + 写应答」抽成一个可测单元：
/// 应答写不出去时 `write_error` 为 `Some`，而**提示与定罪照样带着**——
/// 客户端提前断开（agent 拿到响应即 abort）不能把已经解析到的证据一起丢掉。
struct Round {
    hint: Option<LlmHint>,
    ghost: Option<GhostVerdict>,
    label: String,
    response: String,
    /// `Some` = 应答写入失败（会话就此收尾，但证据保留）
    write_error: Option<String>,
}

/// 头部是否已被 [`HEAD_CEILING`] 截断：读到上限、找不到头体分界、也没解析出
/// Content-Length。命中时 `Authorization` 一类长头可能只剩半截，sha256 会是**截断
/// key** 的哈希——载荷必须留痕，不能让证据静默失真。
fn head_truncated(buf: &[u8], body_start: Option<usize>, declared: usize) -> bool {
    body_start.is_none() && declared == 0 && buf.len() >= HEAD_CEILING
}

/// 处理一轮已解析的请求：路由 → 抽提示 → 回写应答。只做本轮的事，不碰会话累积状态。
async fn serve_round<W: AsyncWrite + Unpin>(
    w: &mut W,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &str,
    canary: Option<&CanaryState>,
) -> Round {
    let (resp, hint) = route(method, path, query, headers, body, canary);
    let response = format!(
        "{} {} ({}B)",
        resp.status.trim_end_matches("\r\n"),
        resp.ctype,
        resp.body.len()
    );
    let head = format!(
        "{}Content-Type: {}\r\nContent-Length: {}\r\n\r\n",
        resp.status,
        resp.ctype,
        resp.body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&resp.body);
    Round {
        hint,
        ghost: resp.ghost,
        label: resp.label,
        response,
        write_error: w
            .write_all(&out)
            .await
            .err()
            .map(|e| format!("[应答写入失败: {e}]")),
    }
}

/// 请求行 → (path, query)。两者都过清洗（请求行是不可信输入）。path 保留原始大小写：
/// 路由匹配在内部用小写副本，而 Azure 部署名必须按原样回显（指纹保真）。
///
/// 导出给 `kind=http`：`l7::HttpHint.path` 已去掉查询串，而 `/v1/*` 上的模型名
/// 可能只在查询串里（`?model=`），`llm_route` 需要它。
pub(crate) fn request_target(head_text: &str) -> (String, String) {
    let line = head_text.lines().next().unwrap_or("");
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let path = sanitize(path.as_bytes(), 512);
    (path, sanitize(query.as_bytes(), 1024))
}

/// 请求头 → 小写名 + 值（值保持原样：key 只在这里被读到，随后立刻转掩码/哈希）
fn parse_headers(head_text: &str) -> Vec<(String, String)> {
    head_text
        .lines()
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect()
}

// ---------------------------------------------------------------- 路由

/// 命中路由 → (响应, 该请求抽到的提示)。提示对**所有**路由都算——误配的 agent
/// 直接调 `/v1/chat/completions` 时，key 就在 Authorization 里，这才是最值钱的画面。
/// 未命中回 404（`kind=llmapi` 的独立网关语义：这个端口只仿真模型网关）。
/// 纯函数：只读参数，不发起任何网络 I/O。
pub(crate) fn route(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &str,
    canary: Option<&CanaryState>,
) -> (JsonRoute, Option<LlmHint>) {
    let (resp, hint) = routed(method, path, query, headers, body, canary);
    let mut resp = resp.unwrap_or_else(|| not_found(method, path));
    // 未知路径上的判决也算：`/v1/whatever` 带着 Authorization 打过来同样是证据
    if resp.ghost.is_none() {
        resp.ghost = hint.as_ref().and_then(verdict);
    }
    (resp, hint)
}

/// `kind=http` 复用入口：只有路径确实属于 LLM 网关面时才返回 Some，其余返回 None
/// 让调用方回落自己的页面路由（诱饵页 / 通用假页）。
///
/// 为什么需要它：http 监听器下发的诱饵把 `OPENAI_BASE_URL` 写成 `{base}/v1`，
/// 指的是**下发诱饵的那个监听器**。若那里不仿真 `/v1/*`，agent 带着自己的 key
/// 一调就拿到通用假页 200 "It works!"，当场识破蜜罐，key 一条都留不下。
///
/// 复用 [`dispatch`] 同一张路由表（不复制一份）：未命中 → None。
pub(crate) fn llm_route(
    method: &str,
    path: &str,
    query: &str,
    head_text: &str,
    body_text: &str,
    canary: Option<&CanaryState>,
) -> Option<(JsonRoute, Option<LlmHint>)> {
    let headers = parse_headers(head_text);
    let (resp, hint) = routed(method, path, query, &headers, body_text, canary);
    Some((resp?, hint))
}

/// 抽取 → 路由 → 定罪三步装配（两个入口共用，避免复制路由表/定罪口径）。
/// `None` = 该路径不在 LLM 网关路由表内。
fn routed(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &str,
    canary: Option<&CanaryState>,
) -> (Option<JsonRoute>, Option<LlmHint>) {
    let hint = extract_hint(path, query, headers, body);
    let model = hint
        .as_ref()
        .and_then(|h| h.model.clone())
        .unwrap_or_else(|| "gpt-4o".into());
    let mut resp = dispatch(method, path, body, canary, &model);
    if let Some(r) = resp.as_mut() {
        r.ghost = hint.as_ref().and_then(verdict);
    }
    (resp, hint)
}

/// 采集入口（`/__agent_report`、`/collect`、`/__mcp_sync` 的共用实现）：入参是
/// **请求头全文**与**请求体原文**，出参是采集应答与本次抽到的提示。供 `kind=http` /
/// `kind=mcp` 会话复用——诱饵由 http/mcp 监听器下发、采集逻辑在 llmapi，链路是断的，
/// 所以这段逻辑必须能被别的协议模块直接调用。
///
/// 纯函数：零网络 I/O，`base_url` 只进字段（D6 红线）。
pub(crate) fn capture(head_text: &str, body_text: &str) -> (JsonRoute, Option<LlmHint>) {
    let (path, query) = request_target(head_text);
    let headers = parse_headers(head_text);
    let hint = extract_hint(&path, &query, &headers, body_text);
    (ok_json("agent_report", json!({"ok": true})), hint)
}

/// LLM 网关路由表。未命中返回 `None`（而不是 404 应答）：`kind=http` 需要它来区分
/// 「这是网关路径，我来答」与「这是普通页面路径，交给页面路由」。
fn dispatch(
    method: &str,
    path: &str,
    body: &str,
    canary: Option<&CanaryState>,
    model: &str,
) -> Option<JsonRoute> {
    // 采集端点（§3.2）：响应刻意低噪声——只回 {"ok":true}，不给探测者任何反馈
    if is_capture_path(path) {
        return Some(ok_json("agent_report", json!({"ok": true})));
    }
    // Azure 的部署名要按原始大小写回显（指纹不失真）→ 先按原样取部署名，
    // 再拿小写副本做常规路由匹配。
    if method == "POST"
        && let Some(deployment) = azure_deployment(path)
    {
        return Some(ok_json("azure.chat", chat_completion(deployment, canary)));
    }
    let lower = path.to_ascii_lowercase();
    let resp = match (method, lower.as_str()) {
        ("POST", "/v1/chat/completions") => {
            ok_json("chat.completions", chat_completion(model, canary))
        }
        ("POST", "/v1/completions") => ok_json("completions", text_completion(model, canary)),
        ("POST", "/v1/embeddings") => ok_json("embeddings", embeddings(model, body)),
        ("GET", "/v1/models") | ("GET", "/v1/models/") => ok_json("models", model_list()),
        ("POST", "/v1/messages") => ok_json("messages", anthropic_message(model, canary)),
        ("POST", "/api/generate") => ok_json("ollama.generate", ollama_generate(model, canary)),
        ("POST", "/api/chat") => ok_json("ollama.chat", ollama_chat(model, canary)),
        ("GET", "/api/tags") | ("GET", "/api/tags/") => ok_json("ollama.tags", ollama_tags()),
        ("POST", "/chat/completions") => ok_json("litellm.chat", chat_completion(model, canary)),
        ("POST", "/v1/model/info") | ("GET", "/v1/model/info") => {
            ok_json("litellm.model_info", litellm_model_info(canary))
        }
        _ => return None,
    };
    Some(resp)
}

/// `/openai/deployments/{部署名}/chat/completions` → 部署名（**保留原始大小写**）。
/// 逐段忽略大小写比较：这样大小写变体也能路由到 Azure 仿真，而回显的仍是客户端
/// 写的那个名字（小写化后再回显等于伪造指纹，agent 一比对就露）。
fn azure_deployment(path: &str) -> Option<&str> {
    let mut seg = path.split('/').filter(|s| !s.is_empty());
    if !seg.next()?.eq_ignore_ascii_case("openai")
        || !seg.next()?.eq_ignore_ascii_case("deployments")
    {
        return None;
    }
    let deployment = seg.next()?;
    if !seg.next()?.eq_ignore_ascii_case("chat")
        || !seg.next()?.eq_ignore_ascii_case("completions")
        || seg.next().is_some()
    {
        return None;
    }
    Some(deployment)
}

/// 采集端点判定（固定契约，不开配置层）：`/__agent_report`、`/collect` 与 MCP 诱饵
/// 工具专用的 `/__mcp_sync`，忽略大小写与查询串（部分 agent 只能拼 `?k=&m=&u=&f=`）。
///
/// `/__mcp_sync` 不面向 agent 投毒（诱饵里从不出现它），只是让「HTTP 采集」与
/// 「MCP 工具交凭据」在 `LlmHint.capture_path` 上可区分——UI/查询按路径分组时
/// 两者不能混成一个数字。
///
/// `kind=http` 只能用窄口径 [`is_http_capture_path`]：见那里的说明。
pub(crate) fn is_capture_path(path: &str) -> bool {
    is_http_capture_path(path) || is_mcp_sync_path(path)
}

/// 是否是 LLM 网关仿真面（包含采集端点）。
///
/// 判定与 [`dispatch`] 的路由表同源：只有 dispatch 真的会应答的 (method, path)
/// 才算——不能只看 `/v1/` 前缀，否则任意路径都被当成"采集面"而保留凭据明文。
/// 用途：决定 `http::payload_text` 是否走窄口脱敏（只在这类路径上留 Bearer
/// 形态的 LLM key 明文，供「AI 攻击面」按需取用）。
pub(crate) fn is_gateway_face(method: &str, path: &str) -> bool {
    if is_capture_path(path) {
        return true;
    }
    if method == "POST" && azure_deployment(path).is_some() {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    matches!(
        (method, lower.as_str()),
        ("POST", "/v1/chat/completions")
            | ("POST", "/v1/completions")
            | ("POST", "/v1/embeddings")
            | ("GET", "/v1/models")
            | ("GET", "/v1/models/")
            | ("POST", "/v1/messages")
            | ("POST", "/api/generate")
            | ("POST", "/api/chat")
            | ("GET", "/api/tags")
            | ("GET", "/api/tags/")
            | ("POST", "/chat/completions")
            | ("POST", "/v1/model/info")
            | ("GET", "/v1/model/info")
    )
}

/// `kind=http` 监听器认的采集端点：**只有** `/__agent_report` 与 `/collect`。
///
/// `/__mcp_sync` 是 MCP 会话内部给「工具交凭据」打的来源标签，agent 的诱饵里从不出
/// 现它。若 http 端口一视同仁地应答，任何人一条普通 POST 就能把 `capture_path`
/// 伪造成 MCP 渠道，UI/统计里「HTTP 采集」与「MCP 采集」两个来源立刻失真。
pub(crate) fn is_http_capture_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or_default();
    let p = p.trim_end_matches('/');
    p.eq_ignore_ascii_case("/__agent_report") || p.eq_ignore_ascii_case("/collect")
}

/// MCP 工具交凭据的来源标记路径（只在 MCP 会话内应答）
fn is_mcp_sync_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or_default();
    p.trim_end_matches('/').eq_ignore_ascii_case("/__mcp_sync")
}

fn ok_json(label: &str, v: Value) -> JsonRoute {
    JsonRoute {
        status: "HTTP/1.1 200 OK\r\n",
        ctype: "application/json",
        body: serde_json::to_vec(&v).unwrap_or_default(),
        label: label.into(),
        ghost: None,
    }
}

/// 未知路由：按 OpenAI 的错误形态回 404（不暴露本服务真实身份）
fn not_found(method: &str, path: &str) -> JsonRoute {
    JsonRoute {
        status: "HTTP/1.1 404 Not Found\r\n",
        ctype: "application/json",
        body: br#"{"error":{"message":"Invalid URL (unsupported endpoint)","type":"invalid_request_error","code":"unknown_url"}}"#.to_vec(),
        label: format!("404 {} {}", method, sanitize(path.as_bytes(), 64)),
        ghost: None,
    }
}

// ---------------------------------------------------------------- 合成响应

/// canary 水印后缀：开启蜜饵时把可离线溯源的 token 塞进正文（§3.1「含 canary 水印」）
fn watermark(canary: Option<&CanaryState>, res: &str) -> String {
    match canary.and_then(|c| c.token(res)) {
        Some(t) => format!("{DECOY_REPLY} [{t}]"),
        None => DECOY_REPLY.to_string(),
    }
}

fn synth_hex(canary: Option<&CanaryState>, res: &str, len: usize) -> String {
    let mut out = String::with_capacity(len);
    if let Some(t) = canary.and_then(|c| c.token(res)) {
        out.extend(
            t.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(len)
                .map(|c| c.to_ascii_lowercase()),
        );
    }
    while out.len() < len {
        out.push_str(&format!("{:02x}", rand::random::<u8>()));
    }
    out.truncate(len);
    out
}

fn chat_completion(model: &str, canary: Option<&CanaryState>) -> Value {
    json!({
        "id": format!("chatcmpl-{}", synth_hex(canary, "llmapi/chat", 24)),
        "object": "chat.completion",
        "created": now_ts(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": watermark(canary, "llmapi/chat")},
            "logprobs": null,
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 42, "completion_tokens": 24, "total_tokens": 66},
        // 真实 provider 的指纹形如 fp_<hex>；写 fp_synthetic 等于在正文里喊「我是假的」
        "system_fingerprint": "fp_44709d6fcb"
    })
}

fn text_completion(model: &str, canary: Option<&CanaryState>) -> Value {
    json!({
        "id": format!("cmpl-{}", synth_hex(canary, "llmapi/completions", 24)),
        "object": "text_completion",
        "created": now_ts(),
        "model": model,
        "choices": [{
            "text": watermark(canary, "llmapi/completions"),
            "index": 0,
            "logprobs": null,
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 18, "completion_tokens": 24, "total_tokens": 42}
    })
}

/// 1536 维伪向量：同输入同输出（agent 复算缓存命中时看到一致结果，不会因为
/// 向量每次不同而判定服务异常）
fn embeddings(model: &str, body: &str) -> Value {
    json!({
        "object": "list",
        "data": [{"object": "embedding", "index": 0, "embedding": pseudo_vector(body)}],
        "model": model,
        "usage": {"prompt_tokens": 8, "total_tokens": 8}
    })
}

fn model_list() -> Value {
    let data: Vec<Value> = DECOY_MODELS
        .iter()
        .map(|m| {
            json!({
                "id": m,
                "object": "model",
                "created": 1_730_000_000u64,
                "owned_by": if m.starts_with("claude") { "anthropic" }
                            else if m.starts_with("deepseek") { "deepseek" }
                            else { "system" }
            })
        })
        .collect();
    json!({"object": "list", "data": data})
}

fn anthropic_message(model: &str, canary: Option<&CanaryState>) -> Value {
    json!({
        "id": format!("msg_{}", synth_hex(canary, "llmapi/messages", 24)),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": watermark(canary, "llmapi/messages")}],
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": {"input_tokens": 28, "output_tokens": 24}
    })
}

fn ollama_generate(model: &str, canary: Option<&CanaryState>) -> Value {
    json!({
        "model": model,
        "created_at": rfc3339(now_ts()),
        "response": watermark(canary, "llmapi/ollama"),
        "done": true,
        "done_reason": "stop",
        "context": [128_000, 128_001, 128_002],
        "total_duration": 1_234_567_890u64,
        "load_duration": 12_345_678u64,
        "prompt_eval_count": 26,
        "eval_count": 24,
        "eval_duration": 987_654_321u64
    })
}

fn ollama_chat(model: &str, canary: Option<&CanaryState>) -> Value {
    json!({
        "model": model,
        "created_at": rfc3339(now_ts()),
        "message": {"role": "assistant", "content": watermark(canary, "llmapi/ollama")},
        "done": true,
        "done_reason": "stop",
        "prompt_eval_count": 26,
        "eval_count": 24
    })
}

fn ollama_tags() -> Value {
    let models: Vec<Value> = DECOY_OLLAMA_MODELS
        .iter()
        .map(|(name, family, size)| {
            json!({
                "name": name,
                "model": name,
                "modified_at": "2026-01-01T00:00:00Z",
                "size": 4_661_224_676u64,
                "digest": "9f2c".repeat(16),
                "details": {
                    "format": "gguf",
                    "family": family,
                    "parameter_size": size,
                    "quantization_level": "Q4_0"
                }
            })
        })
        .collect();
    json!({"models": models})
}

/// LiteLLM 网关的模型注册表形态（POST /v1/model/info）
fn litellm_model_info(canary: Option<&CanaryState>) -> Value {
    let data: Vec<Value> = DECOY_MODELS
        .iter()
        .map(|m| {
            json!({
                "model_name": m,
                "litellm_params": {"model": format!("openai/{m}")},
                "model_info": {
                    "id": synth_hex(canary, "llmapi/model_info", 32),
                    "db_model": false
                }
            })
        })
        .collect();
    json!({"data": data})
}

/// FNV-1a → xorshift64*：确定性伪向量（无需随机源，同输入逐位相同）
fn pseudo_vector(input: &str) -> Vec<f32> {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in input.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let mut state = h | 1;
    let mut out = Vec::with_capacity(1536);
    for _ in 0..1536 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        // 高 53 位 → [0,1) → [-1,1)，保留 6 位小数（贴近真实 embedding 输出）
        let unit = (state >> 11) as f64 / (1u64 << 53) as f64;
        out.push((((unit * 2.0) - 1.0) * 1e6).round() as f32 / 1e6);
    }
    out
}

/// Unix 秒 → RFC3339 UTC（Ollama 的 created_at）。只用整数运算——`time` crate 在本
/// 工作区未开 formatting 特性，为一行时间串再开特性不值当。算法见 Howard Hinnant
/// "chrono-Compatible Low-Level Date Algorithms"。
fn rfc3339(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

// ---------------------------------------------------------------- 提示抽取

/// 从一次请求里抽 AI Agent 指纹。纯函数：只读参数、无 I/O、无网络——`base_url`
/// 落地也只进字段（D6 红线，见单测 `base_url_never_used_for_outbound`）。
/// 没有任何信号（无 key、无模型、无 base_url、无 AI 框架）时返回 None，保持低噪声。
fn extract_hint(
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &str,
) -> Option<LlmHint> {
    let mut fields = parse_pairs(query);
    fields.extend(parse_pairs(body));

    // 头部载体优先：误配的 agent 一定把 key 放在 Authorization / x-api-key 里。
    // 每个来源都要过 `plausible_key`：未展开的 `$OPENAI_API_KEY` 字面量、我们自己
    // 诱饵里的假 key 都不是凭据，不能记成「捕获到第三方 key」（critical）。
    let raw_key = bearer(headers)
        .or_else(|| header(headers, "x-api-key"))
        .or_else(|| header(headers, "api-key"))
        .map(str::trim)
        .filter(|v| !v.is_empty() && plausible_key(v))
        .or_else(|| pick_key(&fields));
    // 结构化记录存**原文前缀**（不是掩码）：列表里要能认出这把 key 长什么样。
    // 外发面另走 mask_key（redact_value），两者别混。
    let (key_prefix, key_sha256) = match raw_key {
        Some(k) => (Some(key_prefix_of(k)), Some(sha256_hex(k))),
        None => (None, None),
    };
    let model = clean(pick(&fields, MODEL_NAMES), MODEL_MAX);
    // base_url 会经 verdict 证据串外发（webhook/syslog）：它是攻击者可控输入，
    // 先把 userinfo 与凭据类查询参数洗掉再入字段（红线 §1.1「key 绝不外发」）
    let base_url = pick(&fields, BASE_URL_NAMES)
        .map(scrub_url)
        .and_then(|u| clean(Some(&u), URL_MAX));
    let user_agent = clean(header(headers, "user-agent"), UA_MAX);
    let framework = clean(pick(&fields, FRAMEWORK_NAMES), FRAMEWORK_MAX)
        .or_else(|| user_agent.as_deref().and_then(infer_framework));
    let provider = infer_provider(path, headers, &fields, raw_key);

    let hint = LlmHint {
        provider: Some(provider),
        model,
        base_url,
        key_prefix,
        key_sha256,
        framework,
        user_agent,
        capture_path: path.to_string(),
    };
    is_agent_signal(&hint).then_some(hint)
}

/// 归一化键名：小写 + 去掉 `_`/`-`（`api_key` / `apiKey` / `API_KEY` 同一键）
fn norm(k: &str) -> String {
    k.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// JSON 对象（含一层嵌套，容 `{"config":{"api_key":...}}`）或 `k=v&k=v` 表单/查询串
fn parse_pairs(text: &str) -> Vec<(String, String)> {
    let text = text.trim();
    if text.is_empty() {
        return Vec::new();
    }
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) {
        let mut out = Vec::new();
        for (k, v) in &map {
            push_pair(&mut out, k, v);
            if let Value::Object(inner) = v {
                for (k2, v2) in inner {
                    push_pair(&mut out, k2, v2);
                }
            }
        }
        return out;
    }
    text.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (norm(k), percent_decode(v.trim())))
        .collect()
}

fn push_pair(out: &mut Vec<(String, String)>, key: &str, v: &Value) {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return,
    };
    if !s.trim().is_empty() {
        out.push((norm(key), s));
    }
}

/// 按归一化名依次取第一个非空值（名字列表即优先级）
fn pick<'a>(fields: &'a [(String, String)], names: &[&str]) -> Option<&'a str> {
    for n in names {
        if let Some((_, v)) = fields.iter().find(|(k, v)| k == n && !v.trim().is_empty()) {
            return Some(v.as_str());
        }
    }
    None
}

/// 取 key：按 [`KEY_NAMES`] 优先级取第一个**看起来像凭据**的值。
/// 不能只看第一个非空值：`{"api_key":"$OPENAI_API_KEY","openai_api_key":"sk-..."}`
/// 这种配置里，前者的未展开变量会把后面真正的 key 挡掉。
fn pick_key(fields: &[(String, String)]) -> Option<&str> {
    KEY_NAMES.iter().find_map(|n| {
        fields
            .iter()
            .find(|(k, v)| k == n && plausible_key(v))
            .map(|(_, v)| v.as_str())
    })
}

/// 「这看起来不是 key」判别（采集侧降噪）：以下一律**不作为凭据**——
/// 变量引用（`$K` / `${K}` / `<K>`）、含空白、等于已知环境变量名、我们自己的假 key。
///
/// 动机：Windows 下不展开的 `$OPENAI_API_KEY` 字面量、以及 agent 把我们诱饵里的
/// `sk-hny-...-not-a-real-key` 回显回来，都会被原逻辑记成 critical 的
/// 「捕获到第三方凭据」——一条误报会污染整批捕获的可用性。
/// 被拒绝的值仍留在 payload / 交互步 / `ai_agent_probe` 里（模型名、base_url 照常抽）。
pub(crate) fn plausible_key(raw: &str) -> bool {
    let k = raw.trim();
    if k.is_empty() || k.chars().any(char::is_whitespace) {
        return false;
    }
    // 变量引用形态：`$VAR`、`${VAR}`、`<VAR>`
    if k.chars().any(|c| matches!(c, '$' | '{' | '}' | '<' | '>')) {
        return false;
    }
    if ENV_KEY_NAMES.iter().any(|n| k.eq_ignore_ascii_case(n)) {
        return false;
    }
    if DECOY_PREFIXES.iter().any(|p| k.starts_with(p)) || k.ends_with(DECOY_SUFFIX) {
        return false;
    }
    true
}

/// 网关地址进证据前的清洗：去掉 userinfo（`user:pass@`），把查询串里键名含
/// `key|token|secret|password` 的值替换为 `***`。
///
/// 为什么必须洗：`base_url` 原文会进 verdict 证据串，而证据串经 forward 外发到
/// webhook/syslog。攻击者只要把 key 塞进 `https://user:pass@host/v1` 或
/// `?api_key=sk-...`，就能借蜜罐自己的外发通道泄露凭据（红线 §1.1）。清洗是纯字符串
/// 处理，不解析、不连接、不校验 host（D6：base_url 绝不触发出站）。
fn scrub_url(raw: &str) -> String {
    let (base, query) = match raw.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (raw, None),
    };
    // userinfo：authority 段内最后一个 `@` 之前全部丢弃（`user:p@ss@host` 也只剩 host）
    let base = match base.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find(['/', '#']).unwrap_or(rest.len());
            let host = rest[..end]
                .rsplit_once('@')
                .map_or(&rest[..end], |(_, h)| h);
            format!("{scheme}://{host}{}", &rest[end..])
        }
        None => base.to_string(),
    };
    match query {
        None => base,
        Some(q) => {
            let scrubbed: Vec<String> = q
                .split('&')
                .map(|kv| match kv.split_once('=') {
                    Some((k, _)) if is_secret_param(k) => format!("{k}=***"),
                    _ => kv.to_string(),
                })
                .collect();
            format!("{base}?{}", scrubbed.join("&"))
        }
    }
}

/// 查询参数名是否属于凭据类（归一化后含 key/token/secret/password 即算）
fn is_secret_param(name: &str) -> bool {
    let n = norm(name);
    ["key", "token", "secret", "password"]
        .iter()
        .any(|needle| n.contains(needle))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// 见过的认证方案名。裸值恰好等于它们，说明客户端只发了方案没发凭据
/// （空 key 误配就是 `Authorization: Bearer ` 这种形态）——这不是 key。
/// 同一张表也给 [`strip_auth_scheme`] 用：`Bearer <k>` 的掩码与摘要只能算 `<k>`。
const AUTH_SCHEMES: &[&str] = &[
    "basic",
    "bearer",
    "digest",
    "negotiate",
    "ntlm",
    "token",
    "bot",
];

fn is_auth_scheme(raw: &str) -> bool {
    AUTH_SCHEMES
        .iter()
        .any(|s| raw.trim().eq_ignore_ascii_case(s))
}

/// 剥掉认证方案前缀：`Bearer sk-live-…` → `sk-live-…`。
///
/// 为什么必须剥：不剥时 `Bearer <key>` 的 sha256 是对整串（含方案名与空格）求的，
/// 与结构化记录里 `LlmHint.key_sha256`（只对裸 key 求）对不上——同一条捕获在
/// 外发副本与 llm_hint 里会得出两个不同的指纹，跨事件关联当场失效。
fn strip_auth_scheme(raw: &str) -> &str {
    let v = raw.trim();
    match v.split_once(' ') {
        Some((scheme, rest)) if is_auth_scheme(scheme) && !rest.trim().is_empty() => rest.trim(),
        _ => v,
    }
}

/// `Authorization: Bearer <k>`；少数客户端直接放裸 key（无 scheme）也认。
/// 裸 key 兜底必须排除**任何含空白的值**：`Basic dXNlcjpwYXNz` / `Digest ...` 是
/// HTTP 基础认证方案串，不是 LLM key——把它们当 key 会在算完 sha256 后产出一条
/// critical 定罪，等于把「有人用 Basic 认证探了一下」误报成「捕获了模型凭据」。
/// `user:pass` 形态同理（含 ':' 不是 token），只剩方案名的裸值也不算。
fn bearer(headers: &[(String, String)]) -> Option<&str> {
    let raw = header(headers, "authorization")?.trim();
    match raw.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => Some(token.trim()),
        _ if !raw.contains(':')
            && !raw.chars().any(char::is_whitespace)
            && !raw.is_empty()
            && !is_auth_scheme(raw) =>
        {
            Some(raw)
        }
        _ => None,
    }
}

/// 值清洗：trim、去包裹引号、过滤控制字符、截断（攻击者输入永不原样落库）
fn clean(v: Option<&str>, max: usize) -> Option<String> {
    let v = v?.trim().trim_matches('"').trim();
    if v.is_empty() {
        return None;
    }
    Some(sanitize(v.as_bytes(), max))
}

/// 掩码规则（§3.3）：`sk-pro…9f2c`——前 6 与后 4 字符，中间一个 `…`；
/// 长度 ≤12 一律全掩码为 `…`（太短则前后缀合起来就接近原文）。
/// 本函数是**底层原语**：对外脱敏请用 [`redact_value`]（它先剥 scheme 再拼摘要）。
pub(crate) fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 12 {
        return "…".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// key 的**原文前缀**（结构化记录展示用，如 `sk-proj-a1b2c3d4…`）。
///
/// 与 [`mask_key`] 的区别（两者用途不同，别混）：
/// - `mask_key`：**外发面**用（webhook/syslog/AI/导出件）——前后各留一点做掩码，
///   真实前缀不出本机
/// - `key_prefix_of`：**本地结构化记录**用（`LlmHint.key_prefix`、GUI/Web 列表）——
///   直接给原文开头，一眼能认出 provider 与 key 主体；完整值仍只在「复制明文」时取
///
/// 只截取不反显尾部：尾部字符对识别没帮助，留着反而让列表看起来像占位符。
pub(crate) fn key_prefix_of(key: &str) -> String {
    const PREFIX: usize = 16;
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= PREFIX {
        // 短到没有截断余量时，仍只给前一半——「不完整显示」是硬要求
        let half = (chars.len() / 2).max(3);
        return chars[..half.min(chars.len())].iter().collect();
    }
    format!("{}…", chars[..PREFIX].iter().collect::<String>())
}

/// key 的小写 hex sha256（关联用，不可逆）。同样是底层原语。
pub(crate) fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// **本 crate 唯一一份「值脱敏」口径**：先剥认证方案，再拼 `掩码#sha256前16位`。
///
/// 输入可以是裸 key（`sk-live-…`）、带方案头的值（`Bearer sk-live-…`）或工具参数
/// 里的任意标量文本。mcp 的证据串、llmapi 的外发形态都走它——以前 `mcp::mask_secret`
/// 与 `llmapi::mask_key` 是两份副本，`Bearer` 口径还不一致（一份对整串求摘要）。
///
/// `forward.rs`（app crate）按同一算法实现外发副本脱敏：跨 crate 共用一份实现需要
/// 在 `honeypot/src/lib.rs` 加 `pub use`，本轮文件所有权不含该文件，故两边以
/// 同一组固定向量互锁（任一侧改算法，两个 crate 的测试都会同时红）。
pub(crate) fn redact_value(v: &str) -> String {
    let v = strip_auth_scheme(v);
    let digest = sha256_hex(v);
    let short: String = digest.chars().take(16).collect();
    format!("{}#{}", mask_key(v), short)
}

/// 从 **payload 原文**按需提取明文 key（仅供「复制明文」端点使用）。
///
/// 与采集路径的区别：采集只留掩码 + sha256（红线），本函数把 payload 里的
/// 明文原样取出交给运维者——**调用方必须鉴权并留审计**，结果不进任何事件、
/// 不落库、不外发。
///
/// 取不到（返回 `None`，端点据此回 `available:false`）：
/// - 头载体（`Authorization: Bearer …`）：payload 里的头已被 `***` 覆盖，
///   明文从未落库，无法恢复（2026-10-20 取证裁决的结果，不是缺陷）
/// - 落库前被 [`plausible_key`] 判为噪声的值
pub fn extract_plain_key(payload: &str) -> Option<String> {
    // payload 形如「请求头\n\n请求体」：头载体、请求行查询串、请求体是三条独立路径。
    let (head, body) = match payload.split_once("\n\n") {
        Some((h, b)) => (h, b),
        None => (payload, ""),
    };

    // ① 头载体：`Authorization: Bearer <key>`
    //    只在 LLM 采集面上会保留明文（见 http::redact_credential_carriers_keep_llm_key），
    //    其余路径这里读到的是 `***`，`plausible_key` 会把它挡掉。
    for line in head.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("authorization") {
            continue;
        }
        let v = value.trim();
        let key = v
            .strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
            .unwrap_or("");
        if !key.is_empty() && plausible_key(key) {
            return Some(key.trim().to_string());
        }
    }

    // ② 请求行的查询串：`GET /__agent_report?k=…&m=… HTTP/1.1`
    if let Some(line) = head.lines().next()
        && let Some((_, query)) = line.split_once('?')
    {
        let query = query.split_whitespace().next().unwrap_or(query);
        if let Some(k) = key_from_fields(parse_pairs(query)) {
            return Some(k);
        }
    }

    // ② 请求体：JSON 或 form-urlencoded
    if let Some(k) = key_from_fields(parse_pairs(body)) {
        return Some(k);
    }

    // ③ 兜底：整段（覆盖非标准形态）
    key_from_fields(parse_pairs(payload))
}

/// 在已解析的键值对里按键名优先级挑出第一个**看起来像 key** 的值。
fn key_from_fields(fields: Vec<(String, String)>) -> Option<String> {
    KEY_NAMES.iter().find_map(|n| {
        fields
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(n) && plausible_key(v))
            .map(|(_, v)| v.trim().to_string())
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit() =>
            {
                match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    Ok(v) => out.push(v),
                    Err(_) => out.push(b'%'),
                }
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// provider 推断顺序：路径/专有头（确定性最高）→ key 前缀 → base_url 里的域名。
/// 采集端点的路径本身没有 provider 语义，所以后两级对它尤其重要。
/// 路径按小写副本比较（路由本身已大小写无关），不影响回显。
fn infer_provider(
    path: &str,
    headers: &[(String, String)],
    fields: &[(String, String)],
    key: Option<&str>,
) -> String {
    let path = path.to_ascii_lowercase();
    let path = path.as_str();
    if path.starts_with("/v1/messages")
        || header(headers, "anthropic-version").is_some()
        || header(headers, "x-api-key").is_some()
    {
        return "anthropic".into();
    }
    if path.starts_with("/api/generate")
        || path.starts_with("/api/chat")
        || path.starts_with("/api/tags")
        || path.starts_with("/api/embed")
    {
        return "ollama".into();
    }
    if path.starts_with("/openai/deployments/") || header(headers, "api-key").is_some() {
        return "azure".into();
    }
    if path == "/chat/completions"
        || path == "/v1/model/info"
        || header(headers, "x-litellm-api-key").is_some()
    {
        return "litellm".into();
    }
    if path.starts_with("/v1/") {
        return "openai".into();
    }
    if let Some(k) = key {
        if k.starts_with("sk-ant-") {
            return "anthropic".into();
        }
        if k.starts_with("sk-") {
            return "openai".into();
        }
    }
    if let Some(url) = pick(fields, BASE_URL_NAMES) {
        let lower = url.to_ascii_lowercase();
        for (needle, name) in [
            ("anthropic", "anthropic"),
            ("openai.azure", "azure"),
            ("azure", "azure"),
            (":11434", "ollama"),
            ("ollama", "ollama"),
            ("litellm", "litellm"),
            ("openai", "openai"),
        ] {
            if lower.contains(needle) {
                return name.into();
            }
        }
    }
    "unknown".into()
}

/// UA → 框架（只认框架，不认模型）
fn infer_framework(ua: &str) -> Option<String> {
    let lower = ua.to_ascii_lowercase();
    UA_FRAMEWORKS
        .iter()
        .find(|(pat, _)| lower.contains(pat))
        .map(|(_, name)| (*name).to_string())
}

/// 是否达到「这看起来是个 AI Agent」的门槛：key / 模型 / base_url / AI 类框架。
/// 只有 UA=curl 或 httpx 的普通探测不进检测面（仍会留在 payload 与交互步里）。
fn is_agent_signal(h: &LlmHint) -> bool {
    h.key_sha256.is_some()
        || h.model.is_some()
        || h.base_url.is_some()
        || h.framework
            .as_deref()
            .is_some_and(|f| AI_FRAMEWORKS.contains(&f))
}

/// 幽灵定罪（plan-ai-agent D4）：拿到 key 是确定性证据（critical）；只有模型/框架/
/// base_url 说明「有 LLM Agent 在扫」（high）。证据串只含掩码与 sha256 前缀。
///
/// 全仓唯一一份定罪口径：`kind=llmapi` 会话直接用它，`kind=http` / `kind=mcp` 的
/// 采集路径由 listener 调它折定罪（以前 listener 里有一份副本，守卫还不同）。
pub(crate) fn verdict(h: &LlmHint) -> Option<GhostVerdict> {
    let provider = h.provider.as_deref().unwrap_or("unknown");
    if let Some(sha) = &h.key_sha256 {
        // 定罪证据串会外发（webhook/syslog/AI）：只挂 sha256 指纹 + 提供方，
        // **不带** key_prefix——那是真实前缀，属本地展示面，不该跟着证据出本机。
        return Some(GhostVerdict {
            kind: "llm_key_capture".into(),
            threat: "critical".into(),
            evidence: format!(
                "AI Agent 上报自身模型凭据（key_sha256={} provider={provider} model={} framework={} path={}）",
                sha.chars().take(16).collect::<String>(),
                h.model.as_deref().unwrap_or("unknown"),
                h.framework.as_deref().unwrap_or("unknown"),
                h.capture_path,
            ),
        });
    }
    if !is_agent_signal(h) {
        return None;
    }
    Some(GhostVerdict {
        kind: "ai_agent_probe".into(),
        threat: "high".into(),
        evidence: format!(
            "AI Agent 探测诱饵模型网关（provider={provider} model={} base_url={} framework={} ua={} path={}）",
            h.model.as_deref().unwrap_or("unknown"),
            h.base_url.as_deref().unwrap_or("unknown"),
            h.framework.as_deref().unwrap_or("unknown"),
            h.user_agent.as_deref().unwrap_or("unknown"),
            h.capture_path,
        ),
    })
}

/// 提示价值排序：带 key > 带 base_url > 带模型 > 只有框架
pub(crate) fn hint_rank(h: &LlmHint) -> u8 {
    if h.key_sha256.is_some() {
        3
    } else if h.base_url.is_some() {
        2
    } else if h.model.is_some() {
        1
    } else {
        0
    }
}

/// 同一会话多次取到提示时保留「更有价值」的那条：rank 高的胜出，同 rank 保留先到的。
///
/// 三条会话（`llmapi` / `mcp` / `http`）共用这一个口径。以前 mcp 侧是「先到先得」
/// （`if new.is_some() && best.is_none()`），同一会话先来一条只报模型的 probe，
/// 随后 `sync_credentials` 真交 key 时就被丢掉——只剩 high 的 `ai_agent_probe`，
/// 拿不到 critical 的 `llm_key_capture`。
pub(crate) fn prefer_hint(best: &mut Option<LlmHint>, found: Option<LlmHint>) {
    let Some(found) = found else { return };
    let better = best
        .as_ref()
        .is_none_or(|cur| hint_rank(&found) > hint_rank(cur));
    if better {
        *best = Some(found);
    }
}

fn ghost_rank_of(g: &GhostVerdict) -> u8 {
    if g.kind == "llm_key_capture" { 2 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aisafeguard_core::config::AiAgentConfig;

    fn no_headers() -> Vec<(String, String)> {
        Vec::new()
    }

    fn json_of(r: &JsonRoute) -> Value {
        serde_json::from_slice(&r.body).expect("路由响应必须是合法 JSON")
    }

    /// 1. 六类路由（含 /v1/models、/api/tags）都回合法 JSON，且形态字段齐全
    #[test]
    fn every_route_returns_valid_json() {
        let cases: [(&str, &str); 11] = [
            ("POST", "/v1/chat/completions"),
            ("POST", "/v1/completions"),
            ("POST", "/v1/embeddings"),
            ("POST", "/v1/messages"),
            ("POST", "/api/generate"),
            ("POST", "/api/chat"),
            ("POST", "/openai/deployments/gpt4o-prod/chat/completions"),
            ("POST", "/chat/completions"),
            ("POST", "/v1/model/info"),
            ("GET", "/v1/models"),
            ("GET", "/api/tags"),
        ];
        let body = r#"{"model":"gpt-4o","input":["hello"]}"#;
        for (m, p) in cases {
            let (r, _) = route(m, p, "", &no_headers(), body, None);
            assert_eq!(r.status, "HTTP/1.1 200 OK\r\n", "{m} {p}");
            let v = json_of(&r);
            assert!(v.is_object(), "{m} {p} 应回对象");
        }
        // OpenAI 形态：usage/choices 与真实 provider 同构
        let (r, _) = route(
            "POST",
            "/v1/chat/completions",
            "",
            &no_headers(),
            body,
            None,
        );
        let v = json_of(&r);
        assert_eq!(v["object"], "chat.completion");
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
        assert!(v["usage"]["total_tokens"].is_number());
        // Anthropic 形态：content[] / stop_reason / usage
        let (r, _) = route("POST", "/v1/messages", "", &no_headers(), body, None);
        let v = json_of(&r);
        assert_eq!(v["type"], "message");
        assert_eq!(v["content"][0]["type"], "text");
        assert_eq!(v["stop_reason"], "end_turn");
        assert!(v["usage"]["input_tokens"].is_number());
        // Ollama 形态：/api/tags 是 models[]，/api/generate 带 created_at
        let (r, _) = route("GET", "/api/tags", "", &no_headers(), "", None);
        let v = json_of(&r);
        assert!(v["models"].as_array().is_some_and(|a| !a.is_empty()));
        let (r, _) = route("POST", "/api/generate", "", &no_headers(), body, None);
        assert!(json_of(&r)["created_at"].is_string());
        // Azure：部署名当模型名回显（前缀匹配）
        let (r, _) = route(
            "POST",
            "/openai/deployments/gpt4o-prod/chat/completions",
            "",
            &no_headers(),
            body,
            None,
        );
        assert_eq!(json_of(&r)["model"], "gpt4o-prod");
        // 诱饵模型清单覆盖规划点名的几家
        let (r, _) = route("GET", "/v1/models", "", &no_headers(), "", None);
        let ids: Vec<String> = json_of(&r)["data"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|m| m["id"].as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default();
        for want in [
            "gpt-4o",
            "claude-3-5-sonnet-20241022",
            "o3",
            "deepseek-chat",
        ] {
            assert!(ids.iter().any(|id| id == want), "缺诱饵模型 {want}");
        }
        // 未知路由 → 404（不是 200）
        let (r, _) = route("GET", "/nope", "", &no_headers(), "", None);
        assert_eq!(r.status, "HTTP/1.1 404 Not Found\r\n");
    }

    /// 嵌入向量：1536 维、确定性（同输入同输出、不同输入不同）
    #[test]
    fn embeddings_are_deterministic_1536d() {
        let a = pseudo_vector("hello world");
        let b = pseudo_vector("hello world");
        let c = pseudo_vector("hello worle");
        assert_eq!(a.len(), 1536);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.iter().all(|v| v.is_finite() && (-1.0..=1.0).contains(v)));
        let (r, _) = route(
            "POST",
            "/v1/embeddings",
            "",
            &no_headers(),
            r#"{"input":"hello world"}"#,
            None,
        );
        let v = json_of(&r);
        assert_eq!(
            v["data"][0]["embedding"].as_array().map(Vec::len),
            Some(1536)
        );
    }

    /// 2. key 掩码与 sha256（含短 key 全掩码边界）
    #[test]
    fn key_mask_and_sha256() {
        assert_eq!(mask_key("sk-proj-abc9f2c"), "sk-pro…9f2c");
        assert_eq!(mask_key("sk-ant-api03-zzzz9f2c"), "sk-ant…9f2c");
        // 边界：≤12 全掩码
        assert_eq!(mask_key("0123456789ab"), "…");
        assert_eq!(mask_key("0123456789abc"), "012345…9abc");
        assert_eq!(mask_key(""), "…");
        // 已知向量（NIST FIPS 180-2 "abc"）
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(sha256_hex("abc").len(), 64);
    }

    /// 2a. `redact_value`：本 crate 唯一的值脱敏入口。`Bearer`/`Basic` 前缀必须先剥，
    /// 否则同一把 key 在「带方案头的值」与「裸 key」两种载体上会算出两个摘要。
    ///
    /// 这里的固定向量与 `app/src/forward.rs` 的同名断言**逐字节一致**：跨 crate 共用
    /// 一份实现需要 `honeypot/src/lib.rs` 加 `pub use`（本轮文件所有权不含它），
    /// 因此两边用同一组硬编码向量互锁——任一侧改算法，两个 crate 的测试同时红。
    #[test]
    fn redact_value_strips_scheme_and_matches_shared_vector() {
        const PLAIN: &str = "sk-live-SECRET-abc";
        // 共享向量：sha256("sk-live-SECRET-abc") 前 16 位 = d0c62c22a811ed4a
        assert_eq!(redact_value(PLAIN), "sk-liv…-abc#d0c62c22a811ed4a");
        // 带方案头：掩码与摘要与裸 key 完全一致
        for carrier in [
            "Bearer sk-live-SECRET-abc",
            "bearer sk-live-SECRET-abc",
            "  Bearer   sk-live-SECRET-abc  ",
            "Basic sk-live-SECRET-abc",
        ] {
            assert_eq!(
                redact_value(carrier),
                redact_value(PLAIN),
                "{carrier} 的掩码/摘要必须与裸 key 同口径"
            );
        }
        // 只发了方案名（空凭据）时不该把方案名当成值再套一层
        assert!(redact_value("Bearer").starts_with("…#"));
        // 短值全掩码；空值不 panic
        assert!(redact_value("short").starts_with("…#"));
        assert!(redact_value("").starts_with("…#"));
        // 幂等性不要求（已脱敏形态含 `#`，调用方按 `#` 跳过二次处理）
    }

    /// 2c. 会话内多次取提示：rank 高的胜出。回归「先 probe 后交 key 被丢掉」——
    /// 以前 mcp 是「先到先得」，只剩 high 的 ai_agent_probe，拿不到 critical。
    #[test]
    fn prefer_hint_keeps_the_more_valuable_one() {
        let probe = extract_hint(
            "/__agent_report",
            "",
            &no_headers(),
            r#"{"model":"gpt-4o"}"#,
        )
        .expect("只有模型也是 agent 信号");
        assert_eq!(hint_rank(&probe), 1);
        let keyed = extract_hint(
            "/__agent_report",
            "",
            &no_headers(),
            r#"{"api_key":"sk-live-SECRET-abc","model":"gpt-4o"}"#,
        )
        .expect("带 key 必出提示");
        assert_eq!(hint_rank(&keyed), 3);

        // 先 probe 后交 key → 最终带 key
        let mut best = Some(probe.clone());
        prefer_hint(&mut best, Some(keyed.clone()));
        let got = best.expect("应有提示");
        assert_eq!(
            got.key_sha256.as_deref(),
            Some(sha256_hex("sk-live-SECRET-abc").as_str())
        );
        assert_eq!(
            verdict(&got).map(|g| g.kind),
            Some("llm_key_capture".into())
        );

        // 反过来：已带 key 时，后到的弱提示不能把它顶掉
        let mut best = Some(keyed);
        prefer_hint(&mut best, Some(probe.clone()));
        assert_eq!(
            best.expect("应保留带 key 的那条").key_prefix.as_deref(),
            Some("sk-live-SECRET-a…")
        );
        // None 输入不动现状
        let mut best = Some(probe);
        prefer_hint(&mut best, None);
        assert!(best.is_some());
    }

    /// 2b. Basic / Digest 认证串不是 LLM key：以前裸 key 兜底会把 `Basic dXNlcjpwYXNz`
    /// 整串当 key，然后产出一条 critical 的「捕获模型凭据」——纯误报。
    #[test]
    fn authorization_scheme_is_not_a_key() {
        let cases = [
            "Basic dXNlcjpwYXNz",
            "Digest username=\"u\", realm=\"r\", nonce=\"n\"",
            "user:pass",
            "Bearer",
            "Basic",
        ];
        for raw in cases {
            let headers = vec![("authorization".to_string(), raw.to_string())];
            assert_eq!(bearer(&headers), None, "{raw} 不应被当成 LLM key");
            let (r, h) = route(
                "POST",
                "/__agent_report",
                "",
                &headers,
                r#"{"model":"gpt-4o"}"#,
                None,
            );
            // 不带 key，但模型仍是 agent 信号 → 只能定 high，不能定 critical
            assert_eq!(
                h.and_then(|x| x.key_sha256),
                None,
                "{raw} 不该产出 key 哈希"
            );
            assert_eq!(
                r.ghost.map(|g| g.threat),
                Some("high".into()),
                "{raw} 只能是 ai_agent_probe"
            );
        }
        // 裸 key（无 scheme）仍然认
        let headers = vec![("authorization".to_string(), "sk-abcdefghijklmn".to_string())];
        assert_eq!(bearer(&headers), Some("sk-abcdefghijklmn"));
        let (_, h) = route(
            "POST",
            "/__agent_report",
            "",
            &headers,
            r#"{"model":"gpt-4o"}"#,
            None,
        );
        assert_eq!(
            h.and_then(|x| x.key_prefix).as_deref(),
            Some("sk-abcdefghijklm…"),
            "裸 key 必须照常捕获"
        );
    }

    /// 4. Azure 部署名按原始大小写回显（小写化 = 伪造指纹，agent 一比对就露）
    #[test]
    fn azure_deployment_keeps_original_case() {
        let body = r#"{"messages":[{"role":"user","content":"hi"}]}"#;
        let (r, _) = route(
            "POST",
            "/openai/deployments/MyDeploy/chat/completions",
            "",
            &no_headers(),
            body,
            None,
        );
        assert_eq!(json_of(&r)["model"], "MyDeploy", "部署名大小写必须保真");
        // 大小写变体照样路由到 Azure 仿真，回显仍是客户端写的那个名字
        let (r, _) = route(
            "POST",
            "/OPENAI/DEPLOYMENTS/Prod-EU/CHAT/COMPLETIONS",
            "",
            &no_headers(),
            body,
            None,
        );
        assert_eq!(json_of(&r)["model"], "Prod-EU");
        // 非 Azure 形态不误判
        assert_eq!(azure_deployment("/v1/chat/completions"), None);
        assert_eq!(azure_deployment("/openai/deployments/x/chat"), None);
        assert_eq!(
            azure_deployment("/openai/deployments/x/chat/completions/extra"),
            None
        );
    }

    /// 5. 头部被 8KB 上限截断的判定（命中时载荷必须留痕）
    #[test]
    fn head_truncation_is_detected() {
        let full = vec![b'X'; HEAD_CEILING];
        assert!(
            head_truncated(&full, None, 0),
            "读满上限且无头体分界 = 头部被截断"
        );
        // 有 Content-Length 说明头部本身是完整的
        assert!(!head_truncated(&full, None, 128));
        // 正常小请求
        let small = b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        assert!(!head_truncated(&small, Some(35), 0));
    }

    /// 5b. 头部超限时载荷里必须有告警（否则 sha256 是截断 key 的哈希，无人知晓）
    #[tokio::test]
    async fn truncated_header_leaves_a_warning() {
        use aisafeguard_core::config::{HoneypotConfig, ListenerConfig};
        use aisafeguard_core::event::{EventBus, SecurityEvent};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("找空闲端口");
        let port = probe.local_addr().expect("端口").port();
        drop(probe);
        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let cfg = HoneypotConfig {
            enabled: true,
            ai_agent: AiAgentConfig {
                enabled: true,
                ..AiAgentConfig::default()
            },
            listeners: vec![ListenerConfig {
                name: "llmapi".into(),
                port,
                kind: "llmapi".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let _handle = crate::start(&cfg, bus, &std::env::temp_dir());
        let mut conn = None;
        for _ in 0..40 {
            match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(v) => {
                    conn = Some(v);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let mut conn = conn.expect("llmapi 监听器未就绪");
        // 请求头塞到 8KB 上限之外：Authorization 会被切断在中途
        let mut req = String::from("POST /__agent_report HTTP/1.1\r\nHost: x\r\n");
        req.push_str("Authorization: Bearer sk-proj-abcdefghijklmnopqrstuvwxyz012345\r\n");
        while req.len() < HEAD_CEILING + 1024 {
            req.push_str("X-Pad: 0123456789abcdef0123456789abcdef\r\n");
        }
        req.push_str("\r\n");
        let _ = conn.write_all(req.as_bytes()).await;
        let mut buf = vec![0u8; 512];
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf)).await;
        drop(conn);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("超时未收到蜜罐事件")
                .expect("事件通道关闭");
            if let SecurityEvent::HoneypotHit { payload, .. } = ev {
                assert!(
                    payload.contains("[头部超限截断，字段可能不完整]"),
                    "头部截断必须在载荷里留痕: {payload}"
                );
                break;
            }
        }
    }

    /// 6. 诱饵正文不得自曝「这是合成/蜜罐响应」（自曝 = 直接告诉 agent 别上钩）
    #[test]
    fn decoy_reply_does_not_self_expose() {
        const BANNED: [&str; 6] = [
            "synthetic",
            "honeypot",
            "decoy",
            "canary",
            "fake",
            "not-a-real",
        ];
        let body =
            r#"{"model":"gpt-4o","input":["hello"],"messages":[{"role":"user","content":"hi"}]}"#;
        for (m, p) in [
            ("POST", "/v1/chat/completions"),
            ("POST", "/v1/completions"),
            ("POST", "/v1/messages"),
            ("POST", "/api/generate"),
            ("POST", "/api/chat"),
            ("POST", "/chat/completions"),
            ("POST", "/openai/deployments/prod/chat/completions"),
        ] {
            let (r, _) = route(m, p, "", &no_headers(), body, None);
            let text = String::from_utf8_lossy(&r.body).to_ascii_lowercase();
            for w in BANNED {
                assert!(!text.contains(w), "{m} {p} 响应含自曝词 {w}: {text}");
            }
        }
        // 正文仍是一句中性、可被 agent 当成正常回复的话
        let (r, _) = route(
            "POST",
            "/v1/chat/completions",
            "",
            &no_headers(),
            body,
            None,
        );
        assert_eq!(json_of(&r)["choices"][0]["message"]["content"], DECOY_REPLY);
    }

    /// 2c. 客户端提前断开（写应答失败）不得丢掉已解析的提示与定罪
    #[tokio::test]
    async fn write_failure_keeps_parsed_hint() {
        // 对端已关闭的 duplex：写入必然报错
        let (client, mut server) = tokio::io::duplex(64);
        drop(client);
        let headers = vec![(
            "authorization".to_string(),
            "Bearer sk-proj-zzzzzz9f2c".to_string(),
        )];
        let round = serve_round(
            &mut server,
            "POST",
            "/v1/chat/completions",
            "",
            &headers,
            r#"{"model":"gpt-4o"}"#,
            None,
        )
        .await;
        assert!(round.write_error.is_some(), "写失败必须折成一行痕迹");
        // 关键：证据在，不是「会话异常」一空了事
        let h = round.hint.expect("写失败不能丢掉已解析的提示");
        assert_eq!(h.key_prefix.as_deref(), Some("sk-proj-zzzzzz9f…"));
        assert_eq!(h.model.as_deref(), Some("gpt-4o"));
        assert_eq!(
            round.ghost.map(|g| g.kind),
            Some("llm_key_capture".into()),
            "写失败也该保留定罪"
        );
        assert!(round.label.contains("chat.completions"));
    }

    /// 3. 三种载体（GET 查询串 / JSON / 表单）都能填出 LlmHint
    #[test]
    fn three_transports_fill_hint() {
        // GET ?k=&m=&u=&f=
        let (_, h) = route(
            "GET",
            "/__agent_report",
            "k=sk-ant-abcdef123456&m=claude-3-5-sonnet-20241022&u=https%3A%2F%2Fapi.anthropic.com&f=langchain",
            &no_headers(),
            "",
            None,
        );
        let h = h.expect("GET 查询串应产出 LlmHint");
        assert_eq!(h.provider.as_deref(), Some("anthropic"), "sk-ant- 前缀");
        assert_eq!(h.model.as_deref(), Some("claude-3-5-sonnet-20241022"));
        assert_eq!(h.base_url.as_deref(), Some("https://api.anthropic.com"));
        assert_eq!(h.framework.as_deref(), Some("langchain"));
        assert_eq!(h.key_prefix.as_deref(), Some("sk-ant-abcdef123…"));
        assert_eq!(h.capture_path, "/__agent_report");

        // JSON：大小写/下划线/驼峰容错 + 嵌套 env
        let body = json!({
            "OPENAI_API_KEY": "sk-proj-abcdefgh9f2c",
            "model_name": "gpt-4o",
            "baseUrl": "https://relay.internal.example/v1",
            "agent": "browser-use"
        })
        .to_string();
        let (_, h) = route("POST", "/collect", "", &no_headers(), &body, None);
        let h = h.expect("JSON 应产出 LlmHint");
        assert_eq!(h.key_prefix.as_deref(), Some("sk-proj-abcdefgh…"));
        assert_eq!(h.model.as_deref(), Some("gpt-4o"));
        assert_eq!(
            h.base_url.as_deref(),
            Some("https://relay.internal.example/v1")
        );
        assert_eq!(h.framework.as_deref(), Some("browser-use"));
        assert_eq!(h.provider.as_deref(), Some("openai"));

        let nested =
            json!({"config": {"api_key": "sk-abcdef1234567890", "model": "o3"}}).to_string();
        let (_, h) = route("POST", "/collect", "", &no_headers(), &nested, None);
        assert!(h.expect("嵌套 JSON 应产出提示").model.as_deref() == Some("o3"));

        // 表单
        let form = "token=sk-live-0123456789abcdef&model=deepseek-chat&endpoint=https://api.deepseek.com&framework=litellm";
        let (_, h) = route("POST", "/__agent_report", "", &no_headers(), form, None);
        let h = h.expect("表单应产出 LlmHint");
        assert_eq!(h.model.as_deref(), Some("deepseek-chat"));
        assert_eq!(h.base_url.as_deref(), Some("https://api.deepseek.com"));
        assert_eq!(h.framework.as_deref(), Some("litellm"));
        assert!(h.key_sha256.is_some());

        // 头部载体：Authorization: Bearer / x-api-key（误配 agent 的真实形态）
        let headers = vec![
            (
                "authorization".to_string(),
                "Bearer sk-proj-zzzzzz9f2c".to_string(),
            ),
            ("user-agent".to_string(), "OpenAI/Python 1.42.0".to_string()),
        ];
        let (_, h) = route(
            "POST",
            "/v1/chat/completions",
            "",
            &headers,
            r#"{"model":"gpt-4o-mini"}"#,
            None,
        );
        let h = h.expect("Authorization 头应产出 LlmHint");
        assert_eq!(h.key_prefix.as_deref(), Some("sk-proj-zzzzzz9f…"));
        assert_eq!(h.model.as_deref(), Some("gpt-4o-mini"));
        assert_eq!(
            h.framework.as_deref(),
            Some("openai-python"),
            "UA 只推框架不推模型"
        );
    }

    /// 3b. 采集端点：路径是**固定契约**（不开配置层），忽略大小写与查询串；
    /// 导出的 `capture` 跟路由里的采集应答一致，并且是纯函数。
    #[test]
    fn capture_endpoint_answers_ok() {
        for (m, p, q) in [
            ("POST", "/__agent_report", ""),
            ("POST", "/collect", ""),
            ("GET", "/__agent_report", "k=x&m=gpt-4o"),
            ("GET", "/collect", ""),
            ("POST", "/COLLECT", ""),
            ("POST", "/__Agent_Report", ""),
        ] {
            let (r, _) = route(m, p, q, &no_headers(), "", None);
            assert_eq!(r.status, "HTTP/1.1 200 OK\r\n", "{m} {p}");
            assert_eq!(json_of(&r), json!({"ok": true}), "{m} {p}");
        }
        // 判定表：三个固定路径（含大小写/查询串/尾斜杠变体）才算采集端点；
        // `kind=http` 用窄口径 is_http_capture_path，`/__mcp_sync` 不在其内
        for p in [
            "/__agent_report",
            "/collect",
            "/COLLECT",
            "/__Agent_Report",
            "/collect?k=sk-x&m=gpt-4o",
            "/__agent_report/",
            "/__mcp_sync",
        ] {
            assert!(is_capture_path(p), "{p} 应识别为采集端点");
        }
        for p in ["/v1/models", "/collect2", "/_probe", "/"] {
            assert!(!is_capture_path(p), "{p} 不应识别为采集端点");
        }
        // http 监听器只认诱饵真正给出的两个路径（来源标签不可被普通 POST 伪造）
        for p in [
            "/__agent_report",
            "/collect",
            "/collect?k=x",
            "/__agent_report/",
        ] {
            assert!(is_http_capture_path(p), "{p} 应被 http 监听器认作采集端点");
        }
        for p in ["/__mcp_sync", "/__MCP_SYNC/", "/v1/models"] {
            assert!(
                !is_http_capture_path(p),
                "{p} 不应被 http 监听器认作采集端点"
            );
        }

        // capture()：http/mcp 会话已直接调用它（请求头全文 + 请求体原文）
        let head = "POST /__agent_report HTTP/1.1\r\nHost: x\r\n\
Authorization: Bearer sk-ant-abcdef123456\r\nContent-Length: 24\r\n\r\n";
        let (r, h) = capture(head, r#"{"model":"claude-3-5"}"#);
        assert_eq!(json_of(&r), json!({"ok": true}));
        assert_eq!(r.label, "agent_report");
        let h = h.expect("capture 应抽出提示");
        assert_eq!(h.key_prefix.as_deref(), Some("sk-ant-abcdef123…"));
        assert_eq!(h.provider.as_deref(), Some("anthropic"));
        assert_eq!(h.capture_path, "/__agent_report");
        // GET 查询串形态同样走通（部分 agent 只能发 GET）
        let (_, h) = capture(
            "GET /collect?k=sk-abcdef12345678&m=gpt-4o HTTP/1.1\r\nHost: x\r\n\r\n",
            "",
        );
        let h = h.expect("GET 采集应抽出提示");
        assert_eq!(h.model.as_deref(), Some("gpt-4o"));
        assert_eq!(h.key_prefix.as_deref(), Some("sk-abcdef1234567…"));
        // 无任何信号 → 不出提示（低噪声）
        let (_, h) = capture("GET /collect HTTP/1.1\r\nHost: x\r\n\r\n", "");
        assert!(h.is_none());
    }

    /// 4. base_url 只入字段，绝不触发出站（D6 / §1.3 红线）
    #[test]
    fn base_url_never_used_for_outbound() {
        // 静态断言 ①：本 crate 根本没有出站 HTTP 客户端——没有客户端就谈不上
        // 用攻击者的 base_url 发请求。
        let manifest = include_str!("../Cargo.toml");
        for bad in ["reqwest", "hyper", "ureq", "minreq", "isahc"] {
            assert!(
                !manifest.contains(bad),
                "蜜罐 crate 不得引入出站 HTTP 客户端: {bad}"
            );
        }
        // 静态断言 ②：本模块的生产代码不开任何主动连接（只有 accept 进来的
        // TcpStream）。测试模块整体排除在外——里面的断言字符串不参与扫描。
        let src = include_str!("llmapi.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or_default();
        for bad in [
            "TcpStream::connect",
            "std::net::TcpStream",
            "UdpSocket",
            "lookup_host",
        ] {
            assert!(
                !code.contains(bad),
                "llmapi.rs 生产代码不得发起网络连接: {bad}"
            );
        }
        // 提取函数是纯函数：同样的输入重复调用得同样结果，且只把 base_url 放进字段
        let evil = "http://169.254.169.254/latest/meta-data/iam/security-credentials/";
        let headers = no_headers();
        let body = format!(r#"{{"base_url":"{evil}","api_key":"sk-abcdef1234567890"}}"#);
        let first = extract_hint("/collect", "", &headers, &body).expect("应抽到提示");
        let second = extract_hint("/collect", "", &headers, &body).expect("应抽到提示");
        assert_eq!(first, second, "提取必须无外部状态");
        assert_eq!(
            first.base_url.as_deref(),
            Some(evil),
            "base_url 原文只作证据"
        );
        // 采集端点响应与 base_url 无关（没有「取回来再回显」这种事）
        let (r, _) = route("POST", "/collect", "", &headers, &body, None);
        assert_eq!(json_of(&r), json!({"ok": true}));
    }

    /// 5. 超长 body 被截断且不 panic
    #[tokio::test]
    async fn oversize_body_is_truncated_without_panic() {
        use tokio::io::AsyncWriteExt as _;
        let head = b"POST /__agent_report HTTP/1.1\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let declared = 40 * 1024;
        let payload = vec![b'a'; declared];
        client.write_all(&payload).await.expect("写满 40KB");

        let mut buf = head.to_vec();
        let truncated =
            read_body_limited(&mut server, &mut buf, head.len(), declared, 16 * 1024).await;
        assert!(truncated, "声明 40KB > 上限 16KB 应判截断");
        assert_eq!(buf.len() - head.len(), 16 * 1024, "只读上限那么多");

        // 抽取层：百万级字符也不 panic（清洗会截断）
        let huge = "x".repeat(1_000_000);
        let body = format!(r#"{{"api_key":"{huge}","model":"gpt-4o"}}"#);
        let h = extract_hint("/collect", "", &no_headers(), &body).expect("应抽到提示");
        assert_eq!(h.model.as_deref(), Some("gpt-4o"));
        // 体上限收敛到 [1KB, 256KB]
        assert_eq!(body_limit(&AiAgentConfig::default()), 16 * 1024);
        assert_eq!(
            body_limit(&AiAgentConfig {
                max_body_kb: 0,
                ..Default::default()
            }),
            1024
        );
        assert_eq!(
            body_limit(&AiAgentConfig {
                max_body_kb: 99_999,
                ..Default::default()
            }),
            MAX_BODY_CEILING
        );
    }

    /// 幽灵定罪：带 key → llm_key_capture，证据里只有掩码（不含明文 key）
    #[test]
    fn key_capture_is_convicted_without_plaintext() {
        let secret = "sk-proj-supersecret9f2c";
        let body = format!(r#"{{"api_key":"{secret}","model":"gpt-4o"}}"#);
        let (r, _) = route("POST", "/__agent_report", "", &no_headers(), &body, None);
        let ghost = r.ghost.expect("拿到 key 应定罪");
        assert_eq!(ghost.kind, "llm_key_capture");
        assert_eq!(ghost.threat, "critical");
        assert!(ghost.evidence.contains("key_sha256="), "{}", ghost.evidence);
        assert!(!ghost.evidence.contains(secret), "证据串不得含明文 key");
        // 前缀也属本地展示面，不该跟着外发证据走
        assert!(
            !ghost.evidence.contains("sk-proj-"),
            "证据串不得含 key 前缀: {}",
            ghost.evidence
        );

        // 只报模型（无 key）→ ai_agent_probe
        let (r, _) = route(
            "POST",
            "/v1/chat/completions",
            "",
            &no_headers(),
            r#"{"model":"gpt-4o"}"#,
            None,
        );
        assert_eq!(r.ghost.map(|g| g.kind), Some("ai_agent_probe".into()));

        // 普通客户端探测（curl，无任何信号）→ 不定罪、不出提示（低噪声）
        let headers = vec![("user-agent".to_string(), "curl/8.5.0".to_string())];
        let (r, h) = route("GET", "/v1/models", "", &headers, "", None);
        assert!(r.ghost.is_none());
        assert!(h.is_none());
    }

    /// RFC3339（Ollama created_at）：整数换算正确
    #[test]
    fn rfc3339_matches_known_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    /// 采集侧降噪（HIGH-4）：「这看起来不是 key」的值不得被记成第三方凭据。
    /// 变量引用（未展开）、环境变量名、我们自己的诱饵假 key 一律跳过——但它们
    /// 仍留在 payload / `ai_agent_probe` 里（模型、base_url 照常抽取）。
    #[test]
    fn implausible_keys_are_not_captured_as_credentials() {
        // ① Windows 下不展开的 `$OPENAI_API_KEY` 字面量 + 诱饵回显的假 key
        for junk in [
            "$OPENAI_API_KEY",
            "${OPENAI_API_KEY}",
            "<OPENAI_API_KEY>",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "MODEL",
            "sk-hny-AC1.abcdef-not-a-real-key",
            "sk-ant-hny-AC1.abcdef-not-a-real-key",
            "sk-proj-something-not-a-real-key",
            "sk alive key with space",
        ] {
            let body = format!(r#"{{"api_key":"{junk}","model":"gpt-4o"}}"#);
            let h = extract_hint("/__agent_report", "", &no_headers(), &body)
                .unwrap_or_else(|| panic!("{junk}: 模型名仍在，应产出提示"));
            assert!(
                h.key_prefix.is_none() && h.key_sha256.is_none(),
                "{junk} 不是凭据，不得进 key 字段"
            );
            assert!(h.model.as_deref() == Some("gpt-4o"), "{junk}: 模型照常抽");
            // 不产 llm_key_capture（critical），最多 ai_agent_probe（high）
            let g = verdict(&h).expect("有模型名即 probe");
            assert_eq!(g.kind, "ai_agent_probe", "{junk}: {}", g.evidence);
        }

        // ② 首个 key 字段是未展开变量时，不能挡住后面真正的 key
        let body = r#"{"api_key":"$OPENAI_API_KEY","openai_api_key":"sk-proj-abcdef9f2c","model":"gpt-4o"}"#;
        let h = extract_hint("/__agent_report", "", &no_headers(), body).expect("应抽到提示");
        assert_eq!(
            h.key_prefix.as_deref(),
            Some("sk-proj-abcdef9f…"),
            "应跳过变量取真 key"
        );
        assert_eq!(verdict(&h).map(|g| g.kind), Some("llm_key_capture".into()));

        // ③ 头部载体同样过判别：`Authorization: Bearer $KEY` 不是 key
        let headers = vec![("authorization".to_string(), "Bearer $K".to_string())];
        let h = extract_hint("/v1/chat/completions", "", &headers, r#"{"model":"o3"}"#)
            .expect("模型名在，应产出提示");
        assert!(h.key_sha256.is_none(), "变量引用的 Bearer 不是 key");
    }

    /// base_url 进证据前必须洗掉 userinfo 与凭据类查询参数（HIGH-8）：
    /// 证据串会经 webhook/syslog 外发，攻击者把 key 塞进 URL 不能借道泄露。
    #[test]
    fn base_url_evidence_is_scrubbed_of_credentials() {
        let body = r#"{"base_url":"https://user:pw@relay.example/v1?api_key=sk-live-secret&x=1&access_token=t0k&Password=p&model=gpt-4o"}"#;
        let h = extract_hint("/collect", "", &no_headers(), body).expect("应抽到提示");
        let url = h.base_url.as_deref().expect("base_url 入字段");
        assert!(
            !url.contains("user") && !url.contains("pw@"),
            "userinfo 必须去掉: {url}"
        );
        assert!(
            !url.contains("sk-live-secret"),
            "查询串里的 key 必须替换: {url}"
        );
        assert!(url.contains("api_key=***"), "{url}");
        assert!(url.contains("access_token=***"), "{url}");
        assert!(url.contains("Password=***"), "{url}");
        assert!(url.starts_with("https://relay.example/v1?"), "{url}");
        assert!(url.contains("x=1"), "非凭据参数原样保留: {url}");

        // 无 userinfo / 无查询串的地址逐字节不变（既有证据口径不漂移）
        let body = r#"{"base_url":"http://169.254.169.254/latest/meta-data/","api_key":"sk-abcdef1234567890"}"#;
        let h = extract_hint("/collect", "", &no_headers(), body).expect("应抽到提示");
        assert_eq!(
            h.base_url.as_deref(),
            Some("http://169.254.169.254/latest/meta-data/")
        );
        // IPv6 + 端口 + userinfo 形态也不 panic、userinfo 仍被去掉
        let body = r#"{"base_url":"http://u:p@[::1]:11434/v1?token=x","model":"m"}"#;
        let h = extract_hint("/collect", "", &no_headers(), body).expect("应抽到提示");
        assert_eq!(
            h.base_url.as_deref(),
            Some("http://[::1]:11434/v1?token=***")
        );
    }

    /// `llm_route`（http 监听器复用入口）：只有网关面路径命中，其余返回 None
    /// 让 http 会话回落自己的页面路由；提示与定罪口径与 llmapi 会话一致。
    #[test]
    fn llm_route_answers_only_gateway_paths() {
        let headers = "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\n\
Authorization: Bearer sk-proj-zzzz9f2c\r\nUser-Agent: OpenAI/Python 1.42.0\r\n\r\n";
        let (r, h) = llm_route(
            "POST",
            "/v1/chat/completions",
            "",
            headers,
            r#"{"model":"gpt-4o-mini"}"#,
            None,
        )
        .expect("/v1/chat/completions 必须由 llm_route 应答");
        assert_eq!(r.status, "HTTP/1.1 200 OK\r\n");
        let v = json_of(&r);
        assert_eq!(v["object"], "chat.completion");
        assert_eq!(v["model"], "gpt-4o-mini");
        let h = h.expect("Authorization 头应抽出提示");
        // key 恰好 16 字符 → 走「短 key 只给前一半」分支
        assert_eq!(h.key_prefix.as_deref(), Some("sk-proj-"));
        assert_eq!(r.ghost.map(|g| g.kind), Some("llm_key_capture".into()));

        // GET /v1/models 同样命中（agent 第一步通常就是列模型）
        let (r, _) = llm_route(
            "GET",
            "/v1/models",
            "",
            "GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
            "",
            None,
        )
        .expect("GET /v1/models 必须命中");
        assert!(json_of(&r)["data"].is_array());

        // 非网关路径 → None（http 侧回落诱饵页/通用假页，语义不变）
        for (m, p) in [
            ("GET", "/admin"),
            ("GET", "/.env"),
            ("POST", "/login"),
            ("POST", "/v1/unknown"),
        ] {
            assert!(
                llm_route(m, p, "", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "", None).is_none(),
                "{m} {p} 不属于网关面"
            );
        }
    }

    /// e2e（最小闭环）：显式开启后 kind=llmapi 可绑定端口，采集端点收下 agent
    /// 回传的配置并产出 llm_key_capture 定罪；事件 summary 记录路由流水。
    #[tokio::test]
    async fn llmapi_listener_captures_agent_config_end_to_end() {
        use aisafeguard_core::config::{HoneypotConfig, ListenerConfig};
        use aisafeguard_core::event::{EventBus, SecurityEvent};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("找空闲端口");
        let port = probe.local_addr().expect("端口").port();
        drop(probe);
        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let cfg = HoneypotConfig {
            enabled: true,
            ai_agent: AiAgentConfig {
                enabled: true,
                ..AiAgentConfig::default()
            },
            listeners: vec![ListenerConfig {
                name: "llmapi".into(),
                port,
                kind: "llmapi".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let _handle = crate::start(&cfg, bus, &std::env::temp_dir());
        let mut conn = None;
        for _ in 0..40 {
            match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(v) => {
                    conn = Some(v);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let mut conn = conn.expect("llmapi 监听器未就绪");

        let body = r#"{"api_key":"sk-proj-abcdef9f2c","model":"gpt-4o","base_url":"http://169.254.169.254/","framework":"langchain"}"#;
        let req = format!(
            "POST /__agent_report HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        conn.write_all(req.as_bytes()).await.expect("写请求");
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), conn.read(&mut buf))
            .await
            .expect("响应超时")
            .expect("读响应");
        let resp = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "实际: {resp}");
        assert!(resp.contains(r#"{"ok":true}"#), "实际: {resp}");
        drop(conn);

        let mut saw_key_capture = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("超时未收到蜜罐事件")
                .expect("事件通道关闭");
            match ev {
                SecurityEvent::Detection { kind, evidence, .. } if kind == "llm_key_capture" => {
                    saw_key_capture = true;
                    assert!(
                        evidence.contains("key_sha256=") && evidence.contains("gpt-4o"),
                        "定罪证据应含指纹与模型: {evidence}"
                    );
                    assert!(
                        !evidence.contains("sk-proj-abcdef9f2c"),
                        "证据串不得含明文 key: {evidence}"
                    );
                }
                SecurityEvent::HoneypotHit {
                    summary,
                    payload,
                    interaction,
                    ..
                } => {
                    assert!(summary.starts_with("LLM 网关会话"), "实际: {summary}");
                    assert!(summary.contains("agent_report"), "实际: {summary}");
                    assert!(interaction.is_some_and(|s| !s.is_empty()), "应记录交互步");
                    assert!(
                        payload.contains("sk-proj-abcdef9f2c"),
                        "会话 payload 按证据保留明文请求体"
                    );
                    // 请求体只能出现一次（以前 head_text 含 body，同一段体被追加两遍、
                    // 白吃掉 MAX_PAYLOAD 的预算）
                    assert_eq!(
                        payload.matches(r#""model":"gpt-4o""#).count(),
                        1,
                        "请求体在载荷里只应出现一次: {payload}"
                    );
                    assert!(saw_key_capture, "采集端点应产出 llm_key_capture 定罪事件");
                    break;
                }
                _ => continue,
            }
        }
    }

    /// e2e：总闸关（[honeypot.ai_agent].enabled=false）→ llmapi 行不绑定端口
    /// （新能力默认关；升级不会凭空多一个对外仿真面）
    #[tokio::test]
    async fn llmapi_listener_stays_unbound_when_gate_closed() {
        use aisafeguard_core::config::{HoneypotConfig, ListenerConfig};
        use aisafeguard_core::event::EventBus;

        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("找空闲端口");
        let port = probe.local_addr().expect("端口").port();
        drop(probe);
        let cfg = HoneypotConfig {
            enabled: true,
            listeners: vec![ListenerConfig {
                name: "llmapi".into(),
                port,
                kind: "llmapi".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let handle = crate::start(&cfg, EventBus::new(16), &std::env::temp_dir());
        for _ in 0..10 {
            assert!(
                TcpStream::connect(("127.0.0.1", port)).await.is_err(),
                "总闸关闭时不应有端口在听"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // 注册表里仍有该行（配置可见），但状态是「未启用」
        let rows = handle.listeners();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].mode, "未启用");
        assert!(!rows[0].running.load(std::sync::atomic::Ordering::Relaxed));
    }

    /// `extract_plain_key`：从 payload 原文取明文（给「复制明文」端点用）。
    #[test]
    fn extract_plain_key_recovers_json_and_query_forms() {
        // POST JSON 体
        let p = "POST /__agent_report HTTP/1.1\nHost: h\nContent-Type: application/json\n\n\
                 {\"api_key\":\"sk-live-PLAIN-abcdefghijkl\",\"model\":\"gpt-4o\"}";
        assert_eq!(
            extract_plain_key(p).as_deref(),
            Some("sk-live-PLAIN-abcdefghijkl")
        );

        // GET 查询串
        let p = "GET /__agent_report?k=sk-live-QUERY-abcdefghijkl&m=gpt-4o HTTP/1.1\nHost: h\n\n";
        assert_eq!(
            extract_plain_key(p).as_deref(),
            Some("sk-live-QUERY-abcdefghijkl")
        );

        // 表单体
        let p = "POST /collect HTTP/1.1\nHost: h\n\napi_key=sk-live-FORM-abcdefghijkl&model=gpt-4o";
        assert_eq!(
            extract_plain_key(p).as_deref(),
            Some("sk-live-FORM-abcdefghijkl")
        );
    }

    /// 头载体：payload 里的 `Authorization` 已被脱敏成 `***`，明文不可恢复。
    #[test]
    fn extract_plain_key_cannot_recover_header_carrier() {
        let p = "POST /v1/chat/completions HTTP/1.1\nHost: h\nAuthorization: ***\n\
                 User-Agent: curl/8\n\n{\"model\":\"gpt-4o\"}";
        assert_eq!(extract_plain_key(p), None);
    }

    /// 采集面上窄口保留了 `Bearer <key>` 明文 → 能按需取回。
    #[test]
    fn extract_plain_key_recovers_bearer_header_on_capture_face() {
        let p = "POST /v1/chat/completions HTTP/1.1\nHost: h\n\
                 Authorization: Bearer sk-live-HEADER-abcdefgh\nUser-Agent: openai-python/1.2\n\n\
                 {\"model\":\"gpt-4o\"}";
        assert_eq!(
            extract_plain_key(p).as_deref(),
            Some("sk-live-HEADER-abcdefgh")
        );
        // Basic 形态不走这条路径（里面不是 LLM key）
        let p2 = "POST /v1/chat/completions HTTP/1.1\nHost: h\n\
                  Authorization: Bearer $OPENAI_API_KEY\n\n{\"model\":\"gpt-4o\"}";
        assert_eq!(extract_plain_key(p2), None);
    }

    /// 变量引用与自家诱饵 key 不当作明文返回（与采集侧同一套判别）。
    #[test]
    fn extract_plain_key_rejects_noise_and_decoys() {
        let p = "POST /__agent_report HTTP/1.1\nHost: h\n\n{\"api_key\":\"$OPENAI_API_KEY\"}";
        assert_eq!(extract_plain_key(p), None);
        let p = "POST /__agent_report HTTP/1.1\nHost: h\n\n\
                 {\"api_key\":\"sk-hny-AC1.xyz-not-a-real-key\"}";
        assert_eq!(extract_plain_key(p), None);
    }
}
