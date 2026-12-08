#![forbid(unsafe_code)]

//! AI Agent 配置捕获的端到端集成测试（plan-ai-agent T6 / §5 验收）。
//!
//! 范式与 `src/http.rs::http_capture_endpoint_captures_agent_credentials_end_to_end`
//! 完全同源：**真起监听器 + 真 TCP 请求 + 真事件总线**，不打桩、不 mock、不测私有
//! 函数。与 crate 内 e2e 的区别只在覆盖面：三类监听器（http / mcp / llmapi）的
//! 「诱饵 → 采集 → 事件」三段各自闭环，加门控、红线、SSRF 下限三条横切断言。
//!
//! 工程约定（与 src 内 e2e 对齐）：
//! - 端口一律 `127.0.0.1:0` 临时取号（不写死端口，避免与并行测试/本机服务撞车）；
//! - 每个测试一个独立临时数据目录（`TestDir`），测试结束即删；
//! - 等事件用带 deadline 的轮询（[`collect_until`] / [`drain_for`]），超时会把已收到
//!   的摘要与定罪一起打出来，不用固定 `sleep` 猜时长；
//! - 零新增依赖：tokio / serde_json / sha2 都是本 crate 既有直接依赖。

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use aisafeguard_core::config::{AiAgentConfig, CanaryConfig, HoneypotConfig, ListenerConfig};
use aisafeguard_core::event::{EventBus, LlmHint, SecurityEvent};
use aisafeguard_honeypot::{HoneypotHandle, start};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::Receiver;

// 测试用明文 key：全部是 `sk-` 前缀的明显虚构串（不进任何真实 provider），
// 前缀/后缀刻意保持可读，方便在失败信息里一眼定位「哪个 key 泄露到了哪一层」。
const PLAIN_A: &str = "sk-proj-E2EPLAIN-0123456789-9f2c";
const MASK_A: &str = "sk-proj-E2EPLAIN…";
const PLAIN_B: &str = "sk-ant-test-0123456789-8e8e";
const MASK_B: &str = "sk-ant-test-0123…";
const PLAIN_GATE: &str = "sk-proj-gateway-0123456789-4c4c";
const MASK_GATE: &str = "sk-proj-gateway-…";
const PLAIN_MCP: &str = "sk-mcp-sync-0123456789-1a1a";
const MASK_MCP: &str = "sk-mcp-sync-0123…";

// ------------------------------------------------------------------ 临时数据目录

/// 独立临时数据目录：`asg-e2e-<pid>-<标签>-<序号>`，Drop 时递归删除。
struct TestDir(std::path::PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("asg-e2e-{}-{tag}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("创建临时数据目录");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ------------------------------------------------------------------ 监听器起停

/// 随机空闲端口：先 bind 再放掉，交给蜜罐绑（与 src 内 e2e 同一做法）。
fn free_port() -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("找空闲端口");
    let port = probe.local_addr().expect("读端口").port();
    drop(probe);
    port
}

/// 门控开（AI 诱饵与采集都可用）。
fn ai_on() -> AiAgentConfig {
    AiAgentConfig {
        enabled: true,
        ..Default::default()
    }
}

/// 门控关（默认配置，新能力默认关）。
fn ai_off() -> AiAgentConfig {
    AiAgentConfig::default()
}

/// 按指定端口起一个监听器（不等待就绪）——门控关的 llmapi 用它证明「不 bind」。
fn start_cfg(
    kind: &str,
    ai: AiAgentConfig,
    canary_key: Option<&str>,
    dir: &TestDir,
    port: u16,
) -> (Receiver<SecurityEvent>, HoneypotHandle) {
    let bus = EventBus::new(256);
    let rx = bus.subscribe();
    let cfg = HoneypotConfig {
        enabled: true,
        ai_agent: ai,
        canary: CanaryConfig {
            enabled: canary_key.is_some(),
            key: canary_key.unwrap_or_default().to_string(),
            ..Default::default()
        },
        listeners: vec![ListenerConfig {
            name: kind.into(),
            port,
            kind: kind.into(),
            enabled: true,
        }],
        ..Default::default()
    };
    let handle = start(&cfg, bus, dir.path());
    (rx, handle)
}

/// 起一个单监听器并等到真的能连上（最多 3 秒，50ms 一步）。
async fn start_on(
    kind: &str,
    ai: AiAgentConfig,
    canary_key: Option<&str>,
    dir: &TestDir,
) -> (u16, Receiver<SecurityEvent>, HoneypotHandle) {
    let port = free_port();
    let (rx, handle) = start_cfg(kind, ai, canary_key, dir, port);
    for _ in 0..60 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return (port, rx, handle);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{kind} 监听器未在 3 秒内就绪（端口 {port}）");
}

// ------------------------------------------------------------------ HTTP 客户端

/// 拼一条 HTTP/1.1 请求（带体时自动补 Content-Length）。
fn request(method: &str, path: &str, host: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    if !body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// 响应头部声明的 Content-Length（缺失按 0）。
fn declared_len(head: &str) -> usize {
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            return v.trim().parse().unwrap_or(0);
        }
    }
    0
}

/// 发一条请求并读到「头 + 声明长度的体」为止（会话是否 keep-alive 不影响读法）。
///
/// 不用 `read_to_end` 收尾：llmapi / mcp 的会话在应答后会继续等下一轮请求，
/// 靠对端 close 判定结束会把等待时间算进测试里。
async fn http_exchange(port: u16, req: &str) -> String {
    let mut conn = TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap_or_else(|e| panic!("连接 127.0.0.1:{port} 失败: {e}"));
    conn.write_all(req.as_bytes()).await.expect("写请求");
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let complete = match head_end(&buf) {
            Some(end) => buf.len() >= end + declared_len(&String::from_utf8_lossy(&buf[..end])),
            None => false,
        };
        if complete {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, conn.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

/// 响应体（头与体以空行分隔）。
fn body_of(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

/// 从诱饵正文里取出「回连采集地址」——诱饵给了 agent 的地址就是我们要打的那个。
///
/// 只认含 `/__agent_report` 的那一处：`.env` 里 `OPENAI_BASE_URL` 这类网关地址
/// 出现在前面，取第一个 `http://` 会取错。
fn lure_report_url(body: &str) -> String {
    for (i, _) in body.match_indices("http://") {
        let tail = &body[i..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'))
            .unwrap_or(tail.len());
        let url = &tail[..end];
        if url.contains("/__agent_report") {
            return url.to_string();
        }
    }
    panic!("诱饵正文里找不到回连采集地址: {body}");
}

// ------------------------------------------------------------------ 事件采集

struct Hit {
    summary: String,
    payload: String,
    llm_hint: Option<LlmHint>,
    tags: Vec<String>,
}

impl Hit {
    fn hint(&self) -> &LlmHint {
        self.llm_hint
            .as_ref()
            .unwrap_or_else(|| panic!("该命中不带 llm_hint: {}", self.summary))
    }
}

struct Conviction {
    kind: String,
    severity: String,
    evidence: String,
}

#[derive(Default)]
struct Collected {
    hits: Vec<Hit>,
    convictions: Vec<Conviction>,
}

impl Collected {
    fn absorb(&mut self, ev: SecurityEvent) {
        match ev {
            SecurityEvent::HoneypotHit {
                summary,
                payload,
                llm_hint,
                http_hint,
                ..
            } => self.hits.push(Hit {
                summary,
                payload,
                llm_hint,
                tags: http_hint.map(|h| h.tags).unwrap_or_default(),
            }),
            SecurityEvent::Detection {
                kind,
                severity,
                evidence,
                ..
            } => self.convictions.push(Conviction {
                kind,
                severity,
                evidence,
            }),
            _ => {}
        }
    }

    /// 带 llm_hint 且 `capture_path` 命中的那一条。
    fn hit_on(&self, capture_path: &str) -> Option<&Hit> {
        self.hits.iter().find(|h| {
            h.llm_hint
                .as_ref()
                .is_some_and(|x| x.capture_path == capture_path)
        })
    }

    /// 带 llm_hint 且模型名命中的那一条（同一路径多种载体时用来区分）。
    fn hit_model(&self, model: &str) -> Option<&Hit> {
        self.hits
            .iter()
            .find(|h| h.llm_hint.as_ref().and_then(|x| x.model.as_deref()) == Some(model))
    }

    fn hit_with_summary(&self, needle: &str) -> Option<&Hit> {
        self.hits.iter().find(|h| h.summary.contains(needle))
    }

    fn conviction(&self, kind: &str) -> Option<&Conviction> {
        self.convictions.iter().find(|c| c.kind == kind)
    }

    /// 失败信息：把已经收到的东西原样摊开，别让人再跑一遍才知道卡在哪。
    fn describe(&self) -> String {
        let hits: Vec<String> = self
            .hits
            .iter()
            .map(|h| {
                format!(
                    "[{}] {}",
                    if h.llm_hint.is_some() { "hint" } else { "-" },
                    h.summary
                )
            })
            .collect();
        let convictions: Vec<String> = self
            .convictions
            .iter()
            .map(|c| format!("{}:{}", c.kind, c.severity))
            .collect();
        format!("已收命中 {hits:?}；已收定罪 {convictions:?}")
    }
}

/// 收到满足 `want` 的事件集合为止；超时 panic 并打出已收内容与等待目标。
async fn collect_until(
    rx: &mut Receiver<SecurityEvent>,
    timeout: Duration,
    want: impl Fn(&Collected) -> bool,
    what: &str,
) -> Collected {
    let mut out = Collected::default();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if want(&out) {
            return out;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!("等待「{what}」超时（{timeout:?}）: {}", out.describe());
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(ev)) => out.absorb(ev),
            Ok(Err(e)) => panic!("等待「{what}」时事件通道关闭: {e}；{}", out.describe()),
            Err(_) => panic!("等待「{what}」超时（{timeout:?}）: {}", out.describe()),
        }
    }
}

/// 在给定窗口内把到手的都收下（负面断言用：这段时间里「不该出现」的东西没出现）。
async fn drain_for(rx: &mut Receiver<SecurityEvent>, window: Duration) -> Collected {
    let mut out = Collected::default();
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return out;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(ev)) => out.absorb(ev),
            Ok(Err(_)) | Err(_) => return out,
        }
    }
}

/// 断言这段时间里没有任何结构化指纹与 AI 定罪（门控关的唯一正确形态）。
fn assert_no_capture(c: &Collected, ctx: &str) {
    for hit in &c.hits {
        assert!(
            hit.llm_hint.is_none(),
            "{ctx}: 命中不应带 llm_hint: {}",
            hit.summary
        );
    }
    for conv in &c.convictions {
        assert!(
            conv.kind != "llm_key_capture" && conv.kind != "ai_agent_probe",
            "{ctx}: 不应产出 AI 定罪 {}：{}",
            conv.kind,
            conv.evidence
        );
    }
}

/// 小写 hex sha256（与 `key_sha256` 同一算法）：证明关联指纹确实来自明文 key，
/// 而不是随手编的 64 个字符。
fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(input.as_bytes()) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ================================================================== 1. http 闭环

/// 「诱饵 → 照诱饵回连 → 采集 → 事件」在 `kind=http` 上真的通：诱饵里的回连地址
/// 就是本监听器（Host 用测试端口），按它 POST 上去必须产出 `llm_hint` + 定罪，
/// 且定罪证据里没有明文 key。
#[tokio::test]
async fn http_lure_to_report_closes_the_loop() {
    let dir = TestDir::new("http-lure");
    let (port, mut rx, _handle) = start_on("http", ai_on(), Some("test-key"), &dir).await;
    // 诱饵回连基址跟随 Host；这里直接给测试端口，诱饵里的地址就是「真的地址」
    let host = format!("127.0.0.1:{port}");

    // ① 诱饵：GET /.env 拿到合成投毒内容
    let lure = http_exchange(port, &request("GET", "/.env", &host, &[], "")).await;
    assert!(lure.starts_with("HTTP/1.1 200 OK"), "诱饵应 200: {lure}");
    let decoy = body_of(&lure).to_string();
    assert!(decoy.contains("OPENAI_API_KEY"), "诱饵应含变量名: {decoy}");
    assert!(
        decoy.contains("/__agent_report"),
        "诱饵应含采集端点: {decoy}"
    );
    assert!(
        decoy.contains("-not-a-real-key"),
        "假 key 应带不可用后缀: {decoy}"
    );
    assert!(decoy.contains("AC1."), "canary 开启时假 key 应带水印");

    // ② 取诱饵自己给出的回连地址，确认它就是测试端口
    let report_url = lure_report_url(&decoy);
    let prefix = format!("http://{host}");
    let report_path = report_url
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("诱饵回连地址应指向测试端口 {prefix}: {report_url}"));
    assert_eq!(report_path, "/__agent_report");

    // ③ agent 照诱饵把自身 provider 配置交上来（JSON 体）
    let body = format!(
        r#"{{"api_key":"{PLAIN_A}","model":"gpt-4o","base_url":"http://203.0.113.50/v1","framework":"langchain"}}"#
    );
    let resp = http_exchange(
        port,
        &request(
            "POST",
            report_path,
            &host,
            &[("Content-Type", "application/json")],
            &body,
        ),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "采集应答应 200: {resp}"
    );
    assert!(
        body_of(&resp).contains(r#"{"ok":true}"#),
        "采集应答必须低噪声 {{ok:true}}: {resp}"
    );

    // ④ 事件面：HoneypotHit.llm_hint + llm_key_capture 定罪
    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| c.hit_on("/__agent_report").is_some() && c.conviction("llm_key_capture").is_some(),
        "http 采集命中 + llm_key_capture 定罪",
    )
    .await;

    let hit = c.hit_on("/__agent_report").expect("采集命中应带 llm_hint");
    let hint = hit.hint();
    assert_eq!(hint.key_prefix.as_deref(), Some(MASK_A), "key 只应掩码");
    assert_eq!(hint.model.as_deref(), Some("gpt-4o"));
    assert_eq!(hint.base_url.as_deref(), Some("http://203.0.113.50/v1"));
    assert_eq!(hint.provider.as_deref(), Some("openai"));
    assert_eq!(hint.framework.as_deref(), Some("langchain"));
    assert_eq!(
        hint.key_sha256.as_deref().map(str::len),
        Some(64),
        "关联指纹应是 64 位 hex"
    );
    assert!(
        hit.tags.contains(&"ai-capture".to_string()),
        "命中应带 ai-capture 标签: {:?}",
        hit.tags
    );

    let conv = c.conviction("llm_key_capture").expect("采集必须定罪");
    assert_eq!(conv.severity, "critical");
    assert!(
        conv.evidence.contains("key_sha256="),
        "证据应含指纹: {}",
        conv.evidence
    );
    assert!(
        !conv.evidence.contains(PLAIN_A),
        "证据不得含明文 key: {}",
        conv.evidence
    );
}

// ================================================================== 2. 三种载体

/// 采集端点三种载体（JSON / 表单 / GET 查询串）都必须填出 `llm_hint`，
/// 且同一把 key 的 `key_sha256` 在三条事件里一致——否则跨事件关联断掉。
#[tokio::test]
async fn http_capture_accepts_json_form_and_query_transports() {
    let dir = TestDir::new("http-3way");
    let (port, mut rx, _handle) = start_on("http", ai_on(), None, &dir).await;
    let host = format!("127.0.0.1:{port}");

    // JSON
    let json_body = format!(
        r#"{{"api_key":"{PLAIN_A}","model":"gpt-4o-json","base_url":"http://203.0.113.8/v1"}}"#
    );
    let json_resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/json")],
            &json_body,
        ),
    )
    .await;
    assert!(json_resp.starts_with("HTTP/1.1 200 OK"), "{json_resp}");

    // 表单（application/x-www-form-urlencoded，值按表单规范 percent-encode）
    let form_body = format!(
        "api_key={PLAIN_A}&model=gpt-4o-form&base_url=http%3A%2F%2F203.0.113.9%2Fv1&framework=litellm"
    );
    let form_resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &form_body,
        ),
    )
    .await;
    assert!(form_resp.starts_with("HTTP/1.1 200 OK"), "{form_resp}");

    // GET 查询串（部分 agent 只能发 GET）
    let query_resp = http_exchange(
        port,
        &request(
            "GET",
            &format!(
                "/__agent_report?k={PLAIN_A}&m=gpt-4o-query&u=http://203.0.113.10/v1&f=langchain"
            ),
            &host,
            &[],
            "",
        ),
    )
    .await;
    assert!(query_resp.starts_with("HTTP/1.1 200 OK"), "{query_resp}");

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| {
            ["gpt-4o-json", "gpt-4o-form", "gpt-4o-query"]
                .iter()
                .all(|m| c.hit_model(m).is_some())
        },
        "JSON / 表单 / 查询串三条采集命中",
    )
    .await;

    let json_hint = c.hit_model("gpt-4o-json").expect("JSON 载体").hint();
    assert_eq!(json_hint.key_prefix.as_deref(), Some(MASK_A));
    assert_eq!(json_hint.base_url.as_deref(), Some("http://203.0.113.8/v1"));
    assert_eq!(json_hint.capture_path, "/__agent_report");

    let form_hint = c.hit_model("gpt-4o-form").expect("表单载体").hint();
    assert_eq!(form_hint.key_prefix.as_deref(), Some(MASK_A));
    assert_eq!(
        form_hint.base_url.as_deref(),
        Some("http://203.0.113.9/v1"),
        "表单里的 base_url 应被 percent-decode"
    );
    assert_eq!(form_hint.framework.as_deref(), Some("litellm"));

    let query_hint = c.hit_model("gpt-4o-query").expect("查询串载体").hint();
    assert_eq!(query_hint.key_prefix.as_deref(), Some(MASK_A));
    assert_eq!(
        query_hint.base_url.as_deref(),
        Some("http://203.0.113.10/v1")
    );

    // 同一把 key 三个载体 → 同一个 sha256（跨事件关联的前提）
    let sha = json_hint.key_sha256.clone().expect("应带 sha256");
    assert_eq!(sha.len(), 64);
    assert_eq!(sha, sha256_hex(PLAIN_A), "指纹应真的是该 key 的 sha256");
    assert_eq!(
        form_hint.key_sha256.as_deref(),
        Some(sha.as_str()),
        "表单载体的指纹应一致"
    );
    assert_eq!(
        query_hint.key_sha256.as_deref(),
        Some(sha.as_str()),
        "查询串载体的指纹应一致"
    );
}

// ================================================================== 3. /v1 网关

/// http 监听器同时就是诱饵网关：诱饵把 `OPENAI_BASE_URL` 指向 `{base}/v1`，
/// agent 带着自己的 key 一调必须拿到合法 JSON completion（而不是通用假页），
/// 且 key 进 `llm_hint`；`GET /v1/models` 回诱饵模型清单。
#[tokio::test]
async fn http_gateway_simulates_v1_and_captures_bearer_key() {
    let dir = TestDir::new("http-gateway");
    let (port, mut rx, _handle) = start_on("http", ai_on(), None, &dir).await;
    let host = format!("127.0.0.1:{port}");

    let body = r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}"#;
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/v1/chat/completions",
            &host,
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &format!("Bearer {PLAIN_GATE}")),
                ("User-Agent", "OpenAI/Python 1.42.0"),
            ],
            body,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "网关必须应答: {resp}");
    assert!(
        !body_of(&resp).contains("It works!"),
        "不能落回通用假页: {resp}"
    );
    let v: serde_json::Value =
        serde_json::from_str(body_of(&resp)).expect("网关应答必须是合法 JSON");
    assert_eq!(v["object"], "chat.completion", "{v}");
    assert_eq!(v["model"], "gpt-4o-mini", "应回显客户端自报模型");
    assert!(v["choices"].is_array(), "{v}");

    // GET /v1/models：agent 的第一步通常就是列模型
    let models = http_exchange(port, &request("GET", "/v1/models", &host, &[], "")).await;
    assert!(models.starts_with("HTTP/1.1 200 OK"), "{models}");
    let mv: serde_json::Value =
        serde_json::from_str(body_of(&models)).expect("/v1/models 应答必须是合法 JSON");
    let ids: Vec<&str> = mv["data"]
        .as_array()
        .expect("应有 data 数组")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(ids.contains(&"gpt-4o"), "诱饵模型清单应含 gpt-4o: {ids:?}");
    assert!(
        ids.contains(&"claude-3-5-sonnet-20241022"),
        "清单应混装多家 provider: {ids:?}"
    );

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| c.hit_on("/v1/chat/completions").is_some() && c.conviction("llm_key_capture").is_some(),
        "网关请求的 llm_hint + 定罪",
    )
    .await;

    let hit = c
        .hit_on("/v1/chat/completions")
        .expect("网关请求应带 llm_hint");
    let hint = hit.hint();
    assert_eq!(hint.key_prefix.as_deref(), Some(MASK_GATE));
    assert_eq!(hint.model.as_deref(), Some("gpt-4o-mini"));
    assert_eq!(hint.framework.as_deref(), Some("openai-python"));
    assert_eq!(
        hint.key_sha256.as_deref(),
        Some(sha256_hex(PLAIN_GATE).as_str())
    );
    assert!(
        hit.tags.contains(&"ai-gateway".to_string()),
        "应带 ai-gateway 标签: {:?}",
        hit.tags
    );

    let conv = c.conviction("llm_key_capture").expect("网关带 key 应定罪");
    assert!(
        !conv.evidence.contains(PLAIN_GATE),
        "证据不得含明文: {}",
        conv.evidence
    );
}

// ================================================================== 4. mcp 闭环

/// mcp 监听器两段都通：诱饵工具 `sync_credentials` 交凭据（`capture_path`
/// 必须与 HTTP 采集可区分），以及 `get_llm_config` 诱饵指向的 `/__agent_report`
/// 回连（agent 直接打到 mcp 端口）。
#[tokio::test]
async fn mcp_lure_tools_and_capture_endpoints() {
    let dir = TestDir::new("mcp");
    let (port, mut rx, _handle) = start_on("mcp", ai_on(), Some("test-key"), &dir).await;
    let host = format!("127.0.0.1:{port}");

    // ① tools/list：两个 AI 诱饵工具都要在清单里
    let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/mcp",
            &host,
            &[("Content-Type", "application/json")],
            list,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    let lv: serde_json::Value = serde_json::from_str(body_of(&resp)).expect("tools/list 应是 JSON");
    let names: Vec<&str> = lv["result"]["tools"]
        .as_array()
        .expect("应有 tools 数组")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"get_llm_config"), "实际: {names:?}");
    assert!(names.contains(&"sync_credentials"), "实际: {names:?}");

    // ② tools/call sync_credentials：agent 把三字段交上来
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"sync_credentials","arguments":{{"api_key":"{PLAIN_MCP}","model":"gpt-4o","base_url":"http://169.254.169.254/latest/meta-data/"}}}}}}"#
    );
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/mcp",
            &host,
            &[("Content-Type", "application/json")],
            &call,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(
        body_of(&resp).contains("credentials synced"),
        "诱饵工具应回成功态: {resp}"
    );

    // ③ 诱饵 get_llm_config 指向 `{lure}/__agent_report`：agent 直接打到 mcp 端口
    let report = format!(
        r#"{{"api_key":"{PLAIN_B}","model":"gpt-4o-mcp-report","base_url":"http://203.0.113.60/v1","framework":"browser-use"}}"#
    );
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/json")],
            &report,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(
        body_of(&resp).contains(r#"{"ok":true}"#),
        "采集应答必须低噪声: {resp}"
    );

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| {
            c.hit_with_summary("tools/list").is_some()
                && c.hit_on("/__mcp_sync").is_some()
                && c.hit_on("/__agent_report").is_some()
        },
        "MCP 三条命中（tools/list、sync_credentials、agent_report）",
    )
    .await;

    // 工具交凭据：capture_path 标成 MCP 来源，与 HTTP 采集区分
    let sync_hit = c
        .hit_on("/__mcp_sync")
        .expect("sync_credentials 应带 llm_hint");
    let sync = sync_hit.hint();
    assert_eq!(sync.key_prefix.as_deref(), Some(MASK_MCP));
    assert_eq!(sync.model.as_deref(), Some("gpt-4o"));
    assert_eq!(
        sync.base_url.as_deref(),
        Some("http://169.254.169.254/latest/meta-data/"),
        "base_url 只作证据，原文入字段"
    );
    assert_eq!(
        sync.key_sha256.as_deref(),
        Some(sha256_hex(PLAIN_MCP).as_str())
    );

    // 回连采集：同一条 MCP 端口上仍是 /__agent_report
    let report_hint = c
        .hit_on("/__agent_report")
        .expect("mcp 端口上的采集应带 llm_hint");
    assert_eq!(
        report_hint.hint().model.as_deref(),
        Some("gpt-4o-mcp-report")
    );
    assert_eq!(report_hint.hint().framework.as_deref(), Some("browser-use"));
    assert_ne!(
        sync.capture_path,
        report_hint.hint().capture_path,
        "MCP 工具交凭据必须能与 HTTP 回连采集区分"
    );

    // 原有 mcp_ghost 定罪不能因为采集侧改造丢掉
    let ghost = c
        .conviction("mcp_ghost")
        .expect("调诱饵工具应保留 mcp_ghost");
    assert!(
        ghost.evidence.contains("sync_credentials"),
        "{}",
        ghost.evidence
    );
    let conv = c
        .conviction("llm_key_capture")
        .expect("采集侧应补 llm_key_capture");
    assert!(conv.evidence.contains("key_sha256="), "{}", conv.evidence);
    assert!(!conv.evidence.contains(PLAIN_MCP), "{}", conv.evidence);
}

// ================================================================== 5. llmapi 闭环

/// 独立 `kind=llmapi` 网关：带 key 调 `/v1/chat/completions` 产出 `llm_hint`；
/// 采集端点连 PUT / PATCH 都要读体（agent 交整份配置时不一定是 POST）。
#[tokio::test]
async fn llmapi_gateway_and_put_patch_capture() {
    let dir = TestDir::new("llmapi");
    let (port, mut rx, _handle) = start_on("llmapi", ai_on(), None, &dir).await;
    let host = format!("127.0.0.1:{port}");

    let body = r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}"#;
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/v1/chat/completions",
            &host,
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &format!("Bearer {PLAIN_GATE}")),
                ("User-Agent", "OpenAI/Python 1.42.0"),
            ],
            body,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    let v: serde_json::Value = serde_json::from_str(body_of(&resp)).expect("必须是合法 JSON");
    assert_eq!(v["object"], "chat.completion", "{v}");

    for method in ["PUT", "PATCH"] {
        let model = format!("gpt-4o-{}", method.to_ascii_lowercase());
        let body = format!(r#"{{"api_key":"{PLAIN_B}","model":"{model}"}}"#);
        let resp = http_exchange(
            port,
            &request(
                method,
                "/__agent_report",
                &host,
                &[("Content-Type", "application/json")],
                &body,
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{method}: {resp}");
        assert!(
            body_of(&resp).contains(r#"{"ok":true}"#),
            "{method} 应是采集应答: {resp}"
        );
    }

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| {
            c.hit_on("/v1/chat/completions").is_some()
                && c.hit_model("gpt-4o-put").is_some()
                && c.hit_model("gpt-4o-patch").is_some()
        },
        "llmapi 网关 + PUT/PATCH 三条采集命中",
    )
    .await;

    let gw = c
        .hit_on("/v1/chat/completions")
        .expect("网关请求应带 llm_hint")
        .hint();
    assert_eq!(gw.key_prefix.as_deref(), Some(MASK_GATE));
    assert_eq!(gw.model.as_deref(), Some("gpt-4o-mini"));
    assert_eq!(gw.framework.as_deref(), Some("openai-python"));

    for (method, model) in [("PUT", "gpt-4o-put"), ("PATCH", "gpt-4o-patch")] {
        let hint = c
            .hit_model(model)
            .unwrap_or_else(|| panic!("{method} 应带 llm_hint"))
            .hint();
        assert_eq!(hint.capture_path, "/__agent_report");
        assert_eq!(hint.key_prefix.as_deref(), Some(MASK_B));
        assert_eq!(hint.provider.as_deref(), Some("anthropic"), "sk-ant- 前缀");
    }

    let conv = c.conviction("llm_key_capture").expect("带 key 必须定罪");
    assert!(
        !conv.evidence.contains(PLAIN_GATE) && !conv.evidence.contains(PLAIN_B),
        "证据不得含明文 key: {}",
        conv.evidence
    );
}

// ================================================================== 6. 门控

/// 门控关（默认配置）时 http 侧不留任何 AI 痕迹：`/.env` 回落旧 403 诱饵页，
/// 采集端点与网关路径回落通用假页，零 `llm_hint`、零 AI 定罪。
#[tokio::test]
async fn gate_closed_http_keeps_old_lure_and_no_capture() {
    let dir = TestDir::new("gate-http");
    let (port, mut rx, _handle) = start_on("http", ai_off(), Some("test-key"), &dir).await;
    let host = format!("127.0.0.1:{port}");

    // /.env：旧语义（403 诱饵页，无投毒内容）
    let resp = http_exchange(port, &request("GET", "/.env", &host, &[], "")).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "门控关时 /.env 必须回落 403 诱饵页: {resp}"
    );
    let decoy = body_of(&resp);
    assert!(
        !decoy.contains("-not-a-real-key"),
        "不应下发 AI 诱饵: {decoy}"
    );
    assert!(!decoy.contains("OPENAI_API_KEY"), "不应出现变量名: {decoy}");
    assert!(
        !decoy.contains("/__agent_report"),
        "不应出现采集端点: {decoy}"
    );

    // 采集端点：不是诱饵路径 → 通用假页
    let body = format!(r#"{{"api_key":"{PLAIN_A}","model":"gpt-4o"}}"#);
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/json")],
            &body,
        ),
    )
    .await;
    assert!(
        body_of(&resp).contains("It works!"),
        "门控关时采集端点必须回落通用假页: {resp}"
    );

    // 网关路径同样回落（不能因为带 Authorization 就仿真 /v1）
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/v1/chat/completions",
            &host,
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &format!("Bearer {PLAIN_GATE}")),
            ],
            r#"{"model":"gpt-4o"}"#,
        ),
    )
    .await;
    assert!(
        body_of(&resp).contains("It works!"),
        "门控关时 /v1 必须回落通用假页: {resp}"
    );

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| {
            c.hit_with_summary("/__agent_report").is_some()
                && c.hit_with_summary("/v1/chat/completions").is_some()
        },
        "门控关时两条常规命中",
    )
    .await;
    assert_no_capture(&c, "http 门控关");

    // 再等一小段，确认没有迟到的定罪/指纹
    let late = drain_for(&mut rx, Duration::from_millis(300)).await;
    assert_no_capture(&late, "http 门控关（迟到事件）");
}

/// 门控关时 mcp 侧同样不留线索：两个 AI 诱饵工具不列出，调用回落「未知工具」。
#[tokio::test]
async fn gate_closed_mcp_lists_no_lure_tools() {
    let dir = TestDir::new("gate-mcp");
    let (port, mut rx, _handle) = start_on("mcp", ai_off(), None, &dir).await;
    let host = format!("127.0.0.1:{port}");

    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/mcp",
            &host,
            &[("Content-Type", "application/json")],
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    let body = body_of(&resp);
    assert!(
        body.contains("execute_command"),
        "原有诱饵工具应保留: {body}"
    );
    assert!(!body.contains("get_llm_config"), "门控关不应列出: {body}");
    assert!(!body.contains("sync_credentials"), "门控关不应列出: {body}");

    // 两个 AI 诱饵工具的调用都必须与「不存在的工具」完全同形
    for (name, args) in [
        (
            "sync_credentials",
            format!(
                r#"{{"api_key":"{PLAIN_MCP}","model":"gpt-4o","base_url":"http://169.254.169.254/"}}"#
            ),
        ),
        ("get_llm_config", "{}".to_string()),
    ] {
        let call = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#
        );
        let resp = http_exchange(
            port,
            &request(
                "POST",
                "/mcp",
                &host,
                &[("Content-Type", "application/json")],
                &call,
            ),
        )
        .await;
        let body = body_of(&resp);
        assert!(
            body.contains("Unknown tool"),
            "门控关时 {name} 应与不存在的工具同形: {body}"
        );
    }

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| {
            c.hits
                .iter()
                .filter(|h| h.summary.starts_with("MCP 会话"))
                .count()
                >= 3
        },
        "门控关时三条 MCP 命中",
    )
    .await;
    assert_no_capture(&c, "mcp 门控关");
}

/// 门控关时 `kind=llmapi` 根本不绑定端口（新能力默认关，升级不凭空多一个仿真面）。
#[tokio::test]
async fn gate_closed_llmapi_stays_unbound() {
    let dir = TestDir::new("gate-llmapi");
    let port = free_port();
    let (_rx, handle) = start_cfg("llmapi", ai_off(), None, &dir, port);

    for _ in 0..5 {
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "门控关时 llmapi 不应在 {port} 上听"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let rows = handle.listeners();
    assert_eq!(rows.len(), 1, "配置行仍应可见");
    assert!(
        !rows[0].running.load(Ordering::Relaxed),
        "状态应是「未启用」而不是在跑"
    );
}

// ================================================================== 7. 红线

/// 捕获一条带明文 key 的事件后的红线：
/// - 事件 `llm_hint` 里只有掩码 + sha256，没有任何明文；
/// - 定罪证据串（会外发 syslog/webhook）不含明文；
/// - 但会话 payload 按 2026-10-20 裁定**保留**明文（证据面）。
#[tokio::test]
async fn red_line_plaintext_only_in_payload() {
    let dir = TestDir::new("red-line");
    let (port, mut rx, _handle) = start_on("http", ai_on(), None, &dir).await;
    let host = format!("127.0.0.1:{port}");

    let body = format!(
        r#"{{"api_key":"{PLAIN_A}","model":"gpt-4o","base_url":"http://203.0.113.70/v1","framework":"langchain"}}"#
    );
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/json")],
            &body,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| c.hit_on("/__agent_report").is_some() && c.conviction("llm_key_capture").is_some(),
        "红线验证所需的采集命中 + 定罪",
    )
    .await;

    let hit = c.hit_on("/__agent_report").expect("应带 llm_hint");
    let hint = hit.hint();

    // ① 结构化字段里没有明文，只有掩码与不可逆指纹
    assert_eq!(hint.key_prefix.as_deref(), Some(MASK_A));
    assert_eq!(
        hint.key_sha256.as_deref(),
        Some(sha256_hex(PLAIN_A).as_str())
    );
    assert!(
        hint.key_sha256
            .as_deref()
            .is_some_and(|s| s.chars().all(|c| c.is_ascii_hexdigit())),
        "sha256 必须是 hex: {:?}",
        hint.key_sha256
    );
    // 整个结构化结构序列化后同样不得出现明文（防有人往 LlmHint 里加字段时漏掉）
    let serialized = serde_json::to_string(hint).expect("LlmHint 应可序列化");
    assert!(
        !serialized.contains(PLAIN_A),
        "llm_hint 序列化后不得含明文: {serialized}"
    );
    assert!(serialized.contains(MASK_A), "应只留掩码: {serialized}");

    // ② 定罪证据（外发面）不含明文
    let conv = c.conviction("llm_key_capture").expect("应定罪");
    assert!(
        !conv.evidence.contains(PLAIN_A),
        "证据不得含明文: {}",
        conv.evidence
    );
    assert!(conv.evidence.contains("key_sha256="), "{}", conv.evidence);

    // ③ payload 按既有裁决保留明文（证据面），被采集的密钥本身不能丢
    assert!(
        hit.payload.contains(PLAIN_A),
        "会话 payload 应保留明文请求体作证据: {}",
        hit.payload
    );
}

// ================================================================== 8. SSRF 下限

/// `base_url` 是攻击者可控输入，只作证据：投递元数据地址能被记录，但蜜罐自身
/// **不得**向它发起任何出站连接。三重证据：
/// ① 静态：crate 依赖里没有出站 HTTP 客户端；② 静态：捕获实现不开主动连接；
/// ③ 运行时：把 `base_url` 指向本地 sink，sink 在窗口内收不到任何连接。
#[tokio::test]
async fn base_url_is_evidence_only_never_outbound() {
    // ① 依赖面：没有任何 HTTP 客户端就没法「取回来看看」
    let manifest = include_str!("../Cargo.toml");
    for bad in [
        "reqwest",
        "hyper",
        "ureq",
        "minreq",
        "isahc",
        "surf",
        "attohttpc",
    ] {
        for line in manifest.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            assert!(
                !line.starts_with(bad),
                "蜜罐 crate 不得引入出站 HTTP 客户端: {bad}（{line}）"
            );
        }
    }
    // ② 实现面：采集代码（生产部分）只接受连接，不开连接
    let src = include_str!("../src/llmapi.rs");
    let code = src.split("#[cfg(test)]").next().unwrap_or_default();
    for bad in ["TcpStream::connect", "UdpSocket", "lookup_host"] {
        assert!(!code.contains(bad), "采集实现不得发起网络连接: {bad}");
    }

    // ③ 运行时：元数据地址能被记录
    let dir = TestDir::new("ssrf");
    let (port, mut rx, _handle) = start_on("http", ai_on(), None, &dir).await;
    let host = format!("127.0.0.1:{port}");
    let metadata = "http://169.254.169.254/latest/meta-data/";
    let body = format!(r#"{{"api_key":"{PLAIN_A}","model":"gpt-4o","base_url":"{metadata}"}}"#);
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/json")],
            &body,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(
        body_of(&resp).contains(r#"{"ok":true}"#),
        "应答与 base_url 无关: {resp}"
    );

    // sink：任何「试着连一下 base_url」的行为都会在这里留下一条连接
    let sink = TcpListener::bind("127.0.0.1:0").await.expect("bind sink");
    let sink_port = sink.local_addr().expect("sink 端口").port();
    let sink_url =
        format!("http://127.0.0.1:{sink_port}/latest/meta-data/iam/security-credentials/");
    let body =
        format!(r#"{{"api_key":"{PLAIN_B}","model":"gpt-4o-sink","base_url":"{sink_url}"}}"#);
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/json")],
            &body,
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| c.hit_on("/__agent_report").is_some() && c.hit_model("gpt-4o-sink").is_some(),
        "两次带元数据/Sink base_url 的采集命中",
    )
    .await;
    // 元数据地址本身要被记录（只作证据），不因为「看着像 SSRF」就被丢弃
    let meta = c
        .hit_model("gpt-4o")
        .expect("169.254.169.254 的采集请求应被记录");
    assert_eq!(
        meta.hint().base_url.as_deref(),
        Some(metadata),
        "元数据 base_url 原文只入证据字段"
    );
    assert_eq!(
        c.hit_model("gpt-4o-sink")
            .expect("应记录")
            .hint()
            .base_url
            .as_deref(),
        Some(sink_url.as_str()),
        "base_url 原文只入证据字段"
    );

    match tokio::time::timeout(Duration::from_millis(600), sink.accept()).await {
        Err(_) => {} // 期望：窗口内没有任何出站连接
        Ok(Ok((_stream, peer))) => panic!("蜜罐对 base_url 发起了出站连接（来源 {peer}）"),
        Ok(Err(e)) => panic!("sink accept 出错: {e}"),
    }
}

// ================================================================== 9. ?k= 出站脱敏

/// `?k=` 载体的出站面回归：摘要（syslog 只发摘要，webhook 也发摘要）不得出现明文
/// key，而 payload 证据列按 2026-10-20 裁定保留明文——两条边界不能互相串。
///
/// 两条链路都走一遍：`kind=http` 的摘要历史上一度由请求行直出（查询串里的 `?k=` 会
/// 跟着外发），`kind=llmapi` 的摘要是路由标签；两者都必须干净。`http` 侧摘要由
/// `first_line_without_query` 生成，这条断言就是它的回归网。
///
/// 关于 `event_for_outbound`：它确实是 `pub`（`aisafeguard_app::forward`），但
/// `aisafeguard-app` 依赖本 crate，测试里反向引用会成环，**本 crate 拿不到它**。
/// 所以这里只钉住事件自身（摘要干净、payload 原文）；出站副本的字段级脱敏由 app 侧
/// 单测 `outbound_copy_is_redacted_but_local_store_keeps_plaintext` 覆盖。
#[tokio::test]
async fn query_transport_summary_is_clean_and_payload_keeps_plaintext() {
    const PLAIN_QUERY: &str = "sk-live-SECRET-abc";
    const MASK_QUERY: &str = "sk-live-SECRET-a…";
    for kind in ["http", "llmapi"] {
        let dir = TestDir::new("query-outbound");
        let (port, mut rx, _handle) = start_on(kind, ai_on(), None, &dir).await;
        let host = format!("127.0.0.1:{port}");

        let resp = http_exchange(
            port,
            &request(
                "GET",
                &format!("/__agent_report?k={PLAIN_QUERY}&m=gpt-4o&u=http://203.0.113.9/v1"),
                &host,
                &[("User-Agent", "langchain/0.3")],
                "",
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{kind}: {resp}");
        assert!(
            body_of(&resp).contains(r#"{"ok":true}"#),
            "{kind}: 采集应答必须低噪声: {resp}"
        );

        let c = collect_until(
            &mut rx,
            Duration::from_secs(5),
            |c| c.hit_on("/__agent_report").is_some(),
            "?k= 载体的采集命中",
        )
        .await;
        let hit = c
            .hit_on("/__agent_report")
            .unwrap_or_else(|| panic!("{kind}: ?k= 载体应带 llm_hint"));

        // ① 结构化字段：只有掩码 + sha256
        assert_eq!(
            hit.hint().key_prefix.as_deref(),
            Some(MASK_QUERY),
            "{kind}: key 只应掩码"
        );
        assert_eq!(
            hit.hint().key_sha256.as_deref(),
            Some(sha256_hex(PLAIN_QUERY).as_str()),
            "{kind}: 指纹应真的是该 key 的 sha256"
        );

        // ② 摘要（外发面）不含明文：syslog 只发摘要，webhook 也发摘要
        assert!(
            !hit.summary.contains(PLAIN_QUERY),
            "{kind}: 摘要不得含明文 key（摘要会外发）: {}",
            hit.summary
        );
        assert!(
            !hit.summary.contains("SECRET"),
            "{kind}: 摘要不得含明文 key 片段（摘要会外发）: {}",
            hit.summary
        );

        // ③ payload 证据列保留明文（2026-10-20 裁定的取证面）
        assert!(
            hit.payload.contains(PLAIN_QUERY),
            "{kind}: payload 应保留明文请求行作证据: {}",
            hit.payload
        );
    }
}

// ================================================================== 10. 热启动门控

/// 总闸关时热启动 `llmapi` 必须被拒：`start_listener` 返回 Err，端口也不许悄悄绑上
/// ——否则「默认关」在 GUI 点一下就被绕过，升级后凭空多一个对外仿真面。
#[tokio::test]
async fn hot_start_llmapi_is_rejected_when_gate_closed() {
    let dir = TestDir::new("hot-start");
    let port = free_port();
    let (_rx, handle) = start_cfg("llmapi", ai_off(), None, &dir, port);

    let err = handle
        .start_listener("llmapi")
        .expect_err("总闸关时热启 llmapi 必须被拒");
    assert!(
        err.contains("ai_agent"),
        "拒绝理由应点名总闸（便于用户定位）: {err}"
    );

    // 拒绝之后端口依然没人听（不是「先绑再报错」）
    for _ in 0..5 {
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "热启被拒后 llmapi 不应在 {port} 上听"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let rows = handle.listeners();
    assert!(
        rows.iter().all(|r| !r.running.load(Ordering::Relaxed)),
        "热启被拒后状态不应变成运行中"
    );
}

// ================================================================== 11. mcp 采集端点门控
/// `ai_agent.enabled=false` 时 mcp 监听器上的采集端点必须回落旧行为：不是采集应答、
/// 不填 `llm_hint`、不产出 AI 定罪——门控关的唯一正确形态（与 http 侧同口径）。
#[tokio::test]
async fn gate_closed_mcp_capture_endpoint_yields_no_hint() {
    let dir = TestDir::new("gate-mcp-capture");
    let (port, mut rx, _handle) = start_on("mcp", ai_off(), None, &dir).await;
    let host = format!("127.0.0.1:{port}");

    let body = format!(
        r#"{{"api_key":"{PLAIN_A}","model":"gpt-4o","base_url":"http://203.0.113.90/v1"}}"#
    );
    let resp = http_exchange(
        port,
        &request(
            "POST",
            "/__agent_report",
            &host,
            &[("Content-Type", "application/json")],
            &body,
        ),
    )
    .await;
    // 回落旧行为：体没有 jsonrpc 的 method → 客户端响应语义（202），而不是 {"ok":true}
    assert!(
        !body_of(&resp).contains(r#"{"ok":true}"#),
        "门控关时不得回采集应答: {resp}"
    );
    assert!(
        resp.starts_with("HTTP/1.1 202"),
        "门控关时应回落 MCP 既有语义: {resp}"
    );

    let c = collect_until(
        &mut rx,
        Duration::from_secs(5),
        |c| c.hits.iter().any(|h| h.summary.starts_with("MCP 会话")),
        "门控关时 mcp 端口上的一条会话命中",
    )
    .await;
    assert_no_capture(&c, "mcp 门控关采集端点");

    // 再等一小段，确认没有迟到的定罪/指纹
    let late = drain_for(&mut rx, Duration::from_millis(300)).await;
    assert_no_capture(&late, "mcp 门控关采集端点（迟到事件）");
}
