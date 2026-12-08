#![forbid(unsafe_code)]

//! TCP 蜜罐：低交互协议仿真（ssh / telnet / http / generic）按 kind 分派，
//! 中交互假 Shell 由 shell 模块提供（0.5.9 H103/H104 接入）。
//! 防御性设计：全局并发上限 + 交互会话独立小额上限、读写超时、payload 清洗截断——
//! 攻击者无法通过海量连接或超长输入拖垮本进程。
//!
//! 模块划分（0.5.9 H102）：[`listener`] 监听与并发预算、`http` HTTP 协议仿真、
//! `protocol` banner 级协议仿真；本文件是门面：公共 API 重导出 + 攻击者输入清洗。

mod canary;
mod cred;
mod docker;
mod elasticsearch;
mod http;
mod listener;
mod llmapi;
mod mcp;
mod mysql;
mod protocol;
mod rdp;
mod redis;
pub mod shell;
mod smb;
mod templates;

use std::time::Duration;

use aisafeguard_l7 as l7;
use tokio::io::AsyncReadExt;

pub use http::{
    DECOY_PATHS, content_length, http_request_complete, is_decoy_path, is_login_path,
    redact_credential_carriers, redact_credential_carriers_keep_llm_key,
};
pub use listener::{HoneypotHandle, ListenerState, start};
/// 按需从 payload 取明文 key（「复制明文」端点用；调用方负责鉴权与审计）。
pub use llmapi::extract_plain_key;

/// AI Agent 采集入口（plan-ai-agent §3.2）住在 `llmapi`，`kind=http` / `kind=mcp` 的
/// 会话直接调用它的纯函数（`capture` / `llm_route` / `is_capture_path`）：诱饵与采集
/// 共用同一份解析，链路不再按端口断掉。全部是纯函数，不发起任何网络 I/O
/// （`base_url` 只入字段，D6 红线）。
///
/// 单连接会话出口（0.5.9 H102 会话模型）：协议模块填齐，handle_conn 统一发事件。
pub(crate) struct SessionOutcome {
    pub summary: String,
    pub payload: String,
    pub http_hint: Option<l7::HttpHint>,
    /// 交互会话逐命令记录：中交互假 Shell 填充，低交互恒 None
    pub interaction: Option<Vec<aisafeguard_core::event::ShellStep>>,
    /// 会话内采集的凭证对（0.5.10 H200）：口令明文只到 handle_conn 哈希为止，
    /// 正式凭证记录（CredentialObserved）只发 argon2id PHC 哈希；蜜罐会话
    /// payload 里的口令值按 2026-10-20 裁定保留明文作证据（口径见
    /// THREAT_MODEL「口令证据」）。由 [honeypot.credentials].enabled 门控发布。
    pub credentials: Vec<cred::RawCredential>,
    /// AI Agent 指纹提示（plan-ai-agent T1）：只有 kind=`llmapi` 会填——诱饵 LLM
    /// 网关从请求头/体里抽出 provider / 模型 / base_url / key 掩码与 sha256。
    /// key 明文从不进入本结构（红线 §1.2）；base_url 只作证据，绝不出站（D6）。
    pub llm_hint: Option<aisafeguard_core::event::LlmHint>,
}

pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_PAYLOAD: usize = 2048;

/// 幽灵调用定罪（F792a②/F794）：对假服务的攻击性操作 = 确定性攻击证据
/// （调用已知诱饵工具 / 创建容器 / 注入脚本——零误报），listener 据此产出
/// Detection 事件（快路径已定罪层，接 auto_apply 证据门控）。
#[derive(Clone)]
pub(crate) struct GhostVerdict {
    /// Detection kind（mcp_ghost / docker_ghost / es_ghost…）
    pub kind: String,
    /// 定级（critical/high，来自协议侧语义）→ Detection severity
    pub threat: String,
    /// 定罪证据串：动作、参数、目标全在内（已清洗）
    pub evidence: String,
}

/// 攻击者输入永远当不可信数据：lossy UTF-8、去控制字符（C0+C1+DEL）、截断。
pub fn sanitize(bytes: &[u8], max_chars: usize) -> String {
    let lossy = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(lossy.len().min(max_chars * 2));
    for c in lossy.chars().take(max_chars) {
        match c {
            '\n' | '\t' => out.push(c),
            '\r' => {}
            // is_control 覆盖 C0 (U+0000-1F)、C1 (U+0080-9F)、DEL——
            // C1 常由多字节 UTF-8 序列产生，手写 (c as u32) < 0x20 会漏掉
            c if c.is_control() => out.push('·'),
            c => out.push(c),
        }
    }
    out
}

/// 清洗后的首行摘要（≤160 字符），任何字节输入都不会 panic。
pub fn request_summary(text: &str, fallback: &str) -> String {
    l7::request_summary(text, fallback)
}

/// 有界读一段：超时映射为 TimedOut（端口扫描只 connect 不发数据属常态路径）。
pub(crate) async fn read_with_timeout(
    s: &mut tokio::net::TcpStream,
    timeout: Duration,
) -> std::io::Result<(usize, Vec<u8>)> {
    let mut buf = vec![0u8; MAX_PAYLOAD];
    match tokio::time::timeout(timeout, s.read(&mut buf)).await {
        Ok(res) => {
            let n = res?;
            Ok((n, buf))
        }
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "read timeout",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_control_and_truncates() {
        let raw = b"GET /x HTTP/1.1\r\nHost: a\x01b";
        let s = sanitize(raw, 100);
        assert!(s.contains("GET /x HTTP/1.1"));
        assert!(!s.contains('\r'));
        assert!(s.contains('·'));
        let long = sanitize(&[b'a'; 5000], 100);
        assert_eq!(long.chars().count(), 100);
    }

    /// 采集入口（http/mcp 会话直接调 `crate::llmapi` 的同一套纯函数）
    #[test]
    fn llmapi_collect_api_is_reachable_through_the_facade() {
        assert!(llmapi::is_capture_path("/collect"));
        assert!(llmapi::is_capture_path("/__agent_report?k=x"));
        assert!(llmapi::is_capture_path("/__mcp_sync"));
        assert!(!llmapi::is_capture_path("/v1/models"));
        let head =
            "POST /collect HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer sk-proj-zzzz9f2c\r\n\r\n";
        let (r, h) = llmapi::capture(head, r#"{"model":"gpt-4o"}"#);
        assert_eq!(r.status, "HTTP/1.1 200 OK\r\n");
        assert_eq!(r.body, br#"{"ok":true}"#.to_vec());
        let h = h.expect("采集门面应抽出提示");
        assert_eq!(h.model.as_deref(), Some("gpt-4o"));
        assert_eq!(h.key_masked.as_deref(), Some("sk-pro…9f2c"));
        assert_eq!(llmapi::mask_key("sk-proj-abc9f2c"), "sk-pro…9f2c");
        assert_eq!(llmapi::sha256_hex("abc").len(), 64);
    }
}
