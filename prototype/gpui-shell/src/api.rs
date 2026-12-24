//! 本机 AI-SafeGuard 服务 REST 客户端与全量页面快照。

use crate::fetch_dashboard_data;
use crate::model::*;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

pub struct ApiClient {
    base: String,
    token: String,
    client: reqwest::blocking::Client,
}

impl ApiClient {
    pub fn local() -> Result<Self, String> {
        let data_dir = std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("aisafeguard");
        let token = fs::read_to_string(data_dir.join("api-token"))
            .map_err(|e| format!("未找到本机服务 token（{}）：{e}", data_dir.display()))?
            .trim()
            .to_string();
        let port = crate::read_api_port(&data_dir.join("config.toml"));
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("HTTP 客户端构建失败：{e}"))?;
        Ok(Self {
            base: format!("http://127.0.0.1:{port}"),
            token,
            client,
        })
    }

    /// 极简百分号编码：仅保留 RFC 3986 unreserved 字符。
    pub fn enc(value: &str) -> String {
        let mut out = String::new();
        for byte in value.as_bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(*byte as char);
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
        out
    }

    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let url = format!("{}{}", self.base, path);
        let mut request = match method {
            "GET" => self.client.get(&url),
            "POST" => self.client.post(&url),
            "PUT" => self.client.put(&url),
            "DELETE" => self.client.delete(&url),
            other => return Err(format!("不支持的 HTTP 方法 {other}")),
        };
        request = request.bearer_auth(&self.token);
        if let Some(value) = body {
            let text = serde_json::to_string(value).map_err(|e| format!("请求序列化失败：{e}"))?;
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(text);
        }
        let response = request
            .send()
            .map_err(|e| format!("本机服务请求失败（{method} {path}）：{e}"))?;
        let status = response.status();
        let text = response
            .text()
            .map_err(|e| format!("读取响应失败（{method} {path}）：{e}"))?;
        if !status.is_success() {
            let detail = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                .unwrap_or_else(|| text.chars().take(300).collect());
            return Err(format!("HTTP {}：{detail}", status.as_u16()));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| format!("响应 JSON 解析失败：{e}"))
    }

    pub fn get_json(&self, path: &str) -> Result<Value, String> {
        self.request("GET", path, None)
    }

    pub fn post(&self, path: &str, body: Value) -> Result<Value, String> {
        self.request("POST", path, Some(&body))
    }

    pub fn delete(&self, path: &str) -> Result<Value, String> {
        self.request("DELETE", path, None)
    }

    pub fn listener_start(&self, name: &str) -> Result<(), String> {
        self.post(
            &format!("/api/honeypot/listeners/{}/start", Self::enc(name)),
            Value::Null,
        )
        .map(|_| ())
    }

    pub fn listener_stop(&self, name: &str) -> Result<(), String> {
        self.post(
            &format!("/api/honeypot/listeners/{}/stop", Self::enc(name)),
            Value::Null,
        )
        .map(|_| ())
    }

    pub fn mark_false_positive(
        &self,
        ip: &str,
        note: &str,
        local_port: Option<u16>,
    ) -> Result<Value, String> {
        let mut body = serde_json::json!({ "remote_ip": ip, "note": note });
        if let Some(port) = local_port {
            body["local_port"] = serde_json::json!(port);
        }
        self.post("/api/feedback", body)
    }
}

/// 全部页面共用的本机快照（一次刷新全部拉取）。
#[derive(Default)]
pub struct AllData {
    pub dashboard: DashboardData,
    pub events: Vec<EventRow>,
    pub rules: Vec<RuleRow>,
    pub proposals: Vec<ProposalRow>,
    pub feedback: Vec<FpRow>,
    pub exposure: ExposureData,
    pub fed: FedPanel,
    pub ai_agents: AiAgentsView,
    pub ai_runs: Vec<AiRunRow>,
    pub suggestions: Vec<SuggestionRow>,
    pub intel: Vec<IntelRow>,
    pub config: Option<Value>,
    pub errors: Vec<String>,
}

fn parse_get<T: DeserializeOwned + Default>(
    client: &ApiClient,
    errors: &mut Vec<String>,
    label: &str,
    path: &str,
) -> T {
    match client.get_json(path) {
        Ok(value) => match serde_json::from_value::<T>(value) {
            Ok(parsed) => parsed,
            Err(e) => {
                errors.push(format!("{label} 数据格式不兼容：{e}"));
                T::default()
            }
        },
        Err(e) => {
            errors.push(format!("{label}：{e}"));
            T::default()
        }
    }
}

/// 拉取全部页面的数据。仪表盘失败属于整体失败（服务不可达），
/// 其余端点失败只记入 `errors`，页面保留空态/旧数据。
pub fn fetch_all_data() -> Result<AllData, String> {
    let dashboard = fetch_dashboard_data()?;
    let client = ApiClient::local()?;
    let mut errors = Vec::new();
    let mut all = AllData {
        dashboard,
        ..Default::default()
    };
    all.events = parse_get::<Vec<EventRow>>(&client, &mut errors, "事件", "/api/events?limit=300");
    all.rules = parse_get::<Vec<RuleRow>>(&client, &mut errors, "规则", "/api/rules");
    all.proposals =
        parse_get::<Vec<ProposalRow>>(&client, &mut errors, "AI 建议", "/api/proposals?limit=100");
    all.feedback = parse_get::<Vec<FpRow>>(&client, &mut errors, "误报抑制", "/api/feedback");
    all.exposure = parse_get::<ExposureData>(&client, &mut errors, "主机暴露面", "/api/exposure");
    all.fed = parse_get::<FedPanel>(&client, &mut errors, "组织协同", "/api/fed/panel");
    all.ai_agents = parse_get::<AiAgentsView>(
        &client,
        &mut errors,
        "AI 攻击面",
        "/api/ai-agents?limit=200",
    );
    all.ai_runs = parse_get::<Vec<AiRunRow>>(&client, &mut errors, "AI 运行记录", "/api/ai/runs");
    all.suggestions =
        parse_get::<Vec<SuggestionRow>>(&client, &mut errors, "评审建议", "/api/suggestions");
    all.intel = parse_get::<Vec<IntelRow>>(&client, &mut errors, "情报订阅", "/api/intel");
    match client.get_json("/api/config") {
        Ok(value) => all.config = Some(value),
        Err(e) => errors.push(format!("配置：{e}")),
    }
    all.errors = errors;
    Ok(all)
}
