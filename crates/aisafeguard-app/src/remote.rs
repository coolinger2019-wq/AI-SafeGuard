//! 远程控制台：GUI（普通权限）→ 提权服务的 HTTP 客户端。
//!
//! 传输 = 127.0.0.1 + Bearer token（服务模式 token 发布在
//! `%PROGRAMDATA%\aisafeguard\api-token`，ProgramData 继承 ACL 使本机用户可读）。
//! 安全说明见 docs/ARCHITECTURE.md"服务化拆分"一节；0.3 演进为命名管道 + 调用方模拟。

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use aisafeguard_core::config::AppConfig;
use aisafeguard_firewall::BlockSpec;
use aisafeguard_store::{AiRunRow, EventRow, ProposalRow, RuleRow, StatsSummary};
use anyhow::{Context, anyhow};
use reqwest::blocking::Client;
use serde_json::json;

use crate::console::{Console, LiveEvent};
use crate::engine::StatusReport;

pub struct RemoteConsole {
    http: Client,
    base: String,
    token: String,
}

/// 服务数据目录（LocalSystem 可写、本机用户可读）。
pub fn service_data_dir() -> Option<PathBuf> {
    std::env::var_os("PROGRAMDATA")
        .map(PathBuf::from)
        .map(|d| d.join("aisafeguard"))
}

/// 探测本机是否有 AI-SafeGuard 服务在运行。
/// 条件：ProgramData 里存在服务发布的 token 文件，且用它能取到 /api/status。
pub fn probe_service() -> Option<RemoteConsole> {
    let data_dir = service_data_dir()?;
    let token = std::fs::read_to_string(data_dir.join("api-token"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    // 服务端口从服务侧配置读取，读不到用默认
    let port = std::fs::read_to_string(data_dir.join("config.toml"))
        .ok()
        .and_then(|raw| toml::from_str::<AppConfig>(&raw).ok())
        .map(|cfg| cfg.api.port)
        .unwrap_or(7420);
    let console = RemoteConsole::new(port, token);
    console.status().ok()?;
    Some(console)
}

impl RemoteConsole {
    pub fn new(port: u16, token: String) -> Self {
        Self::with_base(format!("http://127.0.0.1:{port}"), token)
    }

    /// F740：连接任意节点的远程控制台（配合 SSH 端口转发——API 只听节点本机回环，
    /// 跨机访问的正路是 `ssh -N -L 本机端口:127.0.0.1:7420 节点` 后连本机端口）。
    pub fn with_base(base: String, token: String) -> Self {
        Self {
            http: Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("HTTP client 构建失败"),
            base: base.trim_end_matches('/').to_string(),
            token,
        }
    }

    fn check(
        &self,
        resp: reqwest::blocking::Response,
    ) -> anyhow::Result<reqwest::blocking::Response> {
        let status = resp.status();
        if status.is_success() {
            Ok(resp)
        } else {
            let body = resp.json::<serde_json::Value>().unwrap_or_default();
            let msg = body["error"].as_str().unwrap_or("未知错误").to_string();
            Err(anyhow!("HTTP {status}: {msg}"))
        }
    }

    fn get(&self, path: &str) -> anyhow::Result<reqwest::blocking::Response> {
        let resp = self
            .http
            .get(format!("{}{}", self.base, path))
            .bearer_auth(&self.token)
            .send()
            .context("无法连接 AI-SafeGuard 服务")?;
        self.check(resp)
    }

    fn post(&self, path: &str) -> anyhow::Result<reqwest::blocking::Response> {
        let resp = self
            .http
            .post(format!("{}{}", self.base, path))
            .bearer_auth(&self.token)
            .send()
            .context("无法连接 AI-SafeGuard 服务")?;
        self.check(resp)
    }

    fn post_json<T: serde::Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> anyhow::Result<reqwest::blocking::Response> {
        let resp = self
            .http
            .post(format!("{}{}", self.base, path))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .context("无法连接 AI-SafeGuard 服务")?;
        self.check(resp)
    }
}

impl Console for RemoteConsole {
    fn config_paths(&self) -> (String, String) {
        let dir = service_data_dir()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| "ProgramData".into());
        (format!("{dir}\\config.toml"), dir)
    }

    fn config(&self) -> anyhow::Result<AppConfig> {
        Ok(self.get("/api/config")?.json()?)
    }

    fn status(&self) -> anyhow::Result<StatusReport> {
        Ok(self.get("/api/status")?.json()?)
    }

    fn list_events(&self, limit: u32, ip_filter: Option<&str>) -> anyhow::Result<Vec<EventRow>> {
        let mut path = format!("/api/events?limit={limit}");
        if let Some(ip) = ip_filter {
            path.push_str(&format!("&ip={ip}"));
        }
        Ok(self.get(&path)?.json()?)
    }

    fn list_rules(&self) -> anyhow::Result<Vec<crate::explain::RuleExplain>> {
        Ok(self.get("/api/rules")?.json()?)
    }

    fn list_proposals_page(
        &self,
        status: Option<&str>,
        before: Option<i64>,
        limit: u32,
    ) -> anyhow::Result<Vec<ProposalRow>> {
        let mut path = format!("/api/proposals?limit={limit}");
        if let Some(s) = status {
            path.push_str(&format!("&status={s}"));
        }
        if let Some(id) = before {
            path.push_str(&format!("&before={id}"));
        }
        Ok(self.get(&path)?.json()?)
    }

    fn list_ai_runs(&self, limit: u32) -> anyhow::Result<Vec<AiRunRow>> {
        Ok(self.get(&format!("/api/ai/runs?limit={limit}"))?.json()?)
    }

    fn list_llm_captures(
        &self,
        limit: u32,
        include_loopback: bool,
    ) -> anyhow::Result<Vec<crate::engine::LlmCaptureRow>> {
        // 失败**不要**在这里吞成空列表：旧服务没有 /api/ai-agents（404）或服务暂时
        // 不可达时必须把错误交给调用方——GUI 的 refresh_cache 会把它存进
        // `Cache.llm_captures_err` 并渲染「读取 AI 捕获失败…不代表没有探测」。
        // 吞掉就会把「读不到」显示成「没被探测」，正好是审查第 6 条那个坑。
        let lb = if include_loopback {
            "&include_loopback=1"
        } else {
            ""
        };
        Ok(self
            .get(&format!("/api/ai-agents?limit={limit}{lb}"))?
            .json::<crate::engine::AiAgentsView>()?
            .captures)
    }

    /// 走 `/api/ai-agents/{id}/key`：服务端只返回该条 key，且每次取用写审计。
    /// `available:false` → `Ok(None)`（明文未留存，不是错误）。
    fn llm_capture_plain_key(&self, id: i64) -> anyhow::Result<Option<String>> {
        #[derive(serde::Deserialize)]
        struct KeyResp {
            #[serde(default)]
            available: bool,
            #[serde(default)]
            api_key: Option<String>,
        }
        let r = self
            .get(&format!("/api/ai-agents/{id}/key"))?
            .json::<KeyResp>()?;
        Ok(if r.available { r.api_key } else { None })
    }

    fn stats_24h(&self) -> anyhow::Result<StatsSummary> {
        Ok(self.get("/api/stats")?.json()?)
    }

    fn clear_xdp_map(&self) -> anyhow::Result<()> {
        self.post("/api/xdp/clear")?;
        Ok(())
    }

    fn scan_exposure(&self) -> anyhow::Result<Vec<aisafeguard_detect::exposure::Entry>> {
        let snap: crate::engine::ExposureSnapshot = self.post("/api/exposure/scan")?.json()?;
        Ok(snap.entries)
    }

    fn latest_exposure(&self) -> anyhow::Result<Option<crate::engine::ExposureSnapshot>> {
        // 无快照时 API 返回 {"ts": null, "entries": []}
        let v: serde_json::Value = self.get("/api/exposure")?.json()?;
        if v["ts"].is_null() {
            return Ok(None);
        }
        let snap: crate::engine::ExposureSnapshot =
            serde_json::from_value(v).map_err(|e| anyhow!("解析暴露面快照失败: {e}"))?;
        Ok(Some(snap))
    }

    fn add_block(&self, spec: &BlockSpec, origin: &str) -> anyhow::Result<RuleRow> {
        // origin 由服务侧固定为 manual/API；远程控制台只发规则内容
        let _ = origin;
        Ok(self
            .post_json(
                "/api/rules",
                &json!({
                    "direction": spec.direction.as_str(),
                    "protocol": spec.protocol.as_str(),
                    "remote_ip": spec.remote_ip.map(|i| i.to_string()),
                    "local_port": spec.local_port,
                    "note": spec.note,
                }),
            )?
            .json()?)
    }

    fn remove_rule(&self, id: i64) -> anyhow::Result<()> {
        self.check(
            self.http
                .delete(format!("{}/api/rules/{id}", self.base))
                .bearer_auth(&self.token)
                .send()
                .context("无法连接 AI-SafeGuard 服务")?,
        )?;
        Ok(())
    }

    fn apply_proposal(&self, id: i64) -> anyhow::Result<Option<RuleRow>> {
        Ok(self.post(&format!("/api/proposals/{id}/apply"))?.json()?)
    }

    fn confirm_campaign(&self, id: i64) -> anyhow::Result<()> {
        self.post(&format!("/api/proposals/{id}/confirm"))?;
        Ok(())
    }

    fn refresh_intel(&self) -> anyhow::Result<()> {
        self.post("/api/intel/refresh")?;
        Ok(())
    }

    fn fed_panel(&self) -> anyhow::Result<crate::engine::FedPanel> {
        Ok(self.get("/api/fed/panel")?.json()?)
    }

    fn revoke_member(&self, node: &str, reason: &str) -> anyhow::Result<String> {
        let v: serde_json::Value = self
            .post_json(
                &format!("/api/fed/members/{node}/revoke"),
                &serde_json::json!({ "reason": reason }),
            )?
            .json()?;
        Ok(v["message"].as_str().unwrap_or("完成").to_string())
    }

    fn join_request_create(&self, node: &str) -> anyhow::Result<(String, String)> {
        let v: serde_json::Value = self
            .post_json(
                "/api/fed/join/request",
                &serde_json::json!({ "node": node }),
            )?
            .json()?;
        Ok((
            v["request_json"].as_str().unwrap_or_default().to_string(),
            v["fingerprint"].as_str().unwrap_or_default().to_string(),
        ))
    }

    fn join_approval_process(
        &self,
        request_json: &str,
        coord_addr: &str,
    ) -> anyhow::Result<(String, String)> {
        let v: serde_json::Value = self
            .post_json(
                "/api/fed/join/approve",
                &serde_json::json!({ "request_json": request_json, "coord_addr": coord_addr }),
            )?
            .json()?;
        Ok((
            v["approval_json"].as_str().unwrap_or_default().to_string(),
            v["node"].as_str().unwrap_or_default().to_string(),
        ))
    }

    fn join_import(&self, approval_json: &str, coord_addr: &str) -> anyhow::Result<String> {
        let v: serde_json::Value = self
            .post_json(
                "/api/fed/join/import",
                &serde_json::json!({ "approval_json": approval_json, "coord_addr": coord_addr }),
            )?
            .json()?;
        Ok(v["message"].as_str().unwrap_or("完成").to_string())
    }

    fn quarantine_member(
        &self,
        node: &str,
        lift: bool,
        lift_fp: &str,
        reason: &str,
    ) -> anyhow::Result<String> {
        let (path, body) = if lift {
            (
                format!("/api/fed/members/{node}/lift"),
                serde_json::json!({ "fp": lift_fp }),
            )
        } else {
            (
                format!("/api/fed/members/{node}/quarantine"),
                serde_json::json!({ "reason": reason }),
            )
        };
        let v: serde_json::Value = self.post_json(&path, &body)?.json()?;
        Ok(v["message"].as_str().unwrap_or("完成").to_string())
    }

    fn toggle_listener(&self, name: &str, run: bool) -> anyhow::Result<()> {
        let action = if run { "start" } else { "stop" };
        self.post(&format!("/api/honeypot/listeners/{name}/{action}"))?;
        Ok(())
    }

    fn dismiss_proposal_with_flag(
        &self,
        id: i64,
        reason: &str,
        false_positive: bool,
    ) -> anyhow::Result<(bool, usize, usize)> {
        let v: serde_json::Value = self
            .post_json(
                &format!("/api/proposals/{id}/dismiss"),
                &serde_json::json!({ "reason": reason, "false_positive": false_positive }),
            )?
            .json()?;
        // changed 是驳回是否生效的唯一判据：缺失即协议错误，不能当成 false
        let changed = v
            .get("changed")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| anyhow!("响应缺少 changed 字段（协议错误）"))?;
        Ok((
            changed,
            v["removed_rules"].as_u64().unwrap_or(0) as usize,
            v["dismissed_proposals"].as_u64().unwrap_or(0) as usize,
        ))
    }

    fn promote_rule(&self, id: i64) -> anyhow::Result<RuleRow> {
        Ok(self.post(&format!("/api/rules/{id}/promote"))?.json()?)
    }

    fn list_feedback(&self) -> anyhow::Result<Vec<aisafeguard_store::FpRow>> {
        let resp = self
            .http
            .get(format!("{}{}", self.base, "/api/feedback"))
            .bearer_auth(&self.token)
            .send()
            .context("无法连接 AI-SafeGuard 服务")?;
        self.check(resp)?.json().context("响应解析失败")
    }

    fn clear_false_positive(&self, ip: &str) -> anyhow::Result<usize> {
        let path = format!("/api/feedback/{ip}");
        let body: serde_json::Value = self
            .check(
                self.http
                    .delete(format!("{}{path}", self.base))
                    .bearer_auth(&self.token)
                    .send()
                    .context("无法连接 AI-SafeGuard 服务")?,
            )?
            .json()
            .context("响应解析失败")?;
        Ok(body["removed"].as_u64().unwrap_or(0) as usize)
    }

    fn mark_false_positive(
        &self,
        ip: &str,
        note: &str,
        _local_port: Option<u16>,
    ) -> anyhow::Result<(i64, usize)> {
        let v: serde_json::Value = self
            .post_json(
                "/api/feedback",
                &serde_json::json!({ "remote_ip": ip, "note": note }),
            )?
            .json()?;
        Ok((
            v["dismissed_proposals"].as_i64().unwrap_or(0),
            v["removed_rules"].as_i64().unwrap_or(0) as usize,
        ))
    }

    fn trigger_analysis(&self) -> bool {
        self.post("/api/ai/analyze").is_ok()
    }

    fn list_suggestions(
        &self,
        limit: u32,
    ) -> anyhow::Result<Vec<aisafeguard_store::SuggestionRow>> {
        Ok(self
            .get(&format!("/api/suggestions?limit={limit}"))?
            .json()?)
    }

    fn decide_suggestion(&self, id: i64, status: &str, note: &str) -> anyhow::Result<()> {
        self.post_json(
            &format!("/api/suggestions/{id}/status"),
            &serde_json::json!({ "status": status, "note": note }),
        )?;
        Ok(())
    }

    fn edit_suggestion(
        &self,
        id: i64,
        title: &str,
        priority: &str,
        evidence: &str,
        action: &str,
    ) -> anyhow::Result<()> {
        self.post_json(
            &format!("/api/suggestions/{id}/edit"),
            &serde_json::json!({ "title": title, "priority": priority, "evidence": evidence, "action": action }),
        )?;
        Ok(())
    }

    fn trigger_review(&self) -> bool {
        self.post("/api/review/run").is_ok()
    }

    fn save_config(&self, cfg: AppConfig) -> anyhow::Result<()> {
        self.post_json("/api/config", &cfg)?;
        Ok(())
    }

    fn ai_key_present(&self) -> anyhow::Result<bool> {
        let v: serde_json::Value = self.get("/api/ai/key")?.json()?;
        Ok(v["present"].as_bool().unwrap_or(false))
    }

    fn set_ai_key(&self, value: &str) -> anyhow::Result<()> {
        self.post_json("/api/ai/key", &json!({ "key": value }))?;
        Ok(())
    }

    fn delete_ai_key(&self) -> anyhow::Result<()> {
        self.check(
            self.http
                .delete(format!("{}/api/ai/key", self.base))
                .bearer_auth(&self.token)
                .send()
                .context("无法连接 AI-SafeGuard 服务")?,
        )?;
        Ok(())
    }

    fn live_events(&self) -> mpsc::Receiver<LiveEvent> {
        let (tx, rx) = mpsc::channel();
        let console = RemoteConsole::new(
            self.base
                .rsplit(':')
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or(7420),
            self.token.clone(),
        );
        std::thread::spawn(move || {
            let mut last_id: i64 = 0;
            loop {
                // 按 id 升序转发差量；首次只对齐水位不回灌历史
                if let Ok(rows) = console.list_events(200, None) {
                    let mut new_rows: Vec<EventRow> =
                        rows.into_iter().filter(|e| e.id > last_id).collect();
                    new_rows.sort_by_key(|e| e.id);
                    if let Some(max_id) = new_rows.last().map(|e| e.id) {
                        if last_id == 0 {
                            // 首轮只对齐水位
                            last_id = max_id;
                        } else {
                            for e in new_rows {
                                last_id = last_id.max(e.id);
                                if tx
                                    .send(LiveEvent {
                                        kind: e.kind,
                                        ts: e.ts,
                                        summary: e.summary,
                                    })
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        rx
    }
}
