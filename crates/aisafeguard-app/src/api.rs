//! 本地 REST API：仅绑定 127.0.0.1 + Bearer token。
//! 0.1 供脚本/外部工具使用，0.2 的远程控制台与 GUI/服务分离也走这套接口。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header, header::AUTHORIZATION};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use aisafeguard_core::net::bind_tcp_listener_retried;

use crate::engine::EngineHandle;
use aisafeguard_firewall::{BlockSpec, Direction, Protocol};

#[derive(Clone)]
struct AppState {
    engine: Arc<EngineHandle>,
}

pub async fn serve(engine: Arc<EngineHandle>) {
    let port = engine.config().api.port;
    let app = build_app(engine);

    // 统一走 core::net 绑定面：Unix 下 SO_REUSEADDR + AddrInUse 分段长窗重试
    // （重启太快时 API 旧连接同样会触 TIME_WAIT/孤儿态竞态）；错误信息保持原语义
    match bind_tcp_listener_retried(SocketAddr::from(([127, 0, 0, 1], port)), None, "管理 API")
        .await
    {
        Ok(listener) => {
            tracing::info!("API 已监听 127.0.0.1:{port}");
            if let Err(e) = axum::serve(listener, app).await {
                tracing::error!("API 服务退出: {e}");
            }
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                tracing::error!(
                    "API 绑定 127.0.0.1:{port} 失败：端口已被占用——很可能另一个 AI-SafeGuard 实例正在运行（单机只应运行一个实例）"
                );
            } else {
                tracing::error!("API 绑定 127.0.0.1:{port} 失败: {e}");
            }
        }
    }
}

/// 组装路由（`serve` 与集成测试共用）。测试必须真走这张路由表：鉴权中间件、
/// `Query` 提取、clamp 都在这一层，只调 handler 证明不了它们。
fn build_app(engine: Arc<EngineHandle>) -> Router {
    let state = AppState { engine };
    // /api/* 走 Bearer 认证；静态控制台壳（F760）不设 token——页面本身无任何数据，
    // 登录在页面内完成，数据请求全部带 Bearer。仍只听回环，跨机只能走 SSH 隧道。
    let api = Router::new()
        .route("/api/status", get(status))
        .route("/api/metrics", get(metrics))
        .route("/api/events", get(events))
        .route("/api/rules", get(list_rules).post(add_rule))
        .route("/api/rules/{id}", delete(remove_rule))
        .route("/api/rules/{id}/promote", post(promote_rule))
        .route("/api/proposals", get(list_proposals))
        .route("/api/proposals/review-sample", get(proposals_review_sample))
        .route("/api/proposals/{id}/apply", post(apply_proposal))
        .route("/api/proposals/{id}/confirm", post(confirm_campaign))
        .route(
            "/api/honeypot/listeners/{name}/start",
            post(honeypot_listener_start),
        )
        .route(
            "/api/honeypot/listeners/{name}/stop",
            post(honeypot_listener_stop),
        )
        .route("/api/proposals/{id}/dismiss", post(dismiss_proposal))
        .route(
            "/api/feedback",
            get(list_feedback).post(mark_false_positive),
        )
        .route("/api/feedback/{value}", delete(clear_feedback))
        .route("/api/stats", get(stats))
        .route("/api/exposure", get(get_exposure))
        .route("/api/exposure/scan", post(scan_exposure))
        .route("/api/xdp/clear", post(xdp_clear))
        .route("/api/fed/panel", get(fed_panel))
        .route(
            "/api/fed/members/{node}/quarantine",
            post(fed_member_quarantine),
        )
        .route("/api/fed/members/{node}/revoke", post(fed_member_revoke))
        .route("/api/fed/join/request", post(fed_join_request))
        .route("/api/fed/join/approve", post(fed_join_approve))
        .route("/api/fed/join/import", post(fed_join_import))
        .route("/api/fed/members/{node}/lift", post(fed_member_lift))
        .route("/api/intel", get(get_intel))
        .route("/api/intel/refresh", post(refresh_intel))
        .route("/api/config", get(get_config).post(put_config))
        .route("/api/config/raw", get(get_config_raw).put(put_config_raw))
        .route("/api/service/restart", post(service_restart))
        .route(
            "/api/ai/key",
            get(ai_key_present).post(ai_key_set).delete(ai_key_delete),
        )
        .route("/api/ai/runs", get(ai_runs))
        .route("/api/ai-agents", get(ai_agents))
        .route("/api/ai-agents/{id}/key", get(ai_agent_key))
        .route("/api/ai/analyze", post(ai_analyze))
        .route("/api/ai/test", post(ai_test))
        .route("/api/suggestions", get(list_suggestions_api))
        .route("/api/suggestions/{id}/status", post(decide_suggestion))
        .route("/api/suggestions/{id}/edit", post(edit_suggestion_api))
        .route("/api/review/run", post(run_review_api))
        .layer(middleware::from_fn_with_state(state.clone(), auth));
    Router::new()
        .route("/", get(web_console))
        .merge(api)
        .with_state(state)
}

async fn auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    // 审计 run-1 F1：常量时间比较——Rust str 相等是 memcmp 早退，回环上任何
    // 本地进程都可无凭证打 /api/*；244 位 token 的时序侧信道大概率不可利用，
    // 但常量时间比较把这一类风险整体关死
    let ok = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            ct_eq(
                v.as_bytes(),
                format!("Bearer {}", state.engine.token).as_bytes(),
            )
        });
    if ok {
        next.run(req).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

/// 常量时间字节比较（无逐字节早退；长度不等仍早退——长度本身不是秘密）
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(test)]
mod auth_tests {
    use super::ct_eq;

    #[test]
    fn ct_eq_matches_and_rejects() {
        assert!(ct_eq(b"Bearer tok", b"Bearer tok"));
        assert!(!ct_eq(b"Bearer tok", b"Bearer toj"), "差一位必须拒");
        assert!(!ct_eq(b"Bearer tok", b"Bearer"), "长度差必须拒");
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }
}

#[cfg(test)]
mod metrics_tests {
    use super::render_metrics;
    use crate::engine::MetricsSnapshot;

    /// P1-6：metrics 文本格式——关键指标行齐全、数值为非负整数、逐监听器带 label。
    #[test]
    fn metrics_text_has_key_lines_and_non_negative_numbers() {
        let snap = MetricsSnapshot {
            events_total: 42,
            detections_total: 7,
            honeypot_hit_total: 30,
            credential_observed_total: 5,
            auto_block_total: 3,
            proposals_pending: 2,
            proposals_pending_high_critical: 1,
            suggestions_pending: 1,
            ai_rules_live_24h: 30,
            ai_applied_24h: 41,
            bus_lag_total: 4,
            uptime_secs: 3600,
            version: "test".into(),
            listener_up_total: 1,
            listeners: vec![("rdp".into(), true), ("ssh".into(), false)],
            db_size_bytes: 2048,
            data_dir_used_bytes: 42_000,
            data_dir_total_bytes: 100_000,
            data_dir_used_percent: 42,
            fp_marks_7d: 3,
            listener_stats: vec![
                ("rdp".into(), 12, 3, 2),
                ("ssh".into(), 0, 0, 0),
                ("other".into(), 1, 0, 4),
            ],
            xdp_attached: false,
        };
        let text = render_metrics(&snap);
        let want = [
            "events_total 42",
            "detections_total 7",
            "honeypot_hit_total 30",
            "credential_observed_total 5",
            "auto_block_total 3",
            "proposals_pending 2",
            "proposals_pending_high_critical 1",
            "suggestions_pending 1",
            "ai_rules_live_24h 30",
            "ai_applied_24h 41",
            "bus_lag_total 4",
            "uptime_secs 3600",
            "db_size_bytes 2048",
            "data_dir_used_bytes 42000",
            "data_dir_total_bytes 100000",
            "data_dir_used_percent 42",
            "fp_marks_7d 3",
            "xdp_attached 0",
            "listener_up_total 1",
            "listener_up{name=\"rdp\"} 1",
            "listener_up{name=\"ssh\"} 0",
            "listener_hits_7d{name=\"rdp\"} 12",
            "listener_credentials_7d{name=\"rdp\"} 3",
            "listener_blocks_7d{name=\"rdp\"} 2",
            "listener_hits_7d{name=\"ssh\"} 0",
            "listener_credentials_7d{name=\"ssh\"} 0",
            "listener_blocks_7d{name=\"ssh\"} 0",
            "listener_hits_7d{name=\"other\"} 1",
            "listener_credentials_7d{name=\"other\"} 0",
            "listener_blocks_7d{name=\"other\"} 4",
        ];
        for w in want {
            assert!(
                text.lines().any(|l| l == w),
                "缺少指标行 {w}\n实际输出:\n{text}"
            );
        }
        assert!(text.contains("# version test"), "版本走注释行:\n{text}");
        // 每条指标行都是 `name 非负整数`（负数/nan/缺值都无法通过 u64 解析）
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let value = line.rsplit(' ').next().unwrap_or_default();
            value
                .parse::<u64>()
                .unwrap_or_else(|_| panic!("指标行数值必须是非负整数: {line}"));
        }
    }

    /// T2 空快照：新指标行必须在且为 0；无 listener 数据时不出逐 listener 行
    /// （脚本按行取值不因缺行中断）。
    #[test]
    fn metrics_empty_snapshot_has_zero_key_lines() {
        let text = render_metrics(&MetricsSnapshot::default());
        assert!(
            text.lines().any(|l| l == "fp_marks_7d 0"),
            "缺少 fp_marks_7d 0:\n{text}"
        );
        assert!(
            text.lines()
                .any(|l| l == "proposals_pending_high_critical 0"),
            "缺少 proposals_pending_high_critical 0:\n{text}"
        );
        assert!(
            text.lines().any(|l| l == "ai_rules_live_24h 0"),
            "缺少 ai_rules_live_24h 0:\n{text}"
        );
        assert!(
            text.lines().any(|l| l == "ai_applied_24h 0"),
            "缺少 ai_applied_24h 0:\n{text}"
        );
        assert!(
            !text.contains("listener_hits_7d"),
            "无 listener 数据不应有逐 listener 行:\n{text}"
        );
    }

    /// P2 label 转义：引号/反斜杠/换行不得截断或劈开指标行；既有
    /// listener_up 与新增三行同一转义口径。
    #[test]
    fn metrics_escapes_label_values() {
        let weird = "a\"b\\c\nd";
        let snap = MetricsSnapshot {
            listeners: vec![(weird.into(), true)],
            listener_stats: vec![(weird.into(), 1, 2, 3)],
            ..Default::default()
        };
        let text = render_metrics(&snap);
        let want = [
            "listener_up{name=\"a\\\"b\\\\c\\nd\"} 1",
            "listener_hits_7d{name=\"a\\\"b\\\\c\\nd\"} 1",
            "listener_credentials_7d{name=\"a\\\"b\\\\c\\nd\"} 2",
            "listener_blocks_7d{name=\"a\\\"b\\\\c\\nd\"} 3",
        ];
        for w in want {
            assert!(
                text.lines().any(|l| l == w),
                "缺少转义行 {w}\n实际输出:\n{text}"
            );
        }
        assert!(
            !text.lines().any(|l| l.starts_with("nd\"}")),
            "换行未转义，指标行被劈开:\n{text}"
        );
    }
}

#[cfg(test)]
mod dismiss_body_tests {
    use super::parse_dismiss_body;

    /// T3：原因 trim 后必填（400 语义），false_positive 缺省 false。
    #[test]
    fn dismiss_body_requires_reason_and_defaults_fp_false() {
        let ok =
            parse_dismiss_body(r#"{"reason":"内部扫描器误报"}"#.as_bytes()).expect("合法请求体");
        assert_eq!(ok.reason, "内部扫描器误报");
        assert!(!ok.false_positive, "false_positive 缺省 false");

        let fp = parse_dismiss_body(r#"{"reason":"x","false_positive":true}"#.as_bytes())
            .expect("合法请求体");
        assert!(fp.false_positive);

        for bad in [
            r#"{}"#.as_bytes(),
            r#"{"reason":""}"#.as_bytes(),
            r#"{"reason":"   "}"#.as_bytes(),
            r#"{"reason":null}"#.as_bytes(),
            b"not json".as_slice(),
            b"".as_slice(),
        ] {
            assert!(
                parse_dismiss_body(bad).is_err(),
                "必须拒绝非法/空原因请求体: {}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}

#[cfg(test)]
mod proposals_query_tests {
    use super::{ProposalsPage, ProposalsQuery, parse_proposals_query};

    fn raw(status: Option<&str>, limit: Option<&str>, before: Option<&str>) -> ProposalsQuery {
        ProposalsQuery {
            status: status.map(str::to_string),
            limit: limit.map(str::to_string),
            before: before.map(str::to_string),
        }
    }

    /// T2c：无参调用形状不变——全部状态、100 条、第一页；空串按缺省处理。
    #[test]
    fn defaults_are_all_status_limit_100_first_page() {
        let want = ProposalsPage {
            status: None,
            limit: 100,
            before: None,
        };
        assert_eq!(parse_proposals_query(raw(None, None, None)).unwrap(), want);
        assert_eq!(
            parse_proposals_query(raw(Some(""), Some(""), Some(""))).unwrap(),
            want
        );
    }

    #[test]
    fn accepts_known_status_limit_and_before() {
        assert_eq!(
            parse_proposals_query(raw(Some("pending"), Some("50"), Some("42"))).unwrap(),
            ProposalsPage {
                status: Some("pending".into()),
                limit: 50,
                before: Some(42),
            }
        );
        for s in ["pending", "applied", "dismissed", "applying"] {
            assert_eq!(
                parse_proposals_query(raw(Some(s), None, None))
                    .unwrap()
                    .status
                    .as_deref(),
                Some(s),
                "真实状态（含瞬态 applying）必须可查询"
            );
        }
        assert_eq!(
            parse_proposals_query(raw(None, None, Some("1")))
                .unwrap()
                .before,
            Some(1)
        );
    }

    /// 非法 status = 400 中文错误（指明字段与原值）。
    #[test]
    fn rejects_unknown_status() {
        for bad in ["PENDING", "all", "done", " pending"] {
            let err = parse_proposals_query(raw(Some(bad), None, None))
                .expect_err("非法 status 必须拒绝");
            assert!(err.contains("status"), "错误需指出字段: {err}");
            assert!(err.contains(bad), "错误需带原值: {err}");
        }
    }

    /// limit 超出范围 clamp 到 1..=500，而不是报错。
    #[test]
    fn clamps_limit_to_1_500() {
        for (given, want) in [
            ("0", 1),
            ("1", 1),
            ("100", 100),
            ("500", 500),
            ("501", 500),
            ("999999", 500),
        ] {
            assert_eq!(
                parse_proposals_query(raw(None, Some(given), None))
                    .unwrap()
                    .limit,
                want,
                "limit={given} 应 clamp 到 {want}"
            );
        }
    }

    /// limit 非数字 / before 非数字或非正数 = 400 中文错误。
    #[test]
    fn rejects_bad_limit_and_before() {
        for bad in ["abc", "-1", "1.5"] {
            let err = parse_proposals_query(raw(None, Some(bad), None))
                .expect_err("非数字 limit 必须拒绝");
            assert!(err.contains("limit"), "错误需指出字段: {err}");
        }
        for bad in ["abc", "1.5"] {
            let err = parse_proposals_query(raw(None, None, Some(bad)))
                .expect_err("非数字 before 必须拒绝");
            assert!(err.contains("before"), "错误需指出字段: {err}");
        }
        for bad in ["0", "-7"] {
            let err = parse_proposals_query(raw(None, None, Some(bad)))
                .expect_err("非正数 before 必须拒绝");
            assert!(err.contains("before"), "错误需指出字段: {err}");
        }
    }
}

fn err_resp(e: aisafeguard_core::error::Error) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": e.to_string() })),
    )
        .into_response()
}

async fn status(State(s): State<AppState>) -> Json<crate::engine::StatusReport> {
    Json(s.engine.status())
}

/// GET /api/metrics（P1-6 可观测）：Prometheus 风格指标，text/plain 每行
/// `name value`、# 注释行。刻意不引 prometheus 依赖——deploy.sh 健康检查与
/// 外部脚本按行解析足够。0.8.3 事故形态是「防护静默下线无人知」，本端点让
/// 防护活性（hits/detections/auto_block/监听器）成为可轮询的数字。
/// 与 /api/* 同一 Bearer 认证口径（注册在受保护路由组内，只听回环）。
async fn metrics(State(s): State<AppState>) -> Response {
    let snap = s.engine.metrics_snapshot();
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        render_metrics(&snap),
    )
        .into_response()
}

/// Prometheus 文本格式的 label 值转义（反斜杠、双引号、换行）。
/// 监听器名来自配置（手写/API 写入），不转义会让指标行被引号截断或换行劈成
/// 两行，脚本解析直接错位。
fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

/// 指标文本渲染（纯函数，单测直接断言行与数值）。
fn render_metrics(m: &crate::engine::MetricsSnapshot) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("# AI-SafeGuard metrics\n");
    // version 是字符串，走注释行（数值行只放数字，保持脚本解析简单）
    out.push_str("# version ");
    out.push_str(&m.version);
    out.push('\n');
    for (name, value) in [
        ("events_total", m.events_total),
        ("detections_total", m.detections_total),
        ("honeypot_hit_total", m.honeypot_hit_total),
        ("credential_observed_total", m.credential_observed_total),
        ("auto_block_total", m.auto_block_total),
        ("proposals_pending", m.proposals_pending),
        (
            "proposals_pending_high_critical",
            m.proposals_pending_high_critical,
        ),
        ("suggestions_pending", m.suggestions_pending),
        // T5c AI 规则口径：live = 滚动 24h 内创建且尚未删除的 origin=ai 规则数
        // （auto_apply 的 cap 占用；TTL 到期删行或滑出窗口都会释放额度，不是
        // 每日应用次数）；applied = 24h 实际应用次数（含组织建议应用/
        // credential_spray 战役确认，不能唯一归因日限/TTL 轮换）。
        ("ai_rules_live_24h", m.ai_rules_live_24h),
        ("ai_applied_24h", m.ai_applied_24h),
    ] {
        out.push_str(&format!("{name} {value}\n"));
    }
    out.push_str(&format!("bus_lag_total {}\n", m.bus_lag_total));
    out.push_str(&format!("uptime_secs {}\n", m.uptime_secs));
    out.push_str(&format!("db_size_bytes {}\n", m.db_size_bytes));
    // T2 数据目录水位：used/total 字节 + 整数百分比（找不到分区时全 0）
    out.push_str(&format!("data_dir_used_bytes {}\n", m.data_dir_used_bytes));
    out.push_str(&format!(
        "data_dir_total_bytes {}\n",
        m.data_dir_total_bytes
    ));
    out.push_str(&format!(
        "data_dir_used_percent {}\n",
        m.data_dir_used_percent
    ));
    // T2 listener 7d 产出：误报标记 + 每监听器命中/凭据/新增封禁
    out.push_str(&format!("fp_marks_7d {}\n", m.fp_marks_7d));
    out.push_str(&format!("xdp_attached {}\n", u64::from(m.xdp_attached)));
    out.push_str(&format!("listener_up_total {}\n", m.listener_up_total));
    for (name, up) in &m.listeners {
        out.push_str(&format!(
            "listener_up{{name=\"{}\"}} {}\n",
            escape_label(name),
            u64::from(*up)
        ));
    }
    for (name, hits, credentials, blocks) in &m.listener_stats {
        let name = escape_label(name);
        out.push_str(&format!("listener_hits_7d{{name=\"{name}\"}} {hits}\n"));
        out.push_str(&format!(
            "listener_credentials_7d{{name=\"{name}\"}} {credentials}\n"
        ));
        out.push_str(&format!("listener_blocks_7d{{name=\"{name}\"}} {blocks}\n"));
    }
    out
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<u32>,
    ip: Option<String>,
}

async fn events(State(s): State<AppState>, Query(q): Query<EventsQuery>) -> Response {
    let limit = q.limit.unwrap_or(100).min(1000);
    match s.engine.list_events(limit, q.ip.as_deref()) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

/// 一键清空 XDP map（0.5.1 G3）：封禁镜像与内核流表全清，nftables 兜底不受影响
async fn xdp_clear(State(s): State<AppState>) -> Response {
    match s.engine.xdp_clear_map() {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn list_rules(State(s): State<AppState>) -> Response {
    match s.engine.list_rules_explain() {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct AddRuleBody {
    direction: String,
    protocol: Option<String>,
    remote_ip: Option<String>,
    local_port: Option<u16>,
    note: Option<String>,
    /// 可选标签（0.4.0 B1）：来源/用途分组
    tag: Option<String>,
}

async fn add_rule(State(s): State<AppState>, Json(body): Json<AddRuleBody>) -> Response {
    let direction = match body.direction.as_str() {
        "in" => Direction::In,
        "out" => Direction::Out,
        other => {
            return err_resp(aisafeguard_core::error::Error::Firewall(format!(
                "direction 必须是 in/out，得到 {other}"
            )));
        }
    };
    let protocol = match body.protocol.as_deref().unwrap_or("any") {
        "any" => Protocol::Any,
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        other => {
            return err_resp(aisafeguard_core::error::Error::Firewall(format!(
                "protocol 必须是 any/tcp/udp，得到 {other}"
            )));
        }
    };
    let remote_ip = match body.remote_ip.as_deref() {
        None | Some("") => None,
        Some(ip) => match ip.trim().parse::<IpAddr>() {
            Ok(v) => Some(v),
            Err(e) => {
                return err_resp(aisafeguard_core::error::Error::Firewall(format!(
                    "remote_ip 非法: {e}"
                )));
            }
        },
    };
    let spec = BlockSpec {
        direction,
        protocol,
        remote_ip,
        local_port: body.local_port,
        note: body.note.unwrap_or_else(|| "API 手动添加".into()),
        tag: body.tag.clone().unwrap_or_default(),
    };
    match s.engine.add_block(&spec, "manual") {
        Ok(row) => Json(row).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn remove_rule(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.engine.remove_rule(id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

/// `GET /api/proposals` 查询参数（T2c）：字段全按字符串收下再统一校验，
/// 不走 Option<u32> 反序列化——axum 的默认拒绝是英文 400，而非法值要回中文。
/// 已知边界：重复查询参数（如 `?status=a&status=b`）由 axum/serde_urlencoded
/// 的默认 rejection 返回英文 400，不在本函数校验范围内。
#[derive(Deserialize, Default)]
struct ProposalsQuery {
    status: Option<String>,
    limit: Option<String>,
    before: Option<String>,
}

/// 校验后的提案分页参数。
#[derive(Debug, PartialEq)]
struct ProposalsPage {
    status: Option<String>,
    limit: u32,
    before: Option<i64>,
}

/// 解析提案列表查询参数（纯函数，单测覆盖默认值/clamp/非法值）：
/// status 缺省或空 = 全部，接受 pending/applied/dismissed/applying
/// （applying 是应用中的真实瞬态，查询语义正常）；
/// limit 缺省 100，clamp 到 1..=500；before 缺省 None，必须是正整数 id。
fn parse_proposals_query(q: ProposalsQuery) -> std::result::Result<ProposalsPage, String> {
    let status = match q.status.as_deref() {
        None | Some("") => None,
        Some(s @ ("pending" | "applied" | "dismissed" | "applying")) => Some(s.to_string()),
        Some(other) => {
            return Err(format!(
                "status 必须是 pending/applied/dismissed/applying（缺省为全部），得到 {other}"
            ));
        }
    };
    let limit = match q.limit.as_deref() {
        None | Some("") => 100,
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| format!("limit 必须是整数，得到 {s}"))?,
    };
    let limit = limit.clamp(1, 500);
    let before = match q.before.as_deref() {
        None | Some("") => None,
        Some(s) => {
            let id: i64 = s
                .parse()
                .map_err(|_| format!("before 必须是正整数 id，得到 {s}"))?;
            if id <= 0 {
                return Err(format!("before 必须是正整数 id，得到 {s}"));
            }
            Some(id)
        }
    };
    Ok(ProposalsPage {
        status,
        limit,
        before,
    })
}

async fn list_proposals(State(s): State<AppState>, Query(q): Query<ProposalsQuery>) -> Response {
    let page = match parse_proposals_query(q) {
        Ok(page) => page,
        Err(msg) => return err_resp(aisafeguard_core::error::Error::Config(msg)),
    };
    match s
        .engine
        .list_proposals_page(page.status.as_deref(), page.before, page.limit)
    {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

/// F804 每日抽样复核：近 24h 已应用提案随机抽 5 条（评审桥/控制台复核入口；
/// 人工标记误报走既有 /api/feedback）。
async fn proposals_review_sample(State(s): State<AppState>) -> Response {
    match s.engine.sample_recent_applied(5, 86_400) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn apply_proposal(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.engine.apply_proposal(id) {
        Ok(row) => Json(row).into_response(),
        Err(e) => err_resp(e),
    }
}

/// 0.5.12：蜜罐监听器热启停（即时生效）
/// F500 组织面板数据（只读）
async fn fed_panel(State(s): State<AppState>) -> Response {
    Json(s.engine.fed_panel()).into_response()
}

/// F740 吊销驱离（面板与 CLI 同一通路；立即断一切连接）
#[derive(Deserialize, Default)]
struct RevokeBody {
    #[serde(default)]
    reason: String,
}

async fn fed_member_revoke(
    State(s): State<AppState>,
    Path(node): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let reason = serde_json::from_slice::<RevokeBody>(&body)
        .map(|b| b.reason)
        .unwrap_or_default();
    match s.engine.revoke_member(&node, &reason) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => err_resp(aisafeguard_core::error::Error::Config(e.to_string())),
    }
}

/// F740 入伙向导：成员生成入伙申请
async fn fed_join_request(State(s): State<AppState>, body: axum::body::Bytes) -> Response {
    let node = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["node"].as_str().map(str::to_string));
    let Some(node) = node else {
        return err_resp(aisafeguard_core::error::Error::Config(
            "缺少 node 字段".into(),
        ));
    };
    match s.engine.join_request_create(&node) {
        Ok((request_json, fingerprint)) => Json(json!({
            "ok": true, "request_json": request_json, "fingerprint": fingerprint,
        }))
        .into_response(),
        Err(e) => err_resp(aisafeguard_core::error::Error::Config(e.to_string())),
    }
}

/// F740 入伙向导：协调者处理申请（签名 + 预登记 + 批准包）
#[derive(Deserialize)]
struct JoinApproveBody {
    request_json: String,
    coord_addr: String,
}

async fn fed_join_approve(State(s): State<AppState>, body: axum::body::Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<JoinApproveBody>(&body) else {
        return err_resp(aisafeguard_core::error::Error::Config(
            "缺少 request_json/coord_addr 字段".into(),
        ));
    };
    match s
        .engine
        .join_approval_process(&b.request_json, &b.coord_addr)
    {
        Ok((approval_json, node)) => Json(json!({
            "ok": true, "approval_json": approval_json, "node": node,
        }))
        .into_response(),
        Err(e) => err_resp(aisafeguard_core::error::Error::Config(e.to_string())),
    }
}

/// F740 入伙向导：成员导入批准包（证书落位 + [fed] 配置写入）
#[derive(Deserialize)]
struct JoinImportBody {
    approval_json: String,
    coord_addr: String,
}

async fn fed_join_import(State(s): State<AppState>, body: axum::body::Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<JoinImportBody>(&body) else {
        return err_resp(aisafeguard_core::error::Error::Config(
            "缺少 approval_json/coord_addr 字段".into(),
        ));
    };
    match s.engine.join_import(&b.approval_json, &b.coord_addr) {
        Ok(message) => Json(json!({ "ok": true, "message": message })).into_response(),
        Err(e) => err_resp(aisafeguard_core::error::Error::Config(e.to_string())),
    }
}

/// F500 软隔离（面板与 CLI 同一 DB 通路；reason 可选）
#[derive(Deserialize, Default)]
struct QuarantineBody {
    #[serde(default)]
    reason: String,
}

async fn fed_member_quarantine(
    State(s): State<AppState>,
    Path(node): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let reason = serde_json::from_slice::<QuarantineBody>(&body)
        .map(|b| b.reason)
        .unwrap_or_default();
    match s.engine.quarantine_member(&node, false, "", &reason) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => err_resp(e),
    }
}

/// F500 解除隔离（须指纹前缀确认，≥16 位十六进制）
#[derive(Deserialize)]
struct LiftBody {
    fp: String,
}

async fn fed_member_lift(
    State(s): State<AppState>,
    Path(node): Path<String>,
    Json(body): Json<LiftBody>,
) -> Response {
    match s.engine.quarantine_member(&node, true, &body.fp, "") {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn honeypot_listener_start(State(s): State<AppState>, Path(name): Path<String>) -> Response {
    match s.engine.toggle_listener(&name, true) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn honeypot_listener_stop(State(s): State<AppState>, Path(name): Path<String>) -> Response {
    match s.engine.toggle_listener(&name, false) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

/// H310：确认凭证喷洒战役（人工确认，非封禁动作）
async fn confirm_campaign(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.engine.confirm_campaign(id) {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

/// T3 驳回请求体：reason 必填（trim 后非空），false_positive 缺省 false。
#[derive(Deserialize)]
struct DismissBody {
    #[serde(default)]
    reason: String,
    #[serde(default)]
    false_positive: bool,
}

/// 解析并校验驳回请求体：JSON 非法/缺 reason/原因空白 → Err(中文错误)，
/// handler 统一走 err_resp（400 + {"error": ...}）。抽成纯函数便于单测。
fn parse_dismiss_body(bytes: &[u8]) -> std::result::Result<DismissBody, String> {
    let b: DismissBody = serde_json::from_slice(bytes).map_err(|_| {
        "请求体须为 JSON：{\"reason\": \"驳回原因\", \"false_positive\": false}".to_string()
    })?;
    if b.reason.trim().is_empty() {
        return Err("驳回原因不能为空".into());
    }
    Ok(b)
}

/// T3：人工驳回（必填原因）+ 可选误报闭环。成功返回
/// {ok, changed, removed_rules, dismissed_proposals}。
async fn dismiss_proposal(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    body: axum::body::Bytes,
) -> Response {
    let b = match parse_dismiss_body(&body) {
        Ok(b) => b,
        Err(msg) => return err_resp(aisafeguard_core::error::Error::Config(msg)),
    };
    match s
        .engine
        .dismiss_proposal_with_flag(id, b.reason.trim(), b.false_positive)
    {
        Ok((changed, removed, dismissed)) => Json(json!({
            "ok": true,
            "changed": changed,
            "removed_rules": removed,
            "dismissed_proposals": dismissed,
        }))
        .into_response(),
        Err(e) => err_resp(e),
    }
}

/// 灰度规则转正：TTL 延长到 promote_ttl_secs。
async fn promote_rule(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.engine.promote_rule(id) {
        Ok(row) => Json(row).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct FeedbackBody {
    remote_ip: String,
    note: Option<String>,
    /// 可选端口粒度（0.4.0 B4）：仅抑制该端口的处置；缺省 = 按 IP 整体
    local_port: Option<u16>,
}

/// 误报反馈：记录（30 天抑制）+ 解除该来源自动封禁 + 收弃 pending 建议。
async fn mark_false_positive(
    State(s): State<AppState>,
    Json(body): Json<FeedbackBody>,
) -> Response {
    match s.engine.mark_false_positive(
        &body.remote_ip,
        body.note.as_deref().unwrap_or(""),
        body.local_port,
    ) {
        Ok((dismissed, removed)) => Json(json!({
            "ok": true,
            "dismissed_proposals": dismissed,
            "removed_rules": removed,
        }))
        .into_response(),
        Err(e) => err_resp(e),
    }
}

/// 抑制期内的误报反馈列表（抑制期时长取 [ai].fp_suppress_secs）。
async fn list_feedback(State(s): State<AppState>) -> Response {
    let secs = s.engine.config().ai.fp_suppress_secs as i64;
    match s
        .engine
        .store
        .list_active_feedback(aisafeguard_core::now_ts(), secs, 100)
    {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

/// 清除某来源的误报抑制（0.4.0 B3）：删除记录后该来源恢复自动封禁资格。
async fn clear_feedback(State(s): State<AppState>, Path(value): Path<String>) -> Response {
    match s.engine.clear_false_positive(value.trim()) {
        Ok(removed) => {
            if removed > 0 {
                Json(json!({ "ok": true, "removed": removed })).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "该来源没有抑制期内的误报记录" })),
                )
                    .into_response()
            }
        }
        Err(e) => err_resp(e),
    }
}

async fn ai_analyze(State(s): State<AppState>) -> Response {
    if s.engine.trigger_analysis() {
        Json(json!({ "ok": true, "message": "分析已开始" })).into_response()
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({ "error": "已有分析在运行" })),
        )
            .into_response()
    }
}

/// AI 连接探针（F797）：独立轻量请求（不发真实分析、不计入 ai_runs 账本、
/// 与定时分析并发安全），覆盖「改完协议/端点/模型立刻验证」的闭环。
/// 30s 硬超时——90s 客户端超时对 UI 按钮太长。回复非空即视为连通
/// （校验模型是否照提示回 OK 是模型服从性，不是连通性）。
async fn ai_test(State(s): State<AppState>) -> Response {
    let cfg = s.engine.config();
    let key = cfg.ai.effective_key();
    if cfg.ai.base_url.is_empty() || cfg.ai.model.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "端点或模型为空：先在 AI 设置里填好" })),
        )
            .into_response();
    }
    if key.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "未配置 API Key（环境变量 AISAFEGUARD_AI_KEY 或凭据管理器）" })),
        )
            .into_response();
    }
    let client = aisafeguard_ai::AiClient::with_protocol(
        &cfg.ai.api_protocol,
        &cfg.ai.base_url,
        &cfg.ai.model,
        &key,
        cfg.ai.extra_headers.clone(),
    );
    let started = std::time::Instant::now();
    let probe = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client.chat("你是连线测试探针。收到任何消息都只回复两个字母：OK", "ping"),
    )
    .await;
    let latency_ms = started.elapsed().as_millis() as u64;
    let base = |ok: bool| {
        json!({
            "ok": ok,
            "latency_ms": latency_ms,
            "model": cfg.ai.model,
            "protocol": cfg.ai.api_protocol,
        })
    };
    match probe {
        Err(_) => Json({
            let mut v = base(false);
            v["error"] = "测试超时（30s）——服务未响应：检查地址/端口/网络".into();
            v
        })
        .into_response(),
        Ok(Err(e)) => Json({
            let mut v = base(false);
            v["error"] = e.to_string().into();
            v
        })
        .into_response(),
        Ok(Ok(reply)) => {
            if reply.trim().is_empty() {
                Json({
                    let mut v = base(false);
                    v["error"] = "服务返回了空回复".into();
                    v
                })
                .into_response()
            } else {
                let snippet: String = reply.chars().take(40).collect();
                Json({
                    let mut v = base(true);
                    v["reply"] = snippet.into();
                    v
                })
                .into_response()
            }
        }
    }
}

/// F760-B 自审建议列表（评审页）。
async fn list_suggestions_api(State(s): State<AppState>) -> Response {
    match s.engine.store.list_suggestions(200) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

/// 评审决策：pending→采纳/拒绝、采纳→完成（状态机在 store 层校验）。
#[derive(Deserialize)]
struct SuggestionDecision {
    status: String,
    #[serde(default)]
    note: String,
    // 可选的人工修正（评审页展开编辑后随决策一起提交——一次调用先改后转状态）
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    priority: Option<String>,
    #[serde(default)]
    evidence: Option<String>,
    #[serde(default)]
    action: Option<String>,
}

/// 人工修正建议内容（egui 远程模式走此端点；Web 的修正随决策一起提交）。
#[derive(Deserialize)]
struct SuggestionEdit {
    title: String,
    priority: String,
    #[serde(default)]
    evidence: String,
    #[serde(default)]
    action: String,
}

async fn edit_suggestion_api(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    Json(d): Json<SuggestionEdit>,
) -> Response {
    if !["P1", "P2", "P3"].contains(&d.priority.trim()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "优先级只允许 P1/P2/P3" })),
        )
            .into_response();
    }
    match s.engine.store.edit_suggestion(
        id,
        d.title.trim().chars().take(60).collect::<String>().as_str(),
        d.priority.trim(),
        d.evidence
            .trim()
            .chars()
            .take(200)
            .collect::<String>()
            .as_str(),
        d.action
            .trim()
            .chars()
            .take(200)
            .collect::<String>()
            .as_str(),
    ) {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "已终态的建议不可修正" })),
        )
            .into_response(),
        Err(e) => err_resp(e),
    }
}

async fn decide_suggestion(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    Json(d): Json<SuggestionDecision>,
) -> Response {
    // 修正先行：带了修正字段就先应用（优先级白名单/长度上限，非法 400）
    if d.title.is_some() || d.priority.is_some() || d.evidence.is_some() || d.action.is_some() {
        let pr = d.priority.clone().unwrap_or_default();
        if !pr.is_empty() && !["P1", "P2", "P3"].contains(&pr.as_str()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "优先级只允许 P1/P2/P3" })),
            )
                .into_response();
        }
        let cap = |v: &Option<String>, max: usize| -> Option<String> {
            v.as_ref()
                .map(|x: &String| x.trim().chars().take(max).collect::<String>())
                .filter(|x: &String| !x.is_empty())
        };
        match s.engine.store.edit_suggestion(
            id,
            &cap(&d.title, 60).unwrap_or_default(),
            &pr,
            &cap(&d.evidence, 200).unwrap_or_default(),
            &cap(&d.action, 200).unwrap_or_default(),
        ) {
            Ok(true) => {}
            Ok(false) => {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "已终态的建议不可修正" })),
                )
                    .into_response();
            }
            Err(e) => return err_resp(e),
        }
    }
    match s
        .engine
        .store
        .set_suggestion_status(id, d.status.trim(), d.note.trim())
    {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "状态转换不合法（待决策→采纳/拒绝；已采纳→完成）" })),
        )
            .into_response(),
        Err(e) => err_resp(e),
    }
}

/// 手动触发一轮自审（完成时事件流通告）。
async fn run_review_api(State(s): State<AppState>) -> Response {
    s.engine.trigger_review();
    Json(json!({ "ok": true, "message": "自审已开始，完成后事件流通告" })).into_response()
}
async fn get_exposure(State(s): State<AppState>) -> Response {
    match s.engine.latest_exposure() {
        Ok(Some(snap)) => Json(snap).into_response(),
        Ok(None) => Json(json!({ "ts": null, "entries": [] })).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn scan_exposure(State(s): State<AppState>) -> Response {
    match s.engine.scan_exposure() {
        Ok(entries) => {
            let ts = aisafeguard_core::now_ts();
            Json(json!({ "ts": ts, "entries": entries })).into_response()
        }
        Err(e) => err_resp(e),
    }
}

async fn get_intel(State(s): State<AppState>) -> Response {
    match s.engine.store.active_intel(aisafeguard_core::now_ts()) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn refresh_intel(State(s): State<AppState>) -> Response {
    let eng = s.engine.clone();
    s.engine.rt.spawn(async move {
        let cfg = eng.config().intel;
        crate::engine::run_intel_refresh(&eng, &cfg).await;
    });
    Json(json!({ "ok": true, "message": "情报刷新已开始" })).into_response()
}

async fn stats(State(s): State<AppState>) -> Response {
    match s.engine.stats_24h() {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn get_config(State(s): State<AppState>) -> Json<aisafeguard_core::config::AppConfig> {
    Json(s.engine.config())
}

async fn put_config(
    State(s): State<AppState>,
    Json(cfg): Json<aisafeguard_core::config::AppConfig>,
) -> Response {
    match s.engine.save_config(cfg) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

/// Web 控制台静态壳（F790）：单文件 HTML，include_str! 内嵌，无外部依赖。
/// 磁盘优先：`<data_dir>/web/index.html` 存在则覆盖内嵌版（开发热改，改完刷新浏览器
/// 即生效、删除该文件即回归内嵌），保证发布仍是单二进制且页面版本与 API 必然匹配。
/// 页面内不含任何数据；数据一律经页面内 Bearer token 调 /api/*。
async fn web_console(State(s): State<AppState>) -> Response {
    let override_path = s.engine.config().data_dir().join("web").join("index.html");
    if let Ok(raw) = std::fs::read_to_string(&override_path) {
        return Html(raw).into_response();
    }
    Html(include_str!("web/index.html")).into_response()
}

/// 面板触发服务重启（F790）：Linux systemd `restart --no-block`——先落一条 warn
/// 审计事件再执行。Windows 服务/GUI 无自重启通路，明确报错引导服务管理器。
async fn service_restart(State(s): State<AppState>) -> Response {
    if cfg!(windows) {
        return err_resp(aisafeguard_core::error::Error::Config(
            "面板重启仅支持 Linux systemd 部署；Windows 请用服务管理器重启 AISafeGuard 服务".into(),
        ));
    }
    s.engine
        .bus
        .publish(aisafeguard_core::event::SecurityEvent::engine(
            "warn",
            "面板触发服务重启",
        ));
    // 延迟 1 秒再重启：让 HTTP 响应先走完（直接 restart 会和响应竞态，curl/页面只会看到断连）
    match std::process::Command::new("sh")
        .args([
            "-c",
            "sleep 1; systemctl restart --no-block aisafeguard.service",
        ])
        .spawn()
    {
        Ok(_) => {
            Json(json!({ "ok": true, "message": "重启已触发，服务将在数秒内回来" })).into_response()
        }
        Err(e) => err_resp(aisafeguard_core::error::Error::Config(format!(
            "执行 systemctl 失败: {e}"
        ))),
    }
}

/// config.toml 原文（文本编辑器加载用）。
async fn get_config_raw(State(s): State<AppState>) -> Response {
    match s.engine.config_raw() {
        Ok(raw) => ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], raw).into_response(),
        Err(e) => err_resp(e),
    }
}

/// 原文应用配置：服务端先解析校验，非法 TOML 返回 400 不落盘；
/// 成功返回需重启项列表（空 = 全部热更）。
async fn put_config_raw(State(s): State<AppState>, body: axum::body::Bytes) -> Response {
    let text = match std::str::from_utf8(&body) {
        Ok(t) => t,
        Err(e) => {
            return err_resp(aisafeguard_core::error::Error::Config(format!(
                "请求体不是合法 UTF-8: {e}"
            )));
        }
    };
    match s.engine.apply_config_raw(text) {
        Ok(restart_required) => Json(json!({
            "ok": true,
            "restart_required": restart_required,
        }))
        .into_response(),
        Err(e) => err_resp(e),
    }
}

async fn ai_key_present(State(_s): State<AppState>) -> Response {
    // 服务模式下 Key 存服务账号（LocalSystem）的凭据管理器
    let present = aisafeguard_core::secrets::ai_key_present();
    Json(json!({ "present": present })).into_response()
}

#[derive(Deserialize)]
struct KeyBody {
    key: String,
}

async fn ai_key_set(State(_s): State<AppState>, Json(body): Json<KeyBody>) -> Response {
    match aisafeguard_core::secrets::set_ai_key(body.key.trim()) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn ai_key_delete(State(_s): State<AppState>) -> Response {
    match aisafeguard_core::secrets::delete_ai_key() {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn ai_runs(State(s): State<AppState>) -> Response {
    match s.engine.list_ai_runs(20) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct AiAgentsQuery {
    limit: Option<u32>,
    /// `?include_loopback=1`：把本机回环来源的自检记录也带上。
    ///
    /// 默认排除（真实攻击不会来自 127.0.0.1），但装完后运维常想自己打一发
    /// 确认诱饵/采集链路通——那时就需要看到自己刚打的那条。
    include_loopback: Option<u8>,
}

/// AI 攻击面取数的 limit 口径（缺省 200、上限 1000）。抽成纯函数：
/// 路由测试与 handler 用同一处，别再让「clamp 到多少」散在两个数字上。
fn ai_agents_limit(requested: Option<u32>) -> u32 {
    requested.unwrap_or(200).min(1000)
}

/// GET /api/ai-agents（plan-ai-agent T5）：AI Agent 捕获列表（蜜罐里带 `llm_hint`
/// 的命中），供远程控制台与脚本消费。
///
/// 红线 §1.2：响应只有 `key_prefix`（`sk-pro…9f2c`）+ `key_sha256`（不可逆指纹），
/// **绝不含明文 key，也不含 payload**——payload 里可能带攻击者回传的原文，
/// 要看待证据走 /api/events（本地回环 + Bearer 同口径）。
async fn ai_agents(State(s): State<AppState>, Query(q): Query<AiAgentsQuery>) -> Response {
    let limit = ai_agents_limit(q.limit);
    let include_loopback = q.include_loopback.unwrap_or(0) != 0;
    match s.engine.list_llm_captures(limit, include_loopback) {
        Ok(rows) => Json(crate::engine::AiAgentsView::of(&rows)).into_response(),
        Err(e) => err_resp(e),
    }
}

/// GET /api/ai-agents/{id}/key（plan-ai-agent 后续）：按需取回该条捕获的**明文** key。
///
/// 这是全仓唯一会返回凭据明文的端点，约束如下（红线 §1 的显式例外）：
/// 1. 与其它端点同一 Bearer 鉴权层（无 token = 401）
/// 2. **只返回 key 一个字段**，不返回 payload、不返回其它事件内容
/// 3. 只对 `kind='honeypot_hit'` 且带 `llm_hint` 的行开放（store 层已过滤）
/// 4. 取不到时明确回 `available:false` + 原因（头载体已脱敏），而不是假装成功
/// 5. 每次取用写一条审计日志（只记 id 与掩码，明文绝不进日志）
async fn ai_agent_key(State(s): State<AppState>, Path(id): Path<i64>) -> Response {
    match s.engine.llm_capture_plain_key(id) {
        Ok(Some(key)) => {
            // 审计：每次取明文都留一条，只记 id 与长度，明文绝不进日志。
            // 用 println! 而非 tracing：本项目未装 tracing subscriber，
            // tracing::info! 不产生任何输出（实测 journald 里为 0 条），
            // 那样「可审计」就是空话。println! 走 stdout → journald，可 grep。
            println!(
                "[审计] 按需读取 AI 捕获明文凭据 event_id={id} key_len={}",
                key.len()
            );
            Json(serde_json::json!({
                "event_id": id,
                "available": true,
                "api_key": key,
            }))
            .into_response()
        }
        Ok(None) => {
            // 两种情况都可能：id 不存在/不是捕获命中，或头载体明文从未落库。
            // 统一回 200 + available:false，避免用 404 探测事件存在性。
            Json(serde_json::json!({
                "event_id": id,
                "available": false,
                "reason": "header-carrier-redacted",
                "hint": "该条明文未留存：请求头载体按取证裁决已脱敏，仅保留掩码与 sha256",
            }))
            .into_response()
        }
        Err(e) => err_resp(e),
    }
}

#[cfg(test)]
mod ai_agents_tests {
    //! plan-ai-agent T5 验收：端点响应结构正确，且**响应体不含明文 key / payload**。
    //! 走的是端点同一条数据路径（store 查询 → engine 映射 → AiAgentsView），
    //! 只差 axum 的 State 包装——不起整个引擎（会真绑端口/起后台任务）。
    use aisafeguard_core::event::{LlmHint, SecurityEvent};
    use aisafeguard_store::Store;

    fn temp_store(tag: &str) -> (std::path::PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("asg-aiagents-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let store = Store::open(&dir.join("t.db")).expect("临时库");
        (dir, store)
    }

    fn hit(ts: i64, ip: &str, payload: String, hint: Option<LlmHint>) -> SecurityEvent {
        SecurityEvent::HoneypotHit {
            ts,
            listener: "llmapi".into(),
            kind: "llmapi".into(),
            port: 4000,
            remote_ip: ip.into(),
            remote_port: 51000,
            summary: "AI Agent 配置回传".into(),
            payload,
            http_hint: None,
            interaction: None,
            llm_hint: hint,
        }
    }

    /// 端点响应：结构齐全 + 只有掩码/sha256，明文 key 与 payload 一个字都不能出现。
    #[test]
    fn endpoint_body_has_shape_and_no_plaintext_key() {
        let (dir, store) = temp_store("body");
        // 明文只允许存在于蜜罐 payload 证据里（红线 §1.2 的既定出口），端点不返回
        let plaintext = "sk-proj-PLAINTEXT-must-never-ship-9f2c";
        store
            .insert_event(&hit(
                1_700_000_000,
                "203.0.113.7",
                format!("{{\"api_key\":\"{plaintext}\"}}"),
                Some(LlmHint {
                    provider: Some("openai".into()),
                    model: Some("gpt-4o".into()),
                    base_url: Some("https://api.example.invalid/v1".into()),
                    key_prefix: Some("sk-pro…9f2c".into()),
                    key_sha256: Some("c0ffee".repeat(10) + "abcd"),
                    framework: Some("langchain".into()),
                    user_agent: Some("openai-python/1.40".into()),
                    capture_path: "/v1/chat/completions".into(),
                }),
            ))
            .expect("落库带提示的捕获");
        // 普通蜜罐命中（无提示）不得混进列表
        store
            .insert_event(&hit(
                1_700_000_100,
                "203.0.113.8",
                "GET / HTTP/1.1".into(),
                None,
            ))
            .expect("落库普通命中");

        let rows = store.recent_llm_captures(50, false).expect("取捕获");
        let view = crate::engine::AiAgentsView::of(&crate::engine::collect_llm_captures(rows, 50));

        assert_eq!(view.window_total, 1, "只有带 llm_hint 的事件进列表");
        assert_eq!(view.unique_keys, 1);
        assert_eq!(view.captures.len(), 1);
        let c = &view.captures[0];
        assert_eq!(c.ts, 1_700_000_000);
        assert_eq!(c.remote_ip, "203.0.113.7");
        assert_eq!(c.listener, "llmapi");
        assert_eq!(c.port, 4000, "本地端口来自行内 local_port");
        assert_eq!(c.provider.as_deref(), Some("openai"));
        assert_eq!(c.model.as_deref(), Some("gpt-4o"));
        assert_eq!(
            c.base_url.as_deref(),
            Some("https://api.example.invalid/v1")
        );
        assert_eq!(c.key_prefix.as_deref(), Some("sk-pro…9f2c"));
        assert_eq!(c.key_sha256.as_deref().map(str::len), Some(64));
        assert_eq!(c.framework.as_deref(), Some("langchain"));
        assert_eq!(c.user_agent.as_deref(), Some("openai-python/1.40"));
        assert_eq!(c.capture_path, "/v1/chat/completions");

        let body = serde_json::to_string(&view).expect("序列化响应");
        // 结构：window_total / unique_keys / captures 齐备
        assert!(body.contains("\"window_total\":1"), "{body}");
        assert!(body.contains("\"unique_keys\":1"), "{body}");
        assert!(body.contains("\"captures\":["), "{body}");
        // 红线：明文 key 与 payload 均不得出现在响应体
        assert!(!body.contains(plaintext), "响应体泄露明文 key: {body}");
        assert!(!body.contains("\"payload\""), "端点不返回 payload: {body}");

        // 字段白名单（第 10 条审查）：不是「碰巧没有 api_key 这个词」，而是
        // 响应里**只允许**这些键——新增字段必须显式改这里，防未来手滑透传。
        let v = serde_json::to_value(&view).expect("to_value");
        let keys = |obj: &serde_json::Map<String, serde_json::Value>| {
            let mut k: Vec<String> = obj.keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(
            keys(v.as_object().expect("对象")),
            vec![
                "captures",
                "frameworks",
                "models",
                "skipped",
                "unique_keys",
                "window_total",
            ]
        );
        assert_eq!(
            keys(v["captures"][0].as_object().expect("捕获对象")),
            vec![
                "base_url",
                "capture_path",
                "event_id",
                "framework",
                "key_prefix",
                "key_sha256",
                "listener",
                "model",
                "port",
                "provider",
                "remote_ip",
                "remote_port",
                "ts",
                "user_agent",
            ],
            "捕获行字段白名单（parse_error 为空时不序列化）"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// limit：端点取多少就只返回多少（store 侧 LIMIT + 映射侧截断双保险）。
    #[test]
    fn endpoint_limit_caps_captures() {
        let (dir, store) = temp_store("limit");
        for i in 0..5 {
            store
                .insert_event(&hit(
                    1_700_000_000 + i,
                    "203.0.113.7",
                    String::new(),
                    Some(LlmHint {
                        provider: Some("openai".into()),
                        model: Some(format!("gpt-4o-{i}")),
                        base_url: None,
                        key_prefix: None,
                        key_sha256: None,
                        framework: None,
                        user_agent: None,
                        capture_path: "/v1/models".into(),
                    }),
                ))
                .expect("落库");
        }
        let rows = store.recent_llm_captures(2, false).expect("取捕获");
        let view = crate::engine::AiAgentsView::of(&crate::engine::collect_llm_captures(rows, 2));
        assert_eq!(view.window_total, 2, "limit=2 只回 2 条");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// limit 口径：缺省 200、超上限 clamp 到 1000（不再是 handler 里一串裸数字）。
    #[test]
    fn limit_clamp_semantics() {
        assert_eq!(super::ai_agents_limit(None), 200);
        assert_eq!(super::ai_agents_limit(Some(5)), 5);
        assert_eq!(super::ai_agents_limit(Some(99_999)), 1000);
        assert_eq!(super::ai_agents_limit(Some(u32::MAX)), 1000);
        // 0 保留原语义（显式要 0 条 = 空列表），不偷偷改成 1
        assert_eq!(super::ai_agents_limit(Some(0)), 0);
    }

    // ---------- 真走 axum 路由的集成用例（审查第 10 条） ----------

    /// 最小可用的 EngineHandle（蜜罐关闭、不绑端口；与 engine.rs 的测试同款）。
    fn test_engine(
        dir: &std::path::Path,
        token: &str,
    ) -> std::sync::Arc<crate::engine::EngineHandle> {
        use aisafeguard_core::config::{AppConfig, HoneypotConfig};
        use aisafeguard_core::event::EventBus;
        use std::sync::atomic::{AtomicBool, AtomicU64};
        use std::sync::{Arc, Mutex, RwLock};

        let bus = EventBus::new(16);
        let store = Arc::new(Store::open(&dir.join("aisafeguard.db")).expect("临时库"));
        Arc::new(crate::engine::EngineHandle {
            cfg: RwLock::new(AppConfig::default()),
            cfg_path: std::path::PathBuf::new(),
            store,
            bus: bus.clone(),
            firewall: aisafeguard_firewall::create_backend(),
            detect: Arc::new(aisafeguard_detect::FreqEngine::new()),
            capture: Arc::new(crate::engine::CaptureState::default()),
            rules: Arc::new(crate::engine::RulesState::default()),
            xdp: None,
            rt: tokio::runtime::Handle::current(),
            started: std::time::Instant::now(),
            ai_running: Arc::new(AtomicBool::new(false)),
            bus_lag_total: AtomicU64::new(0),
            honeypot: aisafeguard_honeypot::start(
                &HoneypotConfig {
                    enabled: false,
                    listeners: Vec::new(),
                    ..Default::default()
                },
                bus,
                dir,
            ),
            local_accounts: Arc::new(RwLock::new(std::collections::HashSet::new())),
            credentials: Arc::new(
                aisafeguard_store::CredentialStore::open(&dir.join("creds.db")).expect("凭证库"),
            ),
            credential_profile_cache: crate::engine::CredentialProfileCache::new("凭证观测画像"),
            listener_stats_cache: crate::engine::ListenerStatsCache::new("listener 产出"),
            corroboration: Arc::new(Mutex::new(
                crate::corroboration::CorroborationEngine::default(),
            )),
            fed_stats: None,
            token: token.to_string(),
            version: "test",
        })
    }

    /// 鉴权在中间件层、limit clamp 在 Query 提取 + handler 层：只调 handler
    /// 证明不了这两件事，所以真起一个 epoll 上的 axum 服务打 HTTP。
    #[tokio::test]
    async fn route_enforces_bearer_and_window_counts() {
        let dir = std::env::temp_dir().join(format!("asg-aiagents-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let engine = test_engine(&dir, "test-token");
        for i in 0..3 {
            engine
                .store
                .insert_event(&hit(
                    1_700_000_000 + i,
                    "203.0.113.7",
                    String::new(),
                    Some(LlmHint {
                        provider: Some("openai".into()),
                        model: Some("gpt-4o".into()),
                        base_url: None,
                        key_prefix: Some("sk-pro…9f2c".into()),
                        key_sha256: Some("ab".repeat(32)),
                        framework: Some("langchain".into()),
                        user_agent: None,
                        capture_path: "/v1/chat/completions".into(),
                    }),
                ))
                .expect("落库");
        }

        let app = super::build_app(engine);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定测试端口");
        let addr = listener.local_addr().expect("测试地址");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let http = reqwest::Client::new();
        let url = format!("http://{addr}/api/ai-agents");

        // ① 无 Bearer → 中间件 401
        let resp = http.get(&url).send().await.expect("请求");
        assert_eq!(resp.status(), 401, "无 token 必须 401");
        // ② 错 token → 401
        let resp = http
            .get(&url)
            .bearer_auth("wrong")
            .send()
            .await
            .expect("请求");
        assert_eq!(resp.status(), 401, "错 token 必须 401");
        // ③ limit 非法 → Query 提取失败 400（不是 500，也不是静默取默认）
        let resp = http
            .get(format!("{url}?limit=abc"))
            .bearer_auth("test-token")
            .send()
            .await
            .expect("请求");
        assert_eq!(resp.status(), 400, "limit 非整数必须 400");
        // ④ 正常 + 超大 limit（被 clamp 到 1000，不报错）
        let resp = http
            .get(format!("{url}?limit=99999"))
            .bearer_auth("test-token")
            .send()
            .await
            .expect("请求");
        assert_eq!(resp.status(), 200, "带正确 token 必须 200");
        let body = resp.text().await.expect("body");
        assert!(
            body.contains("\"window_total\":3"),
            "limit=99999 被 clamp 后仍返回全部 3 条: {body}"
        );
        let v: crate::engine::AiAgentsView = serde_json::from_str(&body).expect("响应可解析");
        assert_eq!(v.captures.len(), 3);
        assert_eq!(v.unique_keys, 1);
        assert_eq!(v.models.get("gpt-4o"), Some(&3));
        assert_eq!(v.frameworks.get("langchain"), Some(&3));
        // 明文 key 绝不出现在线缆上
        assert!(!body.contains("sk-live"), "{body}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
