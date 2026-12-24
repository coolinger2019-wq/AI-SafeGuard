//! AI-SafeGuard Windows GPUI Kit 独立原型：全部页面（仪表盘 / 事件 / 防火墙 /
//! 蜜罐 / AI 攻击面 / 组织 / AI 助手 / 评审 / 设置 / 帮助），数据全部来自本机
//! 服务的 REST API；不接自动下载/安装更新线程。

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::*;
use serde_json::Value;

mod api;
mod model;
use api::*;
use model::*;

/// 界面缩放百分比（80–150，参考 Argus 的界面缩放范围）。
static UI_ZOOM: AtomicU32 = AtomicU32::new(100);

fn z(base: f32) -> Pixels {
    gpui_kit::px(base * UI_ZOOM.load(Ordering::Relaxed) as f32 / 100.0)
}

const LOCAL_VERSION: &str = env!("CARGO_PKG_VERSION");
const GITHUB_MANIFEST_URL: &str = "https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest/download/aisafeguard-update.json";
const GITEE_API_LATEST: &str =
    "https://gitee.com/api/v5/repos/coolinger/ai-safe-guard/releases/latest";
const GITEE_DOWNLOAD: &str = "https://gitee.com/coolinger/ai-safe-guard/releases/download";
const GITHUB_REPO_URL: &str = "https://github.com/coolinger2019-wq/AI-SafeGuard";
const GITHUB_RELEASES_URL: &str = "https://github.com/coolinger2019-wq/AI-SafeGuard/releases";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// 全原型共用的文本输入框（首次 render 时按此表创建；值在操作时读取）。
const INPUTS: &[(&str, &str)] = &[
    ("ev_filter", "按 IP / 类型 / 内容过滤，如 203.0.113"),
    ("rule_ip", "如 203.0.113.7，留空 = 任意"),
    ("rule_port", "1-65535，留空 = 任意"),
    ("rule_note", "可选：写进防火墙规则描述"),
    ("rule_tag", "可选：标签，如「蜜罐」「办公网段」"),
    ("org_node", "本机节点名，如 office-pc"),
    ("org_coord", "协调者地址，如 https://coord.example:7421"),
    (
        "org_request",
        "① 生成后这里会得到入伙申请 JSON，可复制；审批时粘贴申请 JSON",
    ),
    ("org_approval", "③ 粘贴批准包 JSON"),
    ("org_fp", "解除隔离需证书指纹前缀 ≥16 位"),
    ("dismiss_reason", "驳回原因（必填）"),
    (
        "review_note",
        "选中条目的决策备注（去向 / 理由 / 完成记录）",
    ),
    ("review_title", "标题（可修正）"),
    ("review_evidence", "证据（可修正）"),
    ("review_action", "建议动作（可修正）"),
    ("set_ai_url", "API 地址（端点根 URL）"),
    ("set_ai_model", "模型，如 gpt-4o-mini"),
    ("set_ai_interval", "自动分析间隔（秒）"),
    ("set_review_interval", "自审间隔（秒）"),
    ("set_fp_days", "误报抑制时长（天）"),
    ("set_detect_ports", "扫描端口阈值"),
    ("set_detect_hits", "暴力探测次数阈值"),
    ("set_detect_window", "判定窗口（秒）"),
    ("set_api_port", "API 端口（需重启）"),
    ("set_syslog_target", "收集器地址，如 127.0.0.1:514"),
    (
        "set_notify_url",
        "Webhook URL，如 http://127.0.0.1:9000/alert",
    ),
    ("set_exposure_secs", "定时扫描间隔（秒），0 = 关闭"),
    ("hp_name", "监听器名称，如 ssh"),
    ("hp_port", "端口，如 2222"),
];

fn cfg_get<'a>(config: &'a serde_json::Value, path: &[&str]) -> Option<&'a serde_json::Value> {
    let mut current = config;
    for key in path {
        current = current.get(*key)?;
    }
    Some(current)
}

fn cfg_string(config: &serde_json::Value, path: &[&str]) -> String {
    cfg_get(config, path)
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_string()
}

fn cfg_bool(config: &serde_json::Value, path: &[&str]) -> bool {
    cfg_get(config, path)
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn cfg_u64(config: &serde_json::Value, path: &[&str]) -> u64 {
    cfg_get(config, path)
        .and_then(|value| value.as_u64())
        .unwrap_or(0)
}

fn cfg_f64(config: &serde_json::Value, path: &[&str]) -> f64 {
    cfg_get(config, path)
        .and_then(|value| value.as_f64())
        .unwrap_or(0.0)
}

fn cfg_path_mut<'a>(
    config: &'a mut serde_json::Value,
    path: &[&str],
) -> Option<&'a mut serde_json::Value> {
    let mut current = config;
    for key in path {
        current = current.get_mut(*key)?;
    }
    Some(current)
}

fn cfg_set(
    config: &mut serde_json::Value,
    path: &[&str],
    value: impl Into<serde_json::Value>,
) -> Result<(), String> {
    let Some(slot) = cfg_path_mut(config, path) else {
        return Err(format!("配置缺少字段 {}", path.join(".")));
    };
    *slot = value.into();
    Ok(())
}

fn cfg_set_str(config: &mut serde_json::Value, path: &[&str], value: String) -> Result<(), String> {
    cfg_set(config, path, value)
}

// ---------- 通用 UI 小部件 ----------

#[derive(Clone, Copy)]
enum BtnKind {
    Primary,
    Secondary,
    Danger,
    Warn,
    Success,
    Ghost,
}

fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    kind: BtnKind,
    cx: &mut Context<PrototypeApp>,
    on_click: impl Fn(&mut PrototypeApp, &mut Window, &mut Context<PrototypeApp>) + 'static,
) -> AnyElement {
    let (bg, hover, fg) = match kind {
        BtnKind::Primary => (0x2563eb, 0x3b82f6, 0xffffff),
        BtnKind::Secondary => (0x20242d, 0x2a3140, 0xbfdbfe),
        BtnKind::Danger => (0x3a1d22, 0x4b242b, 0xfca5a5),
        BtnKind::Warn => (0x3a2f1a, 0x4a3c22, 0xfcd34d),
        BtnKind::Success => (0x143a2c, 0x1c4d3a, 0x86efac),
        BtnKind::Ghost => (0x171a21, 0x20242d, 0x9aa3b2),
    };
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .h(z(28.))
        .px(z(10.))
        .rounded(z(6.))
        .bg(rgb(bg))
        .cursor_pointer()
        .hover(move |s| s.bg(rgb(hover)))
        .on_click(cx.listener(move |this, _, window, cx| on_click(this, window, cx)))
        .child(
            div()
                .text_size(z(12.))
                .text_color(rgb(fg))
                .child(label.into()),
        )
        .into_any_element()
}

fn chip(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    cx: &mut Context<PrototypeApp>,
    on_click: impl Fn(&mut PrototypeApp, &mut Window, &mut Context<PrototypeApp>) + 'static,
) -> AnyElement {
    button(
        id,
        label,
        if active {
            BtnKind::Primary
        } else {
            BtnKind::Secondary
        },
        cx,
        on_click,
    )
}

fn card() -> Div {
    div()
        .flex()
        .flex_col()
        .gap(z(12.))
        .p(z(20.))
        .rounded(z(12.))
        .bg(rgb(0x171a21))
        .border_1()
        .border_color(rgb(0x2a2f3a))
}

fn heading(title: &'static str, subtitle: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(z(4.))
        .child(
            div()
                .text_size(z(24.))
                .text_color(rgb(0xf3f4f6))
                .child(title),
        )
        .child(
            div()
                .text_size(z(12.))
                .text_color(rgb(0x8b93a1))
                .child(subtitle.into()),
        )
}

fn section_label(text: impl Into<SharedString>) -> AnyElement {
    div()
        .text_size(z(14.))
        .text_color(rgb(0xf3f4f6))
        .child(text.into())
        .into_any_element()
}

fn stat_card(label: &'static str, value: impl Into<SharedString>, accent: u32) -> AnyElement {
    card()
        .min_w(z(150.))
        .flex_1()
        .gap(z(6.))
        .p(z(16.))
        .child(
            div()
                .text_size(z(12.))
                .text_color(rgb(0x8b93a1))
                .child(label),
        )
        .child(
            div()
                .text_size(z(24.))
                .text_color(rgb(accent))
                .child(value.into()),
        )
        .into_any_element()
}

fn badge(label: impl Into<SharedString>, fg: u32, bg: u32) -> AnyElement {
    div()
        .flex()
        .items_center()
        .flex_shrink_0()
        .px(z(7.))
        .py(z(2.))
        .rounded(z(5.))
        .bg(rgb(bg))
        .child(
            div()
                .text_size(z(11.))
                .text_color(rgb(fg))
                .child(label.into()),
        )
        .into_any_element()
}

fn kv_row(label: &'static str, value: impl Into<SharedString>) -> AnyElement {
    div()
        .flex()
        .items_start()
        .gap(z(10.))
        .child(
            div()
                .w(z(110.))
                .flex_shrink_0()
                .text_size(z(12.))
                .text_color(rgb(0x8b93a1))
                .child(label),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(z(12.))
                .text_color(rgb(0xbfdbfe))
                .child(value.into()),
        )
        .into_any_element()
}

fn event_color(kind: &str) -> u32 {
    if kind.contains("detection") {
        0xfbbf24
    } else if kind.contains("honeypot") {
        0x60a5fa
    } else if kind.contains("error") {
        0xf87171
    } else if kind.contains("proposal") || kind.contains("ai") {
        0xc084fc
    } else {
        0x9aa3b2
    }
}

fn severity_color(severity: &str) -> u32 {
    match severity {
        "critical" => 0xf87171,
        "high" => 0xfb923c,
        "medium" => 0xfbbf24,
        _ => 0x9aa3b2,
    }
}

fn status_color(status: &str) -> (u32, u32) {
    match status {
        "pending" => (0xfcd34d, 0x3a2f1a),
        "applied" => (0x86efac, 0x143a2c),
        "dismissed" | "rejected" => (0xfca5a5, 0x3a1d22),
        "adopted" => (0x93c5fd, 0x1e3a5f),
        "completed" => (0x86efac, 0x143a2c),
        "applying" => (0xc084fc, 0x2e1a47),
        "quarantined" => (0xfcd34d, 0x3a2f1a),
        "revoked" => (0xfca5a5, 0x3a1d22),
        _ => (0x9aa3b2, 0x20242d),
    }
}

fn status_label(status: &str) -> &'static str {
    match status {
        "pending" => "待决",
        "applied" => "已应用",
        "dismissed" => "已驳回",
        "adopted" => "已采纳",
        "rejected" => "已拒绝",
        "completed" => "已完成",
        "applying" => "处理中",
        "quarantined" => "隔离中",
        "revoked" => "已吊销",
        _ => "正常",
    }
}

/// 下载线路（参考 Argus）：自动 = Gitee → GitHub → 加速代理。
#[derive(Clone, Copy, PartialEq, Eq)]
enum UpdateRoute {
    Auto,
    Gitee,
    GitHub,
    Proxy,
}

impl UpdateRoute {
    fn label(self) -> &'static str {
        match self {
            Self::Auto => "自动",
            Self::Gitee => "Gitee 镜像",
            Self::GitHub => "GitHub",
            Self::Proxy => "加速代理",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Gitee => "gitee",
            Self::GitHub => "github",
            Self::Proxy => "proxy",
        }
    }
}

/// GitHub 加速代理前缀（与 Argus 预置一致，https + 末尾斜杠）。
#[derive(Clone, Copy, PartialEq, Eq)]
enum GitHubProxy {
    GhProxyCom,
    GhProxyOrg,
    GhFastTop,
}

impl GitHubProxy {
    fn label(self) -> &'static str {
        match self {
            Self::GhProxyCom => "gh-proxy.com",
            Self::GhProxyOrg => "gh-proxy.org",
            Self::GhFastTop => "ghfast.top",
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::GhProxyCom => "https://gh-proxy.com/",
            Self::GhProxyOrg => "https://gh-proxy.org/",
            Self::GhFastTop => "https://ghfast.top/",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Dashboard,
    Events,
    Firewall,
    Honeypot,
    AiAgent,
    Org,
    Ai,
    Review,
    Settings,
    Help,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    Look,
    Ai,
    Detect,
    Honeypot,
    Channels,
    About,
}

struct PrototypeApp {
    page: Page,
    settings_tab: SettingsTab,
    /// 从签名更新清单读取到的最新版版本号（未获取到前为 None）。
    latest_version: Option<String>,
    /// 正在后台查询版本号，避免重复点击并发请求。
    fetching: bool,
    /// 下载线路：只影响版本号查询走哪个源（原型不实际下载安装包）。
    route: UpdateRoute,
    /// GitHub 加速代理选项（预置与 Argus 一致）。
    proxy: GitHubProxy,
    status: String,
    /// 仪表盘：本机服务 /api/status 快照。
    dashboard: Option<DashboardData>,
    dashboard_loading: bool,
    dashboard_error: Option<String>,
    /// 界面缩放百分比（80–150，全局原子值用于所有尺寸）。
    zoom: u32,
    // ---- 全量快照（所有页面共用） ----
    events: Vec<EventRow>,
    rules: Vec<RuleRow>,
    proposals: Vec<ProposalRow>,
    feedback: Vec<FpRow>,
    exposure: ExposureData,
    fed: FedPanel,
    ai_agents: AiAgentsView,
    ai_runs: Vec<AiRunRow>,
    suggestions: Vec<SuggestionRow>,
    intel: Vec<IntelRow>,
    config: Option<serde_json::Value>,
    errors: Vec<String>,
    // ---- 交互状态 ----
    toast: String,
    toast_error: bool,
    event_detail: Option<i64>,
    proposal_filter: &'static str,
    proposal_dismiss: Option<i64>,
    agent_selected: Option<i64>,
    org_confirm_node: Option<String>,
    org_request_result: String,
    org_approval_result: String,
    review_selected: Option<i64>,
    review_priority: String,
    rule_dir_out: bool,
    rule_proto: u8,
    hp_kind: &'static str,
    settings_synced: bool,
    inputs: HashMap<&'static str, Entity<InputState>>,
    subscriptions: Vec<Subscription>,
    page_scroll: ScrollHandle,
}

impl PrototypeApp {
    fn new(cx: &mut Context<Self>) -> Self {
        let mut app = Self {
            page: Page::Dashboard,
            settings_tab: SettingsTab::About,
            latest_version: None,
            fetching: false,
            route: UpdateRoute::Auto,
            proxy: GitHubProxy::GhProxyCom,
            status: "准备获取最新版本…".into(),
            dashboard: None,
            dashboard_loading: false,
            dashboard_error: None,
            zoom: 100,
            events: Vec::new(),
            rules: Vec::new(),
            proposals: Vec::new(),
            feedback: Vec::new(),
            exposure: ExposureData::default(),
            fed: FedPanel::default(),
            ai_agents: AiAgentsView::default(),
            ai_runs: Vec::new(),
            suggestions: Vec::new(),
            intel: Vec::new(),
            config: None,
            errors: Vec::new(),
            toast: String::new(),
            toast_error: false,
            event_detail: None,
            proposal_filter: "",
            proposal_dismiss: None,
            agent_selected: None,
            org_confirm_node: None,
            org_request_result: String::new(),
            org_approval_result: String::new(),
            review_selected: None,
            review_priority: "P2".into(),
            rule_dir_out: false,
            rule_proto: 0,
            hp_kind: "ssh",
            settings_synced: false,
            inputs: HashMap::new(),
            subscriptions: Vec::new(),
            page_scroll: ScrollHandle::new(),
        };
        UI_ZOOM.store(100, Ordering::Relaxed);
        // 只查询版本号，不下载/安装；后续接入正式更新动作。
        app.refresh_latest_version(cx);
        app.refresh_all(cx);
        app
    }

    fn set_zoom(&mut self, next: u32, cx: &mut Context<Self>) {
        let next = next.clamp(80, 150);
        if self.zoom != next {
            self.zoom = next;
            UI_ZOOM.store(next, Ordering::Relaxed);
            cx.notify();
        }
    }

    fn schedule_poll(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = this.update(cx, |this, cx| {
                if matches!(this.page, Page::Dashboard | Page::Events | Page::AiAgent)
                    && !this.dashboard_loading
                {
                    this.refresh_all(cx);
                }
            });
        })
        .detach();
    }

    /// 一次刷新全部页面快照；首次进入页面/操作后也走同一通路。
    fn refresh_all(&mut self, cx: &mut Context<Self>) {
        if self.dashboard_loading {
            return;
        }
        self.dashboard_loading = true;
        if self.dashboard.is_none() {
            self.dashboard_error = None;
        }
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { fetch_all_data() });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                this.dashboard_loading = false;
                match result {
                    Ok(AllData {
                        dashboard,
                        events,
                        rules,
                        proposals,
                        feedback,
                        exposure,
                        fed,
                        ai_agents,
                        ai_runs,
                        suggestions,
                        intel,
                        config,
                        errors,
                    }) => {
                        this.dashboard = Some(dashboard);
                        this.events = events;
                        this.rules = rules;
                        this.proposals = proposals;
                        this.feedback = feedback;
                        this.exposure = exposure;
                        this.fed = fed;
                        this.ai_agents = ai_agents;
                        this.ai_runs = ai_runs;
                        this.suggestions = suggestions;
                        this.intel = intel;
                        this.config = config;
                        this.errors = errors;
                        this.dashboard_error = None;
                    }
                    Err(error) => {
                        this.dashboard_error = Some(error);
                    }
                }
                cx.notify();
                this.schedule_poll(cx);
            });
        })
        .detach();
    }

    /// 后台执行一次写操作，完成后 toast + 刷新快照。
    fn spawn_action<F>(&mut self, cx: &mut Context<Self>, action: F)
    where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        let task = cx.background_executor().spawn(async move { action() });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(message) => {
                        this.toast = message;
                        this.toast_error = false;
                    }
                    Err(error) => {
                        this.toast = format!("操作失败：{error}");
                        this.toast_error = true;
                    }
                }
                this.refresh_all(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn input_value(&self, key: &str, cx: &App) -> String {
        self.inputs
            .get(key)
            .map(|input| input.read(cx).value().to_string())
            .unwrap_or_default()
    }

    fn set_input(
        &mut self,
        key: &'static str,
        value: impl Into<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(input) = self.inputs.get(key).cloned() {
            let value = value.into();
            input.update(cx, |state, cx| {
                state.set_value(value, window, cx);
            });
        }
    }

    fn ensure_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.inputs.is_empty() {
            return;
        }
        for &(key, placeholder) in INPUTS {
            let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
            let subscription = cx.subscribe(
                &input,
                move |this: &mut PrototypeApp,
                      _: Entity<InputState>,
                      event: &InputEvent,
                      cx: &mut Context<PrototypeApp>| {
                    if matches!(event, InputEvent::Change) {
                        this.on_input_change(key, cx);
                    }
                },
            );
            self.inputs.insert(key, input);
            self.subscriptions.push(subscription);
        }
    }

    fn on_input_change(&mut self, _key: &'static str, cx: &mut Context<Self>) {
        cx.notify();
    }

    /// 配置首次到达后把输入框填上当前值（render 中有 Window）。
    fn sync_settings_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.settings_synced {
            return;
        }
        let Some(config) = self.config.clone() else {
            return;
        };
        self.settings_synced = true;
        let pairs: Vec<(&'static str, String)> = vec![
            ("set_ai_url", cfg_string(&config, &["ai", "base_url"])),
            ("set_ai_model", cfg_string(&config, &["ai", "model"])),
            (
                "set_ai_interval",
                cfg_u64(&config, &["ai", "analyze_interval_secs"]).to_string(),
            ),
            (
                "set_review_interval",
                cfg_u64(&config, &["ai", "review_interval_secs"]).to_string(),
            ),
            (
                "set_fp_days",
                (cfg_u64(&config, &["ai", "fp_suppress_secs"]) / 86_400).to_string(),
            ),
            (
                "set_detect_ports",
                cfg_u64(&config, &["detect", "scan_distinct_ports"]).to_string(),
            ),
            (
                "set_detect_hits",
                cfg_u64(&config, &["detect", "bruteforce_hits"]).to_string(),
            ),
            (
                "set_detect_window",
                cfg_u64(&config, &["detect", "window_secs"]).to_string(),
            ),
            (
                "set_api_port",
                cfg_u64(&config, &["api", "port"]).to_string(),
            ),
            (
                "set_syslog_target",
                cfg_string(&config, &["syslog", "target"]),
            ),
            ("set_notify_url", cfg_string(&config, &["notify", "url"])),
            (
                "set_exposure_secs",
                cfg_u64(&config, &["exposure", "auto_scan_secs"]).to_string(),
            ),
        ];
        for (key, value) in pairs {
            self.set_input(key, value, window, cx);
        }
    }

    fn text_input(&self, key: &'static str, _cx: &mut Context<Self>) -> AnyElement {
        match self.inputs.get(key) {
            Some(input) => Input::new(input)
                .h(z(32.))
                .w_full()
                .text_size(z(13.))
                .rounded(z(6.))
                .bg(rgb(0x20242d))
                .text_color(rgb(0xe5e7eb))
                .into_any_element(),
            None => div().h(z(32.)).w_full().into_any_element(),
        }
    }

    fn config_bool(&self, path: &[&str]) -> bool {
        self.config
            .as_ref()
            .map(|c| cfg_bool(c, path))
            .unwrap_or(false)
    }

    fn config_string(&self, path: &[&str]) -> String {
        self.config
            .as_ref()
            .map(|c| cfg_string(c, path))
            .unwrap_or_default()
    }

    fn config_f64(&self, path: &[&str]) -> f64 {
        self.config
            .as_ref()
            .map(|c| cfg_f64(c, path))
            .unwrap_or(0.0)
    }

    fn config_string_mut(
        &mut self,
        path: &[&str],
        value: impl Into<String>,
        cx: &mut Context<Self>,
    ) {
        if let Some(config) = self.config.as_mut()
            && let Some(slot) = cfg_path_mut(config, path)
        {
            *slot = serde_json::json!(value.into());
            cx.notify();
        }
    }

    fn toggle_config_bool(&mut self, path: &[&str], cx: &mut Context<Self>) {
        let next = !self.config_bool(path);
        if let Some(config) = self.config.as_mut()
            && let Some(slot) = cfg_path_mut(config, path)
        {
            *slot = serde_json::json!(next);
            cx.notify();
        }
    }

    fn set_config_choice(
        &mut self,
        path: &[&str],
        value: impl Into<String>,
        cx: &mut Context<Self>,
    ) {
        self.config_string_mut(path, value, cx);
    }

    fn refresh_latest_version(&mut self, cx: &mut Context<Self>) {
        if self.fetching {
            return;
        }
        self.fetching = true;
        self.status = format!(
            "正在获取最新版本（{} / {}）…",
            self.route.label(),
            self.proxy.label()
        );
        cx.notify();
        let route = self.route;
        let proxy = self.proxy;
        let task = cx
            .background_executor()
            .spawn(async move { fetch_latest_version(route, proxy) });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                this.fetching = false;
                match result {
                    Ok(version) => {
                        let newer = match (parse_version(&version), parse_version(LOCAL_VERSION)) {
                            (Some(latest), Some(local)) => latest > local,
                            _ => false,
                        };
                        this.status = if newer {
                            format!("发现新版本 v{version}（原型阶段只报告版本，不自动更新）")
                        } else {
                            format!("当前已是最新版本 v{LOCAL_VERSION}")
                        };
                        this.latest_version = Some(version);
                    }
                    Err(error) => {
                        this.status = format!("获取最新版失败：{error}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        let nav = [
            (Page::Dashboard, "⌂  仪表盘"),
            (Page::Events, "≡  事件"),
            (Page::Firewall, "⛨  防火墙"),
            (Page::Honeypot, "◉  蜜罐"),
            (Page::AiAgent, "◆  AI 攻击面"),
            (Page::Org, "⇄  组织"),
            (Page::Ai, "✦  AI 助手"),
            (Page::Review, "☰  评审"),
            (Page::Settings, "⚙  设置"),
            (Page::Help, "?  帮助"),
        ];
        let mut items: Vec<AnyElement> = Vec::new();
        for (page, label) in nav {
            items.push(self.nav_button(page, label, cx));
        }

        div()
            .flex()
            .flex_col()
            .w(z(220.))
            .h_full()
            .flex_shrink_0()
            .bg(rgb(0x121419))
            .border_1()
            .border_color(rgb(0x242832))
            .px(z(14.))
            .py(z(20.))
            .gap(z(6.))
            // 品牌区：安全中心左侧不再放版本号
            .child(
                div()
                    .flex()
                    .flex_col()
                    .px(z(8.))
                    .pb(z(14.))
                    .gap(z(2.))
                    .child(
                        div()
                            .text_size(z(20.))
                            .text_color(rgb(0xf3f4f6))
                            .child("AI-SafeGuard"),
                    )
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x8b93a1))
                            .child("安全中心"),
                    ),
            )
            .children(items)
            // 版本号放在帮助下面，点击跳转 设置 → 关于
            .child(
                div()
                    .id("sidebar-version")
                    .flex()
                    .items_center()
                    .w_full()
                    .h(z(30.))
                    .px(z(12.))
                    .mt(z(2.))
                    .rounded(z(8.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(0x1f2430)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.page = Page::Settings;
                        this.settings_tab = SettingsTab::About;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x6b7280))
                            .child(format!("v{LOCAL_VERSION}")),
                    ),
            )
            .child(div().flex_1())
            // 界面缩放（参考 Argus：80–150%，步进 10%）
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .w_full()
                    .px(z(6.))
                    .py(z(4.))
                    .child(
                        div()
                            .id("zoom-out")
                            .flex()
                            .items_center()
                            .justify_center()
                            .w(z(28.))
                            .h(z(26.))
                            .rounded(z(6.))
                            .bg(rgb(0x20242d))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x2a3140)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_zoom(this.zoom.saturating_sub(10), cx);
                            }))
                            .child(div().text_size(z(14.)).text_color(rgb(0xbfdbfe)).child("−")),
                    )
                    .child(
                        div()
                            .text_size(z(11.))
                            .text_color(rgb(0x8b93a1))
                            .child(format!("{}%", self.zoom)),
                    )
                    .child(
                        div()
                            .id("zoom-in")
                            .flex()
                            .items_center()
                            .justify_center()
                            .w(z(28.))
                            .h(z(26.))
                            .rounded(z(6.))
                            .bg(rgb(0x20242d))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x2a3140)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_zoom((this.zoom + 10).min(150), cx);
                            }))
                            .child(div().text_size(z(14.)).text_color(rgb(0xbfdbfe)).child("+")),
                    ),
            )
            .child(
                div()
                    .px(z(10.))
                    .py(z(6.))
                    .text_size(z(11.))
                    .text_color(rgb(0x6b7280))
                    .child("GPUI Kit 独立原型"),
            )
    }

    fn nav_button(&self, page: Page, label: &'static str, cx: &mut Context<Self>) -> AnyElement {
        let active = self.page == page;
        div()
            .id(SharedString::from(format!("nav-{label}")))
            .flex()
            .items_center()
            .w_full()
            .h(z(36.))
            .px(z(12.))
            .rounded(z(8.))
            .bg(if active { rgb(0x242a36) } else { rgb(0x121419) })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x1c212c)))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.page = page;
                this.page_scroll.set_offset(point(px(0.), px(0.)));
                this.refresh_all(cx);
                cx.notify();
            }))
            .child(
                div()
                    .text_size(z(14.))
                    .text_color(if active { rgb(0xf9fafb) } else { rgb(0x9aa3b2) })
                    .child(label),
            )
            .into_any_element()
    }

    fn tab_button(
        &self,
        tab: SettingsTab,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let active = self.settings_tab == tab;
        div()
            .id(SharedString::from(format!("settings-tab-{label}")))
            .flex()
            .items_center()
            .justify_center()
            .h(z(32.))
            .px(z(14.))
            .rounded(z(8.))
            .bg(if active { rgb(0x2563eb) } else { rgb(0x171a21) })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x2a3140)))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.settings_tab = tab;
                cx.notify();
            }))
            .child(
                div()
                    .text_size(z(13.))
                    .text_color(if active { rgb(0xffffff) } else { rgb(0x9aa3b2) })
                    .child(label),
            )
            .into_any_element()
    }

    fn route_chip(&self, route: UpdateRoute, cx: &mut Context<Self>) -> AnyElement {
        let active = self.route == route;
        div()
            .id(SharedString::from(format!("update-route-{}", route.code())))
            .flex()
            .items_center()
            .justify_center()
            .h(z(28.))
            .px(z(10.))
            .rounded(z(6.))
            .bg(if active { rgb(0x1d4ed8) } else { rgb(0x20242d) })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x2a3140)))
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.route == route {
                    return;
                }
                this.route = route;
                if this.fetching {
                    this.status = "已切换下载线路，请等待当前查询结束后点击「更新」".into();
                    cx.notify();
                } else {
                    this.refresh_latest_version(cx);
                }
            }))
            .child(
                div()
                    .text_size(z(12.))
                    .text_color(if active { rgb(0xffffff) } else { rgb(0x9aa3b2) })
                    .child(route.label()),
            )
            .into_any_element()
    }

    fn proxy_chip(&self, proxy: GitHubProxy, cx: &mut Context<Self>) -> AnyElement {
        let active = self.proxy == proxy;
        div()
            .id(SharedString::from(format!(
                "github-proxy-{}",
                proxy.label()
            )))
            .flex()
            .items_center()
            .justify_center()
            .h(z(28.))
            .px(z(10.))
            .rounded(z(6.))
            .bg(if active { rgb(0x1d4ed8) } else { rgb(0x20242d) })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x2a3140)))
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.proxy == proxy {
                    return;
                }
                this.proxy = proxy;
                if this.fetching {
                    this.status = "已切换加速代理，请等待当前查询结束后点击「更新」".into();
                    cx.notify();
                } else {
                    this.refresh_latest_version(cx);
                }
            }))
            .child(
                div()
                    .text_size(z(12.))
                    .text_color(if active { rgb(0xffffff) } else { rgb(0x9aa3b2) })
                    .child(proxy.label()),
            )
            .into_any_element()
    }

    fn settings_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let tabs = [
            (SettingsTab::Look, "外观"),
            (SettingsTab::Ai, "AI 分析"),
            (SettingsTab::Detect, "检测与感知"),
            (SettingsTab::Honeypot, "蜜罐与执行"),
            (SettingsTab::Channels, "通道与告警"),
            (SettingsTab::About, "关于"),
        ];
        let mut tab_items: Vec<AnyElement> = Vec::new();
        for (tab, label) in tabs {
            tab_items.push(self.tab_button(tab, label, cx));
        }
        let body: AnyElement = match self.settings_tab {
            SettingsTab::Look => self.settings_look_page(cx),
            SettingsTab::Ai => self.settings_ai_page(cx),
            SettingsTab::Detect => self.settings_detect_page(cx),
            SettingsTab::Honeypot => self.settings_honeypot_page(cx),
            SettingsTab::Channels => self.settings_channels_page(cx),
            SettingsTab::About => self.about_card(cx),
        };
        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap(z(18.))
            .child(
                div()
                    .text_size(z(24.))
                    .text_color(rgb(0xf3f4f6))
                    .child("设置"),
            )
            .child(div().flex().flex_wrap().gap(z(8.)).children(tab_items))
            .child(body)
            .into_any_element()
    }

    fn toggle_row(
        &self,
        label: &'static str,
        description: &'static str,
        path: &'static [&'static str],
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let on = self.config_bool(path);
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap(z(12.))
            .p(z(12.))
            .rounded(z(8.))
            .bg(rgb(0x13161c))
            .border_1()
            .border_color(rgb(0x222733))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(z(2.))
                    .min_w_0()
                    .flex_1()
                    .child(
                        div()
                            .text_size(z(13.))
                            .text_color(rgb(0xf3f4f6))
                            .child(label),
                    )
                    .child(
                        div()
                            .text_size(z(11.))
                            .text_color(rgb(0x8b93a1))
                            .child(description),
                    ),
            )
            .child(chip(
                SharedString::from(format!("toggle-{label}")),
                if on { "已开启" } else { "已关闭" },
                on,
                cx,
                move |this, _, cx| this.toggle_config_bool(path, cx),
            ))
            .into_any_element()
    }

    fn settings_save_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap(z(12.))
            .p(z(14.))
            .rounded(z(10.))
            .bg(rgb(0x13161c))
            .border_1()
            .border_color(rgb(0x222733))
            .child(div().text_size(z(11.)).text_color(rgb(0x6b7280)).child(
                "修改后点击保存：写入 config.toml 并热生效（标注「需重启」的项重启后生效）。",
            ))
            .child(button(
                "settings-save",
                "保存设置",
                BtnKind::Primary,
                cx,
                |this, _, cx| this.save_settings(cx),
            ))
            .into_any_element()
    }

    fn save_settings(&mut self, cx: &mut Context<Self>) {
        let Some(mut config) = self.config.clone() else {
            self.toast = "配置尚未加载：请先刷新".into();
            self.toast_error = true;
            cx.notify();
            return;
        };
        let result: Result<(), String> = (|| {
            let parse_u64 = |label: &str, value: &str| {
                value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("{label} 必须是整数"))
            };
            let ai_url = self.input_value("set_ai_url", cx).trim().to_string();
            let ai_model = self.input_value("set_ai_model", cx).trim().to_string();
            let analyze_interval =
                parse_u64("自动分析间隔", &self.input_value("set_ai_interval", cx))?;
            let review_interval =
                parse_u64("自审间隔", &self.input_value("set_review_interval", cx))?;
            let fp_days = parse_u64("误报抑制天数", &self.input_value("set_fp_days", cx))?;
            let detect_ports = self
                .input_value("set_detect_ports", cx)
                .trim()
                .parse::<u32>()
                .map_err(|_| "扫描端口阈值必须是整数".to_string())?;
            let detect_hits = self
                .input_value("set_detect_hits", cx)
                .trim()
                .parse::<u32>()
                .map_err(|_| "暴力探测次数阈值必须是整数".to_string())?;
            let detect_window = self
                .input_value("set_detect_window", cx)
                .trim()
                .parse::<i64>()
                .map_err(|_| "判定窗口必须是整数".to_string())?;
            let api_port = self
                .input_value("set_api_port", cx)
                .trim()
                .parse::<u16>()
                .map_err(|_| "API 端口必须是 1-65535".to_string())?;
            if api_port == 0 {
                return Err("API 端口必须是 1-65535".into());
            }
            let syslog_target = self.input_value("set_syslog_target", cx).trim().to_string();
            let notify_url = self.input_value("set_notify_url", cx).trim().to_string();
            let exposure_secs =
                parse_u64("定时扫描间隔", &self.input_value("set_exposure_secs", cx))?;
            cfg_set_str(&mut config, &["ai", "base_url"], ai_url)?;
            cfg_set_str(&mut config, &["ai", "model"], ai_model)?;
            cfg_set(
                &mut config,
                &["ai", "analyze_interval_secs"],
                analyze_interval,
            )?;
            cfg_set(
                &mut config,
                &["ai", "review_interval_secs"],
                review_interval,
            )?;
            cfg_set(&mut config, &["ai", "fp_suppress_secs"], fp_days * 86_400)?;
            cfg_set(
                &mut config,
                &["detect", "scan_distinct_ports"],
                detect_ports,
            )?;
            cfg_set(&mut config, &["detect", "bruteforce_hits"], detect_hits)?;
            cfg_set(&mut config, &["detect", "window_secs"], detect_window)?;
            cfg_set(&mut config, &["api", "port"], api_port)?;
            cfg_set_str(&mut config, &["syslog", "target"], syslog_target)?;
            cfg_set_str(&mut config, &["notify", "url"], notify_url)?;
            cfg_set(&mut config, &["exposure", "auto_scan_secs"], exposure_secs)?;
            Ok(())
        })();
        if let Err(error) = result {
            self.toast = error;
            self.toast_error = true;
            cx.notify();
            return;
        }
        self.config = Some(config.clone());
        self.spawn_action(cx, move || {
            let api = ApiClient::local()?;
            api.post("/api/config", config)?;
            Ok("设置已保存并生效".into())
        });
    }

    fn setting_card(
        &self,
        title: &'static str,
        hint: &'static str,
        children: Vec<impl IntoElement>,
    ) -> AnyElement {
        let mut root = card().child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(section_label(title))
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child(hint),
                ),
        );
        for child in children {
            root = root.child(child);
        }
        root.into_any_element()
    }

    fn settings_look_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.config_string(&["ui", "theme"]);
        let language = self.config_string(&["ui", "language"]);
        let font_scale = self.config_f64(&["ui", "font_scale"]);
        let mut theme_items: Vec<AnyElement> = Vec::new();
        for (value, label) in [
            ("deep_blue", "深蓝（默认）"),
            ("light", "浅色"),
            ("warm", "暖色"),
            ("contrast", "高对比"),
        ] {
            theme_items.push(chip(
                SharedString::from(format!("theme-{value}")),
                label,
                theme == value,
                cx,
                move |this, _, cx| this.set_config_choice(&["ui", "theme"], value, cx),
            ));
        }
        let mut lang_items: Vec<AnyElement> = Vec::new();
        for (value, label) in [("zh", "中文（默认）"), ("en", "English")] {
            lang_items.push(chip(
                SharedString::from(format!("language-{value}")),
                label,
                language == value,
                cx,
                move |this, _, cx| this.set_config_choice(&["ui", "language"], value, cx),
            ));
        }
        let mut scale_items: Vec<AnyElement> = Vec::new();
        for (value, label) in [
            (0.95f64, "紧凑 0.95"),
            (1.15, "舒适 1.15"),
            (1.35, "大 1.35"),
            (1.55, "特大 1.55"),
        ] {
            scale_items.push(chip(
                SharedString::from(format!("font-scale-{value}")),
                label,
                (font_scale - value).abs() < 0.01,
                cx,
                move |this, _, cx| {
                    if let Some(config) = this.config.as_mut()
                        && let Some(slot) = cfg_path_mut(config, &["ui", "font_scale"])
                    {
                        *slot = serde_json::json!(value);
                    }
                    cx.notify();
                },
            ));
        }
        let children = vec![
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(
                    div()
                        .w(z(120.))
                        .text_size(z(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("配色方案"),
                )
                .children(theme_items)
                .into_any_element(),
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(
                    div()
                        .w(z(120.))
                        .text_size(z(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("界面语言"),
                )
                .children(lang_items)
                .into_any_element(),
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(
                    div()
                        .w(z(120.))
                        .text_size(z(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("字号缩放"),
                )
                .children(scale_items)
                .into_any_element(),
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child("以上配置写入 config.toml，由桌面端主界面读取。GPUI 原型固定使用深色主题；界面缩放请用左下角 − / % / +（80–150%，步进 10%，实时生效）。")
                .into_any_element(),
        ];
        let mut root = div().flex().flex_col().gap(z(14.));
        root = root.child(self.setting_card("外观", "主题 / 语言 / 字号", children));
        root = root.child(self.settings_save_bar(cx));
        root.into_any_element()
    }

    fn settings_ai_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let protocol = self.config_string(&["ai", "api_protocol"]);
        let severity = self.config_string(&["ai", "auto_apply_min_severity"]);
        let mut proto_items: Vec<AnyElement> = Vec::new();
        for (value, label) in [
            ("chat", "OpenAI Chat"),
            ("responses", "OpenAI Responses"),
            ("anthropic", "Anthropic Messages"),
        ] {
            proto_items.push(chip(
                SharedString::from(format!("ai-protocol-{value}")),
                label,
                protocol == value || (protocol.is_empty() && value == "chat"),
                cx,
                move |this, _, cx| this.set_config_choice(&["ai", "api_protocol"], value, cx),
            ));
        }
        let mut severity_items: Vec<AnyElement> = Vec::new();
        for (value, label) in [
            ("low", "low"),
            ("medium", "medium"),
            ("high", "high"),
            ("critical", "critical"),
        ] {
            severity_items.push(chip(
                SharedString::from(format!("ai-severity-{value}")),
                label,
                severity == value,
                cx,
                move |this, _, cx| {
                    this.set_config_choice(&["ai", "auto_apply_min_severity"], value, cx)
                },
            ));
        }
        let key_source = self
            .dashboard
            .as_ref()
            .map(|d| d.ai.key_source.clone())
            .unwrap_or_default();
        let toggle_children = vec![
            self.toggle_row(
                "启用 AI 分析",
                "把可疑事件交给大模型分析并产出建议",
                &["ai", "enabled"],
                cx,
            ),
            self.toggle_row(
                "自动应用建议",
                "达到最低严重度的建议自动灰度应用（默认关闭）",
                &["ai", "auto_apply"],
                cx,
            ),
        ];
        let settings_children = vec![
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(
                    div()
                        .w(z(120.))
                        .text_size(z(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("协议模板"),
                )
                .children(proto_items)
                .into_any_element(),
            div()
                .flex()
                .items_end()
                .gap(z(12.))
                .child(field("API 地址（端点根 URL）", self.text_input("set_ai_url", cx), 0.))
                .child(field("模型", self.text_input("set_ai_model", cx), 260.))
                .into_any_element(),
            div()
                .flex()
                .items_end()
                .gap(z(12.))
                .child(field(
                    "自动分析间隔（秒）",
                    self.text_input("set_ai_interval", cx),
                    0.,
                ))
                .child(field(
                    "自审间隔（秒）",
                    self.text_input("set_review_interval", cx),
                    0.,
                ))
                .child(field(
                    "误报抑制时长（天）",
                    self.text_input("set_fp_days", cx),
                    0.,
                ))
                .into_any_element(),
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(
                    div()
                        .w(z(120.))
                        .text_size(z(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("自动应用最低严重度"),
                )
                .children(severity_items)
                .into_any_element(),
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child(format!(
                    "当前 Key 来源：{}。API Key 不写入配置文件，请通过环境变量 AISAFEGUARD_AI_KEY 或凭据管理器配置。",
                    if key_source.is_empty() { "未知" } else { key_source.as_str() }
                ))
                .into_any_element(),
        ];
        let mut root = div().flex().flex_col().gap(z(14.));
        root =
            root.child(self.setting_card("AI 分析", "模型 / 频率 / 自动应用", settings_children));
        root = root.child(self.setting_card("开关", "", toggle_children));
        root = root.child(self.settings_save_bar(cx));
        root.into_any_element()
    }

    fn settings_detect_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let toggles = vec![
            self.toggle_row(
                "启用本地检测（快路径）",
                "蜜罐命中后按窗口阈值判定扫描 / 暴力探测",
                &["detect", "enabled"],
                cx,
            ),
            self.toggle_row(
                "检测触发后自动封禁",
                "TTL 到期自动解封；内网与回环地址永不自动封禁",
                &["detect", "auto_block"],
                cx,
            ),
            self.toggle_row(
                "启用采样捕获",
                "真实流量被动观测（需驱动 / 提权，重启生效）",
                &["detect", "capture", "enabled"],
                cx,
            ),
            self.toggle_row(
                "HTTP 提示解析",
                "full 捕获时解析 HTTP 方法 / 路径 / UA",
                &["detect", "l7", "enabled"],
                cx,
            ),
            self.toggle_row(
                "JA3 客户端指纹",
                "TLS ClientHello 可见时产出 JA3",
                &["detect", "l7", "ja3"],
                cx,
            ),
            self.toggle_row(
                "JA4 客户端指纹",
                "FoxIO JA4 指纹（默认关闭）",
                &["detect", "l7", "ja4"],
                cx,
            ),
            self.toggle_row(
                "启用规则匹配",
                "本地规则包匹配（默认关闭）",
                &["detect", "rules", "enabled"],
                cx,
            ),
            self.toggle_row(
                "规则命中自动封禁",
                "默认只告警；开启后仍受内网保护与误报抑制约束",
                &["detect", "rules", "auto_block"],
                cx,
            ),
        ];
        let mut toggle_children = Vec::new();
        for toggle in toggles {
            toggle_children.push(toggle);
        }
        let threshold_children = vec![
            div()
                .flex()
                .items_end()
                .gap(z(12.))
                .child(field("扫描端口数阈值", self.text_input("set_detect_ports", cx), 0.))
                .child(field("暴力探测次数阈值", self.text_input("set_detect_hits", cx), 0.))
                .child(field("判定窗口（秒）", self.text_input("set_detect_window", cx), 0.))
                .into_any_element(),
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child("其余阈值（慢扫描 / TTL / 捕获参数）在 config.toml [detect] 中调整，保存后即时生效。")
                .into_any_element(),
        ];
        let rules = self
            .dashboard
            .as_ref()
            .map(|d| d.rules.clone())
            .unwrap_or_default();
        let intel = self
            .dashboard
            .as_ref()
            .map(|d| d.intel.clone())
            .unwrap_or_default();
        let mut status_children = vec![
            kv_row(
                "规则引擎",
                format!(
                    "{} · 已加载 {} 条{}",
                    if rules.enabled {
                        "已启用"
                    } else {
                        "未启用"
                    },
                    rules.rule_count,
                    if rules.note.is_empty() {
                        String::new()
                    } else {
                        format!(" · {}", rules.note)
                    }
                ),
            ),
            kv_row(
                "规则包路径",
                if rules.path.is_empty() {
                    "未配置（默认关闭）".to_string()
                } else {
                    rules.path.clone()
                },
            ),
            kv_row(
                "情报订阅",
                format!(
                    "在库 {} 条 · 上次拉取：{}",
                    intel.entries,
                    match intel.last_fetch_ts {
                        Some(ts) => format!(
                            "{}（{}）",
                            format_relative_time(ts),
                            if intel.last_fetch_ok {
                                "成功"
                            } else {
                                "失败"
                            }
                        ),
                        None => "尚未拉取".to_string(),
                    }
                ),
            ),
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(button(
                    "intel-refresh",
                    "手动拉取一轮",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| {
                        this.spawn_action(cx, || {
                            let api = ApiClient::local()?;
                            let value = api.post("/api/intel/refresh", Value::Null)?;
                            Ok(value["message"]
                                .as_str()
                                .unwrap_or("情报刷新已开始")
                                .to_string())
                        });
                    },
                ))
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child("拉取间隔默认 6 小时；结果稍后进入事件流 / 防火墙规则。"),
                )
                .into_any_element(),
        ];
        status_children.push(intel_card(&self.intel));
        let mut root = div().flex().flex_col().gap(z(14.));
        root = root.child(self.setting_card(
            "本地检测与感知",
            "快路径 / 采样捕获 / L7 / 规则包",
            toggle_children,
        ));
        root = root.child(self.setting_card("检测阈值", "扫描 / 暴力探测", threshold_children));
        root = root.child(self.setting_card("运行状态", "只读观测", status_children));
        root = root.child(self.settings_save_bar(cx));
        root.into_any_element()
    }

    fn settings_honeypot_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let toggles = vec![
            self.toggle_row(
                "启用蜜罐总闸",
                "关闭后所有监听器停止绑定（需重启）",
                &["honeypot", "enabled"],
                cx,
            ),
            self.toggle_row(
                "SSH 假 Shell",
                "开启后 SSH 监听器认证后进入命令仿真会话",
                &["honeypot", "shell", "enabled"],
                cx,
            ),
            self.toggle_row(
                "Telnet 假 Shell",
                "开启后 telnet 监听器进入命令仿真会话",
                &["honeypot", "shell", "telnet_enabled"],
                cx,
            ),
            self.toggle_row(
                "凭据采集",
                "用户名 / 口令对以加盐哈希入库，明文永不落盘",
                &["honeypot", "credentials", "enabled"],
                cx,
            ),
            self.toggle_row(
                "蜜饵 Canary",
                "HTTP 蜜罐内置 /backup.zip 等诱饵资源（默认关，需重启）",
                &["honeypot", "canary", "enabled"],
                cx,
            ),
            self.toggle_row(
                "AI Agent 诱饵网关",
                "llmapi 监听器捕获 Agent 模型 / key / 框架（默认关）",
                &["honeypot", "ai_agent", "enabled"],
                cx,
            ),
            self.toggle_row(
                "蜜罐模板",
                "按模板目录生成假业务系统监听器（默认关，需重启）",
                &["honeypot", "templates", "enabled"],
                cx,
            ),
        ];
        let mut root = div().flex().flex_col().gap(z(14.));
        root = root.child(self.setting_card(
            "蜜罐与执行",
            "总闸 / 假 Shell / 凭据 / 蜜饵 / AI 网关",
            toggles,
        ));
        root = root.child(
            card().child(section_label("监听器")).child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x9aa3b2))
                            .child("监听器配置、启停与添加在「蜜罐」页管理（热切换，立即生效并写入 config.toml）。"),
                    )
                    .child(button(
                        "settings-goto-honeypot",
                        "前往蜜罐页",
                        BtnKind::Secondary,
                        cx,
                        |this, _, cx| {
                            this.page = Page::Honeypot;
                            this.page_scroll.set_offset(point(px(0.), px(0.)));
                            this.refresh_all(cx);
                            cx.notify();
                        },
                    )),
            ),
        );
        root = root.child(self.settings_save_bar(cx));
        root.into_any_element()
    }

    fn settings_channels_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let syslog_protocol = self.config_string(&["syslog", "protocol"]);
        let notify_severity = self.config_string(&["notify", "min_severity"]);
        let mut syslog_items: Vec<AnyElement> = Vec::new();
        for (value, label) in [("udp", "UDP (RFC 5426)"), ("tcp", "TCP（换行分帧）")] {
            syslog_items.push(chip(
                SharedString::from(format!("syslog-protocol-{value}")),
                label,
                syslog_protocol == value,
                cx,
                move |this, _, cx| this.set_config_choice(&["syslog", "protocol"], value, cx),
            ));
        }
        let mut notify_items: Vec<AnyElement> = Vec::new();
        for (value, label) in [
            ("error", "error"),
            ("warning", "warning"),
            ("notice", "notice"),
            ("info", "info"),
        ] {
            notify_items.push(chip(
                SharedString::from(format!("notify-severity-{value}")),
                label,
                notify_severity == value,
                cx,
                move |this, _, cx| this.set_config_choice(&["notify", "min_severity"], value, cx),
            ));
        }
        let api_children = vec![
            self.toggle_row(
                "启用本地 API",
                "仅监听 127.0.0.1，使用 Bearer token 鉴权",
                &["api", "enabled"],
                cx,
            ),
            field(
                "API 端口（需重启）",
                self.text_input("set_api_port", cx),
                180.,
            )
            .into_any_element(),
        ];
        let syslog_children = vec![
            self.toggle_row(
                "转发到收集器",
                "RFC 5424；事件总线副本，best-effort 不阻塞引擎",
                &["syslog", "enabled"],
                cx,
            ),
            div()
                .flex()
                .items_end()
                .gap(z(12.))
                .child(field(
                    "收集器地址",
                    self.text_input("set_syslog_target", cx),
                    260.,
                ))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(z(6.))
                        .child(
                            div()
                                .text_size(z(11.))
                                .text_color(rgb(0x8b93a1))
                                .child("传输协议"),
                        )
                        .child(div().flex().gap(z(6.)).children(syslog_items)),
                )
                .into_any_element(),
        ];
        let notify_children = vec![
            self.toggle_row(
                "推送告警（Webhook）",
                "POST JSON 到接收端；失败丢弃并限频留痕",
                &["notify", "enabled"],
                cx,
            ),
            field("接收端 URL", self.text_input("set_notify_url", cx), 0.)
                .into_any_element(),
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(
                    div()
                        .w(z(120.))
                        .text_size(z(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("最低严重度"),
                )
                .children(notify_items)
                .into_any_element(),
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child("严重度口径：detection / 封禁 = warning，蜜罐命中 / AI 建议 = notice，例行流水 = info。")
                .into_any_element(),
        ];
        let exposure_children = vec![
            field(
                "定时扫描间隔（秒），0 = 仅手动扫描",
                self.text_input("set_exposure_secs", cx),
                220.,
            ),
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child("0 = 仅手动扫描；300-86400 秒 = 定时扫描并入库，供 AI 分析与 API 查询。"),
        ];
        let mut root = div().flex().flex_col().gap(z(14.));
        root = root.child(self.setting_card("API 服务", "本地回环", api_children));
        root = root.child(self.setting_card("远程日志（syslog）", "RFC 5424", syslog_children));
        root = root.child(self.setting_card("告警通知（Webhook）", "POST JSON", notify_children));
        root = root.child(self.setting_card("暴露面自动扫描", "默认仅手动", exposure_children));
        root = root.child(self.settings_save_bar(cx));
        root.into_any_element()
    }
    fn about_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let latest_text = match &self.latest_version {
            Some(version) => format!("v{version}"),
            None if self.fetching => "获取中…".to_string(),
            None => "未获取".to_string(),
        };
        let mut route_items: Vec<AnyElement> = Vec::new();
        for route in [
            UpdateRoute::Auto,
            UpdateRoute::Gitee,
            UpdateRoute::GitHub,
            UpdateRoute::Proxy,
        ] {
            route_items.push(self.route_chip(route, cx));
        }
        let mut proxy_items: Vec<AnyElement> = Vec::new();
        for proxy in [
            GitHubProxy::GhProxyCom,
            GitHubProxy::GhProxyOrg,
            GitHubProxy::GhFastTop,
        ] {
            proxy_items.push(self.proxy_chip(proxy, cx));
        }
        let repo_button = link_button("open-github-repo", "打开仓库", GITHUB_REPO_URL, cx);
        let releases_button =
            link_button("open-github-releases", "Releases", GITHUB_RELEASES_URL, cx);
        div()
            .flex()
            .flex_col()
            .p(z(24.))
            .gap(z(18.))
            .rounded(z(12.))
            .bg(rgb(0x171a21))
            .border_1()
            .border_color(rgb(0x2a2f3a))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(z(4.))
                    .child(
                        div()
                            .text_size(z(18.))
                            .text_color(rgb(0xf3f4f6))
                            .child("AI-SafeGuard 安全中心"),
                    )
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x8b93a1))
                            .child("GPUI Kit 独立原型 · Windows"),
                    ),
            )
            .child(div().h(z(1.)).w_full().bg(rgb(0x2a2f3a)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(z(14.))
                            .text_color(rgb(0x9aa3b2))
                            .child("本机"),
                    )
                    .child(
                        div()
                            .text_size(z(16.))
                            .text_color(rgb(0xf3f4f6))
                            .child(format!("v{LOCAL_VERSION}")),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(z(14.))
                            .text_color(rgb(0x9aa3b2))
                            .child("最新版"),
                    )
                    .child(
                        div()
                            .text_size(z(16.))
                            .text_color(rgb(0x60a5fa))
                            .child(latest_text),
                    ),
            )
            .child(div().h(z(1.)).w_full().bg(rgb(0x2a2f3a)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(14.))
                    .child(
                        div()
                            .id("update-button")
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(z(36.))
                            .w(z(120.))
                            .rounded(z(8.))
                            .bg(rgb(0x2563eb))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x3b82f6)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_latest_version(cx);
                            }))
                            .child(
                                div()
                                    .text_size(z(14.))
                                    .text_color(rgb(0xffffff))
                                    .child("更新"),
                            ),
                    )
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x9aa3b2))
                            .child(self.status.clone()),
                    ),
            )
            .child(div().h(z(1.)).w_full().bg(rgb(0x2a2f3a)))
            // 下载线路 / GitHub 加速代理（参考 Argus 的更新设置）
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(10.))
                    .child(
                        div()
                            .w(z(110.))
                            .text_size(z(13.))
                            .text_color(rgb(0x9aa3b2))
                            .child("下载线路"),
                    )
                    .children(route_items),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(10.))
                    .child(
                        div()
                            .w(z(110.))
                            .text_size(z(13.))
                            .text_color(rgb(0x9aa3b2))
                            .child("GitHub 加速代理"),
                    )
                    .children(proxy_items),
            )
            .child(
                div()
                    .text_size(z(11.))
                    .text_color(rgb(0x6b7280))
                    .child("自动：Gitee → GitHub → 所选加速代理；代理前缀与 Argus 预置一致（https://gh-proxy.com/、gh-proxy.org/、ghfast.top/）。"),
            )
            .child(div().h(z(1.)).w_full().bg(rgb(0x2a2f3a)))
            // GitHub 仓库信息
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(z(16.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(z(3.))
                            .child(
                                div()
                                    .text_size(z(13.))
                                    .text_color(rgb(0x9aa3b2))
                                    .child("GitHub 仓库"),
                            )
                            .child(
                                div()
                                    .text_size(z(13.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child("coolinger2019-wq/AI-SafeGuard"),
                            )
                            .child(
                                div()
                                    .text_size(z(11.))
                                    .text_color(rgb(0x6b7280))
                                    .child("源码、Issue、Release 发布页"),
                            ),
                    )
                    .child(div().flex().items_center().gap(z(8.)).child(repo_button).child(releases_button)),
            )
            .child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x6b7280))
                    .child("MIT + NO CLAUDE License (MITNC-1.0) · © 2026 coolinger"),
            )
            .into_any_element()
    }

    fn dashboard_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut root = div().flex().flex_col().gap(z(18.));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(z(4.))
                        .child(
                            div()
                                .text_size(z(24.))
                                .text_color(rgb(0xf3f4f6))
                                .child("仪表盘"),
                        )
                        .child(
                            div()
                                .text_size(z(12.))
                                .text_color(rgb(0x8b93a1))
                                .child("本机运行状态 · 读取 127.0.0.1/api/status"),
                        ),
                )
                .child(
                    div()
                        .id("dashboard-refresh")
                        .flex()
                        .items_center()
                        .justify_center()
                        .h(z(32.))
                        .px(z(14.))
                        .rounded(z(8.))
                        .bg(rgb(0x20242d))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x2a3140)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_all(cx);
                        }))
                        .child(
                            div()
                                .text_size(z(13.))
                                .text_color(rgb(0xbfdbfe))
                                .child("刷新状态"),
                        ),
                ),
        );
        if let Some(error) = &self.dashboard_error {
            root = root.child(
                div()
                    .p(z(16.))
                    .rounded(z(10.))
                    .bg(rgb(0x2a1d1d))
                    .border_1()
                    .border_color(rgb(0x5b2a2a))
                    .text_size(z(13.))
                    .text_color(rgb(0xfca5a5))
                    .child(format!("未连接本机服务：{error}")),
            );
        }
        if let Some(data) = &self.dashboard {
            let stat = |label: &'static str, value: String| -> AnyElement {
                div()
                    .flex()
                    .flex_col()
                    .gap(z(8.))
                    .w(z(170.))
                    .p(z(16.))
                    .rounded(z(10.))
                    .bg(rgb(0x171a21))
                    .border_1()
                    .border_color(rgb(0x2a2f3a))
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x8b93a1))
                            .child(label),
                    )
                    .child(
                        div()
                            .text_size(z(26.))
                            .text_color(rgb(0xf3f4f6))
                            .child(value),
                    )
                    .into_any_element()
            };
            root = root.child(
                div()
                    .flex()
                    .gap(z(12.))
                    .child(stat("24h 命中", data.hits_24h.to_string()))
                    .child(stat("24h 攻击源", data.attackers_24h.to_string()))
                    .child(stat("待处理提案", data.pending_proposals.to_string()))
                    .child(stat("规则数", data.rule_count.to_string())),
            );
            let permissions = if data.elevated {
                "管理员权限"
            } else {
                "普通权限"
            };
            root = root.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(z(10.))
                    .p(z(20.))
                    .rounded(z(12.))
                    .bg(rgb(0x171a21))
                    .border_1()
                    .border_color(rgb(0x2a2f3a))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(z(15.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child("本机服务"),
                            )
                            .child(
                                div()
                                    .text_size(z(24.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child(format!("v{}", data.version)),
                            ),
                    )
                    .child(
                        div()
                            .text_size(z(13.))
                            .text_color(rgb(0x9aa3b2))
                            .child(format!(
                                "运行 {}  ·  后端 {}  ·  {}",
                                format_uptime(data.uptime_secs),
                                data.backend,
                                permissions
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(z(8.))
                            .child(
                                div()
                                    .px(z(10.))
                                    .py(z(4.))
                                    .rounded(z(6.))
                                    .bg(rgb(0x20242d))
                                    .text_size(z(12.))
                                    .text_color(rgb(0x86efac))
                                    .child(format!(
                                        "检测：{}",
                                        if data.detect_enabled {
                                            "已启用"
                                        } else {
                                            "未启用"
                                        }
                                    )),
                            )
                            .child(
                                div()
                                    .px(z(10.))
                                    .py(z(4.))
                                    .rounded(z(6.))
                                    .bg(rgb(0x20242d))
                                    .text_size(z(12.))
                                    .text_color(rgb(0x86efac))
                                    .child(format!(
                                        "蜜罐：{}",
                                        if data.honeypot_enabled {
                                            "已启用"
                                        } else {
                                            "未启用"
                                        }
                                    )),
                            )
                            .child(
                                div()
                                    .px(z(10.))
                                    .py(z(4.))
                                    .rounded(z(6.))
                                    .bg(rgb(0x20242d))
                                    .text_size(z(12.))
                                    .text_color(rgb(0x9aa3b2))
                                    .child(format!("监听器：{}", data.listeners.len())),
                            ),
                    ),
            );
            let max_hits = data
                .top_ips
                .iter()
                .map(|row| row.hits)
                .max()
                .unwrap_or(1)
                .max(1);
            let mut source_rows: Vec<AnyElement> = Vec::new();
            if data.top_ips.is_empty() {
                source_rows.push(
                    div()
                        .text_size(z(13.))
                        .text_color(rgb(0x8b93a1))
                        .child("24h 内暂无攻击源命中")
                        .into_any_element(),
                );
            } else {
                for (index, row) in data.top_ips.iter().enumerate() {
                    let ratio = (row.hits as f32 / max_hits as f32).clamp(0.02, 1.0);
                    source_rows.push(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(10.))
                            .child(
                                div()
                                    .w(z(24.))
                                    .text_size(z(12.))
                                    .text_color(rgb(0x6b7280))
                                    .child(format!("#{}", index + 1)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(z(13.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child(row.ip.clone()),
                            )
                            .child(
                                div()
                                    .w(z(140.))
                                    .h(z(6.))
                                    .rounded(z(3.))
                                    .bg(rgb(0x242832))
                                    .child(
                                        div()
                                            .h(z(6.))
                                            .rounded(z(3.))
                                            .bg(rgb(0x3b82f6))
                                            .w(z(140. * ratio)),
                                    ),
                            )
                            .child(
                                div()
                                    .w(z(56.))
                                    .text_size(z(12.))
                                    .text_color(rgb(0x9aa3b2))
                                    .child(format!("{} 次", row.hits)),
                            )
                            .into_any_element(),
                    );
                }
            }
            root = root.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(z(10.))
                    .p(z(20.))
                    .rounded(z(12.))
                    .bg(rgb(0x171a21))
                    .border_1()
                    .border_color(rgb(0x2a2f3a))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(z(15.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child("攻击源 Top 10（24h）"),
                            )
                            .child(
                                div()
                                    .text_size(z(12.))
                                    .text_color(rgb(0x8b93a1))
                                    .child("来自 /api/stats.top_ips"),
                            ),
                    )
                    .children(source_rows),
            );
        } else if self.dashboard_loading {
            root = root.child(
                div()
                    .p(z(20.))
                    .rounded(z(10.))
                    .bg(rgb(0x171a21))
                    .text_size(z(13.))
                    .text_color(rgb(0x9aa3b2))
                    .child("正在读取本机服务状态…"),
            );
        }
        root.into_any_element()
    }

    fn events_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let filter = self.input_value("ev_filter", cx).trim().to_lowercase();
        let rows: Vec<EventRow> = self
            .events
            .iter()
            .filter(|ev| {
                if filter.is_empty() {
                    return true;
                }
                ev.remote_ip.to_lowercase().contains(&filter)
                    || ev.kind.to_lowercase().contains(&filter)
                    || ev.listener.to_lowercase().contains(&filter)
                    || ev.summary.to_lowercase().contains(&filter)
                    || ev.payload.to_lowercase().contains(&filter)
            })
            .cloned()
            .collect();

        let mut root = div().flex().flex_col().gap(z(16.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(
                    "事件流水",
                    format!(
                        "实时事件 · 每 2 秒自动刷新（/api/events?limit=300）· 共 {} 条",
                        self.events.len()
                    ),
                ))
                .child(button(
                    "events-refresh",
                    "刷新事件",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| this.refresh_all(cx),
                )),
        );
        root = root.child(
            card().p(z(14.)).gap(z(10.)).child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(10.))
                    .child(div().w(z(300.)).child(self.text_input("ev_filter", cx)))
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x8b93a1))
                            .child(format!("显示 {} / {} 条", rows.len(), self.events.len())),
                    )
                    .child(button(
                        "events-clear-filter",
                        "清空过滤",
                        BtnKind::Ghost,
                        cx,
                        |this, window, cx| this.set_input("ev_filter", "", window, cx),
                    )),
            ),
        );
        if let Some(error) = &self.dashboard_error {
            root = root.child(error_banner(error));
        }
        if self.events.is_empty() {
            root = root.child(empty_card(
                "暂无事件",
                "服务尚无事件记录；蜜罐命中或检测判定会实时出现在这里。",
            ));
        } else if rows.is_empty() {
            root = root.child(empty_card(
                "没有匹配过滤条件的事件",
                "尝试更换关键字或清空过滤。",
            ));
        } else {
            let mut table = card().p(z(0.)).gap(z(0.)).overflow_hidden();
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(10.))
                    .px(z(16.))
                    .py(z(10.))
                    .bg(rgb(0x1b1f27))
                    .child(col_hdr("时间", 92.))
                    .child(col_hdr("类型", 104.))
                    .child(col_hdr("蜜罐", 66.))
                    .child(col_hdr("来源", 132.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(z(11.))
                            .text_color(rgb(0x6b7280))
                            .child("摘要"),
                    )
                    .child(div().w(z(108.)).into_any_element()),
            );
            for (index, ev) in rows.iter().enumerate() {
                let selected = self.event_detail == Some(ev.id);
                let mut actions: Vec<AnyElement> = Vec::new();
                if matches!(ev.kind.as_str(), "detection" | "honeypot_hit")
                    && !ev.remote_ip.is_empty()
                {
                    let ip = ev.remote_ip.clone();
                    actions.push(button(
                        SharedString::from(format!("event-fp-{}", ev.id)),
                        "误报",
                        BtnKind::Warn,
                        cx,
                        move |this, _, cx| {
                            let ip = ip.clone();
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.mark_false_positive(&ip, "界面标记误报", None)?;
                                Ok(format!("已将 {ip} 标记为误报并解除相关自动封禁"))
                            });
                        },
                    ));
                }
                let event_id = ev.id;
                actions.push(button(
                    SharedString::from(format!("event-detail-{}", ev.id)),
                    if selected { "收起" } else { "详情" },
                    BtnKind::Ghost,
                    cx,
                    move |this, _, cx| {
                        this.event_detail = if this.event_detail == Some(event_id) {
                            None
                        } else {
                            Some(event_id)
                        };
                        cx.notify();
                    },
                ));
                let source = if ev.remote_ip.is_empty() {
                    "-".to_string()
                } else {
                    format!("{}:{}", ev.remote_ip, ev.remote_port)
                };
                let listener = if ev.listener.is_empty() {
                    "-".to_string()
                } else {
                    ev.listener.clone()
                };
                let row = div()
                    .flex()
                    .flex_col()
                    .gap(z(6.))
                    .px(z(16.))
                    .py(z(9.))
                    .bg(if selected {
                        rgb(0x1e2635)
                    } else if index % 2 == 0 {
                        rgb(0x171a21)
                    } else {
                        rgb(0x191d25)
                    })
                    .border_b_1()
                    .border_color(rgb(0x222733))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(10.))
                            .child(cell(format_relative_time(ev.ts), 92., 0x8b93a1))
                            .child(cell(ev.kind.clone(), 104., event_color(&ev.kind)))
                            .child(cell(listener, 66., 0x9aa3b2))
                            .child(cell(source, 132., 0xf3f4f6))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(z(12.))
                                    .text_color(rgb(0xcbd5e1))
                                    .child(ev.summary.clone()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap(z(6.))
                                    .w(z(108.))
                                    .children(actions),
                            ),
                    );
                table = table.child(row);
            }
            root = root.child(table);
        }
        if let Some(ev) = self
            .event_detail
            .and_then(|id| rows.iter().find(|e| e.id == id))
        {
            root = root.child(event_detail_card(ev));
        }
        root.child(
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child("完整 payload（截断存储）与交互序列可通过本页详情或 GET /api/events 查看。"),
        )
        .into_any_element()
    }

    // ==================== 防火墙 ====================

    fn firewall_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut root = div().flex().flex_col().gap(z(16.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(
                    "防火墙",
                    format!("手动封禁与已管理规则 · 当前 {} 条规则", self.rules.len()),
                ))
                .child(button(
                    "firewall-refresh",
                    "刷新规则",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| this.refresh_all(cx),
                )),
        );
        if let Some(status) = &self.dashboard
            && !status.elevated
        {
            root = root.child(warn_banner(
                "未以管理员身份运行：添加/删除防火墙规则会失败。请以管理员身份重新启动 AI-SafeGuard。",
            ));
        }

        let mut dir_items: Vec<AnyElement> = Vec::new();
        dir_items.push(chip(
            "rule-dir-in",
            "入站",
            !self.rule_dir_out,
            cx,
            |this, _, cx| {
                this.rule_dir_out = false;
                cx.notify();
            },
        ));
        dir_items.push(chip(
            "rule-dir-out",
            "出站",
            self.rule_dir_out,
            cx,
            |this, _, cx| {
                this.rule_dir_out = true;
                cx.notify();
            },
        ));
        let mut proto_items: Vec<AnyElement> = Vec::new();
        for (index, label) in [(0u8, "ANY"), (1, "TCP"), (2, "UDP")] {
            proto_items.push(chip(
                SharedString::from(format!("rule-proto-{index}")),
                label,
                self.rule_proto == index,
                cx,
                move |this, _, cx| {
                    this.rule_proto = index;
                    cx.notify();
                },
            ));
        }
        let form = card()
            .child(section_label("手动封禁"))
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(z(12.))
                    .child(field("来源 IP", self.text_input("rule_ip", cx), 260.))
                    .child(field("目标端口", self.text_input("rule_port", cx), 140.))
                    .child(field("备注", self.text_input("rule_note", cx), 0.)),
            )
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(z(12.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(z(6.))
                            .child(
                                div()
                                    .text_size(z(11.))
                                    .text_color(rgb(0x8b93a1))
                                    .child("方向"),
                            )
                            .child(div().flex().gap(z(6.)).children(dir_items)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(z(6.))
                            .child(
                                div()
                                    .text_size(z(11.))
                                    .text_color(rgb(0x8b93a1))
                                    .child("协议"),
                            )
                            .child(div().flex().gap(z(6.)).children(proto_items)),
                    )
                    .child(field("标签", self.text_input("rule_tag", cx), 0.))
                    .child(button(
                        "rule-add",
                        "添加封禁规则",
                        BtnKind::Primary,
                        cx,
                        |this, _, cx| {
                            let ip = this.input_value("rule_ip", cx).trim().to_string();
                            if !ip.is_empty() && ip.parse::<std::net::IpAddr>().is_err() {
                                this.toast = "来源 IP 格式不合法".into();
                                this.toast_error = true;
                                cx.notify();
                                return;
                            }
                            let port_text = this.input_value("rule_port", cx).trim().to_string();
                            let mut local_port: Option<u16> = None;
                            if !port_text.is_empty() {
                                match port_text.parse::<u16>() {
                                    Ok(port) if port > 0 => local_port = Some(port),
                                    _ => {
                                        this.toast = "端口必须是 1-65535".into();
                                        this.toast_error = true;
                                        cx.notify();
                                        return;
                                    }
                                }
                            }
                            let note = this.input_value("rule_note", cx).trim().to_string();
                            let tag = this.input_value("rule_tag", cx).trim().to_string();
                            let out = this.rule_dir_out;
                            let proto = this.rule_proto;
                            let protocol = ["any", "tcp", "udp"][proto as usize];
                            let mut body = serde_json::json!({
                                "direction": if out { "out" } else { "in" },
                                "protocol": protocol,
                            });
                            if !ip.is_empty() {
                                body["remote_ip"] = serde_json::json!(ip);
                            }
                            if let Some(port) = local_port {
                                body["local_port"] = serde_json::json!(port);
                            }
                            body["note"] = serde_json::json!(if note.is_empty() {
                                "界面手动添加".to_string()
                            } else {
                                note
                            });
                            body["tag"] = serde_json::json!(tag);
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.post("/api/rules", body)?;
                                Ok("已添加封禁规则".into())
                            });
                        },
                    )),
            );
        root = root.child(form);

        let mut list = card().child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(section_label(format!("已管理规则 {}", self.rules.len())))
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child("手动 / 检测引擎 / AI / 情报 / 组织协同"),
                ),
        );
        if self.rules.is_empty() {
            list = list.child(
                div()
                    .py(z(24.))
                    .flex()
                    .justify_center()
                    .text_size(z(13.))
                    .text_color(rgb(0x8b93a1))
                    .child("暂无规则"),
            );
        } else {
            for rule in &self.rules {
                let mut actions: Vec<AnyElement> = Vec::new();
                let ip = rule.remote_ip.clone();
                if !ip.is_empty() {
                    let filter_ip = ip.clone();
                    actions.push(button(
                        SharedString::from(format!("rule-events-{}", rule.id)),
                        "查看事件",
                        BtnKind::Secondary,
                        cx,
                        move |this, window, cx| {
                            this.set_input("ev_filter", filter_ip.clone(), window, cx);
                            this.page = Page::Events;
                            this.event_detail = None;
                            this.page_scroll.set_offset(point(px(0.), px(0.)));
                            this.refresh_all(cx);
                            cx.notify();
                        },
                    ));
                    let fp_ip = ip.clone();
                    let fp_port = rule.local_port;
                    actions.push(button(
                        SharedString::from(format!("rule-fp-{}", rule.id)),
                        "误报",
                        BtnKind::Warn,
                        cx,
                        move |this, _, cx| {
                            let fp_ip = fp_ip.clone();
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.mark_false_positive(&fp_ip, "界面标记误报", fp_port)?;
                                Ok(format!("已将 {fp_ip} 标记为误报并解除相关自动封禁"))
                            });
                        },
                    ));
                }
                if rule.ttl_state == "trial" && rule.enabled {
                    let id = rule.id;
                    actions.push(button(
                        SharedString::from(format!("rule-promote-{id}")),
                        "转正",
                        BtnKind::Success,
                        cx,
                        move |this, _, cx| {
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.post(&format!("/api/rules/{id}/promote"), Value::Null)?;
                                Ok(format!("规则 #{id} 已转正"))
                            });
                        },
                    ));
                }
                let id = rule.id;
                actions.push(button(
                    SharedString::from(format!("rule-delete-{id}")),
                    "删除",
                    BtnKind::Danger,
                    cx,
                    move |this, _, cx| {
                        this.spawn_action(cx, move || {
                            let api = ApiClient::local()?;
                            api.delete(&format!("/api/rules/{id}"))?;
                            Ok(format!("规则 #{id} 已删除"))
                        });
                    },
                ));
                let source_color = match rule.origin.as_str() {
                    "ai" => 0xc084fc,
                    "engine" => 0xfbbf24,
                    "intel" => 0x86efac,
                    "org" => 0x60a5fa,
                    _ => 0x9aa3b2,
                };
                let mut row = card()
                    .p(z(14.))
                    .gap(z(8.))
                    .bg(rgb(0x13161c))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(8.))
                            .child(badge(rule.source.clone(), source_color, 0x20242d))
                            .child(div().text_size(z(14.)).text_color(rgb(0xf3f4f6)).child(
                                if ip.is_empty() {
                                    "任意来源".to_string()
                                } else {
                                    ip.clone()
                                },
                            ))
                            .child(div().text_size(z(12.)).text_color(rgb(0x9aa3b2)).child(
                                format!(
                                        "{} · {} · 端口 {}",
                                        if rule.direction == "out" { "出站" } else { "入站" },
                                        rule.protocol.to_uppercase(),
                                        rule.local_port
                                            .map(|p| p.to_string())
                                            .unwrap_or_else(|| "任意".into())
                                    ),
                            ))
                            .child(div().flex_1())
                            .child(
                                div()
                                    .text_size(z(11.))
                                    .text_color(rgb(0x6b7280))
                                    .child(rule.ttl_text.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0xcbd5e1))
                            .child(rule.reason_summary.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(8.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(z(11.))
                                    .text_color(rgb(0x6b7280))
                                    .child(format!(
                                        "{} · {}{}",
                                        rule.name,
                                        rule.direction,
                                        if rule.tag.is_empty() {
                                            String::new()
                                        } else {
                                            format!(" · #{}", rule.tag)
                                        }
                                    )),
                            )
                            .children(actions),
                    );
                if !rule.enabled {
                    row = row.child(
                        div()
                            .text_size(z(11.))
                            .text_color(rgb(0xfca5a5))
                            .child("已禁用"),
                    );
                }
                list = list.child(row);
            }
        }
        root = root.child(list).child(
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child("来源说明：手动 = 界面/API 人工添加；检测引擎 / AI / 情报 / 组织协同 = 自动封禁（AI 为灰度试封，可转正）。"),
        );
        root.into_any_element()
    }

    // ==================== 蜜罐 ====================

    fn honeypot_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let listeners = self
            .dashboard
            .as_ref()
            .map(|d| d.listeners.clone())
            .unwrap_or_default();
        let running = listeners.iter().filter(|l| l.running).count();
        let enabled = self
            .dashboard
            .as_ref()
            .map(|d| d.honeypot_enabled)
            .unwrap_or(false);
        let mut root = div().flex().flex_col().gap(z(16.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(
                    "蜜罐",
                    format!(
                        "监听器运行状态 · 已配置 {} · 运行中 {}",
                        listeners.len(),
                        running
                    ),
                ))
                .child(button(
                    "honeypot-refresh",
                    "刷新状态",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| this.refresh_all(cx),
                )),
        );
        if let Some(error) = &self.dashboard_error {
            root = root.child(error_banner(error));
        }
        root = root.child(
            div()
                .flex()
                .gap(z(12.))
                .child(stat_card(
                    "已配置监听器",
                    listeners.len().to_string(),
                    0x60a5fa,
                ))
                .child(stat_card("运行中", running.to_string(), 0x34d399))
                .child(stat_card(
                    "蜜罐总闸",
                    if enabled { "已启用" } else { "未启用" },
                    if enabled { 0x34d399 } else { 0x9aa3b2 },
                ))
                .child(stat_card(
                    "采样捕获",
                    self.dashboard
                        .as_ref()
                        .map(|d| {
                            if d.capture.active {
                                "运行中".to_string()
                            } else if d.capture.enabled {
                                "已启用".to_string()
                            } else {
                                "未启用".to_string()
                            }
                        })
                        .unwrap_or_else(|| "—".into()),
                    0xc084fc,
                )),
        );
        if !enabled {
            root = root.child(warn_banner(
                "蜜罐总闸未启用：可在「设置 → 蜜罐与执行」开启（需重启服务生效）。",
            ));
        }

        let mut list = card().child(section_label("监听器状态（/api/status）"));
        if listeners.is_empty() {
            list = list.child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x8b93a1))
                    .child("暂无监听器信息"),
            );
        } else {
            for listener in &listeners {
                let name = listener.name.clone();
                let running_now = listener.running;
                let action = if running_now {
                    let stop_name = name.clone();
                    button(
                        SharedString::from(format!("hp-stop-{}", name)),
                        "停止",
                        BtnKind::Warn,
                        cx,
                        move |this, _, cx| {
                            let stop_name = stop_name.clone();
                            this.spawn_action(cx, move || {
                                ApiClient::local()?.listener_stop(&stop_name)?;
                                Ok(format!("已停止监听器 {stop_name}"))
                            });
                        },
                    )
                } else {
                    let start_name = name.clone();
                    button(
                        SharedString::from(format!("hp-start-{}", name)),
                        "启动",
                        BtnKind::Success,
                        cx,
                        move |this, _, cx| {
                            let start_name = start_name.clone();
                            this.spawn_action(cx, move || {
                                ApiClient::local()?.listener_start(&start_name)?;
                                Ok(format!("已启动监听器 {start_name}"))
                            });
                        },
                    )
                };
                list = list.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(12.))
                        .p(z(12.))
                        .rounded(z(8.))
                        .bg(rgb(0x13161c))
                        .border_1()
                        .border_color(rgb(0x222733))
                        .child(
                            div()
                                .w(z(8.))
                                .h(z(8.))
                                .rounded_full()
                                .bg(rgb(if running_now { 0x34d399 } else { 0x6b7280 })),
                        )
                        .child(cell(name, 120., 0xf3f4f6))
                        .child(cell(
                            if listener.kind.is_empty() {
                                "-".to_string()
                            } else {
                                listener.kind.clone()
                            },
                            90.,
                            0x93c5fd,
                        ))
                        .child(cell(listener.port.to_string(), 70., 0xbfdbfe))
                        .child(cell(
                            if listener.mode.is_empty() {
                                "-".to_string()
                            } else {
                                listener.mode.clone()
                            },
                            110.,
                            0x9aa3b2,
                        ))
                        .child(badge(
                            if running_now {
                                "运行中"
                            } else {
                                "已停止"
                            },
                            if running_now { 0x86efac } else { 0xfcd34d },
                            if running_now { 0x143a2c } else { 0x3a2f1a },
                        ))
                        .child(div().flex_1())
                        .child(action),
                );
            }
        }
        root = root.child(list);

        let mut kind_items: Vec<AnyElement> = Vec::new();
        for (kind, label, default_port) in [
            ("ssh", "SSH", 2222u16),
            ("http", "HTTP", 8081),
            ("telnet", "Telnet", 2323),
            ("generic", "Generic", 1337),
            ("mysql", "MySQL", 3306),
            ("redis", "Redis", 6379),
            ("llmapi", "LLM 网关", 18080),
        ] {
            kind_items.push(chip(
                SharedString::from(format!("hp-kind-{kind}")),
                label,
                self.hp_kind == kind,
                cx,
                move |this, window, cx| {
                    this.hp_kind = kind;
                    this.set_input("hp_name", kind, window, cx);
                    this.set_input("hp_port", default_port.to_string(), window, cx);
                    cx.notify();
                },
            ));
        }
        root = root.child(
            card()
                .child(section_label("添加监听器"))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(8.))
                        .child(
                            div()
                                .text_size(z(11.))
                                .text_color(rgb(0x8b93a1))
                                .child("类型"),
                        )
                        .children(kind_items),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .gap(z(12.))
                        .child(field("名称", self.text_input("hp_name", cx), 240.))
                        .child(field("端口", self.text_input("hp_port", cx), 120.))
                        .child(button(
                            "hp-add",
                            "保存并添加",
                            BtnKind::Primary,
                            cx,
                            |this, _, cx| {
                                let kind = this.hp_kind;
                                let name = this.input_value("hp_name", cx).trim().to_string();
                                if name.is_empty() {
                                    this.toast = "监听器名称不能为空".into();
                                    this.toast_error = true;
                                    cx.notify();
                                    return;
                                }
                                let port_text = this.input_value("hp_port", cx).trim().to_string();
                                let Ok(port) = port_text.parse::<u16>() else {
                                    this.toast = "端口必须是 1-65535".into();
                                    this.toast_error = true;
                                    cx.notify();
                                    return;
                                };
                                if port == 0 {
                                    this.toast = "端口必须是 1-65535".into();
                                    this.toast_error = true;
                                    cx.notify();
                                    return;
                                }
                                let Some(mut config) = this.config.clone() else {
                                    this.toast = "配置尚未加载".into();
                                    this.toast_error = true;
                                    cx.notify();
                                    return;
                                };
                                let Some(listeners) =
                                    config["honeypot"]["listeners"].as_array_mut()
                                else {
                                    this.toast = "配置缺少 honeypot.listeners".into();
                                    this.toast_error = true;
                                    cx.notify();
                                    return;
                                };
                                if listeners
                                    .iter()
                                    .any(|l| l["name"].as_str() == Some(name.as_str()))
                                {
                                    this.toast = format!("监听器名称 {name} 已存在");
                                    this.toast_error = true;
                                    cx.notify();
                                    return;
                                }
                                if listeners
                                    .iter()
                                    .any(|l| l["port"].as_u64() == Some(port as u64))
                                {
                                    this.toast = format!("端口 {port} 已被其它监听器占用");
                                    this.toast_error = true;
                                    cx.notify();
                                    return;
                                }
                                listeners.push(serde_json::json!({
                                    "name": name,
                                    "port": port,
                                    "kind": kind,
                                    "enabled": true,
                                }));
                                this.config = Some(config.clone());
                                this.spawn_action(cx, move || {
                                    let api = ApiClient::local()?;
                                    api.post("/api/config", config)?;
                                    Ok(format!(
                                        "已添加 {kind} 监听器 {name}（端口 {port}）；保存成功，可在上方启动"
                                    ))
                                });
                            },
                        )),
                )
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child("新增监听器会写入 config.toml；若热加载未生效，请重启 AI-SafeGuard 服务或在上方手动启动。"),
                ),
        );

        let mut flags: Vec<AnyElement> = Vec::new();
        for (label, path) in [
            ("假 Shell", &["honeypot", "shell", "enabled"][..]),
            (
                "Telnet 假 Shell",
                &["honeypot", "shell", "telnet_enabled"][..],
            ),
            ("凭据采集", &["honeypot", "credentials", "enabled"][..]),
            ("蜜饵 Canary", &["honeypot", "canary", "enabled"][..]),
            (
                "AI Agent 诱饵网关",
                &["honeypot", "ai_agent", "enabled"][..],
            ),
            ("蜜罐模板", &["honeypot", "templates", "enabled"][..]),
        ] {
            let on = self.config_bool(path);
            flags.push(badge(
                format!("{label}：{}", if on { "开" } else { "关" }),
                if on { 0x86efac } else { 0x9aa3b2 },
                if on { 0x143a2c } else { 0x20242d },
            ));
        }
        root = root.child(
            card()
                .child(section_label("功能开关（在 设置 → 蜜罐与执行 中修改）"))
                .child(div().flex().flex_wrap().gap(z(8.)).children(flags)),
        );
        root.into_any_element()
    }

    // ==================== AI 攻击面 ====================

    fn ai_agent_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let view = &self.ai_agents;
        let mut root = div().flex().flex_col().gap(z(16.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(
                    "AI 攻击面",
                    "诱饵 LLM 网关捕获的 Agent 模型 / key / 框架指纹 · /api/ai-agents",
                ))
                .child(button(
                    "ai-agent-refresh",
                    "刷新捕获",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| this.refresh_all(cx),
                )),
        );
        root = root.child(
            div()
                .flex()
                .gap(z(12.))
                .child(stat_card(
                    "捕获数（最近 200 条窗口）",
                    view.window_total.to_string(),
                    0x60a5fa,
                ))
                .child(stat_card(
                    "独立 key",
                    view.unique_keys.to_string(),
                    0x34d399,
                ))
                .child(stat_card(
                    "模型种数",
                    view.models.len().to_string(),
                    0xc084fc,
                ))
                .child(stat_card(
                    "框架种数",
                    view.frameworks.len().to_string(),
                    0xfbbf24,
                )),
        );
        if view.skipped > 0 {
            root = root.child(warn_banner(format!(
                "有 {} 条旧记录的 llm_hint 无法解析：行保留为证据，但不计入统计口径。",
                view.skipped
            )));
        }
        if view.captures.is_empty() {
            root = root.child(empty_card(
                "尚未捕获到 AI Agent",
                "启用蜜罐 [honeypot.ai_agent].enabled 并添加 llmapi 监听器后，Agent 自带的模型名 / key / 框架会出现在这里。",
            ));
        } else {
            let mut list = card().child(section_label(format!(
                "捕获记录 {} 条（点击「详情」查看完整指纹与按需取明文）",
                view.captures.len()
            )));
            for cap in &view.captures {
                let selected = self.agent_selected == Some(cap.event_id);
                let id = cap.event_id;
                let mut row = div()
                    .flex()
                    .items_center()
                    .gap(z(10.))
                    .p(z(12.))
                    .rounded(z(8.))
                    .bg(if selected {
                        rgb(0x1e2635)
                    } else {
                        rgb(0x13161c)
                    })
                    .border_1()
                    .border_color(if selected {
                        rgb(0x2563eb)
                    } else {
                        rgb(0x222733)
                    });
                row = row
                    .child(cell(fmt_ts_short(cap.ts), 108., 0x8b93a1))
                    .child(cell(
                        if cap.remote_ip.is_empty() {
                            "-".into()
                        } else {
                            cap.remote_ip.clone()
                        },
                        120.,
                        0xf3f4f6,
                    ))
                    .child(cell(
                        cap.provider.clone().unwrap_or_else(|| "-".into()),
                        90.,
                        0x9aa3b2,
                    ))
                    .child(cell(
                        cap.model.clone().unwrap_or_else(|| "-".into()),
                        130.,
                        0xbfdbfe,
                    ))
                    .child(cell(
                        cap.framework.clone().unwrap_or_else(|| "-".into()),
                        90.,
                        0xc084fc,
                    ))
                    .child(cell(
                        cap.key_prefix.clone().unwrap_or_else(|| "-".into()),
                        120.,
                        0xfbbf24,
                    ))
                    .child(cell(sha8(cap.key_sha256.as_deref()), 70., 0x6b7280))
                    .child(div().flex_1())
                    .child(button(
                        SharedString::from(format!("agent-detail-{id}")),
                        if selected { "收起" } else { "详情" },
                        BtnKind::Secondary,
                        cx,
                        move |this, _, cx| {
                            this.agent_selected = if this.agent_selected == Some(id) {
                                None
                            } else {
                                Some(id)
                            };
                            cx.notify();
                        },
                    ));
                if let Some(error) = &cap.parse_error {
                    row = row.child(badge(format!("解析失败：{error}"), 0xfca5a5, 0x3a1d22));
                }
                list = list.child(row);
                if selected {
                    list = list.child(self.agent_detail_card(cap, cx));
                }
            }
            root = root
                .child(list)
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child("安全红线：列表与导出永远只含 key 前缀 + sha256；明文 key 只在本机按需读取，且每次取用写入审计日志。"),
                );
        }
        root.into_any_element()
    }

    fn agent_detail_card(&self, cap: &LlmCaptureRow, cx: &mut Context<Self>) -> AnyElement {
        let mut body = card().bg(rgb(0x12151b));
        body = body.child(
            div()
                .flex()
                .items_center()
                .gap(z(10.))
                .child(
                    div()
                        .text_size(z(14.))
                        .text_color(rgb(0xf3f4f6))
                        .child(format!("捕获详情 · 事件 #{}", cap.event_id)),
                )
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child(cap.capture_path.clone()),
                ),
        );
        body = body.child(kv_row("时间", fmt_ts(cap.ts)));
        body = body.child(kv_row(
            "蜜罐监听器",
            format!(
                "{} · 监听端口 {}",
                cap.listener,
                if cap.port == 0 {
                    "未知（旧记录）".to_string()
                } else {
                    cap.port.to_string()
                }
            ),
        ));
        if !cap.remote_ip.is_empty() {
            body = body.child(kv_row(
                "来源",
                format!("{}:{}", cap.remote_ip, cap.remote_port),
            ));
        }
        body = body.child(kv_row(
            "Provider",
            cap.provider.clone().unwrap_or_else(|| "-".into()),
        ));
        body = body.child(kv_row(
            "模型",
            cap.model.clone().unwrap_or_else(|| "-".into()),
        ));
        body = body.child(kv_row(
            "框架",
            cap.framework.clone().unwrap_or_else(|| "-".into()),
        ));
        body = body.child(kv_row(
            "base_url",
            cap.base_url.clone().unwrap_or_else(|| "-".into()),
        ));
        body = body.child(kv_row(
            "key 前缀",
            cap.key_prefix.clone().unwrap_or_else(|| "-".into()),
        ));
        body = body.child(kv_row(
            "key sha256",
            cap.key_sha256.clone().unwrap_or_else(|| "-".into()),
        ));
        if let Some(agent) = &cap.user_agent {
            body = body.child(kv_row("User-Agent", agent.clone()));
        }
        if let Some(error) = &cap.parse_error {
            body = body.child(kv_row("解析失败", error.clone()));
        }
        let sha = cap.key_sha256.clone().unwrap_or_default();
        let id = cap.event_id;
        body = body.child(
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(button(
                    "agent-copy-sha256",
                    "复制 sha256",
                    BtnKind::Secondary,
                    cx,
                    move |this, _, cx| {
                        if sha.is_empty() {
                            this.toast = "该条记录没有 sha256 指纹".into();
                            this.toast_error = true;
                        } else {
                            cx.write_to_clipboard(ClipboardItem::new_string(sha.clone()));
                            this.toast = "已复制 sha256 指纹".into();
                            this.toast_error = false;
                        }
                        cx.notify();
                    },
                ))
                .child(button(
                    "agent-copy-key",
                    "复制明文 key",
                    BtnKind::Warn,
                    cx,
                    move |_this, _, cx| {
                        let task = cx.background_executor().spawn(async move {
                            let api = ApiClient::local()?;
                            let value = api.get_json(&format!("/api/ai-agents/{id}/key"))?;
                            if value["available"].as_bool().unwrap_or(false) {
                                Ok::<String, String>(
                                    value["api_key"].as_str().unwrap_or_default().to_string(),
                                )
                            } else {
                                Err(value["hint"]
                                    .as_str()
                                    .or_else(|| value["reason"].as_str())
                                    .unwrap_or("该条明文 key 不可用")
                                    .to_string())
                            }
                        });
                        cx.spawn(async move |this, cx| {
                            let result = task.await;
                            let _ = this.update(cx, |this, cx| {
                                match result {
                                    Ok(key) => {
                                        cx.write_to_clipboard(ClipboardItem::new_string(key));
                                        this.toast =
                                            "已复制明文 key（本次取用已记入审计日志）".into();
                                        this.toast_error = false;
                                    }
                                    Err(error) => {
                                        this.toast = format!("取明文失败：{error}");
                                        this.toast_error = true;
                                    }
                                }
                                cx.notify();
                            });
                        })
                        .detach();
                    },
                )),
        );
        if !cap.remote_ip.is_empty() {
            let filter_ip = cap.remote_ip.clone();
            body = body.child(button(
                "agent-view-events",
                "查看来源事件",
                BtnKind::Ghost,
                cx,
                move |this, window, cx| {
                    this.set_input("ev_filter", filter_ip.clone(), window, cx);
                    this.page = Page::Events;
                    this.page_scroll.set_offset(point(px(0.), px(0.)));
                    this.refresh_all(cx);
                    cx.notify();
                },
            ));
        }
        body.into_any_element()
    }

    // ==================== 组织协同 ====================

    fn org_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let fed = &self.fed;
        let role_label = match fed.role.as_str() {
            "coordinator" => "协调者",
            "agent" => "成员（agent）",
            _ => "未加入",
        };
        let mut root = div().flex().flex_col().gap(z(16.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(
                    "组织协同",
                    format!(
                        "联邦协同面板 · 当前角色：{} · 数据截至 {}",
                        role_label,
                        fmt_ts(fed.data_as_of)
                    ),
                ))
                .child(button(
                    "org-refresh",
                    "刷新面板",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| this.refresh_all(cx),
                )),
        );

        let mut wizard = card().child(section_label("入伙向导"));
        wizard = wizard
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(z(12.))
                    .child(field("本机节点名", self.text_input("org_node", cx), 0.))
                    .child(field("协调者地址", self.text_input("org_coord", cx), 0.))
                    .child(button(
                        "org-gen-request",
                        "① 生成入伙申请",
                        BtnKind::Primary,
                        cx,
                        |this, _, cx| {
                            let node = this.input_value("org_node", cx).trim().to_string();
                            if node.is_empty() {
                                this.toast = "先填本机节点名".into();
                                this.toast_error = true;
                                cx.notify();
                                return;
                            }
                            let task = cx.background_executor().spawn(async move {
                                let api = ApiClient::local()?;
                                let value = api.post(
                                    "/api/fed/join/request",
                                    serde_json::json!({ "node": node }),
                                )?;
                                let request = value["request_json"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_string();
                                Ok::<String, String>(request)
                            });
                            cx.spawn(async move |this, cx| {
                                let result = task.await;
                                let _ = this.update(cx, |this, cx| {
                                    match result {
                                        Ok(request) => {
                                            this.org_request_result = request;
                                            this.toast =
                                                "已生成入伙申请，可复制并交给协调者审批".into();
                                            this.toast_error = false;
                                        }
                                        Err(error) => {
                                            this.toast = format!("生成入伙申请失败：{error}");
                                            this.toast_error = true;
                                        }
                                    }
                                    cx.notify();
                                });
                            })
                            .detach();
                        },
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(8.))
                    .child(
                        div()
                            .text_size(z(11.))
                            .text_color(rgb(0x6b7280))
                            .child("入伙申请 / 审批："),
                    )
                    .child(button(
                        "org-fill-request",
                        "把生成结果填入审批框",
                        BtnKind::Ghost,
                        cx,
                        |this, window, cx| {
                            let value = this.org_request_result.clone();
                            this.set_input("org_request", value, window, cx);
                        },
                    ))
                    .child(button(
                        "org-copy-request",
                        "复制申请",
                        BtnKind::Ghost,
                        cx,
                        |this, _, cx| {
                            if this.org_request_result.is_empty() {
                                this.toast = "还没有生成入伙申请".into();
                                this.toast_error = true;
                            } else {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    this.org_request_result.clone(),
                                ));
                                this.toast = "已复制入伙申请 JSON".into();
                                this.toast_error = false;
                            }
                            cx.notify();
                        },
                    )),
            );
        if !self.org_request_result.is_empty() {
            wizard = wizard.child(mono_block(self.org_request_result.clone()));
        }
        wizard = wizard.child(
            div()
                .flex()
                .items_end()
                .gap(z(12.))
                .child(field(
                    "② 协调者：入伙申请 JSON（粘贴申请）",
                    self.text_input("org_request", cx),
                    0.,
                ))
                .child(button(
                    "org-approve",
                    "批准申请",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| {
                        let request_json = this.input_value("org_request", cx).trim().to_string();
                        let coord_addr = this.input_value("org_coord", cx).trim().to_string();
                        if request_json.is_empty() {
                            this.toast = "请先粘贴入伙申请 JSON".into();
                            this.toast_error = true;
                            cx.notify();
                            return;
                        }
                        let task = cx.background_executor().spawn(async move {
                            let api = ApiClient::local()?;
                            let value = api.post(
                                "/api/fed/join/approve",
                                serde_json::json!({
                                    "request_json": request_json,
                                    "coord_addr": coord_addr,
                                }),
                            )?;
                            Ok::<String, String>(
                                value["approval_json"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_string(),
                            )
                        });
                        cx.spawn(async move |this, cx| {
                            let result = task.await;
                            let _ = this.update(cx, |this, cx| {
                                match result {
                                    Ok(approval) => {
                                        this.org_approval_result = approval;
                                        this.toast = "已批准申请，批准包已生成".into();
                                        this.toast_error = false;
                                    }
                                    Err(error) => {
                                        this.toast = format!("批准失败：{error}");
                                        this.toast_error = true;
                                    }
                                }
                                cx.notify();
                            });
                        })
                        .detach();
                    },
                )),
        );
        if !self.org_approval_result.is_empty() {
            wizard = wizard.child(mono_block(self.org_approval_result.clone()));
        }
        wizard = wizard
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(z(12.))
                    .child(field(
                        "③ 成员：批准包 JSON",
                        self.text_input("org_approval", cx),
                        0.,
                    ))
                    .child(button(
                        "org-fill-approval",
                        "填入批准包",
                        BtnKind::Ghost,
                        cx,
                        |this, window, cx| {
                            let value = this.org_approval_result.clone();
                            this.set_input("org_approval", value, window, cx);
                        },
                    ))
                    .child(button(
                        "org-import",
                        "导入批准包",
                        BtnKind::Secondary,
                        cx,
                        |this, _, cx| {
                            let approval_json = this.input_value("org_approval", cx).trim().to_string();
                            let coord_addr = this.input_value("org_coord", cx).trim().to_string();
                            if approval_json.is_empty() {
                                this.toast = "请先粘贴批准包 JSON".into();
                                this.toast_error = true;
                                cx.notify();
                                return;
                            }
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                let value = api.post(
                                    "/api/fed/join/import",
                                    serde_json::json!({
                                        "approval_json": approval_json,
                                        "coord_addr": coord_addr,
                                    }),
                                )?;
                                Ok(value["message"]
                                    .as_str()
                                    .unwrap_or("批准包已导入")
                                    .to_string())
                            });
                        },
                    )),
            )
            .child(
                div()
                    .text_size(z(11.))
                    .text_color(rgb(0x6b7280))
                    .child("流程：成员生成申请 → 协调者粘贴申请并批准 → 成员导入批准包。协调者本机需先配置好组织身份。"),
            );
        root = root.child(wizard);

        let sig_fail = stat_i64(&fed.stats, "sig_fail");
        let seq_reject = stat_i64(&fed.stats, "seq_reject");
        let rate_limited = stat_i64(&fed.stats, "rate_limited");
        let duplicates = stat_i64(&fed.stats, "duplicates");
        let quarantined = fed
            .members
            .iter()
            .filter(|m| m.status == "quarantined" && !m.revoked)
            .count();
        root = root.child(
            div()
                .flex()
                .gap(z(12.))
                .child(stat_card("成员数", fed.members.len().to_string(), 0x60a5fa))
                .child(stat_card("隔离中", quarantined.to_string(), 0xfbbf24))
                .child(stat_card("消息被篡改", sig_fail.to_string(), 0xf87171))
                .child(stat_card("序列号回退", seq_reject.to_string(), 0xfbbf24))
                .child(stat_card("限频拦截", rate_limited.to_string(), 0xfbbf24))
                .child(stat_card("重复消息", duplicates.to_string(), 0x9aa3b2)),
        );

        let mut panel = card().child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(section_label("成员"))
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child(format!(
                            "节点 {} · 端点 {} · {}",
                            if fed.node.is_empty() {
                                "-"
                            } else {
                                fed.node.as_str()
                            },
                            if fed.endpoint.is_empty() {
                                "-"
                            } else {
                                fed.endpoint.as_str()
                            },
                            if fed.enabled {
                                "已启用"
                            } else {
                                "未启用"
                            }
                        )),
                ),
        );
        if fed.members.is_empty() {
            panel = panel.child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x8b93a1))
                    .child("暂无成员数据（未加入组织，或当前节点不是协调者）。"),
            );
        } else {
            panel = panel.child(div().text_size(z(11.)).text_color(rgb(0x8b93a1)).child(
                "解除隔离需要证书指纹前缀（≥16 位十六进制）；先软隔离观察，确认后再吊销驱离。",
            ));
            for member in &fed.members {
                let node = member.node.clone();
                let status = if member.revoked {
                    "revoked".to_string()
                } else if member.status.is_empty() {
                    "active".to_string()
                } else {
                    member.status.clone()
                };
                let (fg, bg) = status_color(&status);
                let mut actions: Vec<AnyElement> = Vec::new();
                if status == "quarantined" {
                    let lift_node = node.clone();
                    actions.push(button(
                        SharedString::from(format!("org-lift-{node}")),
                        "解除隔离",
                        BtnKind::Success,
                        cx,
                        move |this, _, cx| {
                            let fp = this.input_value("org_fp", cx).trim().to_string();
                            if fp.len() < 16 {
                                this.toast = "解除隔离需要证书指纹前缀 ≥16 位".into();
                                this.toast_error = true;
                                cx.notify();
                                return;
                            }
                            let lift_node = lift_node.clone();
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.post(
                                    &format!(
                                        "/api/fed/members/{}/lift",
                                        ApiClient::enc(&lift_node)
                                    ),
                                    serde_json::json!({ "fp": fp }),
                                )?;
                                Ok(format!("已解除 {lift_node} 的隔离"))
                            });
                        },
                    ));
                } else if !member.revoked {
                    let q_node = node.clone();
                    actions.push(button(
                        SharedString::from(format!("org-quarantine-{node}")),
                        "软隔离",
                        BtnKind::Warn,
                        cx,
                        move |this, _, cx| {
                            let q_node = q_node.clone();
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.post(
                                    &format!(
                                        "/api/fed/members/{}/quarantine",
                                        ApiClient::enc(&q_node)
                                    ),
                                    serde_json::json!({ "reason": "界面软隔离" }),
                                )?;
                                Ok(format!("已软隔离 {q_node}"))
                            });
                        },
                    ));
                    let revoke_node = node.clone();
                    actions.push(button(
                        SharedString::from(format!("org-revoke-{node}")),
                        "吊销",
                        BtnKind::Danger,
                        cx,
                        move |this, _, cx| {
                            this.org_confirm_node = Some(revoke_node.clone());
                            cx.notify();
                        },
                    ));
                }
                let mut row = div()
                    .flex()
                    .flex_col()
                    .gap(z(8.))
                    .p(z(12.))
                    .rounded(z(8.))
                    .bg(rgb(0x13161c))
                    .border_1()
                    .border_color(rgb(0x222733))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(10.))
                            .child(cell(node.clone(), 150., 0xf3f4f6))
                            .child(badge(status_label(&status), fg, bg))
                            .child(cell(
                                if member.last_seen > 0 {
                                    format_relative_time(member.last_seen)
                                } else {
                                    "-".into()
                                },
                                100.,
                                0x9aa3b2,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(z(11.))
                                    .text_color(rgb(0x6b7280))
                                    .child(if member.cert_fp.is_empty() {
                                        "无证书指纹".to_string()
                                    } else {
                                        member.cert_fp.clone()
                                    }),
                            )
                            .children(actions),
                    );
                if self.org_confirm_node.as_deref() == Some(node.as_str()) {
                    let confirm_node = node.clone();
                    row = row.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(10.))
                            .p(z(10.))
                            .rounded(z(8.))
                            .bg(rgb(0x3a1d22))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(z(12.))
                                    .text_color(rgb(0xfca5a5))
                                    .child(format!(
                                        "确认吊销驱离 {node}？此操作立即断开该成员的一切连接。"
                                    )),
                            )
                            .child(button(
                                "org-revoke-cancel",
                                "取消",
                                BtnKind::Secondary,
                                cx,
                                |this, _, cx| {
                                    this.org_confirm_node = None;
                                    cx.notify();
                                },
                            ))
                            .child(button(
                                "org-revoke-confirm",
                                "确认吊销",
                                BtnKind::Danger,
                                cx,
                                move |this, _, cx| {
                                    let confirm_node = confirm_node.clone();
                                    this.org_confirm_node = None;
                                    this.spawn_action(cx, move || {
                                        let api = ApiClient::local()?;
                                        api.post(
                                            &format!(
                                                "/api/fed/members/{}/revoke",
                                                ApiClient::enc(&confirm_node)
                                            ),
                                            serde_json::json!({ "reason": "界面确认吊销" }),
                                        )?;
                                        Ok(format!("已吊销并驱离 {confirm_node}"))
                                    });
                                },
                            )),
                    );
                }
                panel = panel.child(row);
            }
        }
        panel = panel.child(div().flex().items_end().gap(z(12.)).child(field(
            "解除隔离用的证书指纹前缀",
            self.text_input("org_fp", cx),
            0.,
        )));
        root = root.child(panel);

        let mut events = card().child(section_label("组织事件流"));
        if fed.org_events.is_empty() {
            events = events.child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x8b93a1))
                    .child("暂无组织事件"),
            );
        } else {
            for event in fed.org_events.iter().take(30) {
                let color = if event.kind == "corroboration" {
                    0x60a5fa
                } else {
                    0xc084fc
                };
                events = events.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(10.))
                        .p(z(8.))
                        .border_b_1()
                        .border_color(rgb(0x222733))
                        .child(cell(format_relative_time(event.ts), 90., 0x8b93a1))
                        .child(badge(event.kind.clone(), color, 0x20242d))
                        .child(cell(format!("{}:{}", event.dim, event.key), 160., 0xbfdbfe))
                        .child(cell(format!("{} 节点", event.nodes_count), 80., 0x9aa3b2))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(z(12.))
                                .text_color(rgb(0xcbd5e1))
                                .child(event.detail.clone()),
                        ),
                );
            }
        }
        root = root.child(events);
        if !self.errors.is_empty() {
            root = root.child(error_banner(&self.errors.join("；")));
        }
        root.into_any_element()
    }

    // ==================== AI 助手 ====================

    fn ai_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(status) = &self.dashboard else {
            return div()
                .flex()
                .flex_col()
                .gap(z(16.))
                .child(heading("AI 助手", "AI 分析、主机暴露面与提案"))
                .child(if let Some(error) = &self.dashboard_error {
                    error_banner(error)
                } else {
                    empty_card("正在读取本机服务状态…", "")
                })
                .into_any_element();
        };
        let ai = &status.ai;
        let mut root = div().flex().flex_col().gap(z(16.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(
                    "AI 助手",
                    format!(
                        "AI 分析、主机暴露面与提案 · 待处理提案 {} 条",
                        self.proposals
                            .iter()
                            .filter(|p| p.status == "pending")
                            .count()
                    ),
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(8.))
                        .child(button(
                            "ai-refresh",
                            "刷新",
                            BtnKind::Secondary,
                            cx,
                            |this, _, cx| this.refresh_all(cx),
                        ))
                        .child(button(
                            "ai-analyze",
                            if ai.running {
                                "分析中…"
                            } else {
                                "立即分析"
                            },
                            BtnKind::Primary,
                            cx,
                            |this, _, cx| {
                                this.spawn_action(cx, || {
                                    let api = ApiClient::local()?;
                                    let value = api.post("/api/ai/analyze", Value::Null)?;
                                    Ok(value["message"]
                                        .as_str()
                                        .unwrap_or("AI 分析已开始")
                                        .to_string())
                                });
                            },
                        )),
                ),
        );
        if let Some(error) = &self.dashboard_error {
            root = root.child(error_banner(error));
        }
        root = root.child(
            card()
                .p(z(16.))
                .gap(z(8.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(10.))
                        .child(badge(
                            if ai.enabled {
                                "AI 已启用"
                            } else {
                                "AI 未启用"
                            },
                            if ai.enabled { 0x86efac } else { 0x9aa3b2 },
                            if ai.enabled { 0x143a2c } else { 0x20242d },
                        ))
                        .child(div().text_size(z(13.)).text_color(rgb(0xf3f4f6)).child(
                            if ai.model.is_empty() {
                                "未配置模型".to_string()
                            } else {
                                ai.model.clone()
                            },
                        ))
                        .child(
                            div()
                                .text_size(z(12.))
                                .text_color(rgb(0x9aa3b2))
                                .child(format!("Key 来源：{}", ai.key_source)),
                        )
                        .child(div().flex_1())
                        .child(badge(
                            if ai.auto_apply {
                                format!("自动应用 ≥ {}", ai.auto_apply_min_severity)
                            } else {
                                "自动应用关闭".to_string()
                            },
                            0xc084fc,
                            0x2e1a47,
                        )),
                )
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child(format!(
                            "自动分析间隔 {} 秒 · 自审间隔 {} 秒 · 灰度 TTL {} 秒 · 转正 TTL {} 秒",
                            ai.analyze_interval_secs,
                            ai.review_interval_secs,
                            ai.trial_ttl_secs,
                            ai.promote_ttl_secs
                        )),
                ),
        );

        root = root.child(
            div()
                .flex()
                .gap(z(12.))
                .child(metrics_card("近 24h", status.metrics_24h.clone()))
                .child(metrics_card("近 7 天", status.metrics_7d.clone())),
        );

        let mut exposure = card().child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(section_label("主机暴露面"))
                .child(div().text_size(z(11.)).text_color(rgb(0x6b7280)).child(
                    match self.exposure.ts {
                        Some(ts) => format!(
                            "上次扫描 {} · {} 个监听端点",
                            fmt_ts(ts),
                            self.exposure.entries.len()
                        ),
                        None => "尚未扫描".to_string(),
                    },
                )),
        );
        if self.exposure.entries.is_empty() {
            exposure = exposure.child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x8b93a1))
                    .child("尚无暴露面快照：点击「立即扫描暴露面」生成。"),
            );
        } else {
            let mut list = div()
                .flex()
                .flex_col()
                .gap(z(4.))
                .p(z(10.))
                .rounded(z(8.))
                .bg(rgb(0x0f1218));
            for entry in self.exposure.entries.iter().take(14) {
                list = list.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(10.))
                        .child(cell(entry.proto.to_uppercase(), 52., 0x93c5fd))
                        .child(cell(entry.addr.clone(), 180., 0xf3f4f6))
                        .child(cell(format!("PID {}", entry.pid), 80., 0x6b7280))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(z(12.))
                                .text_color(rgb(0xcbd5e1))
                                .child(entry.process.clone()),
                        ),
                );
            }
            exposure = exposure.child(list);
            if self.exposure.entries.len() > 14 {
                exposure = exposure.child(div().text_size(z(11.)).text_color(rgb(0x6b7280)).child(
                    format!(
                        "…其余 {} 个监听端点可通过 GET /api/exposure 查看",
                        self.exposure.entries.len() - 14
                    ),
                ));
            }
        }
        exposure = exposure.child(
            div()
                .flex()
                .items_center()
                .gap(z(8.))
                .child(button(
                    "exposure-scan",
                    "立即扫描暴露面",
                    BtnKind::Secondary,
                    cx,
                    |this, _, cx| {
                        this.spawn_action(cx, || {
                            let api = ApiClient::local()?;
                            api.post("/api/exposure/scan", Value::Null)?;
                            Ok("暴露面扫描完成".into())
                        });
                    },
                ))
                .child(button(
                    "exposure-scan-ai",
                    "扫描并让 AI 评估",
                    BtnKind::Primary,
                    cx,
                    |this, _, cx| {
                        this.spawn_action(cx, || {
                            let api = ApiClient::local()?;
                            api.post("/api/exposure/scan", Value::Null)?;
                            api.post("/api/ai/analyze", Value::Null)?;
                            Ok("暴露面扫描完成，AI 评估已开始".into())
                        });
                    },
                )),
        );
        root = root.child(exposure);

        let mut filters: Vec<AnyElement> = Vec::new();
        for (value, label) in [
            ("", "全部"),
            ("pending", "待决"),
            ("applied", "已应用"),
            ("dismissed", "已驳回"),
        ] {
            filters.push(chip(
                SharedString::from(format!("proposal-filter-{value}")),
                label,
                self.proposal_filter == value,
                cx,
                move |this, _, cx| {
                    this.proposal_filter = value;
                    cx.notify();
                },
            ));
        }
        let filtered: Vec<&ProposalRow> = self
            .proposals
            .iter()
            .filter(|p| self.proposal_filter.is_empty() || p.status == self.proposal_filter)
            .collect();
        let mut proposals = card().child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(section_label(format!("AI 建议 {}", filtered.len())))
                .child(div().flex().items_center().gap(z(6.)).children(filters)),
        );
        if filtered.is_empty() {
            proposals = proposals.child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x8b93a1))
                    .child("暂无 AI 建议：配置 AI 并点击「立即分析」，或等待下一个自动分析周期。"),
            );
        } else {
            for proposal in filtered {
                let id = proposal.id;
                let action_label = match proposal.action.as_str() {
                    "credential_spray" => "凭证喷洒战役",
                    "block" => "封禁",
                    "tune_detection" => "调参",
                    other => other,
                };
                let (status_fg, status_bg) = status_color(&proposal.status);
                let mut row = div()
                    .flex()
                    .flex_col()
                    .gap(z(8.))
                    .p(z(12.))
                    .rounded(z(8.))
                    .bg(rgb(0x13161c))
                    .border_1()
                    .border_color(rgb(0x222733));
                row =
                    row.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(8.))
                            .child(badge(
                                proposal.severity.clone(),
                                severity_color(&proposal.severity),
                                0x20242d,
                            ))
                            .child(badge(format!("#{id}"), 0x9aa3b2, 0x20242d))
                            .child(badge(action_label.to_string(), 0xbfdbfe, 0x1e3a5f))
                            .child(badge(status_label(&proposal.status), status_fg, status_bg))
                            .child(div().text_size(z(13.)).text_color(rgb(0xf3f4f6)).child(
                                format!(
                                    "{} · {} {}",
                                    proposal.remote_ip,
                                    proposal.protocol.to_uppercase(),
                                    proposal
                                        .local_port
                                        .map(|p| p.to_string())
                                        .unwrap_or_else(|| "任意".into())
                                ),
                            ))
                            .child(div().flex_1())
                            .child(
                                div()
                                    .text_size(z(11.))
                                    .text_color(rgb(0x6b7280))
                                    .child(format_relative_time(proposal.created_ts)),
                            ),
                    );
                if !proposal.reason.is_empty() {
                    row = row.child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0xcbd5e1))
                            .child(proposal.reason.clone()),
                    );
                }
                if !proposal.analysis.is_empty() {
                    let analysis: String = proposal.analysis.chars().take(400).collect();
                    row = row.child(
                        div()
                            .text_size(z(11.))
                            .text_color(rgb(0x6b7280))
                            .child(format!("AI 分析：{analysis}")),
                    );
                }
                let mut actions: Vec<AnyElement> = Vec::new();
                if proposal.status == "pending" {
                    if proposal.action == "credential_spray" {
                        actions.push(button(
                            SharedString::from(format!("proposal-confirm-{id}")),
                            "确认战役",
                            BtnKind::Success,
                            cx,
                            move |this, _, cx| {
                                this.spawn_action(cx, move || {
                                    let api = ApiClient::local()?;
                                    api.post(&format!("/api/proposals/{id}/confirm"), Value::Null)?;
                                    Ok(format!("提案 #{id} 战役已确认"))
                                });
                            },
                        ));
                    } else {
                        actions.push(button(
                            SharedString::from(format!("proposal-apply-{id}")),
                            "灰度应用",
                            BtnKind::Primary,
                            cx,
                            move |this, _, cx| {
                                this.spawn_action(cx, move || {
                                    let api = ApiClient::local()?;
                                    api.post(&format!("/api/proposals/{id}/apply"), Value::Null)?;
                                    Ok(format!("提案 #{id} 已灰度应用"))
                                });
                            },
                        ));
                    }
                    actions.push(button(
                        SharedString::from(format!("proposal-dismiss-{id}")),
                        "忽略",
                        BtnKind::Secondary,
                        cx,
                        move |this, _, cx| {
                            this.proposal_dismiss = if this.proposal_dismiss == Some(id) {
                                None
                            } else {
                                Some(id)
                            };
                            cx.notify();
                        },
                    ));
                    if !proposal.remote_ip.is_empty() {
                        let ip = proposal.remote_ip.clone();
                        let port = proposal.local_port;
                        actions.push(button(
                            SharedString::from(format!("proposal-fp-{id}")),
                            "误报",
                            BtnKind::Warn,
                            cx,
                            move |this, _, cx| {
                                let ip = ip.clone();
                                this.spawn_action(cx, move || {
                                    let api = ApiClient::local()?;
                                    api.mark_false_positive(&ip, "AI 建议标记误报", port)?;
                                    Ok(format!("已将 {ip} 标记为误报"))
                                });
                            },
                        ));
                    }
                }
                if let Some(rule_id) = proposal.applied_rule_id {
                    row = row.child(
                        div()
                            .text_size(z(11.))
                            .text_color(rgb(0x86efac))
                            .child(format!("应用规则 #{rule_id}")),
                    );
                }
                if !actions.is_empty() {
                    row = row.child(div().flex().items_center().gap(z(8.)).children(actions));
                }
                if self.proposal_dismiss == Some(id) {
                    row = row.child(self.dismiss_panel(id, cx));
                }
                proposals = proposals.child(row);
            }
        }
        root = root.child(proposals);

        let mut feedback = card().child(section_label("误报 / 白名单抑制"));
        if self.feedback.is_empty() {
            feedback = feedback.child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x8b93a1))
                    .child("暂无抑制中的来源：标记误报后，该来源在此列出，期间自动封禁跳过。"),
            );
        } else {
            for fp in &self.feedback {
                let value = fp.value.clone();
                feedback = feedback.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(10.))
                        .p(z(10.))
                        .rounded(z(8.))
                        .bg(rgb(0x13161c))
                        .child(cell(
                            if let Some(port) = fp.local_port {
                                format!("{value}:{port}")
                            } else {
                                value.clone()
                            },
                            170.,
                            0xf3f4f6,
                        ))
                        .child(cell(format!("{} 次触发", fp.count), 90., 0x9aa3b2))
                        .child(cell(
                            format!("抑制至 {}", fmt_ts(fp.last_ts + 14 * 86_400)),
                            190.,
                            0x6b7280,
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(z(12.))
                                .text_color(rgb(0x9aa3b2))
                                .child(fp.note.clone()),
                        )
                        .child(button(
                            SharedString::from(format!("fp-clear-{}", fp.value)),
                            "取消抑制",
                            BtnKind::Danger,
                            cx,
                            move |this, _, cx| {
                                let value = value.clone();
                                this.spawn_action(cx, move || {
                                    let api = ApiClient::local()?;
                                    api.delete(&format!(
                                        "/api/feedback/{}",
                                        ApiClient::enc(&value)
                                    ))?;
                                    Ok(format!("已取消 {value} 的误报抑制"))
                                });
                            },
                        )),
                );
            }
        }
        root = root.child(feedback);

        let mut runs = card().child(section_label("AI 运行记录"));
        if self.ai_runs.is_empty() {
            runs = runs.child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0x8b93a1))
                    .child("尚无 AI 分析记录。"),
            );
        } else {
            for run in self.ai_runs.iter().take(10) {
                runs = runs.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(10.))
                        .p(z(8.))
                        .border_b_1()
                        .border_color(rgb(0x222733))
                        .child(cell(format_relative_time(run.ts), 90., 0x8b93a1))
                        .child(cell(
                            if run.model.is_empty() {
                                "-".into()
                            } else {
                                run.model.clone()
                            },
                            140.,
                            0x93c5fd,
                        ))
                        .child(badge(
                            if run.ok { "成功" } else { "失败" },
                            if run.ok { 0x86efac } else { 0xfca5a5 },
                            if run.ok { 0x143a2c } else { 0x3a1d22 },
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(z(12.))
                                .text_color(rgb(0xcbd5e1))
                                .child(run.summary.clone()),
                        ),
                );
            }
        }
        root = root.child(runs);
        root = root.child(intel_card(&self.intel));
        root.into_any_element()
    }

    fn dismiss_panel(&self, id: i64, cx: &mut Context<Self>) -> AnyElement {
        card()
            .p(z(12.))
            .bg(rgb(0x1b1f27))
            .gap(z(8.))
            .child(
                div()
                    .text_size(z(12.))
                    .text_color(rgb(0xfcd34d))
                    .child(format!("驳回建议 #{id}：请填写原因")),
            )
            .child(self.text_input("dismiss_reason", cx))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(8.))
                    .child(button(
                        "dismiss-cancel",
                        "取消",
                        BtnKind::Secondary,
                        cx,
                        |this, _, cx| {
                            this.proposal_dismiss = None;
                            cx.notify();
                        },
                    ))
                    .child(button(
                        "dismiss-confirm",
                        "确认驳回",
                        BtnKind::Danger,
                        cx,
                        move |this, _, cx| {
                            let reason = this.input_value("dismiss_reason", cx).trim().to_string();
                            if reason.is_empty() {
                                this.toast = "驳回原因不能为空".into();
                                this.toast_error = true;
                                cx.notify();
                                return;
                            }
                            this.proposal_dismiss = None;
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.post(
                                    &format!("/api/proposals/{id}/dismiss"),
                                    serde_json::json!({ "reason": reason, "false_positive": false }),
                                )?;
                                Ok(format!("建议 #{id} 已驳回"))
                            });
                        },
                    )),
            )
            .into_any_element()
    }

    // ==================== 评审 ====================

    fn select_suggestion(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        let Some(row) = self.suggestions.iter().find(|s| s.id == id).cloned() else {
            return;
        };
        self.review_selected = Some(id);
        self.review_priority = if row.priority.is_empty() {
            "P2".into()
        } else {
            row.priority.clone()
        };
        self.set_input("review_title", row.title.clone(), window, cx);
        self.set_input("review_evidence", row.evidence.clone(), window, cx);
        self.set_input("review_action", row.action.clone(), window, cx);
        cx.notify();
    }

    fn review_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut root = div().flex().flex_col().gap(z(16.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(heading(
                    "评审",
                    format!(
                        "系统自审建议 · 人工决策 · 共 {} 条 · 待决 {} 条",
                        self.suggestions.len(),
                        self.suggestions
                            .iter()
                            .filter(|s| s.status == "pending")
                            .count()
                    ),
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(8.))
                        .child(button(
                            "review-refresh",
                            "刷新",
                            BtnKind::Secondary,
                            cx,
                            |this, _, cx| this.refresh_all(cx),
                        ))
                        .child(button(
                            "review-run",
                            "立即自审",
                            BtnKind::Primary,
                            cx,
                            |this, _, cx| {
                                this.spawn_action(cx, || {
                                    let api = ApiClient::local()?;
                                    let value = api.post("/api/review/run", Value::Null)?;
                                    Ok(value["message"]
                                        .as_str()
                                        .unwrap_or("自审已开始，完成后事件流通告")
                                        .to_string())
                                });
                            },
                        )),
                ),
        );
        root = root.child(
            card()
                .p(z(14.))
                .gap(z(8.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(10.))
                        .child(
                            div()
                                .text_size(z(12.))
                                .text_color(rgb(0x9aa3b2))
                                .child("决策备注"),
                        )
                        .child(div().flex_1().child(self.text_input("review_note", cx))),
                )
                .child(
                    div()
                        .text_size(z(11.))
                        .text_color(rgb(0x6b7280))
                        .child("采纳 / 拒绝 / 完成时，备注会一并记录到建议的决策历史。"),
                ),
        );
        let selected = self
            .review_selected
            .and_then(|id| self.suggestions.iter().find(|s| s.id == id).cloned());
        if self.suggestions.is_empty() {
            root = root.child(empty_card(
                "暂无评审建议",
                "系统自审会定时运行，也可以点击右上角「立即自审」立即触发。",
            ));
        } else {
            let mut left = div()
                .flex()
                .flex_col()
                .gap(z(8.))
                .w(z(330.))
                .flex_shrink_0();
            for suggestion in &self.suggestions {
                let id = suggestion.id;
                let active = self.review_selected == Some(id);
                let (fg, bg) = status_color(&suggestion.status);
                let priority_color = match suggestion.priority.as_str() {
                    "P1" => 0xf87171,
                    "P2" => 0xfbbf24,
                    _ => 0x9aa3b2,
                };
                let mut row =
                    div()
                        .id(SharedString::from(format!("review-row-{id}")))
                        .flex()
                        .flex_col()
                        .gap(z(6.))
                        .p(z(12.))
                        .rounded(z(8.))
                        .bg(if active { rgb(0x1e2635) } else { rgb(0x13161c) })
                        .border_1()
                        .border_color(if active { rgb(0x2563eb) } else { rgb(0x222733) })
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x1e2635)))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.select_suggestion(id, window, cx);
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(z(6.))
                                .child(badge(suggestion.priority.clone(), priority_color, 0x20242d))
                                .child(badge(status_label(&suggestion.status), fg, bg))
                                .child(div().text_size(z(10.)).text_color(rgb(0x6b7280)).child(
                                    format!("{} · {}", suggestion.category, suggestion.day),
                                )),
                        )
                        .child(
                            div()
                                .text_size(z(13.))
                                .text_color(rgb(0xf3f4f6))
                                .child(suggestion.title.clone()),
                        );
                if active {
                    row = row.child(
                        div()
                            .text_size(z(11.))
                            .text_color(rgb(0x93c5fd))
                            .child("已选中 · 在右侧编辑与决策"),
                    );
                }
                left = left.child(row);
            }
            let mut detail: AnyElement = if let Some(row) = &selected {
                let editable = row.status == "pending" || row.status == "adopted";
                let impl_label = match row.impl_path.as_str() {
                    "config" => "改配置",
                    "ops" => "人工操作",
                    _ => "需改码（进 ROADMAP）",
                };
                let mut detail = card().child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(8.))
                        .child(
                            div()
                                .text_size(z(15.))
                                .text_color(rgb(0xf3f4f6))
                                .child(row.title.clone()),
                        )
                        .child(badge(
                            row.priority.clone(),
                            if row.priority == "P1" {
                                0xf87171
                            } else if row.priority == "P2" {
                                0xfbbf24
                            } else {
                                0x9aa3b2
                            },
                            0x20242d,
                        ))
                        .child(badge(
                            status_label(&row.status),
                            status_color(&row.status).0,
                            status_color(&row.status).1,
                        )),
                );
                detail = detail.child(div().text_size(z(11.)).text_color(rgb(0x8b93a1)).child(
                    format!(
                        "{} · {} · {} · {}",
                        row.category, row.priority, row.day, impl_label
                    ),
                ));
                detail = detail.child(
                    div()
                        .text_size(z(12.))
                        .text_color(rgb(0x8b93a1))
                        .child("标题（可修正）"),
                );
                detail = detail.child(self.text_input("review_title", cx));
                detail = detail.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(z(6.))
                        .child(
                            div()
                                .text_size(z(12.))
                                .text_color(rgb(0x8b93a1))
                                .child("优先级"),
                        )
                        .children(["P1", "P2", "P3"].into_iter().map(|p| {
                            chip(
                                SharedString::from(format!("review-priority-{p}")),
                                p,
                                self.review_priority == p,
                                cx,
                                move |this, _, cx| {
                                    this.review_priority = p.to_string();
                                    cx.notify();
                                },
                            )
                        })),
                );
                detail = detail.child(
                    div()
                        .text_size(z(12.))
                        .text_color(rgb(0x8b93a1))
                        .child("证据（可修正）"),
                );
                detail = detail.child(self.text_input("review_evidence", cx));
                detail = detail.child(
                    div()
                        .text_size(z(12.))
                        .text_color(rgb(0x8b93a1))
                        .child("建议动作（可修正）"),
                );
                detail = detail.child(self.text_input("review_action", cx));
                if !row.note.is_empty() {
                    detail = detail.child(kv_row("决策备注", row.note.clone()));
                }
                let mut actions: Vec<AnyElement> = Vec::new();
                if editable {
                    let id = row.id;
                    actions.push(button(
                        "review-save",
                        "保存修正",
                        BtnKind::Secondary,
                        cx,
                        move |this, _, cx| {
                            let title = this.input_value("review_title", cx).trim().to_string();
                            if title.is_empty() {
                                this.toast = "标题不能为空".into();
                                this.toast_error = true;
                                cx.notify();
                                return;
                            }
                            let priority = this.review_priority.clone();
                            let evidence =
                                this.input_value("review_evidence", cx).trim().to_string();
                            let action = this.input_value("review_action", cx).trim().to_string();
                            this.spawn_action(cx, move || {
                                let api = ApiClient::local()?;
                                api.post(
                                    &format!("/api/suggestions/{id}/edit"),
                                    serde_json::json!({
                                        "title": title,
                                        "priority": priority,
                                        "evidence": evidence,
                                        "action": action,
                                    }),
                                )?;
                                Ok("修正已保存".into())
                            });
                        },
                    ));
                }
                let id = row.id;
                let decide = move |status: &'static str,
                                   message: &'static str,
                                   this: &mut PrototypeApp,
                                   cx: &mut Context<PrototypeApp>| {
                    let note = this.input_value("review_note", cx);
                    this.spawn_action(cx, move || {
                        let api = ApiClient::local()?;
                        api.post(
                            &format!("/api/suggestions/{id}/status"),
                            serde_json::json!({ "status": status, "note": note }),
                        )?;
                        Ok(message.to_string())
                    });
                };
                match row.status.as_str() {
                    "pending" => {
                        actions.push(button(
                            "review-adopt",
                            "采纳",
                            BtnKind::Success,
                            cx,
                            move |this, _, cx| decide("adopted", "已采纳该建议", this, cx),
                        ));
                        actions.push(button(
                            "review-reject",
                            "拒绝",
                            BtnKind::Danger,
                            cx,
                            move |this, _, cx| decide("rejected", "已拒绝该建议", this, cx),
                        ));
                    }
                    "adopted" => {
                        actions.push(button(
                            "review-complete",
                            "完成",
                            BtnKind::Success,
                            cx,
                            move |this, _, cx| decide("completed", "已标记为完成", this, cx),
                        ));
                    }
                    _ => {
                        detail = detail.child(
                            div()
                                .text_size(z(12.))
                                .text_color(rgb(0x8b93a1))
                                .child("已终态"),
                        );
                    }
                }
                if !actions.is_empty() {
                    detail = detail.child(div().flex().items_center().gap(z(8.)).children(actions));
                }
                detail.into_any_element()
            } else {
                empty_card(
                    "请选择左侧的一条建议",
                    "选中后可查看证据、修正内容并做采纳 / 拒绝 / 完成决策。",
                )
            };
            if self.dashboard_error.is_some() {
                detail = div()
                    .flex()
                    .flex_col()
                    .gap(z(10.))
                    .child(error_banner(
                        self.dashboard_error.as_deref().unwrap_or_default(),
                    ))
                    .child(detail)
                    .into_any_element();
            }
            let _ = &mut detail;
            root = root.child(
                div()
                    .flex()
                    .items_start()
                    .gap(z(16.))
                    .child(left)
                    .child(div().flex_1().min_w_0().child(detail)),
            );
        }
        root.into_any_element()
    }

    // ==================== 帮助 ====================

    fn help_page(&self, _cx: &mut Context<Self>) -> AnyElement {
        const MANUAL: &str = include_str!("../../../docs/MANUAL.md");
        let mut body = div().flex().flex_col().gap(z(6.));
        let mut in_code = false;
        let mut code_buffer = String::new();
        for line in MANUAL.lines() {
            let trimmed = line.trim_end();
            if trimmed.trim_start().starts_with("```") {
                if in_code {
                    body = body.child(mono_block(code_buffer.clone()));
                    code_buffer.clear();
                    in_code = false;
                } else {
                    in_code = true;
                }
                continue;
            }
            if in_code {
                code_buffer.push_str(trimmed);
                code_buffer.push('\n');
                continue;
            }
            if trimmed.is_empty() {
                body = body.child(div().h(z(4.)));
            } else if trimmed == "---" {
                body = body.child(div().h(z(1.)).w_full().bg(rgb(0x2a2f3a)));
            } else if let Some(rest) = trimmed.strip_prefix("### ") {
                body = body.child(
                    div()
                        .mt(z(6.))
                        .text_size(z(14.))
                        .text_color(rgb(0xf3f4f6))
                        .child(strip_md(rest)),
                );
            } else if let Some(rest) = trimmed.strip_prefix("## ") {
                body = body.child(
                    div()
                        .mt(z(12.))
                        .text_size(z(18.))
                        .text_color(rgb(0x93c5fd))
                        .child(strip_md(rest)),
                );
            } else if let Some(rest) = trimmed.strip_prefix("# ") {
                body = body.child(
                    div()
                        .text_size(z(22.))
                        .text_color(rgb(0xf9fafb))
                        .child(strip_md(rest)),
                );
            } else if let Some(rest) = trimmed.strip_prefix("- ") {
                body = body.child(
                    div()
                        .flex()
                        .items_start()
                        .gap(z(8.))
                        .child(div().text_size(z(12.)).text_color(rgb(0x60a5fa)).child("•"))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(z(12.))
                                .text_color(rgb(0xcbd5e1))
                                .child(strip_md(rest)),
                        ),
                );
            } else if trimmed.starts_with('|') {
                body = body.child(mono_block(strip_md(trimmed)));
            } else {
                body = body.child(
                    div()
                        .text_size(z(12.))
                        .text_color(rgb(0xcbd5e1))
                        .child(strip_md(trimmed)),
                );
            }
        }
        if !code_buffer.is_empty() {
            body = body.child(mono_block(code_buffer));
        }
        div()
            .flex()
            .flex_col()
            .gap(z(16.))
            .child(heading(
                "帮助",
                format!(
                    "集成操作手册 v{} · 随版本内置更新（docs/MANUAL.md）",
                    LOCAL_VERSION
                ),
            ))
            .child(card().p(z(24.)).gap(z(8.)).child(body))
            .into_any_element()
    }
    fn page_content(&self, cx: &mut Context<Self>) -> AnyElement {
        match self.page {
            Page::Settings => self.settings_page(cx),
            Page::Dashboard => self.dashboard_page(cx),
            Page::Events => self.events_page(cx),
            Page::Firewall => self.firewall_page(cx),
            Page::Honeypot => self.honeypot_page(cx),
            Page::AiAgent => self.ai_agent_page(cx),
            Page::Org => self.org_page(cx),
            Page::Ai => self.ai_page(cx),
            Page::Review => self.review_page(cx),
            Page::Help => self.help_page(cx),
        }
    }
}

fn field(label: &'static str, control: AnyElement, width: f32) -> Div {
    let mut root = div().flex().flex_col().gap(z(6.)).min_w_0();
    if width > 0.0 {
        root = root.w(z(width)).flex_shrink_0();
    } else {
        root = root.flex_1();
    }
    root.child(
        div()
            .text_size(z(11.))
            .text_color(rgb(0x8b93a1))
            .child(label),
    )
    .child(control)
}

fn mini_stat(label: &'static str, value: impl Into<SharedString>) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(z(2.))
        .flex_1()
        .child(
            div()
                .text_size(z(11.))
                .text_color(rgb(0x8b93a1))
                .child(label),
        )
        .child(
            div()
                .text_size(z(18.))
                .text_color(rgb(0xf3f4f6))
                .child(value.into()),
        )
        .into_any_element()
}

fn metrics_card(label: &'static str, metrics: ValueMetrics) -> AnyElement {
    let adoption_rate = if metrics.proposed > 0 {
        format!(
            "{:.0}%",
            metrics.applied as f64 * 100.0 / metrics.proposed as f64
        )
    } else {
        "—".to_string()
    };
    let fp_rate = if metrics.applied > 0 {
        format!("{:.0}%", metrics.fp as f64 * 100.0 / metrics.applied as f64)
    } else {
        "—".to_string()
    };
    card()
        .flex_1()
        .gap(z(10.))
        .p(z(16.))
        .child(section_label(format!("价值指标 · {label}")))
        .child(
            div()
                .flex()
                .gap(z(10.))
                .child(mini_stat("建议", metrics.proposed.to_string()))
                .child(mini_stat("采纳", metrics.applied.to_string()))
                .child(mini_stat("误报", metrics.fp.to_string()))
                .child(mini_stat("自动封禁", metrics.auto_blocks.to_string())),
        )
        .child(
            div()
                .text_size(z(11.))
                .text_color(rgb(0x6b7280))
                .child(format!(
                    "采纳率 {adoption_rate} · 误报率 {fp_rate} · 快路径 {} · AI {}",
                    metrics.auto_blocks_engine, metrics.auto_blocks_ai
                )),
        )
        .into_any_element()
}

fn stat_i64(value: &serde_json::Value, key: &str) -> i64 {
    value.get(key).and_then(|v| v.as_i64()).unwrap_or(0)
}

fn sha8(value: Option<&str>) -> String {
    value
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(8).collect::<String>())
        .unwrap_or_else(|| "-".into())
}

fn fmt_ts_short(ts: i64) -> String {
    if ts <= 0 {
        return "-".into();
    }
    fmt_ts(ts).chars().skip(5).collect()
}

fn intel_card(rows: &[IntelRow]) -> AnyElement {
    let mut root = card().child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(section_label(format!("情报订阅 · 在库 {} 条", rows.len())))
            .child(
                div()
                    .text_size(z(11.))
                    .text_color(rgb(0x6b7280))
                    .child("来源增删与信任分级在 config.toml [intel.sources]"),
            ),
    );
    if rows.is_empty() {
        root = root.child(
            div()
                .text_size(z(12.))
                .text_color(rgb(0x8b93a1))
                .child("尚未拉取情报；可在 设置 → 检测与感知 中点击「手动拉取一轮」。"),
        );
    } else {
        for row in rows.iter().take(12) {
            root = root.child(
                div()
                    .flex()
                    .items_center()
                    .gap(z(10.))
                    .p(z(6.))
                    .border_b_1()
                    .border_color(rgb(0x222733))
                    .child(cell(row.source.clone(), 120., 0x93c5fd))
                    .child(cell(row.kind.clone(), 70., 0x9aa3b2))
                    .child(cell(row.value.clone(), 190., 0xf3f4f6))
                    .child(badge(
                        row.confidence.clone(),
                        if row.confidence == "high" {
                            0x86efac
                        } else {
                            0xfbbf24
                        },
                        0x20242d,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .text_size(z(11.))
                            .text_color(rgb(0x6b7280))
                            .child(format!("到期 {}", fmt_ts(row.expires_ts))),
                    ),
            );
        }
    }
    root.into_any_element()
}

fn strip_md(line: &str) -> String {
    let mut out = String::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' | '`' => {}
            '[' => {
                let mut label = String::new();
                while let Some(next) = chars.next() {
                    if next == ']' {
                        break;
                    }
                    label.push(next);
                }
                if chars.peek() == Some(&'(') {
                    chars.next();
                    let mut url = String::new();
                    while let Some(next) = chars.next() {
                        if next == ')' {
                            break;
                        }
                        url.push(next);
                    }
                    out.push_str(&label);
                    out.push_str(" (");
                    out.push_str(&url);
                    out.push(')');
                } else {
                    out.push('[');
                    out.push_str(&label);
                    out.push(']');
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn error_banner(error: &str) -> AnyElement {
    div()
        .p(z(14.))
        .rounded(z(10.))
        .bg(rgb(0x2a1d1d))
        .border_1()
        .border_color(rgb(0x5b2a2a))
        .text_size(z(12.))
        .text_color(rgb(0xfca5a5))
        .child(error.to_string())
        .into_any_element()
}

fn warn_banner(text: impl Into<SharedString>) -> AnyElement {
    div()
        .p(z(14.))
        .rounded(z(10.))
        .bg(rgb(0x332916))
        .border_1()
        .border_color(rgb(0x5c4a22))
        .text_size(z(12.))
        .text_color(rgb(0xfcd34d))
        .child(text.into())
        .into_any_element()
}

fn empty_card(title: &'static str, text: &'static str) -> AnyElement {
    card()
        .items_center()
        .justify_center()
        .py(z(36.))
        .child(
            div()
                .text_size(z(15.))
                .text_color(rgb(0x9aa3b2))
                .child(title),
        )
        .child(
            div()
                .text_size(z(12.))
                .text_color(rgb(0x6b7280))
                .child(text),
        )
        .into_any_element()
}

fn col_hdr(label: &'static str, width: f32) -> AnyElement {
    div()
        .w(z(width))
        .flex_shrink_0()
        .text_size(z(11.))
        .text_color(rgb(0x6b7280))
        .child(label)
        .into_any_element()
}

fn cell(text: impl Into<SharedString>, width: f32, color: u32) -> AnyElement {
    div()
        .w(z(width))
        .flex_shrink_0()
        .text_size(z(12.))
        .text_color(rgb(color))
        .child(text.into())
        .into_any_element()
}

fn mono_block(text: impl Into<SharedString>) -> AnyElement {
    div()
        .w_full()
        .p(z(10.))
        .rounded(z(8.))
        .bg(rgb(0x0f1218))
        .border_1()
        .border_color(rgb(0x242832))
        .font_family("Consolas")
        .text_size(z(12.))
        .text_color(rgb(0xcbd5e1))
        .child(text.into())
        .into_any_element()
}

fn event_detail_card(ev: &EventRow) -> AnyElement {
    let mut body = card();
    body = body.child(
        div()
            .flex()
            .items_center()
            .gap(z(10.))
            .child(
                div()
                    .text_size(z(15.))
                    .text_color(rgb(0xf3f4f6))
                    .child(format!("事件详情 #{}", ev.id)),
            )
            .child(badge(ev.kind.clone(), event_color(&ev.kind), 0x20242d)),
    );
    body = body.child(kv_row("时间", fmt_ts(ev.ts)));
    if !ev.listener.is_empty() {
        body = body.child(kv_row(
            "蜜罐",
            format!(
                "{} · 本地端口 {}",
                ev.listener,
                if ev.local_port == 0 {
                    "未知（旧记录）".to_string()
                } else {
                    ev.local_port.to_string()
                }
            ),
        ));
    }
    if !ev.remote_ip.is_empty() {
        body = body.child(kv_row(
            "来源",
            format!("{}:{}", ev.remote_ip, ev.remote_port),
        ));
    }
    body = body.child(kv_row("摘要", ev.summary.clone()));
    if !ev.rule_id.is_empty() {
        body = body.child(kv_row("命中规则", ev.rule_id.clone()));
    }
    if !ev.http_hint.is_empty()
        && let Ok(hint) = serde_json::from_str::<serde_json::Value>(&ev.http_hint)
    {
        if let Some(method) = hint["method"].as_str() {
            body = body.child(kv_row("HTTP 方法", method.to_string()));
        }
        if let Some(path) = hint["path"].as_str() {
            body = body.child(kv_row("路径", path.to_string()));
        }
        if let Some(host) = hint["host"].as_str() {
            body = body.child(kv_row("Host", host.to_string()));
        }
        if let Some(ua) = hint["user_agent"].as_str() {
            body = body.child(kv_row("User-Agent", ua.to_string()));
        }
        if let Some(tags) = hint["tags"].as_array() {
            let joined = tags
                .iter()
                .filter_map(|tag| tag.as_str())
                .collect::<Vec<_>>()
                .join("  ");
            if !joined.is_empty() {
                body = body.child(kv_row("标签", joined));
            }
        }
    }
    if !ev.tls_fp.is_empty() {
        body = body.child(kv_row("JA3", ev.tls_fp.clone()));
    }
    if !ev.tls_ja4.is_empty() {
        body = body.child(kv_row("JA4", ev.tls_ja4.clone()));
    }
    if !ev.interaction.is_empty()
        && let Ok(steps) = serde_json::from_str::<Vec<serde_json::Value>>(&ev.interaction)
        && !steps.is_empty()
    {
        body = body.child(
            div()
                .text_size(z(12.))
                .text_color(rgb(0xfbbf24))
                .child(format!("交互序列（{} 条命令）", steps.len())),
        );
        for step in steps.iter().take(10) {
            let command = step["command"].as_str().unwrap_or("");
            let response = step["response"].as_str().unwrap_or("");
            body = body.child(mono_block(format!("$ {command}\n{response}")));
        }
        if steps.len() > 10 {
            body = body.child(
                div()
                    .text_size(z(11.))
                    .text_color(rgb(0x6b7280))
                    .child(format!("…其余 {} 条命令可通过 API 查看", steps.len() - 10)),
            );
        }
    }
    if !ev.payload.is_empty() {
        body = body.child(
            div()
                .text_size(z(12.))
                .text_color(rgb(0x9aa3b2))
                .child("载荷（清洗截断）"),
        );
        let text: String = ev.payload.chars().take(2000).collect();
        body = body.child(mono_block(text));
        if ev.payload.chars().count() > 2000 {
            body = body.child(
                div()
                    .text_size(z(11.))
                    .text_color(rgb(0x6b7280))
                    .child(format!(
                        "…已截断，共 {} 字符，可通过 API 查看",
                        ev.payload.chars().count()
                    )),
            );
        }
    }
    body.into_any_element()
}

fn fmt_ts(ts: i64) -> String {
    if ts <= 0 {
        return "-".into();
    }
    // UI 以本机时区（中国标准时间 UTC+8）展示，避免为原型引入时区数据库依赖。
    let secs = ts + 8 * 3600;
    let days = secs.div_euclid(86_400);
    let of_day = secs.rem_euclid(86_400);
    let (h, m, s) = (of_day / 3600, (of_day % 3600) / 60, of_day % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}")
}

fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let core = value.trim().trim_start_matches(['v', 'V']);
    let core = core.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

fn build_update_client(no_proxy: bool) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .user_agent(format!("aisafeguard-gpui-prototype/{LOCAL_VERSION}"))
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15));
    if no_proxy {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("HTTP 客户端构建失败：{e}"))
}

fn get_update_bytes(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, String> {
    let mut response = client
        .get(url)
        .timeout(Duration::from_secs(12))
        .send()
        .and_then(|response| response.error_for_status())
        .map_err(|e| format!("GET {url} 失败：{e}"))?;
    let mut bytes = Vec::new();
    response
        .by_ref()
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("读取 {url} 失败：{e}"))?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!("{url} 响应超过上限"));
    }
    Ok(bytes)
}

fn manifest_version(bytes: &[u8]) -> Result<String, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("更新清单 JSON 解析失败：{e}"))?;
    let version = value
        .get("version")
        .and_then(|version| version.as_str())
        .ok_or_else(|| "更新清单缺少 version".to_string())?;
    if parse_version(version).is_none() {
        return Err(format!("更新清单版本号非法：{version}"));
    }
    Ok(version.to_string())
}

fn fetch_github_version(client: &reqwest::blocking::Client) -> Result<String, String> {
    manifest_version(&get_update_bytes(client, GITHUB_MANIFEST_URL)?)
}

fn fetch_github_proxy_version(
    client: &reqwest::blocking::Client,
    proxy: GitHubProxy,
) -> Result<String, String> {
    let url = format!("{}{GITHUB_MANIFEST_URL}", proxy.prefix());
    manifest_version(&get_update_bytes(client, &url)?)
}

fn fetch_gitee_version(client: &reqwest::blocking::Client) -> Result<String, String> {
    let api = get_update_bytes(client, GITEE_API_LATEST)?;
    let value: serde_json::Value =
        serde_json::from_slice(&api).map_err(|e| format!("Gitee API JSON 解析失败：{e}"))?;
    let tag = value
        .get("tag_name")
        .and_then(|tag| tag.as_str())
        .filter(|tag| {
            !tag.is_empty()
                && tag.len() <= 64
                && tag
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        })
        .ok_or_else(|| "Gitee latest tag 非法".to_string())?;
    let url = format!("{GITEE_DOWNLOAD}/{tag}/aisafeguard-update.json");
    manifest_version(&get_update_bytes(client, &url)?)
}

/// 只读取最新版本号：按所选线路走 Gitee / GitHub / 加速代理；
/// 原型不下载、不安装、不验签，后续接正式更新时复用 app 的签名校验实现。
fn fetch_latest_version(route: UpdateRoute, proxy: GitHubProxy) -> Result<String, String> {
    let single = [route];
    let modes: &[UpdateRoute] = match route {
        UpdateRoute::Auto => &[UpdateRoute::Gitee, UpdateRoute::GitHub, UpdateRoute::Proxy],
        _ => &single,
    };
    let mut errors = Vec::new();
    for no_proxy in [false, true] {
        let client = match build_update_client(no_proxy) {
            Ok(client) => client,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        for &mode in modes {
            let (label, result) = match mode {
                UpdateRoute::Gitee => ("Gitee", fetch_gitee_version(&client)),
                UpdateRoute::GitHub => ("GitHub", fetch_github_version(&client)),
                UpdateRoute::Proxy => (proxy.label(), fetch_github_proxy_version(&client, proxy)),
                UpdateRoute::Auto => unreachable!(),
            };
            match result {
                Ok(version) => return Ok(version),
                Err(error) => errors.push(format!("{label}：{error}")),
            }
        }
    }
    Err(errors.join("；"))
}

fn read_api_port(config: &Path) -> u16 {
    let Ok(text) = fs::read_to_string(config) else {
        return 7420;
    };
    let mut in_api = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_api = line == "[api]";
            continue;
        }
        if in_api
            && let Some(value) = line.strip_prefix("port")
            && let Some(value) = value.trim().strip_prefix('=')
            && let Ok(port) = value.trim().parse::<u16>()
        {
            return port;
        }
    }
    7420
}

fn api_get_json(
    client: &reqwest::blocking::Client,
    url: &str,
    token: &str,
) -> Result<serde_json::Value, String> {
    let response = client
        .get(url)
        .bearer_auth(token)
        .send()
        .and_then(|response| response.error_for_status())
        .map_err(|e| format!("本机服务请求失败（{url}）：{e}"))?;
    serde_json::from_reader(response).map_err(|e| format!("本机服务响应 JSON 解析失败：{e}"))
}

/// 读取本机 AI-SafeGuard 服务的 /api/status + /api/stats + /api/events；
/// 服务未安装/运行仅影响仪表盘展示。
fn fetch_dashboard_data() -> Result<DashboardData, String> {
    let data_dir = std::env::var_os("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("aisafeguard");
    let token = fs::read_to_string(data_dir.join("api-token"))
        .map_err(|e| format!("未找到本机服务 token（{}）：{e}", data_dir.display()))?
        .trim()
        .to_string();
    let port = read_api_port(&data_dir.join("config.toml"));
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| format!("HTTP 客户端构建失败：{e}"))?;
    let base = format!("http://127.0.0.1:{port}");
    let value = api_get_json(&client, &format!("{base}/api/status"), &token)?;
    let stats = api_get_json(&client, &format!("{base}/api/stats"), &token)?;
    let events = api_get_json(&client, &format!("{base}/api/events?limit=20"), &token)?;
    let status: StatusData =
        serde_json::from_value(value).map_err(|e| format!("本机服务状态 JSON 解析失败：{e}"))?;
    let top_ips = stats
        .get("top_ips")
        .cloned()
        .and_then(|value| serde_json::from_value::<Vec<TopIp>>(value).ok())
        .unwrap_or_default();
    let events = serde_json::from_value::<Vec<EventRow>>(events).unwrap_or_default();
    Ok(DashboardData {
        status,
        top_ips,
        events,
    })
}

fn format_relative_time(ts: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let delta = now.saturating_sub(ts);
    if delta < 10 {
        "刚刚".to_string()
    } else if delta < 60 {
        format!("{delta} 秒前")
    } else if delta < 3_600 {
        format!("{} 分钟前", delta / 60)
    } else if delta < 86_400 {
        format!("{} 小时前", delta / 3_600)
    } else {
        format!("{} 天前", delta / 86_400)
    }
}

fn format_uptime(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    if days > 0 {
        format!("{days} 天 {hours} 小时")
    } else if hours > 0 {
        format!("{hours} 小时 {minutes} 分")
    } else {
        format!("{minutes} 分钟")
    }
}

fn open_external_url(url: &str) {
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

fn link_button(
    id: &'static str,
    label: &'static str,
    url: &'static str,
    cx: &mut Context<PrototypeApp>,
) -> AnyElement {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .h(z(28.))
        .px(z(12.))
        .rounded(z(6.))
        .bg(rgb(0x20242d))
        .cursor_pointer()
        .hover(|s| s.bg(rgb(0x2a3140)))
        .on_click(cx.listener(move |_this, _, _, _| {
            open_external_url(url);
        }))
        .child(
            div()
                .text_size(z(12.))
                .text_color(rgb(0x93c5fd))
                .child(label),
        )
        .into_any_element()
}

impl Render for PrototypeApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.ensure_inputs(window, cx);
        self.sync_settings_inputs(window, cx);
        let mut content = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .h_full()
            .p(z(28.));
        if !self.toast.is_empty() {
            let toast = self.toast.clone();
            let error = self.toast_error;
            content = content.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(z(12.))
                    .mb(z(10.))
                    .px(z(14.))
                    .py(z(8.))
                    .rounded(z(8.))
                    .bg(rgb(if error { 0x3a1d22 } else { 0x143a2c }))
                    .border_1()
                    .border_color(rgb(if error { 0x5b2a2a } else { 0x1c4d3a }))
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(if error { 0xfca5a5 } else { 0x86efac }))
                            .child(toast),
                    )
                    .child(
                        div()
                            .id("toast-close")
                            .cursor_pointer()
                            .px(z(6.))
                            .text_size(z(14.))
                            .text_color(rgb(0x9aa3b2))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toast.clear();
                                cx.notify();
                            }))
                            .child("×"),
                    ),
            );
        }
        if !self.errors.is_empty() {
            let errors = self.errors.join("；");
            content = content.child(
                div()
                    .mb(z(10.))
                    .px(z(14.))
                    .py(z(8.))
                    .rounded(z(8.))
                    .bg(rgb(0x332916))
                    .text_size(z(11.))
                    .text_color(rgb(0xfcd34d))
                    .child(format!("部分接口读取失败：{errors}")),
            );
        }
        content = content.child(
            div()
                .id("page-scroll")
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .w_full()
                .overflow_y_scroll()
                .track_scroll(&self.page_scroll)
                .child(self.page_content(cx)),
        );
        div()
            .flex()
            .size_full()
            .bg(rgb(0x0f1115))
            .text_color(rgb(0xe5e7eb))
            .font_family("Microsoft YaHei UI")
            .child(self.sidebar(cx))
            .child(content)
    }
}

fn main() {
    // 原型诊断入口：不打开窗口，直接验证最新版本号查询（不下载/不安装）。
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--check-status") {
        match fetch_dashboard_data() {
            Ok(data) => println!(
                "本机服务 v{} 运行 {} 后端 {} 权限 {} 监听器 {} 24h命中 {} 24h攻击源 {} 待处理提案 {} 规则数 {} Top10 {} 事件 {}",
                data.version,
                format_uptime(data.uptime_secs),
                data.backend,
                if data.elevated { "管理员" } else { "普通" },
                data.listeners.len(),
                data.hits_24h,
                data.attackers_24h,
                data.pending_proposals,
                data.rule_count,
                data.top_ips.len(),
                data.events.len()
            ),
            Err(error) => {
                eprintln!("读取本机服务状态失败：{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|arg| arg == "--check-version") {
        let mut route = UpdateRoute::Auto;
        let mut proxy = GitHubProxy::GhProxyCom;
        for arg in &args {
            if let Some(value) = arg.strip_prefix("--route=") {
                route = match value {
                    "auto" => UpdateRoute::Auto,
                    "gitee" => UpdateRoute::Gitee,
                    "github" => UpdateRoute::GitHub,
                    "proxy" => UpdateRoute::Proxy,
                    _ => route,
                };
            }
            if let Some(value) = arg.strip_prefix("--proxy=") {
                proxy = match value {
                    "gh-proxy.com" => GitHubProxy::GhProxyCom,
                    "gh-proxy.org" => GitHubProxy::GhProxyOrg,
                    "ghfast.top" => GitHubProxy::GhFastTop,
                    _ => proxy,
                };
            }
        }
        match fetch_latest_version(route, proxy) {
            Ok(version) => println!(
                "最新版 v{version}（线路 {} / 代理 {}）",
                route.label(),
                proxy.label()
            ),
            Err(error) => {
                eprintln!("获取最新版失败：{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            gpui_kit::component::theme::Theme::change(
                gpui_kit::component::theme::ThemeMode::Dark,
                None,
                cx,
            );
            gpui_kit::base::LayoutDirection::Ltr.set_global(cx);
            let options = WindowOptions {
                // 高度取 660 逻辑像素：在 175% DPI 的 1234px 高屏幕上也不会超出可视区
                // （内容统一放在滚动容器里，矮屏/放大后仍可滚动查看）。
                window_bounds: Some(WindowBounds::centered(None, size(px(1180.), px(660.)), cx)),
                window_min_size: Some(size(px(960.), px(600.))),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, |window, cx| {
                window.set_window_title("AI-SafeGuard 安全中心 · GPUI Kit 原型");
                cx.new(|cx| PrototypeApp::new(cx))
            })
            .detach_and_log_err(cx);
        });
}
