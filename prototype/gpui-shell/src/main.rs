//! AI-SafeGuard Windows GPUI Kit 独立原型。
//!
//! 只做窗口外壳 + 侧栏 + 设置/关于（版本信息）页面，不接自动更新线程：
//! - 左侧不再把版本号放在「安全中心」左边；
//! - 版本号移到「帮助」下面，点击跳到 设置 → 关于；
//! - 关于页只报告 `本机` 与 `最新版` 版本号，按钮为「更新」；
//! - 不执行自动下载/安装；启动时只读取更新清单里的最新版本号并展示，
//!   「更新」按钮重新查询版本（后续阶段再接真实升级动作）。

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use gpui_kit::*;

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

/// 本机运行状态（只读取 /api/status、/api/stats、/api/events 的展示字段）。
#[derive(Default)]
struct DashboardData {
    version: String,
    uptime_secs: u64,
    backend: String,
    elevated: bool,
    listeners: usize,
    honeypot_enabled: bool,
    detect_enabled: bool,
    rule_count: i64,
    pending_proposals: i64,
    hits_24h: i64,
    attackers_24h: i64,
    /// 24h 攻击源 Top 10（/api/stats.top_ips）。
    top_ips: Vec<(String, i64)>,
    /// 最新事件（/api/events?limit=20）。
    events: Vec<EventView>,
}

#[derive(Clone)]
struct EventView {
    ts: i64,
    kind: String,
    listener: String,
    remote_ip: String,
    summary: String,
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
        };
        UI_ZOOM.store(100, Ordering::Relaxed);
        // 只查询版本号，不下载/安装；后续接入正式更新动作。
        app.refresh_latest_version(cx);
        app.refresh_dashboard(cx);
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

    fn schedule_dashboard_poll(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = this.update(cx, |this, cx| {
                if matches!(this.page, Page::Dashboard | Page::Events) && !this.dashboard_loading {
                    this.refresh_dashboard(cx);
                }
            });
        })
        .detach();
    }

    fn refresh_dashboard(&mut self, cx: &mut Context<Self>) {
        if self.dashboard_loading {
            return;
        }
        self.dashboard_loading = true;
        self.dashboard_error = None;
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { fetch_dashboard_data() });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                this.dashboard_loading = false;
                match result {
                    Ok(data) => {
                        this.dashboard = Some(data);
                        this.dashboard_error = None;
                    }
                    Err(error) => {
                        this.dashboard_error = Some(error);
                    }
                }
                cx.notify();
                this.schedule_dashboard_poll(cx);
            });
        })
        .detach();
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
                if matches!(page, Page::Dashboard | Page::Events) {
                    this.refresh_dashboard(cx);
                }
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
            SettingsTab::About => self.about_card(cx),
            _ => div()
                .flex()
                .flex_col()
                .p(z(24.))
                .rounded(z(12.))
                .bg(rgb(0x171a21))
                .border_1()
                .border_color(rgb(0x2a2f3a))
                .gap(z(8.))
                .child(
                    div()
                        .text_size(z(16.))
                        .text_color(rgb(0xf3f4f6))
                        .child("设置页占位"),
                )
                .child(
                    div()
                        .text_size(z(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("GPUI Kit 独立原型：本阶段只实现窗口外壳与 设置 → 关于。"),
                )
                .into_any_element(),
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
                            this.refresh_dashboard(cx);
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
                                    .child(format!("监听器：{}", data.listeners)),
                            ),
                    ),
            );
            let max_hits = data
                .top_ips
                .iter()
                .map(|(_, hits)| *hits)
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
                for (index, (ip, hits)) in data.top_ips.iter().enumerate() {
                    let ratio = (*hits as f32 / max_hits as f32).clamp(0.02, 1.0);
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
                                    .child(ip.clone()),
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
                                    .child(format!("{hits} 次")),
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
        let mut root = div().flex().flex_col().gap(z(18.)).child(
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
                                .child("事件"),
                        )
                        .child(
                            div()
                                .text_size(z(12.))
                                .text_color(rgb(0x8b93a1))
                                .child("实时事件 · 每 2 秒自动刷新（/api/events?limit=20）"),
                        ),
                )
                .child(
                    div()
                        .id("events-refresh")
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
                            this.refresh_dashboard(cx);
                        }))
                        .child(
                            div()
                                .text_size(z(13.))
                                .text_color(rgb(0xbfdbfe))
                                .child("刷新事件"),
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
            let mut rows: Vec<AnyElement> = Vec::new();
            if data.events.is_empty() {
                rows.push(
                    div()
                        .text_size(z(13.))
                        .text_color(rgb(0x8b93a1))
                        .child("暂无事件")
                        .into_any_element(),
                );
            } else {
                for event in &data.events {
                    let kind_color = if event.kind.contains("detection") {
                        rgb(0xfbbf24)
                    } else if event.kind.contains("honeypot") {
                        rgb(0x60a5fa)
                    } else {
                        rgb(0x9aa3b2)
                    };
                    rows.push(
                        div()
                            .flex()
                            .items_center()
                            .gap(z(10.))
                            .child(
                                div()
                                    .w(z(72.))
                                    .text_size(z(12.))
                                    .text_color(rgb(0x6b7280))
                                    .child(format_relative_time(event.ts)),
                            )
                            .child(
                                div()
                                    .w(z(110.))
                                    .text_size(z(12.))
                                    .text_color(kind_color)
                                    .child(event.kind.clone()),
                            )
                            .child(
                                div()
                                    .w(z(130.))
                                    .text_size(z(12.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child(if event.remote_ip.is_empty() {
                                        "-".to_string()
                                    } else {
                                        event.remote_ip.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .w(z(100.))
                                    .text_size(z(12.))
                                    .text_color(rgb(0x9aa3b2))
                                    .child(if event.listener.is_empty() {
                                        "-".to_string()
                                    } else {
                                        event.listener.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(z(12.))
                                    .text_color(rgb(0xbfdbfe))
                                    .child(event.summary.clone()),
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
                            .text_size(z(15.))
                            .text_color(rgb(0xf3f4f6))
                            .child("最新事件"),
                    )
                    .children(rows),
            );
        } else if self.dashboard_loading {
            root = root.child(
                div()
                    .p(z(20.))
                    .rounded(z(10.))
                    .bg(rgb(0x171a21))
                    .text_size(z(13.))
                    .text_color(rgb(0x9aa3b2))
                    .child("正在读取本机事件…"),
            );
        }
        root.into_any_element()
    }

    fn page_content(&self, cx: &mut Context<Self>) -> AnyElement {
        match self.page {
            Page::Settings => self.settings_page(cx),
            Page::Dashboard => self.dashboard_page(cx),
            Page::Events => self.events_page(cx),
            Page::Firewall => self.placeholder_page("防火墙", "后续迁移：规则与封禁操作。"),
            Page::Honeypot => self.placeholder_page("蜜罐", "后续迁移：监听器与捕获记录。"),
            Page::AiAgent => self.placeholder_page("AI 攻击面", "后续迁移：LLM 网关捕获面。"),
            Page::Org => self.placeholder_page("组织", "后续迁移：节点与协同配置。"),
            Page::Ai => self.placeholder_page("AI 助手", "后续迁移：提案与评审交互。"),
            Page::Review => self.placeholder_page("评审", "后续迁移：评审工单。"),
            Page::Help => self.placeholder_page("帮助", "后续迁移：帮助文档与快捷入口。"),
        }
    }

    fn placeholder_page(&self, title: &'static str, text: &'static str) -> AnyElement {
        div()
            .flex()
            .flex_col()
            .gap(z(14.))
            .child(
                div()
                    .text_size(z(24.))
                    .text_color(rgb(0xf3f4f6))
                    .child(title),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p(z(24.))
                    .gap(z(8.))
                    .rounded(z(12.))
                    .bg(rgb(0x171a21))
                    .border_1()
                    .border_color(rgb(0x2a2f3a))
                    .child(
                        div()
                            .text_size(z(14.))
                            .text_color(rgb(0x9aa3b2))
                            .child(text),
                    )
                    .child(
                        div()
                            .text_size(z(12.))
                            .text_color(rgb(0x6b7280))
                            .child("GPUI Kit 独立原型 · 不影响现有 egui 主界面"),
                    ),
            )
            .into_any_element()
    }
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
    let string = |key: &str| {
        value
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let number = |key: &str| value.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
    let top_ips = stats
        .get("top_ips")
        .and_then(|v| v.as_array())
        .map(|rows| {
            rows.iter()
                .take(10)
                .filter_map(|row| {
                    let ip = row.get("ip")?.as_str()?.to_string();
                    let hits = row.get("hits")?.as_i64()?;
                    Some((ip, hits))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let events = events
        .as_array()
        .map(|rows| {
            rows.iter()
                .take(20)
                .map(|row| EventView {
                    ts: row.get("ts").and_then(|v| v.as_i64()).unwrap_or(0),
                    kind: row
                        .get("kind")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    listener: row
                        .get("listener")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    remote_ip: row
                        .get("remote_ip")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    summary: row
                        .get("summary")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(DashboardData {
        version: string("version"),
        uptime_secs: number("uptime_secs").max(0) as u64,
        backend: string("backend"),
        elevated: value
            .get("elevated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        listeners: value
            .get("listeners")
            .and_then(|v| v.as_array())
            .map(|listeners| listeners.len())
            .unwrap_or(0),
        honeypot_enabled: value
            .get("honeypot_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        detect_enabled: value
            .get("detect_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        rule_count: number("rule_count"),
        pending_proposals: number("pending_proposals"),
        hits_24h: number("hits_24h"),
        attackers_24h: number("attackers_24h"),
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
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .size_full()
            .bg(rgb(0x0f1115))
            .text_color(rgb(0xe5e7eb))
            .font_family("Microsoft YaHei UI")
            .child(self.sidebar(cx))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .p(z(28.))
                    .child(self.page_content(cx)),
            )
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
                data.listeners,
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
            gpui_kit::base::LayoutDirection::Ltr.set_global(cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::centered(None, size(px(1180.), px(760.)), cx)),
                window_min_size: Some(size(px(960.), px(640.))),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, |window, cx| {
                window.set_window_title("AI-SafeGuard 安全中心 · GPUI Kit 原型");
                cx.new(|cx| PrototypeApp::new(cx))
            })
            .detach_and_log_err(cx);
        });
}
