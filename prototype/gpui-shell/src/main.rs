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
use std::time::Duration;

use gpui_kit::*;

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

/// 本机运行状态（只读取 /api/status 的展示字段）。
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
        };
        // 只查询版本号，不下载/安装；后续接入正式更新动作。
        app.refresh_latest_version(cx);
        app.refresh_dashboard(cx);
        app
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
            .w(px(220.))
            .h_full()
            .flex_shrink_0()
            .bg(rgb(0x121419))
            .border_1()
            .border_color(rgb(0x242832))
            .px(px(14.))
            .py(px(20.))
            .gap(px(6.))
            // 品牌区：安全中心左侧不再放版本号
            .child(
                div()
                    .flex()
                    .flex_col()
                    .px(px(8.))
                    .pb(px(14.))
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(20.))
                            .text_color(rgb(0xf3f4f6))
                            .child("AI-SafeGuard"),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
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
                    .h(px(30.))
                    .px(px(12.))
                    .mt(px(2.))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(0x1f2430)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.page = Page::Settings;
                        this.settings_tab = SettingsTab::About;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(0x6b7280))
                            .child(format!("v{LOCAL_VERSION}")),
                    ),
            )
            .child(div().flex_1())
            .child(
                div()
                    .px(px(10.))
                    .py(px(10.))
                    .text_size(px(11.))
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
            .h(px(36.))
            .px(px(12.))
            .rounded(px(8.))
            .bg(if active { rgb(0x242a36) } else { rgb(0x121419) })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x1c212c)))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.page = page;
                if page == Page::Dashboard {
                    this.refresh_dashboard(cx);
                }
                cx.notify();
            }))
            .child(
                div()
                    .text_size(px(14.))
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
            .h(px(32.))
            .px(px(14.))
            .rounded(px(8.))
            .bg(if active { rgb(0x2563eb) } else { rgb(0x171a21) })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x2a3140)))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.settings_tab = tab;
                cx.notify();
            }))
            .child(
                div()
                    .text_size(px(13.))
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
            .h(px(28.))
            .px(px(10.))
            .rounded(px(6.))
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
                    .text_size(px(12.))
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
            .h(px(28.))
            .px(px(10.))
            .rounded(px(6.))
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
                    .text_size(px(12.))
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
                .p(px(24.))
                .rounded(px(12.))
                .bg(rgb(0x171a21))
                .border_1()
                .border_color(rgb(0x2a2f3a))
                .gap(px(8.))
                .child(
                    div()
                        .text_size(px(16.))
                        .text_color(rgb(0xf3f4f6))
                        .child("设置页占位"),
                )
                .child(
                    div()
                        .text_size(px(13.))
                        .text_color(rgb(0x9aa3b2))
                        .child("GPUI Kit 独立原型：本阶段只实现窗口外壳与 设置 → 关于。"),
                )
                .into_any_element(),
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap(px(18.))
            .child(
                div()
                    .text_size(px(24.))
                    .text_color(rgb(0xf3f4f6))
                    .child("设置"),
            )
            .child(div().flex().flex_wrap().gap(px(8.)).children(tab_items))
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
            .p(px(24.))
            .gap(px(18.))
            .rounded(px(12.))
            .bg(rgb(0x171a21))
            .border_1()
            .border_color(rgb(0x2a2f3a))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(18.))
                            .text_color(rgb(0xf3f4f6))
                            .child("AI-SafeGuard 安全中心"),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(0x8b93a1))
                            .child("GPUI Kit 独立原型 · Windows"),
                    ),
            )
            .child(div().h(px(1.)).w_full().bg(rgb(0x2a2f3a)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(0x9aa3b2))
                            .child("本机"),
                    )
                    .child(
                        div()
                            .text_size(px(16.))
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
                            .text_size(px(14.))
                            .text_color(rgb(0x9aa3b2))
                            .child("最新版"),
                    )
                    .child(
                        div()
                            .text_size(px(16.))
                            .text_color(rgb(0x60a5fa))
                            .child(latest_text),
                    ),
            )
            .child(div().h(px(1.)).w_full().bg(rgb(0x2a2f3a)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.))
                    .child(
                        div()
                            .id("update-button")
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(px(36.))
                            .w(px(120.))
                            .rounded(px(8.))
                            .bg(rgb(0x2563eb))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x3b82f6)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_latest_version(cx);
                            }))
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .text_color(rgb(0xffffff))
                                    .child("更新"),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(0x9aa3b2))
                            .child(self.status.clone()),
                    ),
            )
            .child(div().h(px(1.)).w_full().bg(rgb(0x2a2f3a)))
            // 下载线路 / GitHub 加速代理（参考 Argus 的更新设置）
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .w(px(110.))
                            .text_size(px(13.))
                            .text_color(rgb(0x9aa3b2))
                            .child("下载线路"),
                    )
                    .children(route_items),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .w(px(110.))
                            .text_size(px(13.))
                            .text_color(rgb(0x9aa3b2))
                            .child("GitHub 加速代理"),
                    )
                    .children(proxy_items),
            )
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(0x6b7280))
                    .child("自动：Gitee → GitHub → 所选加速代理；代理前缀与 Argus 预置一致（https://gh-proxy.com/、gh-proxy.org/、ghfast.top/）。"),
            )
            .child(div().h(px(1.)).w_full().bg(rgb(0x2a2f3a)))
            // GitHub 仓库信息
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .text_color(rgb(0x9aa3b2))
                                    .child("GitHub 仓库"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child("coolinger2019-wq/AI-SafeGuard"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(0x6b7280))
                                    .child("源码、Issue、Release 发布页"),
                            ),
                    )
                    .child(div().flex().items_center().gap(px(8.)).child(repo_button).child(releases_button)),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(0x6b7280))
                    .child("MIT + NO CLAUDE License (MITNC-1.0) · © 2026 coolinger"),
            )
            .into_any_element()
    }

    fn dashboard_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut root = div().flex().flex_col().gap(px(18.));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(24.))
                                .text_color(rgb(0xf3f4f6))
                                .child("仪表盘"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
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
                        .h(px(32.))
                        .px(px(14.))
                        .rounded(px(8.))
                        .bg(rgb(0x20242d))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x2a3140)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_dashboard(cx);
                        }))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(rgb(0xbfdbfe))
                                .child("刷新状态"),
                        ),
                ),
        );
        if let Some(error) = &self.dashboard_error {
            root = root.child(
                div()
                    .p(px(16.))
                    .rounded(px(10.))
                    .bg(rgb(0x2a1d1d))
                    .border_1()
                    .border_color(rgb(0x5b2a2a))
                    .text_size(px(13.))
                    .text_color(rgb(0xfca5a5))
                    .child(format!("未连接本机服务：{error}")),
            );
        }
        if let Some(data) = &self.dashboard {
            let stat = |label: &'static str, value: String| -> AnyElement {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .w(px(170.))
                    .p(px(16.))
                    .rounded(px(10.))
                    .bg(rgb(0x171a21))
                    .border_1()
                    .border_color(rgb(0x2a2f3a))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(0x8b93a1))
                            .child(label),
                    )
                    .child(
                        div()
                            .text_size(px(26.))
                            .text_color(rgb(0xf3f4f6))
                            .child(value),
                    )
                    .into_any_element()
            };
            root = root.child(
                div()
                    .flex()
                    .gap(px(12.))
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
                    .gap(px(10.))
                    .p(px(20.))
                    .rounded(px(12.))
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
                                    .text_size(px(15.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child("本机服务"),
                            )
                            .child(
                                div()
                                    .text_size(px(24.))
                                    .text_color(rgb(0xf3f4f6))
                                    .child(format!("v{}", data.version)),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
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
                            .gap(px(8.))
                            .child(
                                div()
                                    .px(px(10.))
                                    .py(px(4.))
                                    .rounded(px(6.))
                                    .bg(rgb(0x20242d))
                                    .text_size(px(12.))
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
                                    .px(px(10.))
                                    .py(px(4.))
                                    .rounded(px(6.))
                                    .bg(rgb(0x20242d))
                                    .text_size(px(12.))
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
                                    .px(px(10.))
                                    .py(px(4.))
                                    .rounded(px(6.))
                                    .bg(rgb(0x20242d))
                                    .text_size(px(12.))
                                    .text_color(rgb(0x9aa3b2))
                                    .child(format!("监听器：{}", data.listeners)),
                            ),
                    ),
            );
        } else if self.dashboard_loading {
            root = root.child(
                div()
                    .p(px(20.))
                    .rounded(px(10.))
                    .bg(rgb(0x171a21))
                    .text_size(px(13.))
                    .text_color(rgb(0x9aa3b2))
                    .child("正在读取本机服务状态…"),
            );
        }
        root.into_any_element()
    }

    fn page_content(&self, cx: &mut Context<Self>) -> AnyElement {
        match self.page {
            Page::Settings => self.settings_page(cx),
            Page::Dashboard => self.dashboard_page(cx),
            Page::Events => self.placeholder_page("事件", "后续迁移：事件列表与详情。"),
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
            .gap(px(14.))
            .child(
                div()
                    .text_size(px(24.))
                    .text_color(rgb(0xf3f4f6))
                    .child(title),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .p(px(24.))
                    .gap(px(8.))
                    .rounded(px(12.))
                    .bg(rgb(0x171a21))
                    .border_1()
                    .border_color(rgb(0x2a2f3a))
                    .child(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(0x9aa3b2))
                            .child(text),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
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

/// 读取本机 AI-SafeGuard 服务的 /api/status；服务未安装/运行仅影响仪表盘展示。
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
    let response = client
        .get(format!("http://127.0.0.1:{port}/api/status"))
        .bearer_auth(token)
        .send()
        .and_then(|response| response.error_for_status())
        .map_err(|e| format!("本机服务不可达（127.0.0.1:{port}）：{e}"))?;
    let value: serde_json::Value = serde_json::from_reader(response)
        .map_err(|e| format!("本机服务状态 JSON 解析失败：{e}"))?;
    let string = |key: &str| {
        value
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let number = |key: &str| value.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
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
    })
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
        .h(px(28.))
        .px(px(12.))
        .rounded(px(6.))
        .bg(rgb(0x20242d))
        .cursor_pointer()
        .hover(|s| s.bg(rgb(0x2a3140)))
        .on_click(cx.listener(move |_this, _, _, _| {
            open_external_url(url);
        }))
        .child(
            div()
                .text_size(px(12.))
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
                    .p(px(28.))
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
                "本机服务 v{} 运行 {} 后端 {} 权限 {} 监听器 {} 24h命中 {} 24h攻击源 {} 待处理提案 {} 规则数 {}",
                data.version,
                format_uptime(data.uptime_secs),
                data.backend,
                if data.elevated { "管理员" } else { "普通" },
                data.listeners,
                data.hits_24h,
                data.attackers_24h,
                data.pending_proposals,
                data.rule_count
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
