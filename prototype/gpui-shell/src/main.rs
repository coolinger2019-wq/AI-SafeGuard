//! AI-SafeGuard Windows GPUI Kit 独立原型。
//!
//! 只做窗口外壳 + 侧栏 + 设置/关于（版本信息）页面，不接自动更新线程：
//! - 左侧不再把版本号放在「安全中心」左边；
//! - 版本号移到「帮助」下面，点击跳到 设置 → 关于；
//! - 关于页只报告 `本机` 与 `最新版` 版本号，按钮为「更新」；
//! - 不执行自动检查/下载，最新版为原型阶段内置常量（后续接签名清单）。

use gpui_kit::*;

const LOCAL_VERSION: &str = env!("CARGO_PKG_VERSION");
const LATEST_VERSION: &str = "0.9.8";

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
    status: String,
}

impl PrototypeApp {
    fn new() -> Self {
        Self {
            page: Page::Dashboard,
            settings_tab: SettingsTab::About,
            status: "原型阶段：仅展示版本信息，不执行自动更新".into(),
        }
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
                            .child(format!("v{LATEST_VERSION}")),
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
                                this.status = format!("当前已是最新版本 v{LATEST_VERSION}");
                                cx.notify();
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
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(0x6b7280))
                    .child("MIT + NO CLAUDE License (MITNC-1.0) · © 2026 coolinger"),
            )
            .into_any_element()
    }

    fn page_content(&self, cx: &mut Context<Self>) -> AnyElement {
        match self.page {
            Page::Settings => self.settings_page(cx),
            Page::Dashboard => self.placeholder_page("仪表盘", "后续迁移：主机概览与状态卡片。"),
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
                cx.new(|_| PrototypeApp::new())
            })
            .detach_and_log_err(cx);
        });
}
