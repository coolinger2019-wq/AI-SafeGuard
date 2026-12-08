//! AI 攻击面页（plan-ai-agent T5）：蜜罐里捕获的 **AI Agent 自身配置**。
//!
//! 看到的是什么：自动化渗透 Agent 把本机蜜罐误当成可用模型网关时，会带着自己的
//! provider / 模型名 / base_url / API key 来调用诱饵端点（`kind=llmapi`）——本页
//! 展示那次「自曝」。数据源是 store 里带 `llm_hint` 的蜜罐命中，2 秒随缓存刷新
//! （且只在停在本页时轮询，见 `gui/mod.rs` 的 Tab 门控）。
//!
//! 展示红线（plan §1.2）：只有 `key_prefix`（`sk-pro…9f2c`）与 `key_sha256`
//! （不可逆指纹，跨事件关联同一 Agent 换 IP）。**页面任何位置都不出现明文 key**；
//! 但要说清楚证据边界：原始明文按既有取证裁决保留在 payload 证据列里（受
//! MAX_PAYLOAD 截断），是本地证据、不外发——见页面文案与 `forward.rs` 的
//! `event_for_outbound`。`base_url` 是攻击者自报的不受信输入，只作证据展示
//! （D6：绝不据此发起出站请求）。
//!
//! 布局纪律（与蜜罐页同款，踩过的坑）：列表 = 每行一个 Frame + **按可用宽度分配**
//! 的列宽垂直堆叠，不用 `egui::Grid`；换行文字一律 `Label::wrap()` 且**不放进
//! `horizontal`**（那里拿不到正确可用宽度，会被压成窄列）；颜色只取语义取色函数。
//!
//! 宽度算术（第 2 条审查，1024 最小窗口）：窗口点宽 = 物理宽 / `font_scale`
//! （`theme::apply` 用 `ctx.set_zoom_factor`），所以 1024@1.15 ≈ 890pt、
//! 1024@1.6 = 640pt；再扣侧栏固定 212 与面板内边距 32，列区可用宽度只有
//! ≈646pt / ≈396pt。旧实现 7 个固定列合计 912pt + 8 处列距 64 + 内边距 24
//! ≈1000pt，在两种缩放下都横向溢出（`ScrollArea::vertical` 无横向滚动，右侧
//! 直接看不见）。现在：够就单行八列（按权重分配富余），不够就降级两行式紧凑行
//! （第一行 时间/IP/模型，第二行 provider/key 掩码/sha8/框架），两行式按最小宽度
//! 占比等比缩放，总和恰好等于可用宽度——**任何窗口都不会溢出**。

use super::*;
use crate::engine::{AiAgentsView, LlmCaptureRow};

// ---------- 列宽分配（纯函数 + 单测，见文件末尾 tests） ----------
//
// 每个下界按「这一列要装下的最长常见内容」估：CAPTION 12.5pt / MONO 13pt 的
// 字宽约 0.55em（≈6-7pt/字符），再加 Frame 内边距余量。

/// `12-08 01:46`（11 字符 CAPTION）——时间列不再显示秒，省 3 字符
const MIN_TIME: f32 = 74.0;
/// `203.0.113.100:51000`（MONO 20 字符 ≈ 130pt；124pt 会吃掉尾部端口，实测踩过）
const MIN_IP: f32 = 132.0;
/// `anthropic`（9 字符 CAPTION）
const MIN_PROVIDER: f32 = 66.0;
/// `gpt-4o-mini-2024`（truncate，完整值在详情里）
const MIN_MODEL: f32 = 76.0;
/// base_url 最小宽度（窄窗口时也不至于被挤成一条竖线）
const MIN_BASE_URL: f32 = 96.0;
/// `sk-pro…9f2c`（掩码形态，MONO）
const MIN_KEY: f32 = 78.0;
/// 8 位十六进制（MONO）
const MIN_SHA: f32 = 60.0;
/// `langchain`（9 字符 CAPTION）
const MIN_FRAMEWORK: f32 = 66.0;

/// 单行八列模式的每列宽度（表头与每行共用同一份，保证对齐）。
#[derive(Debug, Clone, Copy, PartialEq)]
struct RowWidths {
    time: f32,
    ip: f32,
    provider: f32,
    model: f32,
    base_url: f32,
    key: f32,
    sha: f32,
    framework: f32,
}

/// 单行模式的「最小宽度」与「富余量权重」：只有会溢出的文本列吸收富余，
/// 短列固定不动（时间/掩码/sha 变宽只是浪费横向空间）。
const MIN_WIDTHS: [f32; 8] = [
    MIN_TIME,
    MIN_IP,
    MIN_PROVIDER,
    MIN_MODEL,
    MIN_BASE_URL,
    MIN_KEY,
    MIN_SHA,
    MIN_FRAMEWORK,
];
const SLACK_WEIGHTS: [f32; 8] = [0.0, 0.0, 0.0, 1.0, 3.0, 0.0, 0.0, 1.0];
/// 富余分配的上限（再宽也读不动，白占空间）
const MAX_MODEL: f32 = 200.0;
const MAX_BASE_URL: f32 = 420.0;
const MAX_FRAMEWORK: f32 = 140.0;

/// 单行八列是否放得下：可用宽度 ≥ 最小宽度总和 + 7 处列距。
fn single_row_fits(available: f32, gap: f32) -> bool {
    available >= MIN_WIDTHS.iter().sum::<f32>() + gap * 7.0
}

/// 单行八列宽度分配；放不下返回 `None`（调用方降级两行式）。
/// 富余按 [`SLACK_WEIGHTS`] 分给 model / base_url / framework，各自封顶，
/// 分不完的残差留给 base_url（它本来就需要最多空间）。
fn single_row_widths(available: f32, gap: f32) -> Option<RowWidths> {
    if !single_row_fits(available, gap) {
        return None;
    }
    let need = MIN_WIDTHS.iter().sum::<f32>() + gap * 7.0;
    let slack = (available - need).max(0.0);
    let total_weight: f32 = SLACK_WEIGHTS.iter().sum();
    let mut w = MIN_WIDTHS;
    if total_weight > 0.0 {
        for (i, weight) in SLACK_WEIGHTS.iter().enumerate() {
            w[i] += slack * weight / total_weight;
        }
    }
    // 富余封顶：超上限的部分不花（右侧留白），宁可不铺满也不让列宽失控。
    for (i, max) in [
        (3usize, MAX_MODEL),
        (4usize, MAX_BASE_URL),
        (7usize, MAX_FRAMEWORK),
    ] {
        w[i] = w[i].min(max);
    }
    Some(RowWidths {
        time: w[0],
        ip: w[1],
        provider: w[2],
        model: w[3],
        base_url: w[4],
        key: w[5],
        sha: w[6],
        framework: w[7],
    })
}

/// 两行式紧凑行模式的宽度（第一行 3 列、第二行 4 列）。
#[derive(Debug, Clone, Copy, PartialEq)]
struct CompactWidths {
    /// 时间 / 来源 IP / 模型
    row1: [f32; 3],
    /// provider / key 掩码 / sha8 / 框架
    row2: [f32; 4],
}

/// 按最小宽度**占比**等比缩放一组列宽：总和恰好等于 `available - gaps`，
/// 因此无论在什么窗口宽度下都不会横向溢出（缩到多窄也不超）。
fn scale_to_fit(mins: &[f32], available: f32, gap: f32) -> Vec<f32> {
    let gaps = gap * (mins.len().saturating_sub(1)) as f32;
    let inner = (available - gaps).max(0.0);
    let total: f32 = mins.iter().sum();
    let mut out: Vec<f32> = if total <= 0.0 {
        vec![0.0; mins.len()]
    } else {
        mins.iter().map(|m| inner * m / total).collect()
    };
    // 末列吃掉浮点舍入残差，保证「列宽 + 列距 == 可用宽度」（不溢出也不留缝）
    if let Some((last, head)) = out.split_last_mut() {
        let used: f32 = head.iter().sum();
        *last = (inner - used).max(0.0);
    }
    out
}

/// 两行式宽度分配（永远成功：等比缩放在任何宽度下都不溢出）。
fn compact_widths(available: f32, gap: f32) -> CompactWidths {
    let r1 = scale_to_fit(&[MIN_TIME, MIN_IP, MIN_MODEL], available, gap);
    let r2 = scale_to_fit(
        &[MIN_PROVIDER, MIN_KEY, MIN_SHA, MIN_FRAMEWORK],
        available,
        gap,
    );
    CompactWidths {
        row1: [r1[0], r1[1], r1[2]],
        row2: [r2[0], r2[1], r2[2], r2[3]],
    }
}

/// 列区可用宽度：整块宽度扣掉行 Frame 的两侧内边距（`Margin::symmetric(space::M, …)`）。
fn columns_available(ui: &egui::Ui) -> f32 {
    (ui.available_width() - 2.0 * space::M).max(0.0)
}

impl AisafeApp {
    pub(crate) fn ai_agent_ui(&mut self, ui: &mut egui::Ui) {
        // ---------- 标题与说明 ----------
        // 右侧留呼吸空间：窗口最大化时窗口边框可能略宽于屏幕（实测 1294px 屏宽 1280px），
        // 内容一旦贴满 available_width，最右一列与说明文字的折行末字会被屏幕边缘裁掉。
        // 统一收一点宽度，`Label::wrap()` 也会按这个宽度折行。
        let content_w = (ui.available_width() - space::S).max(320.0);
        ui.set_max_width(content_w);
        ui.label(
            RichText::new(t("AI 攻击面", "AI Attack Surface"))
                .size(type_scale::TITLE)
                .strong(),
        );
        ui.add_space(space::S);
        ui.add(
            egui::Label::new(body_text(t(
                "这里展示发起自动化渗透的 AI Agent 自己的配置：它把本机蜜罐误当成可用的模型网关时，\
                 会带着 provider、模型名、base_url、API key 来调用诱饵端点，被诱饵 LLM 网关记下来。\
                 正式结构化记录只存原文前缀 + sha256；完整明文仅存在于 payload 证据列（受截断限制），\
                 按既有取证裁决保留，不外发。本机回环来源（127.0.0.1）的自检记录不计入。",
                "Configurations leaked by autonomous pentest agents that mistook this honeypot for a \
                 usable model gateway: provider, model, base_url and the agent's own API key. \
                 Structured records keep only a masked key plus its sha256 fingerprint; the raw \
                 plaintext survives only inside the payload evidence column (truncated), kept under \
                 the existing forensics ruling and never sent outbound.",
            )))
            .wrap(),
        );
        ui.add_space(space::M);

        // ---------- 读取失败（必须先于空态：失败 ≠ 没被探测） ----------
        let err = self.cache.llm_captures_err.clone();
        if let Some(e) = &err {
            warn_banner(ui, &format!("读取 AI 捕获失败：{e}——不代表没有探测"));
        }

        // ---------- 统计卡 ----------
        let rows = self.cache.llm_captures.clone();
        // 统计口径唯一实现（engine::AiAgentsView）：GUI 与 /api/ai-agents 不会漂移，
        // 模型/框架分布也只在这里算一遍（这里不再另写去重实现）
        let view = AiAgentsView::of(&rows);
        // 计数是**窗口口径**（最近 AI_AGENT_LIST_LIMIT 条），文案如实写出来，
        // 不把「窗口内条数」说成「总量」（审查第 7 条）。
        // 四张卡口径必须一致：前两张标了窗口而「种数」两张不标，等于同一个页面里
        // 混着两种口径（文档与 UI 不一致的来源），所以窗口标注统一加满。
        let window = if super::i18n::is_en() {
            format!("within latest {AI_AGENT_LIST_LIMIT}")
        } else {
            format!("最近 {AI_AGENT_LIST_LIMIT} 条内")
        };
        // 窗口口径只声明一次：四张卡各带一遍后缀会把卡片撑宽，
        // 1280 宽下第四张卡直接被右侧裁掉（实测）。卡片标题保持短。
        ui.label(
            RichText::new(format!("{}：{window}", t("统计口径", "Counting window")))
                .size(type_scale::CAPTION)
                .color(text_dim()),
        );
        ui.add_space(space::XS);
        ui.horizontal_wrapped(|ui| {
            card(
                ui,
                t("捕获数", "Captures"),
                &view.window_total.to_string(),
                accent(),
            );
            ui.add_space(space::M);
            card(
                ui,
                t("独立 key", "Unique keys"),
                &view.unique_keys.to_string(),
                warn(),
            );
            ui.add_space(space::M);
            card(
                ui,
                t("模型种数", "Model types"),
                &view.models.len().to_string(),
                ok(),
            );
            ui.add_space(space::M);
            card(
                ui,
                t("框架种数", "Framework types"),
                &view.frameworks.len().to_string(),
                purple(),
            );
        });
        ui.add_space(space::L);

        // ---------- 捕获列表 ----------
        section(ui, format!("{} {}", t("捕获记录", "Captures"), rows.len()));
        if rows.is_empty() {
            if err.is_none() {
                empty_state(ui);
                ui.add_space(space::M);
                ui.add(
                    egui::Label::new(caption(t(
                        "没有数据不等于没被探测——只有成功捕获到 Agent 配置的请求才会出现在这里，\
                         普通 HTTP 命中仍在「事件」页。",
                        "An empty list does not mean no probes: only requests that leaked agent \
                         configuration show up here; ordinary hits stay on the Events page.",
                    )))
                    .wrap(),
                );
            }
            return;
        }

        let toggle = capture_rows(ui, &rows, self.ai_agent_detail);
        if let Some(id) = toggle {
            self.ai_agent_detail = if self.ai_agent_detail == Some(id) {
                None
            } else {
                Some(id)
            };
        }

        // 旧记录解析失败提示：行保留但单列，不计入统计（灰字，不喧哗）
        if view.skipped > 0 {
            ui.add_space(space::S);
            ui.add(
                egui::Label::new(caption(format!(
                    "{} {} {}",
                    t("有", "There are"),
                    view.skipped,
                    t(
                        "条旧记录的 llm_hint 无法解析（已单列，未计入上面的统计）",
                        "legacy captures whose llm_hint cannot be parsed (listed separately, excluded from the counts above)"
                    ),
                )))
                .wrap(),
            );
        }

        // ---------- 详情面板（点行展开） ----------
        let detail = self
            .ai_agent_detail
            .and_then(|id| rows.iter().find(|c| c.event_id == id).cloned());
        let copy = detail.as_ref().and_then(|cap| detail_panel(ui, cap));
        match copy {
            // 可复制 sha256：上报/关联时手抄 64 位十六进制不现实
            Some(CopyAction::Sha(sha)) => {
                ui.ctx().copy_text(sha);
                self.set_toast(t("已复制 sha256 指纹", "sha256 fingerprint copied"));
            }
            // 按需取明文 key：走 Console（本地查 payload / 远程调 /api/ai-agents/{id}/key）
            Some(CopyAction::PlainKey(id)) => match self.eng.llm_capture_plain_key(id) {
                Ok(Some(key)) => {
                    ui.ctx().copy_text(key);
                    self.set_toast(t("已复制明文 key", "plaintext key copied"));
                }
                Ok(None) => self.set_toast(t(
                    "该条明文未留存（头载体已脱敏或 payload 被截断）",
                    "No plaintext for this capture (header carrier masked or payload truncated)",
                )),
                Err(e) => self.set_toast(&format!(
                    "{}: {e}",
                    t("取明文失败", "Failed to read plaintext")
                )),
            },
            None => {}
        }
        if detail.is_none() {
            ui.add_space(space::S);
            ui.add(
                egui::Label::new(caption(t(
                    "点任意一行展开完整证据（User-Agent / 命中路由 / 关联事件 id / 可复制的 sha256）。",
                    "Click a row to expand full evidence (User-Agent / matched route / related event id / copyable sha256).",
                )))
                .wrap(),
            );
        }
        ui.add_space(space::S);
        ui.add(
            egui::Label::new(caption(t(
                "正式结构化记录与 /api/ai-agents 只出原文前缀 + sha256；完整明文只留在蜜罐 payload 证据列（本地、受截断），不外发。",
                "Structured records and /api/ai-agents expose only the masked key + sha256; plaintext survives only in the local honeypot payload evidence column (truncated) and is never sent outbound.",
            )))
            .wrap(),
        );
    }
}

/// 空状态：告诉用户「为什么空」和「怎么让它不空」，而不是干巴巴一行"无数据"。
fn empty_state(ui: &mut egui::Ui) {
    Frame::new()
        .fill(bg_card())
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(space::M as i8))
        .stroke(Stroke::new(1.0, border()))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(t("尚未捕获到 AI Agent", "No AI agent captured yet"))
                    .size(type_scale::BODY)
                    .strong()
                    .color(text_dim()),
            );
            ui.add_space(space::XS);
            ui.add(
                egui::Label::new(body_text(t(
                    "开启蜜罐的 [honeypot.ai_agent] 后，自动化 Agent 探测 / 调用模型网关时会在这里出现。\
                     做法：到「蜜罐」页给 LLM API 协议加一个监听器（建议端口 4000），保存并启动即可。\
                     不必新增 llmapi 行也有捕获面——总闸打开时 http / mcp 监听器上的诱饵同样会回传。",
                    "Enable [honeypot.ai_agent] and autonomous agents probing or calling model \
                     gateways will show up here. How: on the Honeypot page add a listener with the \
                     LLM API protocol (port 4000 suggested), save and start it. You do not need a \
                     llmapi row to have a capture surface: with the master switch on, the bait on \
                     the http / mcp listeners reports back as well.",
                )))
                .wrap(),
            );
        });
}

/// 列表：表头 + 每行一个 Frame。返回本次点击的行 event_id。
///
/// 宽度策略（第 2 条审查）：单行八列放得下就用分配宽度；放不下改两行式紧凑行。
/// 两种模式下**行内列宽与表头共用同一份分配结果**，不会出现表头错位。
fn capture_rows(ui: &mut egui::Ui, rows: &[LlmCaptureRow], selected: Option<i64>) -> Option<i64> {
    let gap = space::S; // 列距 = ui.md 8pt token（行内 horizontal 的 item_spacing 同值）
    let available = columns_available(ui);
    let single = single_row_widths(available, gap);
    let compact = compact_widths(available, gap);
    let mut toggle = None;

    ui.spacing_mut().item_spacing.x = gap;

    // 表头（与每行列顺序/宽度一一对应）。用一个无填充的 Frame 套住，只取与
    // 行 Frame 相同的内边距——否则表头比行内单元格左移 12pt，看起来永远错位。
    Frame::new()
        .inner_margin(Margin::symmetric(space::M as i8, 0))
        .show(ui, |ui| match single {
            Some(w) => {
                ui.horizontal(|ui| {
                    for (h, width) in [
                        (t("时间", "Time"), w.time),
                        (t("来源 IP", "Source IP"), w.ip),
                        (t("Provider", "Provider"), w.provider),
                        (t("模型", "Model"), w.model),
                        (t("base_url", "base_url"), w.base_url),
                        (t("key", "Key"), w.key),
                        (t("sha256", "sha256"), w.sha),
                        (t("框架", "Framework"), w.framework),
                    ] {
                        cell(ui, width, |ui| {
                            ui.label(caption(h).color(text_dim()));
                        });
                    }
                });
            }
            // 两行式表头：与下面的两行内容同序同宽
            None => {
                ui.horizontal(|ui| {
                    for (h, width) in [
                        (t("时间", "Time"), compact.row1[0]),
                        (t("来源 IP", "Source IP"), compact.row1[1]),
                        (t("模型", "Model"), compact.row1[2]),
                    ] {
                        cell(ui, width, |ui| {
                            ui.label(caption(h).color(text_dim()));
                        });
                    }
                });
                ui.horizontal(|ui| {
                    for (h, width) in [
                        (t("Provider", "Provider"), compact.row2[0]),
                        (t("key", "Key"), compact.row2[1]),
                        (t("sha256", "sha256"), compact.row2[2]),
                        (t("框架", "Framework"), compact.row2[3]),
                    ] {
                        cell(ui, width, |ui| {
                            ui.label(caption(h).color(text_dim()));
                        });
                    }
                });
            }
        });
    ui.add_space(space::XS);
    // 两行式下没有 base_url 列（窄窗口只会给出一串省略号）：明说去哪儿看，
    // 别让人误以为这条捕获没有 base_url。
    if single.is_none() {
        ui.add(
            egui::Label::new(caption(t(
                "窗口较窄：base_url 与 User-Agent 在详情里看（点行展开）。",
                "Narrow window: base_url and User-Agent are shown in the detail panel (click a row).",
            )))
            .wrap(),
        );
        ui.add_space(space::XS);
    }

    for cap in rows {
        let is_open = selected == Some(cap.event_id);
        let stroke_color = if is_open { accent() } else { border() };
        let frame = Frame::new()
            .fill(bg_card())
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(space::M as i8, space::S as i8))
            .stroke(Stroke::new(1.0, stroke_color))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                match single {
                    Some(w) => row_full(ui, cap, &w),
                    None => row_compact(ui, cap, &compact),
                }
            });

        // 整行可点（标签本身不可交互，叠一层点击区即可；不用把每个 cell 变成按钮）
        let hit = ui
            .interact(
                frame.response.rect,
                egui::Id::unique("ai-agent-row").with(cap.event_id),
                egui::Sense::click(),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if hit.clicked() {
            toggle = Some(cap.event_id);
        }
        ui.add_space(space::XS);
    }

    toggle
}

/// 单行八列内容。
fn row_full(ui: &mut egui::Ui, cap: &LlmCaptureRow, w: &RowWidths) {
    ui.horizontal(|ui| {
        // ① 时间
        cell(ui, w.time, |ui| {
            ui.label(caption(fmt_ts_short(cap.ts)).color(text_dim()));
        });
        // ② 来源 IP:端口（攻击者侧，永远不可信数据，走等宽字面展示）
        cell(ui, w.ip, |ui| {
            ui.add(
                egui::Label::new(
                    mono_text(format!("{}:{}", cap.remote_ip, cap.remote_port)).color(text_color()),
                )
                .truncate(),
            );
        });
        // ③ provider
        cell(ui, w.provider, |ui| {
            ui.add(
                egui::Label::new(match cap.provider.as_deref() {
                    Some(p) => caption(p).color(purple()),
                    None => caption("—").color(text_dim()),
                })
                .truncate(),
            );
        });
        // ④ 模型名（过长截断，完整值在详情里）
        cell(ui, w.model, |ui| {
            ui.add(egui::Label::new(mono_text(or_dash(cap.model.as_deref()))).truncate());
        });
        // ⑤ base_url（攻击者自报，只作证据）
        cell(ui, w.base_url, |ui| {
            ui.add(
                egui::Label::new(mono_text(or_dash(cap.base_url.as_deref())).color(text_dim()))
                    .truncate(),
            );
        });
        // ⑥ key 掩码：唯一允许上屏的 key 形态
        cell(ui, w.key, |ui| {
            ui.add(
                egui::Label::new(mono_text(or_dash(cap.key_prefix.as_deref())).color(warn()))
                    .truncate(),
            );
        });
        // ⑦ sha256 前 8 位（跨事件关联用）
        cell(ui, w.sha, |ui| {
            ui.label(mono_text(sha8(cap.key_sha256.as_deref())).color(accent()));
        });
        // ⑧ 框架指纹
        cell(ui, w.framework, |ui| {
            ui.add(
                egui::Label::new(caption(or_dash(cap.framework.as_deref())).color(text_dim()))
                    .truncate(),
            );
        });
    });
}

/// 两行式紧凑内容（窄窗口，单行八列放不下时）。
/// 第一行：时间 / IP / 模型；第二行：provider / key 掩码 / sha8 / 框架。
/// base_url 不在紧凑行里——它太长，窄窗口下只会变成一串省略号，完整值看详情。
fn row_compact(ui: &mut egui::Ui, cap: &LlmCaptureRow, w: &CompactWidths) {
    ui.horizontal(|ui| {
        cell(ui, w.row1[0], |ui| {
            ui.label(caption(fmt_ts_short(cap.ts)).color(text_dim()));
        });
        cell(ui, w.row1[1], |ui| {
            ui.add(
                egui::Label::new(
                    mono_text(format!("{}:{}", cap.remote_ip, cap.remote_port)).color(text_color()),
                )
                .truncate(),
            );
        });
        cell(ui, w.row1[2], |ui| {
            ui.add(egui::Label::new(mono_text(or_dash(cap.model.as_deref()))).truncate());
        });
    });
    ui.add_space(space::XS);
    ui.horizontal(|ui| {
        cell(ui, w.row2[0], |ui| {
            ui.add(
                egui::Label::new(match cap.provider.as_deref() {
                    Some(p) => caption(p).color(purple()),
                    None => caption("—").color(text_dim()),
                })
                .truncate(),
            );
        });
        cell(ui, w.row2[1], |ui| {
            ui.add(
                egui::Label::new(mono_text(or_dash(cap.key_prefix.as_deref())).color(warn()))
                    .truncate(),
            );
        });
        cell(ui, w.row2[2], |ui| {
            ui.add(
                egui::Label::new(mono_text(sha8(cap.key_sha256.as_deref())).color(accent()))
                    .truncate(),
            );
        });
        cell(ui, w.row2[3], |ui| {
            ui.add(
                egui::Label::new(caption(or_dash(cap.framework.as_deref())).color(text_dim()))
                    .truncate(),
            );
        });
    });
}

/// 详情面板里用户点了哪个复制按钮。
enum CopyAction {
    /// 复制 sha256 指纹（本地即可，无需取明文）
    Sha(String),
    /// 按需取该条捕获的明文 key（需要 Console 往返 + 服务端审计）
    PlainKey(i64),
}

/// 详情面板：完整字段 + UA + 命中路由 + 关联事件 id + 复制按钮。
/// 返回 `Some(_)` = 用户点了某个复制按钮。
fn detail_panel(ui: &mut egui::Ui, cap: &LlmCaptureRow) -> Option<CopyAction> {
    let mut copy: Option<CopyAction> = None;
    ui.add_space(space::S);
    Frame::new()
        .fill(bg_card())
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(space::M as i8))
        .stroke(Stroke::new(1.0, accent()))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // 标题与徽章一律不进 `horizontal`（窄窗口下会把标题压成一条竖线）；
            // 独立一行 + 下一行的徽章，wrap 交给 Label。
            ui.label(
                RichText::new(format!(
                    "{}{}",
                    t("捕获详情 · 事件 #", "Capture detail · event #"),
                    cap.event_id
                ))
                .size(type_scale::BODY)
                .strong(),
            );
            ui.add_space(space::XS);
            chip(ui, "llm_hint", accent());
            ui.add_space(space::XS);

            field(ui, t("时间", "Time"), &fmt_ts(cap.ts));
            field(ui, t("蜜罐监听器", "Honeypot listener"), &cap.listener);
            field(ui, t("监听端口", "Listen port"), &port_text(cap.port));
            field(
                ui,
                t("来源", "Source"),
                &format!("{}:{}", cap.remote_ip, cap.remote_port),
            );
            field(ui, "Provider", or_dash(cap.provider.as_deref()));
            field(ui, t("模型", "Model"), or_dash(cap.model.as_deref()));
            field(ui, "base_url", or_dash(cap.base_url.as_deref()));
            field(ui, t("框架", "Framework"), or_dash(cap.framework.as_deref()));
            field(ui, t("命中路由", "Matched route"), &cap.capture_path);
            field(ui, "User-Agent", or_dash(cap.user_agent.as_deref()));

            // 旧记录/脏数据：解析失败原因单独给一行，别让人以为字段「就是空的」
            if let Some(e) = &cap.parse_error {
                field(ui, t("解析失败", "Parse error"), e);
            }

            // key：掩码 + 复制按钮。明文不缓存、不渲染——点「复制明文」时才
            // 向 Console 取一次（服务端每次取用都写审计日志）。
            field(
                ui,
                t("key 前缀", "Key prefix"),
                or_dash(cap.key_prefix.as_deref()),
            );
            ui.label(caption("sha256").color(text_dim()).strong());
            ui.add(egui::Label::new(mono_text(or_dash(cap.key_sha256.as_deref()))).wrap());
            if cap.key_sha256.is_some()
                && ui
                    .add(egui::Button::new(
                        RichText::new(t("复制 sha256", "Copy sha256"))
                            .size(type_scale::MICRO)
                            .color(accent()),
                    ))
                    .clicked()
            {
                copy = cap.key_sha256.clone().map(CopyAction::Sha);
            }
            // 复制明文 key：仅当这条确实捕获到 key 时才给按钮（没 key 的命中没必要点）
            if cap.key_prefix.is_some()
                && ui
                    .add(egui::Button::new(
                        RichText::new(t("复制明文 key", "Copy plaintext key"))
                            .size(type_scale::MICRO)
                            .color(warn()),
                    ))
                    .clicked()
            {
                copy = Some(CopyAction::PlainKey(cap.event_id));
            }
            ui.add_space(space::XS);
            ui.add(
                egui::Label::new(caption(t(
                    "base_url 为攻击者自报内容，仅作证据展示，本机不会向它发起任何请求。",
                    "base_url is attacker-supplied and shown as evidence only; this host never sends requests to it.",
                )))
                .wrap(),
            );
        });
    ui.add_space(space::S);
    copy
}

/// 字段块：标签一行、值一行（值可能是长 UA / 长 URL，必须 wrap）。
/// 刻意不用 `horizontal` 包换行文字——那会把长文本压成窄列。
fn field(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.label(caption(key).color(text_dim()).strong());
    ui.add(egui::Label::new(mono_text(value)).wrap());
    ui.add_space(space::XS);
}

/// 固定宽度单元格（与蜜罐页同款：`allocate_ui_with_layout` 给定 vec2 宽度）。
fn cell(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, 0.0),
        egui::Layout::left_to_right(egui::Align::Center),
        add,
    );
}

/// 监听端口文案：0 = 该列引入前的旧记录（不是「端口 0」）。
fn port_text(port: u16) -> String {
    if port == 0 {
        t("未知（旧记录）", "unknown (legacy row)").to_string()
    } else {
        port.to_string()
    }
}

fn or_dash(v: Option<&str>) -> &str {
    match v {
        Some(s) if !s.is_empty() => s,
        _ => "—",
    }
}

/// 列表时间：`MM-DD HH:MM`（秒对取证节奏没价值，省下的宽度给 IP 与模型）。
/// 完整时间（含秒、带年份）在详情面板里。
fn fmt_ts_short(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

/// sha256 前 8 位（跨事件关联只需要前缀；完整值在详情里可复制）。
/// 用 `chars().take(8)` 而不是字节切片：`s[..8]` 在多字节字符上会直接 panic
/// （畸形/伪造的 sha 字段是攻击者可控输入）。
fn sha8(sha: Option<&str>) -> String {
    match sha {
        Some(s) if !s.is_empty() => s.chars().take(8).collect(),
        _ => "—".to_string(),
    }
}

#[cfg(test)]
mod tests {
    //! 列宽分配的纯函数单测：把「1024 最小窗口 @1.15 / @1.6 不溢出」变成
    //! 可断言的算术，而不是靠肉眼看截图。
    //!
    //! 宽度推导（见文件头）：窗口点宽 = 物理宽 / font_scale；
    //! 列区可用宽度 = 点宽 − 侧栏 212 − 面板内边距 32。
    use super::*;

    const GAP: f32 = space::S;

    fn available_for(window_px: f32, zoom: f32) -> f32 {
        window_px / zoom - 212.0 - 32.0
    }

    /// 单行八列的总占用（列宽 + 7 处列距）不得超过可用宽度。
    fn used_width(w: RowWidths) -> f32 {
        w.time + w.ip + w.provider + w.model + w.base_url + w.key + w.sha + w.framework + GAP * 7.0
    }

    fn assert_no_overflow(available: f32, w: RowWidths) {
        let used = used_width(w);
        assert!(
            used <= available + 0.01,
            "溢出：{used:.1}pt > 可用 {available:.1}pt"
        );
    }

    /// 旧实现在 1024@1.15 下溢出 266pt：912（7 固定列）+ 64（列距）+ 24（内边距）
    /// ≈ 1000pt，而列区只有 646pt。新实现在这个宽度上必须自动降级两行式。
    #[test]
    fn min_window_at_115_degrades_to_compact_and_fits() {
        let available = available_for(1024.0, 1.15);
        assert!((available - 646.3).abs() < 1.0, "算术基准: {available}");
        // 单行八列的最小总和 648 + 7×8 = 704 > 646 → 必须降级
        assert!(
            single_row_widths(available, GAP).is_none(),
            "646pt 放不下八列"
        );

        let c = compact_widths(available, GAP);
        println!(
            "1024@1.15 可用 {available:.1}pt → 两行式 row1={:?} row2={:?}（旧实现需 912pt，溢出 266pt）",
            c.row1, c.row2
        );
        let r1 = c.row1.iter().sum::<f32>() + GAP * 2.0;
        let r2 = c.row2.iter().sum::<f32>() + GAP * 3.0;
        assert!(r1 <= available + 0.01, "第一行溢出：{r1} > {available}");
        assert!(r2 <= available + 0.01, "第二行溢出：{r2} > {available}");
        // 等比缩放后每列仍有起码宽度（时间/IP 不至于被压成竖线）
        assert!(c.row1[0] >= 60.0 && c.row1[1] >= 100.0, "{:?}", c.row1);
        assert!(c.row2.iter().all(|w| *w >= 55.0), "{:?}", c.row2);
    }

    /// 1024@1.6（可用仅 ≈396pt）：两行式仍不溢出，且每列都还是可读宽度。
    #[test]
    fn min_window_at_160_fits_without_overflow() {
        let available = available_for(1024.0, 1.6);
        assert!((available - 396.0).abs() < 1.0, "算术基准: {available}");
        assert!(single_row_widths(available, GAP).is_none());
        let c = compact_widths(available, GAP);
        println!(
            "1024@1.6 可用 {available:.1}pt → 两行式 row1={:?} row2={:?}",
            c.row1, c.row2
        );
        let r1 = c.row1.iter().sum::<f32>() + GAP * 2.0;
        let r2 = c.row2.iter().sum::<f32>() + GAP * 3.0;
        assert!(r1 <= available + 0.01, "第一行溢出：{r1} > {available}");
        assert!(r2 <= available + 0.01, "第二行溢出：{r2} > {available}");
        assert!(c.row1.iter().all(|w| *w >= 40.0), "{:?}", c.row1);
        assert!(c.row2.iter().all(|w| *w >= 40.0), "{:?}", c.row2);
    }

    /// 默认窗口 1280@1.15（≈869pt）：单行八列放得下，且恰好铺满（无封顶绑定）。
    #[test]
    fn default_window_uses_single_row_and_fills_exactly() {
        let available = available_for(1280.0, 1.15);
        assert!((available - 869.0).abs() < 1.0, "算术基准: {available}");
        let w = single_row_widths(available, GAP).expect("1280@1.15 应放得下八列");
        assert_no_overflow(available, w);
        // 未触发封顶 → 富余全部花掉（列宽总和 + 列距 == 可用宽度）
        assert_eq!(used_width(w), available, "单行模式必须恰好铺满");
        // 富余按权重进了 base_url（权重 3）而时间列不动
        assert_eq!(w.time, MIN_TIME);
        assert!(w.base_url > MIN_BASE_URL, "{}", w.base_url);
    }

    /// 任意宽度扫描：单行模式（放得下时）永远恰好铺满；两行式永远不溢出。
    #[test]
    fn no_width_ever_overflows() {
        let mut w = 320.0;
        while w <= 2400.0 {
            if let Some(rw) = single_row_widths(w, GAP) {
                assert_no_overflow(w, rw);
            }
            let c = compact_widths(w, GAP);
            let r1 = c.row1.iter().sum::<f32>() + GAP * 2.0;
            let r2 = c.row2.iter().sum::<f32>() + GAP * 3.0;
            assert!(r1 <= w + 0.01, "{w:.0}pt 第一行溢出：{r1:.1}");
            assert!(r2 <= w + 0.01, "{w:.0}pt 第二行溢出：{r2:.1}");
            w += 13.0; // 步进故意非整：避开只有「整宽度」才成立的假象
        }
    }

    /// 单行模式的富余上限：超宽窗口下模型/框架/URL 不无限膨胀。
    #[test]
    fn single_row_caps_greedy_columns() {
        let w = single_row_widths(4000.0, GAP).expect("超宽必然单行");
        assert!(w.model <= MAX_MODEL + 0.01, "{}", w.model);
        assert!(w.framework <= MAX_FRAMEWORK + 0.01, "{}", w.framework);
        assert!(w.base_url <= MAX_BASE_URL + 0.01, "{}", w.base_url);
        assert!(w.time == MIN_TIME && w.sha == MIN_SHA, "短列不吸收富余");
        // 封顶后右侧留白，但绝不溢出
        assert_no_overflow(4000.0, w);
    }

    /// sha8 必须是字符级截断：字节切片在多字节字符上会 panic（伪造 sha 可触发）。
    #[test]
    fn sha8_is_char_safe() {
        assert_eq!(sha8(Some("0123456789abcdef")), "01234567");
        // 9 个汉字 → 只留前 8 个；字节切片会在第 8 字节处切断一个 3 字节字符而 panic
        assert_eq!(sha8(Some("一二三四五六七八九")), "一二三四五六七八");
        assert_eq!(sha8(Some("ab")), "ab");
        assert_eq!(sha8(Some("")), "—");
        assert_eq!(sha8(None), "—");
    }

    /// 端口 0 的唯一含义是「旧记录」（该列引入前落库），不是端口 0。
    #[test]
    fn port_zero_means_legacy_row() {
        assert!(!port_text(0).starts_with('0'));
        assert_eq!(port_text(4000), "4000");
    }
}
