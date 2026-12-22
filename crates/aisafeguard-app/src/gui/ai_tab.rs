use super::*;

/// AI 提案每页条数：首页与「加载更多」单次请求量。
/// 与 web 端 `PROP_PAGE`（crates/aisafeguard-app/src/web/index.html）一致。
const AI_PROPOSALS_PAGE: usize = 100;
/// 刷新/加载上限：轮询按已加载条数重拉，最多 500 条。
/// 与 `api.rs::parse_proposals_query` 的 limit clamp 及 web `PROP_MAX` 一致
/// （本轮不抽共享常量：GUI 仅在 gui feature 下编译）。
const AI_PROPOSALS_MAX_LOADED: usize = 500;

/// AI 提案状态筛选（T3d）。status 取值必须与 /api/proposals 的 allowlist
/// 一致（`api.rs::parse_proposals_query`，web 端下拉同源），None = 全部。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AiProposalFilter {
    All,
    #[default]
    Pending,
    Applied,
    Dismissed,
    Applying,
}

impl AiProposalFilter {
    const ALL: [Self; 5] = [
        Self::All,
        Self::Pending,
        Self::Applied,
        Self::Dismissed,
        Self::Applying,
    ];

    fn status(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Pending => Some("pending"),
            Self::Applied => Some("applied"),
            Self::Dismissed => Some("dismissed"),
            Self::Applying => Some("applying"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => t("全部", "All"),
            Self::Pending => t("待决 pending", "Pending"),
            Self::Applied => t("已应用 applied", "Applied"),
            Self::Dismissed => t("已驳回 dismissed", "Dismissed"),
            Self::Applying => t("处理中 applying", "Applying"),
        }
    }
}

/// AI 提案分页窗口（T3d）。列表数据在 Cache::proposals，这里只放服务端查询
/// 需要的状态。轮询刷新与「加载更多」都在 egui 线程同步执行，不存在并发
/// 写入；切换筛选重置窗口，旧游标不会续到新列表。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AiPaging {
    filter: AiProposalFilter,
    /// 当前筛选下已加载条数（下次轮询按此窗口重拉）
    loaded: usize,
    /// 最近一页是否取满（false = 已到末尾或 500 上限）
    has_more: bool,
}

impl Default for AiPaging {
    fn default() -> Self {
        Self {
            filter: AiProposalFilter::default(),
            loaded: AI_PROPOSALS_PAGE,
            has_more: true,
        }
    }
}

impl AiPaging {
    /// 切换筛选：回到第一页窗口（调用方随后清空并重拉列表）。
    fn select(&mut self, filter: AiProposalFilter) {
        if self.filter == filter {
            return;
        }
        self.filter = filter;
        self.loaded = AI_PROPOSALS_PAGE;
        self.has_more = true;
    }

    /// 刷新窗口：保留已加载条数，至少一页、最多 500。
    fn refresh_limit(self) -> usize {
        self.loaded
            .clamp(AI_PROPOSALS_PAGE, AI_PROPOSALS_MAX_LOADED)
    }

    /// 刷新探针条数（与 web `refreshProp` 同语义）：多取 1 条判断 requested
    /// 之外是否还有下一页；到 500 上限不再探测（API 也取不到第 501 条）。
    fn refresh_probe_limit(self) -> usize {
        let requested = self.refresh_limit();
        if requested < AI_PROPOSALS_MAX_LOADED {
            requested + 1
        } else {
            requested
        }
    }

    /// 刷新完成：displayed 为渲染保留条数，has_more 由刷新探针显式传入。
    /// 不能用「取满 requested」判断——恰好取满整页时会把到底误翻回还有更多，
    /// 导致「加载更多」每轮抖动。
    fn after_refresh(&mut self, displayed: usize, has_more: bool) {
        self.loaded = displayed;
        self.has_more = has_more && displayed < AI_PROPOSALS_MAX_LOADED;
    }

    /// 下一页渲染条数：一页，且不超过 500 上限。
    fn next_page_limit(self) -> usize {
        AI_PROPOSALS_PAGE.min(AI_PROPOSALS_MAX_LOADED.saturating_sub(self.loaded))
    }

    /// 下一页探针请求条数：比渲染页多取 1 条判断是否还有更多。
    fn next_probe_limit(self) -> usize {
        self.next_page_limit() + 1
    }

    /// 翻页完成：total 为追加去重后的列表总长，has_more 由 +1 探针显式传入。
    fn after_page(&mut self, total: usize, has_more: bool) {
        self.loaded = total;
        self.has_more = has_more && total < AI_PROPOSALS_MAX_LOADED;
    }
}

/// 探针结论：requested 之外还取到了第 requested+1 条 = 还有下一页。
/// 500 上限处不探测（requested 不会再增长）。
fn probe_has_more(requested: usize, fetched: usize) -> bool {
    requested < AI_PROPOSALS_MAX_LOADED && fetched > requested
}

/// 追加一页并按 id 去重（游标严格下降时正常无交叠；轮询重拉与翻页
/// 交错时防重复行）。返回实际追加条数。
fn append_unique(existing: &mut Vec<ProposalRow>, page: Vec<ProposalRow>) -> usize {
    let before = existing.len();
    for row in page {
        if !existing.iter().any(|p| p.id == row.id) {
            existing.push(row);
        }
    }
    existing.len() - before
}

fn proposal_status_color(status: &str) -> Color32 {
    match status {
        "pending" => warn(),
        "applied" => ok(),
        "dismissed" => text_dim(),
        "applying" => accent(),
        _ => text_dim(),
    }
}

impl AisafeApp {
    /// 拉取当前筛选的已加载范围（首页/轮询共用）。刷新探针多取 1 条判断是否
    /// 还有下一页，渲染只保留前 requested 条。
    fn fetch_ai_proposals(&mut self) -> anyhow::Result<()> {
        let requested = self.ai_paging.refresh_limit();
        let mut rows = self.eng.list_proposals_page(
            self.ai_paging.filter.status(),
            None,
            self.ai_paging.refresh_probe_limit() as u32,
        )?;
        let has_more = probe_has_more(requested, rows.len());
        rows.truncate(requested);
        self.ai_paging.after_refresh(rows.len(), has_more);
        self.cache.proposals = rows;
        Ok(())
    }

    /// 轮询刷新（T3d）：不清空用户翻过的页；失败保留上一次成功列表
    /// （避免网络抖动把列表闪空）。
    pub(super) fn refresh_ai_proposals(&mut self) {
        self.fetch_ai_proposals().ok();
    }

    /// 切换筛选：清空当前列表并从第一页重拉；失败明确提示，不静默显示空态。
    fn reload_ai_proposals(&mut self) {
        self.cache.proposals.clear();
        if let Err(e) = self.fetch_ai_proposals() {
            self.ai_paging.after_refresh(0, false);
            self.set_toast(format!(
                "{}{}",
                t("加载建议失败: ", "Failed to load proposals: "),
                e
            ));
        }
    }

    /// 加载下一页（T3d）：以当前列表最后一条 id 为 before，追加并按 id 去重。
    /// 同样用 +1 探针判断是否还有下一页（与 web `PROP_PAGE + 1` 一致）。
    fn load_more_ai_proposals(&mut self) {
        if !self.ai_paging.has_more {
            return;
        }
        let requested = self.ai_paging.next_page_limit();
        if requested == 0 {
            return;
        }
        let before = self.cache.proposals.last().map(|p| p.id);
        match self.eng.list_proposals_page(
            self.ai_paging.filter.status(),
            before,
            self.ai_paging.next_probe_limit() as u32,
        ) {
            Ok(mut rows) => {
                let page_non_empty = !rows.is_empty();
                let has_more = probe_has_more(requested, rows.len());
                rows.truncate(requested);
                let appended = append_unique(&mut self.cache.proposals, rows);
                let total = self.cache.proposals.len();
                self.ai_paging.after_page(total, has_more);
                // 游标严格小于 before，理论上取不到重复行；若服务端异常返回
                // 重复页，停掉续页避免按钮空转。
                if page_non_empty && appended == 0 {
                    self.ai_paging.has_more = false;
                }
            }
            Err(e) => self.set_toast(format!(
                "{}{}",
                t("加载更多失败: ", "Load more failed: "),
                e
            )),
        }
    }

    pub(crate) fn ai_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(t("AI 助手", "AI Assistant"))
                .size(type_scale::TITLE)
                .strong(),
        );
        ui.add_space(space::M);

        let status = self.cache.status.clone();
        let ai = status.as_ref().map(|s| s.ai.clone());

        if let Some(ai) = &ai {
            ui.horizontal_wrapped(|ui| {
                chip(
                    ui,
                    if ai.enabled {
                        t("AI 已启用", "AI Enabled")
                    } else {
                        t("AI 未启用", "AI Disabled")
                    },
                    if ai.enabled { ok() } else { text_dim() },
                );
                chip(
                    ui,
                    &format!("Key: {}", ai.key_source),
                    if ai.key_source == t("未配置", "Not configured") {
                        warn()
                    } else {
                        text_dim()
                    },
                );
                chip(ui, &ai.model, accent());
                chip(
                    ui,
                    &if ai.auto_apply {
                        format!(
                            "{}{}",
                            t("自动应用 ≥", "Auto apply ≥"),
                            ai.auto_apply_min_severity
                        )
                    } else {
                        t("自动应用关闭", "Auto apply off").to_string()
                    },
                    if ai.auto_apply { warn() } else { text_dim() },
                );
            });
        }

        ui.add_space(space::M);
        ui.horizontal(|ui| {
            let running = ai.as_ref().map(|a| a.running).unwrap_or(false);
            let resp = ui.add_enabled(
                !running,
                egui::Button::new(RichText::new(t("立即分析", "Analyze Now")).color(on_accent()))
                    .fill(accent())
                    .corner_radius(CornerRadius::same(6)),
            );
            if running {
                ui.spinner();
                ui.label(RichText::new(t("分析中…", "Analyzing…")).color(text_dim()));
            }
            if resp.clicked() {
                if self.eng.trigger_analysis() {
                    self.set_toast(t("AI 分析已开始", "AI analysis started"));
                } else {
                    self.set_toast(t("已有分析在运行", "An analysis is already running"));
                }
            }
            if let Some(ai) = &ai {
                ui.label(
                    RichText::new(format!(
                        "{}{} {} · {} {} {}",
                        t("自动分析间隔", "Auto-analysis every"),
                        ai.analyze_interval_secs,
                        t("秒", "s"),
                        t("自审间隔", "self-review every"),
                        ai.review_interval_secs,
                        t("秒", "s"),
                    ))
                    .size(type_scale::CAPTION)
                    .color(text_dim()),
                );
            }
        });
        ui.label(
            RichText::new(format!(
                "{} {} {}",
                t(
                    "分析内容为 24h 聚合统计与最近",
                    "Analysis input is 24h aggregate stats and the latest"
                ),
                crate::engine::AI_PROMPT_HITS,
                t(
                    "条截断记录；建议需人工确认，蜜罐数据按不可信输入隔离。",
                    "truncated records; proposals need human confirmation; honeypot data is treated as untrusted input."
                )
            ))
            .size(type_scale::MICRO)
            .color(text_dim()),
        );

        ui.add_space(space::L);
        // 主机暴露面（0.2 P1：t("自动分析功能接口", "Auto-analysis API")第一步）
        section(ui, t("主机暴露面", "Host Exposure"));
        let exposure = self.eng.latest_exposure().ok().flatten();
        match &exposure {
            Some(snap) => {
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} {}",
                        t("上次扫描", "Last scan"),
                        fmt_ts(snap.ts),
                        snap.entries.len(),
                        t(
                            "个监听端点（数据已随下次 AI 分析送评）",
                            "listening endpoints (data sent to next AI analysis)"
                        )
                    ))
                    .size(type_scale::CAPTION)
                    .color(text_dim()),
                );
                egui::CollapsingHeader::new(
                    egui::RichText::new(t("监听清单", "Listening Endpoints"))
                        .size(type_scale::BODY),
                )
                .id_salt("exposure-list")
                .default_open(false)
                .show(ui, |ui| {
                    for e in snap.entries.iter().take(30) {
                        ui.label(
                            RichText::new(format!("{}  {}  [{}]", e.addr, e.process, e.proto))
                                .monospace()
                                .size(type_scale::CAPTION),
                        );
                    }
                    if snap.entries.len() > 30 {
                        ui.label(
                            RichText::new(format!(
                                "{} {}",
                                t("…其余", "…and"),
                                snap.entries.len() - 30
                            ))
                            .size(type_scale::MICRO)
                            .color(text_dim()),
                        );
                    }
                });
            }
            None => {
                ui.label(
                    RichText::new(
                        "尚未扫描。扫描会枚举本机监听端口与归属进程，并作为下次 AI 分析的输入。",
                    )
                    .size(type_scale::BODY)
                    .color(text_dim()),
                );
            }
        }
        ui.horizontal(|ui| {
            if ui
                .button(t("立即扫描暴露面", "Scan Exposure Now"))
                .clicked()
            {
                match self.eng.scan_exposure() {
                    Ok(entries) => self.set_toast(format!(
                        "{} {}",
                        t("扫描完成：", "Scan done: "),
                        entries.len()
                    )),
                    Err(e) => self.set_toast(format!("{}{}", t("扫描失败: ", "Scan failed: "), e)),
                }
                self.refresh_cache();
            }
            if ui
                .button(t("扫描并让 AI 评估", "Scan & Let AI Assess"))
                .clicked()
            {
                let scanned = self.eng.scan_exposure().is_ok();
                if scanned {
                    if self.eng.trigger_analysis() {
                        self.set_toast(t(
                            "暴露面已扫描，AI 分析已开始",
                            "Exposure scanned, AI analysis started",
                        ));
                    } else {
                        self.set_toast(t("已有分析在运行", "An analysis is already running"));
                    }
                } else {
                    self.set_toast(t("扫描失败", "Scan failed"));
                }
                self.refresh_cache();
            }
        });

        ui.add_space(space::L);
        section(
            ui,
            format!(
                "{}（{}）",
                t("AI 建议", "AI Proposals"),
                self.cache.proposals.len()
            ),
        );
        // 状态筛选（T3d）：切换后重置游标并从第一页重拉
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(t("状态筛选", "Status"))
                    .size(type_scale::CAPTION)
                    .color(text_dim()),
            );
            let mut selected = self.ai_paging.filter;
            egui::ComboBox::from_id_salt("ai-proposal-filter")
                .selected_text(selected.label())
                .show_ui(ui, |ui| {
                    for filter in AiProposalFilter::ALL {
                        ui.selectable_value(&mut selected, filter, filter.label());
                    }
                });
            if selected != self.ai_paging.filter {
                self.ai_paging.select(selected);
                self.reload_ai_proposals();
            }
        });
        let proposals = self.cache.proposals.clone();
        if proposals.is_empty() {
            ui.label(
                RichText::new(if self.ai_paging.filter == AiProposalFilter::Pending {
                    t(
                        "暂无待处理建议。蜜罐捕获到攻击行为后，点击「立即分析」生成封禁建议。",
                        "No pending proposals. Once honeypots capture attacks, click 'Analyze Now' to generate proposals.",
                    )
                } else {
                    t(
                        "当前筛选下暂无建议。",
                        "No proposals for the current filter.",
                    )
                })
                .color(text_dim())
                .size(type_scale::BODY),
            );
        }
        for p in &proposals {
            Frame::new()
                .fill(bg_card())
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(12))
                .stroke(Stroke::new(1.0, severity_color(&p.severity)))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        chip(ui, &p.severity, severity_color(&p.severity));
                        chip(ui, &p.status, proposal_status_color(&p.status));
                        let title = if p.action == "credential_spray" {
                            format!(
                                "{}{}",
                                t("确认喷洒战役 来源 ", "Confirm Spray Campaign, source "),
                                p.remote_ip
                            )
                        } else {
                            format!(
                                "{} {} {} {}",
                                t("封禁", "Block"),
                                dir_cn(&p.direction),
                                proto_up(&p.protocol),
                                target_desc(&p.remote_ip, p.local_port)
                            )
                        };
                        ui.label(RichText::new(title).size(type_scale::BODY).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            // 仅待决建议提供人工操作；已应用/已驳回/处理中只读展示
                            if p.status != "pending" {
                                return;
                            }
                            let pid = p.id;
                            if p.action == "credential_spray" {
                                // H310：观察类建议——确认战役（人工确认，不封禁）
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(t("确认战役", "Confirm Campaign"))
                                                .color(on_accent()),
                                        )
                                        .fill(warn())
                                        .corner_radius(CornerRadius::same(6))
                                        .min_size(egui::vec2(96.0, 26.0)),
                                    )
                                    .clicked()
                                {
                                    match self.eng.confirm_campaign(pid) {
                                        Ok(()) => {
                                            self.set_toast(format!(
                                                "{}{} {}",
                                                t(
                                                    "已确认凭证喷洒战役 ",
                                                    "Confirmed credential-spray campaign "
                                                ),
                                                p.remote_ip,
                                                t(
                                                    "（进入观察，不封禁）",
                                                    "(observation only, no ban)"
                                                )
                                            ));
                                        }
                                        Err(e) => self.set_toast(format!(
                                            "{}{}",
                                            t("确认失败: ", "Confirm failed: "),
                                            e
                                        )),
                                    }
                                    self.refresh_cache();
                                }
                            } else if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(t("灰度应用", "Grey Apply"))
                                            .color(on_accent()),
                                    )
                                    .fill(danger())
                                    .corner_radius(CornerRadius::same(6))
                                    .min_size(egui::vec2(96.0, 26.0)),
                                )
                                .clicked()
                            {
                                match self.eng.apply_proposal(pid) {
                                    Ok(Some(row)) => {
                                        let until = row
                                            .expires_ts
                                            .and_then(|t| {
                                                chrono::DateTime::from_timestamp(t, 0).map(|d| {
                                                    d.with_timezone(&chrono::Local)
                                                        .format("%H:%M")
                                                        .to_string()
                                                })
                                            })
                                            .unwrap_or_default();
                                        self.set_toast(format!(
                                            "{} {} ({} {})",
                                            t("已灰度应用为规则", "Applied as grey rule"),
                                            row.name,
                                            t("自动解封", "auto-unban"),
                                            until
                                        ));
                                    }
                                    Ok(None) => {
                                        self.set_toast(t(
                                            "调参建议已采纳（待人工执行，见对话窗口）",
                                            "Adopted (manual execution pending)",
                                        ));
                                    }
                                    Err(e) => self.set_toast(format!(
                                        "{}{}",
                                        t("应用失败: ", "Apply failed: "),
                                        e
                                    )),
                                }
                                self.refresh_cache();
                            }
                            if !p.remote_ip.is_empty()
                                && ui.button(t("误报", "False Positive")).clicked()
                            {
                                // 误报一键入口（0.5.5 F7）：与事件页 / 防火墙规则行同一逻辑
                                let ip = p.remote_ip.clone();
                                self.mark_fp(&ip);
                            }
                            if ui.button(t("忽略", "Ignore")).clicked() {
                                // T3：驳回必须填原因；弹窗内可选「标记误报」
                                self.ai_dismiss_id = Some(pid);
                                self.ai_dismiss_reason.clear();
                                self.ai_dismiss_fp = false;
                            }
                        });
                    });
                    ui.label(
                        RichText::new(&p.reason)
                            .size(type_scale::BODY)
                            .color(text_dim()),
                    );
                    ui.label(
                        RichText::new(format!(
                            "#{} · {} · {}",
                            p.id,
                            p.model,
                            fmt_ts(p.created_ts)
                        ))
                        .size(type_scale::MICRO)
                        .color(text_dim()),
                    );
                });
            ui.add_space(space::S);
        }

        // 分页状态（T3d）：已加载条数 + 加载更多 / 没有更多；空列表不显示
        let loaded = proposals.len();
        if !proposals.is_empty() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} {} {}",
                        t("已加载", "Loaded"),
                        loaded,
                        t("条", "rows")
                    ))
                    .size(type_scale::CAPTION)
                    .color(text_dim()),
                );
                if self.ai_paging.has_more {
                    if ui.button(t("加载更多", "Load More")).clicked() {
                        self.load_more_ai_proposals();
                    }
                } else if loaded >= AI_PROPOSALS_MAX_LOADED {
                    ui.label(
                        RichText::new(format!(
                            "{} {} {}",
                            t("已达上限", "Limit reached:"),
                            AI_PROPOSALS_MAX_LOADED,
                            t("条", "rows")
                        ))
                        .size(type_scale::CAPTION)
                        .color(text_dim()),
                    );
                } else {
                    ui.label(
                        RichText::new(t("没有更多", "No more"))
                            .size(type_scale::CAPTION)
                            .color(text_dim()),
                    );
                }
            });
        }

        ui.add_space(space::M);
        section(
            ui,
            t(
                "价值指标（口径：采纳率 = 采纳/建议，误报率 = 误报/采纳）",
                "Value Metrics (adoption = applied/proposals, FP rate = FP/applied)",
            ),
        );
        if let Some(st) = &self.cache.status {
            for (label, m) in [
                (t("近 24h", "Last 24h"), &st.metrics_24h),
                (t("近 7 天", "Last 7 days"), &st.metrics_7d),
            ] {
                let adopt_rate = if m.proposed > 0 {
                    format!("{:.0}%", m.applied as f32 / m.proposed as f32 * 100.0)
                } else {
                    "—".into()
                };
                let fp_rate = if m.applied > 0 {
                    format!("{:.0}%", m.fp as f32 / m.applied as f32 * 100.0)
                } else {
                    "—".into()
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(label).strong().size(type_scale::BODY));
                    ui.label(
                        RichText::new(format!(
                            "建议 {} · 采纳 {}（{}）· 误报 {}（{}）· 自动封禁 {}（快路径 {} / AI {}）",
                            m.proposed,
                            m.applied,
                            adopt_rate,
                            m.fp,
                            fp_rate,
                            m.auto_blocks,
                            m.auto_blocks_engine,
                            m.auto_blocks_ai
                        ))
                        .size(type_scale::CAPTION),
                    );
                });
            }
            // F802 转化漏斗（7 天窗）：命中→检测→建议→应用 + 命中 Top 监听器
            let f = &st.funnel_7d;
            let rate = if f.hits > 0 {
                format!("{:.1}%", f.detections as f32 / f.hits as f32 * 100.0)
            } else {
                "—".into()
            };
            let top = f
                .top_listeners
                .iter()
                .take(5)
                .map(|(l, n)| format!("{l} {n}"))
                .collect::<Vec<_>>()
                .join(" · ");
            ui.label(
                RichText::new(format!(
                    "转化漏斗(7d)：命中 {} → 检测 {}（{}）→ 建议 {} → 应用 {}",
                    f.hits, f.detections, rate, f.proposed, f.applied
                ))
                .size(type_scale::CAPTION),
            );
            if !top.is_empty() {
                ui.label(
                    RichText::new(format!("命中 Top(7d)：{top}"))
                        .color(text_dim())
                        .size(type_scale::CAPTION),
                );
            }
        }

        ui.add_space(space::M);
        section(ui, t("误报 / 白名单抑制", "FP / Suppression"));
        if self.cache.feedback.is_empty() {
            ui.label(
                RichText::new(t("无（标记误报的来源在此列出，抑制期内自动封禁跳过；可随时取消）。", "None (FP-flagged sources are listed here; auto-ban skips them during suppression; cancel anytime)."))
                    .color(text_dim())
                    .size(type_scale::BODY),
            );
        }
        let fp_secs = self
            .eng
            .config()
            .map(|c| c.ai.fp_suppress_secs as i64)
            .unwrap_or(0);
        for f in self.cache.feedback.clone() {
            let until = chrono::DateTime::from_timestamp(f.last_ts + fp_secs, 0)
                .map(|d| {
                    d.with_timezone(&chrono::Local)
                        .format("%Y-%m-%d %H:%M")
                        .to_string()
                })
                .unwrap_or_default();
            ui.horizontal(|ui| {
                ui.label(RichText::new(&f.value).strong().size(type_scale::BODY));
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} · {} {}",
                        t("标记", "Flagged"),
                        f.count,
                        fmt_ts(f.last_ts),
                        t("抑制至", "suppressed until"),
                        until
                    ))
                    .size(type_scale::MICRO)
                    .color(text_dim()),
                );
                if !f.note.is_empty() {
                    ui.label(
                        RichText::new(&f.note)
                            .size(type_scale::MICRO)
                            .color(text_dim()),
                    );
                }
                if ui.button(t("取消抑制", "Cancel Suppression")).clicked() {
                    match self.eng.clear_false_positive(&f.value) {
                        Ok(1) => {
                            self.set_toast(format!(
                                "{}{} {}",
                                t("已取消 ", "Cancelled FP suppression for "),
                                f.value,
                                t("（恢复自动封禁资格）", "(auto-ban eligibility restored)")
                            ));
                            self.refresh_cache();
                        }
                        Ok(_) => {}
                        Err(e) => self.set_toast(format!("取消失败: {e}")),
                    }
                }
            });
        }

        ui.add_space(space::M);
        section(ui, t("运行记录", "Run History"));
        if self.cache.runs.is_empty() {
            ui.label(
                RichText::new(t("尚无 AI 分析记录。", "No AI analysis runs yet."))
                    .color(text_dim())
                    .size(type_scale::BODY),
            );
        }
        for r in &self.cache.runs {
            ui.horizontal(|ui| {
                ui.label(RichText::new(if r.ok { "✓" } else { "✗" }).color(if r.ok {
                    ok()
                } else {
                    danger()
                }));
                ui.label(
                    RichText::new(fmt_ts(r.ts))
                        .size(type_scale::CAPTION)
                        .color(text_dim()),
                );
                ui.label(RichText::new(&r.summary).size(type_scale::CAPTION));
            });
        }

        // T3 驳回弹窗：原因必填（空则确认禁用）+ 可选「标记误报」。
        // 现有独立「误报」按钮保持原语义（按 IP 抑制，不绑定某条建议）。
        if let Some(id) = self.ai_dismiss_id {
            // 无来源 IP 的建议（调参/转正类）不能标误报：隐藏勾选并强制 fp=false
            let has_ip = self
                .cache
                .proposals
                .iter()
                .any(|p| p.id == id && !p.remote_ip.trim().is_empty());
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Modal::new(egui::Id::unique("dismiss-proposal")).show(ui.ctx(), |ui| {
                ui.label(
                    RichText::new(format!("{} #{}", t("驳回建议", "Dismiss Proposal"), id))
                        .size(type_scale::TITLE)
                        .strong(),
                );
                ui.add_space(space::S);
                ui.label(body_text(t(
                    "驳回原因会落库（审计与误报学习用），必填。",
                    "The reason is stored (audit & FP learning) and required.",
                )));
                ui.add_space(space::S);
                ui.add(
                    egui::TextEdit::multiline(&mut self.ai_dismiss_reason)
                        .hint_text(t(
                            "例如：内部扫描器，不是攻击",
                            "e.g. internal scanner, not an attack",
                        ))
                        .desired_width(360.0)
                        .desired_rows(2),
                );
                if has_ip {
                    ui.add_space(space::XS);
                    ui.checkbox(
                        &mut self.ai_dismiss_fp,
                        t(
                            "同时标记为误报（解封该来源的自动规则并抑制自动封禁）",
                            "Also mark as false positive (unban the source's auto rules and suppress auto-ban)",
                        ),
                    );
                }
                ui.add_space(space::S);
                ui.horizontal(|ui| {
                    if ui.button(t("取消", "Cancel")).clicked() {
                        cancelled = true;
                    }
                    let valid = !self.ai_dismiss_reason.trim().is_empty();
                    if ui
                        .add_enabled(
                            valid,
                            egui::Button::new(t("确认驳回", "Confirm Dismiss")),
                        )
                        .clicked()
                    {
                        confirmed = true;
                    }
                });
            });
            if cancelled {
                self.ai_dismiss_id = None;
                self.ai_dismiss_reason.clear();
                self.ai_dismiss_fp = false;
            } else if confirmed {
                let reason = self.ai_dismiss_reason.trim().to_string();
                let fp = has_ip && self.ai_dismiss_fp;
                match self.eng.dismiss_proposal_with_flag(id, &reason, fp) {
                    Ok((true, removed, dismissed)) => {
                        let mut msg = format!("{} #{}", t("已驳回建议", "Dismissed proposal"), id);
                        if fp {
                            msg.push_str(&format!(
                                "{} {}{}",
                                t("；解封 ", "; unbanned "),
                                removed,
                                t(" 条规则", " rules")
                            ));
                            if dismissed > 0 {
                                msg.push_str(&format!(
                                    "{} {}{}",
                                    t("，收弃 ", ", dismissed "),
                                    dismissed,
                                    t(" 条同源建议", " same-source proposals")
                                ));
                            }
                        }
                        self.set_toast(msg);
                        self.ai_dismiss_id = None;
                        self.ai_dismiss_reason.clear();
                        self.ai_dismiss_fp = false;
                        self.refresh_cache();
                    }
                    Ok((false, _, _)) => {
                        self.set_toast(t(
                            "状态未变（建议已处理或不存在）",
                            "No change (already handled or missing)",
                        ));
                        self.ai_dismiss_id = None;
                        self.ai_dismiss_reason.clear();
                        self.ai_dismiss_fp = false;
                        self.refresh_cache();
                    }
                    // 失败保留弹窗与输入，便于修正后重试（无半完成态）
                    Err(e) => {
                        self.set_toast(format!("{}{}", t("驳回失败: ", "Dismiss failed: "), e))
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: i64, status: &str) -> ProposalRow {
        ProposalRow {
            id,
            created_ts: 0,
            model: "test".into(),
            severity: "high".into(),
            action: "block".into(),
            direction: "in".into(),
            protocol: "tcp".into(),
            remote_ip: "203.0.113.1".into(),
            local_port: None,
            reason: "r".into(),
            status: status.into(),
            applied_rule_id: None,
            analysis: String::new(),
            ttl_secs: None,
            rule_name: String::new(),
            tune_param: String::new(),
            tune_value: String::new(),
        }
    }

    fn ids(rows: &[ProposalRow]) -> Vec<i64> {
        rows.iter().map(|p| p.id).collect()
    }

    #[test]
    fn filter_values_match_api_allowlist() {
        // 默认保持既有「待处理建议」语义；其余取值与 API allowlist 逐字一致
        assert_eq!(AiProposalFilter::default(), AiProposalFilter::Pending);
        assert_eq!(AiProposalFilter::All.status(), None);
        for (filter, status) in [
            (AiProposalFilter::Pending, "pending"),
            (AiProposalFilter::Applied, "applied"),
            (AiProposalFilter::Dismissed, "dismissed"),
            (AiProposalFilter::Applying, "applying"),
        ] {
            assert_eq!(filter.status(), Some(status));
        }
        let statuses: Vec<_> = AiProposalFilter::ALL.iter().map(|f| f.status()).collect();
        assert_eq!(statuses.len(), 5, "全部 + 四个状态");
        assert_eq!(
            statuses.iter().filter(|s| s.is_none()).count(),
            1,
            "「全部」只出现一次"
        );
        let mut concrete: Vec<_> = statuses.into_iter().flatten().collect();
        concrete.sort_unstable();
        assert_eq!(concrete, ["applied", "applying", "dismissed", "pending"]);
    }

    #[test]
    fn select_filter_resets_window() {
        let mut paging = AiPaging::default();
        paging.after_refresh(100, true);
        paging.loaded = 300;
        paging.has_more = false;

        paging.select(AiProposalFilter::Applied);
        assert_eq!(paging.filter, AiProposalFilter::Applied);
        assert_eq!(paging.loaded, AI_PROPOSALS_PAGE);
        assert!(paging.has_more, "切换筛选必须回到可续页状态");

        // 同值不重置（ComboBox 每帧都会比较一次选中值）
        paging.after_page(200, true);
        paging.select(AiProposalFilter::Applied);
        assert_eq!(paging.loaded, 200);
    }

    #[test]
    fn refresh_window_clamps_to_page_range() {
        let paging = AiPaging {
            loaded: 0,
            ..AiPaging::default()
        };
        assert_eq!(paging.refresh_limit(), AI_PROPOSALS_PAGE);
        let paging = AiPaging {
            loaded: 241,
            ..AiPaging::default()
        };
        assert_eq!(paging.refresh_limit(), 241);
        let paging = AiPaging {
            loaded: 900,
            ..AiPaging::default()
        };
        assert_eq!(paging.refresh_limit(), AI_PROPOSALS_MAX_LOADED);
    }

    #[test]
    fn refresh_probe_keeps_no_more_at_exact_end() {
        // 加载到底（241 条）后轮询请求 241+1=242：恰好只取回 241 条，
        // 必须仍判定没有更多，否则「加载更多」每 2 秒抖动（审查 P2）。
        let paging = AiPaging {
            loaded: 241,
            has_more: false,
            ..AiPaging::default()
        };
        assert_eq!(paging.refresh_limit(), 241);
        assert_eq!(paging.refresh_probe_limit(), 242);
        assert!(!probe_has_more(241, 241), "探针未取到第 242 条 = 到底");
        assert!(probe_has_more(241, 242), "探针取到第 242 条 = 还有更多");

        let mut paging = paging;
        paging.after_refresh(241, false);
        assert!(!paging.has_more);
        assert_eq!(paging.loaded, 241);

        // 500 上限处不再探测（API clamp 也取不到第 501 条）
        let paging = AiPaging {
            loaded: 500,
            ..AiPaging::default()
        };
        assert_eq!(paging.refresh_probe_limit(), 500);
        assert!(!probe_has_more(500, 500));
    }

    #[test]
    fn append_page_dedupes_by_id() {
        let mut list = vec![row(5, "pending"), row(4, "pending")];
        let appended = append_unique(
            &mut list,
            vec![row(4, "pending"), row(3, "pending"), row(2, "pending")],
        );
        assert_eq!(appended, 2, "同 id 行不重复追加");
        assert_eq!(ids(&list), [5, 4, 3, 2]);
    }

    #[test]
    fn load_more_stops_on_short_page_or_cap() {
        let mut paging = AiPaging::default();
        paging.after_refresh(100, true);
        assert!(paging.has_more, "首页探针取到第 101 条 → 还有下一页");
        assert_eq!(paging.next_page_limit(), AI_PROPOSALS_PAGE);
        assert_eq!(paging.next_probe_limit(), AI_PROPOSALS_PAGE + 1);

        // 短页 = 到底
        paging.after_page(141, false);
        assert!(!paging.has_more);
        assert_eq!(paging.loaded, 141);

        // 未到上限且探针取到第 101 条 → 继续
        let mut paging = AiPaging::default();
        paging.after_page(200, true);
        assert!(paging.has_more);
        assert_eq!(paging.next_page_limit(), 100);

        // 剩余额度不足一页：请求收缩到上限
        paging.loaded = 450;
        assert_eq!(paging.next_page_limit(), 50);
        paging.after_page(AI_PROPOSALS_MAX_LOADED, true);
        assert!(!paging.has_more, "到 500 上限后停止续页");
    }

    #[test]
    fn cursor_simulation_pages_through_all_rows_once() {
        // 模拟服务端 id 降序 + before 游标 + 101 探针：241 条 = 100 + 100 + 41
        let all: Vec<i64> = (1..=241).rev().collect();
        let mut list: Vec<ProposalRow> = Vec::new();
        let mut paging = AiPaging::default();
        assert!(probe_has_more(100, 101));
        paging.after_refresh(100, true);
        list.extend(all[..100].iter().map(|&id| row(id, "pending")));

        let mut rounds = 0;
        while paging.has_more {
            rounds += 1;
            assert!(rounds <= 10, "游标未推进会导致循环不终止");
            let before = list.last().expect("列表非空").id;
            let limit = paging.next_page_limit();
            let page: Vec<_> = all
                .iter()
                .copied()
                .filter(|&id| id < before)
                .take(paging.next_probe_limit())
                .map(|id| row(id, "pending"))
                .collect();
            let has_more = probe_has_more(limit, page.len());
            let mut page = page;
            page.truncate(limit);
            let page_len = page.len();
            let appended = append_unique(&mut list, page);
            assert_eq!(appended, page_len, "游标严格下降且只追加渲染页");
            paging.after_page(list.len(), has_more);
        }
        assert_eq!(rounds, 2);
        assert_eq!(ids(&list), all);
    }
}
