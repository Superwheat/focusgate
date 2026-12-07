#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;
mod widgets;
mod worker;

use eframe::egui::{
    self, Color32, CornerRadius, Frame, Margin, Mesh, Painter, PopupCloseBehavior, Pos2, Rect,
    RichText, Sense, Shape, Stroke, Ui, Vec2,
};
use focusgate_core::control::recover_from_ledger;
use focusgate_core::{
    is_start_with_windows_enabled, load_persistent_config, set_start_with_windows_enabled,
};
use focusgate_shared::{
    AppRule, ContainmentState, EnforceMode, GfxGateMode, PolicyConfig, ProcessRole,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;
use theme::*;
use widgets::*;
use worker::{
    group_processes_by_app, AppGroupView, GovernorHandle, HistoryPoint, UiSnapshot, WorkerCommand,
};

/// Below this content width the four hero cards fold into a 2×2 grid.
const HERO_FOUR_COLUMN_MIN_W: f32 = 1160.0;
const HERO_CARD_MIN_H: f32 = 100.0;
/// Below this content width the General/Timings settings cards stack.
const SETTINGS_TWO_COLUMN_MIN_W: f32 = 780.0;
const BRAND_MARK: f32 = 28.0;
const BRAND_GAP: f32 = 8.0;
const STATUS_DOT_W: f32 = 11.0;
const WAKE_GAP: f32 = 4.0;
const SEARCH_W: f32 = 220.0;
const RULE_INPUT_W: f32 = 160.0;
const APP_ROW_H: f32 = 26.0;
const RAM_BAR_W: f32 = 110.0;
const VU_W: f32 = 34.0;
/// Room reserved for a slider's value box ("120.0 s").
const SLIDER_VALUE_W: f32 = 64.0;
const MODES: [EnforceMode; 3] = [EnforceMode::Observe, EnforceMode::Throttle, EnforceMode::Full];

#[derive(Clone, Copy, PartialEq, Eq)]
enum PageTab {
    Monitor,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppFilter {
    All,
    Contained,
    Audio,
    MultiProc,
    Ignored,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppSort {
    Memory,
    Saved,
    Name,
}

impl AppSort {
    fn label(self) -> &'static str {
        match self {
            AppSort::Memory => "Sort: Memory",
            AppSort::Saved => "Sort: RAM Freed",
            AppSort::Name => "Sort: Name",
        }
    }
}

/// One item in an app card's status row.
enum Badge {
    Pill {
        text: String,
        fg: Color32,
        bg: Color32,
        tip: Option<&'static str>,
    },
    AudioLevel(f32),
}

impl Badge {
    fn pill(text: impl Into<String>, fg: Color32, bg: Color32) -> Self {
        Badge::Pill {
            text: text.into(),
            fg,
            bg,
            tip: None,
        }
    }

    fn width(&self, ui: &Ui) -> f32 {
        match self {
            Badge::Pill { text, .. } => pill_width(ui, text),
            Badge::AudioLevel(_) => VU_W,
        }
    }

    fn show(&self, ui: &mut Ui) {
        match self {
            Badge::Pill { text, fg, bg, tip } => {
                let resp = pill(ui, text, *fg, *bg);
                if let Some(tip) = tip {
                    resp.on_hover_text(*tip);
                }
            }
            Badge::AudioLevel(peak) => draw_audio_vu_bar(ui, *peak),
        }
    }
}

struct FocusGateApp {
    governor: GovernorHandle,
    active_tab: PageTab,
    filter: AppFilter,
    sort: AppSort,
    search: String,
    expanded_apps: HashSet<String>,
    draft_config: PolicyConfig,
    new_rule_exe: String,
    start_with_windows: bool,
    dark_titlebar_applied: bool,
    config_path: PathBuf,
}

impl FocusGateApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        initial_cfg: PolicyConfig,
        config_path: PathBuf,
    ) -> Self {
        apply_theme(&cc.egui_ctx);
        let governor = GovernorHandle::start(initial_cfg.clone(), config_path.clone());
        Self {
            governor,
            active_tab: PageTab::Monitor,
            filter: AppFilter::All,
            sort: AppSort::Memory,
            search: String::new(),
            expanded_apps: HashSet::new(),
            draft_config: initial_cfg,
            new_rule_exe: String::new(),
            start_with_windows: is_start_with_windows_enabled(),
            dark_titlebar_applied: false,
            config_path,
        }
    }

    fn apply_draft_live(&mut self) {
        self.governor
            .send(WorkerCommand::UpdateConfig(self.draft_config.clone()));
    }

    fn open_tab(&mut self, tab: PageTab, snap: &UiSnapshot) {
        self.active_tab = tab;
        if tab == PageTab::Settings {
            self.draft_config = snap.config.clone();
            self.start_with_windows = is_start_with_windows_enabled();
        }
    }

    fn render_header(&mut self, ctx: &egui::Context, snap: &UiSnapshot) {
        let attached_hooks = attached_hook_count(snap);
        let (status_col, status_txt) = match snap.mode {
            EnforceMode::Observe => (ACCENT_CYAN, "MONITORING"),
            EnforceMode::Throttle => (ACCENT_AMBER, "LIGHT SAVER"),
            EnforceMode::Full => (ACCENT_EMERALD, "FULL SAVER"),
        };

        let gfx_on = snap.config.enable_gfx_hook;
        let gfx_label = if gfx_on {
            if snap.gfx_dll_available {
                if attached_hooks > 0 {
                    format!("GPU Saver: {attached_hooks} active")
                } else {
                    "GPU Saver: ON".into()
                }
            } else {
                "GPU Saver: Missing DLL".into()
            }
        } else {
            "GPU Saver: OFF".into()
        };
        let gfx_tone = if gfx_on && snap.gfx_dll_available {
            Tone::accent(ACCENT_VIOLET, ACCENT_VIOLET_BG)
        } else if gfx_on {
            Tone::accent(ACCENT_AMBER, ACCENT_AMBER_BG)
        } else {
            Tone {
                fg: TEXT_SECONDARY,
                fill: BG_SURFACE_ELEVATED,
                stroke: BORDER_SUBTLE,
            }
        };

        let segments = [
            Segment {
                label: "Monitor",
                fg: ACCENT_CYAN,
                bg: ACCENT_CYAN_BG,
                tip: "Watch RAM and app usage without touching anything",
            },
            Segment {
                label: "Light",
                fg: ACCENT_AMBER,
                bg: ACCENT_AMBER_BG,
                tip: "Slow down background apps and free RAM without pausing them",
            },
            Segment {
                label: "Full",
                fg: ACCENT_EMERALD,
                bg: ACCENT_EMERALD_BG,
                tip: "Free RAM, limit background CPU/GPU, and pause idle tabs & apps while keeping audio and downloads running",
            },
        ];
        let selected_mode = MODES.iter().position(|m| *m == snap.mode).unwrap_or(0);

        egui::TopBottomPanel::top("header")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(16, 10)),
            )
            .show(ctx, |ui| {
                let h = HEADER_CTRL_H;
                let mut left = vec![
                    brand_width(ui, status_txt) + BRAND_GAP,
                    segmented_width(ui, &segments, h),
                    button_width(ui, &gfx_label, regular(FS_BODY), h),
                ];
                if attached_hooks > 0 {
                    left.push(button_width(ui, "Reset GPU", regular(FS_BODY), h));
                }
                let right = [
                    button_width(ui, "Apps", regular(FS_BODY), h),
                    button_width(ui, "Settings", regular(FS_BODY), h),
                    button_width(ui, "Wake All", regular(FS_BODY), h) + WAKE_GAP,
                ];
                let left_w = row_width(ui, &left);
                let right_w = row_width(ui, &right);

                split_row(
                    ui,
                    self,
                    HEADER_ROW_H,
                    left_w,
                    right_w,
                    |ui, app| {
                        brand(ui, status_col, status_txt);
                        ui.add_space(BRAND_GAP);

                        if let Some(i) = segmented(ui, "mode", &segments, selected_mode, h) {
                            app.governor.send(WorkerCommand::SetMode(MODES[i]));
                        }

                        if button(ui, &gfx_label, regular(FS_BODY), gfx_tone, h)
                            .on_hover_text(
                                "Pause hidden 3D/video rendering and free GPU memory for background apps. Turning this OFF immediately restores every app.",
                            )
                            .clicked()
                        {
                            let mut cfg = snap.config.clone();
                            cfg.enable_gfx_hook = !cfg.enable_gfx_hook;
                            app.draft_config.enable_gfx_hook = cfg.enable_gfx_hook;
                            app.governor.send(WorkerCommand::UpdateConfig(cfg));
                        }

                        // Instant GPU reset only while hooks are live.
                        if attached_hooks > 0
                            && button(
                                ui,
                                "Reset GPU",
                                regular(FS_BODY),
                                Tone::accent(ACCENT_AMBER, ACCENT_AMBER_BG),
                                h,
                            )
                            .on_hover_text("Immediately detach GPU Saver from all running apps")
                            .clicked()
                        {
                            app.draft_config.enable_gfx_hook = false;
                            app.governor.send(WorkerCommand::UnloadAllHooks);
                        }
                    },
                    |ui, app| {
                        if button(
                            ui,
                            "Wake All",
                            regular(FS_BODY),
                            Tone::accent(ACCENT_ROSE, ACCENT_ROSE_BG),
                            h,
                        )
                        .on_hover_text("Immediately wake every paused app and undo all limits")
                        .clicked()
                        {
                            app.governor.send(WorkerCommand::ThawAll);
                        }
                        ui.add_space(WAKE_GAP);

                        for (tab, label) in [(PageTab::Settings, "Settings"), (PageTab::Monitor, "Apps")]
                        {
                            let tone = if app.active_tab == tab {
                                Tone::RAISED
                            } else {
                                Tone::QUIET
                            };
                            if button(ui, label, regular(FS_BODY), tone, h).clicked() {
                                app.open_tab(tab, snap);
                            }
                        }
                    },
                );
            });
    }

    fn render_monitor_page(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        if let Some(banner) = &snap.status_banner {
            Frame::new()
                .fill(ACCENT_CYAN_BG.linear_multiply(0.65))
                .stroke(Stroke::new(1.0, ACCENT_CYAN.linear_multiply(0.4)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(banner)
                            .font(regular(FS_BODY))
                            .color(TEXT_PRIMARY),
                    );
                });
        }

        render_hero_metrics(ui, snap);
        ui.add_space(4.0);
        self.render_filter_toolbar(ui, snap);
        ui.add_space(4.0);
        self.render_app_groups(ui, snap);
    }

    fn render_filter_toolbar(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let ignored_count = snap.config.app_rules.iter().filter(|r| r.exempt).count();
        let ignored_label = format!("Ignored ({ignored_count})");
        let mut filters: Vec<(AppFilter, String)> = vec![
            (AppFilter::All, "All".into()),
            (AppFilter::Contained, "Saved".into()),
            (AppFilter::Audio, "Audio".into()),
            (AppFilter::MultiProc, "Multi-Tab".into()),
        ];
        if ignored_count > 0 || self.filter == AppFilter::Ignored {
            filters.push((AppFilter::Ignored, ignored_label));
        }
        let h = CONTROL_H;
        let mut left = vec![SEARCH_W];
        left.extend(
            filters
                .iter()
                .map(|(_, label)| button_width(ui, label, regular(FS_BODY), h)),
        );
        let right = [
            button_width(ui, "Idle Tabs", regular(FS_BODY), h),
            dropdown_width(ui, self.sort.label(), h),
        ];
        let left_w = row_width(ui, &left);
        let right_w = row_width(ui, &right);
        let bg_tabs = snap.config.manage_background_browser_tabs;

        split_row(
            ui,
            self,
            h,
            left_w,
            right_w,
            |ui, app| {
                input_field(ui, &mut app.search, "Search apps…", SEARCH_W, h, true);
                for (f, label) in &filters {
                    let tone = if app.filter == *f {
                        if *f == AppFilter::Ignored {
                            Tone::accent(ACCENT_ROSE, ACCENT_ROSE_BG)
                        } else {
                            Tone::RAISED
                        }
                    } else if *f == AppFilter::Ignored {
                        Tone {
                            fg: ACCENT_ROSE,
                            fill: Color32::TRANSPARENT,
                            stroke: ACCENT_ROSE.linear_multiply(0.4),
                        }
                    } else {
                        Tone::OUTLINE
                    };
                    if button(ui, label, regular(FS_BODY), tone, h).clicked() {
                        app.filter = *f;
                    }
                }
            },
            |ui, app| {
                app.sort_dropdown(ui);

                let tone = if bg_tabs {
                    Tone::accent(ACCENT_EMERALD, ACCENT_EMERALD_BG)
                } else {
                    Tone::MUTED
                };
                if button(ui, "Idle Tabs", regular(FS_BODY), tone, h)
                    .on_hover_text(
                        "Free RAM from quiet background Chrome/Edge/Brave tabs even while your browser is open",
                    )
                    .clicked()
                {
                    let mut cfg = snap.config.clone();
                    cfg.manage_background_browser_tabs = !cfg.manage_background_browser_tabs;
                    app.draft_config.manage_background_browser_tabs =
                        cfg.manage_background_browser_tabs;
                    app.governor.send(WorkerCommand::UpdateConfig(cfg));
                }
            },
        );
    }

    fn sort_dropdown(&mut self, ui: &mut Ui) {
        let resp = dropdown(ui, self.sort.label(), CONTROL_H);
        let popup_id = ui.make_persistent_id("app_sort_popup");
        if resp.clicked() {
            ui.memory_mut(|m| m.toggle_popup(popup_id));
        }
        egui::popup_below_widget(
            ui,
            popup_id,
            &resp,
            PopupCloseBehavior::CloseOnClick,
            |ui| {
                ui.set_min_width(resp.rect.width());
                for (sort, label) in [
                    (AppSort::Memory, "Memory"),
                    (AppSort::Saved, "RAM Freed"),
                    (AppSort::Name, "Name"),
                ] {
                    ui.selectable_value(&mut self.sort, sort, label);
                }
            },
        );
    }

    fn render_app_groups(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let mut groups = group_processes_by_app(
            &snap.summary.processes,
            snap.foreground_pid,
            snap.hovered_pid,
            snap.mode,
        );

        let query = self.search.trim().to_ascii_lowercase();
        let ignored_rules: Vec<AppRule> = snap
            .config
            .app_rules
            .iter()
            .filter(|r| {
                r.exempt
                    && (query.is_empty() || r.exe.to_ascii_lowercase().contains(&query))
            })
            .cloned()
            .collect();

        if self.filter == AppFilter::Ignored && ignored_rules.is_empty() && query.is_empty() {
            self.filter = AppFilter::All;
        }

        groups.retain(|g| {
            if !query.is_empty()
                && !g.exe_key.contains(&query)
                && !g.display_name.to_ascii_lowercase().contains(&query)
            {
                return false;
            }
            match self.filter {
                AppFilter::All => true,
                AppFilter::Contained => {
                    g.frozen_count > 0
                        || g.trimmed_count > 0
                        || g.throttled_count > 0
                        || g.gfx_nullified_count > 0
                }
                AppFilter::Audio => g.has_audio || g.audio_only_count > 0,
                AppFilter::MultiProc => g.processes.len() > 1,
                AppFilter::Ignored => false,
            }
        });

        match self.sort {
            AppSort::Memory => groups.sort_by(|a, b| {
                b.total_baseline_bytes
                    .cmp(&a.total_baseline_bytes)
                    .then_with(|| a.display_name.cmp(&b.display_name))
            }),
            AppSort::Saved => groups.sort_by(|a, b| {
                b.total_saved_bytes
                    .cmp(&a.total_saved_bytes)
                    .then_with(|| b.total_baseline_bytes.cmp(&a.total_baseline_bytes))
            }),
            AppSort::Name => groups.sort_by(|a, b| a.display_name.cmp(&b.display_name)),
        }

        let max_app_ram = groups
            .iter()
            .map(|g| g.total_baseline_bytes.max(g.total_commit_bytes))
            .max()
            .unwrap_or(1)
            .max(1);

        let show_ignored_section =
            matches!(self.filter, AppFilter::All | AppFilter::Ignored) && !ignored_rules.is_empty();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if groups.is_empty() && !show_ignored_section {
                    card_frame(BG_SURFACE, BORDER_SUBTLE)
                        .inner_margin(Margin::same(24))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("No matching desktop applications found.")
                                        .font(regular(FS_BODY))
                                        .color(TEXT_SECONDARY),
                                );
                            });
                        });
                    return;
                }

                for group in groups {
                    self.render_single_app_card(ui, &group, max_app_ram, snap);
                }

                if show_ignored_section {
                    if self.filter == AppFilter::All {
                        ui.add_space(6.0);
                        eyebrow(ui, &format!("IGNORED APPS ({})", ignored_rules.len()));
                    }
                    for rule in ignored_rules {
                        self.render_ignored_app_card(ui, &rule);
                    }
                }
            });
    }

    fn render_ignored_app_card(&mut self, ui: &mut Ui, rule: &AppRule) {
        let mut restore_clicked = false;
        let display = rule
            .exe
            .strip_suffix(".exe")
            .or_else(|| rule.exe.strip_suffix(".EXE"))
            .unwrap_or(&rule.exe);
        let note = "FocusGate won't slow, free RAM, or pause this app";

        card_frame(BG_SURFACE, ACCENT_ROSE.linear_multiply(0.32))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);

                let left_w = row_width(
                    ui,
                    &[
                        text_width(ui, display, semibold(FS_EMPH)),
                        text_width(ui, &rule.exe, regular(FS_SMALL)),
                        pill_width(ui, "IGNORED"),
                    ],
                );
                let right_w = button_width(ui, "Restore", semibold(FS_SMALL), CHIP_H);

                split_row(
                    ui,
                    &mut restore_clicked,
                    APP_ROW_H,
                    left_w,
                    right_w,
                    |ui, _| {
                        text(ui, display, semibold(FS_EMPH), TEXT_PRIMARY);
                        text(ui, &rule.exe, regular(FS_SMALL), TEXT_MUTED);
                        pill(ui, "IGNORED", ACCENT_ROSE, ACCENT_ROSE_BG);
                    },
                    |ui, clicked| {
                        *clicked = button(
                            ui,
                            "Restore",
                            semibold(FS_SMALL),
                            Tone::accent(ACCENT_EMERALD, ACCENT_EMERALD_BG),
                            CHIP_H,
                        )
                        .on_hover_text("Stop ignoring this app and let FocusGate manage it again")
                        .clicked();
                    },
                );

                text(ui, note, regular(FS_SMALL), TEXT_MUTED);
            });

        if restore_clicked {
            let mut next = rule.clone();
            next.exempt = false;
            self.governor.send(WorkerCommand::UpsertAppRule(next));
        }
    }

    fn render_single_app_card(
        &mut self,
        ui: &mut Ui,
        group: &AppGroupView,
        max_app_ram: u64,
        snap: &UiSnapshot,
    ) {
        let expanded = self.expanded_apps.contains(&group.exe_key);
        let rule = snap
            .config
            .find_rule(&group.exe_name)
            .cloned()
            .unwrap_or(AppRule {
                exe: group.exe_name.clone(),
                exempt: false,
                allow_freeze: true,
                allow_gfx_hook: false,
                freeze_delay_ms: None,
                heartbeat_pulse_ms: None,
            });

        let border_col = if group.is_focused {
            ACCENT_EMERALD.linear_multiply(0.45)
        } else if group.is_hovered && snap.config.unfreeze_on_hover {
            ACCENT_CYAN.linear_multiply(0.5)
        } else if group.has_audio {
            ACCENT_CYAN.linear_multiply(0.4)
        } else if group.frozen_count > 0 || group.gfx_nullified_count > 0 {
            ACCENT_VIOLET.linear_multiply(0.35)
        } else {
            BORDER_SUBTLE
        };

        let saved_pct = if group.total_baseline_bytes > 0 {
            (group.total_saved_bytes as f64 / group.total_baseline_bytes as f64) * 100.0
        } else {
            0.0
        };

        let fill = if expanded {
            BG_SURFACE_ELEVATED
        } else {
            BG_SURFACE
        };
        let mut toggle_expanded = false;
        let mut rule_update: Option<AppRule> = None;

        card_frame(fill, border_col)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);

                // Row 1: identity (left) + RAM readout & bar (right).
                let meta = format!(
                    "{} · {} proc{}",
                    group.exe_name,
                    group.processes.len(),
                    if group.processes.len() == 1 { "" } else { "s" }
                );
                let current = format_mem(group.total_current_bytes);
                let from = (group.total_saved_bytes > 1024 * 1024)
                    .then(|| format!("(from {})", format_mem(group.total_baseline_bytes)));
                let pct = (saved_pct >= 1.0).then(|| format!("-{saved_pct:.0}%"));

                let left_w = row_width(
                    ui,
                    &[
                        DISCLOSURE_W,
                        text_width(ui, &group.display_name, semibold(FS_EMPH)),
                        text_width(ui, &meta, regular(FS_SMALL)),
                    ],
                );
                let mut right = vec![RAM_BAR_W, text_width(ui, &current, regular(FS_EMPH))];
                if let Some(f) = &from {
                    right.push(text_width(ui, f, regular(FS_SMALL)));
                }
                if let Some(p) = &pct {
                    right.push(text_width(ui, p, semibold(FS_SMALL)));
                }
                let right_w = row_width(ui, &right);

                split_row(
                    ui,
                    &mut toggle_expanded,
                    APP_ROW_H,
                    left_w,
                    right_w,
                    |ui, toggle| {
                        if disclosure(ui, expanded).clicked() {
                            *toggle = true;
                        }
                        text(ui, &group.display_name, semibold(FS_EMPH), TEXT_PRIMARY);
                        text(ui, &meta, regular(FS_SMALL), TEXT_MUTED);
                    },
                    |ui, _| {
                        draw_app_ram_bar(
                            ui,
                            group.total_current_bytes,
                            group.total_baseline_bytes,
                            max_app_ram,
                        );
                        if let Some(f) = &from {
                            text(ui, f, regular(FS_SMALL), TEXT_MUTED);
                        }
                        text(ui, &current, regular(FS_EMPH), TEXT_PRIMARY);
                        if let Some(p) = &pct {
                            text(ui, p, semibold(FS_SMALL), ACCENT_EMERALD);
                        }
                    },
                );

                // Row 2: status badges (left, aligned under the name) + per-app toggles (right).
                let badges = app_badges(group, snap);
                let indent = DISCLOSURE_W + ui.spacing().item_spacing.x;
                let badge_widths: Vec<f32> = badges.iter().map(|b| b.width(ui)).collect();
                let left_w = indent + row_width(ui, &badge_widths);
                let right_w = row_width(
                    ui,
                    &[
                        toggle_chip_width(ui, "Pause"),
                        toggle_chip_width(ui, "GPU Saver"),
                        toggle_chip_width(ui, "Ignore"),
                    ],
                );

                split_row(
                    ui,
                    &mut rule_update,
                    CHIP_H,
                    left_w,
                    right_w,
                    |ui, _| {
                        ui.add_space(indent);
                        for badge in &badges {
                            badge.show(ui);
                        }
                    },
                    |ui, update| {
                        if toggle_chip(
                            ui,
                            "Ignore",
                            rule.exempt,
                            ACCENT_ROSE,
                            ACCENT_ROSE_BG,
                            "Never slow down, free RAM, or pause this app",
                        ) {
                            let mut next = rule.clone();
                            next.exempt = !next.exempt;
                            *update = Some(next);
                        }
                        if toggle_chip(
                            ui,
                            "GPU Saver",
                            rule.allow_gfx_hook,
                            ACCENT_VIOLET,
                            ACCENT_VIOLET_BG,
                            "Allow pausing hidden 3D/video rendering for this app",
                        ) {
                            let mut next = rule.clone();
                            next.allow_gfx_hook = !next.allow_gfx_hook;
                            *update = Some(next);
                        }
                        if toggle_chip(
                            ui,
                            "Pause",
                            rule.allow_freeze,
                            ACCENT_EMERALD,
                            ACCENT_EMERALD_BG,
                            "Allow pausing silent background parts of this app",
                        ) {
                            let mut next = rule.clone();
                            next.allow_freeze = !next.allow_freeze;
                            *update = Some(next);
                        }
                    },
                );

                if expanded {
                    ui.separator();
                    render_process_table(ui, group, snap.mode);
                }
            });

        if toggle_expanded {
            if expanded {
                self.expanded_apps.remove(&group.exe_key);
            } else {
                self.expanded_apps.insert(group.exe_key.clone());
            }
        }
        if let Some(next) = rule_update {
            self.governor.send(WorkerCommand::UpsertAppRule(next));
        }
    }

    fn render_settings_page(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Title row.
                let left_w = row_width(
                    ui,
                    &[
                        text_width(ui, "Settings", semibold(FS_PAGE_TITLE)),
                        pill_width(ui, "AUTO-SAVED"),
                    ],
                );
                let right_w = button_width(ui, "Reset Defaults", regular(FS_BODY), CONTROL_H);
                let mut reset = false;
                split_row(
                    ui,
                    &mut reset,
                    CONTROL_H,
                    left_w,
                    right_w,
                    |ui, _| {
                        text(ui, "Settings", semibold(FS_PAGE_TITLE), TEXT_PRIMARY);
                        pill(ui, "AUTO-SAVED", ACCENT_EMERALD, ACCENT_EMERALD_BG);
                    },
                    |ui, reset| {
                        *reset = button(
                            ui,
                            "Reset Defaults",
                            regular(FS_BODY),
                            Tone {
                                fg: TEXT_SECONDARY,
                                fill: BG_SURFACE_ELEVATED,
                                stroke: BORDER_SUBTLE,
                            },
                            CONTROL_H,
                        )
                        .on_hover_text("Restore recommended default timings, toggles, and app rules")
                        .clicked();
                    },
                );
                if reset {
                    self.draft_config = PolicyConfig::default();
                    self.apply_draft_live();
                    self.governor
                        .send(WorkerCommand::SaveConfig(self.config_path.clone()));
                }

                ui.add_space(4.0);
                self.render_presets(ui);
                ui.add_space(4.0);

                let mut changed = false;
                let mut start_with_win = self.start_with_windows;
                let mut startup_toggled = false;
                let gfx_dll_available = snap.gfx_dll_available;

                if ui.available_width() >= SETTINGS_TWO_COLUMN_MIN_W {
                    ui.scope(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        ui.columns(2, |cols| {
                            general_card(
                                &mut cols[0],
                                &mut self.draft_config,
                                gfx_dll_available,
                                &mut start_with_win,
                                &mut changed,
                                &mut startup_toggled,
                            );
                            changed |= timings_card(&mut cols[1], &mut self.draft_config);
                        });
                    });
                } else {
                    general_card(
                        ui,
                        &mut self.draft_config,
                        gfx_dll_available,
                        &mut start_with_win,
                        &mut changed,
                        &mut startup_toggled,
                    );
                    changed |= timings_card(ui, &mut self.draft_config);
                }

                if startup_toggled && set_start_with_windows_enabled(start_with_win).is_ok() {
                    self.start_with_windows = start_with_win;
                }

                ui.add_space(4.0);
                changed |= self.render_rules_card(ui);
                ui.add_space(4.0);
                changed |= self.render_advanced_card(ui, snap);

                if changed {
                    self.apply_draft_live();
                }
            });
    }

    fn render_presets(&mut self, ui: &mut Ui) {
        type Preset = (&'static str, &'static str, Color32, Color32, fn(&mut PolicyConfig));
        let presets: [Preset; 3] = [
            (
                "Balanced (Recommended)",
                "Fast RAM savings, wake on hover, safe for multitasking",
                ACCENT_EMERALD,
                ACCENT_EMERALD_BG,
                |c| {
                    c.throttle_delay_ms = 2_000;
                    c.trim_delay_ms = 8_000;
                    c.freeze_delay_ms = 20_000;
                    c.bg_tab_freeze_delay_ms = 5_000;
                    c.unfreeze_on_hover = true;
                    c.manage_background_browser_tabs = true;
                    c.respect_visible_windows = false;
                },
            ),
            (
                "Aggressive (Max RAM)",
                "Reclaim memory almost immediately when you switch away",
                ACCENT_VIOLET,
                ACCENT_VIOLET_BG,
                |c| {
                    c.throttle_delay_ms = 1_000;
                    c.trim_delay_ms = 4_000;
                    c.freeze_delay_ms = 10_000;
                    c.bg_tab_freeze_delay_ms = 3_000;
                    c.unfreeze_on_hover = true;
                    c.manage_background_browser_tabs = true;
                    c.respect_visible_windows = false;
                },
            ),
            (
                "Gentle (Multi-Monitor)",
                "Longer grace period and keeps visible side-by-side windows awake",
                ACCENT_CYAN,
                ACCENT_CYAN_BG,
                |c| {
                    c.throttle_delay_ms = 5_000;
                    c.trim_delay_ms = 15_000;
                    c.freeze_delay_ms = 45_000;
                    c.bg_tab_freeze_delay_ms = 15_000;
                    c.unfreeze_on_hover = true;
                    c.manage_background_browser_tabs = true;
                    c.respect_visible_windows = true;
                },
            ),
        ];

        let mut chosen: Option<fn(&mut PolicyConfig)> = None;
        settings_card(ui, |ui| {
            eyebrow(ui, "QUICK PRESETS");
            ui.scope(|ui| {
                ui.spacing_mut().interact_size.y = HEADER_CTRL_H;
                ui.horizontal_wrapped(|ui| {
                    for (name, tip, fg, bg, apply_fn) in presets {
                        if button(
                            ui,
                            name,
                            semibold(FS_BODY),
                            Tone::accent(fg, bg),
                            HEADER_CTRL_H,
                        )
                        .on_hover_text(tip)
                        .clicked()
                        {
                            chosen = Some(apply_fn);
                        }
                    }
                });
            });
        });
        if let Some(apply_fn) = chosen {
            apply_fn(&mut self.draft_config);
            self.apply_draft_live();
        }
    }

    fn render_rules_card(&mut self, ui: &mut Ui) -> bool {
        let mut changed = false;
        settings_card(ui, |ui| {
            let right_w = row_width(
                ui,
                &[
                    RULE_INPUT_W,
                    button_width(ui, "+ Add App", regular(FS_BODY), CHIP_H + 4.0),
                ],
            );
            let mut add_requested = false;
            split_row(
                ui,
                &mut self.new_rule_exe,
                CHIP_H + 4.0,
                eyebrow_width(ui, "APP RULES"),
                right_w,
                |ui, _| {
                    eyebrow(ui, "APP RULES");
                },
                |ui, new_exe| {
                    add_requested |= button(
                        ui,
                        "+ Add App",
                        regular(FS_BODY),
                        Tone::RAISED,
                        CHIP_H + 4.0,
                    )
                    .clicked();
                    let field = input_field(
                        ui,
                        new_exe,
                        "e.g. game.exe",
                        RULE_INPUT_W,
                        CHIP_H + 4.0,
                        false,
                    );
                    add_requested |=
                        field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                },
            );

            if add_requested {
                let exe = self.new_rule_exe.trim().to_string();
                if !exe.is_empty()
                    && !self
                        .draft_config
                        .app_rules
                        .iter()
                        .any(|r| r.exe.eq_ignore_ascii_case(&exe))
                {
                    self.draft_config.app_rules.push(AppRule {
                        exe,
                        exempt: false,
                        allow_freeze: true,
                        allow_gfx_hook: false,
                        freeze_delay_ms: None,
                        heartbeat_pulse_ms: None,
                    });
                    self.new_rule_exe.clear();
                    changed = true;
                }
            }

            let mut remove_idx: Option<usize> = None;
            egui::ScrollArea::horizontal()
                .id_salt("rules_scroll")
                .show(ui, |ui| {
                    egui::Grid::new("rules_table")
                        .num_columns(6)
                        .spacing(Vec2::new(24.0, 0.0))
                        .min_row_height(32.0)
                        .striped(true)
                        .show(ui, |ui| {
                            for h in ["APP", "IGNORE", "ALLOW PAUSE", "GPU SAVER", "KEEP ALIVE", ""]
                            {
                                eyebrow(ui, h);
                            }
                            ui.end_row();

                            for (idx, rule) in self.draft_config.app_rules.iter_mut().enumerate() {
                                text(ui, &rule.exe, mono(FS_SMALL), TEXT_PRIMARY);
                                changed |= ui.checkbox(&mut rule.exempt, "").changed();
                                changed |= ui.checkbox(&mut rule.allow_freeze, "").changed();
                                changed |= ui.checkbox(&mut rule.allow_gfx_hook, "").changed();
                                let mut keep_alive = rule.heartbeat_pulse_ms.is_some();
                                if ui
                                    .checkbox(&mut keep_alive, "")
                                    .on_hover_text(
                                        "Send a tiny low-RAM pulse every ~28s so chat/music apps (Discord, Slack, Spotify) never disconnect while paused",
                                    )
                                    .changed()
                                {
                                    rule.heartbeat_pulse_ms = keep_alive.then_some(28_000);
                                    changed = true;
                                }
                                if button(
                                    ui,
                                    "Remove",
                                    regular(FS_SMALL),
                                    Tone {
                                        fg: ACCENT_ROSE,
                                        fill: Color32::TRANSPARENT,
                                        stroke: ACCENT_ROSE.linear_multiply(0.35),
                                    },
                                    CHIP_H,
                                )
                                .clicked()
                                {
                                    remove_idx = Some(idx);
                                }
                                ui.end_row();
                            }
                        });
                });
            if let Some(i) = remove_idx {
                self.draft_config.app_rules.remove(i);
                changed = true;
            }
        });
        changed
    }

    fn render_advanced_card(&mut self, ui: &mut Ui, snap: &UiSnapshot) -> bool {
        let mut changed = false;
        settings_card(ui, |ui| {
            egui::CollapsingHeader::new(
                RichText::new("Advanced: Local Control API & Config Path")
                    .font(regular(FS_BODY))
                    .color(TEXT_SECONDARY),
            )
            .show(ui, |ui| {
                changed |= ui
                    .checkbox(
                        &mut self.draft_config.api_enabled,
                        "Enable local HTTP+JSON API (127.0.0.1, restart to rebind)",
                    )
                    .changed();
                ui.horizontal(|ui| {
                    text(ui, "Port", regular(FS_BODY), TEXT_SECONDARY);
                    let mut port_val = self.draft_config.api_port as u32;
                    if ui
                        .add(egui::DragValue::new(&mut port_val).range(1024..=65535))
                        .changed()
                    {
                        self.draft_config.api_port = port_val as u16;
                        changed = true;
                    }
                    if let Some(p) = snap.api_bound_port {
                        pill(
                            ui,
                            &format!("LIVE http://127.0.0.1:{p}"),
                            ACCENT_CYAN,
                            ACCENT_CYAN_BG,
                        );
                    }
                });
                ui.label(
                    RichText::new(format!("Config file: {}", self.config_path.display()))
                        .font(mono(FS_SMALL))
                        .color(TEXT_MUTED),
                );
            });
        });
        changed
    }
}

impl eframe::App for FocusGateApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.dark_titlebar_applied {
            apply_windows_dark_titlebar();
            self.dark_titlebar_applied = true;
        }

        let snap = self.governor.snapshot();
        self.render_header(ctx, &snap);

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(16, 14)),
            )
            .show(ctx, |ui| match self.active_tab {
                PageTab::Monitor => self.render_monitor_page(ui, &snap),
                PageTab::Settings => self.render_settings_page(ui, &snap),
            });

        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

fn attached_hook_count(snap: &UiSnapshot) -> usize {
    snap.summary
        .processes
        .iter()
        .filter(|p| p.hook.is_some_and(|h| h.attached))
        .count()
}

fn card_frame(fill: Color32, stroke: Color32) -> Frame {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(CornerRadius::same(12))
}

fn settings_card(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    card_frame(BG_SURFACE, BORDER_SUBTLE)
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn metric_card(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    card_frame(BG_SURFACE, BORDER_SUBTLE)
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(HERO_CARD_MIN_H);
            ui.spacing_mut().item_spacing = Vec2::new(12.0, 8.0);
            add_contents(ui);
        });
}

/// Card title with an optional status badge pinned to the right edge.
fn card_header(ui: &mut Ui, title: &str, badge: Option<(&str, Color32, Color32)>) {
    let badge_w = badge.map_or(0.0, |(t, _, _)| pill_width(ui, t));
    split_row(
        ui,
        &mut (),
        PILL_H,
        eyebrow_width(ui, title),
        badge_w,
        |ui, _| {
            eyebrow(ui, title);
        },
        |ui, _| {
            if let Some((t, fg, bg)) = badge {
                pill(ui, t, fg, bg);
            }
        },
    );
}

fn render_hero_metrics(ui: &mut Ui, snap: &UiSnapshot) {
    let s = &snap.summary;
    let saved_pct = if s.total_baseline_bytes > 0 {
        (s.total_saved_bytes as f64 / s.total_baseline_bytes as f64) * 100.0
    } else {
        0.0
    };
    let attached_hooks = attached_hook_count(snap);

    let card_ram = |ui: &mut Ui| {
        metric_card(ui, |ui| {
            let pct = format!("-{saved_pct:.1}%");
            card_header(
                ui,
                "RAM FREED",
                Some((&pct, ACCENT_EMERALD, ACCENT_EMERALD_BG)),
            );
            text(
                ui,
                &format_mem(s.total_saved_bytes),
                regular(FS_HERO),
                ACCENT_EMERALD,
            );
            draw_sparkline(ui, &snap.history, ACCENT_EMERALD);
        });
    };

    let card_memory = |ui: &mut Ui| {
        metric_card(ui, |ui| {
            card_header(ui, "MEMORY USED", None);
            baseline_pair(
                ui,
                (&format_mem(s.total_current_bytes), FS_HERO, TEXT_PRIMARY),
                (
                    &format!("/ {}", format_mem(s.total_baseline_bytes)),
                    FS_BODY,
                    TEXT_MUTED,
                ),
            );
            draw_state_distribution_bar(ui, s);
            ui.label(
                RichText::new(format!(
                    "{} processes · {} reserved",
                    s.total_managed,
                    format_mem(s.total_commit_bytes)
                ))
                .font(regular(FS_SMALL))
                .color(TEXT_SECONDARY),
            );
        });
    };

    let card_states = |ui: &mut Ui| {
        metric_card(ui, |ui| {
            card_header(ui, "APP STATES", None);
            ui.columns(2, |c| {
                state_counter(&mut c[0], ACCENT_VIOLET, "Paused", s.frozen_count);
                state_counter(
                    &mut c[1],
                    ACCENT_AMBER,
                    "Slimmed",
                    s.trimmed_count + s.throttled_count,
                );
            });
            ui.columns(2, |c| {
                state_counter(&mut c[0], ACCENT_CYAN, "Audio", s.audio_only_count);
                state_counter(&mut c[1], ACCENT_EMERALD, "Active", s.active_count);
            });
        });
    };

    let card_gfx = |ui: &mut Ui| {
        metric_card(ui, |ui| {
            let badge = if s.total_presents_blocked > 0 {
                ("GPU SAVER", ACCENT_VIOLET, ACCENT_VIOLET_BG)
            } else if s.cpu_capped_count > 0 {
                ("CPU SAVER", ACCENT_AMBER, ACCENT_AMBER_BG)
            } else if attached_hooks > 0 {
                ("GPU READY", ACCENT_VIOLET, ACCENT_VIOLET_BG)
            } else if snap.config.enable_gfx_hook && snap.gfx_dll_available {
                ("READY", ACCENT_VIOLET, ACCENT_VIOLET_BG)
            } else {
                ("OFF", TEXT_MUTED, BG_INPUT)
            };
            card_header(ui, "BACKGROUND GPU & CPU", Some(badge));

            let (value, color, caption) = if s.total_presents_blocked > 0 {
                (
                    format_count(s.total_presents_blocked),
                    ACCENT_VIOLET,
                    "frames paused",
                )
            } else if s.cpu_capped_count > 0 {
                (
                    s.cpu_capped_count.to_string(),
                    ACCENT_AMBER,
                    "background limits active",
                )
            } else if attached_hooks > 0 {
                (
                    attached_hooks.to_string(),
                    ACCENT_VIOLET,
                    "GPU idle (0 frames)",
                )
            } else {
                ("0".to_string(), TEXT_MUTED, "limited right now")
            };
            baseline_pair(
                ui,
                (&value, FS_HERO, color),
                (caption, FS_BODY, TEXT_SECONDARY),
            );

            let sub = if s.total_vram_trims > 0 {
                format!(
                    "{} GPU hooks · {} VRAM trims · {} OS-limited",
                    attached_hooks, s.total_vram_trims, s.cig_blocked_count
                )
            } else {
                format!(
                    "{} GPU hooks · {} OS-limited",
                    attached_hooks, s.cig_blocked_count
                )
            };
            ui.label(RichText::new(sub).font(regular(FS_SMALL)).color(TEXT_MUTED))
                .on_hover_text(
                    "Browsers and Electron apps (Chrome, Discord, Spotify) use Windows sandboxing that blocks graphics hooks — FocusGate automatically caps their background CPU and trims RAM at the OS level instead, while pausing 3D frames & VRAM directly on compatible apps.",
                );
        });
    };

    // Four-up strip on wide windows; a 2×2 grid when cards would get too narrow
    // for their title + badge (narrow windows or 125–150% scaling).
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(12.0, 12.0);
        if ui.available_width() >= HERO_FOUR_COLUMN_MIN_W {
            ui.columns(4, |cols| {
                card_ram(&mut cols[0]);
                card_memory(&mut cols[1]);
                card_states(&mut cols[2]);
                card_gfx(&mut cols[3]);
            });
        } else {
            ui.columns(2, |cols| {
                card_ram(&mut cols[0]);
                card_memory(&mut cols[1]);
            });
            ui.columns(2, |cols| {
                card_states(&mut cols[0]);
                card_gfx(&mut cols[1]);
            });
        }
    });
}

fn app_badges(group: &AppGroupView, snap: &UiSnapshot) -> Vec<Badge> {
    let mut badges = Vec::new();
    if group.is_focused {
        badges.push(Badge::pill("ACTIVE", ACCENT_EMERALD, ACCENT_EMERALD_BG));
    } else if group.is_hovered && snap.config.unfreeze_on_hover {
        badges.push(Badge::pill("HOVER", ACCENT_CYAN, ACCENT_CYAN_BG));
    }
    if group.has_work {
        badges.push(Badge::Pill {
            text: "BUSY".into(),
            fg: ACCENT_EMERALD,
            bg: ACCENT_EMERALD_BG,
            tip: Some("Active download, build, or background job — left untouched by FocusGate"),
        });
    }
    if group.has_audio || group.audio_only_count > 0 {
        badges.push(Badge::pill("PLAYING AUDIO", ACCENT_CYAN, ACCENT_CYAN_BG));
        badges.push(Badge::AudioLevel(group.max_audio_peak));
    }
    if group.hook_attached_count > 0 {
        let gpu_tag = if group.presents_blocked > 0 {
            format!("GPU PAUSED ({})", format_count(group.presents_blocked))
        } else {
            "GPU READY".into()
        };
        badges.push(Badge::pill(gpu_tag, ACCENT_VIOLET, ACCENT_VIOLET_BG));
    } else if group.cpu_capped_count > 0 {
        badges.push(Badge::pill("CPU LIMITED", ACCENT_AMBER, ACCENT_AMBER_BG));
    }
    if group.frozen_count > 0 {
        let txt = if group.processes.len() > 1 {
            format!("{} PAUSED", group.frozen_count)
        } else {
            "PAUSED".into()
        };
        badges.push(Badge::pill(txt, ACCENT_VIOLET, ACCENT_VIOLET_BG));
    }
    if group.trimmed_count > 0 {
        let txt = if group.processes.len() > 1 {
            format!("{} SLIMMED", group.trimmed_count)
        } else {
            "SLIMMED".into()
        };
        badges.push(Badge::pill(txt, ACCENT_AMBER, ACCENT_AMBER_BG));
    } else if group.throttled_count > 0 {
        badges.push(Badge::pill("SLOWED", ACCENT_AMBER, ACCENT_AMBER_BG));
    }
    if group.has_clipboard {
        badges.push(Badge::pill("CLIPBOARD", TEXT_SECONDARY, BG_INPUT));
    }
    badges
}

/// Expanded per-process table, horizontally scrollable on narrow windows.
fn render_process_table(ui: &mut Ui, group: &AppGroupView, mode: EnforceMode) {
    egui::ScrollArea::horizontal()
        .id_salt(format!("proc_scroll_{}", group.exe_key))
        .show(ui, |ui| {
            egui::Grid::new(format!("proc_grid_{}", group.exe_key))
                .num_columns(7)
                .spacing(Vec2::new(18.0, 0.0))
                .min_row_height(28.0)
                .striped(true)
                .show(ui, |ui| {
                    for hdr in ["PID", "TYPE", "STATUS", "GPU", "BEFORE", "NOW", "NOTES"] {
                        eyebrow(ui, hdr);
                    }
                    ui.end_row();

                    for p in &group.processes {
                        let shown_state = if mode == EnforceMode::Observe {
                            p.desired_state
                        } else {
                            p.state
                        };
                        let (st_fg, st_bg) = state_colors(shown_state);

                        text(ui, &p.pid.to_string(), mono(FS_SMALL), TEXT_SECONDARY);
                        text(ui, friendly_role_label(p.role), regular(FS_SMALL), TEXT_PRIMARY);
                        pill(ui, friendly_state_label(shown_state), st_fg, st_bg);
                        match p.gfx_mode {
                            GfxGateMode::Passthrough => {
                                text(ui, "-", mono(FS_SMALL), TEXT_MUTED);
                            }
                            GfxGateMode::NullifyOccluded | GfxGateMode::NullifyPaced => {
                                pill(ui, "PAUSED", ACCENT_VIOLET, ACCENT_VIOLET_BG);
                            }
                        }
                        text(ui, &format_mem(p.baseline_ws_bytes), mono(FS_SMALL), TEXT_MUTED);
                        let now_col = if p.saved_bytes() > 2 * 1024 * 1024 {
                            ACCENT_EMERALD
                        } else {
                            TEXT_PRIMARY
                        };
                        text(ui, &format_mem(p.working_set_bytes), mono(FS_SMALL), now_col);

                        let mut detail = Vec::new();
                        if p.audio_active {
                            detail.push(format!("audio {:.0}%", p.audio_peak * 100.0));
                        }
                        if p.is_clipboard_owner {
                            detail.push("clipboard".into());
                        }
                        if let Some(h) = p.hook {
                            if h.attached {
                                detail.push(format!(
                                    "gpu hook: {} paused / {} vram",
                                    h.presents_blocked, h.vram_trims
                                ));
                            }
                            if h.cpu_capped {
                                detail.push("cpu limited".into());
                            }
                            if h.cig_blocked {
                                detail.push("sandboxed (OS limit)".into());
                            }
                        }
                        text(ui, &detail.join(" · "), regular(FS_SMALL), TEXT_SECONDARY);
                        ui.end_row();
                    }
                });
        });
}

fn general_card(
    ui: &mut Ui,
    cfg: &mut PolicyConfig,
    gfx_dll_available: bool,
    start_win: &mut bool,
    changed: &mut bool,
    startup_changed: &mut bool,
) {
    settings_card(ui, |ui| {
        eyebrow(ui, "GENERAL");
        ui.spacing_mut().item_spacing.y = 4.0;
        *startup_changed |= ui
            .checkbox(start_win, "Start FocusGate automatically with Windows")
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.unfreeze_on_hover,
                "Wake apps immediately when your mouse hovers over them",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.manage_background_browser_tabs,
                "Free RAM from idle Chrome / Edge / Brave tabs while browsing",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.respect_visible_windows,
                "Keep visible side-by-side windows awake",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.enable_gfx_hook,
                "Enable GPU Saver (pause hidden 3D/video rendering & free VRAM)",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.gfx_hook_allowlist_only,
                "Only use GPU Saver on apps listed below",
            )
            .changed();

        ui.add_space(6.0);
        ui.label(
            RichText::new(if gfx_dll_available {
                "GPU Saver helper ready — detaches cleanly whenever turned off."
            } else {
                "focusgate_gfx_hook.dll not found next to focusgate-ui.exe."
            })
            .font(regular(FS_SMALL))
            .color(if gfx_dll_available {
                ACCENT_EMERALD
            } else {
                ACCENT_AMBER
            }),
        );
    });
}

/// Timing sliders as an aligned label | slider form; stacks label above slider
/// when the card is too narrow for both on one line.
fn timings_card(ui: &mut Ui, cfg: &mut PolicyConfig) -> bool {
    let mut changed = false;
    settings_card(ui, |ui| {
        eyebrow(ui, "TIMINGS");
        let rows: [(&str, &mut u64, std::ops::RangeInclusive<u64>); 6] = [
            (
                "Wait before slowing down",
                &mut cfg.throttle_delay_ms,
                500..=30_000,
            ),
            (
                "Wait before freeing RAM",
                &mut cfg.trim_delay_ms,
                1_000..=60_000,
            ),
            (
                "Wait before pausing",
                &mut cfg.freeze_delay_ms,
                2_000..=120_000,
            ),
            (
                "Wait before pausing idle tabs",
                &mut cfg.bg_tab_freeze_delay_ms,
                1_000..=60_000,
            ),
            (
                "Audio grace period",
                &mut cfg.audio_holdoff_ms,
                500..=15_000,
            ),
            (
                "Periodic RAM cleanup",
                &mut cfg.retrim_interval_ms,
                5_000..=120_000,
            ),
        ];

        let label_col = rows
            .iter()
            .map(|(label, _, _)| text_width(ui, label, regular(FS_BODY)))
            .fold(0.0, f32::max);
        let col_gap = 16.0;
        let spacing = ui.spacing().item_spacing.x;
        let avail = ui.available_width();
        let inline_rail = (avail - label_col - col_gap - SLIDER_VALUE_W - spacing).min(240.0);

        if inline_rail >= 96.0 {
            egui::Grid::new("timings_grid")
                .num_columns(2)
                .spacing(Vec2::new(col_gap, 2.0))
                .min_row_height(30.0)
                .show(ui, |ui| {
                    for (label, ms, range) in rows {
                        text(ui, label, regular(FS_BODY), TEXT_SECONDARY);
                        changed |= ms_slider(ui, ms, range, inline_rail);
                        ui.end_row();
                    }
                });
        } else {
            let rail = (avail - SLIDER_VALUE_W - spacing).max(60.0);
            ui.spacing_mut().item_spacing.y = 4.0;
            for (label, ms, range) in rows {
                text(ui, label, regular(FS_BODY), TEXT_SECONDARY);
                changed |= ms_slider(ui, ms, range, rail);
            }
        }
    });
    changed
}

fn ms_slider(ui: &mut Ui, ms: &mut u64, range: std::ops::RangeInclusive<u64>, rail: f32) -> bool {
    let mut secs = *ms as f64 / 1000.0;
    let min_s = *range.start() as f64 / 1000.0;
    let max_s = *range.end() as f64 / 1000.0;
    let changed = ui
        .scope(|ui| {
            ui.spacing_mut().slider_width = rail;
            ui.add(
                egui::Slider::new(&mut secs, min_s..=max_s)
                    .suffix(" s")
                    .fixed_decimals(1),
            )
            .changed()
        })
        .inner;
    if changed {
        *ms = (secs * 1000.0).round() as u64;
    }
    changed
}

fn state_counter(ui: &mut Ui, dot: Color32, label: &str, count: usize) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 3.5, dot);
        baseline_pair(
            ui,
            (&count.to_string(), FS_STAT, TEXT_PRIMARY),
            (label, FS_BODY, TEXT_SECONDARY),
        );
    });
}

fn brand_width(ui: &Ui, status: &str) -> f32 {
    let title = text_width(ui, "FocusGate", semibold(FS_TITLE));
    let status_w = STATUS_DOT_W + eyebrow_width(ui, status);
    BRAND_MARK + 10.0 + title.max(status_w)
}

/// Logo mark with the product name stacked over the live mode status.
fn brand(ui: &mut Ui, status_col: Color32, status: &str) {
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(brand_width(ui, status), HEADER_ROW_H),
        Sense::hover(),
    );
    let painter = ui.painter();
    draw_brand_mark(
        painter,
        Pos2::new(rect.left() + BRAND_MARK * 0.5, rect.center().y),
        BRAND_MARK,
    );

    let x = rect.left() + BRAND_MARK + 10.0;
    let title = galley(ui, "FocusGate", semibold(FS_TITLE), TEXT_PRIMARY);
    let status_g = eyebrow_galley(ui, status);
    // Segoe's line boxes carry generous internal leading; overlap them slightly
    // so the two lines read as one tight, optically centred block.
    // The block is centred on its ink (title cap top to status baseline), and
    // both galley tops are snapped so the pair keeps one pixel-exact spacing.
    let overlap = 3.0;
    let ppp = ui.ctx().pixels_per_point();
    let snap = |v: f32| (v * ppp).round() / ppp;
    let (title_cap, _) = cap_band(ui, &semibold(FS_TITLE));
    let (status_cap, status_base) = cap_band(ui, &semibold(FS_CAPTION));
    let pitch = snap(title.size().y - overlap);
    let top = snap(rect.center().y - (title_cap + pitch + status_base) * 0.5);
    let status_top = top + pitch;
    painter.galley(Pos2::new(x, top), title, TEXT_PRIMARY);
    painter.circle_filled(
        Pos2::new(x + 3.0, status_top + (status_cap + status_base) * 0.5),
        3.0,
        status_col,
    );
    painter.galley(Pos2::new(x + STATUS_DOT_W, status_top), status_g, TEXT_MUTED);
}

fn draw_brand_mark(painter: &Painter, c: Pos2, size: f32) {
    let r = size * 0.45;
    painter.circle_filled(c, r, BG_INPUT);
    painter.circle_stroke(c, r, Stroke::new(2.0, ACCENT_EMERALD));
    painter.circle_stroke(c, r * 0.62, Stroke::new(1.5, ACCENT_VIOLET));
    painter.circle_filled(c, r * 0.24, ACCENT_CYAN);
}

fn draw_sparkline(ui: &mut Ui, history: &[HistoryPoint], color: Color32) {
    let desired = Vec2::new(ui.available_width().max(60.0), 30.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();

    painter.rect_filled(rect, CornerRadius::same(6), BG_INPUT);
    if history.len() < 2 {
        return;
    }

    let max_val = history
        .iter()
        .map(|h| h.saved_mb)
        .fold(10.0f32, f32::max);

    let inner = rect.shrink(4.0);
    let n = history.len();
    let line_pts: Vec<Pos2> = history
        .iter()
        .enumerate()
        .map(|(i, pt)| {
            let t = i as f32 / (n - 1) as f32;
            let norm = (pt.saved_mb / max_val).clamp(0.0, 1.0);
            Pos2::new(
                inner.left() + t * inner.width(),
                inner.bottom() - norm * inner.height(),
            )
        })
        .collect();

    // One seamless gradient mesh (no per-segment overlap seams).
    let top_col = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 64);
    let mut mesh = Mesh::default();
    for p in &line_pts {
        mesh.colored_vertex(*p, top_col);
        mesh.colored_vertex(Pos2::new(p.x, inner.bottom()), Color32::TRANSPARENT);
    }
    for i in 0..(n as u32 - 1) {
        let a = 2 * i;
        mesh.add_triangle(a, a + 1, a + 2);
        mesh.add_triangle(a + 1, a + 3, a + 2);
    }
    painter.add(Shape::mesh(mesh));
    painter.add(Shape::line(line_pts, Stroke::new(1.6, color)));
}

fn draw_state_distribution_bar(ui: &mut Ui, s: &focusgate_core::engine::TickSummary) {
    let desired = Vec2::new(ui.available_width().max(60.0), 8.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(4), BG_INPUT);

    let total = s.total_managed.max(1) as f32;
    let segments = [
        (s.frozen_count as f32 / total, ACCENT_VIOLET),
        (
            (s.trimmed_count + s.throttled_count) as f32 / total,
            ACCENT_AMBER,
        ),
        (s.audio_only_count as f32 / total, ACCENT_CYAN),
        (s.active_count as f32 / total, ACCENT_EMERALD),
    ];
    let visible = segments.iter().filter(|(f, _)| *f > 0.0).count();
    let gap = 2.0;
    let usable = rect.width() - gap * visible.saturating_sub(1) as f32;

    let mut x = rect.left();
    for (frac, col) in segments {
        let w = usable * frac;
        if w >= 1.5 {
            let seg = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(w, rect.height()));
            painter.rect_filled(seg, CornerRadius::same(4), col);
            x += w + gap;
        }
    }
}

fn draw_app_ram_bar(ui: &mut Ui, current: u64, baseline: u64, max_app_ram: u64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(RAM_BAR_W, 6.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(3), BG_INPUT);

    let base_frac = (baseline as f32 / max_app_ram as f32).clamp(0.03, 1.0);
    let cur_frac = (current as f32 / max_app_ram as f32).clamp(0.0, base_frac);

    let base_rect = Rect::from_min_size(rect.min, Vec2::new(RAM_BAR_W * base_frac, rect.height()));
    p.rect_filled(
        base_rect,
        CornerRadius::same(3),
        Color32::from_rgba_unmultiplied(16, 185, 129, 45),
    );

    let cur_rect = Rect::from_min_size(rect.min, Vec2::new(RAM_BAR_W * cur_frac, rect.height()));
    let fill_col = if baseline > current + 8 * 1024 * 1024 {
        ACCENT_EMERALD
    } else {
        Color32::from_rgb(99, 124, 165)
    };
    p.rect_filled(cur_rect, CornerRadius::same(3), fill_col);
}

fn draw_audio_vu_bar(ui: &mut Ui, peak: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(VU_W, 6.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(3), BG_INPUT);
    let w = rect.width() * peak.clamp(0.08, 1.0);
    let fill = Rect::from_min_size(rect.min, Vec2::new(w, rect.height()));
    p.rect_filled(fill, CornerRadius::same(3), ACCENT_CYAN);
}

fn friendly_role_label(role: ProcessRole) -> &'static str {
    match role {
        ProcessRole::BrowserMain => "Main",
        ProcessRole::RendererActive => "Tab",
        ProcessRole::RendererBackground => "Idle Tab",
        ProcessRole::Extension => "Extension",
        ProcessRole::GpuProcess => "GPU",
        ProcessRole::AudioService => "Audio",
        ProcessRole::NetworkService => "Network",
        ProcessRole::Utility => "Helper",
        ProcessRole::NativeApp => "App",
    }
}

fn friendly_state_label(state: ContainmentState) -> &'static str {
    match state {
        ContainmentState::Active => "ACTIVE",
        ContainmentState::AudioOnly => "AUDIO",
        ContainmentState::Throttled => "SLOWED",
        ContainmentState::Trimmed => "SLIMMED",
        ContainmentState::Frozen => "PAUSED",
    }
}

fn state_colors(state: ContainmentState) -> (Color32, Color32) {
    match state {
        ContainmentState::Active => (ACCENT_EMERALD, ACCENT_EMERALD_BG),
        ContainmentState::AudioOnly => (ACCENT_CYAN, ACCENT_CYAN_BG),
        ContainmentState::Throttled | ContainmentState::Trimmed => (ACCENT_AMBER, ACCENT_AMBER_BG),
        ContainmentState::Frozen => (ACCENT_VIOLET, ACCENT_VIOLET_BG),
    }
}

fn format_mem(bytes: u64) -> String {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    if mb >= 1024.0 {
        format!("{:.2} GB", mb / 1024.0)
    } else {
        format!("{:.1} MB", mb)
    }
}

fn format_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn install_crash_guard() {
    std::panic::set_hook(Box::new(|info| {
        let _ = recover_from_ledger();
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join("focusgate");
        let _ = std::fs::create_dir_all(&dir);
        let msg = format!(
            "FocusGate panic: {info}\nBacktrace:\n{}\n",
            std::backtrace::Backtrace::force_capture()
        );
        let _ = std::fs::write(dir.join("crash.log"), msg);
    }));
}

fn main() -> eframe::Result<()> {
    install_crash_guard();
    let (initial_cfg, config_path) = load_persistent_config(None);

    // winit 0.30 opts the process into Per-Monitor-V2 DPI awareness before the
    // window exists, and egui re-rasterises glyphs at the monitor's exact scale
    // factor (pixel-snapped), so text stays sharp at 100/125/150% and when the
    // window moves between monitors. Sizes below are logical points.
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FocusGate")
            .with_inner_size([1220.0, 800.0])
            .with_min_inner_size([720.0, 520.0])
            .with_icon(build_app_icon()),
        centered: true,
        ..Default::default()
    };

    eframe::run_native(
        "FocusGate",
        options,
        Box::new(move |cc| Ok(Box::new(FocusGateApp::new(cc, initial_cfg, config_path)))),
    )
}
