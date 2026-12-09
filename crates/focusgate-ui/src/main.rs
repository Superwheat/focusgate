#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod preview;
mod session;
mod theme;
mod widgets;
mod worker;

use eframe::egui::{
    self, Color32, CornerRadius, Frame, Margin, Mesh, Painter, PopupCloseBehavior, Pos2, RichText,
    Sense, Shape, Stroke, Ui, Vec2,
};
use focusgate_core::control::{recover_from_ledger, run_crash_watchdog, spawn_crash_watchdog};
use focusgate_core::{
    is_start_with_windows_enabled, load_persistent_config, set_start_with_windows_enabled,
};
use focusgate_shared::{AppRule, ContainmentState, EnforceMode, PolicyConfig, ProcessRole};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;
use theme::*;
use widgets::*;
use worker::{group_processes_by_app, AppGroupView, GovernorHandle, UiSnapshot, WorkerCommand};

/// Below this content width the three resource cards stack.
const CARDS_IN_A_ROW_MIN_W: f32 = 520.0;
/// Below this content width the General/Timings settings cards stack.
const SETTINGS_TWO_COLUMN_MIN_W: f32 = 780.0;
/// Height of the window's own top bar and of the controls in it.
const TITLE_BAR_H: f32 = 44.0;
const TITLE_CTRL_H: f32 = 30.0;
const TITLE_PAD: f32 = 14.0;
const TITLE_MARK: f32 = 20.0;
const TITLE_GAP: f32 = 14.0;
/// "Wake all" stands a little apart from the settings button.
const WAKE_GAP: f32 = 16.0;
const CAPTION_W: f32 = 44.0;
/// Width of the invisible band along each window edge that resizes the window.
const RESIZE_EDGE: f32 = 5.0;
const SEARCH_W: f32 = 220.0;
const RULE_INPUT_W: f32 = 160.0;
const APP_ROW_H: f32 = 26.0;
/// Column widths of the app list; the header and every row use the same ones.
const COL_STATE: f32 = 92.0;
const COL_RAM: f32 = 80.0;
const COL_RAM_SAVED: f32 = 84.0;
const COL_SHARE: f32 = 54.0;
const COL_SHARE_SAVED: f32 = 60.0;
/// The columns from left to right: title and width.
const COLUMNS: [(&str, f32); 7] = [
    ("STATE", COL_STATE),
    ("RAM", COL_RAM),
    ("SAVED", COL_RAM_SAVED),
    ("CPU", COL_SHARE),
    ("SAVED", COL_SHARE_SAVED),
    ("GPU", COL_SHARE),
    ("SAVED", COL_SHARE_SAVED),
];
/// Horizontal padding inside an app row, repeated by the list header so columns line up.
const ROW_PAD_X: i8 = 14;
/// Room reserved for a slider's value box ("120.0 s").
const SLIDER_VALUE_W: f32 = 64.0;
const MODES: [EnforceMode; 3] = [EnforceMode::Observe, EnforceMode::Throttle, EnforceMode::Full];
const MB: u64 = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PageTab {
    Monitor,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppFilter {
    All,
    Paused,
    Ignored,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppSort {
    Ram,
    Saved,
    Cpu,
    Gpu,
    Name,
}

impl AppSort {
    const ALL: [AppSort; 5] = [
        AppSort::Ram,
        AppSort::Saved,
        AppSort::Cpu,
        AppSort::Gpu,
        AppSort::Name,
    ];

    fn name(self) -> &'static str {
        match self {
            AppSort::Ram => "RAM",
            AppSort::Saved => "RAM saved",
            AppSort::Cpu => "CPU",
            AppSort::Gpu => "GPU",
            AppSort::Name => "Name",
        }
    }

    fn label(self) -> &'static str {
        match self {
            AppSort::Ram => "Sort: RAM",
            AppSort::Saved => "Sort: RAM saved",
            AppSort::Cpu => "Sort: CPU",
            AppSort::Gpu => "Sort: GPU",
            AppSort::Name => "Sort: Name",
        }
    }
}

/// Draws the window once with made-up data, saves the picture and exits.
struct PreviewShot {
    out: PathBuf,
    frames: u32,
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
    window_ready: bool,
    config_path: PathBuf,
    preview: Option<PreviewShot>,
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
            sort: AppSort::Ram,
            search: String::new(),
            expanded_apps: HashSet::new(),
            draft_config: initial_cfg,
            new_rule_exe: String::new(),
            start_with_windows: is_start_with_windows_enabled(),
            window_ready: false,
            config_path,
            preview: None,
        }
    }

    fn new_preview(cc: &eframe::CreationContext<'_>, out: PathBuf, settings_page: bool) -> Self {
        apply_theme(&cc.egui_ctx);
        let snap = preview::snapshot();
        let draft_config = snap.config.clone();
        Self {
            governor: GovernorHandle::preview(snap),
            active_tab: if settings_page {
                PageTab::Settings
            } else {
                PageTab::Monitor
            },
            filter: AppFilter::All,
            sort: AppSort::Ram,
            search: String::new(),
            expanded_apps: HashSet::from(["discord.exe".to_string()]),
            draft_config,
            new_rule_exe: String::new(),
            start_with_windows: false,
            window_ready: true,
            config_path: PathBuf::from("preview.toml"),
            preview: Some(PreviewShot { out, frames: 0 }),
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

    /// The window's own top bar: brand and page tabs on the left, the mode switch, settings and
    /// "Wake all" on the right, then the window buttons. Empty space drags the window.
    fn render_title_bar(&mut self, ctx: &egui::Context, snap: &UiSnapshot) {
        let segments = [
            Segment {
                label: "Monitor",
                tip: "Only watch. Nothing is slowed, paused or freed.",
            },
            Segment {
                label: "Light",
                tip: "Slow background apps down and free their memory, without pausing them.",
            },
            Segment {
                label: "Full",
                tip: "Also pause idle tabs and apps. Audio, downloads and running jobs are left alone.",
            },
        ];
        let selected_mode = MODES.iter().position(|m| *m == snap.mode).unwrap_or(0);
        let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        const TABS: [(AppFilter, &str); 3] = [
            (AppFilter::All, "Apps"),
            (AppFilter::Paused, "Paused"),
            (AppFilter::Ignored, "Ignored"),
        ];

        egui::TopBottomPanel::top("title_bar")
            .exact_height(TITLE_BAR_H)
            .frame(Frame::new().fill(BG_SURFACE))
            .show(ctx, |ui| {
                let bar = ui.max_rect();
                // Registered first, so every control drawn after it takes its own clicks.
                let drag = ui.interact(bar, egui::Id::new("title_bar_drag"), Sense::click_and_drag());
                if drag.double_clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                } else if drag.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }

                let h = TITLE_CTRL_H;
                let wordmark_w = text_width(ui, "FocusGate", semibold(FS_EMPH));
                let tabs_w: f32 = TABS.iter().map(|(_, label)| tab_width(ui, label)).sum();
                let fixed_w = TITLE_PAD
                    + TITLE_MARK
                    + TITLE_GAP
                    + tabs_w
                    + TITLE_GAP
                    + segmented_width(ui, &segments, h)
                    + 8.0
                    + h
                    + WAKE_GAP
                    + button_width(ui, "Wake all", regular(FS_BODY), h)
                    + 10.0
                    + 3.0 * CAPTION_W;
                // The name is the first thing to go when the window is narrow.
                let show_wordmark = fixed_w + 8.0 + wordmark_w <= bar.width();

                ui.allocate_new_ui(
                    egui::UiBuilder::new()
                        .max_rect(bar)
                        .layout(egui::Layout::left_to_right(egui::Align::Center)),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.add_space(TITLE_PAD);
                        let (mark, _) =
                            ui.allocate_exact_size(Vec2::splat(TITLE_MARK), Sense::hover());
                        draw_brand_mark(ui.painter(), mark.center(), TITLE_MARK);
                        if show_wordmark {
                            ui.add_space(8.0);
                            text(ui, "FocusGate", semibold(FS_EMPH), TEXT_PRIMARY);
                        }
                        ui.add_space(TITLE_GAP);
                        for (filter, label) in TABS {
                            let open = self.active_tab == PageTab::Monitor && self.filter == filter;
                            if tab(ui, label, open, bar.height()).clicked() {
                                self.filter = filter;
                                self.open_tab(PageTab::Monitor, snap);
                            }
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let size = Vec2::new(CAPTION_W, bar.height());
                            if caption_button(ui, Caption::Close, size).clicked() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                            let middle = if maximized {
                                Caption::Restore
                            } else {
                                Caption::Maximize
                            };
                            if caption_button(ui, middle, size).clicked() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                            }
                            if caption_button(ui, Caption::Minimize, size).clicked() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                            }
                            ui.add_space(10.0);
                            if danger_button(ui, "Wake all", regular(FS_BODY), h)
                                .on_hover_text("Wake every paused app and lift every limit right now")
                                .clicked()
                            {
                                self.governor.send(WorkerCommand::ThawAll);
                            }
                            ui.add_space(WAKE_GAP);
                            let in_settings = self.active_tab == PageTab::Settings;
                            if gear_button(ui, in_settings, h)
                                .on_hover_text("Settings")
                                .clicked()
                            {
                                let next = if in_settings {
                                    PageTab::Monitor
                                } else {
                                    PageTab::Settings
                                };
                                self.open_tab(next, snap);
                            }
                            ui.add_space(8.0);
                            if let Some(i) = segmented(ui, "mode", &segments, selected_mode, h) {
                                self.governor.send(WorkerCommand::SetMode(MODES[i]));
                            }
                        });
                    },
                );
            });
    }

    fn render_monitor_page(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        if let Some(banner) = &snap.status_banner {
            Frame::new()
                .fill(BG_SURFACE_ELEVATED)
                .stroke(Stroke::new(1.0, BORDER_STRONG))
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

        render_resource_cards(ui, snap);
        ui.add_space(6.0);
        self.render_toolbar(ui);
        ui.add_space(2.0);
        self.render_app_list(ui, snap);
    }

    fn render_toolbar(&mut self, ui: &mut Ui) {
        let h = CONTROL_H;
        let right_w = dropdown_width(ui, AppSort::Saved.label(), h);
        split_row(
            ui,
            self,
            h,
            SEARCH_W,
            right_w,
            |ui, app| {
                input_field(ui, &mut app.search, "Search apps…", SEARCH_W, h, true);
            },
            |ui, app| app.sort_dropdown(ui),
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
                for sort in AppSort::ALL {
                    ui.selectable_value(&mut self.sort, sort, sort.name());
                }
            },
        );
    }

    fn render_app_list(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let mut groups = group_processes_by_app(
            &snap.summary.processes,
            snap.foreground_pid,
            snap.hovered_pid,
            snap.mode,
            &snap.usage,
        );

        let query = self.search.trim().to_ascii_lowercase();
        let ignored_rules: Vec<AppRule> = snap
            .config
            .app_rules
            .iter()
            .filter(|r| {
                r.exempt && (query.is_empty() || r.exe.to_ascii_lowercase().contains(&query))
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
                AppFilter::Paused => g.frozen_count > 0,
                AppFilter::Ignored => false,
            }
        });

        let by_share = |a: f32, b: f32| b.partial_cmp(&a).unwrap_or(std::cmp::Ordering::Equal);
        match self.sort {
            AppSort::Ram => groups.sort_by(|a, b| b.total_current_bytes.cmp(&a.total_current_bytes)),
            AppSort::Saved => groups.sort_by(|a, b| b.total_saved_bytes.cmp(&a.total_saved_bytes)),
            AppSort::Cpu => groups.sort_by(|a, b| {
                by_share(a.cpu_pct, b.cpu_pct)
                    .then_with(|| b.total_current_bytes.cmp(&a.total_current_bytes))
            }),
            AppSort::Gpu => groups.sort_by(|a, b| {
                by_share(a.gpu_pct, b.gpu_pct)
                    .then_with(|| b.vram_bytes.cmp(&a.vram_bytes))
                    .then_with(|| b.total_current_bytes.cmp(&a.total_current_bytes))
            }),
            AppSort::Name => groups.sort_by(|a, b| a.display_name.cmp(&b.display_name)),
        }

        let show_ignored =
            matches!(self.filter, AppFilter::All | AppFilter::Ignored) && !ignored_rules.is_empty();

        if !groups.is_empty() {
            render_list_header(ui);
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                if groups.is_empty() && !show_ignored {
                    card_frame(BG_SURFACE, BORDER_SUBTLE)
                        .inner_margin(Margin::same(24))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("No apps match.")
                                        .font(regular(FS_BODY))
                                        .color(TEXT_SECONDARY),
                                );
                            });
                        });
                    return;
                }

                for group in &groups {
                    self.render_app_row(ui, group, snap);
                }

                if show_ignored {
                    if self.filter == AppFilter::All {
                        ui.add_space(8.0);
                        eyebrow(ui, &format!("IGNORED ({})", ignored_rules.len()));
                    }
                    for rule in &ignored_rules {
                        self.render_ignored_row(ui, rule);
                    }
                }
            });
    }

    fn render_ignored_row(&mut self, ui: &mut Ui, rule: &AppRule) {
        let mut restore_clicked = false;
        let display = rule
            .exe
            .strip_suffix(".exe")
            .or_else(|| rule.exe.strip_suffix(".EXE"))
            .unwrap_or(&rule.exe);

        card_frame(BG_SURFACE, BORDER_SUBTLE)
            .inner_margin(Margin::symmetric(ROW_PAD_X, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let left_w = row_width(
                    ui,
                    &[DISCLOSURE_W, text_width(ui, display, semibold(FS_EMPH))],
                );
                let right_w = button_width(ui, "Manage again", regular(FS_SMALL), CHIP_H);
                split_row(
                    ui,
                    &mut restore_clicked,
                    APP_ROW_H,
                    left_w,
                    right_w,
                    |ui, _| {
                        ui.add_space(DISCLOSURE_W + ui.spacing().item_spacing.x);
                        text(ui, display, semibold(FS_EMPH), TEXT_SECONDARY);
                    },
                    |ui, clicked| {
                        *clicked = button(ui, "Manage again", regular(FS_SMALL), Tone::OUTLINE, CHIP_H)
                            .on_hover_text("Stop ignoring this app")
                            .clicked();
                    },
                );
            });

        if restore_clicked {
            let mut next = rule.clone();
            next.exempt = false;
            self.governor.send(WorkerCommand::UpsertAppRule(next));
        }
    }

    fn render_app_row(&mut self, ui: &mut Ui, group: &AppGroupView, snap: &UiSnapshot) {
        let expanded = self.expanded_apps.contains(&group.exe_key);
        let has_gpu_subproc = group
            .processes
            .iter()
            .any(|p| p.role == ProcessRole::GpuProcess);
        let rule = snap
            .config
            .find_rule(&group.exe_name)
            .cloned()
            .unwrap_or(AppRule {
                exe: group.exe_name.clone(),
                exempt: false,
                allow_freeze: true,
                allow_gfx_hook: has_gpu_subproc || !snap.config.gfx_hook_allowlist_only,
                freeze_delay_ms: None,
                heartbeat_pulse_ms: None,
            });

        let status = app_state(group, snap.mode);
        let border = if group.is_focused {
            BORDER_STRONG
        } else {
            BORDER_SUBTLE
        };
        let fill = if expanded {
            BG_SURFACE_ELEVATED
        } else {
            BG_SURFACE
        };
        let name_col = if group.is_focused {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        };
        let mut toggle_expanded = false;
        let mut rule_update: Option<AppRule> = None;

        card_frame(fill, border)
            .inner_margin(Margin::symmetric(ROW_PAD_X, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);

                let left_w = row_width(
                    ui,
                    &[
                        DISCLOSURE_W,
                        text_width(ui, &group.display_name, semibold(FS_EMPH)),
                    ],
                );
                let right_w = columns_width(ui);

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
                        text(ui, &group.display_name, semibold(FS_EMPH), name_col);
                    },
                    |ui, _| {
                        let gpu = snap.usage.gpu.available;
                        usage_cells(
                            ui,
                            &status,
                            group.total_current_bytes,
                            group.total_saved_bytes,
                            (group.cpu_pct, group.cpu_saved_pct),
                            gpu.then_some((group.gpu_pct, group.gpu_saved_pct)),
                        );
                    },
                );

                if expanded {
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.add_space(DISCLOSURE_W + ui.spacing().item_spacing.x);
                        if toggle_chip(
                            ui,
                            "Pause when idle",
                            rule.allow_freeze,
                            "Let FocusGate pause the silent, hidden parts of this app",
                        ) {
                            let mut next = rule.clone();
                            next.allow_freeze = !next.allow_freeze;
                            rule_update = Some(next);
                        }
                        if toggle_chip(
                            ui,
                            "GPU Saver",
                            rule.allow_gfx_hook,
                            "Stop this app from drawing while it is hidden",
                        ) {
                            let mut next = rule.clone();
                            next.allow_gfx_hook = !next.allow_gfx_hook;
                            rule_update = Some(next);
                        }
                        if toggle_chip(
                            ui,
                            "Ignore",
                            rule.exempt,
                            "Never slow, pause or free memory from this app",
                        ) {
                            let mut next = rule.clone();
                            next.exempt = !next.exempt;
                            rule_update = Some(next);
                        }
                    });
                    ui.add_space(2.0);
                    // Under the name, like the switches above it.
                    Frame::new()
                        .inner_margin(Margin {
                            left: (DISCLOSURE_W + 8.0) as i8,
                            ..Margin::ZERO
                        })
                        .show(ui, |ui| render_process_table(ui, group, snap));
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
                let left_w = text_width(ui, "Settings", semibold(FS_PAGE_TITLE));
                let right_w = button_width(ui, "Reset to defaults", regular(FS_BODY), CONTROL_H);
                let mut reset = false;
                split_row(
                    ui,
                    &mut reset,
                    CONTROL_H,
                    left_w,
                    right_w,
                    |ui, _| {
                        text(ui, "Settings", semibold(FS_PAGE_TITLE), TEXT_PRIMARY);
                    },
                    |ui, reset| {
                        *reset = button(
                            ui,
                            "Reset to defaults",
                            regular(FS_BODY),
                            Tone::OUTLINE,
                            CONTROL_H,
                        )
                        .on_hover_text("Restore all settings and app rules to defaults.")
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
        type Preset = (&'static str, &'static str, fn(&mut PolicyConfig));
        let presets: [Preset; 3] = [
            (
                "Balanced",
                "Recommended. Limits apps a few seconds after you switch away.",
                |c| {
                    c.throttle_delay_ms = 1_000;
                    c.trim_delay_ms = 4_000;
                    c.freeze_delay_ms = 8_000;
                    c.bg_tab_freeze_delay_ms = 3_000;
                    c.unfreeze_on_hover = true;
                    c.manage_background_browser_tabs = true;
                    c.respect_visible_windows = false;
                },
            ),
            (
                "Aggressive",
                "Limits apps almost as soon as you switch away.",
                |c| {
                    c.throttle_delay_ms = 500;
                    c.trim_delay_ms = 2_000;
                    c.freeze_delay_ms = 4_000;
                    c.bg_tab_freeze_delay_ms = 1_500;
                    c.unfreeze_on_hover = true;
                    c.manage_background_browser_tabs = true;
                    c.respect_visible_windows = false;
                },
            ),
            (
                "Gentle",
                "Waits longer and doesn't limit visible windows. Good for multiple monitors.",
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
            eyebrow(ui, "PRESETS");
            ui.scope(|ui| {
                ui.spacing_mut().interact_size.y = CONTROL_H;
                ui.horizontal_wrapped(|ui| {
                    for (name, tip, apply_fn) in presets {
                        if button(ui, name, regular(FS_BODY), Tone::OUTLINE, CONTROL_H)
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
                    button_width(ui, "Add app", regular(FS_BODY), CHIP_H + 4.0),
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
                        "Add app",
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
                            for h in ["APP", "IGNORE", "PAUSE WHEN IDLE", "GPU SAVER", "KEEP CONNECTED", ""]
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
                                        "Wake the app for a moment every 12 seconds so chat and music apps stay connected while paused",
                                    )
                                    .changed()
                                {
                                    rule.heartbeat_pulse_ms =
                                        keep_alive.then_some(focusgate_shared::KEEP_ALIVE_WAKE_INTERVAL_MS);
                                    changed = true;
                                }
                                if button(
                                    ui,
                                    "Remove",
                                    regular(FS_SMALL),
                                    Tone::OUTLINE,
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
                RichText::new("Advanced")
                    .font(regular(FS_BODY))
                    .color(TEXT_SECONDARY),
            )
            .show(ui, |ui| {
                changed |= ui
                    .checkbox(
                        &mut self.draft_config.api_enabled,
                        "Local control by other apps (needs restart)",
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
                        text(
                            ui,
                            &format!("listening on http://127.0.0.1:{p}"),
                            mono(FS_SMALL),
                            TEXT_MUTED,
                        );
                    }
                });
                ui.label(
                    RichText::new(format!("Settings file: {}", self.config_path.display()))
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
        if !self.window_ready {
            apply_window_frame();
            session::install("FocusGate");
            self.window_ready = true;
        }

        self.governor.watched();
        let snap = self.governor.snapshot();
        self.render_title_bar(ctx, &snap);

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

        if let Some(shot) = &mut self.preview {
            shot.frames += 1;
            let image = ctx.input(|i| {
                i.raw.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            });
            if let Some(image) = image {
                // Width and height, then RGBA rows.
                let mut bytes = Vec::with_capacity(8 + image.pixels.len() * 4);
                bytes.extend_from_slice(&(image.size[0] as u32).to_le_bytes());
                bytes.extend_from_slice(&(image.size[1] as u32).to_le_bytes());
                bytes.extend_from_slice(image.as_raw());
                let _ = std::fs::write(&shot.out, bytes);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else if shot.frames == 6 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            ctx.request_repaint();
            return;
        }

        resize_from_edges(ctx);
        if !self.governor.window_hidden(ctx) {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }
}

/// The window has no system frame, so its edges are made to resize it here.
fn resize_from_edges(ctx: &egui::Context) {
    use egui::viewport::ResizeDirection as Dir;
    use egui::CursorIcon as Cursor;
    if ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
        return;
    }
    let Some(p) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let rect = ctx.screen_rect();
    let left = p.x <= rect.left() + RESIZE_EDGE;
    let right = p.x >= rect.right() - RESIZE_EDGE;
    let top = p.y <= rect.top() + RESIZE_EDGE;
    let bottom = p.y >= rect.bottom() - RESIZE_EDGE;
    let (dir, cursor) = match (left, right, top, bottom) {
        (true, _, true, _) => (Dir::NorthWest, Cursor::ResizeNwSe),
        (_, true, true, _) => (Dir::NorthEast, Cursor::ResizeNeSw),
        (true, _, _, true) => (Dir::SouthWest, Cursor::ResizeNeSw),
        (_, true, _, true) => (Dir::SouthEast, Cursor::ResizeNwSe),
        (true, ..) => (Dir::West, Cursor::ResizeHorizontal),
        (_, true, ..) => (Dir::East, Cursor::ResizeHorizontal),
        (_, _, true, _) => (Dir::North, Cursor::ResizeVertical),
        (_, _, _, true) => (Dir::South, Cursor::ResizeVertical),
        _ => return,
    };
    ctx.set_cursor_icon(cursor);
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
    }
}

fn card_frame(fill: Color32, stroke: Color32) -> Frame {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(CornerRadius::same(10))
}

fn settings_card(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    card_frame(BG_SURFACE, BORDER_SUBTLE)
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

/// One resource: what background apps use of it right now, what FocusGate is saving of it, and
/// the last two minutes.
fn resource_card(
    ui: &mut Ui,
    title: &str,
    value: &str,
    saved: Option<String>,
    history: &[f32],
    scale_floor: f32,
) {
    card_frame(BG_SURFACE, BORDER_SUBTLE)
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
            eyebrow(ui, title);
            let saved = saved.map(|s| format!("{s} saved"));
            let saved_w = saved
                .as_deref()
                .map_or(0.0, |s| text_width(ui, s, semibold(FS_EMPH)));
            split_row(
                ui,
                &mut (),
                34.0,
                text_width(ui, value, regular(FS_HERO)),
                saved_w,
                |ui, _| {
                    text(ui, value, regular(FS_HERO), TEXT_PRIMARY);
                },
                |ui, _| {
                    if let Some(s) = &saved {
                        text(ui, s, semibold(FS_EMPH), ACCENT);
                    }
                },
            );
            draw_sparkline(ui, history, scale_floor);
        });
}

fn render_resource_cards(ui: &mut Ui, snap: &UiSnapshot) {
    let s = &snap.summary;
    let bg = snap.background;
    let limiting = snap.mode != EnforceMode::Observe;
    let ram: Vec<f32> = snap.history.iter().map(|h| h.ram_mb).collect();
    let cpu: Vec<f32> = snap.history.iter().map(|h| h.cpu_pct).collect();
    let gpu: Vec<f32> = snap.history.iter().map(|h| h.gpu_pct).collect();
    let gpu_available = snap.usage.gpu.available;

    let card_ram = |ui: &mut Ui| {
        let saved = (limiting && s.total_saved_bytes >= MB).then(|| format_mem(s.total_saved_bytes));
        resource_card(ui, "BACKGROUND RAM", &format_mem(bg.ram_bytes), saved, &ram, 256.0);
    };
    let card_cpu = |ui: &mut Ui| {
        let saved = (limiting && bg.cpu_saved_pct >= 0.05).then(|| format_share(bg.cpu_saved_pct));
        resource_card(ui, "BACKGROUND CPU", &format_share(bg.cpu_pct), saved, &cpu, 5.0);
    };
    let card_gpu = |ui: &mut Ui| {
        let value = if gpu_available {
            format_share(bg.gpu_pct)
        } else {
            "–".to_string()
        };
        let saved = (limiting && gpu_available && bg.gpu_saved_pct >= 0.05)
            .then(|| format_share(bg.gpu_saved_pct));
        resource_card(ui, "BACKGROUND GPU", &value, saved, &gpu, 5.0);
    };

    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(12.0, 10.0);
        if ui.available_width() >= CARDS_IN_A_ROW_MIN_W {
            ui.columns(3, |cols| {
                card_ram(&mut cols[0]);
                card_cpu(&mut cols[1]);
                card_gpu(&mut cols[2]);
            });
        } else {
            card_ram(ui);
            card_cpu(ui);
            card_gpu(ui);
        }
    });
}

fn columns_width(ui: &Ui) -> f32 {
    let widths: Vec<f32> = COLUMNS.iter().map(|(_, w)| *w).collect();
    row_width(ui, &widths)
}

/// The cells of one app row, laid out right to left: state, then for RAM, CPU and GPU what is
/// used now and what is saved.
fn usage_cells(
    ui: &mut Ui,
    state: &str,
    ram_bytes: u64,
    ram_saved_bytes: u64,
    cpu: (f32, f32),
    gpu: Option<(f32, f32)>,
) {
    let h = APP_ROW_H;
    let font = || regular(FS_BODY);
    let now = |ui: &mut Ui, value: Option<f32>| {
        let (label, color) = match value {
            None => ("–".to_string(), TEXT_MUTED),
            Some(v) if v < 0.05 => ("0%".to_string(), TEXT_MUTED),
            Some(v) => (format_share(v), TEXT_PRIMARY),
        };
        cell(ui, &label, COL_SHARE, h, font(), color);
    };
    let saved = |ui: &mut Ui, value: Option<f32>| {
        let label = match value {
            Some(v) if v >= 0.05 => format!("−{}", format_share(v)),
            _ => String::new(),
        };
        cell(ui, &label, COL_SHARE_SAVED, h, font(), ACCENT);
    };
    saved(ui, gpu.map(|g| g.1));
    now(ui, gpu.map(|g| g.0));
    saved(ui, Some(cpu.1));
    now(ui, Some(cpu.0));
    let ram_saved = if ram_saved_bytes >= MB {
        format!("−{}", format_mem(ram_saved_bytes))
    } else {
        String::new()
    };
    cell(ui, &ram_saved, COL_RAM_SAVED, h, font(), ACCENT);
    cell(ui, &format_mem(ram_bytes), COL_RAM, h, font(), TEXT_PRIMARY);
    cell(ui, state, COL_STATE, h, font(), TEXT_SECONDARY);
}

/// Column titles over the app list, on the same grid as the rows.
fn render_list_header(ui: &mut Ui) {
    Frame::new()
        .inner_margin(Margin::symmetric(ROW_PAD_X, 0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let right_w = columns_width(ui);
            split_row(
                ui,
                &mut (),
                PILL_H,
                DISCLOSURE_W + ui.spacing().item_spacing.x + eyebrow_width(ui, "APP"),
                right_w,
                |ui, _| {
                    ui.add_space(DISCLOSURE_W + ui.spacing().item_spacing.x);
                    eyebrow(ui, "APP");
                },
                |ui, _| {
                    for (title, width) in COLUMNS.iter().rev() {
                        let g = eyebrow_galley(ui, title);
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(*width, PILL_H), Sense::hover());
                        let y = cap_centered_top(ui, &g, rect.center().y);
                        ui.painter()
                            .galley(Pos2::new(rect.right() - g.size().x, y), g, TEXT_MUTED);
                    }
                },
            );
        });
}

/// One or two plain words for what an app is doing.
fn app_state(group: &AppGroupView, mode: EnforceMode) -> String {
    let n = group.processes.len();
    let limiting = mode != EnforceMode::Observe;
    if group.is_focused {
        "In use".into()
    } else if group.has_work {
        "Busy".into()
    } else if group.has_audio || group.audio_only_count > 0 {
        "Audio".into()
    } else if limiting && group.frozen_count == n {
        "Paused".into()
    } else if limiting && group.frozen_count > 0 {
        format!("Paused {}/{}", group.frozen_count, n)
    } else if limiting && group.trimmed_count + group.throttled_count > 0 {
        "Slowed".into()
    } else {
        "Running".into()
    }
}

/// Per-process table of an expanded app, horizontally scrollable on narrow windows.
fn render_process_table(ui: &mut Ui, group: &AppGroupView, snap: &UiSnapshot) {
    let gpu_available = snap.usage.gpu.available;
    egui::ScrollArea::horizontal()
        .id_salt(format!("proc_scroll_{}", group.exe_key))
        .show(ui, |ui| {
            egui::Grid::new(format!("proc_grid_{}", group.exe_key))
                .num_columns(7)
                .spacing(Vec2::new(22.0, 0.0))
                .min_row_height(26.0)
                .show(ui, |ui| {
                    for hdr in ["PART", "STATE", "RAM", "BEFORE", "CPU", "GPU", "PROCESS"] {
                        eyebrow(ui, hdr);
                    }
                    ui.end_row();

                    for p in &group.processes {
                        let shown_state = if snap.mode == EnforceMode::Observe {
                            p.desired_state
                        } else {
                            p.state
                        };
                        let state = if p.audio_active {
                            "Audio"
                        } else {
                            state_word(shown_state)
                        };
                        let share = |ui: &mut Ui, v: Option<f32>| match v {
                            None => text(ui, "–", regular(FS_SMALL), TEXT_MUTED),
                            Some(v) if v < 0.05 => text(ui, "0%", regular(FS_SMALL), TEXT_MUTED),
                            Some(v) => text(ui, &format_share(v), regular(FS_SMALL), TEXT_PRIMARY),
                        };

                        text(ui, role_word(p.role), regular(FS_SMALL), TEXT_PRIMARY);
                        text(ui, state, regular(FS_SMALL), TEXT_SECONDARY);
                        text(
                            ui,
                            &format_mem(p.working_set_bytes),
                            regular(FS_SMALL),
                            TEXT_PRIMARY,
                        );
                        let before = if p.saved_bytes() >= 2 * MB {
                            format_mem(p.baseline_ws_bytes)
                        } else {
                            String::new()
                        };
                        text(ui, &before, regular(FS_SMALL), TEXT_MUTED);
                        share(ui, Some(snap.usage.cpu_of(p.pid)));
                        share(ui, gpu_available.then(|| snap.usage.gpu_of(p.pid).pct));
                        text(ui, &p.pid.to_string(), mono(FS_SMALL), TEXT_MUTED);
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
            .checkbox(start_win, "Start with Windows")
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.unfreeze_on_hover,
                "Wake apps on hover",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.respect_visible_windows,
                "Don't limit visible windows",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.manage_background_browser_tabs,
                "Pause idle tabs while browsing",
            )
            .changed();

        ui.add_space(8.0);
        eyebrow(ui, "GPU");
        *changed |= ui
            .checkbox(
                &mut cfg.enable_gfx_hook,
                "GPU Saver: stop hidden apps from drawing",
            )
            .on_hover_text("Also frees video memory. Turning this off restores all apps at once.")
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.gfx_hook_allowlist_only,
                "Games and 3D apps: only if turned on per app",
            )
            .on_hover_text("Keeps GPU Saver out of anti-cheat games unless you opt one in.")
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.game_gets_gpu_first,
                "Give full-screen games the graphics card first",
            )
            .on_hover_text("Other apps keep drawing. They just wait their turn behind the game.")
            .changed();
        if !gfx_dll_available {
            text(
                ui,
                "focusgate_gfx_hook.dll is missing next to focusgate-ui.exe, so GPU Saver cannot run.",
                regular(FS_SMALL),
                WARN,
            );
        }

        ui.add_space(8.0);
        eyebrow(ui, "MEMORY");
        // `compress_live_tabs` (compressing memory of tabs that are still running) has no switch
        // here on purpose: the work is unfinished and unproven on real browsers. It stays off.
        *changed |= ui
            .checkbox(
                &mut cfg.enable_browser_mem_pressure,
                "Have hidden apps clean up their own memory",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.release_empty_pages,
                "Free unused memory in running apps",
            )
            .changed();
        *changed |= ui
            .checkbox(
                &mut cfg.enable_dotnet_leak_repair,
                "Free memory from closed windows",
            )
            .changed();
    });
}

/// Timing sliders as an aligned label | slider form; stacks label above slider
/// when the card is too narrow for both on one line.
fn timings_card(ui: &mut Ui, cfg: &mut PolicyConfig) -> bool {
    let mut changed = false;
    settings_card(ui, |ui| {
        eyebrow(ui, "TIMING");
        let rows: [(&str, &mut u64, std::ops::RangeInclusive<u64>); 6] = [
            (
                "Slow apps down after",
                &mut cfg.throttle_delay_ms,
                500..=30_000,
            ),
            (
                "Free memory after",
                &mut cfg.trim_delay_ms,
                1_000..=60_000,
            ),
            (
                "Pause idle apps after",
                &mut cfg.freeze_delay_ms,
                2_000..=120_000,
            ),
            (
                "Pause idle tabs after",
                &mut cfg.bg_tab_freeze_delay_ms,
                1_000..=60_000,
            ),
            (
                "Wait after audio stops",
                &mut cfg.audio_holdoff_ms,
                500..=15_000,
            ),
            (
                "Clean up memory every",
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

fn draw_brand_mark(painter: &Painter, c: Pos2, size: f32) {
    let r = size * 0.45;
    painter.circle_filled(c, r, BG_INPUT);
    painter.circle_stroke(c, r, Stroke::new(2.0, ACCENT));
    painter.circle_filled(c, r * 0.26, TEXT_PRIMARY);
}

/// The last two minutes of one reading as a quiet grey line. `scale_floor` is the smallest
/// full-scale value, so a reading that hovers near zero draws flat instead of as noise.
fn draw_sparkline(ui: &mut Ui, values: &[f32], scale_floor: f32) {
    let desired = Vec2::new(ui.available_width().max(60.0), 28.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();
    let inner = rect.shrink2(Vec2::new(0.0, 3.0));
    painter.line_segment(
        [inner.left_bottom(), inner.right_bottom()],
        Stroke::new(1.0, BORDER_SUBTLE),
    );
    if values.len() < 2 {
        return;
    }

    let max_val = values.iter().copied().fold(scale_floor, f32::max);
    let n = values.len();
    let line_pts: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let t = i as f32 / (n - 1) as f32;
            let norm = (v / max_val).clamp(0.0, 1.0);
            Pos2::new(
                inner.left() + t * inner.width(),
                inner.bottom() - norm * inner.height(),
            )
        })
        .collect();

    // One seamless gradient mesh (no per-segment overlap seams).
    let line = TEXT_SECONDARY;
    let top_col = Color32::from_rgba_unmultiplied(line.r(), line.g(), line.b(), 34);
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
    painter.add(Shape::line(line_pts, Stroke::new(1.4, line)));
}

fn role_word(role: ProcessRole) -> &'static str {
    match role {
        ProcessRole::BrowserMain => "Main window",
        ProcessRole::RendererActive => "Tab",
        ProcessRole::RendererBackground => "Idle tab",
        ProcessRole::Extension => "Extension",
        ProcessRole::GpuProcess => "Graphics",
        ProcessRole::AudioService => "Audio",
        ProcessRole::NetworkService => "Network",
        ProcessRole::Utility => "Helper",
        ProcessRole::NativeApp => "App",
    }
}

fn state_word(state: ContainmentState) -> &'static str {
    match state {
        ContainmentState::Active => "Running",
        ContainmentState::AudioOnly => "Audio",
        ContainmentState::Throttled | ContainmentState::Trimmed => "Slowed",
        ContainmentState::Frozen => "Paused",
    }
}

fn format_mem(bytes: u64) -> String {
    let mb = bytes as f64 / MB as f64;
    if mb >= 1024.0 {
        format!("{:.2} GB", mb / 1024.0)
    } else if mb >= 100.0 {
        format!("{mb:.0} MB")
    } else {
        format!("{mb:.1} MB")
    }
}

/// A share of the machine: one decimal below ten percent, none above.
fn format_share(pct: f32) -> String {
    if pct < 0.05 {
        "0%".to_string()
    } else if pct < 10.0 {
        format!("{pct:.1}%")
    } else {
        format!("{pct:.0}%")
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--watchdog") {
        if let Some(pid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) {
            let _ = run_crash_watchdog(pid);
        }
        return Ok(());
    }
    // `--preview <out file> [apps|settings] [width] [height]`: draw the window once with made-up
    // data, far off screen and without taking focus, save the picture, exit.
    if args.first().map(String::as_str) == Some("--preview") {
        let out = PathBuf::from(args.get(1).cloned().unwrap_or_else(|| "preview.rgba".into()));
        let settings_page = args.get(2).map(String::as_str) == Some("settings");
        let size = |i: usize, default: f32| {
            args.get(i)
                .and_then(|s| s.parse::<f32>().ok())
                .unwrap_or(default)
        };
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("FocusGate layout preview")
                .with_inner_size([size(3, 1220.0), size(4, 800.0)])
                .with_position([-30000.0, -30000.0])
                .with_taskbar(false)
                .with_active(false)
                .with_decorations(false),
            ..Default::default()
        };
        return eframe::run_native(
            "FocusGate layout preview",
            options,
            Box::new(move |cc| Ok(Box::new(FocusGateApp::new_preview(cc, out, settings_page)))),
        );
    }

    install_crash_guard();
    spawn_crash_watchdog();
    let (initial_cfg, config_path) = load_persistent_config(None);

    // winit 0.30 opts the process into Per-Monitor-V2 DPI awareness before the
    // window exists, and egui re-rasterises glyphs at the monitor's exact scale
    // factor (pixel-snapped), so text stays sharp at 100/125/150% and when the
    // window moves between monitors. Sizes below are logical points.
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FocusGate")
            .with_inner_size([1220.0, 800.0])
            .with_min_inner_size([800.0, 520.0])
            .with_decorations(false)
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
