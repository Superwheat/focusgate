#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;
mod worker;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, Pos2, Rect, RichText,
    Sense, Shape, Stroke, Vec2,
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
use worker::{
    group_processes_by_app, AppGroupView, GovernorHandle, HistoryPoint, UiSnapshot, WorkerCommand,
};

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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppSort {
    Memory,
    Saved,
    Name,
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

    fn render_header(&mut self, ctx: &egui::Context, snap: &UiSnapshot) {
        let attached_hooks: usize = snap
            .summary
            .processes
            .iter()
            .filter(|p| p.hook.is_some_and(|h| h.attached))
            .count();

        egui::TopBottomPanel::top("header")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(14, 9))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);

                    // Brand mark + compact status.
                    draw_brand_mark(ui, 24.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(
                            RichText::new("FocusGate")
                                .size(15.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        let (dot_col, status_txt) = match snap.mode {
                            EnforceMode::Observe => (ACCENT_CYAN, "MONITORING"),
                            EnforceMode::Throttle => (ACCENT_AMBER, "LIGHT SAVER"),
                            EnforceMode::Full => (ACCENT_EMERALD, "FULL SAVER"),
                        };
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 2.8, dot_col);
                            ui.label(RichText::new(status_txt).size(9.5).color(TEXT_MUTED));
                        });
                    });

                    ui.add_space(6.0);

                    // Segmented mode selector.
                    Frame::new()
                        .fill(BG_INPUT)
                        .corner_radius(CornerRadius::same(8))
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .inner_margin(Margin::same(2))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            let modes = [
                                (
                                    EnforceMode::Observe,
                                    "Monitor",
                                    ACCENT_CYAN,
                                    ACCENT_CYAN_BG,
                                    "Watch RAM and app usage without touching anything",
                                ),
                                (
                                    EnforceMode::Throttle,
                                    "Light",
                                    ACCENT_AMBER,
                                    ACCENT_AMBER_BG,
                                    "Slow down background apps and free RAM without pausing them",
                                ),
                                (
                                    EnforceMode::Full,
                                    "Full",
                                    ACCENT_EMERALD,
                                    ACCENT_EMERALD_BG,
                                    "Free RAM, limit background CPU/GPU, and pause idle tabs & apps while keeping audio and downloads running",
                                ),
                            ];
                            for (m, label, fg, bg, tip) in modes {
                                let selected = snap.mode == m;
                                let btn = egui::Button::new(
                                    RichText::new(label)
                                        .size(12.0)
                                        .strong()
                                        .color(if selected { fg } else { TEXT_SECONDARY }),
                                )
                                .fill(if selected { bg } else { Color32::TRANSPARENT })
                                .stroke(if selected {
                                    Stroke::new(1.0, fg.linear_multiply(0.55))
                                } else {
                                    Stroke::NONE
                                })
                                .corner_radius(CornerRadius::same(6));
                                if ui.add(btn).on_hover_text(tip).clicked() && !selected {
                                    self.governor.send(WorkerCommand::SetMode(m));
                                }
                            }
                        });

                    // GPU Saver toggle pill.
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
                    let (gfx_fg, gfx_bg) = if gfx_on && snap.gfx_dll_available {
                        (ACCENT_VIOLET, ACCENT_VIOLET_BG)
                    } else if gfx_on {
                        (ACCENT_AMBER, ACCENT_AMBER_BG)
                    } else {
                        (TEXT_SECONDARY, BG_SURFACE_ELEVATED)
                    };
                    let gfx_btn =
                        egui::Button::new(RichText::new(gfx_label).size(11.5).color(gfx_fg))
                            .fill(gfx_bg)
                            .stroke(Stroke::new(
                                1.0,
                                if gfx_on {
                                    gfx_fg.linear_multiply(0.5)
                                } else {
                                    BORDER_SUBTLE
                                },
                            ))
                            .corner_radius(CornerRadius::same(7));
                    if ui
                        .add(gfx_btn)
                        .on_hover_text(
                            "Pause hidden 3D/video rendering and free GPU memory for background apps. Turning this OFF immediately restores every app.",
                        )
                        .clicked()
                    {
                        let mut cfg = snap.config.clone();
                        cfg.enable_gfx_hook = !cfg.enable_gfx_hook;
                        self.draft_config.enable_gfx_hook = cfg.enable_gfx_hook;
                        self.governor.send(WorkerCommand::UpdateConfig(cfg));
                    }

                    // Show instant GPU reset button only when hooks are currently live.
                    if attached_hooks > 0 {
                        let unload_btn = egui::Button::new(
                            RichText::new("Reset GPU").size(11.5).color(ACCENT_AMBER),
                        )
                        .fill(ACCENT_AMBER_BG.linear_multiply(0.65))
                        .stroke(Stroke::new(1.0, ACCENT_AMBER.linear_multiply(0.45)))
                        .corner_radius(CornerRadius::same(7));
                        if ui
                            .add(unload_btn)
                            .on_hover_text(
                                "Immediately detach GPU Saver from all running apps",
                            )
                            .clicked()
                        {
                            self.draft_config.enable_gfx_hook = false;
                            self.governor.send(WorkerCommand::UnloadAllHooks);
                        }
                    }

                    // Right-aligned navigation + Wake All.
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let thaw_btn = egui::Button::new(
                            RichText::new("Wake All").size(11.5).color(ACCENT_ROSE),
                        )
                        .fill(ACCENT_ROSE_BG.linear_multiply(0.6))
                        .stroke(Stroke::new(1.0, ACCENT_ROSE.linear_multiply(0.45)))
                        .corner_radius(CornerRadius::same(7));
                        if ui
                            .add(thaw_btn)
                            .on_hover_text(
                                "Immediately wake every paused app and undo all limits",
                            )
                            .clicked()
                        {
                            self.governor.send(WorkerCommand::ThawAll);
                        }

                        for (tab, label) in [
                            (PageTab::Settings, "Settings"),
                            (PageTab::Monitor, "Apps"),
                        ] {
                            let active = self.active_tab == tab;
                            let b = egui::Button::new(
                                RichText::new(label)
                                    .size(12.0)
                                    .color(if active { TEXT_PRIMARY } else { TEXT_SECONDARY }),
                            )
                            .fill(if active {
                                BG_SURFACE_ELEVATED
                            } else {
                                Color32::TRANSPARENT
                            })
                            .stroke(if active {
                                Stroke::new(1.0, BORDER_STRONG)
                            } else {
                                Stroke::NONE
                            })
                            .corner_radius(CornerRadius::same(7));
                            if ui.add(b).clicked() {
                                self.active_tab = tab;
                                if tab == PageTab::Settings {
                                    self.draft_config = snap.config.clone();
                                    self.start_with_windows = is_start_with_windows_enabled();
                                }
                            }
                        }
                    });
                });
            });
    }

    fn render_monitor_page(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        if let Some(banner) = &snap.status_banner {
            Frame::new()
                .fill(ACCENT_CYAN_BG.linear_multiply(0.65))
                .stroke(Stroke::new(1.0, ACCENT_CYAN.linear_multiply(0.4)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(banner).size(11.5).color(TEXT_PRIMARY));
                    });
                });
            ui.add_space(8.0);
        }

        self.render_hero_metrics(ui, snap);
        ui.add_space(10.0);
        self.render_filter_toolbar(ui, snap);
        ui.add_space(8.0);
        self.render_app_groups(ui, snap);
    }

    fn render_hero_metrics(&self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        let s = &snap.summary;
        let saved_pct = if s.total_baseline_bytes > 0 {
            (s.total_saved_bytes as f64 / s.total_baseline_bytes as f64) * 100.0
        } else {
            0.0
        };
        let attached_hooks: usize = s
            .processes
            .iter()
            .filter(|p| p.hook.is_some_and(|h| h.attached))
            .count();

        let render_card_ram = |ui: &mut egui::Ui| {
            responsive_metric_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("RAM FREED")
                            .size(10.0)
                            .color(TEXT_MUTED)
                            .strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        pill(
                            ui,
                            &format!("-{saved_pct:.1}%"),
                            ACCENT_EMERALD,
                            ACCENT_EMERALD_BG,
                        );
                    });
                });
                ui.label(
                    RichText::new(format_mem(s.total_saved_bytes))
                        .font(FontId::monospace(21.0))
                        .strong()
                        .color(ACCENT_EMERALD),
                );
                ui.add_space(2.0);
                draw_sparkline(ui, &snap.history, ACCENT_EMERALD);
            });
        };

        let render_card_ws = |ui: &mut egui::Ui| {
            responsive_metric_card(ui, |ui| {
                ui.label(
                    RichText::new("MEMORY USED")
                        .size(10.0)
                        .color(TEXT_MUTED)
                        .strong(),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format_mem(s.total_current_bytes))
                            .font(FontId::monospace(20.0))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!("/ {}", format_mem(s.total_baseline_bytes)))
                            .font(FontId::monospace(11.5))
                            .color(TEXT_MUTED),
                    );
                });
                ui.add_space(5.0);
                draw_state_distribution_bar(ui, s);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "{} processes · {} reserved",
                        s.total_managed,
                        format_mem(s.total_commit_bytes)
                    ))
                    .size(10.5)
                    .color(TEXT_SECONDARY),
                );
            });
        };

        let render_card_states = |ui: &mut egui::Ui| {
            responsive_metric_card(ui, |ui| {
                ui.label(
                    RichText::new("APP STATES")
                        .size(10.0)
                        .color(TEXT_MUTED)
                        .strong(),
                );
                ui.add_space(5.0);
                egui::Grid::new("state_counts_grid")
                    .num_columns(2)
                    .spacing(Vec2::new(10.0, 6.0))
                    .show(ui, |ui| {
                        state_counter(ui, ACCENT_VIOLET, "Paused", s.frozen_count);
                        state_counter(
                            ui,
                            ACCENT_AMBER,
                            "Slimmed",
                            s.trimmed_count + s.throttled_count,
                        );
                        ui.end_row();
                        state_counter(ui, ACCENT_CYAN, "Audio", s.audio_only_count);
                        state_counter(ui, ACCENT_EMERALD, "Active", s.active_count);
                        ui.end_row();
                    });
            });
        };

        let render_card_gfx = |ui: &mut egui::Ui| {
            responsive_metric_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("BACKGROUND GPU & CPU")
                            .size(10.0)
                            .color(TEXT_MUTED)
                            .strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if s.total_presents_blocked > 0 {
                            pill(ui, "GPU SAVER", ACCENT_VIOLET, ACCENT_VIOLET_BG);
                        } else if s.cpu_capped_count > 0 {
                            pill(ui, "CPU SAVER", ACCENT_AMBER, ACCENT_AMBER_BG);
                        } else if attached_hooks > 0 {
                            pill(ui, "GPU READY", ACCENT_VIOLET, ACCENT_VIOLET_BG);
                        } else if snap.config.enable_gfx_hook && snap.gfx_dll_available {
                            pill(ui, "READY", ACCENT_VIOLET, ACCENT_VIOLET_BG);
                        } else {
                            pill(ui, "OFF", TEXT_MUTED, BG_INPUT);
                        }
                    });
                });
                ui.add_space(3.0);
                if s.total_presents_blocked > 0 {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format_count(s.total_presents_blocked))
                                .font(FontId::monospace(20.0))
                                .strong()
                                .color(ACCENT_VIOLET),
                        );
                        ui.label(
                            RichText::new("frames paused")
                                .size(11.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
                } else if s.cpu_capped_count > 0 {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(s.cpu_capped_count.to_string())
                                .font(FontId::monospace(20.0))
                                .strong()
                                .color(ACCENT_AMBER),
                        );
                        ui.label(
                            RichText::new("background limits active")
                                .size(11.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
                } else if attached_hooks > 0 {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(attached_hooks.to_string())
                                .font(FontId::monospace(20.0))
                                .strong()
                                .color(ACCENT_VIOLET),
                        );
                        ui.label(
                            RichText::new("GPU idle (0 frames)")
                                .size(11.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("0")
                                .font(FontId::monospace(20.0))
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            RichText::new("limited right now")
                                .size(11.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
                }
                ui.add_space(3.0);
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
                ui.label(RichText::new(sub).size(10.5).color(TEXT_MUTED))
                    .on_hover_text(
                        "Browsers and Electron apps (Chrome, Discord, Spotify) use Windows sandboxing that blocks graphics hooks — FocusGate automatically caps their background CPU and trims RAM at the OS level instead, while pausing 3D frames & VRAM directly on compatible apps.",
                    );
            });
        };

        // Responsive 4-column strip on wide windows, clean 2x2 grid on narrower/high-DPI viewports.
        if ui.available_width() >= 980.0 {
            ui.columns(4, |cols| {
                render_card_ram(&mut cols[0]);
                render_card_ws(&mut cols[1]);
                render_card_states(&mut cols[2]);
                render_card_gfx(&mut cols[3]);
            });
        } else {
            ui.columns(2, |cols| {
                render_card_ram(&mut cols[0]);
                render_card_ws(&mut cols[1]);
            });
            ui.add_space(6.0);
            ui.columns(2, |cols| {
                render_card_states(&mut cols[0]);
                render_card_gfx(&mut cols[1]);
            });
        }
    }

    fn render_filter_toolbar(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);

            Frame::new()
                .fill(BG_INPUT)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(9, 4))
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("Search apps...")
                            .desired_width(180.0)
                            .frame(false),
                    );
                });

            for (f, label) in [
                (AppFilter::All, "All"),
                (AppFilter::Contained, "Saved"),
                (AppFilter::Audio, "Audio"),
                (AppFilter::MultiProc, "Multi-Tab"),
            ] {
                let selected = self.filter == f;
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(11.5)
                        .color(if selected { TEXT_PRIMARY } else { TEXT_SECONDARY }),
                )
                .fill(if selected {
                    BG_SURFACE_ELEVATED
                } else {
                    Color32::TRANSPARENT
                })
                .stroke(Stroke::new(
                    1.0,
                    if selected {
                        BORDER_STRONG
                    } else {
                        BORDER_SUBTLE
                    },
                ))
                .corner_radius(CornerRadius::same(7));
                if ui.add(btn).clicked() {
                    self.filter = f;
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                egui::ComboBox::from_id_salt("app_sort")
                    .selected_text(match self.sort {
                        AppSort::Memory => "Sort: Memory",
                        AppSort::Saved => "Sort: RAM Freed",
                        AppSort::Name => "Sort: Name",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.sort, AppSort::Memory, "Memory");
                        ui.selectable_value(&mut self.sort, AppSort::Saved, "RAM Freed");
                        ui.selectable_value(&mut self.sort, AppSort::Name, "Name");
                    });

                let bg_tabs = snap.config.manage_background_browser_tabs;
                if ui
                    .selectable_label(
                        bg_tabs,
                        RichText::new("Idle Tabs")
                            .size(11.5)
                            .color(if bg_tabs { ACCENT_EMERALD } else { TEXT_MUTED }),
                    )
                    .on_hover_text(
                        "Free RAM from quiet background Chrome/Edge/Brave tabs even while your browser is open",
                    )
                    .clicked()
                {
                    let mut cfg = snap.config.clone();
                    cfg.manage_background_browser_tabs = !cfg.manage_background_browser_tabs;
                    self.draft_config.manage_background_browser_tabs =
                        cfg.manage_background_browser_tabs;
                    self.governor.send(WorkerCommand::UpdateConfig(cfg));
                }
            });
        });
    }

    fn render_app_groups(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        let mut groups = group_processes_by_app(
            &snap.summary.processes,
            snap.foreground_pid,
            snap.hovered_pid,
            snap.mode,
        );

        let query = self.search.trim().to_ascii_lowercase();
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

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if groups.is_empty() {
                    Frame::new()
                        .fill(BG_SURFACE)
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(24))
                        .show(ui, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("No matching desktop applications found.")
                                        .size(13.0)
                                        .color(TEXT_SECONDARY),
                                );
                            });
                        });
                    return;
                }

                for group in groups {
                    self.render_single_app_card(ui, &group, max_app_ram, snap);
                    ui.add_space(6.0);
                }
            });
    }

    fn render_single_app_card(
        &mut self,
        ui: &mut egui::Ui,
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

        Frame::new()
            .fill(if expanded {
                BG_SURFACE_ELEVATED
            } else {
                BG_SURFACE
            })
            .stroke(Stroke::new(1.0, border_col))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                // Row 1: App identity (left) + RAM readout & progress bar (right).
                ui.horizontal_wrapped(|ui| {
                    if draw_chevron_button(ui, expanded) {
                        if expanded {
                            self.expanded_apps.remove(&group.exe_key);
                        } else {
                            self.expanded_apps.insert(group.exe_key.clone());
                        }
                    }

                    ui.label(
                        RichText::new(&group.display_name)
                            .size(13.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} · {} proc{}",
                            group.exe_name,
                            group.processes.len(),
                            if group.processes.len() == 1 { "" } else { "s" }
                        ))
                        .size(11.0)
                        .color(TEXT_MUTED),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        draw_app_ram_bar(
                            ui,
                            group.total_current_bytes,
                            group.total_baseline_bytes,
                            max_app_ram,
                        );
                        ui.add_space(6.0);

                        if group.total_saved_bytes > 1024 * 1024 {
                            ui.label(
                                RichText::new(format!(
                                    "(from {})",
                                    format_mem(group.total_baseline_bytes),
                                ))
                                .font(FontId::monospace(10.5))
                                .color(TEXT_MUTED),
                            );
                        }

                        ui.label(
                            RichText::new(format_mem(group.total_current_bytes))
                                .font(FontId::monospace(12.5))
                                .strong()
                                .color(TEXT_PRIMARY),
                        );

                        if saved_pct >= 1.0 {
                            ui.label(
                                RichText::new(format!("-{saved_pct:.0}%"))
                                    .font(FontId::monospace(11.5))
                                    .strong()
                                    .color(ACCENT_EMERALD),
                            );
                        }
                    });
                });

                ui.add_space(4.0);

                // Row 2: Status badges (left) + quick per-app controls (right).
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(24.0);
                    ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);

                    if group.is_focused {
                        pill(ui, "ACTIVE", ACCENT_EMERALD, ACCENT_EMERALD_BG);
                    } else if group.is_hovered && snap.config.unfreeze_on_hover {
                        pill(ui, "HOVER", ACCENT_CYAN, ACCENT_CYAN_BG);
                    }
                    if group.has_work {
                        pill(ui, "BUSY", ACCENT_EMERALD, ACCENT_EMERALD_BG).on_hover_text(
                            "Active download, build, or background job — left untouched by FocusGate",
                        );
                    }
                    if group.has_audio || group.audio_only_count > 0 {
                        pill(ui, "PLAYING AUDIO", ACCENT_CYAN, ACCENT_CYAN_BG);
                        draw_audio_vu_bar(ui, group.max_audio_peak);
                    }
                    if group.hook_attached_count > 0 {
                        let gpu_tag = if group.presents_blocked > 0 {
                            format!("GPU PAUSED ({})", format_count(group.presents_blocked))
                        } else {
                            "GPU READY".into()
                        };
                        pill(ui, &gpu_tag, ACCENT_VIOLET, ACCENT_VIOLET_BG);
                    } else if group.cpu_capped_count > 0 {
                        pill(ui, "CPU LIMITED", ACCENT_AMBER, ACCENT_AMBER_BG);
                    }
                    if group.frozen_count > 0 {
                        let txt = if group.processes.len() > 1 {
                            format!("{} PAUSED", group.frozen_count)
                        } else {
                            "PAUSED".into()
                        };
                        pill(ui, &txt, ACCENT_VIOLET, ACCENT_VIOLET_BG);
                    }
                    if group.trimmed_count > 0 {
                        let txt = if group.processes.len() > 1 {
                            format!("{} SLIMMED", group.trimmed_count)
                        } else {
                            "SLIMMED".into()
                        };
                        pill(ui, &txt, ACCENT_AMBER, ACCENT_AMBER_BG);
                    } else if group.throttled_count > 0 {
                        pill(ui, "SLOWED", ACCENT_AMBER, ACCENT_AMBER_BG);
                    }
                    if group.has_clipboard {
                        pill(ui, "CLIPBOARD", TEXT_SECONDARY, BG_INPUT);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if mini_toggle_chip(
                            ui,
                            "Ignore",
                            rule.exempt,
                            ACCENT_ROSE,
                            ACCENT_ROSE_BG,
                            "Never slow down, free RAM, or pause this app",
                        ) {
                            let mut next = rule.clone();
                            next.exempt = !next.exempt;
                            self.governor.send(WorkerCommand::UpsertAppRule(next));
                        }
                        if mini_toggle_chip(
                            ui,
                            "GPU Saver",
                            rule.allow_gfx_hook,
                            ACCENT_VIOLET,
                            ACCENT_VIOLET_BG,
                            "Allow pausing hidden 3D/video rendering for this app",
                        ) {
                            let mut next = rule.clone();
                            next.allow_gfx_hook = !next.allow_gfx_hook;
                            self.governor.send(WorkerCommand::UpsertAppRule(next));
                        }
                        if mini_toggle_chip(
                            ui,
                            "Pause",
                            rule.allow_freeze,
                            ACCENT_EMERALD,
                            ACCENT_EMERALD_BG,
                            "Allow pausing silent background parts of this app",
                        ) {
                            let mut next = rule.clone();
                            next.allow_freeze = !next.allow_freeze;
                            self.governor.send(WorkerCommand::UpsertAppRule(next));
                        }
                    });
                });

                // Expanded child process table with horizontal scroll protection.
                if expanded {
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);

                    egui::ScrollArea::horizontal()
                        .id_salt(format!("proc_scroll_{}", group.exe_key))
                        .show(ui, |ui| {
                            egui::Grid::new(format!("proc_grid_{}", group.exe_key))
                                .num_columns(7)
                                .spacing(Vec2::new(12.0, 5.0))
                                .striped(true)
                                .show(ui, |ui| {
                                    for hdr in [
                                        "PID", "TYPE", "STATUS", "GPU", "BEFORE", "NOW", "NOTES",
                                    ] {
                                        ui.label(
                                            RichText::new(hdr)
                                                .font(FontId::monospace(10.0))
                                                .color(TEXT_MUTED)
                                                .strong(),
                                        );
                                    }
                                    ui.end_row();

                                    for p in &group.processes {
                                        let shown_state = if snap.mode == EnforceMode::Observe {
                                            p.desired_state
                                        } else {
                                            p.state
                                        };
                                        let (st_fg, st_bg) = state_colors(shown_state);

                                        ui.label(
                                            RichText::new(p.pid.to_string())
                                                .font(FontId::monospace(11.0))
                                                .color(TEXT_SECONDARY),
                                        );
                                        ui.label(
                                            RichText::new(friendly_role_label(p.role))
                                                .font(FontId::monospace(10.5))
                                                .color(TEXT_PRIMARY),
                                        );
                                        pill(ui, friendly_state_label(shown_state), st_fg, st_bg);
                                        match p.gfx_mode {
                                            GfxGateMode::Passthrough => {
                                                ui.label(
                                                    RichText::new("-")
                                                        .font(FontId::monospace(10.5))
                                                        .color(TEXT_MUTED),
                                                );
                                            }
                                            GfxGateMode::NullifyOccluded
                                            | GfxGateMode::NullifyPaced => {
                                                pill(
                                                    ui,
                                                    "PAUSED",
                                                    ACCENT_VIOLET,
                                                    ACCENT_VIOLET_BG,
                                                );
                                            }
                                        }
                                        ui.label(
                                            RichText::new(format_mem(p.baseline_ws_bytes))
                                                .font(FontId::monospace(11.0))
                                                .color(TEXT_MUTED),
                                        );
                                        ui.label(
                                            RichText::new(format_mem(p.working_set_bytes))
                                                .font(FontId::monospace(11.0))
                                                .color(if p.saved_bytes() > 2 * 1024 * 1024 {
                                                    ACCENT_EMERALD
                                                } else {
                                                    TEXT_PRIMARY
                                                }),
                                        );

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
                                        ui.label(
                                            RichText::new(detail.join(" · "))
                                                .size(10.5)
                                                .color(TEXT_SECONDARY),
                                        );
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
    }

    fn render_settings_page(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Settings")
                        .size(17.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                pill(ui, "AUTO-SAVED", ACCENT_EMERALD, ACCENT_EMERALD_BG);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let reset_btn = egui::Button::new(
                        RichText::new("Reset Defaults")
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    )
                    .fill(BG_SURFACE_ELEVATED)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(7));
                    if ui
                        .add(reset_btn)
                        .on_hover_text("Restore recommended default timings, toggles, and app rules")
                        .clicked()
                    {
                        self.draft_config = PolicyConfig::default();
                        self.apply_draft_live();
                        self.governor
                            .send(WorkerCommand::SaveConfig(self.config_path.clone()));
                    }
                });
            });

            ui.add_space(10.0);

            // One-click presets card for instant setup.
            Frame::new()
                .fill(BG_SURFACE)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("QUICK PRESETS")
                            .size(10.5)
                            .strong()
                            .color(TEXT_MUTED),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                        let presets: [(&str, &str, Color32, Color32, fn(&mut PolicyConfig)); 3] = [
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
                        for (name, tip, fg, bg, apply_fn) in presets {
                            let btn = egui::Button::new(
                                RichText::new(name).size(12.0).strong().color(fg),
                            )
                            .fill(bg)
                            .stroke(Stroke::new(1.0, fg.linear_multiply(0.45)))
                            .corner_radius(CornerRadius::same(7));
                            if ui.add(btn).on_hover_text(tip).clicked() {
                                apply_fn(&mut self.draft_config);
                                self.apply_draft_live();
                            }
                        }
                    });
                });

            ui.add_space(10.0);

            let mut changed = false;

            let mut start_with_win = self.start_with_windows;
            let mut startup_toggled = false;

            let render_behavior = |ui: &mut egui::Ui,
                                   cfg: &mut PolicyConfig,
                                   changed: &mut bool,
                                   start_win: &mut bool,
                                   startup_changed: &mut bool| {
                Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("GENERAL")
                                .size(10.5)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(6.0);
                        if ui
                            .checkbox(start_win, "Start FocusGate automatically with Windows")
                            .changed()
                        {
                            *startup_changed = true;
                        }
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

                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(if snap.gfx_dll_available {
                                "GPU Saver helper ready — detaches cleanly whenever turned off."
                            } else {
                                "focusgate_gfx_hook.dll not found next to focusgate-ui.exe."
                            })
                            .size(11.0)
                            .color(if snap.gfx_dll_available {
                                ACCENT_EMERALD
                            } else {
                                ACCENT_AMBER
                            }),
                        );
                    });
            };

            let render_timings = |ui: &mut egui::Ui, cfg: &mut PolicyConfig, changed: &mut bool| {
                Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("TIMINGS")
                                .size(10.5)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(6.0);
                        *changed |= ms_slider(
                            ui,
                            "Wait before slowing down",
                            &mut cfg.throttle_delay_ms,
                            500..=30_000,
                        );
                        *changed |= ms_slider(
                            ui,
                            "Wait before freeing RAM",
                            &mut cfg.trim_delay_ms,
                            1_000..=60_000,
                        );
                        *changed |= ms_slider(
                            ui,
                            "Wait before pausing",
                            &mut cfg.freeze_delay_ms,
                            2_000..=120_000,
                        );
                        *changed |= ms_slider(
                            ui,
                            "Wait before pausing idle tabs",
                            &mut cfg.bg_tab_freeze_delay_ms,
                            1_000..=60_000,
                        );
                        *changed |= ms_slider(
                            ui,
                            "Audio grace period",
                            &mut cfg.audio_holdoff_ms,
                            500..=15_000,
                        );
                        *changed |= ms_slider(
                            ui,
                            "Periodic RAM cleanup",
                            &mut cfg.retrim_interval_ms,
                            5_000..=120_000,
                        );
                    });
            };

            if ui.available_width() >= 780.0 {
                ui.columns(2, |cols| {
                    render_behavior(
                        &mut cols[0],
                        &mut self.draft_config,
                        &mut changed,
                        &mut start_with_win,
                        &mut startup_toggled,
                    );
                    render_timings(&mut cols[1], &mut self.draft_config, &mut changed);
                });
            } else {
                render_behavior(
                    ui,
                    &mut self.draft_config,
                    &mut changed,
                    &mut start_with_win,
                    &mut startup_toggled,
                );
                ui.add_space(8.0);
                render_timings(ui, &mut self.draft_config, &mut changed);
            }

            if startup_toggled {
                if set_start_with_windows_enabled(start_with_win).is_ok() {
                    self.start_with_windows = start_with_win;
                }
            }

            ui.add_space(10.0);

            // Per-App Rules Card.
            Frame::new()
                .fill(BG_SURFACE)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("APP RULES")
                                .size(10.5)
                                .strong()
                                .color(TEXT_MUTED),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("+ Add App").clicked() {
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
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_rule_exe)
                                    .hint_text("e.g. game.exe")
                                    .desired_width(150.0),
                            );
                        });
                    });

                    ui.add_space(8.0);
                    let mut remove_idx: Option<usize> = None;
                    egui::ScrollArea::horizontal().show(ui, |ui| {
                        egui::Grid::new("rules_table")
                            .num_columns(6)
                            .spacing(Vec2::new(14.0, 6.0))
                            .striped(true)
                            .show(ui, |ui| {
                                for h in [
                                    "APP",
                                    "IGNORE",
                                    "ALLOW PAUSE",
                                    "GPU SAVER",
                                    "KEEP ALIVE",
                                    "",
                                ] {
                                    ui.label(
                                        RichText::new(h)
                                            .font(FontId::monospace(10.0))
                                            .color(TEXT_MUTED)
                                            .strong(),
                                    );
                                }
                                ui.end_row();

                                for (idx, rule) in self.draft_config.app_rules.iter_mut().enumerate()
                                {
                                    ui.label(
                                        RichText::new(&rule.exe)
                                            .font(FontId::monospace(11.5))
                                            .color(TEXT_PRIMARY),
                                    );
                                    if ui.checkbox(&mut rule.exempt, "").changed() {
                                        changed = true;
                                    }
                                    if ui.checkbox(&mut rule.allow_freeze, "").changed() {
                                        changed = true;
                                    }
                                    if ui.checkbox(&mut rule.allow_gfx_hook, "").changed() {
                                        changed = true;
                                    }
                                    let mut keep_alive = rule.heartbeat_pulse_ms.is_some();
                                    if ui
                                        .checkbox(&mut keep_alive, "")
                                        .on_hover_text(
                                            "Send a tiny low-RAM pulse every ~28s so chat/music apps (Discord, Slack, Spotify) never disconnect while paused",
                                        )
                                        .changed()
                                    {
                                        rule.heartbeat_pulse_ms =
                                            if keep_alive { Some(28_000) } else { None };
                                        changed = true;
                                    }
                                    if ui
                                        .button(
                                            RichText::new("Remove").size(11.0).color(ACCENT_ROSE),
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

            ui.add_space(8.0);

            // Collapsible Advanced / Developer section (keeps normal UX uncluttered).
            Frame::new()
                .fill(BG_SURFACE)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::CollapsingHeader::new(
                        RichText::new("Advanced: Local Control API & Config Path")
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    )
                    .show(ui, |ui| {
                        ui.add_space(4.0);
                        changed |= ui
                            .checkbox(
                                &mut self.draft_config.api_enabled,
                                "Enable local HTTP+JSON API (127.0.0.1, restart to rebind)",
                            )
                            .changed();
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Port").size(11.5).color(TEXT_SECONDARY));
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
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Config file: {}", self.config_path.display()))
                                .font(FontId::monospace(10.5))
                                .color(TEXT_MUTED),
                        );
                    });
                });

            if changed {
                self.apply_draft_live();
            }
        });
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
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::same(14)))
            .show(ctx, |ui| match self.active_tab {
                PageTab::Monitor => self.render_monitor_page(ui, &snap),
                PageTab::Settings => self.render_settings_page(ui, &snap),
            });

        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

fn responsive_metric_card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    Frame::new()
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_height(88.0);
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) -> egui::Response {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg.linear_multiply(0.35)))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(5, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(9.5).strong().color(fg));
        })
        .response
}

fn mini_toggle_chip(
    ui: &mut egui::Ui,
    label: &str,
    active: bool,
    fg: Color32,
    bg: Color32,
    tooltip: &str,
) -> bool {
    let btn = egui::Button::new(
        RichText::new(label)
            .size(10.5)
            .color(if active { fg } else { TEXT_MUTED }),
    )
    .fill(if active { bg } else { BG_INPUT })
    .stroke(Stroke::new(
        1.0,
        if active {
            fg.linear_multiply(0.45)
        } else {
            BORDER_SUBTLE
        },
    ))
    .corner_radius(CornerRadius::same(6));
    ui.add(btn).on_hover_text(tooltip).clicked()
}

fn state_counter(ui: &mut egui::Ui, dot: Color32, label: &str, count: usize) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 3.2, dot);
        ui.label(
            RichText::new(count.to_string())
                .font(FontId::monospace(13.0))
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.label(RichText::new(label).size(11.0).color(TEXT_SECONDARY));
    });
}

fn draw_chevron_button(ui: &mut egui::Ui, expanded: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::click());
    let col = if resp.hovered() {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    let c = rect.center();
    let pts = if expanded {
        vec![
            Pos2::new(c.x - 4.5, c.y - 2.5),
            Pos2::new(c.x + 4.5, c.y - 2.5),
            Pos2::new(c.x, c.y + 3.5),
        ]
    } else {
        vec![
            Pos2::new(c.x - 2.5, c.y - 4.5),
            Pos2::new(c.x + 3.5, c.y),
            Pos2::new(c.x - 2.5, c.y + 4.5),
        ]
    };
    ui.painter().add(Shape::convex_polygon(pts, col, Stroke::NONE));
    resp.clicked()
}

fn draw_brand_mark(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.45;
    p.circle_filled(c, r, BG_INPUT);
    p.circle_stroke(c, r, Stroke::new(2.0, ACCENT_EMERALD));
    p.circle_stroke(c, r * 0.62, Stroke::new(1.5, ACCENT_VIOLET));
    p.circle_filled(c, r * 0.24, ACCENT_CYAN);
}

fn draw_sparkline(ui: &mut egui::Ui, history: &[HistoryPoint], color: Color32) {
    let desired = Vec2::new(ui.available_width().max(60.0), 28.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();

    painter.rect_filled(rect, CornerRadius::same(5), BG_INPUT);
    if history.len() < 2 {
        return;
    }

    let max_val = history
        .iter()
        .map(|h| h.saved_mb)
        .fold(10.0f32, f32::max);

    let pad = 3.0;
    let inner = rect.shrink(pad);
    let n = history.len();
    let mut line_pts = Vec::with_capacity(n);

    for (i, pt) in history.iter().enumerate() {
        let t = i as f32 / (n - 1) as f32;
        let x = inner.left() + t * inner.width();
        let norm = (pt.saved_mb / max_val).clamp(0.0, 1.0);
        let y = inner.bottom() - norm * inner.height();
        line_pts.push(Pos2::new(x, y));
    }

    let fill_col = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36);
    for w in line_pts.windows(2) {
        let poly = vec![
            w[0],
            w[1],
            Pos2::new(w[1].x, inner.bottom()),
            Pos2::new(w[0].x, inner.bottom()),
        ];
        painter.add(Shape::convex_polygon(poly, fill_col, Stroke::NONE));
    }

    painter.add(Shape::line(line_pts, Stroke::new(1.6, color)));
}

fn draw_state_distribution_bar(ui: &mut egui::Ui, s: &focusgate_core::engine::TickSummary) {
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

    let mut x = rect.left();
    for (frac, col) in segments {
        let w = rect.width() * frac;
        if w >= 1.5 {
            let seg = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(w, rect.height()));
            painter.rect_filled(seg, CornerRadius::same(3), col);
            x += w;
        }
    }
}

fn draw_app_ram_bar(ui: &mut egui::Ui, current: u64, baseline: u64, max_app_ram: u64) {
    let bar_w = 110.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 6.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(3), BG_INPUT);

    let base_frac = (baseline as f32 / max_app_ram as f32).clamp(0.03, 1.0);
    let cur_frac = (current as f32 / max_app_ram as f32).clamp(0.0, base_frac);

    let base_rect = Rect::from_min_size(rect.min, Vec2::new(bar_w * base_frac, rect.height()));
    p.rect_filled(
        base_rect,
        CornerRadius::same(3),
        Color32::from_rgba_unmultiplied(16, 185, 129, 45),
    );

    let cur_rect = Rect::from_min_size(rect.min, Vec2::new(bar_w * cur_frac, rect.height()));
    let fill_col = if baseline > current + 8 * 1024 * 1024 {
        ACCENT_EMERALD
    } else {
        Color32::from_rgb(99, 124, 165)
    };
    p.rect_filled(cur_rect, CornerRadius::same(3), fill_col);
}

fn draw_audio_vu_bar(ui: &mut egui::Ui, peak: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(34.0, 6.0), Sense::hover());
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

fn ms_slider(
    ui: &mut egui::Ui,
    label: &str,
    ms: &mut u64,
    range: std::ops::RangeInclusive<u64>,
) -> bool {
    let mut secs = *ms as f64 / 1000.0;
    let min_s = *range.start() as f64 / 1000.0;
    let max_s = *range.end() as f64 / 1000.0;
    let resp = ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(label).size(11.5).color(TEXT_SECONDARY));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(
                egui::Slider::new(&mut secs, min_s..=max_s)
                    .suffix(" s")
                    .fixed_decimals(1),
            )
            .changed()
        })
        .inner
    });
    if resp.inner {
        *ms = (secs * 1000.0).round() as u64;
        true
    } else {
        false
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

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FocusGate")
            .with_inner_size([1160.0, 760.0])
            .with_min_inner_size([720.0, 500.0])
            .with_icon(build_app_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "FocusGate",
        options,
        Box::new(move |cc| Ok(Box::new(FocusGateApp::new(cc, initial_cfg, config_path)))),
    )
}
