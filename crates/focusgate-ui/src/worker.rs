use focusgate_core::api::{ApiCommand, ApiServer, ApiSnapshot};
use focusgate_core::audio::AudioMonitor;
use focusgate_core::control::{recover_from_ledger, ProcessActuator, WindowsActuator};
use focusgate_core::engine::{ContainmentEngine, ManagedProcessStatus, TickSummary};
use focusgate_core::process::ProcessInspector;
use focusgate_core::window::WindowTracker;
use focusgate_core::{collect_self_protected_pids, now_unix_ms, save_persistent_config};
use focusgate_shared::{AppRule, EnforceMode, PolicyConfig};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const HISTORY_CAPACITY: usize = 120;

#[derive(Debug, Clone)]
pub struct HistoryPoint {
    pub saved_mb: f32,
}

#[derive(Debug, Clone)]
pub struct UiSnapshot {
    pub mode: EnforceMode,
    pub config: PolicyConfig,
    pub summary: TickSummary,
    pub foreground_pid: Option<u32>,
    pub hovered_pid: Option<u32>,
    pub gfx_dll_available: bool,
    pub history: Vec<HistoryPoint>,
    pub api_bound_port: Option<u16>,
    pub status_banner: Option<String>,
}

impl Default for UiSnapshot {
    fn default() -> Self {
        Self {
            mode: EnforceMode::Full,
            config: PolicyConfig::default(),
            summary: TickSummary::default(),
            foreground_pid: None,
            hovered_pid: None,
            gfx_dll_available: false,
            history: Vec::new(),
            api_bound_port: None,
            status_banner: None,
        }
    }
}

pub enum WorkerCommand {
    SetMode(EnforceMode),
    UpdateConfig(PolicyConfig),
    UpsertAppRule(AppRule),
    RemoveAppRule(String),
    UnloadAllHooks,
    ThawAll,
    SaveConfig(PathBuf),
    Shutdown,
}

pub struct GovernorHandle {
    tx: Sender<WorkerCommand>,
    latest: Arc<Mutex<Arc<UiSnapshot>>>,
    _api_server: Option<ApiServer>,
    thread: Option<JoinHandle<()>>,
}

impl GovernorHandle {
    pub fn start(initial_config: PolicyConfig, config_path: PathBuf) -> Self {
        let initial_mode = initial_config.mode;
        let (tx, rx) = mpsc::channel::<WorkerCommand>();
        let hook_dll = resolve_hook_dll_path();
        let gfx_dll_available = hook_dll.is_some();

        let api_snap = Arc::new(Mutex::new(Arc::new(ApiSnapshot {
            mode: initial_mode,
            config: initial_config.clone(),
            summary: TickSummary::default(),
            foreground_pid: None,
            gfx_dll_available,
        })));

        let api_server = if initial_config.api_enabled {
            let api_tx = tx.clone();
            ApiServer::start(initial_config.api_port, api_snap.clone(), move |cmd| {
                let mapped = match cmd {
                    ApiCommand::SetMode(m) => WorkerCommand::SetMode(m),
                    ApiCommand::SetGfxHook(enabled) => {
                        if enabled {
                            // Handled cleanly inside worker by toggling enable_gfx_hook.
                            WorkerCommand::UpsertAppRule(AppRule {
                                exe: "__api_enable_gfx__".into(),
                                exempt: false,
                                allow_freeze: true,
                                allow_gfx_hook: true,
                                freeze_delay_ms: None,
                                heartbeat_pulse_ms: None,
                            })
                        } else {
                            WorkerCommand::UnloadAllHooks
                        }
                    }
                    ApiCommand::UpsertRule(rule) => WorkerCommand::UpsertAppRule(rule),
                    ApiCommand::RemoveRule(exe) => WorkerCommand::RemoveAppRule(exe),
                    ApiCommand::UpdateConfig(cfg) => WorkerCommand::UpdateConfig(cfg),
                    ApiCommand::ThawAll => WorkerCommand::ThawAll,
                    ApiCommand::UnloadHooks => WorkerCommand::UnloadAllHooks,
                };
                let _ = api_tx.send(mapped);
            })
            .ok()
        } else {
            None
        };
        let api_bound_port = api_server.as_ref().map(|s| s.port());

        let initial_snap = Arc::new(UiSnapshot {
            mode: initial_mode,
            config: initial_config.clone(),
            gfx_dll_available,
            api_bound_port,
            ..Default::default()
        });
        let latest = Arc::new(Mutex::new(initial_snap));
        let latest_bg = latest.clone();

        let thread = thread::Builder::new()
            .name("focusgate-governor".into())
            .spawn(move || {
                run_worker_loop(
                    initial_config,
                    config_path,
                    hook_dll,
                    api_bound_port,
                    rx,
                    latest_bg,
                    api_snap,
                );
            })
            .ok();

        Self {
            tx,
            latest,
            _api_server: api_server,
            thread,
        }
    }

    pub fn snapshot(&self) -> Arc<UiSnapshot> {
        self.latest
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }
}

impl Drop for GovernorHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(WorkerCommand::Shutdown);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn resolve_hook_dll_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join("focusgate_gfx_hook.dll");
    if candidate.exists() {
        Some(candidate)
    } else {
        None
    }
}

const BANNER_TTL_MS: u64 = 4_000;

fn set_banner(banner: &mut Option<(String, u64)>, msg: impl Into<String>) {
    *banner = Some((msg.into(), now_unix_ms().saturating_add(BANNER_TTL_MS)));
}

fn apply_worker_command(
    cmd: WorkerCommand,
    engine: &mut ContainmentEngine,
    actuator: &mut WindowsActuator,
    config_path: &Path,
    banner: &mut Option<(String, u64)>,
) -> bool {
    match cmd {
        WorkerCommand::Shutdown => return true,
        WorkerCommand::SetMode(new_mode) => {
            let prev_mode = engine.mode;
            engine.mode = new_mode;
            engine.config.mode = new_mode;
            if new_mode == EnforceMode::Observe && prev_mode != EnforceMode::Observe {
                engine.restore_all_tracked(now_unix_ms(), actuator);
                set_banner(banner, "Switched to Monitor mode — all apps restored.");
            } else {
                *banner = None;
            }
            let _ = save_persistent_config(config_path, &engine.config);
        }
        WorkerCommand::UpdateConfig(new_cfg) => {
            let disabled_hook = engine.config.enable_gfx_hook && !new_cfg.enable_gfx_hook;
            let enabled_hook = !engine.config.enable_gfx_hook && new_cfg.enable_gfx_hook;
            let new_mode = new_cfg.mode;
            let prev_mode = engine.mode;
            engine.config = new_cfg;
            engine.mode = new_mode;
            if new_mode == EnforceMode::Observe && prev_mode != EnforceMode::Observe {
                engine.restore_all_tracked(now_unix_ms(), actuator);
            }
            if disabled_hook {
                actuator.unload_all_gfx_hooks();
                set_banner(banner, "GPU Saver turned off — all apps restored.");
            } else if enabled_hook {
                set_banner(banner, "GPU Saver enabled.");
            }
            let _ = save_persistent_config(config_path, &engine.config);
        }
        WorkerCommand::UnloadAllHooks => {
            engine.config.enable_gfx_hook = false;
            actuator.unload_all_gfx_hooks();
            set_banner(banner, "GPU Saver detached from all running apps.");
            let _ = save_persistent_config(config_path, &engine.config);
        }
        WorkerCommand::UpsertAppRule(rule) => {
            if rule.exe == "__api_enable_gfx__" {
                engine.config.enable_gfx_hook = true;
                set_banner(banner, "GPU Saver enabled.");
            } else if let Some(existing) = engine
                .config
                .app_rules
                .iter_mut()
                .find(|r| r.exe.eq_ignore_ascii_case(&rule.exe))
            {
                let was_exempt = existing.exempt;
                let now_exempt = rule.exempt;
                let exe = rule.exe.clone();
                *existing = rule;
                if !was_exempt && now_exempt {
                    set_banner(
                        banner,
                        format!("Ignored {exe} — find it under Ignored anytime to restore."),
                    );
                } else if was_exempt && !now_exempt {
                    set_banner(banner, format!("Restored {exe} to active management."));
                }
            } else {
                let now_exempt = rule.exempt;
                let exe = rule.exe.clone();
                engine.config.app_rules.push(rule);
                if now_exempt {
                    set_banner(
                        banner,
                        format!("Ignored {exe} — find it under Ignored anytime to restore."),
                    );
                }
            }
            let _ = save_persistent_config(config_path, &engine.config);
        }
        WorkerCommand::RemoveAppRule(exe) => {
            engine
                .config
                .app_rules
                .retain(|r| !r.exe.eq_ignore_ascii_case(&exe));
            let _ = save_persistent_config(config_path, &engine.config);
        }
        WorkerCommand::ThawAll => {
            engine.restore_all_tracked(now_unix_ms(), actuator);
            let _ = recover_from_ledger();
            set_banner(banner, "All apps woken and restored to normal.");
        }
        WorkerCommand::SaveConfig(path) => match save_persistent_config(&path, &engine.config) {
            Ok(_) => {
                set_banner(banner, "Settings saved.");
            }
            Err(e) => {
                set_banner(banner, format!("Failed to save settings: {e}"));
            }
        },
    }
    false
}

fn run_worker_loop(
    initial_config: PolicyConfig,
    config_path: PathBuf,
    hook_dll: Option<PathBuf>,
    api_bound_port: Option<u16>,
    rx: Receiver<WorkerCommand>,
    latest: Arc<Mutex<Arc<UiSnapshot>>>,
    api_snap_store: Arc<Mutex<Arc<ApiSnapshot>>>,
) {
    let mut banner: Option<(String, u64)> = None;
    if let Ok(recovered) = recover_from_ledger() {
        if recovered > 0 {
            set_banner(
                &mut banner,
                format!("Recovered {recovered} app(s) from a previous interrupted session."),
            );
        }
    }

    let gfx_dll_available = hook_dll.is_some();
    let windows = WindowTracker::start();
    let mut inspector = ProcessInspector::default();
    let mut audio = AudioMonitor::new();

    let init_procs = inspector.snapshot(&HashSet::new());
    let self_pids = collect_self_protected_pids(&init_procs);

    let initial_mode = initial_config.mode;
    let mut engine = ContainmentEngine::new(initial_config, initial_mode, self_pids);
    engine.load_persisted_baselines();
    let mut actuator = WindowsActuator::new(hook_dll);
    let mut history: VecDeque<HistoryPoint> = VecDeque::with_capacity(HISTORY_CAPACITY);
    let mut last_baseline_save_ms = 0u64;

    'main: loop {
        while let Ok(cmd) = rx.try_recv() {
            if apply_worker_command(cmd, &mut engine, &mut actuator, &config_path, &mut banner) {
                break 'main;
            }
        }

        let now = now_unix_ms();
        let managed = engine.managed_pids();
        let win_snap = windows.snapshot();
        let proc_snap = inspector.snapshot(&managed);
        let audio_snap = audio.poll(
            now,
            engine.config.audio_peak_threshold,
            engine.config.audio_holdoff_ms,
        );

        let summary = engine.step(now, &win_snap, &proc_snap, &audio_snap, &mut actuator);
        if now.saturating_sub(last_baseline_save_ms) >= 5_000 {
            engine.save_persisted_baselines();
            last_baseline_save_ms = now;
        }

        if history.len() >= HISTORY_CAPACITY {
            history.pop_front();
        }
        history.push_back(HistoryPoint {
            saved_mb: summary.total_saved_bytes as f32 / (1024.0 * 1024.0),
        });

        let api_snap = Arc::new(ApiSnapshot {
            mode: engine.mode,
            config: engine.config.clone(),
            summary: summary.clone(),
            foreground_pid: win_snap.foreground_pid,
            gfx_dll_available,
        });
        if let Ok(mut g) = api_snap_store.lock() {
            *g = api_snap;
        }

        if let Some((_, expires_at)) = &banner {
            if now >= *expires_at {
                banner = None;
            }
        }

        let snap = Arc::new(UiSnapshot {
            mode: engine.mode,
            config: engine.config.clone(),
            summary,
            foreground_pid: win_snap.foreground_pid,
            hovered_pid: win_snap.hovered_pid,
            gfx_dll_available,
            history: history.iter().cloned().collect(),
            api_bound_port,
            status_banner: banner.as_ref().map(|(m, _)| m.clone()),
        });
        if let Ok(mut guard) = latest.lock() {
            *guard = snap;
        }

        // Wake in <1ms on WinEvent focus change, or <25ms when cursor hovers onto a new window!
        let last_hovered = win_snap.hovered_pid;
        let poll_ms = engine.config.poll_interval_ms.clamp(100, 1500);
        let mut waited = 0u64;
        while waited < poll_ms {
            if windows.wait_for_event_or_timeout(Duration::from_millis(15)) {
                break;
            }
            if engine.config.unfreeze_on_hover {
                let cur_hovered = WindowTracker::query_hovered_pid();
                if cur_hovered != last_hovered && cur_hovered.is_some() {
                    break;
                }
            }
            match rx.try_recv() {
                Ok(cmd) => {
                    if apply_worker_command(
                        cmd,
                        &mut engine,
                        &mut actuator,
                        &config_path,
                        &mut banner,
                    ) {
                        break 'main;
                    }
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    waited += 15;
                }
                Err(mpsc::TryRecvError::Disconnected) => break 'main,
            }
        }
    }

    let _ = save_persistent_config(&config_path, &engine.config);
    engine.save_persisted_baselines();
    engine.restore_all_tracked(now_unix_ms(), &mut actuator);
}

#[derive(Debug, Clone)]
pub struct AppGroupView {
    pub exe_key: String,
    pub exe_name: String,
    pub display_name: String,
    pub processes: Vec<ManagedProcessStatus>,
    pub total_baseline_bytes: u64,
    pub total_current_bytes: u64,
    pub total_commit_bytes: u64,
    pub total_saved_bytes: u64,
    pub frozen_count: usize,
    pub trimmed_count: usize,
    pub throttled_count: usize,
    pub audio_only_count: usize,
    pub active_count: usize,
    pub gfx_nullified_count: usize,
    pub hook_attached_count: usize,
    pub cig_blocked_count: usize,
    pub cpu_capped_count: usize,
    pub presents_blocked: u64,
    pub vram_trims: u64,
    pub max_audio_peak: f32,
    pub has_audio: bool,
    pub has_work: bool,
    pub has_clipboard: bool,
    pub is_focused: bool,
    pub is_hovered: bool,
}

pub fn group_processes_by_app(
    processes: &[ManagedProcessStatus],
    fg_pid: Option<u32>,
    hovered_pid: Option<u32>,
    mode: EnforceMode,
) -> Vec<AppGroupView> {
    use std::collections::HashMap;
    let mut map: HashMap<String, AppGroupView> = HashMap::new();

    for p in processes {
        let key = p.exe_name.to_ascii_lowercase();
        let entry = map.entry(key.clone()).or_insert_with(|| AppGroupView {
            exe_key: key,
            exe_name: p.exe_name.clone(),
            display_name: prettify_exe_name(&p.exe_name),
            processes: Vec::new(),
            total_baseline_bytes: 0,
            total_current_bytes: 0,
            total_commit_bytes: 0,
            total_saved_bytes: 0,
            frozen_count: 0,
            trimmed_count: 0,
            throttled_count: 0,
            audio_only_count: 0,
            active_count: 0,
            gfx_nullified_count: 0,
            hook_attached_count: 0,
            cig_blocked_count: 0,
            cpu_capped_count: 0,
            presents_blocked: 0,
            vram_trims: 0,
            max_audio_peak: 0.0,
            has_audio: false,
            has_work: false,
            has_clipboard: false,
            is_focused: false,
            is_hovered: false,
        });

        let shown = if mode == EnforceMode::Observe {
            p.desired_state
        } else {
            p.state
        };

        entry.total_baseline_bytes += p.baseline_ws_bytes;
        entry.total_current_bytes += p.working_set_bytes;
        entry.total_commit_bytes += p.commit_bytes;
        entry.total_saved_bytes += p.saved_bytes();
        match shown {
            focusgate_shared::ContainmentState::Active => entry.active_count += 1,
            focusgate_shared::ContainmentState::AudioOnly => entry.audio_only_count += 1,
            focusgate_shared::ContainmentState::Throttled => entry.throttled_count += 1,
            focusgate_shared::ContainmentState::Trimmed => entry.trimmed_count += 1,
            focusgate_shared::ContainmentState::Frozen => entry.frozen_count += 1,
        }
        if p.gfx_mode != focusgate_shared::GfxGateMode::Passthrough {
            entry.gfx_nullified_count += 1;
        }
        if let Some(h) = p.hook {
            if h.attached {
                entry.hook_attached_count += 1;
            }
            if h.cig_blocked {
                entry.cig_blocked_count += 1;
            }
            if h.cpu_capped {
                entry.cpu_capped_count += 1;
            }
            entry.presents_blocked += h.presents_blocked;
            entry.vram_trims += h.vram_trims;
        }
        if p.audio_active {
            entry.has_audio = true;
        }
        if p.is_work_active {
            entry.has_work = true;
        }
        if p.audio_peak > entry.max_audio_peak {
            entry.max_audio_peak = p.audio_peak;
        }
        if p.is_clipboard_owner {
            entry.has_clipboard = true;
        }
        if fg_pid == Some(p.pid) || fg_pid == Some(p.app_root_pid) {
            entry.is_focused = true;
        }
        if hovered_pid == Some(p.pid) || hovered_pid == Some(p.app_root_pid) {
            entry.is_hovered = true;
        }
        entry.processes.push(p.clone());
    }

    let mut groups: Vec<AppGroupView> = map.into_values().collect();
    for g in &mut groups {
        g.processes
            .sort_by(|a, b| b.baseline_ws_bytes.cmp(&a.baseline_ws_bytes));
    }
    groups
}

fn prettify_exe_name(exe: &str) -> String {
    let lower = exe.to_ascii_lowercase();
    match lower.as_str() {
        "chrome.exe" => "Google Chrome".into(),
        "msedge.exe" => "Microsoft Edge".into(),
        "brave.exe" => "Brave Browser".into(),
        "firefox.exe" => "Mozilla Firefox".into(),
        "discord.exe" => "Discord".into(),
        "discordptb.exe" => "Discord PTB".into(),
        "discordcanary.exe" => "Discord Canary".into(),
        "spotify.exe" => "Spotify".into(),
        "slack.exe" => "Slack".into(),
        "code.exe" => "VS Code".into(),
        "cursor.exe" => "Cursor".into(),
        "notion.exe" => "Notion".into(),
        "obsidian.exe" => "Obsidian".into(),
        "stremio-shell-ng.exe" | "stremio.exe" => "Stremio".into(),
        "steamwebhelper.exe" | "steam.exe" => "Steam".into(),
        _ => {
            let stem = exe
                .strip_suffix(".exe")
                .or_else(|| exe.strip_suffix(".EXE"))
                .unwrap_or(exe);
            let mut chars = stem.chars();
            match chars.next() {
                None => exe.to_string(),
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            }
        }
    }
}
