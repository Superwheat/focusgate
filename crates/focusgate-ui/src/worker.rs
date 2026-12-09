use focusgate_core::api::{ApiCommand, ApiServer, ApiSnapshot};
use focusgate_core::audio::AudioMonitor;
use focusgate_core::control::{recover_from_ledger, ProcessActuator, WindowsActuator};
use focusgate_core::engine::{ContainmentEngine, ManagedProcessStatus, TickSummary};
use focusgate_core::process::ProcessInspector;
use focusgate_core::usage::{
    system_cpu_times, CpuSample, CpuTracker, FreeFloor, GpuSample, GpuSampler, GpuUse,
};
use focusgate_core::window::WindowTracker;
use focusgate_core::{collect_self_protected_pids, now_unix_ms, save_persistent_config};
use focusgate_shared::{AppRule, ContainmentState, EnforceMode, GfxGateMode, PolicyConfig};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const HISTORY_CAPACITY: usize = 120;

/// The window stops counting as watched this long after its last frame.
const WATCHED_FOR_MS: u64 = 3_000;

/// One second of what background apps were using.
#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryPoint {
    pub ram_mb: f32,
    pub cpu_pct: f32,
    pub gpu_pct: f32,
}

/// Live CPU and GPU readings per process, and what limited processes are saving.
#[derive(Debug, Clone, Default)]
pub struct UsageView {
    pub cpu: Arc<CpuSample>,
    pub gpu: Arc<GpuSample>,
    pub cpu_saved: Arc<HashMap<u32, f32>>,
    pub gpu_saved: Arc<HashMap<u32, f32>>,
}

/// Whether a process is held back in its CPU use and in its GPU use: `(cpu, gpu)`.
pub fn limited(p: &ManagedProcessStatus) -> (bool, bool) {
    let paused = p.state == ContainmentState::Frozen;
    let capped = p.hook.is_some_and(|h| h.cpu_capped);
    (
        paused || capped,
        paused || p.gfx_mode != GfxGateMode::Passthrough,
    )
}

impl UsageView {
    pub fn cpu_saved_of(&self, pid: u32) -> f32 {
        self.cpu_saved.get(&pid).copied().unwrap_or(0.0)
    }

    pub fn gpu_saved_of(&self, pid: u32) -> f32 {
        self.gpu_saved.get(&pid).copied().unwrap_or(0.0)
    }

    pub fn cpu_of(&self, pid: u32) -> f32 {
        self.cpu.by_pid.get(&pid).copied().unwrap_or(0.0)
    }

    pub fn gpu_of(&self, pid: u32) -> GpuUse {
        self.gpu.by_pid.get(&pid).copied().unwrap_or_default()
    }
}

/// What every managed app except the one in use is costing right now.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BackgroundTotals {
    pub apps: usize,
    pub ram_bytes: u64,
    pub cpu_pct: f32,
    pub gpu_pct: f32,
    pub vram_bytes: u64,
    /// CPU and GPU that limited apps would be using otherwise, over every managed app.
    pub cpu_saved_pct: f32,
    pub gpu_saved_pct: f32,
}

/// Sums the background apps: every managed process whose app is not the one in the foreground.
/// GPU load is capped at the whole machine's, since per-process figures of different engines
/// do not add up.
pub fn background_totals(
    processes: &[ManagedProcessStatus],
    fg_pid: Option<u32>,
    usage: &UsageView,
) -> BackgroundTotals {
    let in_use: HashSet<String> = processes
        .iter()
        .filter(|p| fg_pid == Some(p.pid) || fg_pid == Some(p.app_root_pid))
        .map(|p| p.exe_name.to_ascii_lowercase())
        .collect();
    let mut t = BackgroundTotals::default();
    let mut apps: HashSet<String> = HashSet::new();
    for p in processes {
        t.cpu_saved_pct += usage.cpu_saved_of(p.pid);
        t.gpu_saved_pct += usage.gpu_saved_of(p.pid);
        let key = p.exe_name.to_ascii_lowercase();
        if in_use.contains(&key) {
            continue;
        }
        t.ram_bytes += p.working_set_bytes.saturating_add(p.live_cryo_store_bytes);
        t.cpu_pct += usage.cpu_of(p.pid);
        let gpu = usage.gpu_of(p.pid);
        t.gpu_pct += gpu.pct;
        t.vram_bytes += gpu.dedicated_bytes;
        apps.insert(key);
    }
    t.apps = apps.len();
    t.cpu_pct = t.cpu_pct.min(100.0);
    t.cpu_saved_pct = t.cpu_saved_pct.min(100.0);
    t.gpu_saved_pct = t.gpu_saved_pct.min(100.0);
    t.gpu_pct = t.gpu_pct.min(usage.gpu.system_pct.max(0.0)).min(100.0);
    t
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
    pub usage: UsageView,
    pub background: BackgroundTotals,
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
            usage: UsageView::default(),
            background: BackgroundTotals::default(),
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

/// Whether FocusGate's own window can be seen, and how to make it draw again when it can.
#[derive(Clone, Default)]
struct OwnWindow {
    hidden: Arc<AtomicBool>,
    repaint: Arc<OnceLock<eframe::egui::Context>>,
}

pub struct GovernorHandle {
    tx: Sender<WorkerCommand>,
    latest: Arc<Mutex<Arc<UiSnapshot>>>,
    /// When the window last drew a frame; CPU and GPU are only measured while it is watched.
    watched_ms: Arc<AtomicU64>,
    own_window: OwnWindow,
    _api_server: Option<ApiServer>,
    thread: Option<JoinHandle<()>>,
}

impl GovernorHandle {
    /// A handle that governs nothing and always shows `snapshot`: for drawing the window with
    /// made-up data, never touching a real app.
    pub fn preview(snapshot: UiSnapshot) -> Self {
        let (tx, _rx) = mpsc::channel::<WorkerCommand>();
        Self {
            tx,
            latest: Arc::new(Mutex::new(Arc::new(snapshot))),
            watched_ms: Arc::default(),
            own_window: OwnWindow::default(),
            _api_server: None,
            thread: None,
        }
    }

    /// Tells the governor the window is on screen and drawing.
    pub fn watched(&self) {
        self.watched_ms.store(now_unix_ms(), Ordering::Relaxed);
    }

    /// The window is minimized or fully covered by other windows, so drawing it shows nothing
    /// and only takes graphics card time from whatever is in front (a game, usually). The
    /// governor asks `ctx` for a frame the moment the window can be seen again.
    pub fn window_hidden(&self, ctx: &eframe::egui::Context) -> bool {
        self.own_window.repaint.get_or_init(|| ctx.clone());
        self.own_window.hidden.load(Ordering::Relaxed)
    }

    pub fn start(initial_config: PolicyConfig, config_path: PathBuf) -> Self {
        let initial_config = initial_config.keep_memory_in_ram();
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
        let watched_ms = Arc::new(AtomicU64::new(0));
        let watched_bg = watched_ms.clone();
        let own_window = OwnWindow::default();
        let own_window_bg = own_window.clone();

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
                    watched_bg,
                    own_window_bg,
                );
            })
            .ok();

        Self {
            tx,
            latest,
            watched_ms,
            own_window,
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
            let new_cfg = new_cfg.keep_memory_in_ram();
            let disabled_hook = engine.config.enable_gfx_hook && !new_cfg.enable_gfx_hook;
            let enabled_hook = !engine.config.enable_gfx_hook && new_cfg.enable_gfx_hook;
            let disabled_live_cryo = engine.config.compress_live_tabs && !new_cfg.compress_live_tabs;
            let new_mode = new_cfg.mode;
            let prev_mode = engine.mode;
            engine.config = new_cfg;
            engine.mode = new_mode;
            if new_mode == EnforceMode::Observe && prev_mode != EnforceMode::Observe {
                engine.restore_all_tracked(now_unix_ms(), actuator);
            }
            if disabled_live_cryo {
                actuator.live_cryo_detach_all();
                set_banner(banner, "Live tab compression turned off — all tabs restored.");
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
    watched_ms: Arc<AtomicU64>,
    own_window: OwnWindow,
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
    let mut session_paused = false;
    let mut cpu = CpuTracker::new();
    let gpu = GpuSampler::start();
    let mut usage = UsageView::default();
    let mut cpu_floor = FreeFloor::default();
    let mut gpu_floor = FreeFloor::default();
    let mut gpu_seq = 0u64;

    'main: loop {
        while let Ok(cmd) = rx.try_recv() {
            if apply_worker_command(cmd, &mut engine, &mut actuator, &config_path, &mut banner) {
                break 'main;
            }
        }

        // Windows is logging off / shutting down: hand every app back and manage nothing until
        // the shutdown is either carried out (we get terminated) or cancelled.
        if crate::session::pause_requested() {
            if !session_paused {
                engine.restore_all_tracked(now_unix_ms(), &mut actuator);
                session_paused = true;
                crate::session::set_pause_applied(true);
            }
            thread::sleep(Duration::from_millis(25));
            continue;
        }
        if session_paused {
            session_paused = false;
            crate::session::set_pause_applied(false);
        }

        let now = now_unix_ms();
        let urgent_pids = windows.take_urgent_wake_pids();
        if !urgent_pids.is_empty() {
            engine.urgent_wake_for_pids(&urgent_pids, now, &mut actuator);
        }
        let win_snap = windows.snapshot();
        let hidden = !win_snap.visible_pids.contains(&std::process::id());
        if own_window.hidden.swap(hidden, Ordering::Relaxed) && !hidden {
            if let Some(ctx) = own_window.repaint.get() {
                ctx.request_repaint();
            }
        }
        engine.urgent_wake_for_windows(&win_snap, now, &mut actuator);
        let managed = engine.managed_pids();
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

        // CPU and GPU are read once a second whether or not the window is open: what an app
        // saves while limited is measured against what it used just before.
        let watched = now.saturating_sub(watched_ms.load(Ordering::Relaxed)) < WATCHED_FOR_MS;
        gpu.set_watched(watched);
        gpu.keep_alive();
        let tick = Instant::now();
        let new_second = cpu.due(tick);
        if new_second {
            cpu.record(
                tick,
                proc_snap.by_pid.iter().map(|(pid, info)| (*pid, info.cpu_time_100ns)),
                system_cpu_times(),
            );
            let cpu_now = cpu.sample();
            let gpu_now = gpu.latest();
            let new_gpu = gpu_now.available && gpu_now.seq != gpu_seq;
            gpu_seq = gpu_now.seq;
            let mut cpu_saved = HashMap::new();
            let mut gpu_saved = HashMap::new();
            for p in &summary.processes {
                let (cpu_limited, gpu_limited) = limited(p);
                if let Some(&share) = cpu_now.by_pid.get(&p.pid) {
                    if cpu_limited {
                        let saved = cpu_floor.saved(p.pid, share);
                        if saved > 0.0 {
                            cpu_saved.insert(p.pid, saved);
                        }
                    } else {
                        cpu_floor.record_free(p.pid, share);
                    }
                }
                if gpu_now.available {
                    let share = gpu_now.by_pid.get(&p.pid).map_or(0.0, |u| u.pct);
                    if gpu_limited {
                        let saved = gpu_floor.saved(p.pid, share);
                        if saved > 0.0 {
                            gpu_saved.insert(p.pid, saved);
                        }
                    } else if new_gpu {
                        gpu_floor.record_free(p.pid, share);
                    }
                }
            }
            cpu_floor.retain(|pid| proc_snap.by_pid.contains_key(&pid));
            gpu_floor.retain(|pid| proc_snap.by_pid.contains_key(&pid));
            usage = UsageView {
                cpu: cpu_now,
                gpu: gpu_now,
                cpu_saved: Arc::new(cpu_saved),
                gpu_saved: Arc::new(gpu_saved),
            };
        }
        let background = background_totals(&summary.processes, win_snap.foreground_pid, &usage);
        if new_second {
            if history.len() >= HISTORY_CAPACITY {
                history.pop_front();
            }
            history.push_back(HistoryPoint {
                ram_mb: background.ram_bytes as f32 / (1024.0 * 1024.0),
                cpu_pct: background.cpu_pct,
                gpu_pct: background.gpu_pct,
            });
        }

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
            usage: usage.clone(),
            background,
            api_bound_port,
            status_banner: banner.as_ref().map(|(m, _)| m.clone()),
        });
        if let Ok(mut guard) = latest.lock() {
            *guard = snap;
        }

        // Wake in <1ms on WinEvent focus change, or <10-15ms on hover/cursor/input!
        let last_hovered = win_snap.hovered_pid;
        let last_tray_hovered = win_snap.tray_hovered;
        let last_cursor_pos = win_snap.cursor_pos;
        let last_input_tick = win_snap.last_input_tick;
        let live_cryo_watch = engine.has_live_cryo_compressed();
        let step_ms = if live_cryo_watch { 8 } else { 15 };
        let poll_ms = engine.config.poll_interval_ms.clamp(100, 1500);
        let mut waited = 0u64;
        while waited < poll_ms {
            if windows.wait_for_event_or_timeout(Duration::from_millis(step_ms)) {
                break;
            }
            if crate::session::pause_requested() {
                break;
            }
            if live_cryo_watch {
                let (cur_hovered, cur_pos) = WindowTracker::query_cursor_and_hover();
                let cur_input_tick = WindowTracker::query_last_input_tick();
                let cursor_moved = cur_pos != last_cursor_pos;
                let hover_entered = cur_hovered != last_hovered && cur_hovered.is_some();
                let input_changed =
                    cur_input_tick != 0 && last_input_tick != 0 && cur_input_tick != last_input_tick;
                if cursor_moved || hover_entered || input_changed {
                    let wake_fg = if input_changed {
                        win_snap.foreground_pid
                    } else {
                        None
                    };
                    let _ = engine.urgent_thaw_live_cryo_for_input(
                        wake_fg,
                        cur_hovered,
                        now_unix_ms(),
                        &mut actuator,
                    );
                    break;
                }
                if engine.config.unfreeze_on_hover
                    && !last_tray_hovered
                    && WindowTracker::query_tray_hovered()
                {
                    break;
                }
            } else if engine.config.unfreeze_on_hover {
                let cur_hovered = WindowTracker::query_hovered_pid();
                if cur_hovered != last_hovered && cur_hovered.is_some() {
                    break;
                }
                // The cursor reached the tray icons: wake the apps behind them now.
                if !last_tray_hovered && WindowTracker::query_tray_hovered() {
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
                    waited += step_ms;
                }
                Err(mpsc::TryRecvError::Disconnected) => break 'main,
            }
        }
    }

    let _ = save_persistent_config(&config_path, &engine.config);
    engine.save_persisted_baselines();
    engine.restore_all_tracked(now_unix_ms(), &mut actuator);
}

#[derive(Debug, Clone, Default)]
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
    pub parked_threads: usize,
    pub presents_blocked: u64,
    pub vram_trims: u64,
    pub mem_pressure_pulses: u64,
    pub cpu_pct: f32,
    pub gpu_pct: f32,
    pub vram_bytes: u64,
    pub cpu_saved_pct: f32,
    pub gpu_saved_pct: f32,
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
    usage: &UsageView,
) -> Vec<AppGroupView> {
    use std::collections::HashMap;
    let mut map: HashMap<String, AppGroupView> = HashMap::new();

    for p in processes {
        let key = p.exe_name.to_ascii_lowercase();
        let entry = map.entry(key.clone()).or_insert_with(|| AppGroupView {
            exe_key: key,
            exe_name: p.exe_name.clone(),
            display_name: prettify_exe_name(&p.exe_name),
            ..AppGroupView::default()
        });

        let shown = if mode == EnforceMode::Observe {
            p.desired_state
        } else {
            p.state
        };

        entry.total_baseline_bytes += p.baseline_ws_bytes;
        entry.total_current_bytes += p.working_set_bytes.saturating_add(p.live_cryo_store_bytes);
        entry.total_commit_bytes += p.commit_bytes.saturating_add(p.live_cryo_store_bytes);
        entry.total_saved_bytes += p.saved_bytes();
        entry.cpu_pct += usage.cpu_of(p.pid);
        let gpu = usage.gpu_of(p.pid);
        entry.gpu_pct = (entry.gpu_pct + gpu.pct).min(100.0);
        entry.vram_bytes += gpu.dedicated_bytes;
        entry.cpu_saved_pct += usage.cpu_saved_of(p.pid);
        entry.gpu_saved_pct = (entry.gpu_saved_pct + usage.gpu_saved_of(p.pid)).min(100.0);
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
        entry.parked_threads += p.parked_threads;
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
            entry.mem_pressure_pulses += h.mem_pressure_pulses;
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

#[cfg(test)]
mod background_tests {
    use super::*;
    use focusgate_shared::{ContainmentState, GfxGateMode, ProcessRole};

    fn proc(pid: u32, root: u32, exe: &str, ws_mb: u64) -> ManagedProcessStatus {
        ManagedProcessStatus {
            pid,
            app_root_pid: root,
            exe_name: exe.to_string(),
            role: ProcessRole::NativeApp,
            state: ContainmentState::Active,
            desired_state: ContainmentState::Active,
            gfx_mode: GfxGateMode::Passthrough,
            working_set_bytes: ws_mb * 1024 * 1024,
            baseline_ws_bytes: ws_mb * 1024 * 1024,
            commit_bytes: 0,
            audio_peak: 0.0,
            audio_active: false,
            is_work_active: false,
            is_clipboard_owner: false,
            parked_threads: 0,
            hook: None,
            live_cryo_attached: false,
            live_cryo_compressed_bytes: 0,
            live_cryo_store_bytes: 0,
        }
    }

    #[test]
    fn the_app_in_use_is_left_out_of_the_background_totals() {
        // Chrome is in the foreground through one of its processes; every process sharing its
        // name counts as in use, also one started separately.
        let procs = [
            proc(10, 10, "chrome.exe", 300),
            proc(11, 10, "chrome.exe", 500),
            proc(12, 12, "Chrome.exe", 100),
            proc(20, 20, "discord.exe", 200),
            proc(21, 20, "discord.exe", 50),
            proc(30, 30, "spotify.exe", 330),
        ];
        let mut cpu = CpuSample::default();
        let mut gpu = GpuSample { available: true, system_pct: 12.0, ..GpuSample::default() };
        for (pid, c, g, vram_mb) in [(11, 9.0, 30.0, 400), (20, 1.5, 10.0, 64), (30, 0.5, 6.0, 16)] {
            cpu.by_pid.insert(pid, c);
            gpu.by_pid.insert(pid, GpuUse { pct: g, dedicated_bytes: vram_mb * 1024 * 1024 });
        }
        let usage = UsageView {
            cpu: Arc::new(cpu),
            gpu: Arc::new(gpu),
            cpu_saved: Arc::new(HashMap::from([(11, 4.0), (21, 2.5)])),
            gpu_saved: Arc::new(HashMap::from([(21, 3.0)])),
        };

        let t = background_totals(&procs, Some(11), &usage);
        assert_eq!(t.apps, 2);
        assert_eq!(t.ram_bytes, 580 * 1024 * 1024);
        assert_eq!(t.cpu_pct, 2.0);
        assert_eq!(t.vram_bytes, 80 * 1024 * 1024);
        // 10 + 6 from two processes, but the whole machine's busiest engine is at 12.
        assert_eq!(t.gpu_pct, 12.0);
        // Savings count over every managed app, the one in use included.
        assert_eq!(t.cpu_saved_pct, 6.5);
        assert_eq!(t.gpu_saved_pct, 3.0);

        // Nothing of ours in the foreground: everything is background.
        let all = background_totals(&procs, Some(999), &usage);
        assert_eq!(all.apps, 3);
        assert_eq!(all.ram_bytes, 1480 * 1024 * 1024);
        assert_eq!(all.cpu_pct, 11.0);
    }

    #[test]
    fn only_paused_capped_or_gpu_gated_processes_count_as_limited() {
        use focusgate_core::control::HookTelemetry;
        let mut p = proc(1, 1, "a.exe", 10);
        assert_eq!(limited(&p), (false, false));
        // Lower priority alone holds nothing back when the CPU is free.
        p.state = ContainmentState::Throttled;
        assert_eq!(limited(&p), (false, false));
        p.hook = Some(HookTelemetry {
            attached: true,
            cig_blocked: false,
            cpu_capped: true,
            presents_blocked: 0,
            vram_trims: 0,
            presents_passed: 0,
            mem_pressure_pulses: 0,
        });
        assert_eq!(limited(&p), (true, false));
        p.hook = None;
        p.gfx_mode = GfxGateMode::NullifyOccluded;
        assert_eq!(limited(&p), (false, true));
        p.gfx_mode = GfxGateMode::Passthrough;
        p.state = ContainmentState::Frozen;
        assert_eq!(limited(&p), (true, true));
    }
}
