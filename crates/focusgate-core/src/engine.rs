use crate::audio::AudioSnapshot;
use crate::control::{HookTelemetry, ProcessActuator, VisualParkMode};
use crate::cryo::{CryoEffort, CryoScope};
use crate::process::{derive_structural_app_roots, ProcessInfo, ProcessSnapshot};
use crate::window::WindowSnapshot;
use focusgate_shared::{
    detect_anticheat_by_name, detect_anticheat_on_disk, is_protected_system_process,
    ContainmentState, EnforceMode, GfxGateMode, PolicyConfig, ProcessRole,
    MEM_PRESSURE_ACTIVE_GC, MEM_PRESSURE_HIBERNATE_UI, MEM_PRESSURE_OFF,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use windows_sys::Win32::System::Threading::{IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS};

#[derive(Debug, Clone)]
pub struct ManagedProcessStatus {
    pub pid: u32,
    pub app_root_pid: u32,
    pub exe_name: String,
    pub role: ProcessRole,
    pub state: ContainmentState,
    pub desired_state: ContainmentState,
    pub gfx_mode: GfxGateMode,
    pub working_set_bytes: u64,
    pub baseline_ws_bytes: u64,
    pub commit_bytes: u64,
    pub audio_peak: f32,
    pub audio_active: bool,
    pub is_work_active: bool,
    pub is_clipboard_owner: bool,
    pub parked_threads: usize,
    pub hook: Option<HookTelemetry>,
    pub live_cryo_attached: bool,
    pub live_cryo_compressed_bytes: u64,
    pub live_cryo_store_bytes: u64,
}

impl ManagedProcessStatus {
    pub fn saved_bytes(&self) -> u64 {
        self.baseline_ws_bytes
            .saturating_sub(self.working_set_bytes.saturating_add(self.live_cryo_store_bytes))
    }
}

#[derive(Debug, Clone, Default)]
pub struct TickSummary {
    pub total_managed: usize,
    pub active_count: usize,
    pub audio_only_count: usize,
    pub throttled_count: usize,
    pub trimmed_count: usize,
    pub frozen_count: usize,
    pub gfx_nullified_count: usize,
    pub hooked_count: usize,
    pub cig_blocked_count: usize,
    pub cpu_capped_count: usize,
    pub total_parked_threads: usize,
    pub total_baseline_bytes: u64,
    pub total_current_bytes: u64,
    pub total_commit_bytes: u64,
    pub total_saved_bytes: u64,
    pub total_cryo_stored_bytes: u64,
    pub total_live_cryo_attached: usize,
    pub total_live_cryo_compressed_bytes: u64,
    pub total_live_cryo_store_bytes: u64,
    /// Bytes of empty script-heap pages given back to Windows since start, and rounds run.
    pub empty_released_bytes: u64,
    pub empty_release_rounds: u64,
    pub total_presents_blocked: u64,
    pub total_vram_trims: u64,
    pub total_mem_pressure_pulses: u64,
    pub processes: Vec<ManagedProcessStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedBaseline {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub baseline_ws_bytes: u64,
    pub baseline_commit_bytes: u64,
    pub shared_slack_bytes: u64,
    pub has_been_trimmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BaselineStore {
    entries: Vec<PersistedBaseline>,
}

pub fn baselines_store_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("focusgate").join("baselines.json")
}

#[derive(Debug, Clone)]
struct TrackedProcess {
    app_root_pid: u32,
    exe_name: String,
    role: ProcessRole,
    create_time_100ns: u64,
    state: ContainmentState,
    unfocused_since_ms: Option<u64>,
    gpu_quiet_since_ms: Option<u64>,
    last_thaw_ms: u64,
    last_trim_ms: u64,
    post_trim_ws_bytes: u64,
    last_clean_evict_ms: u64,
    last_clean_evict_ws: u64,
    last_dotnet_gc_ms: u64,
    last_dotnet_gc_commit: u64,
    post_dotnet_gc_evict_after_ms: u64,
    last_dotnet_repair_ms: u64,
    last_dotnet_repair_commit: u64,
    last_cpu_100ns: u64,
    last_io_bytes: u64,
    last_sample_ms: u64,
    baseline_ws_bytes: u64,
    baseline_commit_bytes: u64,
    shared_slack_bytes: u64,
    has_been_trimmed: bool,
    has_been_clean_evicted: bool,
    original_priority: u32,
    /// True ONLY when a multi-tab browser itself set this renderer to IDLE_PRIORITY_CLASS
    /// (never poisoned by FocusGate's own SetPriorityClass(IDLE_PRIORITY_CLASS)!).
    browser_backgrounded: bool,
    throttled: bool,
    cpu_capped: bool,
    /// We hold this process's GPU scheduling priority down while a game has the focus.
    gpu_low: bool,
    /// Lowering was refused or the app has a GPU priority of its own: not asked again until
    /// the game loses the focus.
    gpu_low_refused: bool,
    suspended: bool,
    ipc_wake_frozen: bool,
    cryo_compressed: bool,
    /// When this process became eligible and CPU-quiet for IPC-wake freezing.
    ipc_idle_since_ms: Option<u64>,
    /// Backoff deadline after rapid IPC wakes or failed capture attempts.
    ipc_backoff_until_ms: u64,
    /// Consecutive rapid wakes or failed capture attempts driving exponential backoff.
    ipc_short_freeze_streak: u8,
    /// Sliding 30-second history of asynchronous IPC wake timestamps for thrash suppression.
    ipc_recent_wakes: Vec<u64>,
    /// When a frozen-in-use process is next let run so its own timers can fire (0 = none due).
    ipc_timer_pulse_due_ms: u64,
    /// Current gap between those wake-ups; grows while they find nothing to do.
    ipc_timer_interval_ms: u64,
    /// Non-zero from such a wake-up until the process is frozen again.
    ipc_timer_pulse_started_ms: u64,
    /// The process did I/O during the current timer wake-up.
    ipc_timer_pulse_saw_io: bool,
    /// Timestamp when the current continuous `Frozen` period started (for WebSocket heartbeat pulses).
    frozen_since_ms: u64,
    /// While `now < this`, a process that should be frozen is left running because its last
    /// heartbeat wake-up ended with it still busy.
    freeze_backoff_until_ms: u64,
    /// When the pause that is running now (or was just ended) began; 0 when there is none.
    pause_began_ms: u64,
    /// Duration of the previous completed pause (excluding keep-alive micro-pulses); 0 if none yet.
    last_pause_ms: u64,
    /// How many pauses in a row ended early; drives how long the next pause is put off.
    short_pause_streak: u8,
    /// Non-zero while inside a precision low-RAM heartbeat micro-pulse (250–500ms).
    pulse_started_ms: u64,
    /// When the next keep-alive wake-up of a frozen process is due (0 = none scheduled).
    next_pulse_due_ms: u64,
    /// True while a kernel hard working-set cap (`QUOTA_LIMITS_HARDWS_MAX_ENABLE`) is active.
    ws_capped: bool,
    visual_park_mode: VisualParkMode,
    parked_threads: usize,
    mem_pressure_mode: u32,
    last_mem_pressure_ms: u64,
    /// The one-time "just hooked" cleanup signal has been sent for this process.
    mem_hook_announced: bool,
    gfx_mode: GfxGateMode,
    live_cryo_attached: bool,
    live_cryo_attach_failures: u8,
    live_cryo_attach_backoff_until_ms: u64,
    live_cryo_quiet_since_ms: Option<u64>,
    live_cryo_last_compress_req_ms: u64,
    live_cryo_cpu_ema: f64,
    live_cryo_compressed_bytes: u64,
    live_cryo_store_bytes: u64,
    has_been_live_cryo_compressed: bool,
}

const REPAINT_AFTER_UNCOVER_MS: u64 = 3_000;
const GPU_FREEZE_MAX_CPU_MS_PER_SEC: f64 = 10.0;
const GPU_QUIET_SETTLE_MS: u64 = 1_000;
const GPU_POST_THAW_GRACE_MS: u64 = 15_000;
const GPU_HEALTH_PROBE_INTERVAL_MS: u64 = 1_500;
const GPU_UNRESPONSIVE_STRIKE_LIMIT: u8 = 2;

const IPC_FREEZE_MAX_CPU_MS_PER_SEC: f64 = 5.0;
const IPC_RE_FREEZE_SETTLE_MS: u64 = 2_500;
// Pausing a helper process costs a compression and waking it a restore. Measured on a real
// browser: four extension processes that each woke 2-12 s after every pause cost about half a
// CPU core, and the old limits (three wakes in 15 s, or a pause shorter than 1.5 s) never saw
// it. A pause that does not last 20 s is not worth that cost, so two of those in a row start
// the backoff. A helper pinged every 30 s still pauses again straight away.
const IPC_SHORT_FREEZE_MS: u64 = 20_000;
const IPC_LONG_FREEZE_RESET_MS: u64 = 60_000;
const IPC_WAKE_WINDOW_MS: u64 = 45_000;
const IPC_WAKE_WINDOW_LIMIT: usize = 3;
const IPC_POST_THAW_GRACE_MS: u64 = 15_000;

// Every pause costs a compression and every wake a restore, so an app that is woken moments
// after it was paused (the pointer crossing its window, a browser going busy and idle) burns
// CPU for nothing. Measured: with 8 s pause delays that came to about half a core. One early
// wake is forgiven; from the second in a row the next pause is put off, longer each time. A
// pause that lasted takes one step back.
/// How long the answer to "are there anti-cheat files next to this exe" is reused.
const ANTICHEAT_DISK_RECHECK: std::time::Duration = std::time::Duration::from_secs(30);
const SHORT_PAUSE_MS: u64 = 20_000;
const LASTING_PAUSE_MS: u64 = 60_000;

/// Chooses single-pass cryo effort at pause time from already-known pause history: keep-alive
/// pulsing processes, first pauses, and processes that woke recently stay on `Fast` (level 2),
/// while proven lasting-pause processes (>= 60 s with no keep-alive wakes) use `Tight` (level 6).
pub fn cryo_effort_for_pause(
    has_keep_alive: bool,
    last_pause_ms: u64,
    short_pause_streak: u8,
    ipc_short_freeze_streak: u8,
) -> CryoEffort {
    if !has_keep_alive
        && last_pause_ms >= LASTING_PAUSE_MS
        && short_pause_streak == 0
        && ipc_short_freeze_streak == 0
    {
        CryoEffort::Tight
    } else {
        CryoEffort::Fast
    }
}

fn repause_hold_ms(streak: u8) -> u64 {
    match streak {
        0 | 1 => 0,
        2 => 20_000,
        3 => 60_000,
        _ => 120_000,
    }
}
const IPC_HEALTH_PROBE_INTERVAL_MS: u64 = 1_500;
const IPC_UNRESPONSIVE_STRIKE_LIMIT: u8 = 2;
const IPC_CAPTURE_RETRY_MS: u64 = 5_000;
const IPC_CAPTURE_FAIL_BACKOFF_MS: u64 = 30_000;
/// How long apps stay awake after the cursor leaves the tray icons: long enough for the app
/// that was clicked to show its window and take the foreground.
const TRAY_WAKE_LINGER_MS: u64 = 4_000;
/// How long a running app stays awake after a second copy of it was started. The second copy
/// only hands its request (a clicked link, a file to open) to the running one and exits; the
/// running one then has to open it and bring its own window to the front.
const SECOND_LAUNCH_WAKE_MS: u64 = 8_000;
/// A frozen process runs none of its own timers, so a tab that polls or counts down on a timer
/// would stand still until something outside talked to it. Each frozen process is therefore let
/// run briefly once a minute, the rate the browser itself allows timers in long-hidden tabs.
const IPC_TIMER_PULSE_BASE_MS: u64 = 60_000;
/// A wake-up in which the process did no I/O changed nothing anyone could see (a title, a
/// request, a notification all need I/O), so its next one comes later, up to this far apart.
const IPC_TIMER_PULSE_MAX_MS: u64 = 600_000;

/// Quiet window before live-compressing a foreground/hovered browser tab's cold GC pages.
pub const LIVE_CRYO_QUIET_MS: u64 = 20_000;
/// Quiet window before live-compressing an unfocused browser's running unfreezable renderers/extensions.
pub const LIVE_CRYO_UNFOCUSED_QUIET_MS: u64 = 10_000;
/// Minimum interval between background live-compression pass requests for one PID.
pub const LIVE_CRYO_RECOMPRESS_INTERVAL_MS: u64 = 30_000;
const LIVE_CRYO_MIN_WS_BYTES: u64 = 32 * 1024 * 1024;
const LIVE_CRYO_BUSY_CPU_MS_PER_SEC: f64 = 35.0;
const LIVE_CRYO_BUSY_EMA_MS_PER_SEC: f64 = 22.0;
const LIVE_CRYO_GPU_VIDEO_EMA_MS_PER_SEC: f64 = 25.0;

/// A process may have its empty script-heap pages released only if it is a browser-engine page
/// process (sandboxed: it reads no files or pipes into its script heap), and only while it is
/// running and meant to keep running: a stopped process cannot notice new zero pages, and one
/// about to be stopped belongs to the freeze path.
pub fn empty_release_eligible(
    role: ProcessRole,
    state: ContainmentState,
    desired: ContainmentState,
) -> bool {
    let page_process = matches!(
        role,
        ProcessRole::RendererActive | ProcessRole::RendererBackground | ProcessRole::Extension
    );
    let runs = |s: ContainmentState| {
        matches!(
            s,
            ContainmentState::Active | ContainmentState::AudioOnly | ContainmentState::Throttled
        )
    };
    page_process && runs(state) && runs(desired)
}

fn live_cryo_attach_backoff_ms(failures: u8) -> u64 {
    match failures {
        0 => 0,
        1 => 60_000,
        2 => 120_000,
        3 => 240_000,
        4 => 480_000,
        _ => 600_000,
    }
}

fn is_live_cryo_eligible_chromium_process(
    info: &ProcessInfo,
    effective_role: ProcessRole,
    is_multiprocess: bool,
    rule: Option<&focusgate_shared::AppRule>,
) -> bool {
    if !is_multiprocess {
        return false;
    }
    if !matches!(
        effective_role,
        ProcessRole::RendererActive | ProcessRole::RendererBackground | ProcessRole::Extension
    ) {
        return false;
    }
    if rule.is_some_and(|r| r.exempt || !r.allow_freeze) {
        return false;
    }
    let lower_exe = info.exe_name.to_ascii_lowercase();
    if matches!(
        lower_exe.as_str(),
        "firefox.exe" | "librewolf.exe" | "waterfox.exe" | "zen.exe" | "floorp.exe"
    ) {
        return false;
    }
    let lower_cmd = info.command_line.to_ascii_lowercase();
    if lower_cmd.contains("-contentproc") {
        return false;
    }
    if !lower_cmd.is_empty() && !lower_cmd.contains("--type=renderer") {
        return false;
    }
    true
}

fn ipc_backoff_ms_for_streak(streak: u8) -> u64 {
    match streak {
        0 => 0,
        1 => 20_000,
        2 => 60_000,
        3 => 180_000,
        4 => 300_000,
        _ => 600_000,
    }
}

/// Pure, deterministic containment state machine for FocusGate.
pub struct ContainmentEngine {
    pub config: PolicyConfig,
    pub mode: EnforceMode,
    self_protected_pids: HashSet<u32>,
    tracked: HashMap<u32, TrackedProcess>,
    pid_to_root: HashMap<u32, u32>,
    /// Loaded pre-trim baselines keyed by (pid, create_time_100ns) so restarts never forget RAM savings.
    restored_baselines: HashMap<(u32, u64), PersistedBaseline>,
    /// Last (cpu_100ns, io_metric_bytes, sample_ms) per PID for sustained disk/file & child-job detection.
    activity_samples: HashMap<u32, (u64, u64, u64)>,
    /// App root PIDs protected by recent high I/O or active non-windowed child work until unix ms.
    io_work_until_ms: HashMap<u32, u64>,
    /// Apps whose window was on screen at the previous step.
    visible_roots_prev: HashSet<u32>,
    /// While `now < this`, every hidden app that is not a tabbed browser is treated as hovered.
    tray_wake_until_ms: u64,
    /// Whether anti-cheat files sit next to an exe, remembered per path for
    /// `ANTICHEAT_DISK_RECHECK`. Looking means listing up to four folders, and it used to be
    /// done for every process on every cycle.
    anticheat_on_disk: std::cell::RefCell<HashMap<String, (bool, std::time::Instant)>>,
    /// App roots asked to come forward by a second launch, with the time that request expires.
    second_launch_until_ms: HashMap<u32, u64>,
    /// Tabbed-browser roots as of the last step (for the fast wake path).
    multitab_roots_prev: HashSet<u32>,
    /// Every app seen at the previous step.
    roots_prev: HashSet<u32>,
    /// Apps whose window has just come back into view while unfocused: they run until this
    /// time so the window can repaint what was dropped while nobody could see it.
    repaint_until_ms: HashMap<u32, u64>,
    /// Apps that proved unable to tolerate GPU-process freezing (replacement GPU spawned,
    /// frozen/recently-thawed GPU died while root lived, or main window hung while GPU was frozen).
    gpu_quarantined_roots: HashSet<u32>,
    gpu_quarantined_exes: HashSet<String>,
    last_gpu_probe_ms: HashMap<u32, u64>,
    gpu_unresponsive_strikes: HashMap<u32, u8>,
    /// Behavioral self-protection quarantine for `(root_pid, role)` / `(exe, role)` pairs whose
    /// IPC-frozen children exited abnormally or whose host window hung while children were frozen.
    ipc_quarantined_roots: HashSet<(u32, ProcessRole)>,
    ipc_quarantined_exes: HashSet<(String, ProcessRole)>,
    last_ipc_probe_ms: HashMap<u32, u64>,
    ipc_unresponsive_strikes: HashMap<u32, u8>,
    prev_fg_root: Option<u32>,
    prev_hovered_root: Option<u32>,
    prev_cursor_pos: Option<(i32, i32)>,
    prev_input_tick: u32,
    prev_user_idle_ms: u64,
    root_last_input_ms: HashMap<u32, u64>,
    gpu_cpu_ema_by_root: HashMap<u32, f64>,
}

impl ContainmentEngine {
    pub fn new(config: PolicyConfig, mode: EnforceMode, self_protected_pids: HashSet<u32>) -> Self {
        Self {
            config,
            mode,
            self_protected_pids,
            tracked: HashMap::new(),
            pid_to_root: HashMap::new(),
            restored_baselines: HashMap::new(),
            activity_samples: HashMap::new(),
            io_work_until_ms: HashMap::new(),
            visible_roots_prev: HashSet::new(),
            tray_wake_until_ms: 0,
            anticheat_on_disk: Default::default(),
            second_launch_until_ms: HashMap::new(),
            multitab_roots_prev: HashSet::new(),
            roots_prev: HashSet::new(),
            repaint_until_ms: HashMap::new(),
            gpu_quarantined_roots: HashSet::new(),
            gpu_quarantined_exes: HashSet::new(),
            last_gpu_probe_ms: HashMap::new(),
            gpu_unresponsive_strikes: HashMap::new(),
            ipc_quarantined_roots: HashSet::new(),
            ipc_quarantined_exes: HashSet::new(),
            last_ipc_probe_ms: HashMap::new(),
            ipc_unresponsive_strikes: HashMap::new(),
            prev_fg_root: None,
            prev_hovered_root: None,
            prev_cursor_pos: None,
            prev_input_tick: 0,
            prev_user_idle_ms: 0,
            root_last_input_ms: HashMap::new(),
            gpu_cpu_ema_by_root: HashMap::new(),
        }
    }

    pub fn has_live_cryo_compressed(&self) -> bool {
        self.tracked
            .values()
            .any(|e| e.live_cryo_attached && e.live_cryo_compressed_bytes > 0)
    }

    pub fn has_live_cryo_attached(&self) -> bool {
        self.tracked.values().any(|e| e.live_cryo_attached)
    }

    fn live_cryo_thaw_for_root<A: ProcessActuator>(
        &mut self,
        root: u32,
        now_ms: u64,
        actuator: &mut A,
    ) -> usize {
        self.root_last_input_ms.insert(root, now_ms);
        let pids: Vec<u32> = self
            .tracked
            .iter()
            .filter_map(|(&pid, e)| {
                (e.app_root_pid == root
                    && e.live_cryo_attached
                    && matches!(
                        e.role,
                        ProcessRole::RendererActive | ProcessRole::RendererBackground
                    ))
                .then_some(pid)
            })
            .collect();
        let mut thawed = 0usize;
        for pid in pids {
            if actuator.live_cryo_thaw(pid) {
                thawed += 1;
            }
        }
        thawed
    }

    /// Fast-path wake called from the 8-15 ms input loop whenever the cursor moves (>= 1 px),
    /// a key goes down, the wheel turns, or the cursor enters a browser window with compressed
    /// live tabs — starts non-blocking proactive restore before the 250 ms full tick.
    pub fn urgent_thaw_live_cryo_for_input<A: ProcessActuator>(
        &mut self,
        fg_pid: Option<u32>,
        hovered_pid: Option<u32>,
        now_ms: u64,
        actuator: &mut A,
    ) -> usize {
        if self.mode == EnforceMode::Observe || !self.config.compress_live_tabs {
            return 0;
        }
        let mut roots = HashSet::new();
        if let Some(fg) = fg_pid {
            roots.insert(self.pid_to_root.get(&fg).copied().unwrap_or(fg));
        }
        if let Some(hov) = hovered_pid {
            roots.insert(self.pid_to_root.get(&hov).copied().unwrap_or(hov));
        }
        let mut thawed = 0usize;
        for root in roots {
            thawed += self.live_cryo_thaw_for_root(root, now_ms, actuator);
        }
        thawed
    }

    fn detect_live_cryo_input_roots(
        &self,
        windows: &WindowSnapshot,
        fg_root: Option<u32>,
        hovered_root: Option<u32>,
        visible_roots: &HashSet<u32>,
    ) -> HashSet<u32> {
        let mut roots = HashSet::new();
        if let Some(fg) = fg_root {
            if self.prev_fg_root != Some(fg) {
                roots.insert(fg);
            }
        }
        if let Some(hov) = hovered_root {
            if self.config.unfreeze_on_hover && self.prev_hovered_root != Some(hov) {
                roots.insert(hov);
            }
            if self
                .prev_cursor_pos
                .is_some_and(|prev| prev != windows.cursor_pos)
            {
                roots.insert(hov);
            }
        }
        let input_arrived = (windows.last_input_tick != 0
            && self.prev_input_tick != 0
            && windows.last_input_tick != self.prev_input_tick)
            || (windows.user_idle_ms < self.prev_user_idle_ms);
        if input_arrived {
            if let Some(fg) = fg_root {
                roots.insert(fg);
            }
            if let Some(hov) = hovered_root {
                roots.insert(hov);
            }
        }
        for &root in visible_roots {
            if !self.visible_roots_prev.contains(&root) {
                roots.insert(root);
            }
        }
        roots
    }

    pub fn is_gpu_freeze_quarantined(&self, app_root_pid: u32, exe_name: &str) -> bool {
        self.gpu_quarantined_roots.contains(&app_root_pid)
            || self
                .gpu_quarantined_exes
                .contains(&exe_name.to_ascii_lowercase())
    }

    fn quarantine_gpu_freeze(&mut self, app_root_pid: u32, exe_name: &str) {
        self.gpu_quarantined_roots.insert(app_root_pid);
        if !exe_name.is_empty() {
            self.gpu_quarantined_exes
                .insert(exe_name.to_ascii_lowercase());
        }
    }

    pub fn is_ipc_freeze_quarantined(
        &self,
        app_root_pid: u32,
        exe_name: &str,
        role: ProcessRole,
    ) -> bool {
        self.ipc_quarantined_roots.contains(&(app_root_pid, role))
            || self
                .ipc_quarantined_exes
                .contains(&(exe_name.to_ascii_lowercase(), role))
    }

    fn quarantine_ipc_freeze(&mut self, app_root_pid: u32, exe_name: &str, role: ProcessRole) {
        self.ipc_quarantined_roots.insert((app_root_pid, role));
        if !exe_name.is_empty() {
            self.ipc_quarantined_exes
                .insert((exe_name.to_ascii_lowercase(), role));
        }
    }

    fn quarantine_root_ipc_freeze(&mut self, app_root_pid: u32, exe_name: &str) {
        self.quarantine_ipc_freeze(app_root_pid, exe_name, ProcessRole::Extension);
        self.quarantine_ipc_freeze(app_root_pid, exe_name, ProcessRole::RendererBackground);
    }

    fn thaw_ipc_frozen_for_root<A: ProcessActuator>(
        &mut self,
        root: u32,
        role_filter: Option<ProcessRole>,
        now_ms: u64,
        actuator: &mut A,
    ) {
        let pids: Vec<u32> = self
            .tracked
            .iter()
            .filter_map(|(&pid, e)| {
                let role_ok = role_filter.map_or(true, |r| e.role == r);
                (e.app_root_pid == root && e.ipc_wake_frozen && role_ok).then_some(pid)
            })
            .collect();
        for pid in pids {
            if let Some(entry) = self.tracked.get_mut(&pid) {
                if entry.suspended && actuator.set_suspended(pid, false) {
                    entry.suspended = false;
                    entry.ipc_wake_frozen = false;
                    entry.cryo_compressed = false;
                    entry.last_thaw_ms = now_ms;
                    entry.frozen_since_ms = 0;
                    entry.ipc_idle_since_ms = None;
                    entry.state = ContainmentState::Active;
                }
            }
        }
    }

    fn wake_root_now<A: ProcessActuator>(
        &mut self,
        root: u32,
        now_ms: u64,
        actuator: &mut A,
    ) -> usize {
        let mut pids: Vec<(u8, u32)> = self
            .tracked
            .iter()
            .filter_map(|(&pid, e)| {
                if e.app_root_pid != root {
                    return None;
                }
                let prio = match e.role {
                    ProcessRole::GpuProcess => 0,
                    ProcessRole::BrowserMain => 1,
                    ProcessRole::RendererActive => 2,
                    ProcessRole::NativeApp => 3,
                    _ => return None,
                };
                let needs_wake = e.suspended
                    || e.throttled
                    || e.cpu_capped
                    || e.gpu_low
                    || e.ws_capped
                    || e.gfx_mode != GfxGateMode::Passthrough
                    || e.mem_pressure_mode != MEM_PRESSURE_OFF
                    || e.visual_park_mode != VisualParkMode::None;
                needs_wake.then_some((prio, pid))
            })
            .collect();
        if pids.is_empty() {
            return 0;
        }
        pids.sort_unstable();

        let mut woken = 0usize;
        for (_, pid) in pids {
            let Some(entry) = self.tracked.get_mut(&pid) else {
                continue;
            };
            if entry.mem_pressure_mode != MEM_PRESSURE_OFF {
                actuator.set_browser_mem_pressure_mode(pid, MEM_PRESSURE_OFF, false, now_ms);
                entry.mem_pressure_mode = MEM_PRESSURE_OFF;
            }
            if entry.gfx_mode != GfxGateMode::Passthrough {
                actuator.set_gfx_gate(pid, GfxGateMode::Passthrough, false, now_ms);
                entry.gfx_mode = GfxGateMode::Passthrough;
            }
            if entry.ws_capped {
                let _ = actuator.set_working_set_cap(pid, None);
                entry.ws_capped = false;
            }
            if entry.cpu_capped {
                let _ = actuator.set_cpu_cap(pid, false);
                entry.cpu_capped = false;
            }
            if entry.gpu_low {
                let _ = actuator.set_gpu_priority_low(pid, false);
                entry.gpu_low = false;
            }
            if entry.suspended {
                if actuator.set_suspended(pid, false) {
                    entry.suspended = false;
                    entry.ipc_wake_frozen = false;
                    entry.cryo_compressed = false;
                    entry.last_thaw_ms = now_ms;
                    woken += 1;
                }
            }
            if entry.visual_park_mode != VisualParkMode::None {
                entry.parked_threads = actuator.set_visual_threads_parked(pid, VisualParkMode::None);
                entry.visual_park_mode = VisualParkMode::None;
            }
            if entry.throttled {
                let throttle_prio = (entry.original_priority != 0).then_some(entry.original_priority);
                let _ = actuator.set_throttled(pid, false, throttle_prio);
                entry.throttled = false;
            }
            entry.unfocused_since_ms = None;
            entry.gpu_quiet_since_ms = None;
            entry.frozen_since_ms = 0;
            entry.pulse_started_ms = 0;
            entry.next_pulse_due_ms = 0;
            entry.state = ContainmentState::Active;
        }
        self.repaint_until_ms
            .insert(root, now_ms.saturating_add(REPAINT_AFTER_UNCOVER_MS));
        woken
    }

    /// Immediately thaws GPU and primary UI processes for any app whose window just showed,
    /// unminimized, uncloaked, or took focus, before the heavier process/audio snapshot runs.
    pub fn urgent_wake_for_pids<A: ProcessActuator>(
        &mut self,
        pids: &[u32],
        now_ms: u64,
        actuator: &mut A,
    ) -> usize {
        if self.mode == EnforceMode::Observe || pids.is_empty() {
            return 0;
        }
        let mut roots = HashSet::new();
        for &pid in pids {
            let root = self.pid_to_root.get(&pid).copied().unwrap_or(pid);
            roots.insert(root);
        }
        let mut woken = 0usize;
        for root in roots {
            woken += self.wake_root_now(root, now_ms, actuator);
            if self.config.compress_live_tabs {
                let _ = self.live_cryo_thaw_for_root(root, now_ms, actuator);
            }
        }
        woken
    }

    /// Immediately thaws any focused, hovered, or newly-visible app (and any visible app whose
    /// GPU process is still frozen) using a fresh `WindowSnapshot` before full process enumeration.
    pub fn urgent_wake_for_windows<A: ProcessActuator>(
        &mut self,
        windows: &WindowSnapshot,
        now_ms: u64,
        actuator: &mut A,
    ) -> usize {
        if self.mode == EnforceMode::Observe {
            return 0;
        }
        let mut roots = HashSet::new();
        let fg_root = windows
            .foreground_pid
            .map(|fg| self.pid_to_root.get(&fg).copied().unwrap_or(fg));
        let hovered_root = windows
            .hovered_pid
            .map(|hov| self.pid_to_root.get(&hov).copied().unwrap_or(hov));
        if let Some(fg) = fg_root {
            roots.insert(fg);
        }
        if self.config.unfreeze_on_hover {
            if let Some(hov) = hovered_root {
                roots.insert(hov);
            }
            if windows.tray_hovered {
                self.tray_wake_until_ms = now_ms.saturating_add(TRAY_WAKE_LINGER_MS);
                for e in self.tracked.values() {
                    if !self.multitab_roots_prev.contains(&e.app_root_pid) {
                        roots.insert(e.app_root_pid);
                    }
                }
            }
        }
        let frozen_gpu_roots: HashSet<u32> = self
            .tracked
            .values()
            .filter(|e| e.role == ProcessRole::GpuProcess && e.suspended)
            .map(|e| e.app_root_pid)
            .collect();
        let mut visible_roots = HashSet::new();
        for &vpid in &windows.visible_pids {
            let root = self.pid_to_root.get(&vpid).copied().unwrap_or(vpid);
            visible_roots.insert(root);
            if !self.visible_roots_prev.contains(&root) || frozen_gpu_roots.contains(&root) {
                roots.insert(root);
            }
        }
        let mut woken = 0usize;
        for root in roots {
            woken += self.wake_root_now(root, now_ms, actuator);
        }
        if self.config.compress_live_tabs {
            let live_roots =
                self.detect_live_cryo_input_roots(windows, fg_root, hovered_root, &visible_roots);
            for root in live_roots {
                let _ = self.live_cryo_thaw_for_root(root, now_ms, actuator);
            }
        }
        woken
    }

    /// Loads persisted pre-trim baselines from disk so restarting FocusGate preserves
    /// accurate pre-trim RAM baselines for still-running PIDs.
    pub fn load_persisted_baselines(&mut self) {
        let path = baselines_store_path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let Ok(store) = serde_json::from_str::<BaselineStore>(&text) else {
            return;
        };
        for entry in store.entries {
            if entry.has_been_trimmed && entry.baseline_ws_bytes > 0 {
                self.restored_baselines
                    .insert((entry.pid, entry.create_time_100ns), entry);
            }
        }
    }

    /// Persists pre-trim baselines of all currently tracked trimmed processes to disk.
    pub fn save_persisted_baselines(&self) {
        let path = baselines_store_path();
        let entries: Vec<PersistedBaseline> = self
            .tracked
            .iter()
            .filter(|(_, t)| {
                (t.has_been_trimmed || t.has_been_clean_evicted) && t.baseline_ws_bytes > 0
            })
            .map(|(&pid, t)| PersistedBaseline {
                pid,
                create_time_100ns: t.create_time_100ns,
                baseline_ws_bytes: t.baseline_ws_bytes,
                baseline_commit_bytes: t.baseline_commit_bytes,
                shared_slack_bytes: t.shared_slack_bytes,
                has_been_trimmed: t.has_been_trimmed || t.has_been_clean_evicted,
            })
            .collect();
        if entries.is_empty() {
            let _ = std::fs::remove_file(&path);
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(&BaselineStore { entries }) {
            let _ = std::fs::write(&path, json);
        }
    }

    pub fn managed_pids(&self) -> HashSet<u32> {
        self.tracked
            .iter()
            .filter(|(_, t)| t.throttled || t.suspended)
            .map(|(&pid, _)| pid)
            .collect()
    }

    /// Immediately restores all tracked processes back to Active/Passthrough while PRESERVING
    /// their pre-trim RAM baselines so switching modes or pressing Thaw All never loses memory tracking.
    pub fn restore_all_tracked<A: ProcessActuator>(&mut self, now_ms: u64, actuator: &mut A) {
        let mut trim_budget = 0usize;
        for (&pid, entry) in self.tracked.iter_mut() {
            apply_state_transition(
                pid,
                now_ms,
                self.config.retrim_interval_ms,
                ContainmentState::Active,
                GfxGateMode::Passthrough,
                false,
                VisualParkMode::None,
                None,
                0,
                0.0,
                &mut trim_budget,
                entry,
                false,
                false,
                None,
                true,
                CryoScope::GcCagesOnly,
                false,
                actuator,
            );
            if entry.gpu_low {
                let _ = actuator.set_gpu_priority_low(pid, false);
                entry.gpu_low = false;
            }
            entry.gpu_low_refused = false;
            entry.unfocused_since_ms = None;
            entry.ipc_idle_since_ms = None;
            entry.ipc_wake_frozen = false;
            entry.frozen_since_ms = 0;
            entry.pulse_started_ms = 0;
            entry.next_pulse_due_ms = 0;
            if entry.mem_pressure_mode != MEM_PRESSURE_OFF {
                actuator.set_browser_mem_pressure_mode(pid, MEM_PRESSURE_OFF, false, now_ms);
                entry.mem_pressure_mode = MEM_PRESSURE_OFF;
            }
            entry.live_cryo_attached = false;
            entry.live_cryo_compressed_bytes = 0;
            entry.live_cryo_store_bytes = 0;
            entry.live_cryo_quiet_since_ms = None;
            entry.live_cryo_last_compress_req_ms = 0;
        }
        actuator.live_cryo_detach_all();
        actuator.restore_all();
    }

    /// Evaluates one deterministic governance tick and dispatches OS/hook actions through `actuator`.
    pub fn step<A: ProcessActuator>(
        &mut self,
        now_ms: u64,
        windows: &WindowSnapshot,
        procs: &ProcessSnapshot,
        audio: &AudioSnapshot,
        actuator: &mut A,
    ) -> TickSummary {
        actuator.update_heartbeats(now_ms);
        actuator.live_cryo_maintain();
        if !self.config.compress_live_tabs || self.mode == EnforceMode::Observe {
            if self.has_live_cryo_attached() || actuator.live_cryo_store_bytes() > 0 {
                actuator.live_cryo_detach_all();
                for entry in self.tracked.values_mut() {
                    entry.live_cryo_attached = false;
                    entry.live_cryo_compressed_bytes = 0;
                    entry.live_cryo_store_bytes = 0;
                    entry.live_cryo_quiet_since_ms = None;
                    entry.live_cryo_last_compress_req_ms = 0;
                }
            }
        }

        // Drain asynchronous IPC wake notifications BEFORE dead-PID cleanup and policy evaluation
        // so the engine immediately reflects processes thawed by `IpcWakeMonitor` and applies
        // adaptive wake-frequency backoff to prevent thrashing.
        for (woken_pid, raw_wake_ms) in actuator.drain_ipc_wakes() {
            let wake_ms = if raw_wake_ms == 0 {
                now_ms
            } else {
                raw_wake_ms.min(now_ms)
            };
            if let Some(entry) = self.tracked.get_mut(&woken_pid) {
                let freeze_dur = if entry.frozen_since_ms != 0 {
                    wake_ms.saturating_sub(entry.frozen_since_ms)
                } else {
                    0
                };
                entry.suspended = false;
                entry.ipc_wake_frozen = false;
                entry.cryo_compressed = false;
                entry.last_thaw_ms = wake_ms;
                entry.frozen_since_ms = 0;
                entry.ipc_idle_since_ms = None;
                entry.state = ContainmentState::Active;

                entry
                    .ipc_recent_wakes
                    .retain(|&t| wake_ms.saturating_sub(t) <= IPC_WAKE_WINDOW_MS);
                entry.ipc_recent_wakes.push(wake_ms);

                let rapid_wakes = entry.ipc_recent_wakes.len() >= IPC_WAKE_WINDOW_LIMIT
                    || (entry.ipc_recent_wakes.len() >= 2
                        && freeze_dur < IPC_SHORT_FREEZE_MS);
                if rapid_wakes {
                    entry.ipc_short_freeze_streak =
                        entry.ipc_short_freeze_streak.saturating_add(1).min(5);
                    let backoff = ipc_backoff_ms_for_streak(entry.ipc_short_freeze_streak);
                    entry.ipc_backoff_until_ms = wake_ms.saturating_add(backoff);
                } else if freeze_dur >= IPC_LONG_FREEZE_RESET_MS {
                    entry.ipc_short_freeze_streak =
                        entry.ipc_short_freeze_streak.saturating_sub(1);
                }
            }
        }

        // A process that was not there at the last step, has the same program name as an app
        // already running, and does not belong to that app's own process tree is a second
        // launch of it. (At the very first step nothing is known yet, so nothing counts.)
        if !self.pid_to_root.is_empty() {
            let mut requested: Vec<u32> = Vec::new();
            for (&pid, p) in &procs.by_pid {
                if self.pid_to_root.contains_key(&pid) {
                    continue;
                }
                for (&other, q) in &procs.by_pid {
                    if other != pid
                        && q.app_root_pid == other
                        && p.app_root_pid != other
                        && self.pid_to_root.contains_key(&other)
                        && self.tracked.contains_key(&other)
                        && q.exe_name.eq_ignore_ascii_case(&p.exe_name)
                    {
                        requested.push(other);
                    }
                }
            }
            for root in requested {
                self.second_launch_until_ms
                    .insert(root, now_ms.saturating_add(SECOND_LAUNCH_WAKE_MS));
                self.wake_root_now(root, now_ms, actuator);
            }
        }
        self.second_launch_until_ms.retain(|_, until| now_ms < *until);

        self.pid_to_root.clear();
        self.pid_to_root.reserve(procs.by_pid.len());
        for (&pid, p) in &procs.by_pid {
            self.pid_to_root.insert(pid, p.app_root_pid);
        }

        // Clean up exited processes; automatically quarantine GPU or IPC-wake freezing if a frozen
        // or recently-thawed child exited abnormally while its app root stayed alive.
        let dead_pids: Vec<u32> = self
            .tracked
            .keys()
            .copied()
            .filter(|pid| !procs.by_pid.contains_key(pid))
            .collect();
        let mut new_ipc_quarantines: Vec<(u32, String, ProcessRole)> = Vec::new();
        for pid in dead_pids {
            let exit_code = actuator.take_dead_exit_code(pid);
            if let Some(dead) = self.tracked.remove(&pid) {
                let root_alive = procs.by_pid.contains_key(&dead.app_root_pid);
                if dead.role == ProcessRole::GpuProcess
                    && root_alive
                    && (dead.suspended
                        || (dead.last_thaw_ms != 0
                            && now_ms.saturating_sub(dead.last_thaw_ms) <= GPU_POST_THAW_GRACE_MS))
                {
                    self.quarantine_gpu_freeze(dead.app_root_pid, &dead.exe_name);
                } else if matches!(
                    dead.role,
                    ProcessRole::Extension | ProcessRole::RendererBackground
                ) && root_alive
                    && (dead.ipc_wake_frozen
                        || (dead.last_thaw_ms != 0
                            && now_ms.saturating_sub(dead.last_thaw_ms) <= IPC_POST_THAW_GRACE_MS))
                {
                    let abnormal_exit = match exit_code {
                        Some(0) => false,
                        Some(_) => true,
                        None => dead.ipc_wake_frozen,
                    };
                    if abnormal_exit {
                        new_ipc_quarantines.push((
                            dead.app_root_pid,
                            dead.exe_name.clone(),
                            dead.role,
                        ));
                    }
                }
            }
            actuator.cleanup_dead_pid(pid);
        }

        for (root, exe, role) in new_ipc_quarantines {
            self.quarantine_ipc_freeze(root, &exe, role);
            if self.mode != EnforceMode::Observe {
                self.thaw_ipc_frozen_for_root(root, Some(role), now_ms, actuator);
            }
        }

        self.gpu_quarantined_roots
            .retain(|root| procs.by_pid.contains_key(root));
        self.ipc_quarantined_roots
            .retain(|(root, _)| procs.by_pid.contains_key(root));
        self.root_last_input_ms
            .retain(|root, _| procs.by_pid.contains_key(root));
        self.gpu_cpu_ema_by_root
            .retain(|root, _| procs.by_pid.contains_key(root));

        // Self-protection: if any app spawned a replacement GPU process while its GPU was frozen
        // (or right after thaw), or if its main window stops responding while its GPU is frozen,
        // quarantine that app and thaw its GPU immediately on this tick.
        let mut live_gpu_by_root: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&pid, p) in &procs.by_pid {
            if p.role == ProcessRole::GpuProcess {
                live_gpu_by_root.entry(p.app_root_pid).or_default().push(pid);
            }
        }
        let mut new_quarantines: Vec<(u32, String)> = Vec::new();
        let mut frozen_gpu_roots: HashMap<u32, String> = HashMap::new();
        for (&pid, entry) in &self.tracked {
            if entry.role != ProcessRole::GpuProcess {
                continue;
            }
            let recently_frozen = entry.suspended
                || (entry.last_thaw_ms != 0
                    && now_ms.saturating_sub(entry.last_thaw_ms) <= GPU_POST_THAW_GRACE_MS);
            if recently_frozen
                && live_gpu_by_root
                    .get(&entry.app_root_pid)
                    .is_some_and(|list| list.iter().any(|&other| other != pid))
            {
                new_quarantines.push((entry.app_root_pid, entry.exe_name.clone()));
            }
            if entry.suspended {
                frozen_gpu_roots
                    .entry(entry.app_root_pid)
                    .or_insert_with(|| entry.exe_name.clone());
            }
        }
        for (root, exe) in new_quarantines {
            self.quarantine_gpu_freeze(root, &exe);
        }

        self.last_gpu_probe_ms
            .retain(|root, _| frozen_gpu_roots.contains_key(root));
        self.gpu_unresponsive_strikes
            .retain(|root, _| frozen_gpu_roots.contains_key(root));
        if self.mode != EnforceMode::Observe {
            for (root, exe) in frozen_gpu_roots {
                if self.is_gpu_freeze_quarantined(root, &exe) {
                    continue;
                }
                let last = self.last_gpu_probe_ms.get(&root).copied().unwrap_or(0);
                if last == 0 || now_ms.saturating_sub(last) >= GPU_HEALTH_PROBE_INTERVAL_MS {
                    self.last_gpu_probe_ms.insert(root, now_ms);
                    match actuator.is_app_window_responsive(root) {
                        Some(true) => {
                            self.gpu_unresponsive_strikes.insert(root, 0);
                        }
                        Some(false) => {
                            let strikes = self.gpu_unresponsive_strikes.entry(root).or_insert(0);
                            *strikes = strikes.saturating_add(1);
                            if *strikes >= GPU_UNRESPONSIVE_STRIKE_LIMIT {
                                self.quarantine_gpu_freeze(root, &exe);
                            }
                        }
                        None => {}
                    }
                }
            }
        }

        // Behavioral self-protection for IPC-frozen extensions and background renderers: probe the
        // host browser window periodically; two consecutive unresponsive checks quarantine the root
        // and immediately thaw every IPC-frozen child.
        let mut ipc_frozen_roots: HashMap<u32, String> = HashMap::new();
        for entry in self.tracked.values() {
            if entry.ipc_wake_frozen && entry.suspended {
                ipc_frozen_roots
                    .entry(entry.app_root_pid)
                    .or_insert_with(|| entry.exe_name.clone());
            }
        }
        self.last_ipc_probe_ms
            .retain(|root, _| ipc_frozen_roots.contains_key(root));
        self.ipc_unresponsive_strikes
            .retain(|root, _| ipc_frozen_roots.contains_key(root));
        if self.mode != EnforceMode::Observe {
            for (root, exe) in ipc_frozen_roots {
                if self.is_ipc_freeze_quarantined(root, &exe, ProcessRole::Extension)
                    && self.is_ipc_freeze_quarantined(root, &exe, ProcessRole::RendererBackground)
                {
                    continue;
                }
                let last = self.last_ipc_probe_ms.get(&root).copied().unwrap_or(0);
                if last == 0 || now_ms.saturating_sub(last) >= IPC_HEALTH_PROBE_INTERVAL_MS {
                    self.last_ipc_probe_ms.insert(root, now_ms);
                    match actuator.is_app_window_responsive(root) {
                        Some(true) => {
                            self.ipc_unresponsive_strikes.insert(root, 0);
                        }
                        Some(false) => {
                            let strikes = self.ipc_unresponsive_strikes.entry(root).or_insert(0);
                            *strikes = strikes.saturating_add(1);
                            if *strikes >= IPC_UNRESPONSIVE_STRIKE_LIMIT {
                                self.quarantine_root_ipc_freeze(root, &exe);
                                self.thaw_ipc_frozen_for_root(root, None, now_ms, actuator);
                            }
                        }
                        None => {}
                    }
                }
            }
        }

        // Determine which app root groups are currently focused, hovered, visible, or have active audio.
        let fg_root = windows
            .foreground_pid
            .and_then(|pid| procs.by_pid.get(&pid))
            .map(|p| p.app_root_pid);

        let hovered_root = windows
            .hovered_pid
            .and_then(|pid| procs.by_pid.get(&pid))
            .map(|p| p.app_root_pid);

        // The app every other app yields the graphics card to: whatever has the focus while it
        // is full screen, or an anti-cheat game even in a window. The game itself is never
        // touched; only the apps FocusGate already manages are moved behind it.
        let gpu_first_root: Option<u32> = windows
            .foreground_pid
            .and_then(|pid| procs.by_pid.get(&pid))
            .filter(|p| {
                self.config.game_gets_gpu_first
                    && (windows.foreground_fullscreen || p.anticheat.is_some())
            })
            .map(|p| p.app_root_pid);

        let mut visible_roots: HashSet<u32> = HashSet::new();
        for &vpid in &windows.visible_pids {
            if let Some(p) = procs.by_pid.get(&vpid) {
                visible_roots.insert(p.app_root_pid);
            }
        }

        let live_cryo_input_roots =
            self.detect_live_cryo_input_roots(windows, fg_root, hovered_root, &visible_roots);
        if self.config.compress_live_tabs && self.mode != EnforceMode::Observe {
            for &root in &live_cryo_input_roots {
                let _ = self.live_cryo_thaw_for_root(root, now_ms, actuator);
            }
        } else {
            for &root in &live_cryo_input_roots {
                self.root_last_input_ms.insert(root, now_ms);
            }
        }

        let mut windowed_roots: HashSet<u32> = HashSet::new();
        for &wpid in &windows.windowed_pids {
            if let Some(p) = procs.by_pid.get(&wpid) {
                windowed_roots.insert(p.app_root_pid);
            }
        }

        // Hidden system-tray GUI apps (e.g. ShareX at 850 MB, Steam in tray): manage them when
        // they hold >= 32 MB RAM (or are already tracked), trimming RAM cleanly without CPU-capping
        // so global hotkeys like PrintScreen remain instantaneous!
        const TRAY_MIN_MANAGE_BYTES: u64 = 32 * 1024 * 1024;
        let mut tray_roots: HashSet<u32> = HashSet::new();
        for &tpid in &windows.tray_windowed_pids {
            if let Some(p) = procs.by_pid.get(&tpid) {
                if !windowed_roots.contains(&p.app_root_pid)
                    && (p.working_set_bytes >= TRAY_MIN_MANAGE_BYTES
                        || self.tracked.contains_key(&p.pid))
                {
                    tray_roots.insert(p.app_root_pid);
                }
            }
        }

        let (multiprocess_roots, multitab_browser_roots) =
            derive_structural_app_roots(&procs.by_pid);
        if windows.tray_hovered {
            self.tray_wake_until_ms = now_ms.saturating_add(TRAY_WAKE_LINGER_MS);
        }
        let tray_wake = now_ms < self.tray_wake_until_ms;
        let second_launch_roots: HashSet<u32> =
            self.second_launch_until_ms.keys().copied().collect();
        self.multitab_roots_prev = multitab_browser_roots.clone();

        let mut audio_roots: HashSet<u32> = HashSet::new();
        let mut audio_owned_by_main_roots: HashSet<u32> = HashSet::new();
        for (&apid, act) in &audio.by_pid {
            if let Some(p) = procs.by_pid.get(&apid) {
                let is_media_app = p.role == ProcessRole::AudioService
                    || multiprocess_roots.contains(&p.app_root_pid);
                let active = if is_media_app {
                    act.is_active_for_media_app()
                } else {
                    act.is_active()
                };
                if active {
                    audio_roots.insert(p.app_root_pid);
                    if p.role == ProcessRole::BrowserMain {
                        audio_owned_by_main_roots.insert(p.app_root_pid);
                    }
                }
            }
        }

        // Universal active-work detection (zero hardcoded compiler/agent/IDE lists):
        // 1) Sustained Disk/File I/O on native desktop apps (never via GetProcessIoCounters on
        //    multi-process Chromium/Electron apps where Mojo Named-Pipe IPC inflates counters).
        // 2) Any non-windowed descendant process (compiler, linker, bundler, encoder, archiver,
        //    AI agent, script) actively burning CPU (>= 15 ms/s) or I/O (>= 256 KB/s) protects
        //    its ancestor terminal/IDE root — never propagating into multi-tab browsers.
        // 3) Live partial download files (`.crdownload`/`.opdownload`/`.part`) protect browsers.
        const CHILD_WORK_CPU_MS_PER_SEC: f64 = 15.0;
        const CHILD_WORK_IO_BYTES_PER_SEC: u128 = 256 * 1024;
        self.activity_samples
            .retain(|pid, _| procs.by_pid.contains_key(pid));
        let io_threshold = self.config.io_work_threshold_bytes_per_sec;
        for (&pid, info) in &procs.by_pid {
            let io_metric = info.io_read_bytes.saturating_add(info.io_write_bytes);
            if let Some(&(prev_cpu, prev_io, prev_ms)) = self.activity_samples.get(&pid) {
                let dt = now_ms.saturating_sub(prev_ms);
                if dt >= 100 {
                    let dcpu_ms = info.cpu_time_100ns.saturating_sub(prev_cpu) as f64 / 10_000.0;
                    let cpu_rate = (dcpu_ms * 1000.0) / dt as f64;
                    let dio = io_metric.saturating_sub(prev_io);
                    let io_rate_bps = (dio as u128 * 1000) / dt as u128;

                    let is_multiproc = multiprocess_roots.contains(&info.app_root_pid);
                    if !is_multiproc
                        && !matches!(
                            info.role,
                            ProcessRole::GpuProcess | ProcessRole::AudioService
                        )
                        && io_threshold > 0
                        && io_rate_bps >= io_threshold as u128
                    {
                        let until = now_ms.saturating_add(self.config.work_holdoff_ms);
                        self.io_work_until_ms.insert(info.app_root_pid, until);
                    }

                    let is_non_gui_worker = !windowed_roots.contains(&info.app_root_pid)
                        && !tray_roots.contains(&info.app_root_pid)
                        && !is_protected_system_process(
                            &info.exe_name,
                            &info.exe_path,
                            info.session_id,
                        );
                    if is_non_gui_worker
                        && (cpu_rate >= CHILD_WORK_CPU_MS_PER_SEC
                            || io_rate_bps >= CHILD_WORK_IO_BYTES_PER_SEC)
                    {
                        let until = now_ms.saturating_add(self.config.work_holdoff_ms);
                        let mut cur = info.parent_pid;
                        for _ in 0..10 {
                            let Some(node) = procs.by_pid.get(&cur) else {
                                break;
                            };
                            if multitab_browser_roots.contains(&node.app_root_pid) {
                                break;
                            }
                            self.io_work_until_ms.insert(node.app_root_pid, until);
                            if node.parent_pid == 0 || node.parent_pid == cur {
                                break;
                            }
                            cur = node.parent_pid;
                        }
                    }

                    self.activity_samples
                        .insert(pid, (info.cpu_time_100ns, io_metric, now_ms));
                }
            } else {
                self.activity_samples
                    .insert(pid, (info.cpu_time_100ns, io_metric, now_ms));
            }
        }
        self.io_work_until_ms.retain(|_, &mut until| until >= now_ms);

        let mut real_work_roots: HashSet<u32> = procs.work_active_roots.clone();
        for &root in self.io_work_until_ms.keys() {
            real_work_roots.insert(root);
        }
        if procs.active_browser_download {
            for &root in &multitab_browser_roots {
                real_work_roots.insert(root);
            }
        }
        // A window that was covered or minimized may have dropped its pictures. The moment it
        // is on screen again, let the app run briefly so it repaints, focused or not.
        for &root in &visible_roots {
            // Only an app that was already running and out of sight; one that has just started
            // has nothing to repaint.
            if self.roots_prev.contains(&root) && !self.visible_roots_prev.contains(&root) {
                self.repaint_until_ms
                    .insert(root, now_ms.saturating_add(REPAINT_AFTER_UNCOVER_MS));
            }
        }
        self.repaint_until_ms.retain(|_, &mut until| until >= now_ms);
        let mut work_roots: HashSet<u32> = real_work_roots.clone();
        for &root in self.repaint_until_ms.keys() {
            work_roots.insert(root);
        }
        self.visible_roots_prev.clone_from(&visible_roots);
        self.roots_prev = procs.by_pid.values().map(|p| p.app_root_pid).collect();

        let allow_ws_trim = self.config.ram_trim_pressure_pct == 0
            || (self.config.ram_trim_pressure_pct < 100
                && procs.system_ram_load_pct >= self.config.ram_trim_pressure_pct);

        const MEM_PRESSURE_GC_WINDOW_MS: u64 = 8_000;
        let hibernate_delay_ms = (self.config.freeze_delay_ms / 2).max(self.config.trim_delay_ms);
        let mut root_last_mp_pulse_ms: HashMap<u32, u64> = HashMap::new();
        let mem_pressure_pulsing_roots: HashSet<u32> = if self.config.enable_browser_mem_pressure {
            self.tracked
                .iter()
                .filter_map(|(&pid, t)| {
                    let root = procs.by_pid.get(&pid)?.app_root_pid;
                    if t.last_mem_pressure_ms != 0 {
                        let e = root_last_mp_pulse_ms.entry(root).or_insert(0);
                        *e = (*e).max(t.last_mem_pressure_ms);
                    }
                    let active_pulse = t.mem_pressure_mode != MEM_PRESSURE_OFF
                        && t.last_mem_pressure_ms != 0
                        && now_ms.saturating_sub(t.last_mem_pressure_ms) < MEM_PRESSURE_GC_WINDOW_MS;
                    let pending_hibernate = t.mem_pressure_mode == MEM_PRESSURE_ACTIVE_GC
                        && !audio_roots.contains(&root)
                        && !work_roots.contains(&root)
                        && t.unfocused_since_ms.is_some_and(|s| {
                            now_ms.saturating_sub(s) >= hibernate_delay_ms
                        });
                    (active_pulse || pending_hibernate).then_some(root)
                })
                .collect()
        } else {
            HashSet::new()
        };

        let suspended_renderer_roots: HashSet<u32> = self
            .tracked
            .iter()
            .filter_map(|(&pid, t)| {
                if !t.suspended {
                    return None;
                }
                let info = procs.by_pid.get(&pid)?;
                matches!(
                    info.role,
                    ProcessRole::RendererActive | ProcessRole::RendererBackground
                )
                .then_some(info.app_root_pid)
            })
            .collect();

        let mut summary = TickSummary::default();
        // Stagger EmptyWorkingSet and clean file-backed page eviction across ticks (max 4 PIDs/tick).
        let mut trim_budget: usize = 4;
        let mut clean_evict_budget: usize = 4;

        // Process GPU processes first so waking an app always thaws its GPU compositor ahead of
        // its renderers.
        let mut ordered_pids: Vec<u32> = procs.by_pid.keys().copied().collect();
        ordered_pids.sort_unstable_by_key(|pid| {
            let role_rank = match procs.by_pid.get(pid).map(|p| p.role) {
                Some(ProcessRole::GpuProcess) => 0u8,
                Some(ProcessRole::BrowserMain) => 1u8,
                Some(ProcessRole::RendererActive) => 2u8,
                _ => 3u8,
            };
            (role_rank, *pid)
        });

        for pid in ordered_pids {
            let Some(info) = procs.by_pid.get(&pid) else {
                continue;
            };
            if !self.is_manageable(info, &procs.by_pid, &windowed_roots, &tray_roots) {
                continue;
            }
            let is_tray_only =
                tray_roots.contains(&info.app_root_pid) && !windowed_roots.contains(&info.app_root_pid);

            let rule = self.config.find_rule(&info.exe_name).cloned();
            if rule.as_ref().is_some_and(|r| r.exempt) {
                actuator.unload_gfx_hook(pid);
                if let Some(mut tracked) = self.tracked.remove(&pid) {
                    if tracked.gpu_low {
                        let _ = actuator.set_gpu_priority_low(pid, false);
                    }
                    if tracked.live_cryo_attached {
                        actuator.live_cryo_detach(pid);
                        tracked.live_cryo_attached = false;
                        tracked.live_cryo_compressed_bytes = 0;
                        tracked.live_cryo_store_bytes = 0;
                    }
                    let mut zero_budget = 0usize;
                    apply_state_transition(
                        pid,
                        now_ms,
                        self.config.retrim_interval_ms,
                        ContainmentState::Active,
                        GfxGateMode::Passthrough,
                        false,
                        VisualParkMode::None,
                        None,
                        info.working_set_bytes,
                        0.0,
                        &mut zero_budget,
                        &mut tracked,
                        false,
                        false,
                        None,
                        true,
                        CryoScope::GcCagesOnly,
                        false,
                        actuator,
                    );
                    if (tracked.has_been_trimmed || tracked.has_been_clean_evicted)
                        && tracked.baseline_ws_bytes > 0
                    {
                        self.restored_baselines.insert(
                            (pid, tracked.create_time_100ns),
                            PersistedBaseline {
                                pid,
                                create_time_100ns: tracked.create_time_100ns,
                                baseline_ws_bytes: tracked.baseline_ws_bytes,
                                baseline_commit_bytes: tracked.baseline_commit_bytes,
                                shared_slack_bytes: tracked.shared_slack_bytes,
                                has_been_trimmed: true,
                            },
                        );
                    }
                }
                continue;
            }

            let root_focused = fg_root == Some(info.app_root_pid);
            let root_hovered = hovered_root == Some(info.app_root_pid)
                || second_launch_roots.contains(&info.app_root_pid)
                || (tray_wake && !multitab_browser_roots.contains(&info.app_root_pid));
            let root_visible = visible_roots.contains(&info.app_root_pid);
            let root_real_work_active = real_work_roots.contains(&info.app_root_pid);
            let root_work_active = work_roots.contains(&info.app_root_pid);
            let pid_audio = audio
                .by_pid
                .get(&pid)
                .copied()
                .unwrap_or_default();
            let is_multiprocess = multiprocess_roots.contains(&info.app_root_pid);
            let is_multitab_browser = multitab_browser_roots.contains(&info.app_root_pid);
            let pid_audio_active = if info.role == ProcessRole::AudioService || is_multiprocess {
                pid_audio.is_active_for_media_app()
            } else {
                pid_audio.is_active()
            };
            // A running audio stream is a real-time obligation even while it is silent (a game
            // muted in the background, Roblox Studio with a tool silencing its output). Measured:
            // under the hard CPU cap a busy 32-thread process leaves a new thread waiting 17-19 s,
            // and at idle priority under an all-core load 5-7 s. So such a process is never
            // capped or deprioritised.
            let pid_has_running_stream = pid_audio.has_active_unmuted_stream;
            let root_has_audio = audio_roots.contains(&info.app_root_pid);
            let root_audio_owned_by_main = audio_owned_by_main_roots.contains(&info.app_root_pid);
            let is_clipboard_owner = windows.clipboard_owner_pid == Some(pid);

            let is_renderer_or_ext = matches!(
                info.role,
                ProcessRole::RendererActive
                    | ProcessRole::RendererBackground
                    | ProcessRole::Extension
            );
            // Never touch SetPriorityClass on multi-process renderers (original_priority = 0)
            // so Chromium/Gecko's own per-tab IDLE vs NORMAL priority signal stays 100% untainted!
            let original_prio = if is_renderer_or_ext {
                0
            } else if info.priority_class != 0 && info.priority_class != IDLE_PRIORITY_CLASS {
                info.priority_class
            } else {
                NORMAL_PRIORITY_CLASS
            };

            let gpu_quarantined = self.is_gpu_freeze_quarantined(info.app_root_pid, &info.exe_name);
            let ext_ipc_quarantined = self.is_ipc_freeze_quarantined(
                info.app_root_pid,
                &info.exe_name,
                ProcessRole::Extension,
            );
            let bg_ipc_quarantined = self.is_ipc_freeze_quarantined(
                info.app_root_pid,
                &info.exe_name,
                ProcessRole::RendererBackground,
            );
            let entry = self.tracked.entry(pid).or_insert_with(|| {
                let restored = self
                    .restored_baselines
                    .remove(&(pid, info.create_time_100ns));
                let (base_ws, base_commit, slack, trimmed) = if let Some(rb) = restored {
                    (
                        rb.baseline_ws_bytes.max(info.working_set_bytes),
                        rb.baseline_commit_bytes,
                        rb.shared_slack_bytes,
                        rb.has_been_trimmed,
                    )
                } else {
                    (
                        info.working_set_bytes,
                        info.pagefile_bytes,
                        info.working_set_bytes.saturating_sub(info.pagefile_bytes),
                        false,
                    )
                };
                TrackedProcess {
                    app_root_pid: info.app_root_pid,
                    exe_name: info.exe_name.clone(),
                    role: info.role,
                    create_time_100ns: info.create_time_100ns,
                    state: ContainmentState::Active,
                    unfocused_since_ms: None,
                    gpu_quiet_since_ms: None,
                    last_thaw_ms: 0,
                    last_trim_ms: 0,
                    post_trim_ws_bytes: info.working_set_bytes,
                    last_clean_evict_ms: 0,
                    last_clean_evict_ws: info.working_set_bytes,
                    last_dotnet_gc_ms: 0,
                    last_dotnet_gc_commit: info.pagefile_bytes,
                    post_dotnet_gc_evict_after_ms: 0,
                    last_dotnet_repair_ms: 0,
                    last_dotnet_repair_commit: info.pagefile_bytes,
                    last_cpu_100ns: info.cpu_time_100ns,
                    last_io_bytes: info.io_read_bytes.saturating_add(info.io_write_bytes),
                    last_sample_ms: now_ms,
                    baseline_ws_bytes: base_ws,
                    baseline_commit_bytes: base_commit,
                    shared_slack_bytes: slack,
                    has_been_trimmed: trimmed,
                    has_been_clean_evicted: false,
                    original_priority: original_prio,
                    browser_backgrounded: (root_focused || root_visible)
                        && info.role == ProcessRole::RendererBackground
                        && is_multitab_browser,
                    throttled: false,
                    cpu_capped: false,
                    gpu_low: false,
                    gpu_low_refused: false,
                    suspended: false,
                    ipc_wake_frozen: false,
                    cryo_compressed: false,
                    ipc_idle_since_ms: None,
                    ipc_backoff_until_ms: 0,
                    ipc_short_freeze_streak: 0,
                    ipc_recent_wakes: Vec::new(),
                    ipc_timer_pulse_due_ms: 0,
                    ipc_timer_interval_ms: 0,
                    ipc_timer_pulse_started_ms: 0,
                    ipc_timer_pulse_saw_io: false,
                    frozen_since_ms: 0,
                    freeze_backoff_until_ms: 0,
                    pause_began_ms: 0,
                    last_pause_ms: 0,
                    short_pause_streak: 0,
                    pulse_started_ms: 0,
                    next_pulse_due_ms: 0,
                    ws_capped: false,
                    visual_park_mode: VisualParkMode::None,
                    parked_threads: 0,
                    mem_pressure_mode: MEM_PRESSURE_OFF,
                    last_mem_pressure_ms: 0,
                    mem_hook_announced: false,
                    gfx_mode: GfxGateMode::Passthrough,
                    live_cryo_attached: false,
                    live_cryo_attach_failures: 0,
                    live_cryo_attach_backoff_until_ms: 0,
                    live_cryo_quiet_since_ms: None,
                    live_cryo_last_compress_req_ms: 0,
                    live_cryo_cpu_ema: 0.0,
                    live_cryo_compressed_bytes: 0,
                    live_cryo_store_bytes: 0,
                    has_been_live_cryo_compressed: false,
                }
            });

            let cur_io_bytes = info.io_read_bytes.saturating_add(info.io_write_bytes);
            let io_bytes_delta = cur_io_bytes.saturating_sub(entry.last_io_bytes);
            entry.last_io_bytes = cur_io_bytes;

            // Compute recent CPU rate (ms of CPU time per wall-clock second) BEFORE role decisions
            // so an actively playing YouTube tab (even if Windows/Chrome left it at IDLE priority!)
            // is immediately recognized as active and NEVER treated as an idle background tab.
            let dt_ms = now_ms.saturating_sub(entry.last_sample_ms);
            let cpu_ms_per_sec = if dt_ms >= 50 {
                let dcpu_ms =
                    info.cpu_time_100ns.saturating_sub(entry.last_cpu_100ns) as f64 / 10_000.0;
                entry.last_cpu_100ns = info.cpu_time_100ns;
                entry.last_sample_ms = now_ms;
                let rate = (dcpu_ms * 1000.0) / dt_ms as f64;
                entry.live_cryo_cpu_ema = if entry.live_cryo_cpu_ema == 0.0 {
                    rate
                } else {
                    entry.live_cryo_cpu_ema * 0.65 + rate * 0.35
                };
                rate
            } else {
                0.0
            };

            // Maintain true browser-backgrounded status using Chromium's untainted per-tab
            // IDLE_PRIORITY_CLASS signal (since FocusGate never alters browser renderer priority!),
            // while still protecting actively busy tabs (`cpu_ms_per_sec >= 10.0`).
            let was_browser_bg = entry.browser_backgrounded;
            let is_renderer = matches!(
                info.role,
                ProcessRole::RendererActive | ProcessRole::RendererBackground
            );
            if is_renderer {
                if !is_multitab_browser {
                    entry.browser_backgrounded = false;
                } else if cpu_ms_per_sec >= 10.0 {
                    // Actively rendering/decoding/interacting -> definitely NOT an idle background tab!
                    entry.browser_backgrounded = false;
                } else if root_focused || root_visible {
                    entry.browser_backgrounded = info.role == ProcessRole::RendererBackground;
                } else if info.priority_class != 0 && info.priority_class != IDLE_PRIORITY_CLASS {
                    entry.browser_backgrounded = false;
                }
            } else {
                entry.browser_backgrounded = false;
            }

            let effective_role = if is_renderer {
                if entry.browser_backgrounded {
                    ProcessRole::RendererBackground
                } else {
                    ProcessRole::RendererActive
                }
            } else {
                info.role
            };
            entry.app_root_pid = info.app_root_pid;
            entry.role = effective_role;
            if effective_role == ProcessRole::GpuProcess {
                self.gpu_cpu_ema_by_root
                    .insert(info.app_root_pid, entry.live_cryo_cpu_ema);
            }

            let gpu_is_quiet = if effective_role == ProcessRole::GpuProcess {
                if root_visible
                    || root_focused
                    || (self.config.unfreeze_on_hover && root_hovered)
                    || root_work_active
                    || cpu_ms_per_sec >= GPU_FREEZE_MAX_CPU_MS_PER_SEC
                {
                    entry.gpu_quiet_since_ms = None;
                    false
                } else {
                    let since = *entry.gpu_quiet_since_ms.get_or_insert(now_ms);
                    now_ms.saturating_sub(since) >= GPU_QUIET_SETTLE_MS
                }
            } else {
                false
            };
            // Sound made by the web engine itself (a video or call in a hidden browser) can need
            // the GPU process at any moment: the next video in a playlist sets up its decoder
            // there and would wait on a frozen one, with no sign we could see. Sound from the
            // app's own main process (a native player such as Spotify) never goes through it.
            let web_audio_may_need_gpu = root_has_audio && !root_audio_owned_by_main;
            let gpu_can_freeze = effective_role == ProcessRole::GpuProcess
                && !root_visible
                && !pid_audio_active
                && !web_audio_may_need_gpu
                && !gpu_quarantined
                && gpu_is_quiet;

            if entry.ipc_timer_pulse_started_ms != 0 && io_bytes_delta != 0 {
                entry.ipc_timer_pulse_saw_io = true;
            }
            if entry.ipc_wake_frozen
                && entry.suspended
                && entry.ipc_timer_pulse_due_ms != 0
                && now_ms >= entry.ipc_timer_pulse_due_ms
                && actuator.set_suspended(pid, false)
            {
                entry.suspended = false;
                entry.ipc_wake_frozen = false;
                entry.cryo_compressed = false;
                entry.last_thaw_ms = now_ms;
                entry.frozen_since_ms = 0;
                entry.ipc_idle_since_ms = None;
                entry.ipc_timer_pulse_due_ms = 0;
                entry.ipc_timer_pulse_started_ms = now_ms;
                entry.ipc_timer_pulse_saw_io = false;
                entry.state = ContainmentState::Active;
            }

            // A keep-alive wake-up is part of the pause it interrupts, not the end of it.
            if !entry.suspended && entry.pause_began_ms != 0 && entry.pulse_started_ms == 0 {
                let lasted = now_ms.saturating_sub(entry.pause_began_ms);
                entry.pause_began_ms = 0;
                entry.last_pause_ms = lasted;
                if lasted < SHORT_PAUSE_MS {
                    entry.short_pause_streak = entry.short_pause_streak.saturating_add(1).min(4);
                    let hold = repause_hold_ms(entry.short_pause_streak);
                    entry.freeze_backoff_until_ms =
                        entry.freeze_backoff_until_ms.max(now_ms.saturating_add(hold));
                } else if lasted >= LASTING_PAUSE_MS {
                    entry.short_pause_streak = entry.short_pause_streak.saturating_sub(1);
                }
            }

            let ipc_quarantined = match effective_role {
                ProcessRole::Extension => ext_ipc_quarantined,
                ProcessRole::RendererBackground => bg_ipc_quarantined,
                _ => true,
            };
            let is_gecko_content = info.command_line.to_ascii_lowercase().contains("-contentproc");
            let use_ipc_wake_freeze = is_multiprocess
                && !is_gecko_content
                && matches!(
                    effective_role,
                    ProcessRole::Extension | ProcessRole::RendererBackground
                );
            let ipc_allow_freeze = rule.as_ref().map(|r| r.allow_freeze).unwrap_or(true);
            let ipc_can_freeze = use_ipc_wake_freeze
                && ipc_allow_freeze
                && !pid_audio_active
                && !pid_has_running_stream
                && !is_clipboard_owner
                && !root_real_work_active
                && !ipc_quarantined
                && now_ms >= entry.ipc_backoff_until_ms
                && (entry.ipc_wake_frozen
                    || (cpu_ms_per_sec < IPC_FREEZE_MAX_CPU_MS_PER_SEC && io_bytes_delta == 0));
            let ipc_ready_to_freeze = if ipc_can_freeze {
                if entry.ipc_wake_frozen && entry.suspended {
                    true
                } else {
                    let since = *entry.ipc_idle_since_ms.get_or_insert(now_ms);
                    let settle_ms = if entry.last_thaw_ms != 0 {
                        self.config
                            .bg_tab_freeze_delay_ms
                            .min(IPC_RE_FREEZE_SETTLE_MS)
                    } else {
                        self.config.bg_tab_freeze_delay_ms
                    };
                    now_ms.saturating_sub(since) >= settle_ms
                }
            } else {
                entry.ipc_idle_since_ms = None;
                false
            };

            // Detect Chromium/browser tab switch wake ONLY when a previously backgrounded tab
            // inside a focused multi-tab browser is explicitly promoted above IDLE_PRIORITY_CLASS!
            let browser_woke_renderer = root_focused
                && entry.suspended
                && was_browser_bg
                && !entry.browser_backgrounded;

            let effective_root_work_active = if matches!(
                effective_role,
                ProcessRole::Extension | ProcessRole::RendererBackground
            ) {
                root_real_work_active
            } else {
                root_work_active
            };

            let (desired_state, desired_gfx) = decide_process_target(
                &self.config,
                now_ms,
                effective_role,
                entry,
                root_focused,
                root_hovered,
                root_visible,
                effective_root_work_active,
                pid_audio_active,
                root_has_audio,
                root_audio_owned_by_main,
                is_clipboard_owner,
                browser_woke_renderer,
                allow_ws_trim,
                gpu_can_freeze,
                use_ipc_wake_freeze,
                ipc_ready_to_freeze,
                rule.as_ref(),
            );

            // Accurate pre-trim RAM baseline tracking:
            // - Always grow baseline when working set exceeds previous baseline.
            // - Before FocusGate ever trims a PID, follow its live untrimmed working set.
            // - Once FocusGate has trimmed a PID, NEVER collapse its baseline downward just
            //   because it regained focus or was thawed (Windows faults pages back lazily).
            //   Only reduce baseline if committed private memory (`pagefile_bytes`) genuinely
            //   shrank (e.g., user closed tabs or app ran GC).
            let has_evicted = entry.has_been_trimmed
                || entry.has_been_clean_evicted
                || entry.has_been_live_cryo_compressed;
            if info.working_set_bytes > entry.baseline_ws_bytes || entry.baseline_ws_bytes == 0 {
                entry.baseline_ws_bytes = info.working_set_bytes;
                entry.baseline_commit_bytes = info.pagefile_bytes;
                entry.shared_slack_bytes =
                    info.working_set_bytes.saturating_sub(info.pagefile_bytes);
            } else if !has_evicted
                && desired_state == ContainmentState::Active
                && entry.state == ContainmentState::Active
            {
                entry.baseline_ws_bytes = info.working_set_bytes;
                entry.baseline_commit_bytes = info.pagefile_bytes;
                entry.shared_slack_bytes =
                    info.working_set_bytes.saturating_sub(info.pagefile_bytes);
            } else if has_evicted
                && !entry.cryo_compressed
                && entry.live_cryo_compressed_bytes == 0
                && info.pagefile_bytes > 0
                && info.pagefile_bytes < entry.baseline_commit_bytes
            {
                let reduced_cap = info
                    .working_set_bytes
                    .max(info.pagefile_bytes.saturating_add(entry.shared_slack_bytes));
                entry.baseline_ws_bytes = entry.baseline_ws_bytes.min(reduced_cap);
                entry.baseline_commit_bytes = info.pagefile_bytes;
            }

            // Apply enforcement actions (unless Observe mode).
            if self.mode != EnforceMode::Observe {
                // GPU work of everything but the focused game waits behind the game. Nothing
                // stops drawing: with the card free, a background app draws as fast as before.
                let want_gpu_low = gpu_first_root.is_some_and(|g| g != info.app_root_pid)
                    && !(self.config.unfreeze_on_hover && root_hovered)
                    && matches!(
                        effective_role,
                        ProcessRole::GpuProcess | ProcessRole::NativeApp
                    );
                if want_gpu_low {
                    if !entry.gpu_low && !entry.gpu_low_refused {
                        if actuator.set_gpu_priority_low(pid, true) {
                            entry.gpu_low = true;
                        } else {
                            entry.gpu_low_refused = true;
                        }
                    }
                } else {
                    if entry.gpu_low {
                        let _ = actuator.set_gpu_priority_low(pid, false);
                        entry.gpu_low = false;
                    }
                    entry.gpu_low_refused = false;
                }

                let visible_media_on_top = root_visible && (root_has_audio || pid_audio_active);
                let app_considered_active = root_focused
                    || (self.config.unfreeze_on_hover && root_hovered)
                    || (self.config.respect_visible_windows && root_visible)
                    || visible_media_on_top
                    || effective_root_work_active;

                let defer_freeze_for_gc = desired_state == ContainmentState::Frozen
                    && !entry.suspended
                    && !app_considered_active
                    && mem_pressure_pulsing_roots.contains(&info.app_root_pid);
                let effective_state = if (self.mode == EnforceMode::Throttle || defer_freeze_for_gc)
                    && desired_state == ContainmentState::Frozen
                {
                    if app_considered_active && effective_role == ProcessRole::Extension {
                        ContainmentState::Active
                    } else if allow_ws_trim {
                        ContainmentState::Trimmed
                    } else {
                        ContainmentState::Throttled
                    }
                } else {
                    desired_state
                };

                let want_gfx_hook = self.config.enable_gfx_hook
                    && should_attach_gfx_hook(&self.config, info, rule.as_ref());
                let want_browser_mem_hook = self.config.enable_browser_mem_pressure
                    && is_multiprocess
                    && !rule.as_ref().is_some_and(|r| r.exempt)
                    && effective_role == ProcessRole::BrowserMain;

                // Attach in-process DXGI graphics hook or specialized BrowserMain memory-pressure
                // IAT hook ONLY while the target process is running (never into suspended PIDs!).
                let mut newly_hooked = false;
                let mut newly_mem_hooked = false;
                if want_gfx_hook && !entry.suspended && desired_gfx != GfxGateMode::Passthrough {
                    let was_hooked = actuator.poll_gfx_telemetry(pid).is_some_and(|h| h.attached);
                    if actuator.try_attach_gfx_hook(pid, &info.exe_name, now_ms) && !was_hooked {
                        newly_hooked = true;
                    }
                } else if want_browser_mem_hook
                    && !entry.suspended
                    && !app_considered_active
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled
                            | ContainmentState::Trimmed
                            | ContainmentState::AudioOnly
                    )
                {
                    let was_hooked = actuator.poll_gfx_telemetry(pid).is_some_and(|h| h.attached);
                    // Once per process, not once per tick: a helper that was loaded but never
                    // reports itself attached would otherwise count as "just hooked" forever,
                    // and the cleanup signal re-sent every tick postpones this app's freezes
                    // without end (Spotify stayed at 890 MB instead of about 400 MB).
                    if actuator.try_attach_browser_mem_hook(pid, &info.exe_name, now_ms)
                        && !was_hooked
                        && !entry.mem_hook_announced
                    {
                        entry.mem_hook_announced = true;
                        newly_mem_hooked = true;
                    }
                } else if !want_gfx_hook && !want_browser_mem_hook {
                    if actuator.poll_gfx_telemetry(pid).is_some_and(|h| h.attached) {
                        actuator.unload_gfx_hook(pid);
                    }
                    entry.mem_pressure_mode = MEM_PRESSURE_OFF;
                    entry.mem_hook_announced = false;
                }
                if newly_hooked {
                    // Force fresh SharedChannel (which starts at Passthrough) to immediately
                    // receive desired_gfx + initial IDXGIDevice3::Trim() VRAM eviction request!
                    entry.gfx_mode = GfxGateMode::Passthrough;
                }

                // Drive specialized per-engine memory stripping on unfocused Chromium/Electron/CEF:
                // - MEM_PRESSURE_ACTIVE_GC (1): V8 background compaction + GC + occlusion + clean-page eviction
                // - MEM_PRESSURE_HIBERNATE_UI (2): once unfocused & silent past trim_delay_ms, also
                //   tears down hidden CEF UI to `about:blank` (reloads cleanly on focus/hover, 0 pagefile).
                //
                // Both levels tell the app its window is hidden and that memory is critically
                // low. It answers by dropping decoded images and compositor surfaces, which
                // is only invisible if nobody can see the window: an unfocused window that is
                // still on screen (second monitor) would lose its pictures. Such a window keeps
                // its content; its window process is frozen and compressed instead, losslessly.
                const MEM_PRESSURE_REPULSE_MS: u64 = 90_000;
                if want_browser_mem_hook
                    && !app_considered_active
                    && !root_visible
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled
                            | ContainmentState::Trimmed
                            | ContainmentState::AudioOnly
                    )
                {
                    let unfocused_idle_ms = entry
                        .unfocused_since_ms
                        .map(|s| now_ms.saturating_sub(s))
                        .unwrap_or(0);
                    let target_mp_mode = if !root_has_audio
                        && !pid_audio_active
                        && unfocused_idle_ms >= hibernate_delay_ms
                    {
                        MEM_PRESSURE_HIBERNATE_UI
                    } else {
                        MEM_PRESSURE_ACTIVE_GC
                    };
                    let mode_upgraded = target_mp_mode > entry.mem_pressure_mode;
                    let repulse_allowed = target_mp_mode != MEM_PRESSURE_HIBERNATE_UI
                        && !suspended_renderer_roots.contains(&info.app_root_pid);
                    let should_pulse = entry.mem_pressure_mode == MEM_PRESSURE_OFF
                        || newly_mem_hooked
                        || mode_upgraded
                        || (repulse_allowed
                            && entry.last_mem_pressure_ms != 0
                            && now_ms.saturating_sub(entry.last_mem_pressure_ms)
                                >= MEM_PRESSURE_REPULSE_MS);
                    if target_mp_mode != entry.mem_pressure_mode || should_pulse {
                        actuator.set_browser_mem_pressure_mode(
                            pid,
                            target_mp_mode,
                            should_pulse,
                            now_ms,
                        );
                        entry.mem_pressure_mode = target_mp_mode;
                        if should_pulse {
                            entry.last_mem_pressure_ms = now_ms;
                        }
                    }
                } else if entry.mem_pressure_mode != MEM_PRESSURE_OFF {
                    actuator.set_browser_mem_pressure_mode(pid, MEM_PRESSURE_OFF, false, now_ms);
                    entry.mem_pressure_mode = MEM_PRESSURE_OFF;
                }

                // NEVER CPU-cap ANY renderer while its browser is focused/hovered, never CPU-cap
                // hidden tray apps (keeps global hotkeys instant), never CPU-cap active jobs, and
                // never CPU-cap audio-producing processes! During AudioOnly, we CAN safely CPU-cap
                // hidden GpuProcess (never decodes audio) and pure-UI renderers of apps whose
                // BrowserMain owns the native audio engine (e.g. Spotify's CEF UI).
                let browser_active = root_focused
                    || (self.config.unfreeze_on_hover && root_hovered)
                    || root_work_active;
                let audio_blocks_cpu_cap = root_has_audio
                    && !(root_audio_owned_by_main
                        && !pid_audio_active
                        && matches!(
                            effective_role,
                            ProcessRole::GpuProcess | ProcessRole::RendererActive
                        ));
                let should_cpu_cap = !browser_active
                    && !is_tray_only
                    && !pid_has_running_stream
                    && !audio_blocks_cpu_cap
                    && !mem_pressure_pulsing_roots.contains(&info.app_root_pid)
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled | ContainmentState::Trimmed
                    )
                    // Not the main process of a browser-engine app: it is the one that must
                    // answer a tray click, a clicked link handed over by a second launch or a
                    // global hotkey, and it has to bring its own window forward. At 2.5% of
                    // one core that took seconds, long enough for Windows to refuse it the
                    // foreground. It is nearly idle when hidden, so the cap saved little.
                    && matches!(
                        effective_role,
                        ProcessRole::GpuProcess
                            | ProcessRole::NativeApp
                            | ProcessRole::RendererActive
                    );

                let allow_audio_cold_trim = allow_ws_trim
                    && effective_role != ProcessRole::AudioService
                    && entry
                        .unfocused_since_ms
                        .is_some_and(|s| now_ms.saturating_sub(s) >= self.config.trim_delay_ms);

                // Never apply a kernel hard working-set ceiling to browser tabs or extensions
                // (a 24 MB hard WS cap causes severe page-fault stalls during in-band IPC and
                // tab switches). Only cap hidden native-audio UI (e.g. Spotify) when working-set
                // trimming is actively allowed.
                const TRIMMED_WS_CAP_BYTES: u64 = 24 * 1024 * 1024;
                let desired_ws_cap = if allow_ws_trim
                    && effective_state == ContainmentState::Trimmed
                    && root_audio_owned_by_main
                    && !pid_audio_active
                    && matches!(
                        effective_role,
                        ProcessRole::RendererActive | ProcessRole::GpuProcess
                    ) {
                    Some(TRIMMED_WS_CAP_BYTES)
                } else {
                    None
                };

                // A frozen app's own keep-alive timer only fires during a wake-up, so each
                // keep-alive goes out late by up to one wake-up interval. Discord's gateway
                // (41.25 s keep-alive) drops the connection once keep-alives are ~60 s apart, so
                // the interval must stay well under ~18 s; longer values in saved rules are
                // clamped for the same reason.
                const AUTO_TCP_HEARTBEAT_MS: u64 = focusgate_shared::KEEP_ALIVE_WAKE_INTERVAL_MS;
                let heartbeat_pulse_ms = if effective_role == ProcessRole::GpuProcess {
                    None
                } else {
                    match rule.as_ref().and_then(|r| r.heartbeat_pulse_ms) {
                        Some(0) => None,
                        Some(ms) => Some(ms.min(AUTO_TCP_HEARTBEAT_MS)),
                        None => {
                            let is_realtime_tcp_app = is_multiprocess
                                && !is_multitab_browser
                                && procs.tcp_connected_roots.contains(&info.app_root_pid);
                            is_realtime_tcp_app.then_some(AUTO_TCP_HEARTBEAT_MS)
                        }
                    }
                };
                let desired_visual_park = if !app_considered_active
                    && !is_tray_only
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled
                            | ContainmentState::Trimmed
                            | ContainmentState::AudioOnly
                    )
                    && matches!(
                        effective_role,
                        ProcessRole::GpuProcess
                            | ProcessRole::BrowserMain
                            | ProcessRole::RendererActive
                            | ProcessRole::RendererBackground
                            | ProcessRole::NativeApp
                    ) {
                    if root_has_audio || pid_audio_active {
                        VisualParkMode::SafeVisual
                    } else {
                        VisualParkMode::SafeVisualIdle
                    }
                } else {
                    VisualParkMode::None
                };

                if effective_state == ContainmentState::Frozen && entry.live_cryo_attached {
                    actuator.live_cryo_detach(pid);
                    entry.live_cryo_attached = false;
                    entry.live_cryo_compressed_bytes = 0;
                    entry.live_cryo_store_bytes = 0;
                    entry.live_cryo_quiet_since_ms = None;
                }

                apply_state_transition(
                    pid,
                    now_ms,
                    self.config.retrim_interval_ms,
                    effective_state,
                    desired_gfx,
                    should_cpu_cap,
                    desired_visual_park,
                    if use_ipc_wake_freeze {
                        None
                    } else {
                        heartbeat_pulse_ms
                    },
                    info.working_set_bytes,
                    cpu_ms_per_sec,
                    &mut trim_budget,
                    entry,
                    allow_ws_trim,
                    allow_audio_cold_trim,
                    desired_ws_cap,
                    // The network service of an app we keep connected carries its keep-alive:
                    // starved of CPU, the keep-alive is late no matter how the UI is woken.
                    // Extensions in an active browser also keep full priority so IPC wakes run at
                    // full speed with zero EcoQoS lag.
                    !is_tray_only
                        && !pid_has_running_stream
                        && !(app_considered_active && effective_role == ProcessRole::Extension)
                        && !(heartbeat_pulse_ms.is_some()
                            && effective_role == ProcessRole::NetworkService),
                    if !self.config.cryo_allocator_pools {
                        CryoScope::GcCagesOnly
                    } else if matches!(
                        effective_role,
                        ProcessRole::GpuProcess
                            | ProcessRole::RendererActive
                            | ProcessRole::RendererBackground
                            | ProcessRole::Extension
                    ) {
                        CryoScope::GcPoolsAndHeaps
                    } else {
                        CryoScope::GcCagesOnly
                    },
                    use_ipc_wake_freeze,
                    actuator,
                );

                let live_eligible = self.config.compress_live_tabs
                    && is_live_cryo_eligible_chromium_process(
                        info,
                        effective_role,
                        is_multiprocess,
                        rule.as_ref(),
                    )
                    && !entry.suspended
                    && !entry.ipc_wake_frozen
                    && !entry.cryo_compressed
                    && effective_state != ContainmentState::Frozen;
                if !live_eligible {
                    if entry.live_cryo_attached {
                        actuator.live_cryo_detach(pid);
                        entry.live_cryo_attached = false;
                        entry.live_cryo_compressed_bytes = 0;
                        entry.live_cryo_store_bytes = 0;
                    }
                    entry.live_cryo_quiet_since_ms = None;
                } else {
                    let tab_promoted =
                        root_focused && was_browser_bg && !entry.browser_backgrounded;
                    let input_on_root = live_cryo_input_roots.contains(&info.app_root_pid);
                    let gpu_ema = self
                        .gpu_cpu_ema_by_root
                        .get(&info.app_root_pid)
                        .copied()
                        .unwrap_or(0.0);
                    let pid_busy = cpu_ms_per_sec >= LIVE_CRYO_BUSY_CPU_MS_PER_SEC
                        || entry.live_cryo_cpu_ema >= LIVE_CRYO_BUSY_EMA_MS_PER_SEC
                        || pid_audio_active
                        || pid_has_running_stream;
                    let active_tab_media_busy = effective_role == ProcessRole::RendererActive
                        && ((root_has_audio && !root_audio_owned_by_main)
                            || gpu_ema >= LIVE_CRYO_GPU_VIDEO_EMA_MS_PER_SEC
                            || root_real_work_active);
                    let skip_for_activity = pid_busy || active_tab_media_busy;

                    if tab_promoted && entry.live_cryo_attached {
                        let _ = actuator.live_cryo_thaw(pid);
                        self.root_last_input_ms.insert(info.app_root_pid, now_ms);
                    }
                    if skip_for_activity && entry.live_cryo_attached && entry.live_cryo_compressed_bytes > 0 {
                        let _ = actuator.live_cryo_thaw(pid);
                    }

                    if input_on_root || tab_promoted || skip_for_activity {
                        entry.live_cryo_quiet_since_ms = Some(now_ms);
                    } else {
                        let quiet_since = *entry.live_cryo_quiet_since_ms.get_or_insert(now_ms);
                        let quiet_ms = now_ms.saturating_sub(quiet_since);
                        let required_quiet_ms = if root_focused || root_hovered {
                            LIVE_CRYO_QUIET_MS
                        } else {
                            LIVE_CRYO_UNFOCUSED_QUIET_MS
                        };
                        if quiet_ms >= required_quiet_ms {
                            if !entry.live_cryo_attached
                                && info.working_set_bytes >= LIVE_CRYO_MIN_WS_BYTES
                                && now_ms >= entry.live_cryo_attach_backoff_until_ms
                            {
                                if actuator.live_cryo_attach(pid) {
                                    entry.live_cryo_attached = true;
                                    entry.live_cryo_attach_failures = 0;
                                    entry.live_cryo_attach_backoff_until_ms = 0;
                                    entry.live_cryo_last_compress_req_ms = 0;
                                } else {
                                    entry.live_cryo_attach_failures =
                                        entry.live_cryo_attach_failures.saturating_add(1).min(5);
                                    let backoff =
                                        live_cryo_attach_backoff_ms(entry.live_cryo_attach_failures);
                                    entry.live_cryo_attach_backoff_until_ms =
                                        now_ms.saturating_add(backoff);
                                }
                            }
                            if entry.live_cryo_attached
                                && (entry.live_cryo_last_compress_req_ms == 0
                                    || now_ms.saturating_sub(entry.live_cryo_last_compress_req_ms)
                                        >= LIVE_CRYO_RECOMPRESS_INTERVAL_MS)
                            {
                                if actuator.live_cryo_compress(pid) {
                                    entry.live_cryo_last_compress_req_ms = now_ms;
                                }
                            }
                        }
                    }

                    if entry.live_cryo_attached {
                        let lc = actuator.live_cryo_stats(pid);
                        entry.live_cryo_attached = lc.attached;
                        entry.live_cryo_compressed_bytes = lc.compressed_raw_bytes;
                        entry.live_cryo_store_bytes = lc.store_bytes;
                        if lc.compressed_raw_bytes > 0 {
                            entry.has_been_live_cryo_compressed = true;
                        }
                    } else {
                        entry.live_cryo_compressed_bytes = 0;
                        entry.live_cryo_store_bytes = 0;
                    }
                }

                // Zero-injection, zero-pagefile .NET 5+ GC trigger (`\\.\pipe\dotnet-diagnostic-<PID>`
                // EventPipe `GCHeapCollectKeyword`) for unfocused .NET desktop apps (e.g. ShareX,
                // PowerToys, Paint.NET, Playnite). Returns false in ~2 us for non-.NET processes.
                if effective_state == ContainmentState::Active {
                    entry.post_dotnet_gc_evict_after_ms = 0;
                    actuator.abort_dotnet_leak_repair(pid);
                } else if self.config.enable_dotnet_leak_repair
                    && !app_considered_active
                    && !entry.suspended
                    && !pid_audio_active
                    && matches!(
                        effective_role,
                        ProcessRole::NativeApp | ProcessRole::BrowserMain
                    )
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled | ContainmentState::Trimmed
                    )
                    && entry
                        .unfocused_since_ms
                        .is_some_and(|s| now_ms.saturating_sub(s) >= self.config.trim_delay_ms)
                {
                    const DOTNET_REPAIR_GROWTH_BYTES: u64 = 16 * 1024 * 1024;
                    const DOTNET_REPAIR_MIN_INTERVAL_MS: u64 = 60_000;
                    const POST_DOTNET_REPAIR_EVICT_DELAY_MS: u64 = 2_000;
                    // The repair module itself costs the app some memory (measured 10-25 MB on
                    // a throwaway with nothing to fix), so a small app is left alone until it
                    // grows: it cannot be leaking enough to win that back. Once the module is in,
                    // later passes are cheap and follow growth alone.
                    const DOTNET_REPAIR_MIN_COMMIT_BYTES: u64 = 256 * 1024 * 1024;
                    let big_enough = info.pagefile_bytes >= DOTNET_REPAIR_MIN_COMMIT_BYTES;
                    if entry.last_dotnet_repair_ms > 0 && info.pagefile_bytes > 0 {
                        entry.last_dotnet_repair_commit =
                            entry.last_dotnet_repair_commit.min(info.pagefile_bytes);
                    }
                    let first_repair = entry.last_dotnet_repair_ms == 0;
                    let re_repair_due = !first_repair
                        && now_ms.saturating_sub(entry.last_dotnet_repair_ms)
                            >= self.config.retrim_interval_ms.max(DOTNET_REPAIR_MIN_INTERVAL_MS)
                        && info.pagefile_bytes
                            >= entry
                                .last_dotnet_repair_commit
                                .saturating_add(DOTNET_REPAIR_GROWTH_BYTES);
                    if (first_repair && big_enough) || re_repair_due {
                        let triggered =
                            actuator.trigger_dotnet_leak_repair(pid, &info.exe_name, now_ms);
                        entry.last_dotnet_repair_ms = now_ms;
                        entry.last_dotnet_repair_commit = info.pagefile_bytes;
                        if triggered {
                            entry.post_dotnet_gc_evict_after_ms =
                                now_ms.saturating_add(POST_DOTNET_REPAIR_EVICT_DELAY_MS);
                        }
                    }
                }

                if effective_state != ContainmentState::Active && self.config.enable_dotnet_gc
                    && !app_considered_active
                    && !entry.suspended
                    && !pid_audio_active
                    && matches!(
                        effective_role,
                        ProcessRole::NativeApp | ProcessRole::BrowserMain
                    )
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled | ContainmentState::Trimmed
                    )
                    && entry
                        .unfocused_since_ms
                        .is_some_and(|s| now_ms.saturating_sub(s) >= self.config.trim_delay_ms)
                {
                    const DOTNET_GC_GROWTH_BYTES: u64 = 32 * 1024 * 1024;
                    const POST_DOTNET_GC_EVICT_DELAY_MS: u64 = 1_500;
                    // A forced GC is a blocking full collection: on a large heap it stops every
                    // managed thread, UI thread included, for seconds (measured 1-3.8 s on a
                    // 1 GB ShareX). A global hotkey pressed in that window is handled late or
                    // looks dead. So only collect once the user has stopped using the machine,
                    // and not more often than every few minutes.
                    const DOTNET_GC_MIN_USER_IDLE_MS: u64 = 60_000;
                    const DOTNET_GC_MIN_INTERVAL_MS: u64 = 10 * 60_000;
                    let user_idle = windows.user_idle_ms >= DOTNET_GC_MIN_USER_IDLE_MS;
                    let first_gc = entry.last_dotnet_gc_ms == 0;
                    let re_gc_due = !first_gc
                        && now_ms.saturating_sub(entry.last_dotnet_gc_ms)
                            >= self.config.retrim_interval_ms.max(DOTNET_GC_MIN_INTERVAL_MS)
                        && info.pagefile_bytes
                            >= entry
                                .last_dotnet_gc_commit
                                .saturating_add(DOTNET_GC_GROWTH_BYTES);
                    if user_idle && (first_gc || re_gc_due) {
                        let triggered = actuator.trigger_dotnet_gc(pid);
                        entry.last_dotnet_gc_ms = now_ms;
                        entry.last_dotnet_gc_commit = info.pagefile_bytes;
                        if triggered {
                            entry.post_dotnet_gc_evict_after_ms =
                                now_ms.saturating_add(POST_DOTNET_GC_EVICT_DELAY_MS);
                        }
                    }
                }

                // 4-tier zero-pagefile reclamation (clean MEM_IMAGE/MEM_MAPPED + unmodified
                // copy-on-write + named file-backed mappings + verified 100%-zero private pages)
                // across ALL unfocused processes (including CIG-sandboxed Chrome extensions,
                // renderers, GPU, and background AudioOnly BrowserMain such as Spotify).
                if effective_state == ContainmentState::Active {
                    entry.last_clean_evict_ms = 0;
                } else if clean_evict_budget > 0
                    && !app_considered_active
                    // A silent audio service is fair game: e.g. Discord's keeps ~220 MB of the
                    // shared Discord.exe image resident, which pins those pages in RAM for the
                    // whole app. Never touch it while it (or its app) is actually playing or
                    // capturing, so a call can never take a page fault because of us.
                    && (effective_role != ProcessRole::AudioService
                        || (!pid_audio_active && !root_has_audio))
                    && (!pid_audio_active || effective_role == ProcessRole::BrowserMain)
                    && !mem_pressure_pulsing_roots.contains(&info.app_root_pid)
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled
                            | ContainmentState::Trimmed
                            | ContainmentState::Frozen
                            | ContainmentState::AudioOnly
                    )
                    && entry
                        .unfocused_since_ms
                        .is_some_and(|s| now_ms.saturating_sub(s) >= self.config.trim_delay_ms)
                {
                    const CLEAN_EVICT_GROWTH_BYTES: u64 = 16 * 1024 * 1024;
                    let first_evict = entry.last_clean_evict_ms == 0;
                    let post_gc_evict_due = root_last_mp_pulse_ms
                        .get(&info.app_root_pid)
                        .is_some_and(|&mp_ms| mp_ms > entry.last_clean_evict_ms);
                    let post_dotnet_evict_due = entry.post_dotnet_gc_evict_after_ms != 0
                        && now_ms >= entry.post_dotnet_gc_evict_after_ms;
                    let re_evict_due = !first_evict
                        && now_ms.saturating_sub(entry.last_clean_evict_ms)
                            >= self.config.retrim_interval_ms
                        && info.working_set_bytes
                            >= entry
                                .last_clean_evict_ws
                                .saturating_add(CLEAN_EVICT_GROWTH_BYTES)
                        && cpu_ms_per_sec < 80.0;
                    if (first_evict || post_gc_evict_due || post_dotnet_evict_due || re_evict_due)
                        && actuator.evict_clean_image_pages(pid)
                    {
                        clean_evict_budget -= 1;
                        entry.last_clean_evict_ms = now_ms;
                        entry.last_clean_evict_ws = info.working_set_bytes;
                        entry.has_been_clean_evicted = true;
                        if post_dotnet_evict_due {
                            entry.post_dotnet_gc_evict_after_ms = 0;
                        }
                    }
                }
            } else {
                // In Observe mode, never advance entry.gfx_mode so enabling enforcement later
                // always pushes the real mode + VRAM trim into newly created SharedChannels.
                entry.gfx_mode = GfxGateMode::Passthrough;
                entry.visual_park_mode = VisualParkMode::None;
                entry.parked_threads = 0;
            }

            let hook = actuator.poll_gfx_telemetry(pid);
            if let Some(h) = hook {
                if h.attached {
                    summary.hooked_count += 1;
                }
                if h.cig_blocked {
                    summary.cig_blocked_count += 1;
                }
                if h.cpu_capped {
                    summary.cpu_capped_count += 1;
                }
                summary.total_presents_blocked += h.presents_blocked;
                summary.total_vram_trims += h.vram_trims;
                summary.total_mem_pressure_pulses += h.mem_pressure_pulses;
            }

            let shown_state = if self.mode == EnforceMode::Observe {
                desired_state
            } else {
                entry.state
            };

            match shown_state {
                ContainmentState::Active => summary.active_count += 1,
                ContainmentState::AudioOnly => summary.audio_only_count += 1,
                ContainmentState::Throttled => summary.throttled_count += 1,
                ContainmentState::Trimmed => summary.trimmed_count += 1,
                ContainmentState::Frozen => summary.frozen_count += 1,
            }
            if desired_gfx != GfxGateMode::Passthrough {
                summary.gfx_nullified_count += 1;
            }
            summary.total_parked_threads += entry.parked_threads;

            let saved = entry.baseline_ws_bytes.saturating_sub(
                info.working_set_bytes
                    .saturating_add(entry.live_cryo_store_bytes),
            );
            summary.total_managed += 1;
            summary.total_baseline_bytes += entry.baseline_ws_bytes;
            summary.total_current_bytes += info.working_set_bytes;
            summary.total_commit_bytes += info.pagefile_bytes;
            summary.total_saved_bytes += saved;
            if entry.live_cryo_attached {
                summary.total_live_cryo_attached += 1;
            }
            summary.total_live_cryo_compressed_bytes += entry.live_cryo_compressed_bytes;

            summary.processes.push(ManagedProcessStatus {
                pid,
                app_root_pid: info.app_root_pid,
                exe_name: info.exe_name.clone(),
                role: effective_role,
                state: entry.state,
                desired_state,
                gfx_mode: desired_gfx,
                working_set_bytes: info.working_set_bytes,
                baseline_ws_bytes: entry.baseline_ws_bytes,
                commit_bytes: info.pagefile_bytes,
                audio_peak: pid_audio.render_peak,
                audio_active: pid_audio_active
                    || (root_has_audio && info.role == ProcessRole::AudioService),
                is_work_active: root_work_active,
                is_clipboard_owner,
                parked_threads: entry.parked_threads,
                hook,
                live_cryo_attached: entry.live_cryo_attached,
                live_cryo_compressed_bytes: entry.live_cryo_compressed_bytes,
                live_cryo_store_bytes: entry.live_cryo_store_bytes,
            });
        }

        let release_targets: Vec<u32> =
            if self.config.release_empty_pages && self.mode != EnforceMode::Observe {
                summary
                    .processes
                    .iter()
                    .filter(|p| {
                        !p.live_cryo_attached
                            && empty_release_eligible(p.role, p.state, p.desired_state)
                    })
                    .map(|p| p.pid)
                    .collect()
            } else {
                Vec::new()
            };
        actuator.set_empty_release_targets(&release_targets);
        (summary.empty_released_bytes, summary.empty_release_rounds) =
            actuator.empty_release_totals();

        let frozen_cryo_store = actuator.cryo_stored_bytes();
        let live_cryo_store = actuator.live_cryo_store_bytes();
        let per_pid_live_store_sum: u64 = summary
            .processes
            .iter()
            .map(|p| p.live_cryo_store_bytes)
            .sum();
        let live_store_unattributed = live_cryo_store.saturating_sub(per_pid_live_store_sum);
        let total_store_bytes = frozen_cryo_store.saturating_add(live_cryo_store);

        summary.total_cryo_stored_bytes = total_store_bytes;
        summary.total_live_cryo_store_bytes = live_cryo_store;
        summary.total_current_bytes = summary.total_current_bytes.saturating_add(total_store_bytes);
        summary.total_commit_bytes = summary.total_commit_bytes.saturating_add(total_store_bytes);
        summary.total_saved_bytes = summary
            .total_saved_bytes
            .saturating_sub(frozen_cryo_store.saturating_add(live_store_unattributed));

        self.prev_fg_root = fg_root;
        self.prev_hovered_root = hovered_root;
        self.prev_cursor_pos = Some(windows.cursor_pos);
        self.prev_input_tick = windows.last_input_tick;
        self.prev_user_idle_ms = windows.user_idle_ms;

        summary.processes.sort_by(|a, b| {
            b.baseline_ws_bytes
                .cmp(&a.baseline_ws_bytes)
                .then_with(|| a.pid.cmp(&b.pid))
        });

        summary
    }

    /// `detect_anticheat_on_disk`, asked at most once per `ANTICHEAT_DISK_RECHECK` for each exe
    /// path. A process is also checked fresh when it starts (`ProcessInfo::anticheat`), so this
    /// only decides how soon files that appear next to an already running exe are noticed.
    fn anticheat_files_next_to(&self, exe_path: &str) -> bool {
        if exe_path.is_empty() {
            return false;
        }
        let now = std::time::Instant::now();
        let mut seen = self.anticheat_on_disk.borrow_mut();
        if let Some(&(found, at)) = seen.get(exe_path) {
            if now.duration_since(at) < ANTICHEAT_DISK_RECHECK {
                return found;
            }
        }
        if seen.len() >= 2048 {
            seen.retain(|_, (_, at)| now.duration_since(*at) < ANTICHEAT_DISK_RECHECK);
        }
        let found = detect_anticheat_on_disk(exe_path).is_some();
        seen.insert(exe_path.to_string(), (found, now));
        found
    }

    fn is_manageable(
        &self,
        info: &ProcessInfo,
        by_pid: &HashMap<u32, ProcessInfo>,
        windowed_roots: &HashSet<u32>,
        tray_roots: &HashSet<u32>,
    ) -> bool {
        if self.self_protected_pids.contains(&info.pid)
            || self.self_protected_pids.contains(&info.app_root_pid)
        {
            return false;
        }
        if is_protected_system_process(&info.exe_name, &info.exe_path, info.session_id) {
            return false;
        }
        // Skip any process protected by BattlEye, Easy Anti-Cheat, Roblox Hyperion, Vanguard,
        // or other kernel anti-cheats — detected read-only via name, parent, and on-disk files.
        let parent_exe = by_pid.get(&info.parent_pid).map(|p| p.exe_name.as_str());
        if info.anticheat.is_some()
            || detect_anticheat_by_name(&info.exe_name, parent_exe).is_some()
            || self.anticheat_files_next_to(&info.exe_path)
        {
            return false;
        }
        // Skip Session 0 / inaccessible SYSTEM services and any Session 1 driver/service companion
        // helpers spawned by them (e.g. GPU/audio/peripheral driver containers created via
        // CreateProcessAsUser).
        let is_service_or_inaccessible = |p: &ProcessInfo| {
            p.session_id == Some(0) || (p.session_id.is_none() && p.exe_path.is_empty())
        };
        let spawned_by_service = is_service_or_inaccessible(info)
            || by_pid
                .get(&info.app_root_pid)
                .is_some_and(is_service_or_inaccessible)
            || by_pid
                .get(&info.parent_pid)
                .is_some_and(is_service_or_inaccessible);
        if spawned_by_service {
            return false;
        }
        // Govern windowed desktop apps, bloated hidden system-tray GUI apps (e.g. ShareX),
        // or explicitly configured executables.
        windowed_roots.contains(&info.app_root_pid)
            || tray_roots.contains(&info.app_root_pid)
            || self.config.find_rule(&info.exe_name).is_some()
    }
}

#[allow(clippy::too_many_arguments)]
fn decide_process_target(
    config: &PolicyConfig,
    now_ms: u64,
    role: ProcessRole,
    entry: &mut TrackedProcess,
    root_focused: bool,
    root_hovered: bool,
    root_visible: bool,
    root_work_active: bool,
    pid_audio_active: bool,
    root_has_audio: bool,
    root_audio_owned_by_main: bool,
    is_clipboard_owner: bool,
    browser_woke_renderer: bool,
    allow_ws_trim: bool,
    gpu_can_freeze: bool,
    use_ipc_wake_freeze: bool,
    ipc_ready_to_freeze: bool,
    rule: Option<&focusgate_shared::AppRule>,
) -> (ContainmentState, GfxGateMode) {
    if browser_woke_renderer || root_work_active {
        entry.unfocused_since_ms = None;
        entry.ipc_idle_since_ms = None;
        return (ContainmentState::Active, GfxGateMode::Passthrough);
    }

    let visible_media_on_top = root_visible && (root_has_audio || pid_audio_active);
    let app_considered_active = root_focused
        || (config.unfreeze_on_hover && root_hovered)
        || (config.respect_visible_windows && root_visible)
        || visible_media_on_top;

    if app_considered_active {
        if config.manage_background_browser_tabs
            && use_ipc_wake_freeze
            && ipc_ready_to_freeze
        {
            return (ContainmentState::Frozen, GfxGateMode::Passthrough);
        }

        if config.manage_background_browser_tabs
            && role == ProcessRole::RendererBackground
            && !pid_audio_active
            && !is_clipboard_owner
        {
            let since = *entry.unfocused_since_ms.get_or_insert(now_ms);
            let idle_ms = now_ms.saturating_sub(since);
            let bg_trim_delay = config.bg_tab_freeze_delay_ms.min(2_000);
            let state = if allow_ws_trim
                && (entry.has_been_trimmed
                    || idle_ms >= bg_trim_delay
                    || idle_ms >= config.trim_delay_ms)
            {
                ContainmentState::Trimmed
            } else if idle_ms >= config.throttle_delay_ms || entry.has_been_trimmed {
                ContainmentState::Throttled
            } else {
                ContainmentState::Active
            };
            return (state, GfxGateMode::Passthrough);
        }

        entry.unfocused_since_ms = None;
        return (ContainmentState::Active, GfxGateMode::Passthrough);
    }

    let since = *entry.unfocused_since_ms.get_or_insert(now_ms);
    let idle_ms = now_ms.saturating_sub(since);

    if pid_audio_active || root_has_audio {
        match role {
            ProcessRole::AudioService => {
                return (ContainmentState::AudioOnly, GfxGateMode::Passthrough);
            }
            ProcessRole::BrowserMain | ProcessRole::NetworkService => {
                return (ContainmentState::AudioOnly, GfxGateMode::Passthrough);
            }
            ProcessRole::RendererActive => {
                // If BrowserMain directly owns the WASAPI audio session (e.g. Spotify's native
                // C++ audio engine), this renderer is purely a hidden UI. In Real RAM Only mode
                // (`!allow_ws_trim`), freeze + cryo-compress it after `freeze_delay_ms` (waking
                // briefly on heartbeat pulses and instantly on hover/focus) while audio plays on.
                if root_audio_owned_by_main && !pid_audio_active {
                    let allow_freeze =
                        rule.map(|r| r.allow_freeze).unwrap_or(true) && !is_clipboard_owner;
                    let freeze_delay = rule
                        .and_then(|r| r.freeze_delay_ms)
                        .unwrap_or(config.freeze_delay_ms);
                    let state = if !allow_ws_trim && allow_freeze && idle_ms >= freeze_delay {
                        ContainmentState::Frozen
                    } else if allow_ws_trim && idle_ms >= config.trim_delay_ms {
                        ContainmentState::Trimmed
                    } else if idle_ms >= config.throttle_delay_ms {
                        ContainmentState::Throttled
                    } else {
                        ContainmentState::AudioOnly
                    };
                    return (state, GfxGateMode::NullifyOccluded);
                }
                return (ContainmentState::AudioOnly, GfxGateMode::NullifyOccluded);
            }
            ProcessRole::GpuProcess => {
                let allow_freeze =
                    rule.map(|r| r.allow_freeze).unwrap_or(true) && !is_clipboard_owner;
                let freeze_delay = rule
                    .and_then(|r| r.freeze_delay_ms)
                    .unwrap_or(config.freeze_delay_ms);
                let state = if allow_freeze && gpu_can_freeze && idle_ms >= freeze_delay {
                    ContainmentState::Frozen
                } else if allow_ws_trim && idle_ms >= config.trim_delay_ms {
                    ContainmentState::Trimmed
                } else if idle_ms >= config.throttle_delay_ms {
                    ContainmentState::Throttled
                } else {
                    ContainmentState::AudioOnly
                };
                return (state, GfxGateMode::NullifyOccluded);
            }
            ProcessRole::Extension => {
                let state = if use_ipc_wake_freeze && ipc_ready_to_freeze {
                    ContainmentState::Frozen
                } else if allow_ws_trim && idle_ms >= config.trim_delay_ms {
                    ContainmentState::Trimmed
                } else if idle_ms >= config.throttle_delay_ms {
                    ContainmentState::Throttled
                } else {
                    ContainmentState::Active
                };
                return (state, GfxGateMode::Passthrough);
            }
            ProcessRole::RendererBackground | ProcessRole::Utility => {
                if pid_audio_active {
                    return (ContainmentState::AudioOnly, GfxGateMode::Passthrough);
                }
                let allow_freeze = rule.map(|r| r.allow_freeze).unwrap_or(true);
                let can_freeze = if use_ipc_wake_freeze {
                    ipc_ready_to_freeze
                } else {
                    allow_freeze && !is_clipboard_owner && idle_ms >= config.bg_tab_freeze_delay_ms
                };
                let state = if can_freeze {
                    ContainmentState::Frozen
                } else if allow_ws_trim && idle_ms >= config.trim_delay_ms {
                    ContainmentState::Trimmed
                } else if idle_ms >= config.throttle_delay_ms {
                    ContainmentState::Throttled
                } else {
                    ContainmentState::Active
                };
                return (state, GfxGateMode::Passthrough);
            }
            ProcessRole::NativeApp => {
                return (ContainmentState::AudioOnly, GfxGateMode::NullifyOccluded);
            }
        }
    }

    let allow_freeze = rule.map(|r| r.allow_freeze).unwrap_or(true) && !is_clipboard_owner;
    let freeze_delay = if role == ProcessRole::RendererBackground {
        config.bg_tab_freeze_delay_ms
    } else {
        rule.and_then(|r| r.freeze_delay_ms)
            .unwrap_or(config.freeze_delay_ms)
    };

    let role_can_suspend = match role {
        ProcessRole::BrowserMain
        | ProcessRole::NativeApp
        | ProcessRole::AudioService
        | ProcessRole::NetworkService => false,
        ProcessRole::Extension => use_ipc_wake_freeze && ipc_ready_to_freeze,
        ProcessRole::GpuProcess => gpu_can_freeze,
        ProcessRole::RendererBackground => {
            if use_ipc_wake_freeze {
                ipc_ready_to_freeze
            } else {
                true
            }
        }
        ProcessRole::RendererActive | ProcessRole::Utility => true,
    };

    let gfx_mode = if idle_ms >= config.throttle_delay_ms
        && matches!(role, ProcessRole::GpuProcess | ProcessRole::NativeApp)
    {
        GfxGateMode::NullifyOccluded
    } else {
        GfxGateMode::Passthrough
    };

    let freeze_due = if use_ipc_wake_freeze {
        ipc_ready_to_freeze
    } else {
        idle_ms >= freeze_delay
    };

    let state = if allow_freeze && role_can_suspend && freeze_due {
        ContainmentState::Frozen
    } else if allow_ws_trim && idle_ms >= config.trim_delay_ms {
        ContainmentState::Trimmed
    } else if idle_ms >= config.throttle_delay_ms {
        ContainmentState::Throttled
    } else {
        ContainmentState::Active
    };

    (state, gfx_mode)
}

fn should_attach_gfx_hook(
    config: &PolicyConfig,
    info: &ProcessInfo,
    rule: Option<&focusgate_shared::AppRule>,
) -> bool {
    if !matches!(info.role, ProcessRole::GpuProcess | ProcessRole::NativeApp) {
        return false;
    }
    if let Some(r) = rule {
        return !r.exempt && r.allow_gfx_hook;
    }
    if info.role == ProcessRole::GpuProcess {
        true
    } else {
        !config.gfx_hook_allowlist_only
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_state_transition<A: ProcessActuator>(
    pid: u32,
    now_ms: u64,
    retrim_interval_ms: u64,
    target: ContainmentState,
    target_gfx: GfxGateMode,
    target_cpu_cap: bool,
    target_visual_park: VisualParkMode,
    heartbeat_pulse_ms: Option<u64>,
    current_ws_bytes: u64,
    cpu_ms_per_sec: f64,
    trim_budget: &mut usize,
    entry: &mut TrackedProcess,
    allow_ws_trim: bool,
    allow_audio_cold_trim: bool,
    desired_ws_cap: Option<u64>,
    allow_deprioritize: bool,
    cryo_scope: CryoScope,
    use_ipc_wake_freeze: bool,
    actuator: &mut A,
) {
    const RETRIM_GROWTH_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
    const AUDIO_RETRIM_INTERVAL_MS: u64 = 20_000;
    const AUDIO_RETRIM_GROWTH_BYTES: u64 = 24 * 1024 * 1024;
    const RETRIM_MAX_CPU_MS_PER_SEC: f64 = 80.0;
    // A wake-up must be long enough for the app to send its keep-alive AND process the reply in
    // the same wake-up (a reply left for the next one can arrive after the app's own timeout
    // check and trigger a reconnect), and to drain what queued up while it was frozen.
    const HEARTBEAT_MIN_PULSE_MS: u64 = 1_000;
    const HEARTBEAT_MAX_PULSE_MS: u64 = 4_000;
    const HEARTBEAT_QUIET_CPU_MS_PER_SEC: f64 = 20.0;
    // Still this busy at the end of the longest wake-up: the app is doing real work (typically
    // re-establishing its session). Freezing it again would stretch seconds of work into
    // minutes, so leave it running for a while.
    const HEARTBEAT_BUSY_CPU_MS_PER_SEC: f64 = 150.0;
    const HEARTBEAT_BUSY_BACKOFF_MS: u64 = 60_000;
    const HEARTBEAT_WS_CAP_BYTES: u64 = 24 * 1024 * 1024;

    let throttle_prio = (entry.original_priority != 0).then_some(entry.original_priority);

    // An app the user drives WITHOUT focusing it (a tray utility with a global hotkey) must keep
    // its normal CPU and disk priority: at idle priority a single all-core job (a render, a
    // build) leaves it with no CPU at all for seconds, and the hotkey appears dead.
    if !allow_deprioritize && entry.throttled {
        let _ = actuator.set_throttled(pid, false, throttle_prio);
        entry.throttled = false;
    }

    // 1. Always update graphics gate first (so wake event is signaled immediately on focus!).
    let request_vram_trim = target_gfx != GfxGateMode::Passthrough
        && entry.gfx_mode == GfxGateMode::Passthrough;
    if target_gfx != entry.gfx_mode || request_vram_trim {
        actuator.set_gfx_gate(pid, target_gfx, request_vram_trim, now_ms);
        entry.gfx_mode = target_gfx;
    }

    // 2. Sync suspension, WS cap, and continuous zero-injection visual-thread parking.
    if !allow_ws_trim && entry.ws_capped {
        let _ = actuator.set_working_set_cap(pid, None);
        entry.ws_capped = false;
    }
    if target != ContainmentState::Frozen {
        if entry.ws_capped && desired_ws_cap.is_none() {
            let _ = actuator.set_working_set_cap(pid, None);
            entry.ws_capped = false;
        }
        if entry.suspended {
            if actuator.set_suspended(pid, false) {
                entry.suspended = false;
                entry.ipc_wake_frozen = false;
                entry.cryo_compressed = false;
                entry.last_thaw_ms = now_ms;
                entry.ipc_idle_since_ms = None;
            }
        }
        if target_visual_park != entry.visual_park_mode {
            entry.parked_threads = actuator.set_visual_threads_parked(pid, target_visual_park);
            entry.visual_park_mode = target_visual_park;
        }
        entry.frozen_since_ms = 0;
        entry.pulse_started_ms = 0;
        entry.next_pulse_due_ms = 0;
    }

    // 3. Toggle kernel Job Object CPU rate cap (immediately uncap when waking or playing audio).
    if entry.cpu_capped && !target_cpu_cap {
        let _ = actuator.set_cpu_cap(pid, false);
        entry.cpu_capped = false;
    } else if !entry.cpu_capped && target_cpu_cap {
        if actuator.set_cpu_cap(pid, true) {
            entry.cpu_capped = true;
        }
    }

    match target {
        ContainmentState::Active => {
            if entry.throttled {
                let _ = actuator.set_throttled(pid, false, throttle_prio);
                entry.throttled = false;
            }
            entry.frozen_since_ms = 0;
            entry.pulse_started_ms = 0;
            entry.state = ContainmentState::Active;
        }
        ContainmentState::AudioOnly => {
            if entry.throttled {
                let _ = actuator.set_throttled(pid, false, throttle_prio);
                entry.throttled = false;
            }
            entry.frozen_since_ms = 0;
            entry.pulse_started_ms = 0;
            let audio_interval = retrim_interval_ms.min(AUDIO_RETRIM_INTERVAL_MS);
            let grew = current_ws_bytes
                >= entry
                    .post_trim_ws_bytes
                    .saturating_add(AUDIO_RETRIM_GROWTH_BYTES);
            if allow_ws_trim
                && (target_gfx != GfxGateMode::Passthrough || allow_audio_cold_trim)
                && *trim_budget > 0
                && (entry.last_trim_ms == 0
                    || (now_ms.saturating_sub(entry.last_trim_ms) >= audio_interval
                        && grew
                        && cpu_ms_per_sec < RETRIM_MAX_CPU_MS_PER_SEC))
            {
                if actuator.trim_working_set(pid) {
                    entry.has_been_trimmed = true;
                    entry.post_trim_ws_bytes = current_ws_bytes / 4;
                    *trim_budget -= 1;
                }
                entry.last_trim_ms = now_ms;
            } else if current_ws_bytes < entry.post_trim_ws_bytes || entry.post_trim_ws_bytes == 0 {
                entry.post_trim_ws_bytes = current_ws_bytes;
            }
            entry.state = ContainmentState::AudioOnly;
        }
        ContainmentState::Throttled => {
            if allow_deprioritize && !entry.throttled {
                if actuator.set_throttled(pid, true, throttle_prio) {
                    entry.throttled = true;
                }
            }
            entry.state = ContainmentState::Throttled;
        }
        ContainmentState::Trimmed => {
            if allow_deprioritize && !entry.throttled {
                if actuator.set_throttled(pid, true, throttle_prio) {
                    entry.throttled = true;
                }
            }
            if !allow_ws_trim {
                entry.state = ContainmentState::Throttled;
                return;
            }
            if let Some(cap_bytes) = desired_ws_cap {
                if !entry.ws_capped && actuator.set_working_set_cap(pid, Some(cap_bytes)) {
                    entry.ws_capped = true;
                }
            }
            let first_trim = entry.state != ContainmentState::Trimmed;
            let grew_since_trim = current_ws_bytes
                >= entry
                    .post_trim_ws_bytes
                    .saturating_add(RETRIM_GROWTH_THRESHOLD_BYTES);
            let quiet_retrim = !first_trim
                && now_ms.saturating_sub(entry.last_trim_ms) >= retrim_interval_ms
                && grew_since_trim
                && cpu_ms_per_sec < RETRIM_MAX_CPU_MS_PER_SEC;

            if (first_trim || quiet_retrim) && *trim_budget > 0 {
                if actuator.trim_working_set(pid) {
                    entry.has_been_trimmed = true;
                    entry.post_trim_ws_bytes = current_ws_bytes / 4;
                    *trim_budget -= 1;
                }
                entry.last_trim_ms = now_ms;
                entry.state = ContainmentState::Trimmed;
            } else if !first_trim {
                if current_ws_bytes < entry.post_trim_ws_bytes || entry.post_trim_ws_bytes == 0 {
                    entry.post_trim_ws_bytes = current_ws_bytes;
                }
                entry.state = ContainmentState::Trimmed;
            } else {
                entry.state = ContainmentState::Throttled;
            }
        }
        ContainmentState::Frozen => {
            // Not during a keep-alive wake-up: it lasts only seconds, and at idle priority an
            // all-core job would leave it no CPU at all, so the keep-alive would never go out.
            if allow_deprioritize && !entry.throttled && entry.pulse_started_ms == 0 {
                if actuator.set_throttled(pid, true, throttle_prio) {
                    entry.throttled = true;
                }
            }

            // Precision cryogenic WebSocket heartbeat micro-pulse (e.g. Discord 41.25s Gateway):
            // 1. Clamp process with a kernel HARD working-set ceiling (24 MB) so RAM NEVER spikes.
            // 2. Keep pure-visual/media threads (Compositor, Media, VideoFrameCompositor, WindowPreviews)
            //    parked across the pulse so only JS/IPC threads fire the heartbeat.
            // 3. Re-freeze adaptively in 250–500ms as soon as the JS tick goes quiet, then clear the
            //    per-thread suspend count and WS cap while frozen so idle state stays 100% clean.
            if let Some(pulse_interval) = heartbeat_pulse_ms.filter(|&ms| ms >= 5_000) {
                if entry.pulse_started_ms != 0 {
                    let elapsed = now_ms.saturating_sub(entry.pulse_started_ms);
                    let still_working = elapsed < HEARTBEAT_MIN_PULSE_MS
                        || (elapsed < HEARTBEAT_MAX_PULSE_MS
                            && cpu_ms_per_sec >= HEARTBEAT_QUIET_CPU_MS_PER_SEC);
                    if still_working {
                        entry.state = ContainmentState::Frozen;
                        return;
                    }
                    entry.pulse_started_ms = 0;
                    if cpu_ms_per_sec >= HEARTBEAT_BUSY_CPU_MS_PER_SEC {
                        entry.freeze_backoff_until_ms =
                            now_ms.saturating_add(HEARTBEAT_BUSY_BACKOFF_MS);
                    }
                } else if entry.suspended
                    && entry.frozen_since_ms != 0
                    && entry.next_pulse_due_ms != 0
                    && now_ms >= entry.next_pulse_due_ms
                {
                    // Scheduled from the START of this wake-up, so wake-ups keep a fixed cadence
                    // however long each one runs.
                    entry.next_pulse_due_ms = now_ms.saturating_add(pulse_interval);
                    if allow_ws_trim
                        && actuator.set_working_set_cap(pid, Some(HEARTBEAT_WS_CAP_BYTES))
                    {
                        entry.ws_capped = true;
                    }
                    entry.parked_threads =
                        actuator.set_visual_threads_parked(pid, VisualParkMode::HeartbeatPulse);
                    entry.visual_park_mode = VisualParkMode::HeartbeatPulse;
                    if entry.throttled {
                        let _ = actuator.set_throttled(pid, false, throttle_prio);
                        entry.throttled = false;
                    }
                    if actuator.set_suspended(pid, false) {
                        entry.suspended = false;
                        entry.cryo_compressed = false;
                        entry.pulse_started_ms = now_ms;
                        entry.state = ContainmentState::Frozen;
                        return;
                    }
                    if entry.visual_park_mode != VisualParkMode::None {
                        let _ = actuator.set_visual_threads_parked(pid, VisualParkMode::None);
                        entry.visual_park_mode = VisualParkMode::None;
                        entry.parked_threads = 0;
                    }
                    if entry.ws_capped {
                        let _ = actuator.set_working_set_cap(pid, None);
                        entry.ws_capped = false;
                    }
                }
            }

            let backing_off = now_ms < entry.freeze_backoff_until_ms;
            if !entry.suspended && backing_off {
                // Too busy to freeze right now: run freely (still throttled) until the backoff ends.
                if entry.visual_park_mode != VisualParkMode::None {
                    let _ = actuator.set_visual_threads_parked(pid, VisualParkMode::None);
                    entry.visual_park_mode = VisualParkMode::None;
                    entry.parked_threads = 0;
                }
                if entry.ws_capped {
                    let _ = actuator.set_working_set_cap(pid, None);
                    entry.ws_capped = false;
                }
                entry.state = ContainmentState::Trimmed;
            } else if !entry.suspended && use_ipc_wake_freeze {
                let effort = cryo_effort_for_pause(
                    heartbeat_pulse_ms.is_some(),
                    entry.last_pause_ms,
                    entry.short_pause_streak,
                    entry.ipc_short_freeze_streak,
                );
                if let Some(decommitted) = actuator.freeze_with_ipc_wake(pid, cryo_scope, effort) {
                    entry.suspended = true;
                    entry.ipc_wake_frozen = true;
                    entry.frozen_since_ms = now_ms;
                    entry.pause_began_ms = now_ms;
                    entry.ipc_timer_interval_ms = if entry.ipc_timer_pulse_started_ms != 0
                        && !entry.ipc_timer_pulse_saw_io
                    {
                        entry
                            .ipc_timer_interval_ms
                            .saturating_mul(2)
                            .clamp(IPC_TIMER_PULSE_BASE_MS, IPC_TIMER_PULSE_MAX_MS)
                    } else {
                        IPC_TIMER_PULSE_BASE_MS
                    };
                    entry.ipc_timer_pulse_started_ms = 0;
                    entry.ipc_timer_pulse_saw_io = false;
                    entry.ipc_timer_pulse_due_ms =
                        now_ms.saturating_add(entry.ipc_timer_interval_ms);
                    entry.cryo_compressed = decommitted > 0;
                    entry.has_been_clean_evicted = true;
                    entry.last_clean_evict_ms = now_ms;
                    entry.last_clean_evict_ws = current_ws_bytes;
                    entry.ipc_idle_since_ms = None;
                    if entry.visual_park_mode != VisualParkMode::None {
                        let _ = actuator.set_visual_threads_parked(pid, VisualParkMode::None);
                        entry.visual_park_mode = VisualParkMode::None;
                        entry.parked_threads = 0;
                    }
                    if entry.ws_capped {
                        let _ = actuator.set_working_set_cap(pid, None);
                        entry.ws_capped = false;
                    }
                    entry.state = ContainmentState::Frozen;
                } else {
                    entry.ipc_short_freeze_streak =
                        entry.ipc_short_freeze_streak.saturating_add(1).min(5);
                    let retry_ms = if entry.ipc_short_freeze_streak >= 3 {
                        IPC_CAPTURE_FAIL_BACKOFF_MS
                    } else {
                        IPC_CAPTURE_RETRY_MS
                    };
                    entry.ipc_backoff_until_ms = now_ms.saturating_add(retry_ms);
                    entry.ipc_idle_since_ms = None;
                    entry.state = if entry.throttled {
                        ContainmentState::Throttled
                    } else {
                        ContainmentState::Active
                    };
                }
            } else if !entry.suspended {
                if allow_ws_trim {
                    if actuator.trim_working_set(pid) {
                        entry.has_been_trimmed = true;
                        entry.post_trim_ws_bytes = 0;
                    }
                    entry.last_trim_ms = now_ms;
                }
                if actuator.set_suspended(pid, true) {
                    entry.suspended = true;
                    entry.frozen_since_ms = now_ms;
                    entry.pause_began_ms = now_ms;
                    if entry.next_pulse_due_ms <= now_ms {
                        entry.next_pulse_due_ms = heartbeat_pulse_ms
                            .map_or(0, |interval| now_ms.saturating_add(interval));
                    }
                    let effort = cryo_effort_for_pause(
                        heartbeat_pulse_ms.is_some(),
                        entry.last_pause_ms,
                        entry.short_pause_streak,
                        entry.ipc_short_freeze_streak,
                    );
                    if actuator.cryo_compress(pid, cryo_scope, effort) > 0 {
                        entry.cryo_compressed = true;
                        entry.has_been_clean_evicted = true;
                        let _ = actuator.evict_clean_image_pages(pid);
                    }
                    if entry.visual_park_mode != VisualParkMode::None {
                        let _ = actuator.set_visual_threads_parked(pid, VisualParkMode::None);
                        entry.visual_park_mode = VisualParkMode::None;
                        entry.parked_threads = 0;
                    }
                    if entry.ws_capped {
                        let _ = actuator.set_working_set_cap(pid, None);
                        entry.ws_capped = false;
                    }
                    entry.state = ContainmentState::Frozen;
                } else {
                    if entry.visual_park_mode != VisualParkMode::None {
                        let _ = actuator.set_visual_threads_parked(pid, VisualParkMode::None);
                        entry.visual_park_mode = VisualParkMode::None;
                        entry.parked_threads = 0;
                    }
                    if entry.ws_capped {
                        let _ = actuator.set_working_set_cap(pid, None);
                        entry.ws_capped = false;
                    }
                    entry.state = ContainmentState::Trimmed;
                }
            } else {
                entry.state = ContainmentState::Frozen;
            }
        }
    }
}
