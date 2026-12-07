use crate::audio::AudioSnapshot;
use crate::control::{HookTelemetry, ProcessActuator};
use crate::process::{ProcessInfo, ProcessSnapshot};
use crate::window::WindowSnapshot;
use focusgate_shared::{
    is_known_multiprocess_app, is_multitab_browser_exe, is_protected_system_exe, ContainmentState,
    EnforceMode, GfxGateMode, PolicyConfig, ProcessRole,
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
    pub hook: Option<HookTelemetry>,
}

impl ManagedProcessStatus {
    pub fn saved_bytes(&self) -> u64 {
        self.baseline_ws_bytes.saturating_sub(self.working_set_bytes)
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
    pub total_baseline_bytes: u64,
    pub total_current_bytes: u64,
    pub total_commit_bytes: u64,
    pub total_saved_bytes: u64,
    pub total_presents_blocked: u64,
    pub total_vram_trims: u64,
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
    create_time_100ns: u64,
    state: ContainmentState,
    unfocused_since_ms: Option<u64>,
    last_trim_ms: u64,
    post_trim_ws_bytes: u64,
    last_cpu_100ns: u64,
    last_sample_ms: u64,
    baseline_ws_bytes: u64,
    baseline_commit_bytes: u64,
    shared_slack_bytes: u64,
    has_been_trimmed: bool,
    original_priority: u32,
    /// True ONLY when a multi-tab browser itself set this renderer to IDLE_PRIORITY_CLASS
    /// (never poisoned by FocusGate's own SetPriorityClass(IDLE_PRIORITY_CLASS)!).
    browser_backgrounded: bool,
    throttled: bool,
    cpu_capped: bool,
    suspended: bool,
    /// Timestamp when the current continuous `Frozen` period started (for WebSocket heartbeat pulses).
    frozen_since_ms: u64,
    /// Non-zero while inside a precision low-RAM heartbeat micro-pulse (250–500ms).
    pulse_started_ms: u64,
    /// True while a kernel hard working-set cap (`QUOTA_LIMITS_HARDWS_MAX_ENABLE`) is active.
    ws_capped: bool,
    /// True while visual/media/compositor threads have an extra suspend count during a pulse.
    visual_threads_parked: bool,
    gfx_mode: GfxGateMode,
}

/// Pure, deterministic containment state machine for FocusGate.
pub struct ContainmentEngine {
    pub config: PolicyConfig,
    pub mode: EnforceMode,
    self_protected_pids: HashSet<u32>,
    tracked: HashMap<u32, TrackedProcess>,
    /// Loaded pre-trim baselines keyed by (pid, create_time_100ns) so restarts never forget RAM savings.
    restored_baselines: HashMap<(u32, u64), PersistedBaseline>,
    /// Last (io_metric_bytes, sample_ms) per PID for sustained disk/file job detection.
    io_samples: HashMap<u32, (u64, u64)>,
    /// App root PIDs protected by recent high I/O activity until the given unix ms timestamp.
    io_work_until_ms: HashMap<u32, u64>,
}

impl ContainmentEngine {
    pub fn new(config: PolicyConfig, mode: EnforceMode, self_protected_pids: HashSet<u32>) -> Self {
        Self {
            config,
            mode,
            self_protected_pids,
            tracked: HashMap::new(),
            restored_baselines: HashMap::new(),
            io_samples: HashMap::new(),
            io_work_until_ms: HashMap::new(),
        }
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
            .filter(|(_, t)| t.has_been_trimmed && t.baseline_ws_bytes > 0)
            .map(|(&pid, t)| PersistedBaseline {
                pid,
                create_time_100ns: t.create_time_100ns,
                baseline_ws_bytes: t.baseline_ws_bytes,
                baseline_commit_bytes: t.baseline_commit_bytes,
                shared_slack_bytes: t.shared_slack_bytes,
                has_been_trimmed: t.has_been_trimmed,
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
                None,
                0,
                0.0,
                &mut trim_budget,
                entry,
                false,
                None,
                actuator,
            );
            entry.unfocused_since_ms = None;
            entry.frozen_since_ms = 0;
            entry.pulse_started_ms = 0;
        }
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

        // Clean up exited processes.
        let dead_pids: Vec<u32> = self
            .tracked
            .keys()
            .copied()
            .filter(|pid| !procs.by_pid.contains_key(pid))
            .collect();
        for pid in dead_pids {
            self.tracked.remove(&pid);
            actuator.cleanup_dead_pid(pid);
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

        let mut visible_roots: HashSet<u32> = HashSet::new();
        for &vpid in &windows.visible_pids {
            if let Some(p) = procs.by_pid.get(&vpid) {
                visible_roots.insert(p.app_root_pid);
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

        let mut audio_roots: HashSet<u32> = HashSet::new();
        let mut audio_owned_by_main_roots: HashSet<u32> = HashSet::new();
        for (&apid, act) in &audio.by_pid {
            if let Some(p) = procs.by_pid.get(&apid) {
                let is_media_app = p.role == ProcessRole::AudioService
                    || is_known_multiprocess_app(&p.exe_name);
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

        // Detect sustained Disk/File I/O jobs (game installs, archives, exports, file copies)
        // on native desktop apps, plus genuine browser downloads (`.crdownload`/`.opdownload`/`.part`).
        // Never use GetProcessIoCounters() on multi-process browsers/Electron because Windows sums
        // Chromium Mojo Named-Pipe IPC and HTTP cache traffic into Read/WriteTransferCount, which
        // would falsely pin Opera/Chrome/Discord on BUSY during ordinary web browsing!
        self.io_samples
            .retain(|pid, _| procs.by_pid.contains_key(pid));
        let io_threshold = self.config.io_work_threshold_bytes_per_sec;
        for (&pid, info) in &procs.by_pid {
            if is_known_multiprocess_app(&info.exe_name)
                || matches!(
                    info.role,
                    ProcessRole::GpuProcess | ProcessRole::AudioService
                )
            {
                continue;
            }
            let io_metric = info.io_read_bytes.saturating_add(info.io_write_bytes);
            if let Some(&(prev_io, prev_ms)) = self.io_samples.get(&pid) {
                let dt = now_ms.saturating_sub(prev_ms);
                if dt >= 100 {
                    let dio = io_metric.saturating_sub(prev_io);
                    let rate_bps = (dio as u128 * 1000) / dt as u128;
                    if io_threshold > 0 && rate_bps >= io_threshold as u128 {
                        let until = now_ms.saturating_add(self.config.work_holdoff_ms);
                        self.io_work_until_ms.insert(info.app_root_pid, until);
                    }
                    self.io_samples.insert(pid, (io_metric, now_ms));
                }
            } else {
                self.io_samples.insert(pid, (io_metric, now_ms));
            }
        }
        self.io_work_until_ms.retain(|_, &mut until| until >= now_ms);

        let mut work_roots: HashSet<u32> = procs.work_active_roots.clone();
        for &root in self.io_work_until_ms.keys() {
            work_roots.insert(root);
        }
        if procs.active_browser_download {
            for info in procs.by_pid.values() {
                if is_multitab_browser_exe(&info.exe_name) {
                    work_roots.insert(info.app_root_pid);
                }
            }
        }

        let mut summary = TickSummary::default();
        // Stagger EmptyWorkingSet calls across ticks (max 4 processes per 250ms tick)
        // for fast multi-tab RAM reclaim without causing SSD / Modified Page List stalls.
        let mut trim_budget: usize = 4;

        for (&pid, info) in &procs.by_pid {
            if !self.is_manageable(info, &windowed_roots, &tray_roots) {
                continue;
            }
            let is_tray_only =
                tray_roots.contains(&info.app_root_pid) && !windowed_roots.contains(&info.app_root_pid);

            let rule = self.config.find_rule(&info.exe_name).cloned();
            if rule.as_ref().is_some_and(|r| r.exempt) {
                actuator.unload_gfx_hook(pid);
                if let Some(mut tracked) = self.tracked.remove(&pid) {
                    let mut zero_budget = 0usize;
                    apply_state_transition(
                        pid,
                        now_ms,
                        self.config.retrim_interval_ms,
                        ContainmentState::Active,
                        GfxGateMode::Passthrough,
                        false,
                        None,
                        info.working_set_bytes,
                        0.0,
                        &mut zero_budget,
                        &mut tracked,
                        false,
                        None,
                        actuator,
                    );
                    if tracked.has_been_trimmed && tracked.baseline_ws_bytes > 0 {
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
            let root_hovered = hovered_root == Some(info.app_root_pid);
            let root_visible = visible_roots.contains(&info.app_root_pid);
            let root_work_active = work_roots.contains(&info.app_root_pid);
            let pid_audio = audio
                .by_pid
                .get(&pid)
                .copied()
                .unwrap_or_default();
            let pid_audio_active = if info.role == ProcessRole::AudioService
                || is_known_multiprocess_app(&info.exe_name)
            {
                pid_audio.is_active_for_media_app()
            } else {
                pid_audio.is_active()
            };
            let root_has_audio = audio_roots.contains(&info.app_root_pid);
            let root_audio_owned_by_main = audio_owned_by_main_roots.contains(&info.app_root_pid);
            let is_clipboard_owner = windows.clipboard_owner_pid == Some(pid);

            let is_browser_renderer = is_multitab_browser_exe(&info.exe_name)
                && matches!(
                    info.role,
                    ProcessRole::RendererActive
                        | ProcessRole::RendererBackground
                        | ProcessRole::Extension
                );
            // Never touch SetPriorityClass on multi-tab browser renderers (original_priority = 0)
            // so Chromium's own per-tab IDLE vs NORMAL priority signal stays 100% untainted!
            let original_prio = if is_browser_renderer {
                0
            } else if info.priority_class != 0 && info.priority_class != IDLE_PRIORITY_CLASS {
                info.priority_class
            } else {
                NORMAL_PRIORITY_CLASS
            };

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
                    create_time_100ns: info.create_time_100ns,
                    state: ContainmentState::Active,
                    unfocused_since_ms: None,
                    last_trim_ms: 0,
                    post_trim_ws_bytes: info.working_set_bytes,
                    last_cpu_100ns: info.cpu_time_100ns,
                    last_sample_ms: now_ms,
                    baseline_ws_bytes: base_ws,
                    baseline_commit_bytes: base_commit,
                    shared_slack_bytes: slack,
                    has_been_trimmed: trimmed,
                    original_priority: original_prio,
                    browser_backgrounded: root_focused
                        && info.role == ProcessRole::RendererBackground
                        && is_multitab_browser_exe(&info.exe_name),
                    throttled: false,
                    cpu_capped: false,
                    suspended: false,
                    frozen_since_ms: 0,
                    pulse_started_ms: 0,
                    ws_capped: false,
                    visual_threads_parked: false,
                    gfx_mode: GfxGateMode::Passthrough,
                }
            });

            // Compute recent CPU rate (ms of CPU time per wall-clock second) BEFORE role decisions
            // so an actively playing YouTube tab (even if Windows/Chrome left it at IDLE priority!)
            // is immediately recognized as active and NEVER treated as an idle background tab.
            let dt_ms = now_ms.saturating_sub(entry.last_sample_ms);
            let cpu_ms_per_sec = if dt_ms >= 50 {
                let dcpu_ms =
                    info.cpu_time_100ns.saturating_sub(entry.last_cpu_100ns) as f64 / 10_000.0;
                entry.last_cpu_100ns = info.cpu_time_100ns;
                entry.last_sample_ms = now_ms;
                (dcpu_ms * 1000.0) / dt_ms as f64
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
                if !is_multitab_browser_exe(&info.exe_name) {
                    entry.browser_backgrounded = false;
                } else if cpu_ms_per_sec >= 10.0 {
                    // Actively rendering/decoding/interacting -> definitely NOT an idle background tab!
                    entry.browser_backgrounded = false;
                } else if root_focused {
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

            // Detect Chromium/browser tab switch wake ONLY when a previously backgrounded tab
            // inside a focused multi-tab browser is explicitly promoted above IDLE_PRIORITY_CLASS!
            let browser_woke_renderer = root_focused
                && entry.suspended
                && was_browser_bg
                && !entry.browser_backgrounded;

            let (desired_state, desired_gfx) = decide_process_target(
                &self.config,
                now_ms,
                effective_role,
                cpu_ms_per_sec,
                entry,
                root_focused,
                root_hovered,
                root_visible,
                root_work_active,
                pid_audio_active,
                root_has_audio,
                root_audio_owned_by_main,
                is_clipboard_owner,
                browser_woke_renderer,
                rule.as_ref(),
            );

            // Accurate pre-trim RAM baseline tracking:
            // - Always grow baseline when working set exceeds previous baseline.
            // - Before FocusGate ever trims a PID, follow its live untrimmed working set.
            // - Once FocusGate has trimmed a PID, NEVER collapse its baseline downward just
            //   because it regained focus or was thawed (Windows faults pages back lazily).
            //   Only reduce baseline if committed private memory (`pagefile_bytes`) genuinely
            //   shrank (e.g., user closed tabs or app ran GC).
            if info.working_set_bytes > entry.baseline_ws_bytes || entry.baseline_ws_bytes == 0 {
                entry.baseline_ws_bytes = info.working_set_bytes;
                entry.baseline_commit_bytes = info.pagefile_bytes;
                entry.shared_slack_bytes =
                    info.working_set_bytes.saturating_sub(info.pagefile_bytes);
            } else if !entry.has_been_trimmed
                && desired_state == ContainmentState::Active
                && entry.state == ContainmentState::Active
            {
                entry.baseline_ws_bytes = info.working_set_bytes;
                entry.baseline_commit_bytes = info.pagefile_bytes;
                entry.shared_slack_bytes =
                    info.working_set_bytes.saturating_sub(info.pagefile_bytes);
            } else if entry.has_been_trimmed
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
                let effective_state = if self.mode == EnforceMode::Throttle
                    && desired_state == ContainmentState::Frozen
                {
                    ContainmentState::Trimmed
                } else {
                    desired_state
                };

                // Attach in-process DXGI graphics hook ONLY while the target process is running
                // (never inject into an already-suspended process!).
                let mut newly_hooked = false;
                if self.config.enable_gfx_hook
                    && !entry.suspended
                    && desired_gfx != GfxGateMode::Passthrough
                    && should_attach_gfx_hook(&self.config, info, rule.as_ref())
                {
                    let was_hooked = actuator.poll_gfx_telemetry(pid).is_some_and(|h| h.attached);
                    if actuator.try_attach_gfx_hook(pid, &info.exe_name, now_ms) && !was_hooked {
                        newly_hooked = true;
                    }
                } else if !self.config.enable_gfx_hook
                    || !should_attach_gfx_hook(&self.config, info, rule.as_ref())
                {
                    if actuator.poll_gfx_telemetry(pid).is_some_and(|h| h.attached) {
                        actuator.unload_gfx_hook(pid);
                    }
                }
                if newly_hooked {
                    // Force fresh SharedChannel (which starts at Passthrough) to immediately
                    // receive desired_gfx + initial IDXGIDevice3::Trim() VRAM eviction request!
                    entry.gfx_mode = GfxGateMode::Passthrough;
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
                    && !audio_blocks_cpu_cap
                    && matches!(
                        effective_state,
                        ContainmentState::Throttled | ContainmentState::Trimmed
                    )
                    && matches!(
                        effective_role,
                        ProcessRole::GpuProcess
                            | ProcessRole::NativeApp
                            | ProcessRole::BrowserMain
                            | ProcessRole::RendererActive
                    );

                let allow_audio_cold_trim = effective_role != ProcessRole::AudioService
                    && entry
                        .unfocused_since_ms
                        .is_some_and(|s| now_ms.saturating_sub(s) >= self.config.trim_delay_ms);

                // Clamp physical working set to 24 MB on:
                // 1) Hidden background browser tabs while browser is focused (prevents 1.7 GB spike
                //    when focusing an empty New Tab; instantly lifted the moment you click a tab!),
                // 2) Hidden UI renderer & GPU of native-audio apps like Spotify while playing music
                //    in the background (prevents song changes / Canvas from bloating RAM to 400 MB!).
                const TRIMMED_WS_CAP_BYTES: u64 = 24 * 1024 * 1024;
                let desired_ws_cap = if effective_state == ContainmentState::Trimmed
                    && ((matches!(
                        effective_role,
                        ProcessRole::RendererBackground | ProcessRole::Extension
                    ) && !pid_audio_active
                        && !is_clipboard_owner)
                        || (root_audio_owned_by_main
                            && !pid_audio_active
                            && matches!(
                                effective_role,
                                ProcessRole::RendererActive | ProcessRole::GpuProcess
                            ))) {
                    Some(TRIMMED_WS_CAP_BYTES)
                } else {
                    None
                };

                let heartbeat_pulse_ms = rule.as_ref().and_then(|r| r.heartbeat_pulse_ms);
                apply_state_transition(
                    pid,
                    now_ms,
                    self.config.retrim_interval_ms,
                    effective_state,
                    desired_gfx,
                    should_cpu_cap,
                    heartbeat_pulse_ms,
                    info.working_set_bytes,
                    cpu_ms_per_sec,
                    &mut trim_budget,
                    entry,
                    allow_audio_cold_trim,
                    desired_ws_cap,
                    actuator,
                );
            } else {
                // In Observe mode, never advance entry.gfx_mode so enabling enforcement later
                // always pushes the real mode + VRAM trim into newly created SharedChannels.
                entry.gfx_mode = GfxGateMode::Passthrough;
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

            let saved = entry.baseline_ws_bytes.saturating_sub(info.working_set_bytes);
            summary.total_managed += 1;
            summary.total_baseline_bytes += entry.baseline_ws_bytes;
            summary.total_current_bytes += info.working_set_bytes;
            summary.total_commit_bytes += info.pagefile_bytes;
            summary.total_saved_bytes += saved;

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
                hook,
            });
        }

        summary.processes.sort_by(|a, b| {
            b.baseline_ws_bytes
                .cmp(&a.baseline_ws_bytes)
                .then_with(|| a.pid.cmp(&b.pid))
        });

        summary
    }

    fn is_manageable(
        &self,
        info: &ProcessInfo,
        windowed_roots: &HashSet<u32>,
        tray_roots: &HashSet<u32>,
    ) -> bool {
        if self.self_protected_pids.contains(&info.pid)
            || self.self_protected_pids.contains(&info.app_root_pid)
        {
            return false;
        }
        if is_protected_system_exe(&info.exe_name) {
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
    cpu_ms_per_sec: f64,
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
    rule: Option<&focusgate_shared::AppRule>,
) -> (ContainmentState, GfxGateMode) {
    if browser_woke_renderer || root_work_active {
        entry.unfocused_since_ms = None;
        return (ContainmentState::Active, GfxGateMode::Passthrough);
    }

    let app_considered_active = root_focused
        || (config.unfreeze_on_hover && root_hovered)
        || (config.respect_visible_windows && root_visible);

    if app_considered_active {
        // While a multi-tab browser IS focused or hovered:
        // Trim + EcoQoS + Kernel CPU-cap silent background tabs (reclaiming ~95% RAM & ~0% CPU),
        // but NEVER leave any tab hard-suspended (`NtSuspendProcess`) while the browser is active!
        // That guarantees clicking or reloading ANY tab (including YouTube) NEVER triggers
        // Chrome's "Page Unresponsive" popup!
        if config.manage_background_browser_tabs
            && (role == ProcessRole::RendererBackground
                || (role == ProcessRole::Extension && cpu_ms_per_sec < 8.0))
            && !pid_audio_active
            && !is_clipboard_owner
        {
            let since = *entry.unfocused_since_ms.get_or_insert(now_ms);
            let idle_ms = now_ms.saturating_sub(since);
            // If this background tab was already trimmed (e.g. while browser was unfocused),
            // keep it Trimmed immediately on browser refocus instead of letting it fault
            // hundreds of MB back in while you're looking at an empty New Tab!
            let bg_trim_delay = config.bg_tab_freeze_delay_ms.min(2_000);
            let state = if entry.has_been_trimmed
                || idle_ms >= bg_trim_delay
                || idle_ms >= config.trim_delay_ms
            {
                ContainmentState::Trimmed
            } else if idle_ms >= config.throttle_delay_ms {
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
                // C++ audio engine), this renderer is purely a hidden UI — slim & cap it while
                // unfocused without suspending so playback controls & track changes stay seamless!
                if root_audio_owned_by_main && !pid_audio_active {
                    let state = if idle_ms >= config.trim_delay_ms {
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
                let state = if idle_ms >= config.trim_delay_ms {
                    ContainmentState::Trimmed
                } else if idle_ms >= config.throttle_delay_ms {
                    ContainmentState::Throttled
                } else {
                    ContainmentState::AudioOnly
                };
                return (state, GfxGateMode::NullifyOccluded);
            }
            ProcessRole::RendererBackground | ProcessRole::Extension | ProcessRole::Utility => {
                if pid_audio_active {
                    return (ContainmentState::AudioOnly, GfxGateMode::Passthrough);
                }
                let allow_freeze = rule.map(|r| r.allow_freeze).unwrap_or(true);
                let state = if allow_freeze
                    && !is_clipboard_owner
                    && idle_ms >= config.bg_tab_freeze_delay_ms
                {
                    ContainmentState::Frozen
                } else if idle_ms >= config.trim_delay_ms {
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
    let freeze_delay = if matches!(role, ProcessRole::RendererBackground | ProcessRole::Extension) {
        config.bg_tab_freeze_delay_ms
    } else {
        rule.and_then(|r| r.freeze_delay_ms)
            .unwrap_or(config.freeze_delay_ms)
    };

    // NEVER suspend processes that own top-level HWNDs (`BrowserMain`, `NativeApp`) —
    // suspending an HWND owner stops its Win32 message loop, turns the whole window into a
    // "Not Responding" ghost window, and prevents WM_ACTIVATE from firing on click!
    // Instead, HWND owners get Kernel 2% CPU Hard Cap + EcoQoS + EmptyWorkingSet RAM trim
    // (+ DXGI Present/VRAM nullification on non-CIG graphical apps), keeping the window frame
    // 100% responsive while child renderers (`RendererBackground`, `RendererActive`, `Utility`)
    // deep-freeze cleanly inside it and wake in <2ms on click!
    let role_can_suspend = match role {
        ProcessRole::BrowserMain
        | ProcessRole::NativeApp
        | ProcessRole::GpuProcess
        | ProcessRole::AudioService
        | ProcessRole::NetworkService => false,
        ProcessRole::RendererBackground
        | ProcessRole::RendererActive
        | ProcessRole::Extension
        | ProcessRole::Utility => true,
    };

    let gfx_mode = if idle_ms >= config.throttle_delay_ms
        && matches!(role, ProcessRole::GpuProcess | ProcessRole::NativeApp)
    {
        GfxGateMode::NullifyOccluded
    } else {
        GfxGateMode::Passthrough
    };

    let state = if allow_freeze && role_can_suspend && idle_ms >= freeze_delay {
        ContainmentState::Frozen
    } else if idle_ms >= config.trim_delay_ms {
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
    if config.gfx_hook_allowlist_only {
        rule.map(|r| r.allow_gfx_hook).unwrap_or(false)
    } else {
        rule.map(|r| !r.exempt).unwrap_or(true)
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
    heartbeat_pulse_ms: Option<u64>,
    current_ws_bytes: u64,
    cpu_ms_per_sec: f64,
    trim_budget: &mut usize,
    entry: &mut TrackedProcess,
    allow_audio_cold_trim: bool,
    desired_ws_cap: Option<u64>,
    actuator: &mut A,
) {
    const RETRIM_GROWTH_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
    const AUDIO_RETRIM_INTERVAL_MS: u64 = 20_000;
    const AUDIO_RETRIM_GROWTH_BYTES: u64 = 24 * 1024 * 1024;
    const RETRIM_MAX_CPU_MS_PER_SEC: f64 = 80.0;
    const HEARTBEAT_MIN_PULSE_MS: u64 = 250;
    const HEARTBEAT_MAX_PULSE_MS: u64 = 500;
    const HEARTBEAT_QUIET_CPU_MS_PER_SEC: f64 = 20.0;
    const HEARTBEAT_WS_CAP_BYTES: u64 = 24 * 1024 * 1024;

    let throttle_prio = (entry.original_priority != 0).then_some(entry.original_priority);

    // 1. Always update graphics gate first (so wake event is signaled immediately on focus!).
    let request_vram_trim = target_gfx != GfxGateMode::Passthrough
        && entry.gfx_mode == GfxGateMode::Passthrough;
    if target_gfx != entry.gfx_mode || request_vram_trim {
        actuator.set_gfx_gate(pid, target_gfx, request_vram_trim, now_ms);
        entry.gfx_mode = target_gfx;
    }

    // 2. Restore parked visual threads & suspension immediately when leaving Frozen, and sync WS cap.
    if target != ContainmentState::Frozen {
        if entry.ws_capped && desired_ws_cap.is_none() {
            let _ = actuator.set_working_set_cap(pid, None);
            entry.ws_capped = false;
        }
        if entry.visual_threads_parked {
            let _ = actuator.set_visual_threads_parked(pid, false);
            entry.visual_threads_parked = false;
        }
        if entry.suspended {
            if actuator.set_suspended(pid, false) {
                entry.suspended = false;
            }
        }
        entry.frozen_since_ms = 0;
        entry.pulse_started_ms = 0;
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
            if (target_gfx != GfxGateMode::Passthrough || allow_audio_cold_trim)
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
            if !entry.throttled {
                if actuator.set_throttled(pid, true, throttle_prio) {
                    entry.throttled = true;
                }
            }
            entry.state = ContainmentState::Throttled;
        }
        ContainmentState::Trimmed => {
            if !entry.throttled {
                if actuator.set_throttled(pid, true, throttle_prio) {
                    entry.throttled = true;
                }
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
            if !entry.throttled {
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
                } else if entry.suspended
                    && entry.frozen_since_ms != 0
                    && now_ms.saturating_sub(entry.frozen_since_ms) >= pulse_interval
                {
                    if actuator.set_working_set_cap(pid, Some(HEARTBEAT_WS_CAP_BYTES)) {
                        entry.ws_capped = true;
                    }
                    if actuator.set_visual_threads_parked(pid, true) > 0 {
                        entry.visual_threads_parked = true;
                    }
                    if actuator.set_suspended(pid, false) {
                        entry.suspended = false;
                        entry.pulse_started_ms = now_ms;
                        entry.state = ContainmentState::Frozen;
                        return;
                    }
                    if entry.visual_threads_parked {
                        let _ = actuator.set_visual_threads_parked(pid, false);
                        entry.visual_threads_parked = false;
                    }
                    if entry.ws_capped {
                        let _ = actuator.set_working_set_cap(pid, None);
                        entry.ws_capped = false;
                    }
                }
            }

            if !entry.suspended {
                if actuator.trim_working_set(pid) {
                    entry.has_been_trimmed = true;
                    entry.post_trim_ws_bytes = 0;
                }
                entry.last_trim_ms = now_ms;
                if actuator.set_suspended(pid, true) {
                    entry.suspended = true;
                    entry.frozen_since_ms = now_ms;
                    if entry.visual_threads_parked {
                        let _ = actuator.set_visual_threads_parked(pid, false);
                        entry.visual_threads_parked = false;
                    }
                    if entry.ws_capped {
                        let _ = actuator.set_working_set_cap(pid, None);
                        entry.ws_capped = false;
                    }
                    entry.state = ContainmentState::Frozen;
                } else {
                    if entry.visual_threads_parked {
                        let _ = actuator.set_visual_threads_parked(pid, false);
                        entry.visual_threads_parked = false;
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
