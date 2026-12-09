use focusgate_core::api::{send_api_request, ApiServer, ApiSnapshot};
use focusgate_core::audio::{AudioActivity, AudioSnapshot};
use focusgate_core::control::{
    build_dotnet_gc_collect_packet, build_dotnet_stop_tracing_packet, is_page_all_zero,
    is_parkable_visual_thread_name, parse_dotnet_ipc_session_id, HookTelemetry, ProcessActuator,
    VisualParkMode,
};
use focusgate_core::cryo::{
    compress_chunk_xpress, decompress_chunk_xpress, is_run_worth_decommitting, is_safe_gc_cage,
    ChunkEncoding, CryoEffort, CryoScope,
};
use focusgate_core::engine::{
    cryo_effort_for_pause, ContainmentEngine, LIVE_CRYO_QUIET_MS,
    LIVE_CRYO_RECOMPRESS_INTERVAL_MS, LIVE_CRYO_UNFOCUSED_QUIET_MS,
};
use focusgate_core::live_cryo::LiveCryoPidStats;
use focusgate_core::process::{
    classify_process_role, finalize_process_tree, ProcessInfo, ProcessSnapshot,
};
use focusgate_core::window::{is_rect_fully_covered, WindowSnapshot};
use focusgate_shared::{ContainmentState, EnforceMode, GfxGateMode, PolicyConfig, ProcessRole};
use std::collections::{HashMap, HashSet};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::System::Threading::{IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS};

#[derive(Default)]
struct RecordingActuator {
    throttled: HashMap<u32, bool>,
    cpu_capped: HashMap<u32, bool>,
    suspended: HashMap<u32, bool>,
    raw_suspended_calls: Vec<u32>,
    ipc_frozen: HashSet<u32>,
    ipc_freeze_calls: Vec<(u32, CryoScope)>,
    ipc_freeze_deny_pids: HashSet<u32>,
    pending_ipc_wakes: Vec<(u32, u64)>,
    dead_exit_codes: HashMap<u32, u32>,
    cryo_stored_by_pid: HashMap<u32, u64>,
    cryo_calls: HashMap<u32, usize>,
    cryo_scopes: HashMap<u32, CryoScope>,
    cryo_efforts: Vec<(u32, CryoEffort)>,
    cryo_pool_pids: HashSet<u32>,
    cryo_active: HashSet<u32>,
    ws_cap_bytes: HashMap<u32, Option<u64>>,
    visual_park_mode: HashMap<u32, VisualParkMode>,
    trims: HashMap<u32, usize>,
    clean_evicts: HashMap<u32, usize>,
    dotnet_pids: HashSet<u32>,
    dotnet_gc_calls: HashMap<u32, usize>,
    gfx_modes: HashMap<u32, GfxGateMode>,
    vram_trims: HashMap<u32, usize>,
    hook_attached: HashSet<u32>,
    browser_mem_hook_attached: HashSet<u32>,
    /// The helper loads but never reports itself attached (left dead by an earlier run).
    mem_hook_stays_silent: bool,
    browser_mem_pressure_mode: HashMap<u32, u32>,
    browser_mem_pressure_pulses: HashMap<u32, usize>,
    unresponsive_roots: HashSet<u32>,
    thaw_order: Vec<u32>,
    empty_release_targets: Vec<u32>,
    live_cryo_attached: HashSet<u32>,
    live_cryo_deny_attach_pids: HashSet<u32>,
    live_cryo_attach_attempts: HashMap<u32, usize>,
    live_cryo_compress_calls: HashMap<u32, usize>,
    live_cryo_thaw_calls: HashMap<u32, usize>,
    live_cryo_detach_calls: HashMap<u32, usize>,
    live_cryo_detach_all_calls: usize,
    live_cryo_compressed_by_pid: HashMap<u32, u64>,
    live_cryo_store_by_pid: HashMap<u32, u64>,
    live_cryo_slab_slack_bytes: u64,
    live_cryo_default_compressed_bytes: u64,
    live_cryo_default_store_bytes: u64,
    action_log: Vec<(u32, &'static str)>,
    gpu_low: HashMap<u32, bool>,
    gpu_low_calls: usize,
    gpu_low_refuse_pids: HashSet<u32>,
}

impl RecordingActuator {
    fn simulate_ipc_wake(&mut self, pid: u32, wake_ms: u64) {
        self.ipc_frozen.remove(&pid);
        self.cryo_active.remove(&pid);
        self.cryo_stored_by_pid.remove(&pid);
        if self.suspended.get(&pid).copied().unwrap_or(false) {
            self.thaw_order.push(pid);
        }
        self.suspended.insert(pid, false);
        self.pending_ipc_wakes.push((pid, wake_ms));
    }
}

impl ProcessActuator for RecordingActuator {
    fn set_throttled(&mut self, pid: u32, throttled: bool, _original_priority: Option<u32>) -> bool {
        self.throttled.insert(pid, throttled);
        true
    }

    fn set_cpu_cap(&mut self, pid: u32, capped: bool) -> bool {
        self.cpu_capped.insert(pid, capped);
        true
    }

    fn set_gpu_priority_low(&mut self, pid: u32, low: bool) -> bool {
        self.gpu_low_calls += 1;
        if low && self.gpu_low_refuse_pids.contains(&pid) {
            return false;
        }
        self.gpu_low.insert(pid, low);
        true
    }

    fn trim_working_set(&mut self, pid: u32) -> bool {
        *self.trims.entry(pid).or_insert(0) += 1;
        true
    }

    fn evict_clean_image_pages(&mut self, pid: u32) -> bool {
        *self.clean_evicts.entry(pid).or_insert(0) += 1;
        true
    }

    fn trigger_dotnet_gc(&mut self, pid: u32) -> bool {
        if self.dotnet_pids.contains(&pid) {
            *self.dotnet_gc_calls.entry(pid).or_insert(0) += 1;
            true
        } else {
            false
        }
    }

    fn set_working_set_cap(&mut self, pid: u32, max_bytes: Option<u64>) -> bool {
        self.ws_cap_bytes.insert(pid, max_bytes);
        true
    }

    fn set_visual_threads_parked(&mut self, pid: u32, mode: VisualParkMode) -> usize {
        self.visual_park_mode.insert(pid, mode);
        match mode {
            VisualParkMode::None => 0,
            VisualParkMode::SafeVisual => 2,
            VisualParkMode::SafeVisualIdle => 4,
            VisualParkMode::HeartbeatPulse => 6,
        }
    }

    fn set_suspended(&mut self, pid: u32, suspended: bool) -> bool {
        if !suspended {
            self.ipc_frozen.remove(&pid);
            self.cryo_active.remove(&pid);
            self.cryo_stored_by_pid.remove(&pid);
            if self.suspended.get(&pid).copied().unwrap_or(false) {
                self.thaw_order.push(pid);
            }
        } else {
            self.raw_suspended_calls.push(pid);
            self.action_log.push((pid, "suspend"));
        }
        self.suspended.insert(pid, suspended);
        true
    }

    fn cryo_compress(&mut self, pid: u32, scope: CryoScope, effort: CryoEffort) -> u64 {
        if self.suspended.get(&pid).copied().unwrap_or(false) {
            *self.cryo_calls.entry(pid).or_insert(0) += 1;
            self.cryo_scopes.insert(pid, scope);
            self.cryo_efforts.push((pid, effort));
            if scope != CryoScope::GcCagesOnly {
                self.cryo_pool_pids.insert(pid);
            }
            self.cryo_active.insert(pid);
            self.cryo_stored_by_pid.insert(pid, 16 * 1024 * 1024);
            128 * 1024 * 1024
        } else {
            0
        }
    }

    fn freeze_with_ipc_wake(
        &mut self,
        pid: u32,
        scope: CryoScope,
        effort: CryoEffort,
    ) -> Option<u64> {
        if self.ipc_freeze_deny_pids.contains(&pid) {
            return None;
        }
        self.suspended.insert(pid, true);
        self.ipc_frozen.insert(pid);
        self.ipc_freeze_calls.push((pid, scope));
        self.action_log.push((pid, "ipc_freeze"));
        *self.cryo_calls.entry(pid).or_insert(0) += 1;
        self.cryo_scopes.insert(pid, scope);
        self.cryo_efforts.push((pid, effort));
        if scope != CryoScope::GcCagesOnly {
            self.cryo_pool_pids.insert(pid);
        }
        self.cryo_active.insert(pid);
        self.cryo_stored_by_pid.insert(pid, 12 * 1024 * 1024);
        Some(128 * 1024 * 1024)
    }

    fn drain_ipc_wakes(&mut self) -> Vec<(u32, u64)> {
        std::mem::take(&mut self.pending_ipc_wakes)
    }

    fn take_dead_exit_code(&mut self, pid: u32) -> Option<u32> {
        self.dead_exit_codes.remove(&pid)
    }

    fn cryo_stored_bytes(&self) -> u64 {
        self.cryo_stored_by_pid.values().sum()
    }

    fn set_gfx_gate(&mut self, pid: u32, mode: GfxGateMode, request_vram_trim: bool, _now_ms: u64) {
        self.gfx_modes.insert(pid, mode);
        if request_vram_trim {
            *self.vram_trims.entry(pid).or_insert(0) += 1;
        }
    }

    fn try_attach_gfx_hook(&mut self, pid: u32, _exe_name: &str, _now_ms: u64) -> bool {
        self.hook_attached.insert(pid);
        true
    }

    fn try_attach_browser_mem_hook(&mut self, pid: u32, _exe_name: &str, _now_ms: u64) -> bool {
        if !self.mem_hook_stays_silent {
            self.browser_mem_hook_attached.insert(pid);
        }
        true
    }

    fn set_browser_mem_pressure_mode(
        &mut self,
        pid: u32,
        mode: u32,
        pulse: bool,
        _now_ms: u64,
    ) {
        self.browser_mem_pressure_mode.insert(pid, mode);
        if mode != 0 && pulse {
            *self.browser_mem_pressure_pulses.entry(pid).or_insert(0) += 1;
        }
    }

    fn unload_gfx_hook(&mut self, pid: u32) {
        self.hook_attached.remove(&pid);
        self.browser_mem_hook_attached.remove(&pid);
        self.browser_mem_pressure_mode.insert(pid, 0);
        self.gfx_modes.insert(pid, GfxGateMode::Passthrough);
    }

    fn unload_all_gfx_hooks(&mut self) {
        let pids: Vec<u32> = self.hook_attached.drain().collect();
        for pid in pids {
            self.gfx_modes.insert(pid, GfxGateMode::Passthrough);
        }
        self.browser_mem_hook_attached.clear();
        self.browser_mem_pressure_mode.clear();
    }

    fn poll_gfx_telemetry(&self, pid: u32) -> Option<HookTelemetry> {
        let attached =
            self.hook_attached.contains(&pid) || self.browser_mem_hook_attached.contains(&pid);
        let cpu_capped = self.cpu_capped.get(&pid).copied().unwrap_or(false);
        let mem_pressure_pulses = *self.browser_mem_pressure_pulses.get(&pid).unwrap_or(&0) as u64;
        if attached || cpu_capped || mem_pressure_pulses > 0 {
            Some(HookTelemetry {
                attached,
                cig_blocked: false,
                cpu_capped,
                presents_blocked: 0,
                vram_trims: *self.vram_trims.get(&pid).unwrap_or(&0) as u64,
                presents_passed: 0,
                mem_pressure_pulses,
            })
        } else {
            None
        }
    }

    fn is_app_window_responsive(&self, root_pid: u32) -> Option<bool> {
        Some(!self.unresponsive_roots.contains(&root_pid))
    }

    fn update_heartbeats(&mut self, _now_ms: u64) {}
    fn cleanup_dead_pid(&mut self, pid: u32) {
        self.throttled.remove(&pid);
        self.suspended.remove(&pid);
        self.ipc_frozen.remove(&pid);
        self.cryo_stored_by_pid.remove(&pid);
        self.gfx_modes.remove(&pid);
        self.live_cryo_attached.remove(&pid);
        self.live_cryo_compressed_by_pid.remove(&pid);
        self.live_cryo_store_by_pid.remove(&pid);
    }
    fn restore_all(&mut self) {
        self.throttled.clear();
        self.suspended.clear();
        self.ipc_frozen.clear();
        self.cryo_stored_by_pid.clear();
        self.gfx_modes.clear();
        self.live_cryo_attached.clear();
        self.live_cryo_compressed_by_pid.clear();
        self.live_cryo_store_by_pid.clear();
    }

    fn live_cryo_attach(&mut self, pid: u32) -> bool {
        *self.live_cryo_attach_attempts.entry(pid).or_insert(0) += 1;
        if self.live_cryo_deny_attach_pids.contains(&pid) {
            return false;
        }
        self.live_cryo_attached.insert(pid);
        self.action_log.push((pid, "live_attach"));
        true
    }

    fn live_cryo_compress(&mut self, pid: u32) -> bool {
        if !self.live_cryo_attached.contains(&pid) {
            return false;
        }
        *self.live_cryo_compress_calls.entry(pid).or_insert(0) += 1;
        let comp = if self.live_cryo_default_compressed_bytes > 0 {
            self.live_cryo_default_compressed_bytes
        } else {
            200 * 1024 * 1024
        };
        let store = if self.live_cryo_default_store_bytes > 0 {
            self.live_cryo_default_store_bytes
        } else {
            50 * 1024 * 1024
        };
        self.live_cryo_compressed_by_pid.insert(pid, comp);
        self.live_cryo_store_by_pid.insert(pid, store);
        self.action_log.push((pid, "live_compress"));
        true
    }

    fn live_cryo_thaw(&mut self, pid: u32) -> bool {
        if !self.live_cryo_attached.contains(&pid) {
            return false;
        }
        *self.live_cryo_thaw_calls.entry(pid).or_insert(0) += 1;
        self.live_cryo_compressed_by_pid.remove(&pid);
        self.live_cryo_store_by_pid.remove(&pid);
        self.action_log.push((pid, "live_thaw"));
        true
    }

    fn live_cryo_detach(&mut self, pid: u32) -> bool {
        *self.live_cryo_detach_calls.entry(pid).or_insert(0) += 1;
        self.live_cryo_attached.remove(&pid);
        self.live_cryo_compressed_by_pid.remove(&pid);
        self.live_cryo_store_by_pid.remove(&pid);
        self.action_log.push((pid, "live_detach"));
        true
    }

    fn live_cryo_detach_all(&mut self) {
        self.live_cryo_detach_all_calls += 1;
        let pids: Vec<u32> = self.live_cryo_attached.drain().collect();
        for pid in pids {
            self.action_log.push((pid, "live_detach_all"));
        }
        self.live_cryo_compressed_by_pid.clear();
        self.live_cryo_store_by_pid.clear();
    }

    fn live_cryo_stats(&self, pid: u32) -> LiveCryoPidStats {
        LiveCryoPidStats {
            attached: self.live_cryo_attached.contains(&pid),
            compressed_raw_bytes: self.live_cryo_compressed_by_pid.get(&pid).copied().unwrap_or(0),
            store_bytes: self.live_cryo_store_by_pid.get(&pid).copied().unwrap_or(0),
            ..Default::default()
        }
    }

    fn set_empty_release_targets(&mut self, pids: &[u32]) {
        self.empty_release_targets = pids.to_vec();
    }

    fn live_cryo_store_bytes(&self) -> u64 {
        let sum: u64 = self.live_cryo_store_by_pid.values().sum();
        if sum > 0 {
            sum.saturating_add(self.live_cryo_slab_slack_bytes)
        } else {
            0
        }
    }
}

fn make_proc(
    pid: u32,
    root: u32,
    exe: &str,
    role: ProcessRole,
    ws_mb: u64,
    prio: u32,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid: if pid == root { 1 } else { root },
        exe_name: exe.to_string(),
        exe_path: format!(r"C:\Program Files\Apps\{exe}"),
        session_id: Some(1),
        anticheat: None,
        command_line: String::new(),
        role,
        working_set_bytes: ws_mb * 1024 * 1024,
        pagefile_bytes: ws_mb * 1024 * 1024,
        cpu_time_100ns: 0,
        io_read_bytes: 0,
        io_write_bytes: 0,
        create_time_100ns: 1_000_000 + pid as u64,
        priority_class: prio,
        browser_marked_background: role == ProcessRole::RendererBackground,
        app_root_pid: root,
    }
}

/// The delays the older timelines below were written against; the shipped defaults are shorter.
fn with_classic_timings(mut cfg: PolicyConfig) -> PolicyConfig {
    cfg.throttle_delay_ms = 2_000;
    cfg.trim_delay_ms = 8_000;
    cfg.freeze_delay_ms = 20_000;
    cfg.bg_tab_freeze_delay_ms = 5_000;
    cfg
}

#[test]
fn chrome_100_tabs_trims_and_cpu_caps_99_bg_tabs_while_focused_without_page_unresponsive() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 180, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::GpuProcess, 240, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::RendererActive, 150, NORMAL_PRIORITY_CLASS),
    );
    for tab in 0..99u32 {
        let pid = 200 + tab;
        procs.by_pid.insert(
            pid,
            make_proc(pid, 100, "chrome.exe", ProcessRole::RendererBackground, 80, IDLE_PRIORITY_CLASS),
        );
    }

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    // t=1s: initial observation while Chrome is focused.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Advance past bg_tab_freeze_delay_ms (5s): idle background tabs freeze via IPC-wake + cryo
    // (never raw-suspended without IPC wake, never CPU-capped, never WS-capped).
    for step_idx in 0..55u64 {
        engine.step(7_000 + step_idx * 250, &win, &procs, &audio, &mut act);
    }

    assert_eq!(act.suspended.get(&100).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&101).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&102).copied().unwrap_or(false), false);
    assert!(act.ipc_frozen.contains(&242));
    assert!(!act.raw_suspended_calls.contains(&242));
    assert_eq!(act.cpu_capped.get(&242).copied().unwrap_or(false), false);
    assert_eq!(act.ws_cap_bytes.get(&242).copied().flatten(), None);

    // User clicks tab #42 -> Chrome elevates PID 242 back to NORMAL_PRIORITY_CLASS -> immediately Active!
    let tab42 = procs.by_pid.get_mut(&242).unwrap();
    tab42.priority_class = NORMAL_PRIORITY_CLASS;
    tab42.role = ProcessRole::RendererActive;

    engine.step(25_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&242).copied(), Some(false));
    assert_eq!(act.throttled.get(&242).copied().unwrap_or(false), false);
    assert!(act.ipc_frozen.contains(&243));
}

#[test]
fn discord_unfocused_in_voice_call_nullifies_gpu_while_keeping_audio_alive() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = true;
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        500,
        make_proc(500, 500, "Discord.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        501,
        make_proc(501, 500, "Discord.exe", ProcessRole::GpuProcess, 220, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        502,
        make_proc(502, 500, "Discord.exe", ProcessRole::AudioService, 45, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        503,
        make_proc(503, 500, "Discord.exe", ProcessRole::RendererActive, 360, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        504,
        make_proc(504, 500, "Discord.exe", ProcessRole::Utility, 90, IDLE_PRIORITY_CLASS),
    );
    // Another app has foreground focus.
    procs.by_pid.insert(
        900,
        make_proc(900, 900, "notepad.exe", ProcessRole::NativeApp, 20, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(900);
    win.windowed_pids.insert(500);
    win.windowed_pids.insert(900);
    win.visible_pids.insert(900);

    // Discord audio service has active voice playback + mic capture.
    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        502,
        AudioActivity {
            render_peak: 0.25,
            is_rendering_audio: true,
            has_active_unmuted_stream: true,
            is_capturing_audio: true,
        },
    );

    // t=0: unfocused starts.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    // t=15s: past trim_delay_ms (8s) and bg_tab_freeze_delay_ms (5s).
    let summary = engine.step(16_000, &win, &procs, &audio, &mut act);

    // Audio service & main process & active voice renderer MUST NOT be suspended!
    assert_eq!(act.suspended.get(&500).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&502).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&503).copied().unwrap_or(false), false);
    // GPU process MUST have graphics nullified (OCCLUDED) + VRAM trimmed + RAM trimmed + hook attached!
    assert_eq!(
        act.gfx_modes.get(&501).copied(),
        Some(GfxGateMode::NullifyOccluded)
    );
    assert!(act.hook_attached.contains(&501));
    assert!(*act.vram_trims.get(&501).unwrap_or(&0) >= 1);
    assert!(*act.trims.get(&501).unwrap_or(&0) >= 1);
    assert_eq!(act.suspended.get(&501).copied().unwrap_or(false), false);
    // Silent background renderer inside Discord STILL gets frozen!
    assert_eq!(act.suspended.get(&504).copied().unwrap_or(false), true);

    let gpu_status = summary.processes.iter().find(|p| p.pid == 501).unwrap();
    assert_eq!(gpu_status.state, ContainmentState::Trimmed);
    let audio_status = summary.processes.iter().find(|p| p.pid == 502).unwrap();
    assert_eq!(audio_status.state, ContainmentState::AudioOnly);

    // Focus returns to Discord -> instant wake to Passthrough & Active!
    win.foreground_pid = Some(500);
    engine.step(16_200, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.gfx_modes.get(&501).copied(),
        Some(GfxGateMode::Passthrough)
    );
    assert_eq!(act.throttled.get(&501).copied().unwrap_or(false), false);
}

#[test]
fn clipboard_owner_is_never_suspended_and_protected_exes_never_managed() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        700,
        make_proc(700, 700, "photoshop.exe", ProcessRole::NativeApp, 900, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        701,
        make_proc(701, 701, "vgc.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    let mut dwm = make_proc(702, 702, "dwm.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS);
    dwm.exe_path = r"C:\Windows\System32\dwm.exe".to_string();
    procs.by_pid.insert(702, dwm);
    let mut svc = make_proc(
        703,
        703,
        "custom-driver-daemon.exe",
        ProcessRole::NativeApp,
        80,
        NORMAL_PRIORITY_CLASS,
    );
    svc.session_id = Some(0);
    procs.by_pid.insert(703, svc);
    // Session 1 helper spawned by the Session 0 driver service (e.g. GPU/audio container)
    let mut svc_helper = make_proc(
        704,
        703,
        "custom-driver-daemon.exe",
        ProcessRole::NativeApp,
        65,
        NORMAL_PRIORITY_CLASS,
    );
    svc_helper.parent_pid = 703;
    svc_helper.session_id = Some(1);
    procs.by_pid.insert(704, svc_helper);
    procs.by_pid.insert(
        800,
        make_proc(800, 800, "other.exe", ProcessRole::NativeApp, 30, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(800);
    win.clipboard_owner_pid = Some(700);
    for pid in [700, 701, 702, 703, 704, 800] {
        win.windowed_pids.insert(pid);
    }

    let audio = AudioSnapshot::default();
    engine.step(1_000, &win, &procs, &audio, &mut act);
    let summary = engine.step(60_000, &win, &procs, &audio, &mut act);

    // Clipboard owner gets trimmed & throttled, NEVER suspended.
    assert_eq!(act.suspended.get(&700).copied().unwrap_or(false), false);
    assert!(*act.trims.get(&700).unwrap_or(&0) >= 1);
    // Anti-cheat, Windows OS path (System32), Session 0 services, and Session 1 helpers spawned
    // by Session 0 services are all invisible to the governor.
    assert!(summary
        .processes
        .iter()
        .all(|p| p.pid != 701 && p.pid != 702 && p.pid != 703 && p.pid != 704));
}

#[test]
fn process_role_classifier_handles_chromium_electron_and_firefox() {
    // Pure command-line + OS priority classification works for ANY executable name.
    assert_eq!(
        classify_process_role("unknown-browser.exe --type=gpu-process", NORMAL_PRIORITY_CLASS, true).0,
        ProcessRole::GpuProcess
    );
    assert_eq!(
        classify_process_role("unknown-browser.exe --type=renderer", IDLE_PRIORITY_CLASS, true).0,
        ProcessRole::RendererBackground
    );
    assert_eq!(
        classify_process_role("unknown-browser.exe --type=renderer", NORMAL_PRIORITY_CLASS, true).0,
        ProcessRole::RendererActive
    );
    assert_eq!(
        classify_process_role(
            "unknown-browser.exe --type=renderer --extension-process",
            NORMAL_PRIORITY_CLASS,
            true
        )
        .0,
        ProcessRole::Extension
    );
    assert_eq!(
        classify_process_role(
            "custom-chat.exe --type=utility --utility-sub-type=audio.mojom.AudioService",
            NORMAL_PRIORITY_CLASS,
            true
        )
        .0,
        ProcessRole::AudioService
    );
    assert_eq!(
        classify_process_role("floorp.exe -contentproc -childID 4", IDLE_PRIORITY_CLASS, true).0,
        ProcessRole::RendererBackground
    );
    // Chromium Mojo service utilities must never be classified as suspendable Utility (prevents
    // service-manager timeout zombie respawns like PlatformRuntimeService).
    assert_eq!(
        classify_process_role(
            "chrome.exe --type=utility --utility-sub-type=chrome.mojom.PlatformRuntimeService",
            NORMAL_PRIORITY_CLASS,
            true
        )
        .0,
        ProcessRole::NetworkService
    );
    assert_eq!(
        classify_process_role(
            "chrome.exe --type=utility --utility-sub-type=storage.mojom.StorageService",
            NORMAL_PRIORITY_CLASS,
            true
        )
        .0,
        ProcessRole::NetworkService
    );
    assert!(is_page_all_zero(&[0u8; 4096]));
    let mut non_zero = [0u8; 4096];
    non_zero[4095] = 1;
    assert!(!is_page_all_zero(&non_zero));
}

#[test]
fn occlusion_geometry_detects_single_and_split_full_coverage() {
    let target = RECT {
        left: 100,
        top: 100,
        right: 500,
        bottom: 500,
    };
    let left_half = RECT {
        left: 0,
        top: 0,
        right: 300,
        bottom: 600,
    };
    let right_half = RECT {
        left: 300,
        top: 0,
        right: 700,
        bottom: 600,
    };
    assert!(!is_rect_fully_covered(&target, &[left_half]));
    assert!(is_rect_fully_covered(&target, &[left_half, right_half]));
}

#[test]
fn runtime_exemption_immediately_thaws_frozen_process() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        400,
        make_proc(400, 400, "Discord.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        402,
        make_proc(402, 400, "Discord.exe", ProcessRole::RendererActive, 800, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        401,
        make_proc(401, 401, "active.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(401);
    win.windowed_pids.insert(400);
    win.windowed_pids.insert(401);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(30_000, &win, &procs, &audio, &mut act);
    engine.step(30_250, &win, &procs, &audio, &mut act);
    engine.step(39_000, &win, &procs, &audio, &mut act);
    // BrowserMain (window frame) is NEVER suspended and never CPU-capped, while inner renderer freezes.
    assert_eq!(act.suspended.get(&400).copied().unwrap_or(false), false);
    assert_eq!(act.cpu_capped.get(&400).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&402).copied(), Some(true));

    // User clicks Exempt on Discord.exe live in the UI -> immediately restored!
    engine.config.app_rules.retain(|r| !r.exe.eq_ignore_ascii_case("Discord.exe"));
    engine.config.app_rules.push(focusgate_shared::AppRule {
        exe: "Discord.exe".into(),
        exempt: true,
        allow_freeze: false,
        allow_gfx_hook: false,
        freeze_delay_ms: None,
        heartbeat_pulse_ms: None,
    });
    engine.step(39_250, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&402).copied(), Some(false));
    assert_eq!(act.throttled.get(&402).copied(), Some(false));
    assert_eq!(act.cpu_capped.get(&400).copied().unwrap_or(false), false);
}

#[test]
fn native_app_window_is_cpu_capped_and_trimmed_never_hard_suspended() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        600,
        make_proc(600, 600, "stremio-shell-ng.exe", ProcessRole::NativeApp, 400, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        601,
        make_proc(601, 601, "active.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(601);
    win.windowed_pids.insert(600);
    win.windowed_pids.insert(601);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(40_000, &win, &procs, &audio, &mut act);

    // NativeApp owns a top-level HWND: NEVER hard-suspended so the window frame stays 100% responsive,
    // while Kernel 2% CPU cap + EcoQoS + EmptyWorkingSet choke CPU & reclaim RAM!
    assert_eq!(act.suspended.get(&600).copied().unwrap_or(false), false);
    assert_eq!(act.cpu_capped.get(&600).copied(), Some(true));
    assert_eq!(act.throttled.get(&600).copied(), Some(true));
    assert!(*act.trims.get(&600).unwrap_or(&0) >= 1);

    // Refocus immediately lifts the CPU cap and restores normal priority.
    win.foreground_pid = Some(600);
    engine.step(40_050, &win, &procs, &audio, &mut act);
    assert_eq!(act.cpu_capped.get(&600).copied(), Some(false));
    assert_eq!(act.throttled.get(&600).copied(), Some(false));
}

#[test]
fn anti_thrash_does_not_retrim_busy_process_every_interval() {
    let mut cfg = PolicyConfig::default();
    cfg.retrim_interval_ms = 10_000;
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        700,
        make_proc(700, 700, "RobloxStudioBeta.exe", ProcessRole::NativeApp, 500, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        701,
        make_proc(701, 701, "active.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(701);
    win.windowed_pids.insert(700);
    win.windowed_pids.insert(701);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Initial trim at t=10s.
    engine.step(10_000, &win, &procs, &audio, &mut act);
    assert_eq!(*act.trims.get(&700).unwrap_or(&0), 1);

    // Simulate process actively burning 400ms/s CPU (400 * 10_000 = 4_000_000 100ns units/sec)
    // and faulting pages back in: anti-thrash MUST NOT repeatedly hammer EmptyWorkingSet!
    let p = procs.by_pid.get_mut(&700).unwrap();
    p.cpu_time_100ns += 40_000_000; // 4,000 ms CPU over 10s = 400 ms/s
    p.working_set_bytes = 500 * 1024 * 1024;
    engine.step(20_000, &win, &procs, &audio, &mut act);
    assert_eq!(*act.trims.get(&700).unwrap_or(&0), 1);

    // Once process quiets down (<80ms/s CPU) after another interval and still holds >64MB above floor,
    // a single clean re-trim is permitted.
    let p = procs.by_pid.get_mut(&700).unwrap();
    p.cpu_time_100ns += 50_000; // 5 ms CPU over 10s = 0.5 ms/s
    engine.step(30_000, &win, &procs, &audio, &mut act);
    assert_eq!(*act.trims.get(&700).unwrap_or(&0), 2);
}

#[test]
fn api_server_roundtrip_and_persistent_config_save_load() {
    use focusgate_core::api::{send_api_request, ApiCommand, ApiServer, ApiSnapshot};
    use focusgate_core::{load_persistent_config, save_persistent_config};
    use std::sync::{Arc, Mutex};

    // 1. Test atomic config save & reload (mode + gfx hook + custom rule).
    let tmp_path = std::env::temp_dir().join(format!(
        "focusgate_test_cfg_{}.toml",
        std::process::id()
    ));
    let mut cfg = PolicyConfig::default();
    cfg.mode = EnforceMode::Throttle;
    cfg.enable_gfx_hook = true;
    save_persistent_config(&tmp_path, &cfg).expect("save config");
    let (reloaded, _) = load_persistent_config(Some(&tmp_path));
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(reloaded.mode, EnforceMode::Throttle);
    assert!(reloaded.enable_gfx_hook);

    // 2. Test live HTTP+JSON API server on an ephemeral loopback port (0).
    let snap = Arc::new(Mutex::new(Arc::new(ApiSnapshot {
        mode: EnforceMode::Throttle,
        config: reloaded,
        summary: Default::default(),
        foreground_pid: Some(1234),
        gfx_dll_available: true,
    })));
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_cb = received.clone();

    let server = ApiServer::start(0, snap, move |cmd| {
        let tag = match cmd {
            ApiCommand::SetMode(m) => format!("mode:{m:?}"),
            ApiCommand::SetGfxHook(b) => format!("gfx:{b}"),
            ApiCommand::UpsertRule(r) => format!("rule:{}", r.exe),
            ApiCommand::RemoveRule(e) => format!("rm:{e}"),
            ApiCommand::UpdateConfig(_) => "cfg".into(),
            ApiCommand::ThawAll => "thaw".into(),
            ApiCommand::UnloadHooks => "unload".into(),
        };
        recv_cb.lock().unwrap().push(tag);
    })
    .expect("start ephemeral API server");

    let port = server.port();
    let (code, body) = send_api_request(port, "GET", "/api/v1/status", None).unwrap();
    assert_eq!(code, 200);
    assert!(body.contains("\"mode\": \"throttle\""));
    assert!(body.contains("\"foreground_pid\": 1234"));

    let (code, _) =
        send_api_request(port, "POST", "/api/v1/mode", Some(r#"{"mode":"full"}"#)).unwrap();
    assert_eq!(code, 200);
    let (code, _) =
        send_api_request(port, "POST", "/api/v1/gfx-hook", Some(r#"{"enabled":false}"#)).unwrap();
    assert_eq!(code, 200);
    let (code, _) = send_api_request(port, "POST", "/api/v1/thaw-all", None).unwrap();
    assert_eq!(code, 200);
    let (code, _) = send_api_request(port, "DELETE", "/api/v1/rules/Discord.exe", None).unwrap();
    assert_eq!(code, 200);

    let cmds = received.lock().unwrap().clone();
    assert_eq!(
        cmds,
        vec![
            "mode:Full".to_string(),
            "gfx:false".to_string(),
            "thaw".to_string(),
            "rm:Discord.exe".to_string()
        ]
    );
}

#[test]
fn arming_gfx_hook_after_observe_or_full_immediately_pushes_gate_and_vram_trim() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Observe, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        800,
        make_proc(800, 800, "RobloxStudioBeta.exe", ProcessRole::NativeApp, 500, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        801,
        make_proc(801, 801, "active.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(801);
    win.windowed_pids.insert(800);
    win.windowed_pids.insert(801);
    let audio = AudioSnapshot::default();

    // First run in Observe mode (previously poisoned entry.gfx_mode = NullifyOccluded!).
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(10_000, &win, &procs, &audio, &mut act);
    assert!(!act.hook_attached.contains(&800));
    assert_eq!(*act.vram_trims.get(&800).unwrap_or(&0), 0);

    // Switch to Full + arm GFX Hook: native 3D apps require explicit opt-in under
    // `gfx_hook_allowlist_only` (anti-cheat safe!), then immediately attach + push VRAM trim!
    engine.mode = EnforceMode::Full;
    engine.config.enable_gfx_hook = true;
    engine.step(10_250, &win, &procs, &audio, &mut act);
    assert!(!act.hook_attached.contains(&800));

    engine.config.app_rules.push(focusgate_shared::AppRule {
        exe: "RobloxStudioBeta.exe".into(),
        exempt: false,
        allow_freeze: true,
        allow_gfx_hook: true,
        freeze_delay_ms: None,
        heartbeat_pulse_ms: None,
    });
    engine.step(10_500, &win, &procs, &audio, &mut act);
    assert!(act.hook_attached.contains(&800));
    assert_eq!(
        act.gfx_modes.get(&800).copied(),
        Some(GfxGateMode::NullifyOccluded)
    );
    assert!(*act.vram_trims.get(&800).unwrap_or(&0) >= 1);
}

#[test]
fn discord_and_chrome_active_renderers_unlock_immediately_even_after_focusgate_lowers_priority() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Discord BrowserMain + its main UI renderer (initially NORMAL_PRIORITY_CLASS -> RendererActive).
    procs.by_pid.insert(
        9320,
        make_proc(9320, 9320, "Discord.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22732,
        make_proc(22732, 9320, "Discord.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    // Chrome BrowserMain + Active New Tab (initially NORMAL) + True Background Tab (initially IDLE).
    procs.by_pid.insert(
        13928,
        make_proc(13928, 13928, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        13929,
        make_proc(13929, 13928, "chrome.exe", ProcessRole::RendererActive, 150, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        13930,
        make_proc(13930, 13928, "chrome.exe", ProcessRole::RendererBackground, 90, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "other.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(13928);
    for p in [9320, 13928, 9999] {
        win.windowed_pids.insert(p);
    }
    let audio = AudioSnapshot::default();

    // Step 0: Chrome starts focused so FocusGate observes true active tab (13929) vs bg tab (13930).
    engine.step(500, &win, &procs, &audio, &mut act);

    // Step 1: Unfocused -> FocusGate throttles (setting IDLE_PRIORITY_CLASS!) & freezes renderers.
    win.foreground_pid = Some(9999);
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(25_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    assert_eq!(act.suspended.get(&13929).copied(), Some(true));
    assert_eq!(act.suspended.get(&13930).copied(), Some(true));

    // Simulate the REAL Windows kernel behavior: because FocusGate called SetPriorityClass(IDLE),
    // ProcessInspector on subsequent ticks sees IDLE_PRIORITY_CLASS and reports RendererBackground!
    for pid in [22732u32, 13929u32] {
        let p = procs.by_pid.get_mut(&pid).unwrap();
        p.priority_class = IDLE_PRIORITY_CLASS;
        p.role = ProcessRole::RendererBackground;
        p.browser_marked_background = true;
    }

    // Step 2: User clicks Discord -> Discord's renderer MUST IMMEDIATELY UNLOCK (resume)!
    win.foreground_pid = Some(9320);
    engine.step(25_100, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.suspended.get(&22732).copied(),
        Some(false),
        "Discord UI renderer stayed frozen after clicking Discord!"
    );

    // Step 3: User clicks Chrome -> active tab immediately resumes while silent background tab
    // remains IPC-frozen (no CPU cap) until the user switches to it or IPC wakes it!
    win.foreground_pid = Some(13928);
    engine.step(25_200, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.suspended.get(&13929).copied(),
        Some(false),
        "Chrome active tab stayed frozen after clicking Chrome!"
    );
    assert!(
        act.ipc_frozen.contains(&13930),
        "Chrome silent background tab should stay IPC-frozen until switched to or IPC arrives!"
    );
    assert_eq!(act.cpu_capped.get(&13930).copied().unwrap_or(false), false);

    // Switching to tab 13930 promotes it above IDLE_PRIORITY_CLASS -> wakes immediately.
    let bg = procs.by_pid.get_mut(&13930).unwrap();
    bg.priority_class = NORMAL_PRIORITY_CLASS;
    bg.role = ProcessRole::RendererActive;
    engine.step(25_300, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&13930).copied(), Some(false));
}

#[test]
fn chrome_active_youtube_tab_never_poisoned_when_browser_lowers_priority_while_unfocused() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        13928,
        make_proc(13928, 13928, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    // YouTube tab is ACTIVE while Chrome is focused.
    procs.by_pid.insert(
        22222,
        make_proc(22222, 13928, "chrome.exe", ProcessRole::RendererActive, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "other.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(13928);
    win.windowed_pids.insert(13928);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    // t=1s: Chrome is focused -> YouTube tab is known active (not background tab).
    engine.step(1_000, &win, &procs, &audio, &mut act);

    // t=2s: User unfocuses Chrome. Chrome itself immediately lowers YouTube's priority to IDLE
    // BEFORE FocusGate has even throttled it!
    win.foreground_pid = Some(9999);
    let yt = procs.by_pid.get_mut(&22222).unwrap();
    yt.priority_class = IDLE_PRIORITY_CLASS;
    yt.role = ProcessRole::RendererBackground;
    yt.browser_marked_background = true;

    engine.step(2_000, &win, &procs, &audio, &mut act);
    // t=25s: Silent YouTube tab gets frozen while Chrome is unfocused.
    engine.step(25_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22222).copied(), Some(true));

    // t=25.1s: User clicks Chrome back -> EVEN IF Chrome hasn't raised priority back yet,
    // FocusGate MUST immediately unfreeze the active YouTube tab!
    win.foreground_pid = Some(13928);
    engine.step(25_100, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.suspended.get(&22222).copied(),
        Some(false),
        "Active YouTube tab stayed frozen on refocus!"
    );
}

#[test]
fn cursor_on_the_tray_icons_wakes_hidden_apps_but_not_a_tabbed_browser() {
    let mut engine = ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // A chat app minimized: its main process runs, its interface process gets frozen.
    procs.by_pid.insert(
        9320,
        make_proc(9320, 9320, "Discord.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22732,
        make_proc(22732, 9320, "Discord.exe", ProcessRole::RendererActive, 300, NORMAL_PRIORITY_CLASS),
    );
    // A tabbed browser, hidden too.
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 400, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::RendererBackground, 300, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9320);
    win.windowed_pids.insert(100);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(25_000, &win, &procs, &audio, &mut act);
    engine.step(25_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    let browser_tab_frozen =
        |act: &RecordingActuator| act.ipc_frozen.contains(&102) || act.suspended.get(&102).copied().unwrap_or(false);
    assert!(browser_tab_frozen(&act), "the browser's background tab is frozen");

    // The cursor reaches the tray icons: the fast path wakes the chat app before any click.
    win.tray_hovered = true;
    engine.urgent_wake_for_windows(&win, 26_000, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false), "interface process is awake");
    assert!(browser_tab_frozen(&act), "the tabbed browser is left alone");
    engine.step(26_050, &win, &procs, &audio, &mut act);
    assert_eq!(act.throttled.get(&9320).copied().unwrap_or(false), false, "main process runs at full speed");

    // The cursor leaves (the click landed, the flyout closed): the app keeps a few seconds to
    // show its window and take the foreground...
    win.tray_hovered = false;
    engine.step(28_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.throttled.get(&9320).copied().unwrap_or(false), false);
    // ...and if it never came forward, it is put away again as usual.
    engine.step(31_000, &win, &procs, &audio, &mut act);
    engine.step(60_000, &win, &procs, &audio, &mut act);
    engine.step(60_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
}

#[test]
fn second_launch_of_a_running_hidden_app_wakes_it_to_handle_the_request() {
    let mut engine = ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 400, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(100);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(25_000, &win, &procs, &audio, &mut act);
    engine.step(25_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&101).copied(), Some(true));
    assert_eq!(act.throttled.get(&100).copied(), Some(true));

    // A link is clicked in another app: a second chrome.exe starts outside the running
    // browser's process tree, to hand the link over.
    procs.by_pid.insert(
        7000,
        make_proc(7000, 7000, "chrome.exe", ProcessRole::BrowserMain, 20, NORMAL_PRIORITY_CLASS),
    );
    engine.step(26_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&101).copied(), Some(false), "the running browser is woken");
    assert_eq!(act.throttled.get(&100).copied().unwrap_or(false), false);

    // The messenger exits; the running browser keeps its head start.
    procs.by_pid.remove(&7000);
    engine.step(30_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&101).copied(), Some(false));
    // Once the request is old the browser is put away again.
    engine.step(35_000, &win, &procs, &audio, &mut act);
    engine.step(70_000, &win, &procs, &audio, &mut act);
    engine.step(70_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&101).copied(), Some(true), "put away again once the request is old");

    // A child the browser starts itself is not a second launch: nothing is woken.
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "chrome.exe", ProcessRole::NetworkService, 30, NORMAL_PRIORITY_CLASS),
    );
    engine.step(71_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&101).copied(), Some(true));
}

#[test]
fn mouse_hover_immediately_wakes_unfocused_app_and_re_contains_after_leaving() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        9320,
        make_proc(9320, 9320, "Discord.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22732,
        make_proc(22732, 9320, "Discord.exe", ProcessRole::RendererActive, 900, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "other.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.hovered_pid = Some(9999);
    win.windowed_pids.insert(9320);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    // Discord is unfocused and not hovered -> freezes at t=25s.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(25_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    // The main process is held back by priority only, never by a CPU cap: it has to answer
    // tray clicks and second launches at once.
    assert_eq!(act.throttled.get(&9320).copied(), Some(true));
    assert_eq!(act.cpu_capped.get(&9320).copied().unwrap_or(false), false);

    // Mouse hovers over Discord (without clicking/focusing!) -> wakes IMMEDIATELY!
    win.hovered_pid = Some(9320);
    engine.step(25_050, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.cpu_capped.get(&9320).copied().unwrap_or(false), false);

    // Mouse leaves Discord -> restarts idle timer and freezes cleanly again after freeze_delay_ms (20s).
    win.hovered_pid = Some(9999);
    engine.step(26_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    engine.step(47_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
}

#[test]
fn chrome_youtube_unmuted_stream_with_zero_peak_stays_playing_and_silent_studio_is_trimmed_but_not_capped() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        13928,
        make_proc(13928, 13928, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        31156,
        make_proc(31156, 13928, "chrome.exe", ProcessRole::AudioService, 12, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22188,
        make_proc(22188, 13928, "chrome.exe", ProcessRole::GpuProcess, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        18416,
        make_proc(18416, 13928, "chrome.exe", ProcessRole::RendererActive, 450, NORMAL_PRIORITY_CLASS),
    );
    // Silent Roblox Studio (FMOD keeps an active stream outputting 0.0 peak).
    procs.by_pid.insert(
        5555,
        make_proc(5555, 5555, "RobloxStudioBeta.exe", ProcessRole::NativeApp, 800, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "t3code.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    for p in [13928, 5555, 9999] {
        win.windowed_pids.insert(p);
    }

    // Both Chrome AudioService and Roblox Studio have active unmuted streams with peak == 0.0
    // (simulating SteelSeries Sonar zeroing peak for Chrome + FMOD silence for Studio).
    let mut audio = AudioSnapshot::default();
    for pid in [31156u32, 5555u32] {
        audio.by_pid.insert(
            pid,
            AudioActivity {
                render_peak: 0.0,
                is_rendering_audio: false,
                has_active_unmuted_stream: true,
                is_capturing_audio: false,
            },
        );
    }

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(30_000, &win, &procs, &audio, &mut act);
    engine.step(30_250, &win, &procs, &audio, &mut act);
    engine.step(30_500, &win, &procs, &audio, &mut act);

    // Chrome YouTube MUST stay unfrozen & un-CPU-capped so video/audio keep playing cleanly!
    assert_eq!(act.suspended.get(&18416).copied().unwrap_or(false), false);
    assert_eq!(act.cpu_capped.get(&22188).copied().unwrap_or(false), false);
    // Silent Roblox Studio (peak == 0.0) is still trimmed, but its stream is running, so it is
    // not CPU-capped or deprioritised: either stalls it for seconds (see
    // `app_with_a_running_but_silent_audio_stream_is_never_capped_or_deprioritised`).
    assert!(*act.trims.get(&5555).unwrap_or(&0) >= 1);
    assert_eq!(act.cpu_capped.get(&5555).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&5555).copied().unwrap_or(false), false);
}

#[test]
fn focused_youtube_tab_stuck_at_idle_priority_is_never_cpu_capped_or_throttled_when_busy() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        13928,
        make_proc(13928, 13928, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    // Simulate YouTube tab whose OS PriorityClass is stuck at IDLE while actively playing video!
    procs.by_pid.insert(
        18416,
        make_proc(18416, 13928, "chrome.exe", ProcessRole::RendererBackground, 650, IDLE_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(13928);
    win.windowed_pids.insert(13928);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    // YouTube tab uses 60ms/s of CPU playing video/UI interaction while Chrome is focused.
    procs.by_pid.get_mut(&18416).unwrap().cpu_time_100ns += 6_000_000; // 600ms over 10s = 60ms/s
    let summary = engine.step(11_000, &win, &procs, &audio, &mut act);

    let yt = summary.processes.iter().find(|p| p.pid == 18416).unwrap();
    assert_eq!(yt.role, ProcessRole::RendererActive);
    assert_eq!(yt.state, ContainmentState::Active);
    assert_eq!(act.cpu_capped.get(&18416).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&18416).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&18416).copied().unwrap_or(false), false);
}

#[test]
fn compilers_agents_and_high_io_jobs_are_never_throttled_or_capped() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Arbitrary unknown IDE with a non-windowed unknown compiler child process!
    procs.by_pid.insert(
        2001,
        make_proc(2001, 2001, "brand-new-ide.exe", ProcessRole::NativeApp, 400, NORMAL_PRIORITY_CLASS),
    );
    let mut compiler = make_proc(
        2002,
        2002,
        "brand-new-compiler-2030.exe",
        ProcessRole::NativeApp,
        250,
        NORMAL_PRIORITY_CLASS,
    );
    compiler.parent_pid = 2001;
    procs.by_pid.insert(2002, compiler);

    // Unfocused multi-tab browser (unknown name "floorp.exe") with an active non-GUI child
    // (e.g. extension host): child stays untouched, AND never pins the browser as BUSY!
    procs.by_pid.insert(
        4001,
        make_proc(4001, 4001, "floorp.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        4002,
        make_proc(4002, 4001, "floorp.exe", ProcessRole::RendererActive, 180, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        4003,
        make_proc(4003, 4001, "floorp.exe", ProcessRole::RendererBackground, 150, IDLE_PRIORITY_CLASS),
    );
    let mut ext_host = make_proc(
        4004,
        4004,
        "native-messaging-host.exe",
        ProcessRole::NativeApp,
        40,
        NORMAL_PRIORITY_CLASS,
    );
    ext_host.parent_pid = 4001;
    procs.by_pid.insert(4004, ext_host);

    // Unfocused native app performing a 10 MB/s download/export via I/O counters.
    procs.by_pid.insert(
        3001,
        make_proc(3001, 3001, "steam.exe", ProcessRole::NativeApp, 350, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    for p in [2001, 3001, 4001, 9999] {
        win.windowed_pids.insert(p);
    }
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Simulate compiler burning 200ms CPU over 1s (200 ms/s >= 15 ms/s) and Steam writing 10 MB/s.
    procs.by_pid.get_mut(&2002).unwrap().cpu_time_100ns += 200 * 10_000;
    procs.by_pid.get_mut(&4004).unwrap().cpu_time_100ns += 200 * 10_000;
    procs.by_pid.get_mut(&3001).unwrap().io_write_bytes += 10 * 1024 * 1024;
    let s1 = engine.step(2_000, &win, &procs, &audio, &mut act);
    procs.by_pid.get_mut(&2002).unwrap().cpu_time_100ns += 2_000 * 10_000;
    procs.by_pid.get_mut(&3001).unwrap().io_write_bytes += 100 * 1024 * 1024;
    let s2 = engine.step(12_000, &win, &procs, &audio, &mut act);

    // Non-windowed CLI tools (2002, 4004) are never managed directly.
    assert!(s2.processes.iter().all(|p| p.pid != 2002 && p.pid != 4004));
    // IDE with active compiler child (2001) and high-I/O app (3001) stay Active & uncapped!
    assert_eq!(act.cpu_capped.get(&2001).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&2001).copied().unwrap_or(false), false);
    assert_eq!(act.cpu_capped.get(&3001).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&3001).copied().unwrap_or(false), false);
    assert!(s1.processes.iter().find(|p| p.pid == 2001).unwrap().is_work_active);
    assert!(s1.processes.iter().find(|p| p.pid == 3001).unwrap().is_work_active);
    assert!(s2.processes.iter().find(|p| p.pid == 2001).unwrap().is_work_active);
    // Multi-tab browser (4001) is NOT pinned BUSY by its extension child!
    assert!(!s2.processes.iter().find(|p| p.pid == 4001).unwrap().is_work_active);

    // Once compiler & download both go idle (> holdoff + throttle_delay), normal containment resumes!
    engine.step(20_000, &win, &procs, &audio, &mut act);
    engine.step(30_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.cpu_capped.get(&2001).copied(), Some(true));
    assert_eq!(act.cpu_capped.get(&3001).copied(), Some(true));
}

#[test]
fn hidden_tray_app_like_sharex_gets_ram_trimmed_without_cpu_cap_or_suspend() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        17368,
        make_proc(17368, 17368, "ShareX.exe", ProcessRole::NativeApp, 850, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9999);
    // ShareX has no visible window; only a hidden tray window!
    win.tray_windowed_pids.insert(17368);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let summary = engine.step(20_000, &win, &procs, &audio, &mut act);

    let sx = summary.processes.iter().find(|p| p.pid == 17368).expect("ShareX must be managed");
    assert_eq!(sx.state, ContainmentState::Trimmed);
    assert!(*act.trims.get(&17368).unwrap_or(&0) >= 1);
    // Never CPU-cap or suspend ShareX so PrintScreen hotkey stays instant!
    assert_eq!(act.cpu_capped.get(&17368).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&17368).copied().unwrap_or(false), false);
}

#[test]
fn discord_cryogenic_heartbeat_pulse_uses_hard_ws_cap_visual_parking_and_adaptive_exit() {
    // Even with EMPTY default app_rules and an arbitrary unknown app name, live remote TCP
    // socket detection automatically arms the 28s precision keep-alive heartbeat!
    let mut cfg = PolicyConfig::default();
    assert!(cfg.app_rules.is_empty());
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        9320,
        make_proc(9320, 9320, "MyCustomChat.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22732,
        make_proc(22732, 9320, "MyCustomChat.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(9320);
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9320);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    // t=1s -> t=22s (past default 20s freeze_delay_ms): renderer trims & freezes cleanly.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(22_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied().flatten(), None);
    assert_eq!(
        act.visual_park_mode.get(&22732).copied().unwrap_or(VisualParkMode::None),
        VisualParkMode::None
    );
    let trims_initial = *act.trims.get(&22732).unwrap_or(&0);
    assert!(trims_initial >= 1);

    // t=32s (10s frozen < 12s wake-up interval): STILL frozen!
    engine.step(32_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));

    // t=34.5s (12.5s frozen >= 12s wake-up interval): starts the keep-alive wake-up with
    // hard 24 MB kernel working-set cap + visual/media threads parked!
    engine.step(34_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(Some(24 * 1024 * 1024)));
    assert_eq!(
        act.visual_park_mode.get(&22732).copied(),
        Some(VisualParkMode::HeartbeatPulse)
    );

    // t=34.65s and t=35.3s (< 1 s min wake-up): still awake, so a keep-alive sent now gets its
    // reply processed in this same wake-up.
    engine.step(34_650, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(Some(24 * 1024 * 1024)));
    engine.step(35_300, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));

    // t=35.6s (1.1 s >= 1 s min wake-up, CPU quiet < 20ms/s): adaptive early exit!
    // Immediately re-trims, re-suspends, clears hard WS cap, and unparks visual threads!
    engine.step(35_600, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(None));
    assert_eq!(
        act.visual_park_mode.get(&22732).copied(),
        Some(VisualParkMode::None)
    );
    assert!(*act.trims.get(&22732).unwrap_or(&0) > trims_initial);

    // The next wake-up is due 12 s after the previous one STARTED (t=46.5s), not 12 s after it
    // ended: still frozen just before...
    engine.step(46_400, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    // ...and awake at t=46.5s. Focusing MID-PULSE immediately lifts WS cap & unparks threads!
    engine.step(46_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(Some(24 * 1024 * 1024)));
    assert_eq!(
        act.visual_park_mode.get(&22732).copied(),
        Some(VisualParkMode::HeartbeatPulse)
    );

    win.foreground_pid = Some(9320);
    engine.step(46_600, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(None));
    assert_eq!(
        act.visual_park_mode.get(&22732).copied(),
        Some(VisualParkMode::None)
    );
}

#[test]
fn browser_mojo_ipc_writes_never_trigger_busy_but_real_downloads_do() {
    let cfg = with_classic_timings(PolicyConfig::default());
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Arbitrary unknown browser name ("thorium.exe") with multiple tabs -> structurally detected!
    procs.by_pid.insert(
        13928,
        make_proc(13928, 13928, "thorium.exe", ProcessRole::BrowserMain, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        10372,
        make_proc(10372, 13928, "thorium.exe", ProcessRole::NetworkService, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22188,
        make_proc(22188, 13928, "thorium.exe", ProcessRole::GpuProcess, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        18416,
        make_proc(18416, 13928, "thorium.exe", ProcessRole::RendererActive, 500, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        18417,
        make_proc(18417, 13928, "thorium.exe", ProcessRole::RendererBackground, 200, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(13928);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);

    // Normal multi-tab Opera/Chrome browsing: heavy Mojo IPC / HTTP cache writes across
    // BrowserMain, NetworkService, GpuProcess, and Renderers must NEVER pin Opera on BUSY!
    procs.by_pid.get_mut(&13928).unwrap().io_write_bytes += 50 * 1024 * 1024;
    procs.by_pid.get_mut(&10372).unwrap().io_write_bytes += 50 * 1024 * 1024;
    procs.by_pid.get_mut(&22188).unwrap().io_read_bytes += 50 * 1024 * 1024;
    procs.by_pid.get_mut(&18416).unwrap().io_write_bytes += 40 * 1024 * 1024;
    let s1 = engine.step(11_000, &win, &procs, &audio, &mut act);
    assert!(
        !s1.processes.iter().find(|p| p.pid == 13928).unwrap().is_work_active,
        "Mojo IPC & cache traffic across Opera/Chrome must never trigger BUSY"
    );
    assert_eq!(act.cpu_capped.get(&22188).copied(), Some(true));

    // When a real `.opdownload`/`.crdownload`/`.part` file is actively being written -> MUST protect!
    procs.active_browser_download = true;
    let s2 = engine.step(13_000, &win, &procs, &audio, &mut act);
    assert!(s2.processes.iter().find(|p| p.pid == 13928).unwrap().is_work_active);
    assert_eq!(act.cpu_capped.get(&22188).copied(), Some(false));

    // Once the download finishes, normal containment resumes cleanly.
    procs.active_browser_download = false;
    engine.step(15_000, &win, &procs, &audio, &mut act);
    let s3 = engine.step(26_000, &win, &procs, &audio, &mut act);
    assert!(!s3.processes.iter().find(|p| p.pid == 13928).unwrap().is_work_active);
    assert_eq!(act.cpu_capped.get(&22188).copied(), Some(true));
}

#[test]
fn visual_thread_classifier_respects_continuous_audio_safe_and_heartbeat_modes() {
    // SafeVisual: pure visual/preview/overlay/telemetry threads safe even during active audio/voice.
    for name in [
        "ThreadPoolPresentationWorker",
        "VideoFrameCompositor",
        "WindowPreviews",
        "VideoDevicePoll",
        "OverlayThreadedEventLoop",
        "DwmRenderTimerLoop",
        "PerfettoTrace",
        "MemoryInfra",
        "LoaderLockSampler",
    ] {
        assert!(is_parkable_visual_thread_name(name, VisualParkMode::SafeVisual), "{name}");
        assert!(is_parkable_visual_thread_name(name, VisualParkMode::SafeVisualIdle), "{name}");
        assert!(is_parkable_visual_thread_name(name, VisualParkMode::HeartbeatPulse), "{name}");
        assert!(!is_parkable_visual_thread_name(name, VisualParkMode::None), "{name}");
    }

    // SafeVisualIdle adds tile workers only when silent (never GpuVSyncThread / D3D Background Thread!).
    assert!(!is_parkable_visual_thread_name("CompositorTileWorker1", VisualParkMode::SafeVisual));
    assert!(is_parkable_visual_thread_name("CompositorTileWorker1", VisualParkMode::SafeVisualIdle));
    assert!(is_parkable_visual_thread_name("CompositorTileWorker1", VisualParkMode::HeartbeatPulse));
    assert!(!is_parkable_visual_thread_name("GpuVSyncThread", VisualParkMode::SafeVisual));
    assert!(!is_parkable_visual_thread_name("GpuVSyncThread", VisualParkMode::SafeVisualIdle));
    assert!(!is_parkable_visual_thread_name("D3D Background Thread 0", VisualParkMode::SafeVisualIdle));

    // HeartbeatPulse adds Compositor / Media / Font / VizCompositorThread only for 250ms pulses.
    for name in ["Compositor", "VizCompositorThread", "Media", "Font thread"] {
        assert!(!is_parkable_visual_thread_name(name, VisualParkMode::SafeVisual), "{name}");
        assert!(!is_parkable_visual_thread_name(name, VisualParkMode::SafeVisualIdle), "{name}");
        assert!(is_parkable_visual_thread_name(name, VisualParkMode::HeartbeatPulse), "{name}");
    }

    // Must NEVER park main/IO/watchdog/voice/audio/generic workers in ANY mode.
    for name in [
        "CrRendererMain",
        "CrBrowserMain",
        "CrGpuMain",
        "GpuWatchdog",
        "Chrome_IOThread",
        "Chrome_ChildIOThread",
        "Voice",
        "Audio Driver Thread",
        "BrokerEvent",
        "ThreadPoolForegroundWorker",
        "libuv-worker",
        "",
    ] {
        assert!(!is_parkable_visual_thread_name(name, VisualParkMode::SafeVisual), "{name}");
        assert!(!is_parkable_visual_thread_name(name, VisualParkMode::SafeVisualIdle), "{name}");
        assert!(!is_parkable_visual_thread_name(name, VisualParkMode::HeartbeatPulse), "{name}");
    }
}

#[test]
fn silent_helper_does_not_postpone_freezing_a_music_players_hidden_interface_forever() {
    let mut engine = ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    act.mem_hook_stays_silent = true;

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        4700,
        make_proc(4700, 4700, "Spotify.exe", ProcessRole::BrowserMain, 450, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        19252,
        make_proc(19252, 4700, "Spotify.exe", ProcessRole::RendererActive, 620, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(4700);
    win.windowed_pids.insert(9999);
    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        4700,
        AudioActivity {
            render_peak: 0.35,
            has_active_unmuted_stream: true,
            ..Default::default()
        },
    );

    // Two minutes of music with the window hidden, one tick every half second.
    let mut frozen_at = None;
    for i in 0..240u64 {
        let now = 1_000 + i * 500;
        engine.step(now, &win, &procs, &audio, &mut act);
        if frozen_at.is_none() && act.suspended.get(&19252).copied().unwrap_or(false) {
            frozen_at = Some(now);
        }
    }
    assert!(
        frozen_at.is_some(),
        "the hidden interface process must be frozen even though the helper never reports in"
    );
    // The music engine itself is never suspended.
    assert_eq!(act.suspended.get(&4700).copied().unwrap_or(false), false);
}

#[test]
fn spotify_playing_music_trims_main_and_slims_ui_renderer_and_caps_gpu_without_throttling_audio() {
    let mut cfg = with_classic_timings(PolicyConfig::default());
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Spotify BrowserMain (4700) owns the native WASAPI audio engine directly!
    procs.by_pid.insert(
        4700,
        make_proc(4700, 4700, "Spotify.exe", ProcessRole::BrowserMain, 450, NORMAL_PRIORITY_CLASS),
    );
    // Spotify UI renderer (19252) only draws the hidden React interface (no audio session).
    procs.by_pid.insert(
        19252,
        make_proc(19252, 4700, "Spotify.exe", ProcessRole::RendererActive, 620, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        25188,
        make_proc(25188, 4700, "Spotify.exe", ProcessRole::GpuProcess, 230, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        924,
        make_proc(924, 4700, "Spotify.exe", ProcessRole::NetworkService, 40, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(4700);
    win.windowed_pids.insert(9999);

    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        4700,
        AudioActivity {
            render_peak: 0.35,
            has_active_unmuted_stream: true,
            ..Default::default()
        },
    );

    // Step past trim_delay_ms (8s) across a couple ticks so trim_budget (2/tick) trims all 4 procs.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(12_000, &win, &procs, &audio, &mut act);
    engine.step(12_500, &win, &procs, &audio, &mut act);
    let s = engine.step(13_000, &win, &procs, &audio, &mut act);

    // BrowserMain (music engine) stays AudioOnly: unthrottled, uncapped, unsuspended, no hard WS cap — AND cold UI pages trimmed!
    let main = s.processes.iter().find(|p| p.pid == 4700).unwrap();
    assert_eq!(main.state, ContainmentState::AudioOnly);
    assert_eq!(act.throttled.get(&4700).copied().unwrap_or(false), false);
    assert_eq!(act.cpu_capped.get(&4700).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&4700).copied().unwrap_or(false), false);
    assert_eq!(act.ws_cap_bytes.get(&4700).copied().flatten(), None);
    let main_trims_1 = *act.trims.get(&4700).unwrap_or(&0);
    assert!(main_trims_1 >= 1);

    // Hidden UI renderer (19252) & GPU (25188) are trimmed + CPU-capped + 24 MB hard WS capped (never suspended!).
    let ui_proc = s.processes.iter().find(|p| p.pid == 19252).unwrap();
    assert_eq!(ui_proc.state, ContainmentState::Trimmed);
    assert_eq!(act.cpu_capped.get(&19252).copied(), Some(true));
    assert_eq!(act.ws_cap_bytes.get(&19252).copied(), Some(Some(24 * 1024 * 1024)));
    assert_eq!(act.suspended.get(&19252).copied().unwrap_or(false), false);

    let gpu_proc = s.processes.iter().find(|p| p.pid == 25188).unwrap();
    assert_eq!(gpu_proc.state, ContainmentState::Trimmed);
    assert_eq!(act.cpu_capped.get(&25188).copied(), Some(true));
    assert_eq!(act.ws_cap_bytes.get(&25188).copied(), Some(Some(24 * 1024 * 1024)));
    assert_eq!(act.suspended.get(&25188).copied().unwrap_or(false), false);

    // 21s later, Spotify main grows by 30 MB -> gentle 20s AudioOnly re-trim keeps it slim (~50 MB) without stutter!
    procs.by_pid.get_mut(&4700).unwrap().working_set_bytes = 20 * 1024 * 1024;
    engine.step(20_000, &win, &procs, &audio, &mut act);
    procs.by_pid.get_mut(&4700).unwrap().working_set_bytes = 55 * 1024 * 1024;
    engine.step(34_000, &win, &procs, &audio, &mut act);
    assert!(*act.trims.get(&4700).unwrap_or(&0) > main_trims_1);
}

#[test]
fn focusing_empty_chrome_new_tab_keeps_background_tabs_trimmed_and_ws_capped_without_ram_spike() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        13928,
        make_proc(13928, 13928, "chrome.exe", ProcessRole::BrowserMain, 250, NORMAL_PRIORITY_CLASS),
    );
    // Active empty New Tab (NORMAL priority)
    procs.by_pid.insert(
        1001,
        make_proc(1001, 13928, "chrome.exe", ProcessRole::RendererActive, 40, NORMAL_PRIORITY_CLASS),
    );
    // Two heavy hidden background tabs (IDLE priority, 600 MB each)
    procs.by_pid.insert(
        1002,
        make_proc(1002, 13928, "chrome.exe", ProcessRole::RendererBackground, 600, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        1003,
        make_proc(1003, 13928, "chrome.exe", ProcessRole::RendererBackground, 600, IDLE_PRIORITY_CLASS),
    );
    // Chrome extension (420 MB, NORMAL priority, idle CPU): must NEVER be hard-suspended or WS-capped!
    procs.by_pid.insert(
        1004,
        make_proc(1004, 13928, "chrome.exe", ProcessRole::Extension, 420, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "other.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(13928);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    // Chrome started unfocused -> background tabs raw-freeze, idle extension freezes via IPC-wake.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(22_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&1002).copied(), Some(true));
    assert_eq!(act.suspended.get(&1003).copied(), Some(true));
    assert!(act.ipc_frozen.contains(&1004));
    assert!(!act.raw_suspended_calls.contains(&1004));

    // User clicks Chrome (on the empty New Tab 1001).
    win.foreground_pid = Some(13928);
    let s = engine.step(22_500, &win, &procs, &audio, &mut act);

    // Empty New Tab (1001) is immediately Active; idle Extension (1004) stays IPC-frozen with NO
    // WS cap; tabs 1002 & 1003 (which were raw-frozen while Chrome started occluded) thaw safely
    // first so no tab is ever left suspended without IPC wake while focused.
    assert_eq!(s.processes.iter().find(|p| p.pid == 1001).unwrap().state, ContainmentState::Active);
    assert_eq!(s.processes.iter().find(|p| p.pid == 1004).unwrap().state, ContainmentState::Frozen);
    assert!(act.ipc_frozen.contains(&1004));
    assert_eq!(act.ws_cap_bytes.get(&1001).copied().flatten(), None);
    assert_eq!(act.ws_cap_bytes.get(&1004).copied().flatten(), None);
    assert_eq!(act.suspended.get(&1002).copied(), Some(false));
    assert_eq!(act.suspended.get(&1003).copied(), Some(false));

    // After the post-thaw settle window, confirmed background tabs 1002 & 1003 freeze WITH
    // IPC-wake + cryo (and NO WS cap!).
    engine.step(23_000, &win, &procs, &audio, &mut act);
    let s_settled = engine.step(26_000, &win, &procs, &audio, &mut act);
    for bg_pid in [1002u32, 1003u32] {
        assert!(act.ipc_frozen.contains(&bg_pid));
        assert_eq!(
            s_settled.processes.iter().find(|p| p.pid == bg_pid).unwrap().state,
            ContainmentState::Frozen
        );
        assert_eq!(act.ws_cap_bytes.get(&bg_pid).copied().flatten(), None);
    }

    // User clicks background tab 1002 -> Chrome promotes it to NORMAL_PRIORITY_CLASS -> instant wake!
    let t2 = procs.by_pid.get_mut(&1002).unwrap();
    t2.priority_class = NORMAL_PRIORITY_CLASS;
    t2.role = ProcessRole::RendererActive;
    let s2 = engine.step(26_500, &win, &procs, &audio, &mut act);
    assert_eq!(s2.processes.iter().find(|p| p.pid == 1002).unwrap().state, ContainmentState::Active);
    assert_eq!(act.ws_cap_bytes.get(&1002).copied().flatten(), None);
}

#[test]
fn baseline_ram_is_preserved_across_refocus_thaw_all_and_mode_switches() {
    let mut cfg = with_classic_timings(PolicyConfig::default());
    cfg.ram_trim_pressure_pct = 0;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Chrome starts at 3,000 MB working set and 3,000 MB private commit.
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 2000, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        900,
        make_proc(900, 900, "other.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(900);
    win.windowed_pids.insert(100);
    win.windowed_pids.insert(900);
    let audio = AudioSnapshot::default();

    // t=1s: Chrome is unfocused, baseline captured at 3,000 MB.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    // t=15s: Chrome is trimmed & frozen; working set drops to 500 MB while commit stays 3,000 MB.
    engine.step(16_000, &win, &procs, &audio, &mut act);
    procs.by_pid.get_mut(&100).unwrap().working_set_bytes = 200 * 1024 * 1024;
    procs.by_pid.get_mut(&101).unwrap().working_set_bytes = 300 * 1024 * 1024;

    let trimmed_summary = engine.step(16_500, &win, &procs, &audio, &mut act);
    let chrome_base_mb = trimmed_summary
        .processes
        .iter()
        .filter(|p| p.exe_name == "chrome.exe")
        .map(|p| p.baseline_ws_bytes)
        .sum::<u64>()
        / (1024 * 1024);
    assert_eq!(chrome_base_mb, 3000);

    // User clicks Chrome (refocus) and presses Thaw All / switches to Observe -> Chrome lazily faults
    // only 1,000 MB back into physical RAM (commit is still 3,000 MB).
    engine.restore_all_tracked(17_000, &mut act);
    win.foreground_pid = Some(100);
    procs.by_pid.get_mut(&100).unwrap().working_set_bytes = 400 * 1024 * 1024;
    procs.by_pid.get_mut(&101).unwrap().working_set_bytes = 600 * 1024 * 1024;

    // Two ticks while focused & Active — baseline MUST NOT collapse to 1,000 MB!
    engine.step(17_250, &win, &procs, &audio, &mut act);
    let refocused = engine.step(17_500, &win, &procs, &audio, &mut act);
    let chrome_base_after_refocus = refocused
        .processes
        .iter()
        .filter(|p| p.exe_name == "chrome.exe")
        .map(|p| p.baseline_ws_bytes)
        .sum::<u64>()
        / (1024 * 1024);
    assert_eq!(chrome_base_after_refocus, 3000);

    // User unfocuses Chrome again -> trims back to 500 MB -> must still report 3,000 MB baseline
    // and 2,500 MB saved (not 1,000 MB baseline)!
    win.foreground_pid = Some(900);
    engine.step(18_000, &win, &procs, &audio, &mut act);
    procs.by_pid.get_mut(&100).unwrap().working_set_bytes = 200 * 1024 * 1024;
    procs.by_pid.get_mut(&101).unwrap().working_set_bytes = 300 * 1024 * 1024;
    let retrimmed = engine.step(35_000, &win, &procs, &audio, &mut act);
    let chrome_base_final = retrimmed
        .processes
        .iter()
        .filter(|p| p.exe_name == "chrome.exe")
        .map(|p| p.baseline_ws_bytes)
        .sum::<u64>()
        / (1024 * 1024);
    assert_eq!(chrome_base_final, 3000);

    // If Chrome genuinely closes tabs so its private commit drops from 2,000 MB -> 800 MB,
    // baseline adjusts cleanly downward to match real freed memory.
    let r = procs.by_pid.get_mut(&101).unwrap();
    r.pagefile_bytes = 800 * 1024 * 1024;
    r.working_set_bytes = 300 * 1024 * 1024;
    let after_gc = engine.step(36_000, &win, &procs, &audio, &mut act);
    let r_status = after_gc.processes.iter().find(|p| p.pid == 101).unwrap();
    assert_eq!(r_status.baseline_ws_bytes / (1024 * 1024), 800);
}

#[test]
fn gpu_process_is_never_hard_suspended_while_visible_and_disabling_gfx_hook_unloads_immediately() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        500,
        make_proc(500, 500, "Discord.exe", ProcessRole::BrowserMain, 150, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        501,
        make_proc(501, 500, "Discord.exe", ProcessRole::GpuProcess, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        502,
        make_proc(502, 500, "Discord.exe", ProcessRole::RendererActive, 900, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        900,
        make_proc(900, 900, "other.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(900);
    win.windowed_pids.insert(500);
    win.windowed_pids.insert(900);
    // Unfocused but still visible on screen (e.g. second monitor): GPU must NOT freeze.
    win.visible_pids.insert(500);
    win.visible_pids.insert(900);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(31_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&502).copied().unwrap_or(false), true);
    assert_eq!(act.suspended.get(&501).copied().unwrap_or(false), false);
    assert!(act.hook_attached.contains(&501));

    // User toggles GFX Hook OFF -> hook immediately unloads and reverts to Passthrough!
    engine.config.enable_gfx_hook = false;
    engine.step(31_250, &win, &procs, &audio, &mut act);
    assert!(!act.hook_attached.contains(&501));
    assert_eq!(
        act.gfx_modes.get(&501).copied(),
        Some(GfxGateMode::Passthrough)
    );

    // Once the window leaves the screen and the 8s memory-pressure GC window settles, the quiet
    // GPU process freezes and cryo-compresses.
    win.visible_pids.remove(&500);
    engine.step(32_000, &win, &procs, &audio, &mut act);
    engine.step(41_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&501).copied(), Some(true));
    assert_eq!(
        act.cryo_scopes.get(&501).copied(),
        Some(CryoScope::GcPoolsAndHeaps)
    );
}

#[test]
fn structural_detection_works_on_unknown_apps_os_paths_and_session0() {
    use focusgate_core::process::derive_structural_app_roots;
    use focusgate_shared::is_protected_system_process;

    // Default config ships with zero hardcoded per-app exe rules.
    assert!(PolicyConfig::default().app_rules.is_empty());

    // Structural OS / Session 0 / anti-cheat protection requires no hardcoded Windows exe list.
    assert!(is_protected_system_process(
        "AnyFutureWindowsShell.exe",
        r"C:\Windows\SystemApps\ShellExperience\AnyFutureWindowsShell.exe",
        Some(1)
    ));
    assert!(is_protected_system_process(
        "AnyService.exe",
        r"C:\Program Files\Vendor\AnyService.exe",
        Some(0)
    ));
    assert!(is_protected_system_process(
        "explorer.exe",
        r"C:\Windows\explorer.exe",
        Some(1)
    ));
    assert!(is_protected_system_process(
        "EasyAntiCheat_EOS.exe",
        r"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe",
        Some(1)
    ));
    assert!(!is_protected_system_process(
        "BrandNewApp.exe",
        r"C:\Users\Alice\AppData\Local\BrandNewApp\BrandNewApp.exe",
        Some(1)
    ));

    // Structural multi-process & multi-tab browser detection on completely unknown exe names.
    let mut by_pid = std::collections::HashMap::new();
    by_pid.insert(
        10,
        make_proc(10, 10, "Ladybird.exe", ProcessRole::BrowserMain, 100, NORMAL_PRIORITY_CLASS),
    );
    by_pid.insert(
        11,
        make_proc(11, 10, "Ladybird.exe", ProcessRole::RendererActive, 200, NORMAL_PRIORITY_CLASS),
    );
    by_pid.insert(
        12,
        make_proc(12, 10, "Ladybird.exe", ProcessRole::RendererBackground, 180, IDLE_PRIORITY_CLASS),
    );
    by_pid.insert(
        20,
        make_proc(20, 20, "Vesktop.exe", ProcessRole::BrowserMain, 90, NORMAL_PRIORITY_CLASS),
    );
    by_pid.insert(
        21,
        make_proc(21, 20, "Vesktop.exe", ProcessRole::RendererActive, 400, NORMAL_PRIORITY_CLASS),
    );
    by_pid.insert(
        30,
        make_proc(30, 30, "NotepadClone.exe", ProcessRole::NativeApp, 40, NORMAL_PRIORITY_CLASS),
    );

    let (multiproc, browsers) = derive_structural_app_roots(&by_pid);
    assert!(multiproc.contains(&10));
    assert!(browsers.contains(&10));
    assert!(multiproc.contains(&20));
    assert!(!browsers.contains(&20));
    assert!(!multiproc.contains(&30));
    assert!(!browsers.contains(&30));
}

#[test]
fn zero_disk_paging_default_never_trims_or_ws_caps_until_pressure_threshold() {
    let cfg = PolicyConfig::default();
    assert_eq!(cfg.ram_trim_pressure_pct, 100);
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.system_ram_load_pct = 92;
    procs.by_pid.insert(
        500,
        make_proc(500, 500, "ElectronApp.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        501,
        make_proc(501, 500, "ElectronApp.exe", ProcessRole::GpuProcess, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        502,
        make_proc(502, 500, "ElectronApp.exe", ProcessRole::RendererActive, 800, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(500);
    procs.by_pid.insert(
        900,
        make_proc(900, 900, "game.exe", ProcessRole::NativeApp, 4000, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(900);
    win.windowed_pids.insert(500);
    win.windowed_pids.insert(900);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(25_000, &win, &procs, &audio, &mut act);
    engine.step(53_500, &win, &procs, &audio, &mut act);
    engine.step(54_700, &win, &procs, &audio, &mut act);

    assert_eq!(act.trims.values().sum::<usize>(), 0);
    assert!(act.ws_cap_bytes.values().all(|v| v.is_none()));
    assert!(
        act.clean_evicts.values().sum::<usize>() >= 3,
        "zero-pagefile clean image eviction should run on unfocused processes even at 100% Real-RAM-Only"
    );
    assert_eq!(act.clean_evicts.get(&900).copied().unwrap_or(0), 0);
    assert_eq!(act.suspended.get(&502).copied(), Some(true));
    assert_eq!(act.suspended.get(&501).copied(), Some(true));
    assert_eq!(
        act.cryo_scopes.get(&501).copied(),
        Some(CryoScope::GcPoolsAndHeaps)
    );
    assert_eq!(act.cpu_capped.get(&500).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&500).copied(), Some(true));
    assert_eq!(
        act.gfx_modes.get(&501).copied(),
        Some(GfxGateMode::NullifyOccluded)
    );

    // Pressure-gated mode (85%): 0 trims at 60%, trims cleanly at 88%.
    engine.config.ram_trim_pressure_pct = 85;
    procs.system_ram_load_pct = 60;
    engine.step(55_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.trims.values().sum::<usize>(), 0);

    procs.system_ram_load_pct = 88;
    engine.step(56_000, &win, &procs, &audio, &mut act);
    assert!(*act.trims.get(&500).unwrap_or(&0) >= 1);
}

#[test]
fn chrome_extensions_never_throttled_ws_capped_or_suspended_to_prevent_browser_freezes() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::RendererBackground, 200, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "chrome.exe", ProcessRole::Extension, 150, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        999,
        make_proc(999, 999, "other.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.windowed_pids.insert(999);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s1 = engine.step(31_000, &win, &procs, &audio, &mut act);
    // While Chrome is focused, idle extension (103) and background tab (102) freeze ONLY via
    // IPC-wake + GcPoolsAndHeaps (never raw-suspended, never WS-capped, never CPU-capped, and
    // extension is never EcoQoS-throttled so IPC wakes run at full priority).
    assert_eq!(
        s1.processes.iter().find(|p| p.pid == 103).unwrap().state,
        ContainmentState::Frozen
    );
    assert!(act.ipc_frozen.contains(&103));
    assert!(!act.raw_suspended_calls.contains(&103));
    assert_eq!(act.cryo_scopes.get(&103).copied(), Some(CryoScope::GcPoolsAndHeaps));
    assert_eq!(act.throttled.get(&103).copied().unwrap_or(false), false);
    assert_eq!(act.ws_cap_bytes.get(&103).copied().flatten(), None);
    assert_eq!(act.cpu_capped.get(&103).copied().unwrap_or(false), false);
    assert_eq!(
        s1.processes.iter().find(|p| p.pid == 102).unwrap().state,
        ContainmentState::Frozen
    );
    assert!(act.ipc_frozen.contains(&102));
    assert!(!act.raw_suspended_calls.contains(&102));
    assert_eq!(act.ws_cap_bytes.get(&102).copied().flatten(), None);
    assert_eq!(act.cpu_capped.get(&102).copied().unwrap_or(false), false);

    // Even when Chrome is unfocused for 30s, Extension never falls back to raw suspend.
    win.foreground_pid = Some(999);
    engine.step(32_000, &win, &procs, &audio, &mut act);
    let s2 = engine.step(65_000, &win, &procs, &audio, &mut act);
    assert!(!act.raw_suspended_calls.contains(&103));
    assert_eq!(
        s2.processes.iter().find(|p| p.pid == 103).unwrap().state,
        ContainmentState::Frozen
    );
    assert!(act.ipc_frozen.contains(&102));
}

#[test]
fn anticheat_detection_catches_battleye_eac_and_roblox_hyperion_without_injection() {
    use focusgate_shared::{
        detect_anticheat_by_name, detect_anticheat_on_disk, AntiCheatKind,
    };

    let tmp = std::env::temp_dir().join(format!(
        "focusgate_ac_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);

    // 1. BattlEye nested Unreal Engine layout: steamapps\common\Shooter\Binaries\Win64\Shooter.exe
    let be_bin = tmp.join(r"steamapps\common\Shooter\Binaries\Win64");
    let be_dir = tmp.join(r"steamapps\common\Shooter\BattlEye");
    std::fs::create_dir_all(&be_bin).unwrap();
    std::fs::create_dir_all(&be_dir).unwrap();
    let be_exe = be_bin.join("Shooter.exe");
    std::fs::write(&be_exe, b"").unwrap();
    std::fs::write(be_dir.join("BEClient_x64.dll"), b"").unwrap();

    // 2. Easy Anti-Cheat nested layout: steamapps\common\RaidGame\Game\Raid.exe + EasyAntiCheat\
    let eac_bin = tmp.join(r"steamapps\common\RaidGame\Game");
    let eac_dir = tmp.join(r"steamapps\common\RaidGame\EasyAntiCheat");
    std::fs::create_dir_all(&eac_bin).unwrap();
    std::fs::create_dir_all(&eac_dir).unwrap();
    let eac_exe = eac_bin.join("Raid.exe");
    std::fs::write(&eac_exe, b"").unwrap();
    std::fs::write(eac_dir.join("EasyAntiCheat_EOS.exe"), b"").unwrap();

    // 3. Roblox Hyperion client (RobloxPlayerBeta.dll) next to separate Roblox Studio under Versions\
    let rbx_player_dir = tmp.join(r"Roblox\Versions\version-player");
    let rbx_studio_dir = tmp.join(r"Roblox\Versions\version-studio");
    std::fs::create_dir_all(&rbx_player_dir).unwrap();
    std::fs::create_dir_all(&rbx_studio_dir).unwrap();
    let rbx_player_renamed = rbx_player_dir.join("ClientHost.exe");
    let rbx_studio_exe = rbx_studio_dir.join("RobloxStudioBeta.exe");
    std::fs::write(&rbx_player_renamed, b"").unwrap();
    std::fs::write(rbx_player_dir.join("RobloxPlayerBeta.dll"), b"").unwrap();
    std::fs::write(&rbx_studio_exe, b"").unwrap();

    // 4. Unrelated single-player game sitting in steamapps\common\ (must NOT cross-taint!)
    let clean_dir = tmp.join(r"steamapps\common\IndieGame");
    std::fs::create_dir_all(&clean_dir).unwrap();
    let clean_exe = clean_dir.join("IndieGame.exe");
    std::fs::write(&clean_exe, b"").unwrap();

    // Pure on-disk read-only checks (zero handles, zero injection)
    assert_eq!(
        detect_anticheat_on_disk(&be_exe.to_string_lossy()),
        Some(AntiCheatKind::BattlEye)
    );
    assert_eq!(
        detect_anticheat_on_disk(&eac_exe.to_string_lossy()),
        Some(AntiCheatKind::EasyAntiCheat)
    );
    assert_eq!(
        detect_anticheat_on_disk(&rbx_player_renamed.to_string_lossy()),
        Some(AntiCheatKind::RobloxHyperion)
    );
    assert_eq!(detect_anticheat_on_disk(&rbx_studio_exe.to_string_lossy()), None);
    assert_eq!(detect_anticheat_on_disk(&clean_exe.to_string_lossy()), None);

    // Pure process/parent-name checks
    assert_eq!(
        detect_anticheat_by_name("RainbowSix.exe", Some("RainbowSix_BE.exe")),
        Some(AntiCheatKind::BattlEye)
    );
    assert_eq!(
        detect_anticheat_by_name("eldenring.exe", Some("start_protected_game.exe")),
        Some(AntiCheatKind::EasyAntiCheat)
    );
    assert_eq!(
        detect_anticheat_by_name("RobloxPlayerBeta.exe", Some("Bloxstrap.exe")),
        Some(AntiCheatKind::RobloxHyperion)
    );

    // Verify ContainmentEngine NEVER manages, throttles, suspends, or injects any of the three
    // even when `gfx_hook_allowlist_only = false` and an explicit allow_gfx_hook rule exists!
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = true;
    cfg.gfx_hook_allowlist_only = false;
    cfg.app_rules.push(focusgate_shared::AppRule {
        exe: "Shooter.exe".into(),
        exempt: false,
        allow_freeze: true,
        allow_gfx_hook: true,
        freeze_delay_ms: None,
        heartbeat_pulse_ms: None,
    });
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    let mut p_be = make_proc(101, 101, "Shooter.exe", ProcessRole::NativeApp, 2000, NORMAL_PRIORITY_CLASS);
    p_be.exe_path = be_exe.to_string_lossy().into_owned();
    procs.by_pid.insert(101, p_be);

    let mut p_eac = make_proc(102, 102, "Raid.exe", ProcessRole::NativeApp, 2000, NORMAL_PRIORITY_CLASS);
    p_eac.exe_path = eac_exe.to_string_lossy().into_owned();
    procs.by_pid.insert(102, p_eac);

    let mut p_rbx = make_proc(103, 103, "ClientHost.exe", ProcessRole::NativeApp, 1500, NORMAL_PRIORITY_CLASS);
    p_rbx.exe_path = rbx_player_renamed.to_string_lossy().into_owned();
    procs.by_pid.insert(103, p_rbx);

    let mut p_clean = make_proc(104, 104, "IndieGame.exe", ProcessRole::NativeApp, 800, NORMAL_PRIORITY_CLASS);
    p_clean.exe_path = clean_exe.to_string_lossy().into_owned();
    procs.by_pid.insert(104, p_clean);

    procs.by_pid.insert(
        999,
        make_proc(999, 999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(999);
    for pid in [101, 102, 103, 104, 999] {
        win.windowed_pids.insert(pid);
    }
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let summary = engine.step(30_000, &win, &procs, &audio, &mut act);

    // BattlEye (101), EAC (102), and Roblox Hyperion (103) are 100% untouched & unhooked!
    for ac_pid in [101u32, 102, 103] {
        assert!(summary.processes.iter().all(|p| p.pid != ac_pid));
        assert!(!act.hook_attached.contains(&ac_pid));
        assert_eq!(act.throttled.get(&ac_pid).copied().unwrap_or(false), false);
        assert_eq!(act.suspended.get(&ac_pid).copied().unwrap_or(false), false);
    }
    // Unrelated clean game (104) is governed normally.
    assert!(summary.processes.iter().any(|p| p.pid == 104));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn zero_injection_continuous_visual_thread_parking_covers_gpu_browser_audio_and_native_and_unparks_on_focus() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false; // Zero DLL injection!
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Silent Chrome tree (GPU + BrowserMain + Extension + NetworkService)
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 450, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::GpuProcess, 400, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::Extension, 150, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "chrome.exe", ProcessRole::NetworkService, 60, NORMAL_PRIORITY_CLASS),
    );

    // Discord playing voice audio (AudioOnly RendererActive + GPU + AudioService)
    procs.by_pid.insert(
        200,
        make_proc(200, 200, "Discord.exe", ProcessRole::BrowserMain, 150, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        201,
        make_proc(201, 200, "Discord.exe", ProcessRole::GpuProcess, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        202,
        make_proc(202, 200, "Discord.exe", ProcessRole::RendererActive, 900, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        203,
        make_proc(203, 200, "Discord.exe", ProcessRole::AudioService, 10, NORMAL_PRIORITY_CLASS),
    );

    // Native app (e.g. ShareX)
    procs.by_pid.insert(
        300,
        make_proc(300, 300, "ShareX.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS),
    );

    // Focused unrelated app
    procs.by_pid.insert(
        999,
        make_proc(999, 999, "game.exe", ProcessRole::NativeApp, 2000, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(999);
    for pid in [100, 200, 300, 999] {
        win.windowed_pids.insert(pid);
    }

    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        202,
        AudioActivity {
            render_peak: 0.35,
            is_rendering_audio: true,
            has_active_unmuted_stream: true,
            is_capturing_audio: true,
        },
    );

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s1 = engine.step(5_000, &win, &procs, &audio, &mut act);

    // Zero hooks attached, yet visual threads are parked on silent Chrome GPU/Main, Discord AudioOnly, and ShareX!
    assert!(act.hook_attached.is_empty());
    assert_eq!(act.visual_park_mode.get(&100).copied(), Some(VisualParkMode::SafeVisualIdle));
    assert_eq!(act.visual_park_mode.get(&101).copied(), Some(VisualParkMode::SafeVisualIdle));
    assert_eq!(act.visual_park_mode.get(&300).copied(), Some(VisualParkMode::SafeVisualIdle));
    // Active audio app uses SafeVisual (never touches Media/Compositor/Voice/D3D Background).
    assert_eq!(act.visual_park_mode.get(&200).copied(), Some(VisualParkMode::SafeVisual));
    assert_eq!(act.visual_park_mode.get(&201).copied(), Some(VisualParkMode::SafeVisual));
    assert_eq!(act.visual_park_mode.get(&202).copied(), Some(VisualParkMode::SafeVisual));
    // Extension, NetworkService, AudioService are NEVER parked.
    assert_eq!(act.visual_park_mode.get(&102).copied().unwrap_or(VisualParkMode::None), VisualParkMode::None);
    assert_eq!(act.visual_park_mode.get(&103).copied().unwrap_or(VisualParkMode::None), VisualParkMode::None);
    assert_eq!(act.visual_park_mode.get(&203).copied().unwrap_or(VisualParkMode::None), VisualParkMode::None);
    assert!(s1.total_parked_threads > 0);

    // Focusing Chrome immediately unparks its BrowserMain and GPU visual threads!
    win.foreground_pid = Some(100);
    let s2 = engine.step(5_200, &win, &procs, &audio, &mut act);
    assert_eq!(act.visual_park_mode.get(&100).copied(), Some(VisualParkMode::None));
    assert_eq!(act.visual_park_mode.get(&101).copied(), Some(VisualParkMode::None));
    assert_eq!(s2.processes.iter().find(|p| p.pid == 101).unwrap().parked_threads, 0);
}

#[test]
fn browser_main_memory_pressure_hook_attaches_pulses_on_unfocus_and_clears_on_focus() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    cfg.enable_browser_mem_pressure = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Multi-process Chromium/Electron app: BrowserMain (100) + GpuProcess (101) + Renderer (102)
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "ElectronApp.exe", ProcessRole::BrowserMain, 240, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "ElectronApp.exe", ProcessRole::GpuProcess, 350, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "ElectronApp.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    // Standalone native app (must NOT get BrowserMain memory-pressure hook)
    procs.by_pid.insert(
        300,
        make_proc(300, 300, "Notepad.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        999,
        make_proc(999, 999, "focused.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(999);
    for pid in [100, 300, 999] {
        win.windowed_pids.insert(pid);
    }
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s1 = engine.step(4_000, &win, &procs, &audio, &mut act);

    // Only BrowserMain (100) gets the specialized engine hook (it controls child BrowserWindows /
    // CEF frames directly over IPC, even when renderers are CIG-sandboxed!).
    assert!(act.browser_mem_hook_attached.contains(&100));
    assert!(!act.browser_mem_hook_attached.contains(&101));
    assert!(!act.browser_mem_hook_attached.contains(&102));
    assert!(!act.browser_mem_hook_attached.contains(&300));
    assert_eq!(
        act.browser_mem_pressure_mode.get(&100).copied(),
        Some(focusgate_shared::MEM_PRESSURE_ACTIVE_GC)
    );
    assert_eq!(act.browser_mem_pressure_pulses.get(&100).copied(), Some(1));
    assert!(s1.total_mem_pressure_pulses >= 1);

    // Past hibernate_delay_ms (10s = max(freeze_delay_ms/2, trim_delay_ms)) while silent & unfocused:
    // upgrades to HIBERNATE_UI (2) well BEFORE freeze_delay_ms (20s) so renderers finish loadURL(BLANK)
    // before suspension, and fires one fresh pulse without spamming steady-state ticks.
    engine.step(12_000, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.browser_mem_pressure_mode.get(&100).copied(),
        Some(focusgate_shared::MEM_PRESSURE_HIBERNATE_UI)
    );
    assert_eq!(act.browser_mem_pressure_pulses.get(&100).copied(), Some(2));
    assert_eq!(act.suspended.get(&102).copied().unwrap_or(false), false);
    engine.step(35_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.browser_mem_pressure_pulses.get(&100).copied(), Some(2));

    // Focusing immediately clears mem_pressure_mode to OFF (0) so UI restores and real OS memory stats return.
    win.foreground_pid = Some(100);
    engine.step(35_500, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.browser_mem_pressure_mode.get(&100).copied(),
        Some(focusgate_shared::MEM_PRESSURE_OFF)
    );

    // Unfocusing again triggers a fresh bounded GC/decommit pulse.
    win.foreground_pid = Some(999);
    engine.step(36_000, &win, &procs, &audio, &mut act);
    engine.step(39_000, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.browser_mem_pressure_mode.get(&100).copied(),
        Some(focusgate_shared::MEM_PRESSURE_ACTIVE_GC)
    );
    assert_eq!(act.browser_mem_pressure_pulses.get(&100).copied(), Some(3));
}

#[test]
fn window_that_comes_back_into_view_is_woken_to_repaint() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "ElectronApp.exe", ProcessRole::BrowserMain, 240, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "ElectronApp.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        999,
        make_proc(999, 999, "focused.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );
    // Covered by another window: its window process ends up frozen.
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(999);
    win.windowed_pids.insert(100);
    win.windowed_pids.insert(999);
    win.visible_pids.insert(999);
    let audio = AudioSnapshot::default();
    for now in [1_000, 30_000, 60_000] {
        engine.step(now, &win, &procs, &audio, &mut act);
    }
    assert!(act.suspended.get(&102) == Some(&true), "covered and idle: frozen");

    // Uncovered, still unfocused: it runs again at once.
    win.visible_pids.insert(100);
    engine.step(60_250, &win, &procs, &audio, &mut act);
    assert!(act.suspended.get(&102) != Some(&true), "back in view: awake to repaint");

    // Left alone while visible, it is frozen again later.
    for now in [64_000, 90_000, 120_000] {
        engine.step(now, &win, &procs, &audio, &mut act);
    }
    assert!(act.suspended.get(&102) == Some(&true));
}

#[test]
fn unfocused_window_that_is_still_on_screen_keeps_its_pictures() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    cfg.enable_browser_mem_pressure = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "ElectronApp.exe", ProcessRole::BrowserMain, 240, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "ElectronApp.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        999,
        make_proc(999, 999, "focused.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    // The app is unfocused but its window is visible, e.g. on a second monitor.
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(999);
    for pid in [100, 999] {
        win.windowed_pids.insert(pid);
        win.visible_pids.insert(pid);
    }
    let audio = AudioSnapshot::default();

    for now in [1_000, 4_000, 30_000, 120_000] {
        engine.step(now, &win, &procs, &audio, &mut act);
    }
    assert_eq!(
        act.browser_mem_pressure_mode.get(&100).copied().unwrap_or(focusgate_shared::MEM_PRESSURE_OFF),
        focusgate_shared::MEM_PRESSURE_OFF,
        "a visible window must not be told it is hidden"
    );
    assert_eq!(act.browser_mem_pressure_pulses.get(&100).copied().unwrap_or(0), 0);

    // Once nobody can see it (minimized or covered), the purge is allowed again.
    win.visible_pids.remove(&100);
    engine.step(125_000, &win, &procs, &audio, &mut act);
    engine.step(128_000, &win, &procs, &audio, &mut act);
    assert_ne!(
        act.browser_mem_pressure_mode.get(&100).copied().unwrap_or(focusgate_shared::MEM_PRESSURE_OFF),
        focusgate_shared::MEM_PRESSURE_OFF
    );

    // And it is withdrawn as soon as the window is visible again.
    win.visible_pids.insert(100);
    engine.step(131_000, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.browser_mem_pressure_mode.get(&100).copied().unwrap_or(focusgate_shared::MEM_PRESSURE_OFF),
        focusgate_shared::MEM_PRESSURE_OFF
    );
}

#[test]
fn visible_video_on_top_never_pauses_rendering_or_parks_video_threads_without_hover() {
    let mut cfg = PolicyConfig::default();
    cfg.respect_visible_windows = false;
    cfg.unfreeze_on_hover = true;
    cfg.enable_browser_mem_pressure = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 400, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::GpuProcess, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::RendererActive, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "chrome.exe", ProcessRole::RendererBackground, 200, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        999,
        make_proc(999, 999, "editor.exe", ProcessRole::NativeApp, 500, NORMAL_PRIORITY_CLASS),
    );

    // Chrome is NOT focused and NOT hovered, yet IS visibly uncovered on top (e.g. 2nd monitor)
    // and playing YouTube audio/video!
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(999);
    win.hovered_pid = Some(999);
    win.windowed_pids.insert(100);
    win.windowed_pids.insert(999);
    win.visible_pids.insert(100);
    win.visible_pids.insert(999);

    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        102,
        AudioActivity {
            render_peak: 0.25,
            is_rendering_audio: true,
            has_active_unmuted_stream: true,
            is_capturing_audio: false,
        },
    );

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s1 = engine.step(10_000, &win, &procs, &audio, &mut act);

    // Visible playing video stays 100% Active + Passthrough + unparked + uncloaked without hover!
    for pid in [100u32, 101, 102] {
        let p = s1.processes.iter().find(|p| p.pid == pid).unwrap();
        assert_eq!(p.state, ContainmentState::Active, "pid {pid}");
        assert_eq!(p.gfx_mode, GfxGateMode::Passthrough, "pid {pid}");
        assert_eq!(
            act.visual_park_mode.get(&pid).copied().unwrap_or(VisualParkMode::None),
            VisualParkMode::None,
            "pid {pid}"
        );
        assert_eq!(act.cpu_capped.get(&pid).copied().unwrap_or(false), false, "pid {pid}");
    }
    assert_eq!(
        act.browser_mem_pressure_mode.get(&100).copied().unwrap_or(0),
        focusgate_shared::MEM_PRESSURE_OFF
    );

    // Silent background tab (103) inside that same browser STILL gets IPC-frozen + compressed!
    assert_eq!(
        s1.processes.iter().find(|p| p.pid == 103).unwrap().state,
        ContainmentState::Frozen
    );
    assert!(act.ipc_frozen.contains(&103));

    // Once the YouTube window is covered or minimized (no longer visible on top),
    // audio stays AudioOnly while hidden video rendering & GPU get safely contained.
    win.visible_pids.remove(&100);
    engine.step(11_000, &win, &procs, &audio, &mut act);
    let s2 = engine.step(16_000, &win, &procs, &audio, &mut act);
    assert_eq!(s2.processes.iter().find(|p| p.pid == 102).unwrap().state, ContainmentState::AudioOnly);
    assert_eq!(s2.processes.iter().find(|p| p.pid == 101).unwrap().gfx_mode, GfxGateMode::NullifyOccluded);
    assert_eq!(act.visual_park_mode.get(&101).copied(), Some(VisualParkMode::SafeVisual));
}

#[test]
fn embedded_webview2_host_adopts_children_and_never_freezes_active_ui() {
    let mut cfg = PolicyConfig::default();
    cfg.respect_visible_windows = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    // Native desktop video player hosting an embedded WebView2 UI (e.g. Stremio Shell NG / Tauri / WinUI).
    let mut host = make_proc(26100, 26100, "stremio-shell-ng.exe", ProcessRole::NativeApp, 300, NORMAL_PRIORITY_CLASS);
    host.parent_pid = 1000;
    let mut wv_main = make_proc(39496, 39496, "msedgewebview2.exe", ProcessRole::NativeApp, 80, NORMAL_PRIORITY_CLASS);
    wv_main.parent_pid = 26100;
    wv_main.command_line = r#""msedgewebview2.exe" --embedded-browser-webview=1 --webview-exe-name=stremio-shell-ng.exe --mojo-named-platform-channel-pipe=26100.7820.1"#.into();
    let mut wv_ren = make_proc(8376, 39496, "msedgewebview2.exe", ProcessRole::RendererActive, 220, NORMAL_PRIORITY_CLASS);
    wv_ren.parent_pid = 39496;
    wv_ren.command_line = r#""msedgewebview2.exe" --type=renderer --embedded-browser-webview=1"#.into();
    let mut wv_gpu = make_proc(25180, 39496, "msedgewebview2.exe", ProcessRole::GpuProcess, 150, NORMAL_PRIORITY_CLASS);
    wv_gpu.parent_pid = 39496;
    wv_gpu.command_line = r#""msedgewebview2.exe" --type=gpu-process --embedded-browser-webview=1"#.into();

    // Standalone Chrome launched from a terminal must NOT be adopted into the terminal!
    let mut term = make_proc(5000, 5000, "WindowsTerminal.exe", ProcessRole::NativeApp, 60, NORMAL_PRIORITY_CLASS);
    term.parent_pid = 1000;
    let mut chrome = make_proc(5001, 5001, "chrome.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS);
    chrome.parent_pid = 5000;
    chrome.command_line = r#""C:\Program Files\Google\Chrome\Application\chrome.exe""#.into();
    let mut chrome_tab = make_proc(5002, 5001, "chrome.exe", ProcessRole::RendererActive, 150, NORMAL_PRIORITY_CLASS);
    chrome_tab.parent_pid = 5001;
    chrome_tab.command_line = r#""chrome.exe" --type=renderer"#.into();

    for p in [host, wv_main, wv_ren, wv_gpu, term, chrome, chrome_tab] {
        procs.by_pid.insert(p.pid, p);
    }
    finalize_process_tree(&mut procs.by_pid);

    // WebView2 broker & children MUST share app_root_pid=26100, and WebView2 broker stays BrowserMain (never Utility!).
    assert_eq!(procs.by_pid[&39496].app_root_pid, 26100);
    assert_eq!(procs.by_pid[&8376].app_root_pid, 26100);
    assert_eq!(procs.by_pid[&25180].app_root_pid, 26100);
    assert_eq!(procs.by_pid[&39496].role, ProcessRole::BrowserMain);
    assert_eq!(procs.by_pid[&26100].role, ProcessRole::BrowserMain);
    // Standalone Chrome keeps its own root (5001), never adopted into WindowsTerminal (5000).
    assert_eq!(procs.by_pid[&5001].app_root_pid, 5001);
    assert_eq!(procs.by_pid[&5002].app_root_pid, 5001);

    // Host window (26100) has foreground focus & plays audio; WebView2 also owns a hidden window (39496).
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(26100);
    win.windowed_pids.insert(26100);
    win.windowed_pids.insert(39496);
    win.windowed_pids.insert(5001);
    win.visible_pids.insert(26100);

    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        26100,
        AudioActivity {
            render_peak: 0.30,
            is_rendering_audio: true,
            has_active_unmuted_stream: true,
            is_capturing_audio: false,
        },
    );

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s1 = engine.step(30_000, &win, &procs, &audio, &mut act);

    // Every process in the focused Stremio + WebView2 tree MUST stay 100% Active and unsuspended!
    for pid in [26100u32, 39496, 8376, 25180] {
        let row = s1.processes.iter().find(|p| p.pid == pid).unwrap();
        assert_eq!(row.state, ContainmentState::Active, "pid {pid}");
        assert_eq!(act.suspended.get(&pid).copied().unwrap_or(false), false, "pid {pid}");
    }

    // Even when Stremio is unfocused while visibly playing on top, its WebView2 UI must stay Active!
    win.foreground_pid = Some(5001);
    win.visible_pids.insert(5001);
    engine.step(31_000, &win, &procs, &audio, &mut act);
    let s2 = engine.step(60_000, &win, &procs, &audio, &mut act);
    for pid in [26100u32, 39496, 8376, 25180] {
        let row = s2.processes.iter().find(|p| p.pid == pid).unwrap();
        assert_eq!(row.state, ContainmentState::Active, "visible media pid {pid}");
        assert_eq!(act.suspended.get(&pid).copied().unwrap_or(false), false, "visible media pid {pid}");
    }

    // When Stremio is unfocused AND silent & hidden, WebView2 broker (39496) must NEVER be frozen!
    audio.by_pid.clear();
    win.visible_pids.remove(&26100);
    engine.step(61_000, &win, &procs, &audio, &mut act);
    engine.step(90_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&26100).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&39496).copied().unwrap_or(false), false);
}

#[test]
fn dotnet_ipc_gc_packet_and_reply_parsing() {
    let pkt = build_dotnet_gc_collect_packet();
    assert_eq!(&pkt[..14], b"DOTNET_IPC_V1\0");
    let size = u16::from_le_bytes([pkt[14], pkt[15]]) as usize;
    assert_eq!(size, pkt.len());
    assert_eq!(pkt[16], 2); // EventPipe
    assert_eq!(pkt[17], 2); // CollectTracing
    // Keywords at payload offset 12 (circularBufferMB + format + count) = 0x800000 (GCHeapCollectKeyword)
    let keywords = u64::from_le_bytes(pkt[32..40].try_into().unwrap());
    assert_eq!(keywords, 0x0080_0000);

    let stop = build_dotnet_stop_tracing_packet(0x1122_3344_5566_7788);
    assert_eq!(stop.len(), 28);
    assert_eq!(stop[16], 2);
    assert_eq!(stop[17], 1);
    assert_eq!(
        u64::from_le_bytes(stop[20..28].try_into().unwrap()),
        0x1122_3344_5566_7788
    );

    let mut ok_reply = Vec::new();
    ok_reply.extend_from_slice(b"DOTNET_IPC_V1\0");
    ok_reply.extend_from_slice(&28u16.to_le_bytes());
    ok_reply.push(0xFF);
    ok_reply.push(0x00);
    ok_reply.extend_from_slice(&0u16.to_le_bytes());
    ok_reply.extend_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
    assert_eq!(
        parse_dotnet_ipc_session_id(&ok_reply),
        Some(0xDEAD_BEEF_CAFE_BABE)
    );

    let mut err_reply = ok_reply.clone();
    err_reply[17] = 0xFF;
    assert_eq!(parse_dotnet_ipc_session_id(&err_reply), None);
    assert_eq!(parse_dotnet_ipc_session_id(&ok_reply[..20]), None);
}

#[test]
fn dotnet_gc_triggers_on_unfocused_app_and_evicts_after_settle() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_dotnet_gc = true;
    cfg.ram_trim_pressure_pct = 100;
    cfg.trim_delay_ms = 8_000;
    cfg.retrim_interval_ms = 60_000;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    act.dotnet_pids.insert(17368);

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        17368,
        make_proc(17368, 17368, "ShareX.exe", ProcessRole::NativeApp, 900, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(9000);
    win.tray_windowed_pids.insert(17368);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied().unwrap_or(0), 0);

    // While the user is at the keyboard a forced (blocking) GC never runs: it would stall the
    // app's UI thread and swallow a global hotkey press.
    win.user_idle_ms = 5_000;
    engine.step(8_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied().unwrap_or(0), 0);

    // User idle for 2 minutes: at trim_delay_ms (9_000), triggers .NET GC once + initial clean eviction.
    win.user_idle_ms = 120_000;
    engine.step(9_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied(), Some(1));
    assert_eq!(act.clean_evicts.get(&17368).copied(), Some(1));

    // After settle delay (10_600 >= 9_000 + 1_500), runs post-GC clean eviction without re-triggering GC.
    engine.step(10_600, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied(), Some(1));
    assert_eq!(act.clean_evicts.get(&17368).copied(), Some(2));

    // After retrim_interval_ms with <32 MB commit growth, does NOT re-trigger GC.
    engine.step(75_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied(), Some(1));

    // Commit grew >= 32 MB, but the last GC was only a minute ago: not yet.
    procs.by_pid.get_mut(&17368).unwrap().pagefile_bytes = 960 * 1024 * 1024;
    engine.step(76_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied(), Some(1));

    // Ten minutes after the last GC, with the user back at the keyboard: still not.
    win.user_idle_ms = 2_000;
    engine.step(615_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied(), Some(1));

    // Idle again: re-triggers .NET GC cleanly.
    win.user_idle_ms = 90_000;
    engine.step(616_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied(), Some(2));
}

#[test]
fn audio_only_browser_main_evicts_clean_pages_and_frozen_root_skips_repulse() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 100;
    cfg.trim_delay_ms = 8_000;
    cfg.freeze_delay_ms = 20_000;
    cfg.enable_browser_mem_pressure = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        300,
        make_proc(300, 300, "Spotify.exe", ProcessRole::BrowserMain, 450, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        301,
        make_proc(301, 300, "Spotify.exe", ProcessRole::RendererActive, 230, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        302,
        make_proc(302, 300, "Spotify.exe", ProcessRole::AudioService, 20, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(300);
    win.windowed_pids.insert(9000);

    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        300,
        AudioActivity {
            render_peak: 0.25,
            is_rendering_audio: true,
            has_active_unmuted_stream: true,
            is_capturing_audio: false,
        },
    );

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(9_000, &win, &procs, &audio, &mut act);
    // Past MEM_PRESSURE_GC_WINDOW_MS (8s after pulse at 9_000 -> 18_000):
    // AudioOnly Spotify BrowserMain gets zero-pagefile clean eviction; AudioService is skipped.
    engine.step(18_000, &win, &procs, &audio, &mut act);
    assert!(act.clean_evicts.get(&300).copied().unwrap_or(0) >= 1);
    assert_eq!(act.clean_evicts.get(&302).copied().unwrap_or(0), 0);

    // Stop audio so Spotify upgrades to HIBERNATE_UI and freezes its renderer (301).
    audio.by_pid.clear();
    engine.step(25_000, &win, &procs, &audio, &mut act);
    engine.step(40_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&301).copied(), Some(true));
    let pulses_when_frozen = act.browser_mem_pressure_pulses.get(&300).copied().unwrap_or(0);

    // 100s later (>90s repulse window): must NOT fire pointless repulse while renderer 301 is frozen.
    engine.step(140_000, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.browser_mem_pressure_pulses.get(&300).copied().unwrap_or(0),
        pulses_when_frozen
    );
}

#[test]
fn cryo_xpress_roundtrip_and_zero_fast_path() {
    let zeros = vec![0u8; 64 * 1024];
    let (enc_z, stored_z) = compress_chunk_xpress(&zeros);
    assert_eq!(enc_z, ChunkEncoding::AllZero);
    assert!(stored_z.is_empty());
    let mut out_z = vec![0xAAu8; zeros.len()];
    assert!(decompress_chunk_xpress(enc_z, &stored_z, &mut out_z));
    assert!(is_page_all_zero(&out_z));

    let pattern = br#"{"channel_id":"1496424375056990379","author":"user","content":"hello focusgate cryo"} "#;
    let mut raw = Vec::with_capacity(128 * 1024);
    while raw.len() < 128 * 1024 {
        raw.extend_from_slice(pattern);
    }
    raw.truncate(128 * 1024);
    raw[0] = 0x42;
    raw[65_537] = 0x99;

    let (enc, stored) = compress_chunk_xpress(&raw);
    assert_eq!(enc, ChunkEncoding::XpressHuff);
    assert!(stored.len() < raw.len() / 5);
    assert!(is_run_worth_decommitting(raw.len(), stored.len()));
    assert!(!is_run_worth_decommitting(raw.len(), raw.len() * 90 / 100));
    assert!(!is_run_worth_decommitting(8 * 1024, 0));

    let mut restored = vec![0u8; raw.len()];
    assert!(decompress_chunk_xpress(enc, &stored, &mut restored));
    assert_eq!(restored, raw);
}

#[test]
fn cryo_compress_triggers_on_freeze_preserves_baseline_and_restores_on_wake() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 100;
    cfg.freeze_delay_ms = 20_000;
    cfg.enable_browser_mem_pressure = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        800,
        make_proc(800, 800, "Discord.exe", ProcessRole::BrowserMain, 150, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        801,
        make_proc(801, 800, "Discord.exe", ProcessRole::RendererActive, 600, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(800);
    win.windowed_pids.insert(9000);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(22_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&801).copied(), Some(true));
    assert_eq!(act.cryo_calls.get(&801).copied(), Some(1));
    assert!(act.cryo_active.contains(&801));

    // Simulate Cryo-Compress slashing 450 MB of real private commit & WS off Discord REN:
    // baseline MUST stay at 600 MB so FocusGate accurately reports ~450 MB saved!
    procs.by_pid.get_mut(&801).unwrap().working_set_bytes = 60 * 1024 * 1024;
    procs.by_pid.get_mut(&801).unwrap().pagefile_bytes = 120 * 1024 * 1024;
    let s = engine.step(25_000, &win, &procs, &audio, &mut act);
    let ren = s.processes.iter().find(|p| p.pid == 801).unwrap();
    assert_eq!(ren.baseline_ws_bytes, 600 * 1024 * 1024);
    assert_eq!(ren.saved_bytes(), 540 * 1024 * 1024);

    // Focusing Discord wakes & restores Cryo-Compressed renderer immediately!
    win.foreground_pid = Some(800);
    engine.step(26_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&801).copied(), Some(false));
    assert!(!act.cryo_active.contains(&801));
}

#[test]
fn allocator_pools_are_offered_only_for_browser_window_processes_and_only_when_enabled() {
    let run = |pools_enabled: bool| {
        let mut cfg = PolicyConfig::default();
        cfg.ram_trim_pressure_pct = 100;
        cfg.freeze_delay_ms = 20_000;
        cfg.enable_browser_mem_pressure = false;
        cfg.cryo_allocator_pools = pools_enabled;
        let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
        let mut act = RecordingActuator::default();

        let mut procs = ProcessSnapshot::default();
        procs.by_pid.insert(
            800,
            make_proc(800, 800, "Discord.exe", ProcessRole::BrowserMain, 150, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            801,
            make_proc(801, 800, "Discord.exe", ProcessRole::RendererActive, 600, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            9100,
            make_proc(9100, 9100, "notes.exe", ProcessRole::NativeApp, 300, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            9000,
            make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
        );

        let mut win = WindowSnapshot::default();
        win.foreground_pid = Some(9000);
        win.windowed_pids.insert(800);
        win.windowed_pids.insert(9100);
        win.windowed_pids.insert(9000);
        let audio = AudioSnapshot::default();

        engine.step(1_000, &win, &procs, &audio, &mut act);
        engine.step(22_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.cryo_calls.get(&801).copied(), Some(1));
        act
    };

    // Only the window process of the Chromium-family app: native apps and the app's own main
    // process may hold any kind of pending I/O.
    let act = run(true);
    assert_eq!(act.cryo_pool_pids, HashSet::from([801]));

    let act = run(false);
    assert_eq!(act.cryo_calls.get(&801).copied(), Some(1), "script heaps are still compressed");
    assert!(act.cryo_pool_pids.is_empty());
}

#[test]
fn spotify_audio_only_real_ram_mode_freezes_and_cryo_compresses_ui_renderer_keeping_main_alive() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 100;
    cfg.freeze_delay_ms = 20_000;
    cfg.enable_browser_mem_pressure = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        4700,
        make_proc(4700, 4700, "Spotify.exe", ProcessRole::BrowserMain, 430, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        19252,
        make_proc(19252, 4700, "Spotify.exe", ProcessRole::RendererActive, 230, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(4700);

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(4700);
    win.windowed_pids.insert(9999);

    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        4700,
        AudioActivity {
            render_peak: 0.30,
            has_active_unmuted_stream: true,
            ..Default::default()
        },
    );

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s = engine.step(22_000, &win, &procs, &audio, &mut act);

    // Spotify BrowserMain (audio engine) stays AudioOnly & completely unsuspended/unthrottled.
    let main = s.processes.iter().find(|p| p.pid == 4700).unwrap();
    assert_eq!(main.state, ContainmentState::AudioOnly);
    assert_eq!(act.suspended.get(&4700).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&4700).copied().unwrap_or(false), false);

    // Pure-UI Spotify Renderer freezes + cryo-compresses after freeze_delay_ms!
    let ui = s.processes.iter().find(|p| p.pid == 19252).unwrap();
    assert_eq!(ui.state, ContainmentState::Frozen);
    assert_eq!(act.suspended.get(&19252).copied(), Some(true));
    assert!(act.cryo_active.contains(&19252));

    // Focus Spotify -> renderer restores immediately.
    win.foreground_pid = Some(4700);
    engine.step(23_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&19252).copied(), Some(false));
    assert!(!act.cryo_active.contains(&19252));
}

#[test]
fn cryo_gc_cage_classifier_accepts_v8_oilpan_and_rejects_partitionalloc_and_win32_heaps() {
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READWRITE: u32 = 0x04;
    const GIB: usize = 1024 * 1024 * 1024;

    // V8 4 GiB pointer-compressed JS heap cage (Discord 146/154, Spotify 67/67, T3Code 17/21) -> SAFE!
    assert!(is_safe_gc_cage(0x203_0000_0000, PAGE_NOACCESS, 4 * GIB, 154, 146));
    assert!(is_safe_gc_cage(0x251_0000_0000, PAGE_NOACCESS, 4 * GIB, 67, 67));
    assert!(is_safe_gc_cage(0x254_0000_0000, PAGE_NOACCESS, 4 * GIB, 21, 17));

    // Blink Oilpan 32 GiB cage (100% 128 KiB-aligned regions) & V8/Wasm 1 GiB cage -> SAFE!
    assert!(is_safe_gc_cage(0x6e4c_0000_0000, PAGE_NOACCESS, 32 * GIB, 194, 194));
    assert!(is_safe_gc_cage(0x2341_0000_0000, PAGE_NOACCESS, 1 * GIB, 11, 11));

    // PartitionAlloc Regular/BRP 32 GiB pool (holds live Mojo ChannelWin OVERLAPPED ReadFile MDLs) -> REJECTED!
    assert!(!is_safe_gc_cage(0x3570_0000_0000, PAGE_NOACCESS, 32 * GIB, 1767, 4));
    assert!(!is_safe_gc_cage(0x7d38_0000_0000, PAGE_NOACCESS, 32 * GIB, 820, 0));
    assert!(!is_safe_gc_cage(0x4180_0000_0000, PAGE_NOACCESS, 32 * GIB, 960, 0));

    // Win32 heaps, D3D11/DXGI/dcomp buffers, native .node heaps (PAGE_READWRITE / <1 GiB / unaligned) -> REJECTED!
    assert!(!is_safe_gc_cage(0x34b_9468_0000, PAGE_READWRITE, 20 * 1024 * 1024, 10, 0));
    assert!(!is_safe_gc_cage(0x203_0000_0000, PAGE_READWRITE, 4 * GIB, 50, 50));
    assert!(!is_safe_gc_cage(0x203_0001_0000, PAGE_NOACCESS, 4 * GIB, 50, 50));
}

#[test]
fn silent_audio_service_gets_clean_pages_evicted_but_never_during_a_call() {
    let build = || {
        let mut procs = ProcessSnapshot::default();
        procs.by_pid.insert(
            500,
            make_proc(500, 500, "Discord.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            502,
            make_proc(502, 500, "Discord.exe", ProcessRole::AudioService, 240, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            503,
            make_proc(503, 500, "Discord.exe", ProcessRole::RendererActive, 360, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            900,
            make_proc(900, 900, "notepad.exe", ProcessRole::NativeApp, 20, NORMAL_PRIORITY_CLASS),
        );
        let mut win = WindowSnapshot::default();
        win.foreground_pid = Some(900);
        win.windowed_pids.insert(500);
        win.windowed_pids.insert(900);
        win.visible_pids.insert(900);
        (procs, win)
    };
    let run = |audio: &AudioSnapshot| {
        let mut engine =
            ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
        let mut act = RecordingActuator::default();
        let (procs, win) = build();
        for t in (1_000..=40_000u64).step_by(500) {
            engine.step(t, &win, &procs, audio, &mut act);
        }
        act
    };

    // Discord idle in the background: its audio service gives back its clean image pages.
    let silent = run(&AudioSnapshot::default());
    assert!(silent.clean_evicts.get(&502).copied().unwrap_or(0) >= 1);
    assert!(!silent.suspended.get(&502).copied().unwrap_or(false));
    assert_eq!(silent.trims.get(&502).copied().unwrap_or(0), 0);

    // In a voice call the audio service is left completely alone.
    let mut call = AudioSnapshot::default();
    call.by_pid.insert(
        502,
        AudioActivity {
            render_peak: 0.25,
            is_rendering_audio: true,
            has_active_unmuted_stream: true,
            is_capturing_audio: true,
        },
    );
    let in_call = run(&call);
    assert_eq!(in_call.clean_evicts.get(&502).copied().unwrap_or(0), 0);
    assert!(!in_call.suspended.get(&502).copied().unwrap_or(false));
}

#[test]
fn heartbeat_wakeup_that_ends_busy_backs_off_freezing_so_reconnects_can_finish() {
    let mut engine =
        ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        9320,
        make_proc(9320, 9320, "MyCustomChat.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22732,
        make_proc(22732, 9320, "MyCustomChat.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(9320);
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9320);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(22_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));

    // Wake-up starts at t=50.5s; the renderer then burns ~80% of a core for the whole wake-up
    // (what re-establishing a dropped session looks like).
    let mut t = 50_500u64;
    engine.step(t, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    while t < 50_500 + 4_500 {
        t += 250;
        procs.by_pid.get_mut(&22732).unwrap().cpu_time_100ns += 2_000_000;
        engine.step(t, &win, &procs, &audio, &mut act);
    }
    // Past the longest wake-up and still busy: NOT frozen again.
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));

    // It stays running through the backoff even once it goes quiet...
    engine.step(t + 30_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    // ...and is frozen again afterwards.
    engine.step(t + 70_000, &win, &procs, &audio, &mut act);
    engine.step(t + 70_250, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
}

#[test]
fn forced_dotnet_gc_is_opt_in() {
    let mut engine =
        ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    act.dotnet_pids.insert(17368);

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        17368,
        make_proc(17368, 17368, "ShareX.exe", ProcessRole::NativeApp, 900, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(9000);
    win.tray_windowed_pids.insert(17368);
    win.user_idle_ms = 3_600_000;
    let audio = AudioSnapshot::default();

    for t in (1_000..=900_000u64).step_by(5_000) {
        procs.by_pid.get_mut(&17368).unwrap().pagefile_bytes += 8 * 1024 * 1024;
        engine.step(t, &win, &procs, &audio, &mut act);
    }
    assert_eq!(act.dotnet_gc_calls.get(&17368).copied().unwrap_or(0), 0);
    assert!(!act.suspended.get(&17368).copied().unwrap_or(false));
    assert!(!act.cpu_capped.get(&17368).copied().unwrap_or(false));
}

#[test]
fn frozen_connected_app_is_woken_on_a_fixed_cadence_short_enough_for_its_keep_alive() {
    // Discord sends a keep-alive every 41.25 s and its server drops the connection when two of
    // them end up ~60 s apart. A frozen app can only send during a wake-up, so the time between
    // wake-up STARTS bounds how late a keep-alive can be; it must not stretch with wake-up length.
    let mut engine =
        ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        9320,
        make_proc(9320, 9320, "MyCustomChat.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22732,
        make_proc(22732, 9320, "MyCustomChat.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(9320);
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9320);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    let mut wake_starts: Vec<u64> = Vec::new();
    let mut was_suspended = false;
    let mut t = 1_000u64;
    while t <= 300_000 {
        // Moderately busy whenever awake (40 ms/s), so every wake-up runs to its 4 s maximum.
        if !was_suspended {
            procs.by_pid.get_mut(&22732).unwrap().cpu_time_100ns += 100_000;
        }
        engine.step(t, &win, &procs, &audio, &mut act);
        let suspended = act.suspended.get(&22732).copied().unwrap_or(false);
        if was_suspended && !suspended {
            wake_starts.push(t);
        }
        was_suspended = suspended;
        t += 250;
    }

    assert!(wake_starts.len() >= 20, "only {} wake-ups in 5 minutes", wake_starts.len());
    for pair in wake_starts.windows(2) {
        let gap = pair[1] - pair[0];
        assert!(
            gap <= focusgate_shared::KEEP_ALIVE_WAKE_INTERVAL_MS + 250,
            "wake-ups {gap} ms apart; the cadence must not stretch with wake-up length"
        );
    }
    // Worst case a 41.25 s keep-alive is sent one full gap late: far inside the ~60 s the server
    // tolerates between two keep-alives.
    assert!(41_250 + focusgate_shared::KEEP_ALIVE_WAKE_INTERVAL_MS + 250 < 55_000);
}

#[test]
fn tray_only_app_keeps_normal_cpu_and_disk_priority_so_hotkeys_work_under_all_core_load() {
    // Measured on a 32-thread machine: with ShareX at idle priority, an all-core render left its
    // UI thread runnable but unscheduled for up to ~4 s, so a global hotkey press did nothing.
    // A tray app is driven without ever being focused, so it must never be deprioritised; its
    // memory is still reclaimed.
    let mut engine =
        ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        17368,
        make_proc(17368, 17368, "ShareX.exe", ProcessRole::NativeApp, 900, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(9000);
    win.tray_windowed_pids.insert(17368);
    let audio = AudioSnapshot::default();

    for t in (1_000..=120_000u64).step_by(1_000) {
        engine.step(t, &win, &procs, &audio, &mut act);
        assert!(
            !act.throttled.get(&17368).copied().unwrap_or(false),
            "tray app deprioritised at t={t}"
        );
    }
    assert!(!act.cpu_capped.get(&17368).copied().unwrap_or(false));
    assert!(!act.suspended.get(&17368).copied().unwrap_or(false));
    assert!(act.clean_evicts.get(&17368).copied().unwrap_or(0) >= 1, "memory is still reclaimed");

    // It briefly shows a window (unfocused), gets deprioritised like any background window...
    win.tray_windowed_pids.remove(&17368);
    win.windowed_pids.insert(17368);
    for t in (121_000..=140_000u64).step_by(1_000) {
        engine.step(t, &win, &procs, &audio, &mut act);
    }
    assert_eq!(act.throttled.get(&17368).copied(), Some(true));

    // ...and the moment it is back to tray-only, its priority is restored.
    win.windowed_pids.remove(&17368);
    win.tray_windowed_pids.insert(17368);
    engine.step(141_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.throttled.get(&17368).copied(), Some(false));
}

#[test]
fn keep_alive_wakeup_and_network_service_run_at_normal_priority_so_all_core_load_cannot_starve_them() {
    // At idle priority a process gets no CPU while another job uses every core (measured: up to
    // ~4 s at a time). A 1-4 s keep-alive wake-up would then pass without the app running at all.
    let mut engine =
        ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        9320,
        make_proc(9320, 9320, "MyCustomChat.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22732,
        make_proc(22732, 9320, "MyCustomChat.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22800,
        make_proc(22800, 9320, "MyCustomChat.exe", ProcessRole::NetworkService, 30, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(9320);
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9320);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    let mut saw_wakeup = false;
    let mut t = 1_000u64;
    while t <= 60_000 {
        engine.step(t, &win, &procs, &audio, &mut act);
        assert!(
            !act.throttled.get(&22800).copied().unwrap_or(false),
            "network service deprioritised at t={t}"
        );
        let frozen = act.suspended.get(&22732).copied().unwrap_or(false);
        if t > 23_000 && !frozen {
            saw_wakeup = true;
            assert_eq!(
                act.throttled.get(&22732).copied(),
                Some(false),
                "wake-up at t={t} is running deprioritised"
            );
        }
        t += 250;
    }
    assert!(saw_wakeup);
    // Frozen again and back to background priority once the wake-up is over.
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    assert_eq!(act.throttled.get(&22732).copied(), Some(true));
}

#[test]
fn app_with_a_running_but_silent_audio_stream_is_never_capped_or_deprioritised() {
    // Roblox Studio in the background with a tool silencing its output: the stream runs, the
    // peak is zero. The tool renews its mute from inside Studio every 200 ms and the mute lapses
    // after 3 s without a renewal. Capped or at idle priority, Studio could not run that renewal
    // in time and bursts of sound got through.
    let mut engine =
        ContainmentEngine::new(PolicyConfig::default(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        776,
        make_proc(776, 776, "RobloxStudioBeta.exe", ProcessRole::NativeApp, 3000, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS),
    );
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(776);
    win.windowed_pids.insert(9000);
    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        776,
        AudioActivity {
            render_peak: 0.0,
            is_rendering_audio: false,
            has_active_unmuted_stream: true,
            is_capturing_audio: false,
        },
    );

    for t in (1_000..=120_000u64).step_by(1_000) {
        engine.step(t, &win, &procs, &audio, &mut act);
        assert!(!act.cpu_capped.get(&776).copied().unwrap_or(false), "capped at t={t}");
        assert!(!act.throttled.get(&776).copied().unwrap_or(false), "deprioritised at t={t}");
        assert!(!act.suspended.get(&776).copied().unwrap_or(false), "suspended at t={t}");
    }

    // Once the stream is closed it is an ordinary background window again.
    audio.by_pid.clear();
    for t in (121_000..=140_000u64).step_by(1_000) {
        engine.step(t, &win, &procs, &audio, &mut act);
    }
    assert_eq!(act.cpu_capped.get(&776).copied(), Some(true));
    assert_eq!(act.throttled.get(&776).copied(), Some(true));

    // And released within one step when the stream starts again.
    audio.by_pid.insert(
        776,
        AudioActivity { has_active_unmuted_stream: true, ..Default::default() },
    );
    engine.step(141_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.cpu_capped.get(&776).copied(), Some(false));
    assert_eq!(act.throttled.get(&776).copied(), Some(false));
}

#[test]
fn tray_music_app_freezes_and_compresses_gpu_with_heaps_and_never_heartbeat_wakes_gpu() {
    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 100;
    cfg.freeze_delay_ms = 20_000;
    cfg.enable_browser_mem_pressure = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        4700,
        make_proc(4700, 4700, "MusicPlayer.exe", ProcessRole::BrowserMain, 420, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        4701,
        make_proc(4701, 4700, "MusicPlayer.exe", ProcessRole::GpuProcess, 168, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        4702,
        make_proc(4702, 4700, "MusicPlayer.exe", ProcessRole::RendererActive, 230, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "editor.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(4700);

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9999);
    win.visible_pids.insert(9999);
    win.tray_windowed_pids.insert(4700);

    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        4700,
        AudioActivity {
            render_peak: 0.30,
            is_rendering_audio: true,
            has_active_unmuted_stream: true,
            is_capturing_audio: false,
        },
    );

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s = engine.step(22_000, &win, &procs, &audio, &mut act);

    // Main audio engine stays AudioOnly and completely unthrottled/unsuspended.
    let main = s.processes.iter().find(|p| p.pid == 4700).unwrap();
    assert_eq!(main.state, ContainmentState::AudioOnly);
    assert!(!act.suspended.get(&4700).copied().unwrap_or(false));
    assert!(!act.throttled.get(&4700).copied().unwrap_or(false));

    // GPU process freezes & cryo-compresses with GcPoolsAndHeaps (0 working-set trim!).
    let gpu = s.processes.iter().find(|p| p.pid == 4701).unwrap();
    assert_eq!(gpu.state, ContainmentState::Frozen);
    assert_eq!(act.suspended.get(&4701).copied(), Some(true));
    assert_eq!(
        act.cryo_scopes.get(&4701).copied(),
        Some(CryoScope::GcPoolsAndHeaps)
    );
    assert_eq!(act.trims.get(&4701).copied().unwrap_or(0), 0);

    // Over 2 minutes of TCP keep-alive pulses, Renderer wakes periodically but GPU stays frozen
    // continuously without ever waking/re-compressing.
    for t in (23_000..=150_000u64).step_by(500) {
        engine.step(t, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&4701).copied(), Some(true), "GPU woke at t={t}");
    }
    assert_eq!(act.cryo_calls.get(&4701).copied(), Some(1));
    assert!(act.cryo_calls.get(&4702).copied().unwrap_or(0) >= 5);

    // Tray click restores the window: GPU thaws FIRST before the renderer.
    act.thaw_order.clear();
    win.tray_windowed_pids.remove(&4700);
    win.windowed_pids.insert(4700);
    win.visible_pids.insert(4700);
    win.foreground_pid = Some(4700);
    engine.step(151_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&4701).copied(), Some(false));
    assert_eq!(act.suspended.get(&4702).copied(), Some(false));
    assert_eq!(act.thaw_order.first().copied(), Some(4701));
}

#[test]
fn universal_gpu_rule_skips_visible_or_busy_gpu_and_freezes_quiet_hidden_gpu() {
    let mut cfg = PolicyConfig::default();
    cfg.freeze_delay_ms = 20_000;
    cfg.enable_browser_mem_pressure = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        1000,
        make_proc(1000, 1000, "UnknownChromiumApp.exe", ProcessRole::BrowserMain, 180, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        1001,
        make_proc(1001, 1000, "UnknownChromiumApp.exe", ProcessRole::GpuProcess, 190, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        1002,
        make_proc(1002, 1000, "UnknownChromiumApp.exe", ProcessRole::RendererActive, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(1000);
    win.windowed_pids.insert(9000);
    win.visible_pids.insert(1000);
    win.visible_pids.insert(9000);
    let audio = AudioSnapshot::default();

    // Unfocused but visible on screen -> GPU never freezes.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(30_000, &win, &procs, &audio, &mut act);
    assert!(!act.suspended.get(&1001).copied().unwrap_or(false));

    // Hidden, but GPU is actively burning 30 ms/s (e.g. background WebGL/video decode) -> never freezes.
    win.visible_pids.remove(&1000);
    for t in (31_000..=60_000u64).step_by(1_000) {
        procs.by_pid.get_mut(&1001).unwrap().cpu_time_100ns += 300_000;
        engine.step(t, &win, &procs, &audio, &mut act);
        assert!(!act.suspended.get(&1001).copied().unwrap_or(false), "busy GPU froze at t={t}");
    }

    // Quiet GPU, but the page itself is playing sound (a video in a hidden browser): the next
    // video would set up its decoder in the GPU process, so it stays awake.
    let playing = AudioActivity {
        render_peak: 0.25,
        is_rendering_audio: true,
        has_active_unmuted_stream: true,
        is_capturing_audio: false,
    };
    let mut web_audio = AudioSnapshot::default();
    web_audio.by_pid.insert(1002, playing);
    for t in (61_000..=90_000u64).step_by(1_000) {
        engine.step(t, &win, &procs, &web_audio, &mut act);
        assert!(!act.suspended.get(&1001).copied().unwrap_or(false), "GPU froze under web audio at t={t}");
    }

    // Sound from the app's own main process (a native player) does not hold the GPU awake.
    let mut native_audio = AudioSnapshot::default();
    native_audio.by_pid.insert(1000, playing);
    engine.step(91_000, &win, &procs, &native_audio, &mut act);
    engine.step(93_000, &win, &procs, &native_audio, &mut act);
    assert_eq!(act.suspended.get(&1001).copied(), Some(true));
    assert_eq!(
        act.cryo_scopes.get(&1001).copied(),
        Some(CryoScope::GcPoolsAndHeaps)
    );

    // Silence: still frozen.
    engine.step(95_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&1001).copied(), Some(true));
}

#[test]
fn gpu_self_protection_quarantines_on_replacement_spawn_crash_and_main_window_hang() {
    // 1. Replacement GPU process spawned while frozen -> thaw immediately & quarantine.
    {
        let mut cfg = PolicyConfig::default();
        cfg.enable_browser_mem_pressure = false;
        let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
        let mut act = RecordingActuator::default();

        let mut procs = ProcessSnapshot::default();
        procs.by_pid.insert(
            600,
            make_proc(600, 600, "SpawnsSecondGpu.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            601,
            make_proc(601, 600, "SpawnsSecondGpu.exe", ProcessRole::GpuProcess, 150, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            900,
            make_proc(900, 900, "editor.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
        );
        let mut win = WindowSnapshot::default();
        win.foreground_pid = Some(900);
        win.windowed_pids.insert(600);
        win.windowed_pids.insert(900);
        let audio = AudioSnapshot::default();

        engine.step(1_000, &win, &procs, &audio, &mut act);
        engine.step(25_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&601).copied(), Some(true));

        // App spawns a replacement GPU PID 602 while 601 is frozen.
        procs.by_pid.insert(
            602,
            make_proc(602, 600, "SpawnsSecondGpu.exe", ProcessRole::GpuProcess, 140, NORMAL_PRIORITY_CLASS),
        );
        engine.step(26_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&601).copied(), Some(false));
        assert!(engine.is_gpu_freeze_quarantined(600, "SpawnsSecondGpu.exe"));

        // Neither GPU is ever frozen again even minutes later.
        engine.step(90_000, &win, &procs, &audio, &mut act);
        assert!(!act.suspended.get(&601).copied().unwrap_or(false));
        assert!(!act.suspended.get(&602).copied().unwrap_or(false));
    }

    // 2. Frozen or recently-thawed GPU dies while main stays alive -> quarantine; full app close does NOT quarantine.
    {
        let mut cfg = PolicyConfig::default();
        cfg.enable_browser_mem_pressure = false;
        let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
        let mut act = RecordingActuator::default();

        let mut procs = ProcessSnapshot::default();
        procs.by_pid.insert(
            700,
            make_proc(700, 700, "KillsGpu.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            701,
            make_proc(701, 700, "KillsGpu.exe", ProcessRole::GpuProcess, 150, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            800,
            make_proc(800, 800, "NormalClose.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            801,
            make_proc(801, 800, "NormalClose.exe", ProcessRole::GpuProcess, 150, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            900,
            make_proc(900, 900, "editor.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
        );
        let mut win = WindowSnapshot::default();
        win.foreground_pid = Some(900);
        for p in [700, 800, 900] {
            win.windowed_pids.insert(p);
        }
        let audio = AudioSnapshot::default();

        engine.step(1_000, &win, &procs, &audio, &mut act);
        engine.step(25_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&701).copied(), Some(true));
        assert_eq!(act.suspended.get(&801).copied(), Some(true));

        // 701 dies while 700 stays alive -> quarantined. 800 & 801 both exit -> NOT quarantined.
        procs.by_pid.remove(&701);
        procs.by_pid.remove(&800);
        procs.by_pid.remove(&801);
        engine.step(26_000, &win, &procs, &audio, &mut act);
        assert!(engine.is_gpu_freeze_quarantined(700, "KillsGpu.exe"));
        assert!(!engine.is_gpu_freeze_quarantined(800, "NormalClose.exe"));

        // Replacement GPU 702 for KillsGpu.exe is left alone forever.
        procs.by_pid.insert(
            702,
            make_proc(702, 700, "KillsGpu.exe", ProcessRole::GpuProcess, 150, NORMAL_PRIORITY_CLASS),
        );
        engine.step(27_000, &win, &procs, &audio, &mut act);
        engine.step(90_000, &win, &procs, &audio, &mut act);
        assert!(!act.suspended.get(&702).copied().unwrap_or(false));
    }

    // 3. Main window hangs while GPU is frozen -> 2 consecutive failed probes thaw GPU & quarantine.
    {
        let mut cfg = PolicyConfig::default();
        cfg.enable_browser_mem_pressure = false;
        let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
        let mut act = RecordingActuator::default();

        let mut procs = ProcessSnapshot::default();
        procs.by_pid.insert(
            1100,
            make_proc(1100, 1100, "HangsMain.exe", ProcessRole::BrowserMain, 120, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            1101,
            make_proc(1101, 1100, "HangsMain.exe", ProcessRole::GpuProcess, 150, NORMAL_PRIORITY_CLASS),
        );
        procs.by_pid.insert(
            900,
            make_proc(900, 900, "editor.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
        );
        let mut win = WindowSnapshot::default();
        win.foreground_pid = Some(900);
        win.windowed_pids.insert(1100);
        win.windowed_pids.insert(900);
        let audio = AudioSnapshot::default();

        engine.step(1_000, &win, &procs, &audio, &mut act);
        engine.step(25_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&1101).copied(), Some(true));

        // Single brief blip followed by responsive recovery must NOT false-quarantine.
        act.unresponsive_roots.insert(1100);
        engine.step(27_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&1101).copied(), Some(true));
        act.unresponsive_roots.remove(&1100);
        engine.step(29_000, &win, &procs, &audio, &mut act);
        assert!(!engine.is_gpu_freeze_quarantined(1100, "HangsMain.exe"));

        // Sustained hang (2 consecutive failed probes) -> immediately thaws GPU & quarantines.
        act.unresponsive_roots.insert(1100);
        engine.step(31_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&1101).copied(), Some(true));
        engine.step(33_000, &win, &procs, &audio, &mut act);
        assert_eq!(act.suspended.get(&1101).copied(), Some(false));
        assert!(engine.is_gpu_freeze_quarantined(1100, "HangsMain.exe"));

        act.unresponsive_roots.remove(&1100);
        engine.step(90_000, &win, &procs, &audio, &mut act);
        assert!(!act.suspended.get(&1101).copied().unwrap_or(false));
    }
}

#[test]
fn urgent_wake_thaws_gpu_before_renderer_for_show_overlay_and_uncover_without_blocking_on_bg_tabs() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_browser_mem_pressure = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        200,
        make_proc(200, 200, "Browser.exe", ProcessRole::BrowserMain, 160, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        201,
        make_proc(201, 200, "Browser.exe", ProcessRole::GpuProcess, 180, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        202,
        make_proc(202, 200, "Browser.exe", ProcessRole::RendererActive, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        203,
        make_proc(203, 200, "Browser.exe", ProcessRole::RendererBackground, 90, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        900,
        make_proc(900, 900, "editor.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    // Start with the browser focused so tab 203 is recorded as a genuine background tab, then hide it.
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(200);
    win.windowed_pids.insert(200);
    win.visible_pids.insert(200);
    win.windowed_pids.insert(900);
    let audio = AudioSnapshot::default();
    engine.step(500, &win, &procs, &audio, &mut act);

    win.foreground_pid = Some(900);
    win.windowed_pids.remove(&200);
    win.visible_pids.remove(&200);
    win.visible_pids.insert(900);
    win.tray_windowed_pids.insert(200);

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(12_000, &win, &procs, &audio, &mut act);
    engine.step(25_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&201).copied(), Some(true));
    assert_eq!(act.suspended.get(&202).copied(), Some(true));
    assert_eq!(act.suspended.get(&203).copied(), Some(true));

    // App opens a non-foreground overlay/notification (`EVENT_OBJECT_SHOW` for PID 200):
    // urgent_wake_for_pids thaws GPU FIRST, then active renderer, without stalling on bg tab 203.
    act.thaw_order.clear();
    let woken = engine.urgent_wake_for_pids(&[200], 25_100, &mut act);
    assert_eq!(woken, 2);
    assert_eq!(act.thaw_order, vec![201, 202]);
    assert_eq!(act.suspended.get(&201).copied(), Some(false));
    assert_eq!(act.suspended.get(&202).copied(), Some(false));
    assert_eq!(act.suspended.get(&203).copied(), Some(true));
    assert_eq!(
        act.browser_mem_pressure_mode.get(&200).copied(),
        Some(focusgate_shared::MEM_PRESSURE_OFF)
    );
    assert_eq!(
        act.gfx_modes.get(&201).copied(),
        Some(GfxGateMode::Passthrough)
    );

    // Subsequent step while unfocused still keeps it awake during the repaint window.
    engine.step(25_300, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&201).copied(), Some(false));

    // Re-freeze, then test restore_all_tracked (clean FocusGate exit) wakes frozen GPU.
    engine.step(30_000, &win, &procs, &audio, &mut act);
    engine.step(55_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&201).copied(), Some(true));
    act.thaw_order.clear();
    engine.restore_all_tracked(56_000, &mut act);
    assert!(act.thaw_order.contains(&201));
    assert!(!act.suspended.get(&201).copied().unwrap_or(false));
}

#[test]
fn cryo_heap_signature_parsers_validate_nt_and_segment_heaps() {
    use focusgate_core::cryo::{parse_nt_heap_segment_owner, parse_segment_heap_signature};

    let mut nt_hdr = [0u8; 0x38];
    nt_hdr[0x10..0x14].copy_from_slice(&0xFFEE_FFEEu32.to_le_bytes());
    nt_hdr[0x28..0x30].copy_from_slice(&0x0000_0200_0000_0000u64.to_le_bytes());
    nt_hdr[0x30..0x38].copy_from_slice(&0x0000_0200_1000_0000u64.to_le_bytes());
    assert_eq!(
        parse_nt_heap_segment_owner(&nt_hdr, 0x0000_0200_1000_0000),
        Some(0x0000_0200_0000_0000)
    );
    assert_eq!(
        parse_nt_heap_segment_owner(&nt_hdr, 0x0000_0200_2000_0000),
        None
    );

    let mut seg_hdr = [0u8; 0x20];
    seg_hdr[0x10..0x14].copy_from_slice(&0xDDEE_DDEEu32.to_le_bytes());
    assert!(parse_segment_heap_signature(&seg_hdr));
    seg_hdr[0x10] = 0;
    assert!(!parse_segment_heap_signature(&seg_hdr));
}

#[test]
fn idle_instant_process_classifies_as_renderer_background_while_normal_stays_active() {
    let cmd = r#""chrome.exe" --type=renderer --instant-process --lang=en-US"#;
    assert_eq!(
        classify_process_role(cmd, IDLE_PRIORITY_CLASS, true),
        (ProcessRole::RendererBackground, true)
    );
    assert_eq!(
        classify_process_role(cmd, NORMAL_PRIORITY_CLASS, true),
        (ProcessRole::RendererActive, false)
    );
}

#[test]
fn focused_browser_freezes_idle_extensions_and_bg_renderers_while_keeping_visible_tab_and_oopif_active()
{
    let cfg = with_classic_timings(PolicyConfig::default());
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 280, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::GpuProcess, 240, NORMAL_PRIORITY_CLASS),
    );
    // Visible tab main frame + visible cross-site OOPIF (both NORMAL priority -> RendererActive).
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::RendererActive, 450, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "chrome.exe", ProcessRole::RendererActive, 120, NORMAL_PRIORITY_CLASS),
    );
    // Background tab + preloaded hidden NTP (IDLE priority -> RendererBackground).
    procs.by_pid.insert(
        104,
        make_proc(104, 100, "chrome.exe", ProcessRole::RendererBackground, 320, IDLE_PRIORITY_CLASS),
    );
    // Extensions: idle SW (IDLE) and offscreen-document extension (NORMAL, idle CPU).
    procs.by_pid.insert(
        105,
        make_proc(105, 100, "chrome.exe", ProcessRole::Extension, 180, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        106,
        make_proc(106, 100, "chrome.exe", ProcessRole::Extension, 150, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Before 5s settle delay: nothing frozen yet.
    engine.step(4_500, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.is_empty());

    // After 5s settle delay: bg tab (104) + both extensions (105, 106) freeze via IPC-wake +
    // GcPoolsAndHeaps, while visible tab (102) + visible OOPIF (103) stay Active.
    let s = engine.step(6_500, &win, &procs, &audio, &mut act);
    for awake in [100u32, 101, 102, 103] {
        assert_eq!(s.processes.iter().find(|p| p.pid == awake).unwrap().state, ContainmentState::Active);
        assert!(!act.suspended.get(&awake).copied().unwrap_or(false));
    }
    for frozen in [104u32, 105, 106] {
        assert_eq!(s.processes.iter().find(|p| p.pid == frozen).unwrap().state, ContainmentState::Frozen);
        assert!(act.ipc_frozen.contains(&frozen));
        assert!(!act.raw_suspended_calls.contains(&frozen));
        assert_eq!(act.cryo_scopes.get(&frozen).copied(), Some(CryoScope::GcPoolsAndHeaps));
        assert_eq!(act.trims.get(&frozen).copied().unwrap_or(0), 0);
        assert_eq!(act.ws_cap_bytes.get(&frozen).copied().flatten(), None);
        assert_eq!(act.cpu_capped.get(&frozen).copied().unwrap_or(false), false);
    }
    assert_eq!(s.total_cryo_stored_bytes, 3 * 12 * 1024 * 1024);
}

#[test]
fn ipc_wake_adaptive_backoff_suppresses_chatty_thrash_while_allowing_periodic_sw_pings() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 200, NORMAL_PRIORITY_CLASS),
    );
    // 201 = chatty extension; 202 = quiet extension waking every 30s on Chrome SW keep-alive ping.
    procs.by_pid.insert(
        201,
        make_proc(201, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        202,
        make_proc(202, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    // Cold freeze both at t=6s.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(6_500, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201));
    assert!(act.ipc_frozen.contains(&202));

    // Chatty extension 201 wakes 2s after freeze -> re-freezes after 2.5s settle -> wakes again 1s later.
    act.simulate_ipc_wake(201, 8_500);
    engine.step(9_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));
    // Re-freezes after 2.5s quiet settle (first wake does not trigger long backoff).
    engine.step(11_600, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201));

    // Second short wake within 30s -> triggers exponential backoff (20s).
    act.simulate_ipc_wake(201, 12_500);
    engine.step(13_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));
    // Still awake 15s later (during 20s backoff), while quiet ext 202 stays frozen.
    engine.step(28_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));
    assert!(act.ipc_frozen.contains(&202));

    // Even AFTER the 20s backoff expires, ongoing low-CPU periodic IPC traffic (io_write_bytes
    // incrementing every 1s) keeps chatty ext 201 continuously awake with zero re-freeze blips!
    for sec in 0..8u64 {
        procs.by_pid.get_mut(&201).unwrap().io_write_bytes += 512;
        engine.step(33_000 + sec * 1_000, &win, &procs, &audio, &mut act);
        assert!(!act.ipc_frozen.contains(&201));
    }

    // Meanwhile quiet extension 202 receives Chrome's 30s SW ping at t=36.5s (frozen for 30s >= 15s).
    act.simulate_ipc_wake(202, 41_500);
    engine.step(42_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&202));
    // Re-freezes cleanly after 2.5s settle with zero backoff!
    engine.step(44_600, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&202));
    // And after another 30s ping at t=74.6s it STILL re-freezes after 2.5s without backoff.
    act.simulate_ipc_wake(202, 74_600);
    engine.step(75_000, &win, &procs, &audio, &mut act);
    engine.step(77_600, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&202));
}

/// Measured on a real browser: extension processes that woke 12 s and then 6 s after being
/// paused were compressed and restored in a loop. The second short pause must start the backoff.
#[test]
fn helper_woken_after_short_pauses_is_left_running_instead_of_paused_in_a_loop() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        201,
        make_proc(201, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(6_500, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201));

    // Woken 12 s after the pause: one wake alone changes nothing, it is paused again.
    act.simulate_ipc_wake(201, 18_500);
    engine.step(19_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));
    engine.step(21_600, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201));

    // Woken again 6 s later: the second short pause in a row. It stays running for the backoff.
    act.simulate_ipc_wake(201, 27_600);
    engine.step(28_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));
    engine.step(30_600, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));
    engine.step(45_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));

    // Once the 20 s backoff is over and it is still quiet, it is paused again.
    engine.step(48_000, &win, &procs, &audio, &mut act);
    engine.step(51_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201));
}

#[test]
fn frozen_in_use_process_is_let_run_once_a_minute_so_its_own_timers_fire() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 200, NORMAL_PRIORITY_CLASS),
    );
    // 201 polls on a timer (does I/O whenever it runs); 202 has nothing to do.
    procs.by_pid.insert(
        201,
        make_proc(201, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        202,
        make_proc(202, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(6_500, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201) && act.ipc_frozen.contains(&202));

    // Nothing talks to either of them: they stay frozen for the first minute...
    engine.step(60_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201) && act.ipc_frozen.contains(&202));
    // ...then both are let run so their timers can fire.
    engine.step(66_600, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201) && !act.ipc_frozen.contains(&202));

    // 201's timer fires and it talks to the network; 202 does nothing.
    procs.by_pid.get_mut(&201).unwrap().io_write_bytes += 4_096;
    engine.step(67_600, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201));
    // Both go back to sleep once quiet for the short settle time.
    engine.step(70_300, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&202), "idle process re-freezes after its wake-up");
    engine.step(73_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201), "polling process re-freezes once its poll is done");

    // The one that did work is woken again a minute later; the idle one waits twice as long.
    engine.step(133_500, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&201), "polling process keeps its one-minute cadence");
    assert!(act.ipc_frozen.contains(&202), "idle process is left frozen for longer");
    procs.by_pid.get_mut(&201).unwrap().io_write_bytes += 4_096;
    engine.step(134_500, &win, &procs, &audio, &mut act);
    engine.step(135_500, &win, &procs, &audio, &mut act);
    engine.step(138_500, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&201));
    engine.step(189_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&202), "still inside the doubled gap");
    engine.step(191_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&202), "woken after the doubled gap");
}

#[test]
fn ipc_self_protection_quarantines_abnormal_exit_and_window_hang_but_ignores_clean_zero_exit() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "browserA.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "browserA.exe", ProcessRole::RendererActive, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "browserA.exe", ProcessRole::RendererBackground, 150, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "browserA.exe", ProcessRole::RendererBackground, 150, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        104,
        make_proc(104, 100, "browserA.exe", ProcessRole::Extension, 140, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        105,
        make_proc(105, 100, "browserA.exe", ProcessRole::Extension, 140, IDLE_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(7_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&102));
    assert!(act.ipc_frozen.contains(&103));
    assert!(act.ipc_frozen.contains(&104));
    assert!(act.ipc_frozen.contains(&105));

    // 1. Clean exit code 0 (user closed tab 102) must NOT quarantine RendererBackground.
    procs.by_pid.remove(&102);
    act.dead_exit_codes.insert(102, 0);
    engine.step(8_000, &win, &procs, &audio, &mut act);
    assert!(!engine.is_ipc_freeze_quarantined(100, "browserA.exe", ProcessRole::RendererBackground));
    assert!(act.ipc_frozen.contains(&103));

    // 2. Abnormal non-zero exit code on Extension 104 (e.g. RESULT_CODE_HUNG / crash) quarantines
    //    (root=100, exe="browserA.exe", Extension) and immediately thaws sibling Extension 105!
    procs.by_pid.remove(&104);
    act.dead_exit_codes.insert(104, 0xC000_0005);
    engine.step(9_000, &win, &procs, &audio, &mut act);
    assert!(engine.is_ipc_freeze_quarantined(100, "browserA.exe", ProcessRole::Extension));
    assert!(!act.ipc_frozen.contains(&105));
    assert_eq!(act.suspended.get(&105).copied(), Some(false));
    // RendererBackground 103 is unaffected by Extension-only quarantine.
    assert!(act.ipc_frozen.contains(&103));

    // 3. Two consecutive unresponsive host window probes quarantine ALL IPC-freezing for root 100
    //    and immediately thaw remaining background renderer 103.
    act.unresponsive_roots.insert(100);
    engine.step(11_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&103)); // strike 1
    engine.step(13_000, &win, &procs, &audio, &mut act);
    assert!(engine.is_ipc_freeze_quarantined(100, "browserA.exe", ProcessRole::RendererBackground));
    assert!(!act.ipc_frozen.contains(&103));
    assert_eq!(act.suspended.get(&103).copied(), Some(false));
}

#[test]
fn ipc_freeze_respects_busy_cpu_active_download_clipboard_throttle_mode_and_clean_exit() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 200, NORMAL_PRIORITY_CLASS),
    );
    // 102 = busy extension, 103 = clipboard owner extension, 104 = idle extension
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        104,
        make_proc(104, 100, "chrome.exe", ProcessRole::Extension, 120, IDLE_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    win.clipboard_owner_pid = Some(103);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Burn >= 15 ms/s CPU on 102 across ticks.
    for k in 1..=7u64 {
        procs.by_pid.get_mut(&102).unwrap().cpu_time_100ns += 250_000; // 25ms per 1s
        engine.step(1_000 + k * 1_000, &win, &procs, &audio, &mut act);
    }
    assert!(!act.ipc_frozen.contains(&102), "busy extension must stay awake");
    assert!(!act.ipc_frozen.contains(&103), "clipboard owner must stay awake");
    assert!(act.ipc_frozen.contains(&104), "idle extension should freeze");

    // Active browser download wakes frozen extension 104 immediately.
    procs.active_browser_download = true;
    engine.step(9_000, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&104));
    assert_eq!(act.suspended.get(&104).copied(), Some(false));

    // Download finishes -> re-freezes cleanly.
    procs.active_browser_download = false;
    engine.step(10_000, &win, &procs, &audio, &mut act);
    engine.step(13_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&104));

    // Switching to Throttle mode wakes IPC-frozen extension and keeps it Active (never throttled).
    engine.mode = EnforceMode::Throttle;
    let st = engine.step(14_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&104).copied(), Some(false));
    assert_eq!(act.throttled.get(&104).copied().unwrap_or(false), false);
    assert_eq!(st.processes.iter().find(|p| p.pid == 104).unwrap().state, ContainmentState::Active);

    // Switching back to Full and calling restore_all_tracked leaves everything running.
    engine.mode = EnforceMode::Full;
    engine.step(15_000, &win, &procs, &audio, &mut act);
    engine.step(18_000, &win, &procs, &audio, &mut act);
    assert!(
        !act.ipc_frozen.contains(&104),
        "woken early twice in a row: the next pause waits 20 s"
    );
    engine.step(35_000, &win, &procs, &audio, &mut act);
    engine.step(38_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&104));
    engine.restore_all_tracked(39_000, &mut act);
    assert!(!act.ipc_frozen.contains(&104));
    assert!(!act.suspended.get(&104).copied().unwrap_or(false));
}

#[test]
fn failed_ipc_capture_rolls_back_and_backs_off_without_raw_suspend() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    act.ipc_freeze_deny_pids.insert(102);

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 200, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::Extension, 140, IDLE_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let s = engine.step(7_000, &win, &procs, &audio, &mut act);
    assert_eq!(s.processes.iter().find(|p| p.pid == 102).unwrap().state, ContainmentState::Active);
    assert!(!act.suspended.get(&102).copied().unwrap_or(false));
    assert!(act.raw_suspended_calls.is_empty());

    // Once capture succeeds after the 5s retry backoff + 5s settle, it freezes cleanly.
    act.ipc_freeze_deny_pids.remove(&102);
    engine.step(12_500, &win, &procs, &audio, &mut act);
    assert!(!act.ipc_frozen.contains(&102));
    engine.step(18_000, &win, &procs, &audio, &mut act);
    assert!(act.ipc_frozen.contains(&102));
}

#[test]
fn empty_page_release_is_on_by_default_and_when_off_only_ever_lists_running_processes() {
    let mut cfg = PolicyConfig::default();
    assert!(cfg.release_empty_pages, "release_empty_pages is on by default");
    cfg.release_empty_pages = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    let mut tab = make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 350, NORMAL_PRIORITY_CLASS);
    tab.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(101, tab);
    procs.by_pid.insert(
        200,
        make_proc(200, 200, "editor.exe", ProcessRole::NativeApp, 80, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    win.windowed_pids.insert(200);
    let audio = AudioSnapshot::default();

    // Switch off: nothing is ever listed.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    assert!(act.empty_release_targets.is_empty());

    // Switch on: the page process of the browser in front is listed, and only that. The
    // browser's own window process and an ordinary app are not page processes.
    engine.config.release_empty_pages = true;
    engine.step(2_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.empty_release_targets, vec![101]);
    engine.step(600_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.empty_release_targets, vec![101]);

    // Switching off clears the list on the next tick.
    engine.config.release_empty_pages = false;
    engine.step(601_000, &win, &procs, &audio, &mut act);
    assert!(act.empty_release_targets.is_empty());

    // Watch-only mode never lists anything either.
    engine.config.release_empty_pages = true;
    engine.mode = EnforceMode::Observe;
    engine.step(602_000, &win, &procs, &audio, &mut act);
    assert!(act.empty_release_targets.is_empty());
}

#[test]
fn empty_page_release_never_targets_a_process_that_is_or_will_be_stopped() {
    use focusgate_core::engine::empty_release_eligible;
    use ContainmentState::*;
    let tab = ProcessRole::RendererActive;
    for running in [Active, AudioOnly, Throttled] {
        for also_running in [Active, AudioOnly, Throttled] {
            assert!(empty_release_eligible(tab, running, also_running));
            assert!(empty_release_eligible(ProcessRole::RendererBackground, running, also_running));
            assert!(empty_release_eligible(ProcessRole::Extension, running, also_running));
            for other in [
                ProcessRole::BrowserMain,
                ProcessRole::GpuProcess,
                ProcessRole::AudioService,
                ProcessRole::NetworkService,
                ProcessRole::Utility,
                ProcessRole::NativeApp,
            ] {
                assert!(!empty_release_eligible(other, running, also_running), "{other:?}");
            }
        }
        for stopped in [Trimmed, Frozen] {
            assert!(!empty_release_eligible(tab, running, stopped), "about to be stopped");
            assert!(!empty_release_eligible(tab, stopped, running), "still stopped");
        }
    }
}

#[test]
fn live_cryo_is_off_by_default_and_switch_off_restores_and_detaches() {
    let cfg = PolicyConfig::default();
    assert!(!cfg.compress_live_tabs, "compress_live_tabs must default to false");
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    let mut tab = make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 350, NORMAL_PRIORITY_CLASS);
    tab.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(101, tab);

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    // With default switch off, even 60s of quiet must never attach or compress.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(65_000, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_attached.is_empty());
    assert!(act.live_cryo_attach_attempts.is_empty());

    // Turn switch on -> compresses after quiet window.
    engine.config.compress_live_tabs = true;
    engine.step(66_000, &win, &procs, &audio, &mut act);
    assert!(!act.live_cryo_attached.contains(&101));
    let s_on = engine.step(66_000 + LIVE_CRYO_QUIET_MS + 1_000, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_attached.contains(&101));
    assert_eq!(act.live_cryo_compress_calls.get(&101).copied(), Some(1));
    assert_eq!(s_on.total_live_cryo_attached, 1);

    // Turning switch off restores and detaches every process on the very next tick.
    engine.config.compress_live_tabs = false;
    let s_off = engine.step(66_000 + LIVE_CRYO_QUIET_MS + 2_000, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_attached.is_empty());
    assert!(act.live_cryo_detach_all_calls >= 1);
    assert_eq!(s_off.total_live_cryo_attached, 0);
    assert_eq!(s_off.total_live_cryo_compressed_bytes, 0);
    assert_eq!(s_off.total_live_cryo_store_bytes, 0);
}

#[test]
fn live_cryo_respects_quiet_time_and_proactively_restores_on_hover_cursor_focus_key_and_tab_switch() {
    let mut cfg = PolicyConfig::default();
    cfg.compress_live_tabs = true;
    cfg.respect_visible_windows = true;
    cfg.manage_background_browser_tabs = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 180, NORMAL_PRIORITY_CLASS),
    );
    let mut tab_fg = make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 320, NORMAL_PRIORITY_CLASS);
    tab_fg.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(101, tab_fg);
    let mut tab_bg = make_proc(102, 100, "chrome.exe", ProcessRole::RendererBackground, 280, IDLE_PRIORITY_CLASS);
    tab_bg.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(102, tab_bg);
    procs.by_pid.insert(
        900,
        make_proc(900, 900, "editor.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.hovered_pid = Some(100);
    win.cursor_pos = (400, 400);
    win.last_input_tick = 100;
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    win.windowed_pids.insert(900);
    win.visible_pids.insert(900);
    let audio = AudioSnapshot::default();

    // T=1s: initial input on foreground browser -> quiet timer starts at 1s.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Before LIVE_CRYO_QUIET_MS (20s): must not compress.
    engine.step(1_000 + LIVE_CRYO_QUIET_MS - 1_000, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_attached.is_empty());

    // After quiet window: compresses foreground tab.
    engine.step(1_000 + LIVE_CRYO_QUIET_MS + 500, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_attached.contains(&101));
    assert_eq!(act.live_cryo_compress_calls.get(&101).copied(), Some(1));

    // 1) Cursor moves by 1 pixel -> proactively restores without waiting for a fault.
    win.cursor_pos = (401, 400);
    engine.step(23_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_thaw_calls.get(&101).copied(), Some(1));

    // Wait quiet + recompress interval -> compresses again.
    let t_re = 23_000 + LIVE_CRYO_RECOMPRESS_INTERVAL_MS.max(LIVE_CRYO_QUIET_MS) + 1_000;
    engine.step(t_re, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_compress_calls.get(&101).copied(), Some(2));

    // 2) Keydown arrives (last_input_tick advances) -> proactively restores.
    win.last_input_tick = 200;
    engine.step(t_re + 500, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_thaw_calls.get(&101).copied(), Some(2));

    // 3) Switch focus away to editor -> unfocused browser compresses after LIVE_CRYO_UNFOCUSED_QUIET_MS.
    win.foreground_pid = Some(900);
    win.hovered_pid = Some(900);
    win.cursor_pos = (900, 400);
    let t_unfoc = t_re + 1_000;
    engine.step(t_unfoc, &win, &procs, &audio, &mut act);
    let t_unfoc_comp = t_unfoc + LIVE_CRYO_RECOMPRESS_INTERVAL_MS.max(LIVE_CRYO_UNFOCUSED_QUIET_MS) + 1_000;
    engine.step(t_unfoc_comp, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_compress_calls.get(&101).copied(), Some(3));

    // 4) Hover enters browser window -> proactively restores before click or scroll.
    win.hovered_pid = Some(100);
    engine.step(t_unfoc_comp + 200, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_thaw_calls.get(&101).copied(), Some(3));

    // Leave hover, let compress again, then bring browser to foreground -> proactively restores.
    win.hovered_pid = Some(900);
    let t_unfoc2 = t_unfoc_comp + 1_000;
    engine.step(t_unfoc2, &win, &procs, &audio, &mut act);
    let t_unfoc2_comp = t_unfoc2 + LIVE_CRYO_RECOMPRESS_INTERVAL_MS + 1_000;
    engine.step(t_unfoc2_comp, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_compress_calls.get(&101).copied(), Some(4));

    win.foreground_pid = Some(100);
    engine.step(t_unfoc2_comp + 200, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_thaw_calls.get(&101).copied(), Some(4));

    // 5) Background tab 102 promoted to foreground tab -> proactively restores 102.
    assert!(act.live_cryo_attached.contains(&102));
    let before_102_thaws = act.live_cryo_thaw_calls.get(&102).copied().unwrap_or(0);
    let p102 = procs.by_pid.get_mut(&102).unwrap();
    p102.role = ProcessRole::RendererActive;
    p102.priority_class = NORMAL_PRIORITY_CLASS;
    engine.step(t_unfoc2_comp + 400, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_thaw_calls.get(&102).copied().unwrap_or(0) > before_102_thaws);
}

#[test]
fn live_cryo_detaches_cleanly_before_freeze_takeover_one_owner_per_page() {
    let mut cfg = PolicyConfig::default();
    cfg.compress_live_tabs = true;
    cfg.respect_visible_windows = true;
    cfg.freeze_delay_ms = 15_000;
    cfg.enable_browser_mem_pressure = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 180, NORMAL_PRIORITY_CLASS),
    );
    let mut tab = make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 350, NORMAL_PRIORITY_CLASS);
    tab.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(101, tab);
    procs.by_pid.insert(
        900,
        make_proc(900, 900, "editor.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(900);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    win.windowed_pids.insert(900);
    win.visible_pids.insert(900);
    let audio = AudioSnapshot::default();

    // Unfocused visible browser -> stays running and gets live-compressed after unfocused quiet window.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(1_000 + LIVE_CRYO_UNFOCUSED_QUIET_MS + 1_000, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_attached.contains(&101));
    assert!(!act.suspended.get(&101).copied().unwrap_or(false));

    // Browser becomes covered/hidden -> after freeze_delay_ms it transitions to Frozen.
    // Live-cryo MUST detach strictly BEFORE suspend/frozen cryo runs (one owner per page).
    win.visible_pids.remove(&100);
    act.action_log.clear();
    engine.step(15_000, &win, &procs, &audio, &mut act);
    engine.step(32_000, &win, &procs, &audio, &mut act);

    assert!(!act.live_cryo_attached.contains(&101));
    assert_eq!(act.suspended.get(&101).copied(), Some(true));
    let detach_idx = act
        .action_log
        .iter()
        .position(|&(pid, ev)| pid == 101 && ev == "live_detach")
        .expect("live_detach must occur before freeze");
    let suspend_idx = act
        .action_log
        .iter()
        .position(|&(pid, ev)| pid == 101 && (ev == "suspend" || ev == "ipc_freeze"))
        .expect("freeze must occur");
    assert!(
        detach_idx < suspend_idx,
        "live_detach ({detach_idx}) must precede freeze ({suspend_idx}): {:?}",
        act.action_log
    );
}

#[test]
fn live_cryo_attach_failure_backs_off_exponentially_without_per_tick_retries() {
    let mut cfg = PolicyConfig::default();
    cfg.compress_live_tabs = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    act.live_cryo_deny_attach_pids.insert(101);

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 180, NORMAL_PRIORITY_CLASS),
    );
    let mut tab = make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 300, NORMAL_PRIORITY_CLASS);
    tab.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(101, tab);

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    let t_first = 1_000 + LIVE_CRYO_QUIET_MS + 1_000;
    engine.step(t_first, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_attach_attempts.get(&101).copied(), Some(1));

    // For the next 59 seconds (ticking every 1s), must NOT retry.
    for sec in 1..60u64 {
        engine.step(t_first + sec * 1_000, &win, &procs, &audio, &mut act);
    }
    assert_eq!(act.live_cryo_attach_attempts.get(&101).copied(), Some(1));

    // At +60s, retries once (failure #2 -> 120s backoff).
    let t_second = t_first + 60_000;
    engine.step(t_second, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_attach_attempts.get(&101).copied(), Some(2));

    // At +119s after failure #2, still backed off.
    engine.step(t_second + 119_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_attach_attempts.get(&101).copied(), Some(2));

    // Once attach succeeds after 120s backoff, attaches and compresses.
    act.live_cryo_deny_attach_pids.remove(&101);
    engine.step(t_second + 121_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.live_cryo_attach_attempts.get(&101).copied(), Some(3));
    assert!(act.live_cryo_attached.contains(&101));
    assert_eq!(act.live_cryo_compress_calls.get(&101).copied(), Some(1));
}

#[test]
fn live_cryo_excludes_non_chromium_and_non_renderer_roles_and_skips_playing_video() {
    let mut cfg = PolicyConfig::default();
    cfg.compress_live_tabs = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        101,
        make_proc(101, 100, "chrome.exe", ProcessRole::GpuProcess, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        102,
        make_proc(102, 100, "chrome.exe", ProcessRole::AudioService, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        103,
        make_proc(103, 100, "chrome.exe", ProcessRole::NetworkService, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        104,
        make_proc(104, 100, "chrome.exe", ProcessRole::Utility, 120, NORMAL_PRIORITY_CLASS),
    );
    let mut video_tab = make_proc(105, 100, "chrome.exe", ProcessRole::RendererActive, 350, NORMAL_PRIORITY_CLASS);
    video_tab.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(105, video_tab);

    // Firefox / Gecko content process must never be attached.
    procs.by_pid.insert(
        200,
        make_proc(200, 200, "firefox.exe", ProcessRole::BrowserMain, 200, NORMAL_PRIORITY_CLASS),
    );
    let mut gecko = make_proc(201, 200, "firefox.exe", ProcessRole::RendererActive, 350, NORMAL_PRIORITY_CLASS);
    gecko.command_line = "firefox.exe -contentproc -childID 1".into();
    procs.by_pid.insert(201, gecko);

    // Native app must never be attached.
    procs.by_pid.insert(
        300,
        make_proc(300, 300, "notepad.exe", ProcessRole::NativeApp, 200, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    win.windowed_pids.insert(200);
    win.visible_pids.insert(200);
    win.windowed_pids.insert(300);
    win.visible_pids.insert(300);

    // Browser is actively playing video with audio (AudioService PID 102 active).
    let mut audio = AudioSnapshot::default();
    audio.by_pid.insert(
        102,
        AudioActivity {
            render_peak: 0.25,
            is_rendering_audio: true,
            is_capturing_audio: false,
            has_active_unmuted_stream: true,
        },
    );

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(30_000, &win, &procs, &audio, &mut act);
    assert!(
        act.live_cryo_attach_attempts.is_empty(),
        "excluded roles, Gecko, native app, and playing video must never be attached: {:?}",
        act.live_cryo_attach_attempts
    );

    // Stop audio -> video is paused -> after quiet window, tab 105 compresses while excluded roles stay untouched.
    audio.by_pid.clear();
    engine.step(31_000, &win, &procs, &audio, &mut act);
    engine.step(31_000 + LIVE_CRYO_QUIET_MS + 1_000, &win, &procs, &audio, &mut act);
    assert!(act.live_cryo_attached.contains(&105));
    for excluded in [100u32, 101, 102, 103, 104, 200, 201, 300] {
        assert!(!act.live_cryo_attach_attempts.contains_key(&excluded));
    }

    // Muted live stream starts (GPU burns 40 ms/s CPU) -> tab 105 immediately thaws.
    let before_thaws = act.live_cryo_thaw_calls.get(&105).copied().unwrap_or(0);
    for step_i in 1..=3u64 {
        procs.by_pid.get_mut(&101).unwrap().cpu_time_100ns += 450_000; // 45 ms per 1 s
        engine.step(
            31_000 + LIVE_CRYO_QUIET_MS + 1_000 + step_i * 1_000,
            &win,
            &procs,
            &audio,
            &mut act,
        );
    }
    assert!(act.live_cryo_thaw_calls.get(&105).copied().unwrap_or(0) > before_thaws);
}

#[test]
fn live_cryo_api_reports_honest_per_process_and_store_inclusive_totals() {
    let mut cfg = PolicyConfig::default();
    cfg.compress_live_tabs = true;
    cfg.enable_browser_mem_pressure = false;
    cfg.manage_background_browser_tabs = false;
    let mut engine = ContainmentEngine::new(cfg.clone(), EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    act.live_cryo_default_compressed_bytes = 250 * 1024 * 1024;
    act.live_cryo_default_store_bytes = 60 * 1024 * 1024;
    act.live_cryo_slab_slack_bytes = 4 * 1024 * 1024;

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        100,
        make_proc(100, 100, "chrome.exe", ProcessRole::BrowserMain, 100, NORMAL_PRIORITY_CLASS),
    );
    let mut tab = make_proc(101, 100, "chrome.exe", ProcessRole::RendererActive, 400, NORMAL_PRIORITY_CLASS);
    tab.command_line = "chrome.exe --type=renderer".into();
    procs.by_pid.insert(101, tab);

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(100);
    win.windowed_pids.insert(100);
    win.visible_pids.insert(100);
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(1_000 + LIVE_CRYO_QUIET_MS + 1_000, &win, &procs, &audio, &mut act);

    // Simulate OS working set and private commit dropping by 250 MB after live compression.
    let p101 = procs.by_pid.get_mut(&101).unwrap();
    p101.working_set_bytes = 150 * 1024 * 1024;
    p101.pagefile_bytes = 150 * 1024 * 1024;
    let summary = engine.step(1_000 + LIVE_CRYO_QUIET_MS + 2_000, &win, &procs, &audio, &mut act);

    // Baseline = 500 MB (100 + 400). Live WS = 250 MB (100 + 150). Store = 64 MB (60 + 4 slack).
    // Honest current = 314 MB, honest net saved = 186 MB (never gross 250 MB).
    assert_eq!(summary.total_baseline_bytes, 500 * 1024 * 1024);
    assert_eq!(summary.total_current_bytes, 314 * 1024 * 1024);
    assert_eq!(summary.total_commit_bytes, 314 * 1024 * 1024);
    assert_eq!(summary.total_saved_bytes, 186 * 1024 * 1024);
    assert_eq!(summary.total_live_cryo_compressed_bytes, 250 * 1024 * 1024);
    assert_eq!(summary.total_live_cryo_store_bytes, 64 * 1024 * 1024);

    let snap = std::sync::Arc::new(std::sync::Mutex::new(std::sync::Arc::new(ApiSnapshot {
        mode: EnforceMode::Full,
        config: cfg,
        summary,
        foreground_pid: Some(100),
        gfx_dll_available: false,
    })));
    let srv = ApiServer::start(0, snap, |_| {}).expect("start test api server");
    let port = srv.port();

    let (code_v1, body_v1) = send_api_request(port, "GET", "/api/v1/status", None).unwrap();
    let (code_short, body_short) = send_api_request(port, "GET", "/status", None).unwrap();
    assert_eq!(code_v1, 200);
    assert_eq!(code_short, 200);
    assert_eq!(body_v1, body_short);
    let st: serde_json::Value = serde_json::from_str(&body_v1).unwrap();
    assert_eq!(st["compress_live_tabs"].as_bool(), Some(true));
    assert_eq!(st["live_cryo_attached"].as_u64(), Some(1));
    assert_eq!(st["live_cryo_compressed_mb"].as_f64(), Some(250.0));
    assert_eq!(st["live_cryo_store_mb"].as_f64(), Some(64.0));
    assert_eq!(st["current_mb"].as_f64(), Some(314.0));
    assert_eq!(st["saved_mb"].as_f64(), Some(186.0));

    let (code_p, body_p) = send_api_request(port, "GET", "/api/v1/processes", None).unwrap();
    assert_eq!(code_p, 200);
    let list: Vec<serde_json::Value> = serde_json::from_str(&body_p).unwrap();
    let row = list.iter().find(|r| r["pid"].as_u64() == Some(101)).unwrap();
    assert_eq!(row["live_cryo_attached"].as_bool(), Some(true));
    assert_eq!(row["live_cryo_compressed_mb"].as_f64(), Some(250.0));
    assert_eq!(row["live_cryo_store_mb"].as_f64(), Some(60.0));
    // Per-process net saved = 400 - (150 + 60) = 190.0 MB.
    assert_eq!(row["saved_mb"].as_f64(), Some(190.0));
}

/// A game (999) plus a chat app on the second monitor: main process 100, GPU process 101,
/// window process 102, and a plain desktop app 200.
fn game_and_companions() -> ProcessSnapshot {
    let mut procs = ProcessSnapshot::default();
    for (pid, root, exe, role) in [
        (100, 100, "ChatApp.exe", ProcessRole::BrowserMain),
        (101, 100, "ChatApp.exe", ProcessRole::GpuProcess),
        (102, 100, "ChatApp.exe", ProcessRole::RendererActive),
        (200, 200, "Player.exe", ProcessRole::NativeApp),
        (999, 999, "game.exe", ProcessRole::NativeApp),
    ] {
        procs.by_pid.insert(pid, make_proc(pid, root, exe, role, 200, NORMAL_PRIORITY_CLASS));
    }
    procs
}

fn game_focused_windows(fullscreen: bool) -> WindowSnapshot {
    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(999);
    win.foreground_fullscreen = fullscreen;
    for pid in [100, 200, 999] {
        win.windowed_pids.insert(pid);
        win.visible_pids.insert(pid);
    }
    win
}

#[test]
fn full_screen_game_gets_the_graphics_card_first_and_gives_it_back() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    cfg.game_gets_gpu_first = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    let procs = game_and_companions();
    let audio = AudioSnapshot::default();

    // Game in a window: nobody is moved.
    let mut win = game_focused_windows(false);
    engine.step(1_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.gpu_low_calls, 0, "a windowed app is not a reason to hold anyone back");

    // Game full screen: the processes that draw step behind it, in one go, and only those.
    win.foreground_fullscreen = true;
    engine.step(1_250, &win, &procs, &audio, &mut act);
    assert_eq!(act.gpu_low.get(&101), Some(&true), "chat app's GPU process");
    assert_eq!(act.gpu_low.get(&200), Some(&true), "desktop app");
    assert_eq!(act.gpu_low.get(&100), None, "main process does not draw");
    assert_eq!(act.gpu_low.get(&102), None, "window process does not draw");
    assert_eq!(act.gpu_low.get(&999), None, "the game itself is never touched");
    let calls = act.gpu_low_calls;
    for now in [1_500, 5_000, 60_000] {
        engine.step(now, &win, &procs, &audio, &mut act);
    }
    assert_eq!(act.gpu_low_calls, calls, "set once, not on every cycle");

    // The user tabs to the chat app: it is back to normal at once, the other app stays behind
    // only while something full screen has the focus.
    win.foreground_pid = Some(100);
    win.foreground_fullscreen = false;
    engine.step(60_250, &win, &procs, &audio, &mut act);
    assert_eq!(act.gpu_low.get(&101), Some(&false));
    assert_eq!(act.gpu_low.get(&200), Some(&false));
}

#[test]
fn game_gpu_priority_is_on_by_default_and_switching_it_off_undoes_it_and_keeps_it_off() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    assert!(cfg.game_gets_gpu_first, "automatic: nobody should have to find a switch");
    // A settings file written before the switch existed gets it too.
    let old_file = toml::to_string(&cfg).unwrap().replace("game_gets_gpu_first = true
", "");
    assert!(!old_file.contains("game_gets_gpu_first"));
    assert!(toml::from_str::<PolicyConfig>(&old_file).unwrap().game_gets_gpu_first);

    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    let procs = game_and_companions();
    let audio = AudioSnapshot::default();
    let win = game_focused_windows(true);
    engine.step(1_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.gpu_low.get(&101), Some(&true));

    engine.config.game_gets_gpu_first = false;
    engine.step(1_250, &win, &procs, &audio, &mut act);
    assert_eq!(act.gpu_low.get(&101), Some(&false));
    assert_eq!(act.gpu_low.get(&200), Some(&false));
    let calls = act.gpu_low_calls;
    for now in [5_000, 30_000] {
        engine.step(now, &win, &procs, &audio, &mut act);
    }
    assert_eq!(act.gpu_low_calls, calls, "switched off: nothing more is touched");
}

#[test]
fn anti_cheat_game_in_a_window_also_counts_and_handing_everything_back_restores_priority() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    cfg.game_gets_gpu_first = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    let mut procs = game_and_companions();
    procs.by_pid.get_mut(&999).unwrap().anticheat = Some(focusgate_shared::AntiCheatKind::EasyAntiCheat);
    let audio = AudioSnapshot::default();
    let win = game_focused_windows(false);

    engine.step(1_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.gpu_low.get(&101), Some(&true));
    assert_eq!(act.gpu_low.get(&999), None);

    // FocusGate handing every app back (exit, log-off, mode change) undoes it.
    engine.restore_all_tracked(2_000, &mut act);
    assert_eq!(act.gpu_low.get(&101), Some(&false));
    assert_eq!(act.gpu_low.get(&200), Some(&false));
}

#[test]
fn app_with_its_own_gpu_priority_is_asked_once_and_then_left_alone() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = false;
    cfg.game_gets_gpu_first = true;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();
    act.gpu_low_refuse_pids.insert(200);
    let procs = game_and_companions();
    let audio = AudioSnapshot::default();
    let win = game_focused_windows(true);
    for now in [1_000, 1_250, 5_000, 30_000] {
        engine.step(now, &win, &procs, &audio, &mut act);
    }
    assert_eq!(act.gpu_low.get(&200), None, "refused: never marked as lowered");
    assert_eq!(act.gpu_low_calls, 2, "one call per drawing process, no retries every cycle");
}

#[test]
fn cryo_effort_stays_fast_for_pulsing_and_short_pauses_and_uses_tight_after_lasting_pause() {
    assert_eq!(cryo_effort_for_pause(false, 0, 0, 0), CryoEffort::Fast);
    assert_eq!(cryo_effort_for_pause(false, 59_999, 0, 0), CryoEffort::Fast);
    assert_eq!(cryo_effort_for_pause(false, 60_000, 0, 0), CryoEffort::Tight);
    assert_eq!(cryo_effort_for_pause(true, 180_000, 0, 0), CryoEffort::Fast);
    assert_eq!(cryo_effort_for_pause(false, 180_000, 1, 0), CryoEffort::Fast);
    assert_eq!(cryo_effort_for_pause(false, 180_000, 0, 1), CryoEffort::Fast);

    let mut cfg = PolicyConfig::default();
    cfg.ram_trim_pressure_pct = 100;
    cfg.freeze_delay_ms = 10_000;
    cfg.enable_browser_mem_pressure = false;
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        200,
        make_proc(200, 200, "obsidian.exe", ProcessRole::BrowserMain, 100, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        201,
        make_proc(201, 200, "obsidian.exe", ProcessRole::RendererActive, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        800,
        make_proc(800, 800, "Discord.exe", ProcessRole::BrowserMain, 150, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        801,
        make_proc(801, 800, "Discord.exe", ProcessRole::RendererActive, 600, NORMAL_PRIORITY_CLASS),
    );
    procs.tcp_connected_roots.insert(800);
    procs.by_pid.insert(
        9000,
        make_proc(9000, 9000, "editor.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9000);
    win.windowed_pids.insert(200);
    win.windowed_pids.insert(800);
    win.windowed_pids.insert(9000);
    let audio = AudioSnapshot::default();

    let efforts_of = |act: &RecordingActuator, pid: u32| -> Vec<CryoEffort> {
        act.cryo_efforts
            .iter()
            .filter(|&&(p, _)| p == pid)
            .map(|&(_, e)| e)
            .collect()
    };

    // 1. First pause -> both obsidian (201) and Discord (801) use Fast.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(12_000, &win, &procs, &audio, &mut act);
    assert_eq!(efforts_of(&act, 201), vec![CryoEffort::Fast]);
    assert_eq!(efforts_of(&act, 801), vec![CryoEffort::Fast]);

    // 2. Wake obsidian after only 10s (short pause) -> next pause must stay Fast.
    win.foreground_pid = Some(200);
    engine.step(22_000, &win, &procs, &audio, &mut act);
    win.foreground_pid = Some(9000);
    engine.step(23_000, &win, &procs, &audio, &mut act);
    engine.step(60_000, &win, &procs, &audio, &mut act);
    assert_eq!(efforts_of(&act, 201), vec![CryoEffort::Fast, CryoEffort::Fast]);

    // 3. Keep obsidian paused for 70s (>= LASTING_PAUSE_MS), wake, then pause again -> Tight.
    // Meanwhile step across several Discord 12s heartbeat wakes; Discord must ALWAYS stay Fast.
    for t in [75_000, 76_000, 90_000, 91_000, 105_000, 106_000] {
        engine.step(t, &win, &procs, &audio, &mut act);
    }
    win.foreground_pid = Some(200);
    engine.step(135_000, &win, &procs, &audio, &mut act);
    win.foreground_pid = Some(9000);
    engine.step(136_000, &win, &procs, &audio, &mut act);
    engine.step(150_000, &win, &procs, &audio, &mut act);
    assert_eq!(
        efforts_of(&act, 201),
        vec![CryoEffort::Fast, CryoEffort::Fast, CryoEffort::Tight]
    );
    let discord_efforts = efforts_of(&act, 801);
    assert!(discord_efforts.len() >= 2, "expected multiple Discord pulses: {discord_efforts:?}");
    assert!(
        discord_efforts.iter().all(|&e| e == CryoEffort::Fast),
        "keep-alive pulsing Discord must always stay Fast: {discord_efforts:?}"
    );
}
