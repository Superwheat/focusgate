use focusgate_core::audio::{AudioActivity, AudioSnapshot};
use focusgate_core::control::{is_parkable_visual_thread_name, HookTelemetry, ProcessActuator};
use focusgate_core::engine::ContainmentEngine;
use focusgate_core::process::{classify_process_role, ProcessInfo, ProcessSnapshot};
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
    ws_cap_bytes: HashMap<u32, Option<u64>>,
    visual_threads_parked: HashMap<u32, bool>,
    trims: HashMap<u32, usize>,
    gfx_modes: HashMap<u32, GfxGateMode>,
    vram_trims: HashMap<u32, usize>,
    hook_attached: HashSet<u32>,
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

    fn trim_working_set(&mut self, pid: u32) -> bool {
        *self.trims.entry(pid).or_insert(0) += 1;
        true
    }

    fn set_working_set_cap(&mut self, pid: u32, max_bytes: Option<u64>) -> bool {
        self.ws_cap_bytes.insert(pid, max_bytes);
        true
    }

    fn set_visual_threads_parked(&mut self, pid: u32, parked: bool) -> usize {
        self.visual_threads_parked.insert(pid, parked);
        if parked { 3 } else { 0 }
    }

    fn set_suspended(&mut self, pid: u32, suspended: bool) -> bool {
        self.suspended.insert(pid, suspended);
        true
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

    fn unload_gfx_hook(&mut self, pid: u32) {
        self.hook_attached.remove(&pid);
        self.gfx_modes.insert(pid, GfxGateMode::Passthrough);
    }

    fn unload_all_gfx_hooks(&mut self) {
        let pids: Vec<u32> = self.hook_attached.drain().collect();
        for pid in pids {
            self.gfx_modes.insert(pid, GfxGateMode::Passthrough);
        }
    }

    fn poll_gfx_telemetry(&self, pid: u32) -> Option<HookTelemetry> {
        let attached = self.hook_attached.contains(&pid);
        let cpu_capped = self.cpu_capped.get(&pid).copied().unwrap_or(false);
        if attached || cpu_capped {
            Some(HookTelemetry {
                attached,
                cig_blocked: false,
                cpu_capped,
                presents_blocked: 0,
                vram_trims: *self.vram_trims.get(&pid).unwrap_or(&0) as u64,
                presents_passed: 0,
            })
        } else {
            None
        }
    }

    fn update_heartbeats(&mut self, _now_ms: u64) {}
    fn cleanup_dead_pid(&mut self, pid: u32) {
        self.throttled.remove(&pid);
        self.suspended.remove(&pid);
        self.gfx_modes.remove(&pid);
    }
    fn restore_all(&mut self) {
        self.throttled.clear();
        self.suspended.clear();
        self.gfx_modes.clear();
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

#[test]
fn chrome_100_tabs_trims_and_cpu_caps_99_bg_tabs_while_focused_without_page_unresponsive() {
    let cfg = PolicyConfig::default();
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
    // Advance past bg_tab_freeze_delay_ms (5s): background tabs get EcoQoS + CPU-capped + staggered RAM trim,
    // and NEVER hard-suspended while Chrome is focused (preventing "Page Unresponsive" deadlocks!).
    for step_idx in 0..55u64 {
        engine.step(7_000 + step_idx * 250, &win, &procs, &audio, &mut act);
    }

    assert_eq!(act.suspended.get(&100).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&101).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&102).copied().unwrap_or(false), false);
    assert_eq!(act.suspended.get(&242).copied().unwrap_or(false), false);
    // While Chrome is focused, background tabs are RAM-trimmed (NEVER CPU-capped or suspended,
    // so interacting with or watching YouTube in any tab is 100% lag-free!).
    assert_eq!(act.cpu_capped.get(&242).copied().unwrap_or(false), false);
    assert!(*act.trims.get(&242).unwrap_or(&0) >= 1);

    // User clicks tab #42 -> Chrome elevates PID 242 back to NORMAL_PRIORITY_CLASS -> immediately Active!
    let tab42 = procs.by_pid.get_mut(&242).unwrap();
    tab42.priority_class = NORMAL_PRIORITY_CLASS;
    tab42.role = ProcessRole::RendererActive;

    engine.step(25_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.throttled.get(&242).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&243).copied(), Some(true));
}

#[test]
fn discord_unfocused_in_voice_call_nullifies_gpu_while_keeping_audio_alive() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = true;
    cfg.app_rules
        .iter_mut()
        .find(|r| r.exe.eq_ignore_ascii_case("discord.exe"))
        .unwrap()
        .allow_freeze = true;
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
    let cfg = PolicyConfig::default();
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
    procs.by_pid.insert(
        702,
        make_proc(702, 702, "dwm.exe", ProcessRole::NativeApp, 100, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        800,
        make_proc(800, 800, "other.exe", ProcessRole::NativeApp, 30, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(800);
    win.clipboard_owner_pid = Some(700);
    for pid in [700, 701, 702, 800] {
        win.windowed_pids.insert(pid);
    }

    let audio = AudioSnapshot::default();
    engine.step(1_000, &win, &procs, &audio, &mut act);
    let summary = engine.step(60_000, &win, &procs, &audio, &mut act);

    // Clipboard owner gets trimmed & throttled, NEVER suspended.
    assert_eq!(act.suspended.get(&700).copied().unwrap_or(false), false);
    assert!(*act.trims.get(&700).unwrap_or(&0) >= 1);
    // Protected system & anti-cheat processes are completely invisible to the governor.
    assert!(summary.processes.iter().all(|p| p.pid != 701 && p.pid != 702));
}

#[test]
fn process_role_classifier_handles_chromium_electron_and_firefox() {
    assert_eq!(
        classify_process_role("chrome.exe", "chrome.exe --type=gpu-process", NORMAL_PRIORITY_CLASS, true).0,
        ProcessRole::GpuProcess
    );
    assert_eq!(
        classify_process_role("chrome.exe", "chrome.exe --type=renderer", IDLE_PRIORITY_CLASS, true).0,
        ProcessRole::RendererBackground
    );
    assert_eq!(
        classify_process_role("chrome.exe", "chrome.exe --type=renderer", NORMAL_PRIORITY_CLASS, true).0,
        ProcessRole::RendererActive
    );
    assert_eq!(
        classify_process_role("chrome.exe", "chrome.exe --type=renderer --extension-process", NORMAL_PRIORITY_CLASS, true).0,
        ProcessRole::Extension
    );
    assert_eq!(
        classify_process_role(
            "Discord.exe",
            "Discord.exe --type=utility --utility-sub-type=audio.mojom.AudioService",
            NORMAL_PRIORITY_CLASS,
            true
        )
        .0,
        ProcessRole::AudioService
    );
    assert_eq!(
        classify_process_role("firefox.exe", "firefox.exe -contentproc -childID 4", IDLE_PRIORITY_CLASS, true).0,
        ProcessRole::RendererBackground
    );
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
    let mut cfg = PolicyConfig::default();
    cfg.app_rules
        .iter_mut()
        .find(|r| r.exe.eq_ignore_ascii_case("discord.exe"))
        .unwrap()
        .allow_freeze = true;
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
    engine.step(30_500, &win, &procs, &audio, &mut act);
    // BrowserMain (window frame) is CPU-capped & trimmed (NEVER suspended!), while inner renderer freezes.
    assert_eq!(act.suspended.get(&400).copied().unwrap_or(false), false);
    assert_eq!(act.cpu_capped.get(&400).copied(), Some(true));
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
    engine.step(30_250, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&402).copied(), Some(false));
    assert_eq!(act.throttled.get(&402).copied(), Some(false));
    assert_eq!(act.cpu_capped.get(&400).copied(), Some(false));
}

#[test]
fn native_app_window_is_cpu_capped_and_trimmed_never_hard_suspended() {
    let cfg = PolicyConfig::default();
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

    // Switch to Full + arm GFX Hook -> MUST attach AND push NullifyOccluded + VRAM trim!
    engine.mode = EnforceMode::Full;
    engine.config.enable_gfx_hook = true;
    engine.step(10_250, &win, &procs, &audio, &mut act);
    assert!(act.hook_attached.contains(&800));
    assert_eq!(
        act.gfx_modes.get(&800).copied(),
        Some(GfxGateMode::NullifyOccluded)
    );
    assert!(*act.vram_trims.get(&800).unwrap_or(&0) >= 1);
}

#[test]
fn discord_and_chrome_active_renderers_unlock_immediately_even_after_focusgate_lowers_priority() {
    let mut cfg = PolicyConfig::default();
    cfg.app_rules
        .iter_mut()
        .find(|r| r.exe.eq_ignore_ascii_case("discord.exe"))
        .unwrap()
        .allow_freeze = true;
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

    // Step 3: User clicks Chrome -> ALL Chrome renderers immediately resume and lift CPU cap
    // so interacting with ANY tab (active or clicked) has zero lag and zero "Page Unresponsive"!
    win.foreground_pid = Some(13928);
    engine.step(25_200, &win, &procs, &audio, &mut act);
    assert_eq!(
        act.suspended.get(&13929).copied(),
        Some(false),
        "Chrome active tab stayed frozen after clicking Chrome!"
    );
    assert_eq!(
        act.suspended.get(&13930).copied(),
        Some(false),
        "Chrome background tab should resume when Chrome is focused!"
    );
    assert_eq!(act.cpu_capped.get(&13930).copied().unwrap_or(false), false);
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
fn mouse_hover_immediately_wakes_unfocused_app_and_re_contains_after_leaving() {
    let mut cfg = PolicyConfig::default();
    cfg.app_rules
        .iter_mut()
        .find(|r| r.exe.eq_ignore_ascii_case("discord.exe"))
        .unwrap()
        .allow_freeze = true;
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
    assert_eq!(act.cpu_capped.get(&9320).copied(), Some(true));

    // Mouse hovers over Discord (without clicking/focusing!) -> wakes IMMEDIATELY!
    win.hovered_pid = Some(9320);
    engine.step(25_050, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.cpu_capped.get(&9320).copied(), Some(false));

    // Mouse leaves Discord -> restarts idle timer and freezes cleanly again after freeze_delay_ms.
    win.hovered_pid = Some(9999);
    engine.step(26_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    engine.step(40_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
}

#[test]
fn chrome_youtube_unmuted_stream_with_zero_peak_stays_playing_while_silent_studio_still_throttles() {
    let cfg = PolicyConfig::default();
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
    // Silent Roblox Studio (peak == 0.0) MUST STILL be trimmed & CPU-capped!
    assert_eq!(act.cpu_capped.get(&5555).copied(), Some(true));
    assert!(*act.trims.get(&5555).unwrap_or(&0) >= 1);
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
    // Compilers, IDEs, and coding agents must never even enter containment.
    for (pid, exe) in [
        (1001, "cargo.exe"),
        (1002, "rustc.exe"),
        (1003, "T3 Code (Nightly).exe"),
        (1004, "claude.exe"),
        (1005, "antigravity.exe"),
        (1006, "code.exe"),
        (1007, "ffmpeg.exe"),
    ] {
        procs.by_pid.insert(
            pid,
            make_proc(pid, pid, exe, ProcessRole::NativeApp, 300, NORMAL_PRIORITY_CLASS),
        );
    }
    // Custom launcher app that currently has a compiler/agent child (`work_active_roots`).
    procs.by_pid.insert(
        2001,
        make_proc(2001, 2001, "custom-ide.exe", ProcessRole::NativeApp, 400, NORMAL_PRIORITY_CLASS),
    );
    procs.work_active_roots.insert(2001);

    // Unfocused app performing a 10 MB/s download/export via I/O counters.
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
    for p in [1001, 1002, 1003, 1004, 1005, 1006, 1007, 2001, 3001, 9999] {
        win.windowed_pids.insert(p);
    }
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Simulate Steam transferring 10 MB over 1s (10 MB/s >= 1 MB/s threshold).
    procs.by_pid.get_mut(&3001).unwrap().io_write_bytes += 10 * 1024 * 1024;
    let s1 = engine.step(2_000, &win, &procs, &audio, &mut act);
    procs.by_pid.get_mut(&3001).unwrap().io_write_bytes += 100 * 1024 * 1024;
    let s2 = engine.step(12_000, &win, &procs, &audio, &mut act);

    // None of the protected work/agent/compiler exes are ever touched.
    for pid in 1001..=1007 {
        assert!(s2.processes.iter().all(|p| p.pid != pid));
    }
    // Descendant-work app (2001) and high-I/O app (3001) both stay Active & uncapped!
    assert_eq!(act.cpu_capped.get(&2001).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&2001).copied().unwrap_or(false), false);
    assert_eq!(act.cpu_capped.get(&3001).copied().unwrap_or(false), false);
    assert_eq!(act.throttled.get(&3001).copied().unwrap_or(false), false);
    assert!(s1.processes.iter().find(|p| p.pid == 3001).unwrap().is_work_active);
    assert!(s2.processes.iter().find(|p| p.pid == 2001).unwrap().is_work_active);

    // Once Steam's download stops (0 new bytes for > holdoff + throttle_delay), normal containment resumes!
    engine.step(20_000, &win, &procs, &audio, &mut act);
    engine.step(30_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.cpu_capped.get(&3001).copied(), Some(true));
}

#[test]
fn hidden_tray_app_like_sharex_gets_ram_trimmed_without_cpu_cap_or_suspend() {
    let cfg = PolicyConfig::default();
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
        make_proc(22732, 9320, "Discord.exe", ProcessRole::RendererActive, 1000, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        9999,
        make_proc(9999, 9999, "focused.exe", ProcessRole::NativeApp, 50, NORMAL_PRIORITY_CLASS),
    );

    let mut win = WindowSnapshot::default();
    win.foreground_pid = Some(9999);
    win.windowed_pids.insert(9320);
    win.windowed_pids.insert(9999);
    let audio = AudioSnapshot::default();

    // t=1s -> t=15s: Discord's renderer trims & freezes cleanly.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(15_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied().flatten(), None);
    assert_eq!(act.visual_threads_parked.get(&22732).copied().unwrap_or(false), false);
    let trims_initial = *act.trims.get(&22732).unwrap_or(&0);
    assert!(trims_initial >= 1);

    // t=35s (20s frozen < 28s pulse interval): STILL frozen!
    engine.step(35_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));

    // t=43.5s (28.5s frozen >= 28s pulse interval): starts precision micro-pulse with
    // hard 24 MB kernel working-set cap + visual/media threads parked!
    engine.step(43_500, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(Some(24 * 1024 * 1024)));
    assert_eq!(act.visual_threads_parked.get(&22732).copied(), Some(true));

    // t=43.65s (150ms < 250ms min pulse): still inside precision micro-pulse.
    engine.step(43_650, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(Some(24 * 1024 * 1024)));

    // t=43.8s (300ms >= 250ms min pulse, CPU quiet < 20ms/s): adaptive early exit!
    // Immediately re-trims, re-suspends, clears hard WS cap, and unparks visual threads!
    engine.step(43_800, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(true));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(None));
    assert_eq!(act.visual_threads_parked.get(&22732).copied(), Some(false));
    assert!(*act.trims.get(&22732).unwrap_or(&0) > trims_initial);

    // Next cycle at t=72s: verify focusing MID-PULSE immediately lifts WS cap & unparks threads!
    engine.step(72_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(Some(24 * 1024 * 1024)));
    assert_eq!(act.visual_threads_parked.get(&22732).copied(), Some(true));

    win.foreground_pid = Some(9320);
    engine.step(72_100, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&22732).copied(), Some(false));
    assert_eq!(act.ws_cap_bytes.get(&22732).copied(), Some(None));
    assert_eq!(act.visual_threads_parked.get(&22732).copied(), Some(false));
}

#[test]
fn browser_mojo_ipc_writes_never_trigger_busy_but_real_downloads_do() {
    let cfg = PolicyConfig::default();
    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Full, HashSet::new());
    let mut act = RecordingActuator::default();

    let mut procs = ProcessSnapshot::default();
    procs.by_pid.insert(
        13928,
        make_proc(13928, 13928, "opera.exe", ProcessRole::BrowserMain, 300, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        10372,
        make_proc(10372, 13928, "opera.exe", ProcessRole::NetworkService, 120, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        22188,
        make_proc(22188, 13928, "opera.exe", ProcessRole::GpuProcess, 250, NORMAL_PRIORITY_CLASS),
    );
    procs.by_pid.insert(
        18416,
        make_proc(18416, 13928, "opera.exe", ProcessRole::RendererActive, 500, NORMAL_PRIORITY_CLASS),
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
fn visual_thread_classifier_only_parks_compositor_and_media_threads() {
    assert!(is_parkable_visual_thread_name("Compositor"));
    assert!(is_parkable_visual_thread_name("CompositorTileWorker1"));
    assert!(is_parkable_visual_thread_name("VideoFrameCompositor"));
    assert!(is_parkable_visual_thread_name("Media"));
    assert!(is_parkable_visual_thread_name("WindowPreviews"));
    assert!(is_parkable_visual_thread_name("VideoDevicePoll"));
    assert!(is_parkable_visual_thread_name("ThreadPoolPresentationWorker"));
    assert!(is_parkable_visual_thread_name("Font thread"));

    // Must NEVER park JS main thread, Mojo IO thread, broker, allocator workers, or unnamed threads.
    assert!(!is_parkable_visual_thread_name("CrRendererMain"));
    assert!(!is_parkable_visual_thread_name("Chrome_ChildIOThread"));
    assert!(!is_parkable_visual_thread_name("BrokerEvent"));
    assert!(!is_parkable_visual_thread_name("ThreadPoolForegroundWorker"));
    assert!(!is_parkable_visual_thread_name("libuv-worker"));
    assert!(!is_parkable_visual_thread_name(""));
}

#[test]
fn spotify_playing_music_trims_main_and_slims_ui_renderer_and_caps_gpu_without_throttling_audio() {
    let cfg = PolicyConfig::default();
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
    let cfg = PolicyConfig::default();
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
    // Bloated Chrome extension (420 MB, NORMAL priority, idle CPU)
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

    // Chrome is unfocused -> all tabs trim & freeze down to ~0 MB.
    engine.step(1_000, &win, &procs, &audio, &mut act);
    engine.step(20_000, &win, &procs, &audio, &mut act);
    assert_eq!(act.suspended.get(&1002).copied(), Some(true));
    assert_eq!(act.suspended.get(&1003).copied(), Some(true));

    // User clicks Chrome (on the empty New Tab 1001). Chrome keeps 1002 & 1003 at IDLE_PRIORITY_CLASS!
    win.foreground_pid = Some(13928);
    let s = engine.step(20_500, &win, &procs, &audio, &mut act);

    // Empty New Tab (1001) wakes immediately with NO WS cap.
    assert_eq!(s.processes.iter().find(|p| p.pid == 1001).unwrap().state, ContainmentState::Active);
    assert_eq!(act.ws_cap_bytes.get(&1001).copied().flatten(), None);

    // Background tabs (1002 & 1003) and idle extension (1004) un-suspend (zero Page Unresponsive!)
    // AND stay Trimmed + 24 MB WS capped!
    for bg_pid in [1002u32, 1003u32, 1004u32] {
        assert_eq!(act.suspended.get(&bg_pid).copied(), Some(false));
        assert_eq!(
            s.processes.iter().find(|p| p.pid == bg_pid).unwrap().state,
            ContainmentState::Trimmed
        );
        assert_eq!(
            act.ws_cap_bytes.get(&bg_pid).copied(),
            Some(Some(24 * 1024 * 1024))
        );
    }

    // User clicks background tab 1002 -> Chrome promotes it to NORMAL_PRIORITY_CLASS -> instant wake & WS cap cleared!
    let t2 = procs.by_pid.get_mut(&1002).unwrap();
    t2.priority_class = NORMAL_PRIORITY_CLASS;
    t2.role = ProcessRole::RendererActive;
    let s2 = engine.step(21_000, &win, &procs, &audio, &mut act);
    assert_eq!(s2.processes.iter().find(|p| p.pid == 1002).unwrap().state, ContainmentState::Active);
    assert_eq!(act.ws_cap_bytes.get(&1002).copied().flatten(), None);
    // Tab 1003 is STILL hidden -> stays Trimmed + 24 MB WS capped!
    assert_eq!(
        act.ws_cap_bytes.get(&1003).copied(),
        Some(Some(24 * 1024 * 1024))
    );
}

#[test]
fn baseline_ram_is_preserved_across_refocus_thaw_all_and_mode_switches() {
    let cfg = PolicyConfig::default();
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
fn gpu_process_is_never_hard_suspended_and_disabling_gfx_hook_unloads_immediately() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_gfx_hook = true;
    cfg.app_rules
        .iter_mut()
        .find(|r| r.exe.eq_ignore_ascii_case("discord.exe"))
        .unwrap()
        .allow_freeze = true;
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
    let audio = AudioSnapshot::default();

    engine.step(1_000, &win, &procs, &audio, &mut act);
    // Past freeze_delay_ms (30s): renderer freezes, GPU stays Trimmed + Hooked (NEVER suspended!).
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
}
