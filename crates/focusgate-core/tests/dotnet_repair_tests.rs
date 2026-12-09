use focusgate_core::audio::AudioSnapshot;
use focusgate_core::control::{HookTelemetry, ProcessActuator, VisualParkMode};
use focusgate_core::dotnet_repair::{
    build_apply_startup_hook_packet, detect_dotnet_runtime, parse_apply_startup_hook_reply,
    DotNetRepairManager, DotNetRepairPaths,
};
use focusgate_core::engine::ContainmentEngine;
use focusgate_core::process::{ProcessInfo, ProcessSnapshot};
use focusgate_core::window::WindowSnapshot;
use focusgate_shared::{
    EnforceMode, GfxGateMode, PolicyConfig, ProcessRole, SharedDotNetRepairControl,
};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct MockRepairActuator {
    repair_calls: HashMap<u32, usize>,
    abort_calls: HashMap<u32, usize>,
    clean_evict_calls: HashMap<u32, usize>,
}

impl ProcessActuator for MockRepairActuator {
    fn set_throttled(&mut self, _pid: u32, _throttled: bool, _orig: Option<u32>) -> bool {
        true
    }
    fn set_cpu_cap(&mut self, _pid: u32, _capped: bool) -> bool {
        true
    }
    fn trim_working_set(&mut self, _pid: u32) -> bool {
        true
    }
    fn evict_clean_image_pages(&mut self, pid: u32) -> bool {
        *self.clean_evict_calls.entry(pid).or_insert(0) += 1;
        true
    }
    fn trigger_dotnet_gc(&mut self, _pid: u32) -> bool {
        false
    }
    fn trigger_dotnet_leak_repair(&mut self, pid: u32, _exe_name: &str, _now_ms: u64) -> bool {
        *self.repair_calls.entry(pid).or_insert(0) += 1;
        true
    }
    fn abort_dotnet_leak_repair(&mut self, pid: u32) {
        *self.abort_calls.entry(pid).or_insert(0) += 1;
    }
    fn set_working_set_cap(&mut self, _pid: u32, _max_bytes: Option<u64>) -> bool {
        true
    }
    fn set_visual_threads_parked(&mut self, _pid: u32, _mode: VisualParkMode) -> usize {
        0
    }
    fn set_suspended(&mut self, _pid: u32, _suspended: bool) -> bool {
        true
    }
    fn cryo_compress(
        &mut self,
        _pid: u32,
        _scope: focusgate_core::cryo::CryoScope,
        _effort: focusgate_core::cryo::CryoEffort,
    ) -> u64 {
        0
    }
    fn is_app_window_responsive(&self, _root_pid: u32) -> Option<bool> {
        Some(true)
    }
    fn set_gfx_gate(&mut self, _pid: u32, _mode: GfxGateMode, _trim: bool, _now_ms: u64) {}
    fn try_attach_gfx_hook(&mut self, _pid: u32, _exe: &str, _now_ms: u64) -> bool {
        false
    }
    fn try_attach_browser_mem_hook(&mut self, _pid: u32, _exe: &str, _now_ms: u64) -> bool {
        false
    }
    fn set_browser_mem_pressure_mode(&mut self, _pid: u32, _mode: u32, _pulse: bool, _now_ms: u64) {}
    fn unload_gfx_hook(&mut self, _pid: u32) {}
    fn unload_all_gfx_hooks(&mut self) {}
    fn poll_gfx_telemetry(&self, _pid: u32) -> Option<HookTelemetry> {
        None
    }
    fn update_heartbeats(&mut self, _now_ms: u64) {}
    fn cleanup_dead_pid(&mut self, _pid: u32) {}
    fn restore_all(&mut self) {}
}

fn make_dotnet_proc(pid: u32, commit_mb: u64) -> ProcessSnapshot {
    let mut snap = ProcessSnapshot::default();
    snap.by_pid.insert(
        pid,
        ProcessInfo {
            pid,
            parent_pid: 1,
            app_root_pid: pid,
            session_id: Some(1),
            exe_name: "SampleApp.exe".into(),
            exe_path: r"C:\Apps\SampleApp.exe".into(),
            command_line: String::new(),
            role: ProcessRole::NativeApp,
            anticheat: None,
            working_set_bytes: commit_mb * 1024 * 1024,
            pagefile_bytes: commit_mb * 1024 * 1024,
            cpu_time_100ns: 0,
            io_read_bytes: 0,
            io_write_bytes: 0,
            create_time_100ns: 12345,
            priority_class: 0x20,
            browser_marked_background: false,
        },
    );
    snap
}

fn make_windows(fg_pid: u32, app_pid: u32) -> WindowSnapshot {
    let mut snap = WindowSnapshot::default();
    snap.foreground_pid = Some(fg_pid);
    snap.windowed_pids.insert(app_pid);
    snap.visible_pids.insert(app_pid);
    snap
}

#[test]
fn dotnet_leak_repair_is_on_by_default_and_does_nothing_when_switched_off() {
    let mut cfg = PolicyConfig::default();
    assert!(cfg.enable_dotnet_leak_repair);
    cfg.enable_dotnet_leak_repair = false;

    let mut eng = ContainmentEngine::new(cfg, EnforceMode::Throttle, HashSet::new());
    let mut act = MockRepairActuator::default();
    let procs = make_dotnet_proc(9001, 300);
    let audio = AudioSnapshot::default();
    let wins = make_windows(100, 9001);

    eng.step(1_000, &wins, &procs, &audio, &mut act);
    eng.step(20_000, &wins, &procs, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9001).copied().unwrap_or(0), 0);
}

#[test]
fn dotnet_leak_repair_triggers_unfocused_aborts_on_focus_and_retriggers_on_growth() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_dotnet_leak_repair = true;
    cfg.trim_delay_ms = 5_000;
    cfg.retrim_interval_ms = 60_000;

    let mut eng = ContainmentEngine::new(cfg, EnforceMode::Throttle, HashSet::new());
    let mut act = MockRepairActuator::default();
    let audio = AudioSnapshot::default();

    // Unfocused at t=1_000 -> not yet past trim_delay_ms
    let procs = make_dotnet_proc(9002, 300);
    let unfocused = make_windows(100, 9002);
    eng.step(1_000, &unfocused, &procs, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9002).copied().unwrap_or(0), 0);

    // Past trim_delay_ms at t=7_000 -> triggers first repair
    eng.step(7_000, &unfocused, &procs, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9002).copied(), Some(1));

    // Cooldown prevents immediate re-trigger even if commit grows
    let grown = make_dotnet_proc(9002, 350);
    eng.step(20_000, &unfocused, &grown, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9002).copied(), Some(1));

    // After cooldown + >= 16 MB growth -> triggers second repair
    eng.step(70_000, &unfocused, &grown, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9002).copied(), Some(2));

    // User focuses the app -> immediately aborts any in-flight repair
    let focused = make_windows(9002, 9002);
    eng.step(71_000, &focused, &grown, &audio, &mut act);
    assert!(act.abort_calls.get(&9002).copied().unwrap_or(0) >= 1);
}

#[test]
fn dotnet_leak_repair_retriggers_after_commit_drop_and_regrowth() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_dotnet_leak_repair = true;
    cfg.trim_delay_ms = 5_000;
    cfg.retrim_interval_ms = 60_000;

    let mut eng = ContainmentEngine::new(cfg, EnforceMode::Throttle, HashSet::new());
    let mut act = MockRepairActuator::default();
    let audio = AudioSnapshot::default();
    let unfocused = make_windows(100, 9003);

    let peak = make_dotnet_proc(9003, 500);
    eng.step(1_000, &unfocused, &peak, &audio, &mut act);
    eng.step(7_000, &unfocused, &peak, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9003).copied(), Some(1));

    let reclaimed = make_dotnet_proc(9003, 100);
    eng.step(15_000, &unfocused, &reclaimed, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9003).copied(), Some(1));

    let small_growth = make_dotnet_proc(9003, 110);
    eng.step(70_000, &unfocused, &small_growth, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9003).copied(), Some(1));

    let real_growth = make_dotnet_proc(9003, 120);
    eng.step(71_000, &unfocused, &real_growth, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9003).copied(), Some(2));
}

#[test]
fn shared_control_and_ipc_wire_invariants() {
    use std::sync::atomic::Ordering;
    assert_eq!(std::mem::size_of::<SharedDotNetRepairControl>(), 128);
    assert_eq!(
        std::mem::offset_of!(SharedDotNetRepairControl, daemon_pid),
        120
    );

    let ctrl: SharedDotNetRepairControl = unsafe { std::mem::zeroed() };
    ctrl.init(123_456, 7777);
    assert_eq!(ctrl.daemon_pid.load(Ordering::Acquire), 7777);
    assert_eq!(ctrl.daemon_heartbeat_ms.load(Ordering::Acquire), 123_456);
    assert_eq!(ctrl.abort_requested.load(Ordering::Acquire), 0);

    let pkt = build_apply_startup_hook_packet(r"C:\FocusGate.LeakRepair.net8.dll");
    assert_eq!(&pkt[..14], b"DOTNET_IPC_V1\0");
    assert_eq!(pkt[16], 0x04);
    assert_eq!(pkt[17], 0x07);

    let mut reply = Vec::new();
    reply.extend_from_slice(b"DOTNET_IPC_V1\0");
    reply.extend_from_slice(&24u16.to_le_bytes());
    reply.push(0xFF);
    reply.push(0x00);
    reply.extend_from_slice(&0u16.to_le_bytes());
    reply.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(parse_apply_startup_hook_reply(&reply), Some(0));
}

/// Manual harness, not part of the normal run: runs the real leak repair against a process given
/// by `FOCUSGATE_REPAIR_TEST_PID` / `FOCUSGATE_REPAIR_TEST_EXE` and prints what it did.
#[test]
#[ignore]
fn external_pid_leak_repair() {
    let pid: u32 = std::env::var("FOCUSGATE_REPAIR_TEST_PID").unwrap().parse().unwrap();
    let exe = std::env::var("FOCUSGATE_REPAIR_TEST_EXE").unwrap();
    let kind = detect_dotnet_runtime(pid, &exe);
    let mut mgr = DotNetRepairManager::new(DotNetRepairPaths::discover());
    let t = mgr
        .trigger_and_wait(pid, &exe, std::time::Duration::from_secs(90))
        .expect("repair pass");
    println!(
        "FGT REPAIR runtime={kind:?} status={} closed_windows={} walked={} cut={} skipped={} heap_mb={}->{} elapsed_ms={} max_ui_slice_ms={}",
        t.status,
        t.last_closed_windows,
        t.last_walked_objects,
        t.last_edges_cut,
        t.last_edges_skipped,
        t.last_heap_before_bytes >> 20,
        t.last_heap_after_bytes >> 20,
        t.last_elapsed_ms,
        t.last_max_ui_slice_ms
    );
}

#[test]
fn small_app_is_left_alone_until_it_grows() {
    let mut cfg = PolicyConfig::default();
    cfg.enable_dotnet_leak_repair = true;
    cfg.trim_delay_ms = 5_000;

    let mut eng = ContainmentEngine::new(cfg, EnforceMode::Throttle, HashSet::new());
    let mut act = MockRepairActuator::default();
    let audio = AudioSnapshot::default();
    let unfocused = make_windows(100, 9004);

    // 120 MB: the module would cost more than a leak that small could give back.
    let small = make_dotnet_proc(9004, 120);
    eng.step(1_000, &unfocused, &small, &audio, &mut act);
    eng.step(60_000, &unfocused, &small, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9004).copied().unwrap_or(0), 0);

    // Grown to 400 MB: now it is worth a first pass.
    let grown = make_dotnet_proc(9004, 400);
    eng.step(120_000, &unfocused, &grown, &audio, &mut act);
    assert_eq!(act.repair_calls.get(&9004).copied(), Some(1));
}
