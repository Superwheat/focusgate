//! End-to-end Windows OS tests for `focusgate_core::live_cryo`:
//! - PEB `BeingDebugged` is cleared so `IsDebuggerPresent()` stays false
//! - Genuine unhandled access violations are forwarded unchanged (not swallowed)
//! - Bit-exact compress / fault-restore / thaw with zero handle leak across cycles
//! - Global shared budget stops compressing cleanly without evicting
//! - Hard-killing the governor across idle / faulting / compressing phases recovers the child
//!   bit-exactly through the crash watchdog
//! - Killing the watchdog alone triggers respawn + re-registration so a subsequent governor kill
//!   still recovers the child
//! - `WindowsActuator` enforces one owner per page when transitioning from live cryo to freeze

use focusgate_core::control::{run_crash_watchdog, ProcessActuator, WindowsActuator};
use focusgate_core::cryo::MAX_STORE_BYTES_GLOBAL;
use focusgate_core::live_cryo::{LiveCryoConfig, LiveCryoManager};
use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::Debug::IsDebuggerPresent;
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessHandleCount, OpenProcess, TerminateProcess, WaitForSingleObject,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ROLE_ENV: &str = "FOCUSGATE_LIVE_CRYO_ROLE";
const TARGET_PID_ENV: &str = "FOCUSGATE_LIVE_CRYO_TARGET_PID";
const PARENT_PID_ENV: &str = "FOCUSGATE_LIVE_CRYO_PARENT_PID";
const MARK: &str = "LCRYO ";

const FOUR_GIB: usize = 4 << 30;
const ONE_GIB: usize = 1 << 30;
const MIB: usize = 1 << 20;
const CAGE_DATA_BYTES: usize = 32 * MIB;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn fill_compressible_cage(region: &mut [u8], seed: u64) {
    let pattern = format!("{{\"live_cryo_seed\":{seed},\"payload\":\"focusgate_gc_heap_page_content_0123456789\"}}");
    let pat = pattern.as_bytes();
    for (i, b) in region.iter_mut().enumerate() {
        *b = pat[i % pat.len()];
    }
    // Tag every 4 KiB page uniquely so restoring any wrong page changes the checksum.
    for (page, chunk) in region.chunks_mut(4096).enumerate() {
        let tag = seed ^ ((page as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        chunk[..8].copy_from_slice(&tag.to_le_bytes());
    }
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct ProcClient {
    guard: ChildGuard,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl ProcClient {
    fn pid(&self) -> u32 {
        self.guard.child.id()
    }

    fn cmd(&mut self, line: &str) -> String {
        writeln!(self.stdin, "{line}").expect("write child cmd");
        self.stdin.flush().expect("flush child cmd");
        loop {
            let mut out = String::new();
            let n = self.stdout.read_line(&mut out).expect("read child reply");
            assert!(n > 0, "child exited unexpectedly while waiting for reply to {line:?}");
            if let Some(rest) = out.strip_prefix(MARK) {
                return rest.trim().to_string();
            }
        }
    }

    fn exit(mut self) {
        let _ = writeln!(self.stdin, "EXIT");
        let _ = self.stdin.flush();
        let _ = self.guard.child.wait();
    }
}

fn spawn_role(role: &str, extra_env: &[(&str, String)]) -> ProcClient {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "child_role_entry", "--nocapture"])
        .env(ROLE_ENV, role)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn test child");
    let stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    loop {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).expect("read child ready");
        assert!(n > 0, "child role {role} exited before READY");
        if line.starts_with(MARK) && line.contains("READY") {
            break;
        }
    }
    ProcClient {
        guard: ChildGuard { child },
        stdin,
        stdout,
    }
}

fn spawn_watchdog_for(parent_pid: u32) -> ChildGuard {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "child_role_entry", "--nocapture"])
        .env(ROLE_ENV, "watchdog")
        .env(PARENT_PID_ENV, parent_pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let child = cmd.spawn().expect("spawn test watchdog");
    // Wait until the watchdog has created its named pipe before returning.
    let pipe_name = focusgate_core::live_cryo::watchdog_pipe_name(parent_pid);
    let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if unsafe { WaitNamedPipeW(wide.as_ptr(), 50) } != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    ChildGuard { child }
}

fn make_watchdog_spawner(parent_pid: u32) -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(move || {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let _ = Command::new(exe)
            .args(["--exact", "child_role_entry", "--nocapture"])
            .env(ROLE_ENV, "watchdog")
            .env(PARENT_PID_ENV, parent_pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    })
}

fn run_target_role() {
    unsafe {
        let mut cage = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0100_0000_0000usize + slot * FOUR_GIB;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                cage = p as *mut u8;
                break;
            }
        }
        assert!(!cage.is_null(), "failed to reserve 4 GiB-aligned GC cage");
        let committed = VirtualAlloc(cage as *const c_void, CAGE_DATA_BYTES, MEM_COMMIT, PAGE_READWRITE);
        assert!(!committed.is_null(), "failed to commit GC cage");
        let slice = std::slice::from_raw_parts_mut(cage, CAGE_DATA_BYTES);
        fill_compressible_cage(slice, 0x51A7_C0DE);

        let touch_active = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::new(AtomicBool::new(false));
        let cage_addr = cage as usize;
        let bg_touch = touch_active.clone();
        let bg_stop = stop_bg.clone();
        let bg_thread = std::thread::spawn(move || {
            let mut idx = 0usize;
            while !bg_stop.load(Ordering::Acquire) {
                if bg_touch.load(Ordering::Acquire) {
                    let off = (idx * 65_536 + 4096) % CAGE_DATA_BYTES;
                    let ptr = (cage_addr + off) as *const u8;
                    std::hint::black_box(std::ptr::read_volatile(ptr));
                    idx = idx.wrapping_add(1);
                    std::thread::sleep(Duration::from_millis(1));
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });

        println!("{MARK}READY");
        let _ = std::io::stdout().flush();

        let stdin = std::io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            let cmd = line.trim();
            match cmd {
                "CHECKSUM" => {
                    let s = std::slice::from_raw_parts(cage, CAGE_DATA_BYTES);
                    println!("{MARK}{:016x}", fnv1a(s));
                    let _ = std::io::stdout().flush();
                }
                "PARTIAL_TOUCH" => {
                    // Touch 16 scattered 64 KiB slots to exercise fault-on-demand restoration.
                    let mut acc = 0u64;
                    for i in 0..16usize {
                        let off = i * 2 * MIB + 8192;
                        acc = acc.wrapping_add(std::ptr::read_volatile(cage.add(off)) as u64);
                    }
                    println!("{MARK}TOUCHED {acc}");
                    let _ = std::io::stdout().flush();
                }
                "IS_DEBUGGER" => {
                    println!("{MARK}{}", IsDebuggerPresent());
                    let _ = std::io::stdout().flush();
                }
                "START_TOUCH" => {
                    touch_active.store(true, Ordering::Release);
                    println!("{MARK}OK");
                    let _ = std::io::stdout().flush();
                }
                "STOP_TOUCH" => {
                    touch_active.store(false, Ordering::Release);
                    println!("{MARK}OK");
                    let _ = std::io::stdout().flush();
                }
                "CRASH_AV" => {
                    // Genuine unowned invalid-address dereference: must NOT be swallowed.
                    let bad = 0x1000usize as *const u8;
                    let v = std::ptr::read_volatile(bad);
                    println!("{MARK}UNEXPECTED {v}");
                    let _ = std::io::stdout().flush();
                }
                "EXIT" => break,
                _ => {
                    println!("{MARK}ERR");
                    let _ = std::io::stdout().flush();
                }
            }
        }
        stop_bg.store(true, Ordering::Release);
        let _ = bg_thread.join();
    }
}

fn run_governor_role() {
    let target_pid: u32 = std::env::var(TARGET_PID_ENV)
        .expect("TARGET_PID_ENV")
        .parse()
        .expect("parse target pid");
    let my_pid = std::process::id();
    let cfg = LiveCryoConfig::default();
    let live_store = Arc::new(AtomicUsize::new(0));
    let frozen_store = Arc::new(AtomicUsize::new(0));
    let mut mgr = LiveCryoManager::with_watchdog(
        cfg,
        true,
        make_watchdog_spawner(my_pid),
        live_store,
        frozen_store,
    );
    assert!(mgr.attach(target_pid), "governor attach failed");

    println!("{MARK}READY");
    let _ = std::io::stdout().flush();

    let stdin = std::io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        match line.trim() {
            "COMPRESS" => {
                let ok = mgr.compress_sync(target_pid, false);
                let st = mgr.pid_stats(target_pid);
                println!("{MARK}OK {ok} {} {}", st.compressed_raw_bytes, st.store_bytes);
                let _ = std::io::stdout().flush();
            }
            "COMPRESS_ASYNC" => {
                let ok = mgr.compress_async(target_pid, false);
                println!("{MARK}OK {ok}");
                let _ = std::io::stdout().flush();
            }
            "THAW_ASYNC" => {
                let ok = mgr.thaw_async(target_pid);
                println!("{MARK}OK {ok}");
                let _ = std::io::stdout().flush();
            }
            "WD_PID" => {
                println!("{MARK}{}", mgr.watchdog_pid().unwrap_or(0));
                let _ = std::io::stdout().flush();
            }
            "MAINTAIN" => {
                mgr.maintain();
                println!("{MARK}{}", mgr.watchdog_pid().unwrap_or(0));
                let _ = std::io::stdout().flush();
            }
            "STATS" => {
                let st = mgr.pid_stats(target_pid);
                println!(
                    "{MARK}{} {} {}",
                    st.compressed_raw_bytes, st.store_bytes, st.faults_total
                );
                let _ = std::io::stdout().flush();
            }
            "EXIT" => {
                mgr.detach_all();
                break;
            }
            _ => {
                println!("{MARK}ERR");
                let _ = std::io::stdout().flush();
            }
        }
    }
}

#[test]
fn child_role_entry() {
    match std::env::var(ROLE_ENV).ok().as_deref() {
        Some("target") => run_target_role(),
        Some("governor") => run_governor_role(),
        Some("watchdog") => {
            let pid: u32 = std::env::var(PARENT_PID_ENV)
                .expect("PARENT_PID_ENV")
                .parse()
                .expect("parse parent pid");
            let _ = run_crash_watchdog(pid);
        }
        _ => {}
    }
}

fn process_handle_count() -> u32 {
    let mut count = 0u32;
    unsafe {
        assert_ne!(GetProcessHandleCount(GetCurrentProcess(), &mut count), 0);
    }
    count
}

fn kill_and_wait_pid(pid: u32) {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
        if !h.is_null() {
            let _ = TerminateProcess(h, 9);
            let _ = WaitForSingleObject(h, 5_000);
            CloseHandle(h);
        }
    }
}

fn wait_pid_exit(pid: u32, timeout_ms: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return true;
        }
        let w = WaitForSingleObject(h, timeout_ms);
        CloseHandle(h);
        w == 0
    }
}

#[test]
#[ignore = "unfinished live-compression work: attaches a debugger to its own child process; run by name once the feature work resumes"]
fn peb_being_debugged_is_cleared_on_attach() {
    let mut target = spawn_role("target", &[]);
    let tpid = target.pid();
    assert_eq!(target.cmd("IS_DEBUGGER"), "0");

    let live_store = Arc::new(AtomicUsize::new(0));
    let frozen_store = Arc::new(AtomicUsize::new(0));
    let mut mgr = LiveCryoManager::with_watchdog(
        LiveCryoConfig::default(),
        false,
        Arc::new(|| {}),
        live_store,
        frozen_store,
    );
    assert!(mgr.attach(tpid));
    assert_eq!(
        target.cmd("IS_DEBUGGER"),
        "0",
        "PEB->BeingDebugged must be cleared immediately after NtDebugActiveProcess"
    );
    assert!(mgr.detach(tpid));
    target.exit();
}

#[test]
#[ignore = "unfinished live-compression work: attaches a debugger to its own child process; run by name once the feature work resumes"]
fn genuine_unhandled_access_violation_is_forwarded_and_crashes_child() {
    let mut target = spawn_role("target", &[]);
    let tpid = target.pid();

    let live_store = Arc::new(AtomicUsize::new(0));
    let frozen_store = Arc::new(AtomicUsize::new(0));
    let mut mgr = LiveCryoManager::with_watchdog(
        LiveCryoConfig::default(),
        false,
        Arc::new(|| {}),
        live_store,
        frozen_store,
    );
    assert!(mgr.attach(tpid));
    assert!(mgr.compress_sync(tpid, false));
    assert!(mgr.pid_stats(tpid).compressed_raw_bytes >= 16 * MIB as u64);

    // Trigger genuine unowned AV inside the child; fault loop must forward DBG_EXCEPTION_NOT_HANDLED.
    writeln!(target.stdin, "CRASH_AV").unwrap();
    target.stdin.flush().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = target.guard.child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "child hung instead of crashing on genuine unowned AV"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        status.code().map(|c| c as u32),
        Some(0xC000_0005),
        "expected STATUS_ACCESS_VIOLATION (0xC0000005), got {status:?}"
    );
    mgr.detach_all();
}

#[test]
#[ignore = "unfinished live-compression work: attaches a debugger to its own child process; run by name once the feature work resumes"]
fn compress_fault_restore_thaw_is_bit_exact_and_zero_handle_leak() {
    let mut target = spawn_role("target", &[]);
    let tpid = target.pid();
    let expected = target.cmd("CHECKSUM");

    let live_store = Arc::new(AtomicUsize::new(0));
    let frozen_store = Arc::new(AtomicUsize::new(0));
    let mut mgr = LiveCryoManager::with_watchdog(
        LiveCryoConfig::default(),
        false,
        Arc::new(|| {}),
        live_store,
        frozen_store,
    );

    // Warm up runtime threads once so handle baseline reflects steady state.
    assert!(mgr.attach(tpid));
    assert!(mgr.compress_sync(tpid, false));
    assert!(mgr.detach(tpid));
    let handles_start = process_handle_count();

    for cycle in 0..8 {
        assert!(mgr.attach(tpid), "attach failed on cycle {cycle}");
        assert!(mgr.compress_sync(tpid, false), "compress failed on cycle {cycle}");
        let st = mgr.pid_stats(tpid);
        assert!(
            st.compressed_raw_bytes >= 16 * MIB as u64,
            "cycle {cycle}: expected >=16 MiB compressed, got {}",
            st.compressed_raw_bytes
        );
        assert!(
            st.store_bytes > 0 && st.store_bytes < st.compressed_raw_bytes / 2,
            "cycle {cycle}: store_bytes={} should be much smaller than raw={}",
            st.store_bytes,
            st.compressed_raw_bytes
        );

        let touched = target.cmd("PARTIAL_TOUCH");
        assert!(touched.starts_with("TOUCHED"));
        assert!(mgr.pid_stats(tpid).faults_total >= 1);

        assert!(mgr.thaw_async(tpid));
        let _ = mgr.wait_thaw(tpid);
        assert_eq!(mgr.pid_stats(tpid).compressed_raw_bytes, 0);
        assert_eq!(
            target.cmd("CHECKSUM"),
            expected,
            "cycle {cycle}: checksum mismatch after fault+thaw"
        );
        assert!(mgr.detach(tpid));
    }

    let handles_end = process_handle_count();
    assert!(
        handles_end <= handles_start + 8,
        "handle leak detected across 8 attach/compress/detach cycles: start={handles_start} end={handles_end}"
    );
    mgr.detach_all();
    target.exit();
}

#[test]
#[ignore = "unfinished live-compression work: attaches a debugger to its own child process; run by name once the feature work resumes"]
fn shared_global_budget_stops_compressing_cleanly_without_evicting() {
    let mut target = spawn_role("target", &[]);
    let tpid = target.pid();
    let expected = target.cmd("CHECKSUM");

    let live_store = Arc::new(AtomicUsize::new(0));
    // Pre-fill frozen store to leave < 1 slab (2 MiB) of global budget.
    let frozen_store = Arc::new(AtomicUsize::new(MAX_STORE_BYTES_GLOBAL - MIB));
    let mut mgr = LiveCryoManager::with_watchdog(
        LiveCryoConfig::default(),
        false,
        Arc::new(|| {}),
        live_store,
        frozen_store.clone(),
    );
    assert!(mgr.attach(tpid));
    assert!(mgr.compress_sync(tpid, false));
    assert_eq!(
        mgr.pid_stats(tpid).compressed_raw_bytes,
        0,
        "must not compress when shared global budget is full"
    );
    assert_eq!(mgr.store_bytes(), 0);

    // Free room for exactly one 2 MiB slab -> compresses up to budget and stops cleanly.
    frozen_store.store(MAX_STORE_BYTES_GLOBAL - 2 * MIB, Ordering::Release);
    assert!(mgr.compress_sync(tpid, false));
    let st = mgr.pid_stats(tpid);
    assert!(st.compressed_raw_bytes > 0);
    assert!(
        mgr.store_bytes() <= 2 * MIB as u64,
        "store_bytes={} exceeded remaining 2 MiB global budget",
        mgr.store_bytes()
    );
    assert_eq!(target.cmd("CHECKSUM"), expected);
    mgr.detach_all();
    target.exit();
}

#[test]
#[ignore = "unfinished live-compression work: attaches a debugger to its own child process; run by name once the feature work resumes"]
fn hard_killed_governor_recovers_live_cryo_target_via_watchdog_across_phases() {
    let mut target = spawn_role("target", &[]);
    let tpid = target.pid();
    let expected = target.cmd("CHECKSUM");

    // Test 6 hard-kill scenarios: idle compressed, active faulting, mid-compress, mid-thaw.
    let phases = [
        "idle",
        "faulting",
        "mid_compress",
        "mid_thaw",
        "faulting",
        "idle",
    ];
    for (round, phase) in phases.iter().enumerate() {
        let mut gov = spawn_role("governor", &[(TARGET_PID_ENV, tpid.to_string())]);
        let wd_pid: u32 = gov.cmd("WD_PID").parse().expect("parse wd pid");
        assert!(wd_pid != 0, "round {round}: governor did not spawn watchdog");

        match *phase {
            "idle" => {
                let rep = gov.cmd("COMPRESS");
                assert!(rep.starts_with("OK true"), "round {round}: {rep}");
            }
            "faulting" => {
                let rep = gov.cmd("COMPRESS");
                assert!(rep.starts_with("OK true"), "round {round}: {rep}");
                assert_eq!(target.cmd("START_TOUCH"), "OK");
                std::thread::sleep(Duration::from_millis(35));
            }
            "mid_compress" => {
                let _ = gov.cmd("COMPRESS_ASYNC");
                std::thread::sleep(Duration::from_millis(12));
            }
            "mid_thaw" => {
                let rep = gov.cmd("COMPRESS");
                assert!(rep.starts_with("OK true"), "round {round}: {rep}");
                let _ = gov.cmd("THAW_ASYNC");
                std::thread::sleep(Duration::from_millis(6));
            }
            _ => unreachable!(),
        }

        // Hard-kill governor with TerminateProcess without cleanup.
        gov.guard.child.kill().expect("kill governor");
        let _ = gov.guard.child.wait();

        assert!(
            wait_pid_exit(wd_pid, 10_000),
            "round {round} ({phase}): watchdog {wd_pid} did not finish recovery within 10s"
        );
        if *phase == "faulting" {
            assert_eq!(target.cmd("STOP_TOUCH"), "OK");
        }
        assert_eq!(
            target.cmd("CHECKSUM"),
            expected,
            "round {round} ({phase}): target memory corrupted or lost after governor kill"
        );
        assert_eq!(
            target.cmd("IS_DEBUGGER"),
            "0",
            "round {round} ({phase}): target still had BeingDebugged set after recovery"
        );
    }

    target.exit();
}

#[test]
#[ignore = "unfinished live-compression work: attaches a debugger to its own child process; run by name once the feature work resumes"]
fn killing_watchdog_while_governor_runs_respawns_watchdog_and_still_survives_governor_kill() {
    let mut target = spawn_role("target", &[]);
    let tpid = target.pid();
    let expected = target.cmd("CHECKSUM");

    let mut gov = spawn_role("governor", &[(TARGET_PID_ENV, tpid.to_string())]);
    let wd_pid_1: u32 = gov.cmd("WD_PID").parse().unwrap();
    assert!(wd_pid_1 != 0);
    let rep = gov.cmd("COMPRESS");
    assert!(rep.starts_with("OK true"), "{rep}");

    // Kill ONLY the watchdog while governor and target are running with compressed pages.
    kill_and_wait_pid(wd_pid_1);

    // Governor detects dead watchdog, spawns a replacement, and re-registers dbg + ctrl + slabs.
    let wd_pid_2: u32 = gov.cmd("MAINTAIN").parse().unwrap();
    assert!(
        wd_pid_2 != 0 && wd_pid_2 != wd_pid_1,
        "expected fresh watchdog pid (old={wd_pid_1}, new={wd_pid_2})"
    );

    // Target must still fault-restore cleanly while alive.
    assert!(target.cmd("PARTIAL_TOUCH").starts_with("TOUCHED"));

    // Now hard-kill the governor: the respawned watchdog MUST recover the target bit-exactly!
    gov.guard.child.kill().unwrap();
    let _ = gov.guard.child.wait();
    assert!(wait_pid_exit(wd_pid_2, 10_000));
    assert_eq!(target.cmd("CHECKSUM"), expected);
    target.exit();
}

#[test]
#[ignore = "unfinished live-compression work: attaches a debugger to its own child process; run by name once the feature work resumes"]
fn windows_actuator_enforces_one_owner_per_page_between_live_cryo_and_freeze() {
    let mut target = spawn_role("target", &[]);
    let tpid = target.pid();
    let expected = target.cmd("CHECKSUM");

    // Pre-start a watchdog for our own test process so WindowsActuator connects immediately.
    let wd = spawn_watchdog_for(std::process::id());
    let mut act = WindowsActuator::new(None);
    assert!(act.live_cryo_attach(tpid), "WindowsActuator::live_cryo_attach failed");
    assert!(act.live_cryo_compress(tpid));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = act.live_cryo_stats(tpid);
        if !st.compress_active && st.compressed_raw_bytes > 0 {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let st = act.live_cryo_stats(tpid);
    assert!(
        st.compressed_raw_bytes >= 16 * MIB as u64,
        "expected >= 16 MiB compressed, got {:?}",
        st
    );

    // Freezing via WindowsActuator MUST detach live-cryo first (one owner per page).
    assert!(act.set_suspended(tpid, true));
    assert!(!act.live_cryo_stats(tpid).attached);
    assert_eq!(act.live_cryo_store_bytes(), 0);
    // Refuses to re-attach live-cryo while suspended.
    assert!(!act.live_cryo_attach(tpid));

    // Resume and verify target memory is 100% bit-exact.
    assert!(act.set_suspended(tpid, false));
    assert_eq!(target.cmd("CHECKSUM"), expected);
    act.restore_all();
    drop(wd);
    target.exit();
}
