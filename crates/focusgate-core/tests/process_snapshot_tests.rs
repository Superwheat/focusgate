//! The process snapshot reads everything from the system's process list in one call. These
//! tests hold it to what asking each process directly returns, on whatever is running now.
//! Read-only: nothing here changes another process.

use focusgate_core::process::ProcessInspector;
use std::collections::{HashMap, HashSet};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetPriorityClass, GetProcessIoCounters, GetProcessTimes, OpenProcess, IO_COUNTERS,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[link(name = "kernel32")]
extern "system" {
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
}

/// What the snapshot used to ask one process directly.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Direct {
    working_set: u64,
    pagefile: u64,
    cpu_100ns: u64,
    io_read: u64,
    io_write: u64,
    create_100ns: u64,
    priority_class: u32,
}

fn ft(t: FILETIME) -> u64 {
    ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64
}

fn ask_directly(pid: u32) -> Option<Direct> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut mem: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        mem.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let mem_ok = K32GetProcessMemoryInfo(h, &mut mem, mem.cb) != 0;
        let (mut c, mut e, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) =
            (std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed());
        let times_ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0;
        let mut io: IO_COUNTERS = std::mem::zeroed();
        let io_ok = GetProcessIoCounters(h, &mut io) != 0;
        let priority_class = GetPriorityClass(h);
        CloseHandle(h);
        (mem_ok && times_ok && io_ok).then(|| Direct {
            working_set: mem.WorkingSetSize as u64,
            pagefile: mem.PagefileUsage as u64,
            cpu_100ns: ft(k) + ft(u),
            io_read: io.ReadTransferCount,
            io_write: io.WriteTransferCount,
            create_100ns: ft(c),
            priority_class,
        })
    }
}

/// (pid, parent pid, exe name) the way the snapshot used to list processes.
fn toolhelp_list() -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        assert!(snap != INVALID_HANDLE_VALUE && !snap.is_null());
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(260);
                out.push((
                    entry.th32ProcessID,
                    entry.th32ParentProcessID,
                    String::from_utf16_lossy(&entry.szExeFile[..len]),
                ));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[test]
fn snapshot_lists_the_same_processes_with_the_same_names_and_parents() {
    let mut inspector = ProcessInspector::default();
    let before: HashMap<u32, (u32, String)> =
        toolhelp_list().into_iter().map(|(p, pp, n)| (p, (pp, n))).collect();
    let snap = inspector.snapshot(&HashSet::new());
    let after: HashMap<u32, (u32, String)> =
        toolhelp_list().into_iter().map(|(p, pp, n)| (p, (pp, n))).collect();

    assert!(snap.by_pid.len() > 20, "snapshot found only {} processes", snap.by_pid.len());
    assert!(!snap.by_pid.contains_key(&0) && !snap.by_pid.contains_key(&4));

    let mut compared = 0;
    for (pid, info) in &snap.by_pid {
        // A process that started or exited during the test is in only one of the lists.
        let (Some(b), Some(a)) = (before.get(pid), after.get(pid)) else {
            continue;
        };
        if b != a {
            continue;
        }
        assert_eq!(info.parent_pid, b.0, "parent of pid {pid}");
        assert_eq!(info.exe_name, b.1, "name of pid {pid}");
        compared += 1;
    }
    assert!(compared > 20, "only {compared} processes could be compared");

    // Everything that was there the whole time is in the snapshot.
    for pid in before.keys().filter(|p| **p > 4 && after.contains_key(p)) {
        assert!(snap.by_pid.contains_key(pid), "pid {pid} missing from the snapshot");
    }
}

#[test]
fn snapshot_numbers_match_what_each_process_reports_directly() {
    let mut inspector = ProcessInspector::default();
    // First pass fills the per-process cache, so the checked pass is the steady-state path.
    let _ = inspector.snapshot(&HashSet::new());

    let pids: Vec<u32> = toolhelp_list().into_iter().map(|e| e.0).filter(|p| *p > 4).collect();
    let before: HashMap<u32, Direct> =
        pids.iter().filter_map(|&p| ask_directly(p).map(|d| (p, d))).collect();
    let snap = inspector.snapshot(&HashSet::new());
    let after: HashMap<u32, Direct> =
        pids.iter().filter_map(|&p| ask_directly(p).map(|d| (p, d))).collect();

    let (mut checked, mut still, mut closed) = (0, 0, 0);
    for (pid, info) in &snap.by_pid {
        let mut session = 0u32;
        if unsafe { ProcessIdToSessionId(*pid, &mut session) } != 0 {
            assert_eq!(info.session_id, Some(session), "session of pid {pid}");
        }

        let (Some(b), Some(a)) = (before.get(pid), after.get(pid)) else {
            // Not openable (or gone): it must report nothing, exactly as it always did.
            if !before.contains_key(pid) && !after.contains_key(pid) {
                assert_eq!(
                    (
                        info.working_set_bytes,
                        info.pagefile_bytes,
                        info.cpu_time_100ns,
                        info.io_read_bytes,
                        info.io_write_bytes,
                        info.create_time_100ns,
                        info.priority_class,
                    ),
                    (0, 0, 0, 0, 0, 0, 0),
                    "pid {pid} cannot be opened but reported values"
                );
                assert!(info.exe_path.is_empty() && info.command_line.is_empty());
                closed += 1;
            }
            continue;
        };
        if b.create_100ns != a.create_100ns {
            continue; // the pid was reused mid-test
        }
        assert_eq!(info.create_time_100ns, b.create_100ns, "start time of pid {pid}");
        if b.priority_class == a.priority_class {
            assert_eq!(info.priority_class, b.priority_class, "priority of pid {pid}");
        }
        // Counters only go up, so the snapshot has to sit between the two direct readings.
        assert!(
            b.cpu_100ns <= info.cpu_time_100ns && info.cpu_time_100ns <= a.cpu_100ns,
            "cpu of pid {pid}: {} then {} then {}",
            b.cpu_100ns,
            info.cpu_time_100ns,
            a.cpu_100ns
        );
        assert!(b.io_read <= info.io_read_bytes && info.io_read_bytes <= a.io_read);
        assert!(b.io_write <= info.io_write_bytes && info.io_write_bytes <= a.io_write);
        // Memory moves both ways; where it stood still the snapshot has to match exactly.
        if b.working_set == a.working_set && b.pagefile == a.pagefile {
            assert_eq!(info.working_set_bytes, b.working_set, "working set of pid {pid}");
            assert_eq!(info.pagefile_bytes, b.pagefile, "commit of pid {pid}");
            still += 1;
        }
        assert!(!info.exe_path.is_empty(), "pid {pid} is openable but has no path");
        checked += 1;
    }
    assert!(checked > 20, "only {checked} processes could be checked");
    assert!(still > 10, "only {still} processes held still long enough to compare memory");
    println!("checked {checked}, memory compared exactly on {still}, not openable {closed}");
}

#[test]
fn repeated_snapshots_keep_the_same_processes_and_details() {
    let mut inspector = ProcessInspector::default();
    let first = inspector.snapshot(&HashSet::new());
    for _ in 0..20 {
        let next = inspector.snapshot(&HashSet::new());
        for (pid, a) in &first.by_pid {
            let Some(b) = next.by_pid.get(pid) else {
                continue;
            };
            if a.create_time_100ns != b.create_time_100ns {
                continue;
            }
            assert_eq!(a.exe_path, b.exe_path);
            assert_eq!(a.command_line, b.command_line);
            assert_eq!(a.session_id, b.session_id);
            assert_eq!(a.app_root_pid, b.app_root_pid);
        }
    }
}
