use focusgate_shared::{
    detect_anticheat_by_name, detect_anticheat_on_disk, is_protected_system_process,
    is_windows_os_path, AntiCheatKind, ProcessRole,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, ABOVE_NORMAL_PRIORITY_CLASS,
    BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
    PROCESS_QUERY_LIMITED_INFORMATION, REALTIME_PRIORITY_CLASS,
};

#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[link(name = "kernel32")]
extern "system" {
    fn ProcessIdToSessionId(dwprocessid: u32, psessionid: *mut u32) -> i32;
    fn GlobalMemoryStatusEx(lpbuffer: *mut MemoryStatusEx) -> i32;
}

pub fn query_system_ram_load_pct() -> u8 {
    unsafe {
        let mut st: MemoryStatusEx = std::mem::zeroed();
        st.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
        if GlobalMemoryStatusEx(&mut st) != 0 {
            st.dw_memory_load.min(100) as u8
        } else {
            0
        }
    }
}

pub(crate) fn query_process_session_id(pid: u32) -> Option<u32> {
    let mut sid: u32 = 0;
    if unsafe { ProcessIdToSessionId(pid, &mut sid) } != 0 {
        Some(sid)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
    pub exe_path: String,
    pub session_id: Option<u32>,
    pub anticheat: Option<AntiCheatKind>,
    pub command_line: String,
    pub role: ProcessRole,
    pub working_set_bytes: u64,
    pub pagefile_bytes: u64,
    pub cpu_time_100ns: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub create_time_100ns: u64,
    pub priority_class: u32,
    /// True when the browser/app itself set this process to IDLE_PRIORITY_CLASS
    /// (Chromium's kernel signal for silent background renderer tabs).
    pub browser_marked_background: bool,
    /// Root PID of the desktop application group (e.g. the main chrome.exe / discord.exe).
    pub app_root_pid: u32,
}

#[derive(Debug, Default)]
pub struct ProcessSnapshot {
    pub by_pid: HashMap<u32, ProcessInfo>,
    /// Root PID -> all PIDs belonging to that app tree (including root).
    pub groups: HashMap<u32, Vec<u32>>,
    /// App root PIDs that currently have an active compiler/agent/build/transfer/render descendant.
    pub work_active_roots: HashSet<u32>,
    /// App root PIDs where any process in the app group owns an established remote TCP socket.
    pub tcp_connected_roots: HashSet<u32>,
    /// True when the user's Downloads folder has a live `.crdownload`/`.opdownload`/`.part` file
    /// modified in the last few seconds (genuine browser download, zero Mojo IPC false positives).
    pub active_browser_download: bool,
    /// Current physical system RAM usage percentage (0..=100) from `GlobalMemoryStatusEx`.
    pub system_ram_load_pct: u8,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

fn get_nt_query_information_process() -> Option<NtQueryInformationProcessFn> {
    static FN: std::sync::OnceLock<Option<NtQueryInformationProcessFn>> =
        std::sync::OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(ntdll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, b"NtQueryInformationProcess\0".as_ptr());
        proc.map(|p| std::mem::transmute::<_, NtQueryInformationProcessFn>(p))
    })
}

type GetExtendedTcpTableFn = unsafe extern "system" fn(
    p_tcp_table: *mut c_void,
    pdw_size: *mut u32,
    b_order: i32,
    ul_af: u32,
    table_class: u32,
    reserved: u32,
) -> u32;

fn get_extended_tcp_table() -> Option<GetExtendedTcpTableFn> {
    static FN: std::sync::OnceLock<Option<GetExtendedTcpTableFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let dll: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, b"GetExtendedTcpTable\0".as_ptr());
        proc.map(|p| std::mem::transmute::<_, GetExtendedTcpTableFn>(p))
    })
}

fn is_shell_or_launcher_exe(exe_name: &str, exe_path: &str, session_id: Option<u32>) -> bool {
    if is_protected_system_process(exe_name, exe_path, session_id) {
        return true;
    }
    matches!(
        exe_name.to_ascii_lowercase().as_str(),
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wt.exe"
            | "windowsterminal.exe"
            | "conhost.exe"
            | "bash.exe"
            | "sh.exe"
    )
}

fn has_embedded_browser_signal(lower_cmd: &str) -> bool {
    lower_cmd.contains("--embedded-browser-webview")
        || lower_cmd.contains("--webview-exe-name=")
        || lower_cmd.contains("--mojo-named-platform-channel-pipe=")
        || lower_cmd.contains("--browser-subprocess-path=")
        || lower_cmd.contains("--parent-pid=")
        || lower_cmd.contains("--host-pid=")
        || lower_cmd.contains("--type=")
}

fn parse_embedded_host_pid(lower_cmd: &str) -> Option<u32> {
    for flag in [
        "--mojo-named-platform-channel-pipe=",
        "--parent-pid=",
        "--host-pid=",
    ] {
        if let Some(rest) = lower_cmd.split(flag).nth(1) {
            let digits: String = rest
                .trim_start_matches('"')
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(pid) = digits.parse::<u32>() {
                if pid > 4 {
                    return Some(pid);
                }
            }
        }
    }
    None
}

/// Structurally adopts embedded browser/webview engines (e.g. WebView2 `msedgewebview2.exe`,
/// QtWebEngine, CEF helper subprocesses) into their hosting desktop application's `app_root_pid`
/// so focusing, hovering, viewing, or playing audio in the host app keeps its embedded UI alive.
fn resolve_embedded_host_roots(by_pid: &mut HashMap<u32, ProcessInfo>) {
    let unique_roots: Vec<u32> = by_pid
        .values()
        .map(|p| p.app_root_pid)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let mut adopted_to: HashMap<u32, u32> = HashMap::new();
    for root_pid in unique_roots {
        let Some(info) = by_pid.get(&root_pid) else {
            continue;
        };
        let lower_cmd = info.command_line.to_ascii_lowercase();
        if !has_embedded_browser_signal(&lower_cmd) {
            continue;
        }
        let candidate_host = [info.parent_pid, parse_embedded_host_pid(&lower_cmd).unwrap_or(0)]
            .into_iter()
            .find(|&hpid| {
                hpid > 4
                    && hpid != root_pid
                    && by_pid.get(&hpid).is_some_and(|h| {
                        h.app_root_pid != root_pid
                            && !is_shell_or_launcher_exe(&h.exe_name, &h.exe_path, h.session_id)
                    })
            });
        if let Some(host_pid) = candidate_host {
            if let Some(host) = by_pid.get(&host_pid) {
                adopted_to.insert(root_pid, host.app_root_pid);
            }
        }
    }

    if adopted_to.is_empty() {
        return;
    }

    let mut final_root: HashMap<u32, u32> = HashMap::with_capacity(adopted_to.len());
    for &start in adopted_to.keys() {
        let mut cur = start;
        for _ in 0..8 {
            let Some(&next) = adopted_to.get(&cur) else {
                break;
            };
            if next == cur || next == start {
                break;
            }
            cur = next;
        }
        final_root.insert(start, cur);
    }

    for info in by_pid.values_mut() {
        if let Some(&new_root) = final_root.get(&info.app_root_pid) {
            info.app_root_pid = new_root;
        }
    }
}

/// Finalizes `app_root_pid` and structural roles across all discovered processes.
pub fn finalize_process_tree(by_pid: &mut HashMap<u32, ProcessInfo>) {
    resolve_embedded_host_roots(by_pid);

    let (multiprocess_roots, _) = derive_structural_app_roots(by_pid);
    // Preserve any embedded browser broker (e.g. `msedgewebview2.exe` parenting `--type=renderer`
    // children inside a host app) as `BrowserMain` so it is never demoted to `Utility`/suspended.
    let browser_broker_pids: HashSet<u32> = by_pid
        .values()
        .filter(|p| p.role != ProcessRole::NativeApp && p.parent_pid > 4)
        .map(|p| p.parent_pid)
        .collect();

    for info in by_pid.values_mut() {
        if info.role == ProcessRole::NativeApp && multiprocess_roots.contains(&info.app_root_pid) {
            if info.pid == info.app_root_pid || browser_broker_pids.contains(&info.pid) {
                info.role = ProcessRole::BrowserMain;
            } else if info.command_line.contains("--") {
                info.role = ProcessRole::Utility;
            } else {
                info.role = ProcessRole::BrowserMain;
            }
        }
    }
}

/// Pure structural classifier for process roles from command-line flags and OS priority.
/// Works universally across any Chromium, Electron, CEF, WebView2, or Gecko app regardless of `.exe` name.
pub fn classify_process_role(
    command_line: &str,
    priority_class: u32,
    has_same_exe_parent: bool,
) -> (ProcessRole, bool) {
    let lower_cmd = command_line.to_ascii_lowercase();
    let is_idle_prio = priority_class == IDLE_PRIORITY_CLASS;

    if lower_cmd.contains("--type=gpu-process") {
        return (ProcessRole::GpuProcess, is_idle_prio);
    }
    if lower_cmd.contains("--type=renderer")
        || lower_cmd.contains("-contentproc")
        || lower_cmd.contains("--type=tab")
    {
        if lower_cmd.contains("--extension-process") {
            return (ProcessRole::Extension, is_idle_prio);
        }
        // Chromium sets hidden/background silent renderers (including preloaded NTPs) to
        // IDLE_PRIORITY_CLASS while keeping visible tabs, visible OOPIFs, and audible/WebRTC tabs
        // at NORMAL_PRIORITY_CLASS.
        let role = if is_idle_prio {
            ProcessRole::RendererBackground
        } else {
            ProcessRole::RendererActive
        };
        return (role, is_idle_prio);
    }
    if lower_cmd.contains("audio.mojom.audioservice")
        || lower_cmd.contains("audiodevice")
        || lower_cmd.contains("discord_voice")
    {
        return (ProcessRole::AudioService, false);
    }
    if lower_cmd.contains("network.mojom.networkservice")
        || (lower_cmd.contains("--type=utility") && lower_cmd.contains("--utility-sub-type="))
    {
        // Never suspend Chromium Mojo service utilities (NetworkService, StorageService,
        // PlatformRuntimeService, VideoCaptureService, etc.) — suspending them triggers
        // service-manager timeouts and duplicate utility respawns.
        return (ProcessRole::NetworkService, is_idle_prio);
    }
    if lower_cmd.contains("--type=utility")
        || lower_cmd.contains("--type=crashpad-handler")
        || lower_cmd.contains("--type=ppapi")
        || lower_cmd.contains("--type=zygote")
        || lower_cmd.contains("--type=broker")
        || lower_cmd.contains("-rdd")
    {
        return (ProcessRole::Utility, is_idle_prio);
    }

    if has_same_exe_parent && lower_cmd.contains("--type=") {
        return (ProcessRole::Utility, is_idle_prio);
    }

    (ProcessRole::NativeApp, false)
}

/// Structurally detects multi-process apps (Chromium/Electron/CEF/Gecko/WebView2) and multi-tab
/// web browsers from live process trees and command lines — with zero hardcoded `.exe` lists.
pub fn derive_structural_app_roots(
    by_pid: &HashMap<u32, ProcessInfo>,
) -> (HashSet<u32>, HashSet<u32>) {
    let mut multiprocess_roots: HashSet<u32> = HashSet::new();
    let mut renderer_counts: HashMap<u32, usize> = HashMap::new();
    let mut browser_signal_roots: HashSet<u32> = HashSet::new();

    for info in by_pid.values() {
        if info.role != ProcessRole::NativeApp {
            multiprocess_roots.insert(info.app_root_pid);
        }
        match info.role {
            ProcessRole::RendererActive | ProcessRole::RendererBackground => {
                *renderer_counts.entry(info.app_root_pid).or_insert(0) += 1;
            }
            ProcessRole::Extension => {
                browser_signal_roots.insert(info.app_root_pid);
            }
            _ => {}
        }
        if !info.command_line.is_empty() {
            let lower = info.command_line.to_ascii_lowercase();
            if lower.contains("--instant-process")
                || lower.contains("-contentproc")
                || lower.contains("--profile-directory=")
                || lower.contains("--restore-last-session")
            {
                browser_signal_roots.insert(info.app_root_pid);
            }
        }
    }

    let mut multitab_browser_roots: HashSet<u32> = HashSet::new();
    for &root in &multiprocess_roots {
        let renderers = renderer_counts.get(&root).copied().unwrap_or(0);
        if renderers >= 2 || browser_signal_roots.contains(&root) {
            multitab_browser_roots.insert(root);
        }
    }

    (multiprocess_roots, multitab_browser_roots)
}

#[derive(Debug, Clone)]
struct CachedProcessMeta {
    exe_path: String,
    session_id: Option<u32>,
    anticheat: Option<AntiCheatKind>,
    command_line: String,
    /// False for a process we are not allowed to open (system services, protected processes).
    openable: bool,
}

/// Caches immutable image paths, session IDs, and command lines per `(pid, creation_time)` so we
/// don't re-query PEB/path every tick.
#[derive(Default)]
pub struct ProcessInspector {
    meta_cache: HashMap<(u32, u64), CachedProcessMeta>,
    last_download_scan: Option<std::time::Instant>,
    cached_browser_download: bool,
    last_tcp_scan: Option<std::time::Instant>,
    cached_tcp_pids: HashSet<u32>,
    /// Reused buffer for the system process list (kept 8-byte aligned).
    list_buf: Vec<u64>,
    last_closed_retry: Option<std::time::Instant>,
}

impl ProcessInspector {
    pub fn snapshot(&mut self, managed_by_us: &HashSet<u32>) -> ProcessSnapshot {
        let Some(raw_entries) = list_system_processes(&mut self.list_buf) else {
            return ProcessSnapshot::default();
        };

        // A process that could not be opened is asked again every few seconds, not every cycle.
        let now = std::time::Instant::now();
        let retry_closed = self
            .last_closed_retry
            .map_or(true, |t| now.duration_since(t) >= CLOSED_RETRY_EVERY);
        if retry_closed {
            self.last_closed_retry = Some(now);
        }

        let pid_to_exe: HashMap<u32, String> = raw_entries
            .iter()
            .map(|r| (r.pid, r.exe_name.to_ascii_lowercase()))
            .collect();
        let pid_to_parent: HashMap<u32, u32> =
            raw_entries.iter().map(|r| (r.pid, r.parent_pid)).collect();

        let mut alive_keys: HashSet<(u32, u64)> = HashSet::with_capacity(raw_entries.len());
        let mut by_pid: HashMap<u32, ProcessInfo> = HashMap::with_capacity(raw_entries.len());

        for raw in raw_entries {
            let (pid, ppid) = (raw.pid, raw.parent_pid);
            if pid <= 4 {
                continue;
            }
            let parent_exe = pid_to_exe.get(&ppid).map(String::as_str);
            alive_keys.insert((pid, raw.create_time_100ns));
            let meta = self.process_meta(&raw, parent_exe, retry_closed);
            // A process we may not open reports nothing but its name and session, as before.
            let (ws, pf, cpu_100ns, io_read, io_write, create_100ns, prio) = if meta.openable {
                (
                    raw.working_set_bytes,
                    raw.pagefile_bytes,
                    raw.cpu_time_100ns,
                    raw.io_read_bytes,
                    raw.io_write_bytes,
                    raw.create_time_100ns,
                    priority_class_of(raw.base_priority),
                )
            } else {
                (0, 0, 0, 0, 0, 0, 0)
            };
            let exe_name = raw.exe_name;

            let lower_exe = exe_name.to_ascii_lowercase();
            let has_same_exe_parent = parent_exe.map(|pexe| pexe == lower_exe).unwrap_or(false);

            let _ = managed_by_us;
            let (role, browser_marked_background) =
                classify_process_role(&meta.command_line, prio, has_same_exe_parent);

            let app_root_pid = resolve_app_root(pid, &lower_exe, &pid_to_parent, &pid_to_exe);

            by_pid.insert(
                pid,
                ProcessInfo {
                    pid,
                    parent_pid: ppid,
                    exe_name,
                    exe_path: meta.exe_path,
                    session_id: meta.session_id,
                    anticheat: meta.anticheat,
                    command_line: meta.command_line,
                    role,
                    working_set_bytes: ws,
                    pagefile_bytes: pf,
                    cpu_time_100ns: cpu_100ns,
                    io_read_bytes: io_read,
                    io_write_bytes: io_write,
                    create_time_100ns: create_100ns,
                    priority_class: prio,
                    browser_marked_background,
                    app_root_pid,
                },
            );
        }

        self.meta_cache.retain(|k, _| alive_keys.contains(k));

        // Structurally promote root & remaining helper processes of any detected multi-process app
        // (Chromium/Electron/CEF/Gecko/WebView2) to BrowserMain / Utility without any hardcoded exe list.
        finalize_process_tree(&mut by_pid);

        let mut groups: HashMap<u32, Vec<u32>> = HashMap::new();
        for info in by_pid.values() {
            groups.entry(info.app_root_pid).or_default().push(info.pid);
        }

        let tcp_pids = self.poll_established_tcp_pids();
        let mut tcp_connected_roots: HashSet<u32> = HashSet::new();
        for pid in tcp_pids {
            if let Some(info) = by_pid.get(&pid) {
                tcp_connected_roots.insert(info.app_root_pid);
            }
        }

        let active_browser_download = self.poll_active_browser_download();
        let system_ram_load_pct = query_system_ram_load_pct();

        ProcessSnapshot {
            by_pid,
            groups,
            work_active_roots: HashSet::new(),
            tcp_connected_roots,
            active_browser_download,
            system_ram_load_pct,
        }
    }

    fn poll_active_browser_download(&mut self) -> bool {
        let now = std::time::Instant::now();
        if let Some(last) = self.last_download_scan {
            if now.duration_since(last) < std::time::Duration::from_millis(1_500) {
                return self.cached_browser_download;
            }
        }
        self.last_download_scan = Some(now);
        self.cached_browser_download = has_recent_browser_download_file();
        self.cached_browser_download
    }

    fn poll_established_tcp_pids(&mut self) -> HashSet<u32> {
        let now = std::time::Instant::now();
        if let Some(last) = self.last_tcp_scan {
            if now.duration_since(last) < std::time::Duration::from_millis(2_000) {
                return self.cached_tcp_pids.clone();
            }
        }
        self.last_tcp_scan = Some(now);
        self.cached_tcp_pids = query_established_remote_tcp_pids();
        self.cached_tcp_pids.clone()
    }

    /// The parts of a process that never change (path, command line, anti-cheat), read once per
    /// process and kept until it exits.
    fn process_meta(
        &mut self,
        raw: &RawProcess,
        parent_exe: Option<&str>,
        retry_closed: bool,
    ) -> CachedProcessMeta {
        let key = (raw.pid, raw.create_time_100ns);
        if let Some(cached) = self.meta_cache.get(&key) {
            if cached.openable || !retry_closed {
                return cached.clone();
            }
        }
        let session_id = Some(raw.session_id);
        let name_ac = detect_anticheat_by_name(&raw.exe_name, parent_exe);
        let fresh = unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, raw.pid);
            if handle.is_null() {
                CachedProcessMeta {
                    exe_path: String::new(),
                    session_id,
                    anticheat: name_ac,
                    command_line: String::new(),
                    openable: false,
                }
            } else {
                let exe_path = query_full_image_path(handle).unwrap_or_default();
                let anticheat = name_ac.or_else(|| detect_anticheat_on_disk(&exe_path));
                let command_line = if session_id != Some(0)
                    && anticheat.is_none()
                    && !is_windows_os_path(&exe_path)
                {
                    query_command_line(handle).unwrap_or_default()
                } else {
                    String::new()
                };
                CloseHandle(handle);
                CachedProcessMeta {
                    exe_path,
                    session_id,
                    anticheat,
                    command_line,
                    openable: true,
                }
            }
        };
        self.meta_cache.insert(key, fresh.clone());
        fresh
    }
}

/// How often a process that refused to be opened is tried again.
const CLOSED_RETRY_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// One process as the system's own process list reports it.
struct RawProcess {
    pid: u32,
    parent_pid: u32,
    exe_name: String,
    session_id: u32,
    base_priority: i32,
    working_set_bytes: u64,
    pagefile_bytes: u64,
    cpu_time_100ns: u64,
    io_read_bytes: u64,
    io_write_bytes: u64,
    create_time_100ns: u64,
}

/// `SYSTEM_PROCESS_INFORMATION` (64-bit), up to the thread array that follows each entry.
#[repr(C)]
struct SystemProcessInformation {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        class: u32,
        buffer: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
}

/// Fills `buf` with the system's process list (processes, each followed by its threads) and
/// returns how many bytes were written. The buffer is reused between calls and grows as needed.
fn query_system_process_list(buf: &mut Vec<u64>) -> Option<usize> {
    const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

    if buf.is_empty() {
        buf.resize((1 << 20) / 8, 0);
    }
    for _ in 0..4 {
        let bytes = (buf.len() * 8) as u32;
        let mut filled = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr() as *mut c_void,
                bytes,
                &mut filled,
            )
        };
        if status == 0 {
            let filled = filled as usize;
            return (filled >= std::mem::size_of::<SystemProcessInformation>()).then_some(filled);
        }
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return None;
        }
        // The list grew between calls: leave room for a few more processes than it asked for.
        buf.resize((filled as usize).max(bytes as usize) / 8 + (256 << 10) / 8, 0);
    }
    None
}

/// Every process with its memory, CPU time, I/O and priority from one system call. Opening each
/// process and asking it five questions cost about three times as much per cycle.
fn list_system_processes(buf: &mut Vec<u64>) -> Option<Vec<RawProcess>> {
    const ENTRY: usize = std::mem::size_of::<SystemProcessInformation>();
    let filled = query_system_process_list(buf)?;

    let base = buf.as_ptr() as *const u8;
    let mut out = Vec::with_capacity(512);
    let mut offset = 0usize;
    while offset + ENTRY <= filled {
        // The buffer is 8-byte aligned and every entry offset the system writes is too.
        let e = unsafe { &*(base.add(offset) as *const SystemProcessInformation) };
        let pid = e.unique_process_id as u32;
        let exe_name = if pid == 0 {
            "[System Process]".to_string()
        } else if e.image_name.buffer.is_null() || e.image_name.length == 0 {
            String::new()
        } else {
            let name = unsafe {
                std::slice::from_raw_parts(e.image_name.buffer, (e.image_name.length / 2) as usize)
            };
            String::from_utf16_lossy(name)
        };
        out.push(RawProcess {
            pid,
            parent_pid: e.inherited_from_unique_process_id as u32,
            exe_name,
            session_id: e.session_id,
            base_priority: e.base_priority,
            working_set_bytes: e.working_set_size as u64,
            pagefile_bytes: e.pagefile_usage as u64,
            cpu_time_100ns: (e.kernel_time as u64).wrapping_add(e.user_time as u64),
            io_read_bytes: e.read_transfer_count as u64,
            io_write_bytes: e.write_transfer_count as u64,
            create_time_100ns: e.create_time as u64,
        });
        if e.next_entry_offset == 0 {
            break;
        }
        offset += e.next_entry_offset as usize;
    }
    Some(out)
}

/// `SYSTEM_THREAD_INFORMATION` (64-bit): one per thread, right after its process entry.
#[repr(C)]
struct SystemThreadInformation {
    kernel_time: i64,
    user_time: i64,
    create_time: i64,
    wait_time: u32,
    start_address: usize,
    unique_process: usize,
    unique_thread: usize,
    priority: i32,
    base_priority: i32,
    context_switches: u32,
    thread_state: u32,
    wait_reason: u32,
}

/// Thread ids of `pid` in the order the system lists them (empty when the process is gone),
/// or `None` when the list cannot be read.
///
/// One system call. The Toolhelp thread snapshot this replaces is built from the same call,
/// but then every `Thread32Next` step mapped and unmapped the whole snapshot to hand back one
/// thread, for every thread on the machine: a third of the governor's CPU time.
pub(crate) fn thread_ids_of(pid: u32) -> Option<Vec<u32>> {
    const ENTRY: usize = std::mem::size_of::<SystemProcessInformation>();
    const THREAD: usize = std::mem::size_of::<SystemThreadInformation>();
    thread_local! {
        static LIST_BUF: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    LIST_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        let filled = query_system_process_list(&mut buf)?;
        let base = buf.as_ptr() as *const u8;
        let mut offset = 0usize;
        while offset + ENTRY <= filled {
            let e = unsafe { &*(base.add(offset) as *const SystemProcessInformation) };
            if e.unique_process_id as u32 == pid {
                let count = e.number_of_threads as usize;
                let first = offset + ENTRY;
                if first + count * THREAD > filled {
                    return None;
                }
                let mut tids = Vec::with_capacity(count);
                for i in 0..count {
                    let t = unsafe {
                        &*(base.add(first + i * THREAD) as *const SystemThreadInformation)
                    };
                    tids.push(t.unique_thread as u32);
                }
                return Some(tids);
            }
            if e.next_entry_offset == 0 {
                break;
            }
            offset += e.next_entry_offset as usize;
        }
        Some(Vec::new())
    })
}

/// The priority class a process's base priority stands for (what `GetPriorityClass` returns).
fn priority_class_of(base_priority: i32) -> u32 {
    match base_priority {
        4 => IDLE_PRIORITY_CLASS,
        6 => BELOW_NORMAL_PRIORITY_CLASS,
        8 => NORMAL_PRIORITY_CLASS,
        10 => ABOVE_NORMAL_PRIORITY_CLASS,
        13 => HIGH_PRIORITY_CLASS,
        24 => REALTIME_PRIORITY_CLASS,
        _ => 0,
    }
}

pub(crate) unsafe fn query_full_image_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

#[repr(C)]
struct MibTcpRowOwnerPid {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

#[repr(C)]
struct MibTcp6RowOwnerPid {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    remote_addr: [u8; 16],
    remote_scope_id: u32,
    remote_port: u32,
    state: u32,
    owning_pid: u32,
}

/// Queries active IPv4 & IPv6 TCP connections via `iphlpapi.dll` and returns the set of PIDs
/// holding at least one established (`MIB_TCP_STATE_ESTAB`) TCP connection (including localhost
/// WebSockets such as local-backend Electron apps).
fn query_established_remote_tcp_pids() -> HashSet<u32> {
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    let mut pids = HashSet::new();
    let Some(get_table) = get_extended_tcp_table() else {
        return pids;
    };

    unsafe {
        // IPv4
        let mut size: u32 = 0;
        let ret = get_table(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        );
        if (ret == ERROR_INSUFFICIENT_BUFFER || ret == 0) && size >= 4 && size <= 16 * 1024 * 1024 {
            let mut buf = vec![0u8; size as usize];
            if get_table(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            ) == 0
                && buf.len() >= 4
            {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
                let max_rows = (buf.len() - 4) / row_size;
                let rows_ptr = buf.as_ptr().add(4) as *const MibTcpRowOwnerPid;
                for i in 0..count.min(max_rows) {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    if row.state == MIB_TCP_STATE_ESTAB
                        && row.remote_addr != 0
                        && row.owning_pid > 4
                    {
                        pids.insert(row.owning_pid);
                    }
                }
            }
        }

        // IPv6
        let mut size6: u32 = 0;
        let ret6 = get_table(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        );
        if (ret6 == ERROR_INSUFFICIENT_BUFFER || ret6 == 0)
            && size6 >= 4
            && size6 <= 16 * 1024 * 1024
        {
            let mut buf = vec![0u8; size6 as usize];
            if get_table(
                buf.as_mut_ptr() as *mut c_void,
                &mut size6,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            ) == 0
                && buf.len() >= 4
            {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
                let max_rows = (buf.len() - 4) / row_size;
                let rows_ptr = buf.as_ptr().add(4) as *const MibTcp6RowOwnerPid;
                for i in 0..count.min(max_rows) {
                    let row = std::ptr::read_unaligned(rows_ptr.add(i));
                    if row.state == MIB_TCP_STATE_ESTAB
                        && !row.remote_addr.iter().all(|&b| b == 0)
                        && row.owning_pid > 4
                    {
                        pids.insert(row.owning_pid);
                    }
                }
            }
        }
    }

    pids
}

fn resolve_app_root(
    pid: u32,
    lower_exe: &str,
    pid_to_parent: &HashMap<u32, u32>,
    pid_to_exe: &HashMap<u32, String>,
) -> u32 {
    let mut cur = pid;
    let mut depth = 0;
    while depth < 8 {
        let Some(&ppid) = pid_to_parent.get(&cur) else {
            break;
        };
        if ppid == 0 || ppid == cur {
            break;
        }
        let Some(pexe) = pid_to_exe.get(&ppid) else {
            break;
        };
        if pexe == lower_exe {
            cur = ppid;
            depth += 1;
        } else {
            break;
        }
    }
    cur
}

unsafe fn query_command_line(handle: HANDLE) -> Option<String> {
    let nt_query = get_nt_query_information_process()?;
    let mut needed: u32 = 0;
    let mut buf: Vec<u8> = vec![0u8; 2048];

    let status = nt_query(
        handle,
        PROCESS_COMMAND_LINE_INFORMATION,
        buf.as_mut_ptr() as *mut c_void,
        buf.len() as u32,
        &mut needed,
    );
    if status != 0 {
        if needed > buf.len() as u32 && needed <= 65_536 {
            buf.resize(needed as usize, 0);
            let retry = nt_query(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut needed,
            );
            if retry != 0 {
                return None;
            }
        } else {
            return None;
        }
    }

    if buf.len() < std::mem::size_of::<UnicodeString>() {
        return None;
    }
    let ustr = &*(buf.as_ptr() as *const UnicodeString);
    if ustr.buffer.is_null() || ustr.length == 0 {
        return None;
    }
    let slice = std::slice::from_raw_parts(ustr.buffer, (ustr.length / 2) as usize);
    Some(String::from_utf16_lossy(slice))
}

/// Checks whether the user's Downloads folder has an actively-written Chromium/Opera/Firefox
/// partial download file (`.crdownload`, `.opdownload`, `.part`) modified within the last 8s.
fn has_recent_browser_download_file() -> bool {
    let Some(profile) = std::env::var_os("USERPROFILE") else {
        return false;
    };
    let downloads = std::path::PathBuf::from(profile).join("Downloads");
    let Ok(entries) = std::fs::read_dir(downloads) else {
        return false;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !(ext.eq_ignore_ascii_case("crdownload")
            || ext.eq_ignore_ascii_case("opdownload")
            || ext.eq_ignore_ascii_case("part"))
        {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    if age <= std::time::Duration::from_secs(8) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod thread_list_tests {
    use super::thread_ids_of;
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };

    /// Every thread on the machine by owner, the way the old code walked them.
    fn toolhelp_threads() -> HashMap<u32, Vec<u32>> {
        let mut by_pid: HashMap<u32, Vec<u32>> = HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            assert!(snap != INVALID_HANDLE_VALUE && !snap.is_null());
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            if Thread32First(snap, &mut te) != 0 {
                loop {
                    by_pid.entry(te.th32OwnerProcessID).or_default().push(te.th32ThreadID);
                    if Thread32Next(snap, &mut te) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        by_pid
    }

    #[test]
    fn thread_ids_match_the_toolhelp_snapshot_in_the_same_order() {
        let before = toolhelp_threads();
        let ours: HashMap<u32, Vec<u32>> = before
            .keys()
            .filter(|pid| **pid != 0)
            .map(|&pid| (pid, thread_ids_of(pid).expect("process list readable")))
            .collect();
        let after = toolhelp_threads();

        let mut compared = 0;
        for (pid, tids) in &ours {
            // Only processes whose threads did not change while we looked can be compared.
            if before.get(pid) != after.get(pid) {
                continue;
            }
            assert_eq!(tids, &before[pid], "threads of pid {pid}");
            compared += 1;
        }
        assert!(compared > 20, "only {compared} processes held still");
    }

    #[test]
    fn own_threads_are_listed_and_a_missing_process_has_none() {
        let me = std::process::id();
        let parked: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_millis(400))))
            .collect();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let tids = thread_ids_of(me).unwrap();
        assert!(tids.len() >= 5, "found {} threads", tids.len());
        let current = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
        assert!(tids.contains(&current));
        for t in parked {
            t.join().unwrap();
        }
        // Pids are multiples of four, so this one cannot exist.
        assert_eq!(thread_ids_of(0x7FFF_FFF1), Some(Vec::new()));
    }
}
