use focusgate_shared::{
    is_known_multiprocess_app, is_multitab_browser_exe, is_protected_work_exe, ProcessRole,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetPriorityClass, GetProcessIoCounters, GetProcessTimes, OpenProcess, IDLE_PRIORITY_CLASS,
    IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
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
    /// True when the user's Downloads folder has a live `.crdownload`/`.opdownload`/`.part` file
    /// modified in the last few seconds (genuine browser download, zero Mojo IPC false positives).
    pub active_browser_download: bool,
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

/// Pure classifier for process roles from exe name, command-line flags, and OS priority.
pub fn classify_process_role(
    exe_name: &str,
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
        // Never treat browser extension or instant/New-Tab processes as silent background tabs
        // while the browser is focused, so Chrome never pops up "Page Unresponsive".
        let is_extension_or_instant =
            lower_cmd.contains("--extension-process") || lower_cmd.contains("--instant-process");
        // Chromium sets background silent renderers to IDLE_PRIORITY_CLASS while keeping
        // the visible active tab and audible/WebRTC tabs at NORMAL_PRIORITY_CLASS.
        let role = if is_idle_prio && !is_extension_or_instant {
            ProcessRole::RendererBackground
        } else {
            ProcessRole::RendererActive
        };
        return (role, is_idle_prio && !is_extension_or_instant);
    }
    if lower_cmd.contains("audio.mojom.audioservice")
        || lower_cmd.contains("audiodevice")
        || lower_cmd.contains("discord_voice")
    {
        return (ProcessRole::AudioService, false);
    }
    if lower_cmd.contains("network.mojom.networkservice") {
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

    if is_known_multiprocess_app(exe_name) {
        if has_same_exe_parent && lower_cmd.contains("--") {
            return (ProcessRole::Utility, is_idle_prio);
        }
        return (ProcessRole::BrowserMain, false);
    }

    (ProcessRole::NativeApp, false)
}

/// Caches immutable command lines per (pid, creation_time) so we don't re-query PEB every tick.
#[derive(Default)]
pub struct ProcessInspector {
    cmdline_cache: HashMap<(u32, u64), String>,
    last_download_scan: Option<std::time::Instant>,
    cached_browser_download: bool,
}

impl ProcessInspector {
    pub fn snapshot(&mut self, managed_by_us: &HashSet<u32>) -> ProcessSnapshot {
        let mut raw_entries: Vec<(u32, u32, String)> = Vec::with_capacity(256);

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return ProcessSnapshot::default();
            }

            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    raw_entries.push((entry.th32ProcessID, entry.th32ParentProcessID, exe_name));

                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }

        let pid_to_exe: HashMap<u32, String> = raw_entries
            .iter()
            .map(|(pid, _, exe)| (*pid, exe.to_ascii_lowercase()))
            .collect();
        let pid_to_parent: HashMap<u32, u32> = raw_entries
            .iter()
            .map(|(pid, ppid, _)| (*pid, *ppid))
            .collect();

        let mut alive_keys: HashSet<(u32, u64)> = HashSet::with_capacity(raw_entries.len());
        let mut by_pid: HashMap<u32, ProcessInfo> = HashMap::with_capacity(raw_entries.len());

        for (pid, ppid, exe_name) in raw_entries {
            if pid <= 4 {
                continue;
            }
            let (ws, pf, cpu_100ns, io_read, io_write, create_100ns, prio, cmdline) =
                self.query_process_details(pid, &exe_name);
            alive_keys.insert((pid, create_100ns));

            let lower_exe = exe_name.to_ascii_lowercase();
            let has_same_exe_parent = pid_to_exe
                .get(&ppid)
                .map(|pexe| pexe == &lower_exe)
                .unwrap_or(false);

            let _ = managed_by_us;
            let (role, browser_marked_background) =
                classify_process_role(&exe_name, &cmdline, prio, has_same_exe_parent);

            let app_root_pid = resolve_app_root(pid, &lower_exe, &pid_to_parent, &pid_to_exe);

            by_pid.insert(
                pid,
                ProcessInfo {
                    pid,
                    parent_pid: ppid,
                    exe_name,
                    command_line: cmdline,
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

        self.cmdline_cache.retain(|k, _| alive_keys.contains(k));

        let mut groups: HashMap<u32, Vec<u32>> = HashMap::new();
        for info in by_pid.values() {
            groups.entry(info.app_root_pid).or_default().push(info.pid);
        }

        // Propagate active work protection upward from any running compiler, agent, build tool,
        // transfer tool, or renderer to ancestor terminals/IDEs — but NEVER into a multi-tab
        // browser (e.g. an idle node.exe/python.exe extension native messaging host under Opera/Chrome
        // stays exempt itself without pinning all 30 browser tabs as BUSY!).
        let mut work_active_roots: HashSet<u32> = HashSet::new();
        for (&pid, info) in &by_pid {
            if is_protected_work_exe(&info.exe_name) {
                let mut cur = pid;
                for _ in 0..10 {
                    if let Some(node) = by_pid.get(&cur) {
                        if is_multitab_browser_exe(&node.exe_name) {
                            break;
                        }
                        work_active_roots.insert(node.app_root_pid);
                        if node.parent_pid == 0 || node.parent_pid == cur {
                            break;
                        }
                        cur = node.parent_pid;
                    } else {
                        break;
                    }
                }
            }
        }

        let active_browser_download = self.poll_active_browser_download();

        ProcessSnapshot {
            by_pid,
            groups,
            work_active_roots,
            active_browser_download,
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

    fn query_process_details(
        &mut self,
        pid: u32,
        exe_name: &str,
    ) -> (u64, u64, u64, u64, u64, u64, u32, String) {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return (0, 0, 0, 0, 0, 0, 0, String::new());
            }

            let mut mem: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            mem.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            let (ws, pf) = if K32GetProcessMemoryInfo(handle, &mut mem, mem.cb) != 0 {
                (mem.WorkingSetSize as u64, mem.PagefileUsage as u64)
            } else {
                (0, 0)
            };

            let mut create_ft: FILETIME = std::mem::zeroed();
            let mut exit_ft: FILETIME = std::mem::zeroed();
            let mut kernel_ft: FILETIME = std::mem::zeroed();
            let mut user_ft: FILETIME = std::mem::zeroed();
            let (cpu_100ns, create_100ns) = if GetProcessTimes(
                handle,
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            ) != 0
            {
                (
                    filetime_to_u64(kernel_ft) + filetime_to_u64(user_ft),
                    filetime_to_u64(create_ft),
                )
            } else {
                (0, 0)
            };

            let mut io_counters: IO_COUNTERS = std::mem::zeroed();
            let (io_read, io_write) = if GetProcessIoCounters(handle, &mut io_counters) != 0 {
                (io_counters.ReadTransferCount, io_counters.WriteTransferCount)
            } else {
                (0, 0)
            };

            let prio = GetPriorityClass(handle);

            let key = (pid, create_100ns);
            let cmdline = if let Some(cached) = self.cmdline_cache.get(&key) {
                cached.clone()
            } else if is_known_multiprocess_app(exe_name) {
                let queried = query_command_line(handle).unwrap_or_default();
                self.cmdline_cache.insert(key, queried.clone());
                queried
            } else {
                String::new()
            };

            CloseHandle(handle);
            (ws, pf, cpu_100ns, io_read, io_write, create_100ns, prio, cmdline)
        }
    }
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

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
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
