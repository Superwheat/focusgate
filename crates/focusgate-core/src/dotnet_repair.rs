use anyhow::{bail, Context, Result};
use focusgate_shared::{
    detect_anticheat_by_name, detect_anticheat_on_disk, dotnet_repair_mapping_name,
    dotnet_repair_wake_event_name, is_protected_system_process, SharedDotNetRepairControl,
    DOTNET_REPAIR_MAGIC, DOTNET_REPAIR_STATUS_IDLE, DOTNET_REPAIR_VERSION,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
    MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumProcessModulesEx, K32GetModuleBaseNameW, LIST_MODULES_64BIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, IsWow64Process, OpenProcess, SetEvent, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

const DOTNET_IPC_MAGIC: &[u8; 14] = b"DOTNET_IPC_V1\0";
const DOTNET_IPC_HEADER_LEN: usize = 20;
const DOTNET_CMD_SET_PROCESS: u8 = 0x04;
const DOTNET_CMD_APPLY_STARTUP_HOOK: u8 = 0x07;
const DOTNET_CMD_SET_SERVER: u8 = 0xFF;
const DOTNET_CMD_SERVER_OK: u8 = 0x00;

#[link(name = "kernel32")]
extern "system" {
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DotNetRuntimeKind {
    NetCore8Plus,
    NetFramework4x,
}

#[derive(Debug, Clone, Default)]
pub struct DotNetRepairPaths {
    pub net8_hook_dll: Option<PathBuf>,
    pub net4_hook_dll: Option<PathBuf>,
    pub net4_bootstrap_dll: Option<PathBuf>,
}

impl DotNetRepairPaths {
    pub fn discover() -> Self {
        let mut dirs = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(d) = exe.parent() {
                dirs.push(d.to_path_buf());
                if let Some(parent) = d.parent() {
                    dirs.push(parent.to_path_buf());
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            let mut cur: Option<&Path> = Some(cwd.as_path());
            for _ in 0..4 {
                if let Some(p) = cur {
                    dirs.push(
                        p.join("dotnet")
                            .join("FocusGate.LeakRepair")
                            .join("bin")
                            .join("Release")
                            .join("net8.0"),
                    );
                    dirs.push(
                        p.join("dotnet")
                            .join("FocusGate.LeakRepair")
                            .join("bin")
                            .join("Release")
                            .join("net48"),
                    );
                    dirs.push(p.to_path_buf());
                    dirs.push(p.join("target").join("release"));
                    dirs.push(p.join("target").join("debug"));
                    cur = p.parent();
                } else {
                    break;
                }
            }
        }

        let find_first = |name: &str| -> Option<PathBuf> {
            dirs.iter().map(|d| d.join(name)).find(|p| p.is_file())
        };

        Self {
            net8_hook_dll: find_first(&format!(
                "FocusGate.LeakRepair.net8.r{}.dll",
                focusgate_shared::DOTNET_REPAIR_REV
            )),
            net4_hook_dll: find_first("FocusGate.LeakRepair.net4.dll"),
            net4_bootstrap_dll: find_first("focusgate_dotnet_bootstrap.dll"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DotNetRepairTelemetry {
    pub request_seq: u64,
    pub completed_seq: u64,
    pub status: u32,
    pub framework_flags: u32,
    pub last_closed_windows: u32,
    pub last_walked_objects: u64,
    pub last_edges_cut: u64,
    pub last_edges_skipped: u64,
    pub last_heap_before_bytes: u64,
    pub last_heap_after_bytes: u64,
    pub last_elapsed_ms: u64,
    pub last_max_ui_slice_ms: u64,
    pub total_repairs: u64,
    pub total_edges_cut: u64,
}

/// Builds a `DOTNET_IPC_V1` `ApplyStartupHook` packet (command set `0x04`, command `0x07`).
pub fn build_apply_startup_hook_packet(dll_path: &str) -> Vec<u8> {
    let utf16: Vec<u16> = dll_path.encode_utf16().chain(std::iter::once(0)).collect();
    let payload_len = 4 + utf16.len() * 2;
    let total_size = (DOTNET_IPC_HEADER_LEN + payload_len) as u16;

    let mut pkt = Vec::with_capacity(total_size as usize);
    pkt.extend_from_slice(DOTNET_IPC_MAGIC);
    pkt.extend_from_slice(&total_size.to_le_bytes());
    pkt.push(DOTNET_CMD_SET_PROCESS);
    pkt.push(DOTNET_CMD_APPLY_STARTUP_HOOK);
    pkt.extend_from_slice(&0u16.to_le_bytes());
    pkt.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
    for unit in utf16 {
        pkt.extend_from_slice(&unit.to_le_bytes());
    }
    pkt
}

/// Parses a `DOTNET_IPC_V1` `ApplyStartupHook` reply. Returns `Some(0)` on success.
pub fn parse_apply_startup_hook_reply(reply: &[u8]) -> Option<u32> {
    if reply.len() < DOTNET_IPC_HEADER_LEN {
        return None;
    }
    if &reply[..14] != DOTNET_IPC_MAGIC {
        return None;
    }
    let cmd_set = reply[16];
    let cmd_id = reply[17];
    if cmd_set != DOTNET_CMD_SET_SERVER || cmd_id != DOTNET_CMD_SERVER_OK {
        return None;
    }
    if reply.len() >= DOTNET_IPC_HEADER_LEN + 4 {
        Some(u32::from_le_bytes([
            reply[20], reply[21], reply[22], reply[23],
        ]))
    } else {
        Some(0)
    }
}

/// Sends `ApplyStartupHook` over `\\.\pipe\dotnet-diagnostic-<pid>`.
pub fn send_apply_startup_hook(pid: u32, dll_path: &Path) -> Result<()> {
    let abs = dll_path
        .canonicalize()
        .with_context(|| format!("resolving net8 repair DLL {}", dll_path.display()))?;
    let raw = abs.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);

    let pipe_path = format!(r"\\.\pipe\dotnet-diagnostic-{pid}");
    let pipe_wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
    if unsafe { WaitNamedPipeW(pipe_wide.as_ptr(), 1_000) } == 0 {
        bail!("diagnostics pipe not available for pid {pid}");
    }

    let mut stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&pipe_path)
        .with_context(|| format!("opening diagnostics pipe {pipe_path}"))?;

    let req = build_apply_startup_hook_packet(clean);
    stream
        .write_all(&req)
        .with_context(|| format!("writing ApplyStartupHook to pid {pid}"))?;

    let mut hdr = [0u8; DOTNET_IPC_HEADER_LEN];
    stream
        .read_exact(&mut hdr)
        .with_context(|| format!("reading ApplyStartupHook reply header from pid {pid}"))?;

    let size = u16::from_le_bytes([hdr[14], hdr[15]]) as usize;
    if size < DOTNET_IPC_HEADER_LEN || size > 4096 {
        bail!("invalid ApplyStartupHook reply size {size} from pid {pid}");
    }
    let mut reply = Vec::with_capacity(size);
    reply.extend_from_slice(&hdr);
    reply.resize(size, 0);
    if size > DOTNET_IPC_HEADER_LEN {
        stream
            .read_exact(&mut reply[DOTNET_IPC_HEADER_LEN..])
            .with_context(|| format!("reading ApplyStartupHook reply body from pid {pid}"))?;
    }

    match parse_apply_startup_hook_reply(&reply) {
        Some(0) => Ok(()),
        Some(code) => bail!("ApplyStartupHook returned error code {code:#x} for pid {pid}"),
        None => bail!(
            "ApplyStartupHook rejected by pid {pid} (set={:#x}, id={:#x})",
            reply[16],
            reply[17]
        ),
    }
}

/// Detects whether `pid` is a supported .NET desktop UI process (`.NET 8+` or `.NET Framework 4.x`)
/// using read-only checks. Never duplicates handles and immediately skips OS/anti-cheat processes.
pub fn detect_dotnet_runtime(pid: u32, exe_name: &str) -> Option<DotNetRuntimeKind> {
    if detect_anticheat_by_name(exe_name, None).is_some() {
        return None;
    }

    unsafe {
        let session_id = crate::process::query_process_session_id(pid);
        if session_id == Some(0) {
            return None;
        }
        let hquery = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hquery.is_null() {
            return None;
        }
        let exe_path = crate::process::query_full_image_path(hquery).unwrap_or_default();
        if is_protected_system_process(exe_name, &exe_path, session_id)
            || detect_anticheat_on_disk(&exe_path).is_some()
        {
            CloseHandle(hquery);
            return None;
        }
        let mut is_wow64: i32 = 0;
        let wow_ok = IsWow64Process(hquery, &mut is_wow64);
        CloseHandle(hquery);
        if wow_ok == 0 || is_wow64 != 0 {
            return None;
        }

        let pipe_path = format!(r"\\.\pipe\dotnet-diagnostic-{pid}");
        let pipe_wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
        if WaitNamedPipeW(pipe_wide.as_ptr(), 0) != 0 {
            return Some(DotNetRuntimeKind::NetCore8Plus);
        }

        let hread = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if hread.is_null() {
            return None;
        }
        let mut modules: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
        let mut needed: u32 = 0;
        let ok = K32EnumProcessModulesEx(
            hread,
            modules.as_mut_ptr(),
            (modules.len() * std::mem::size_of::<HMODULE>()) as u32,
            &mut needed,
            LIST_MODULES_64BIT,
        );
        if ok == 0 {
            CloseHandle(hread);
            return None;
        }
        let count = (needed as usize / std::mem::size_of::<HMODULE>()).min(modules.len());
        let mut has_clr = false;
        let mut name_buf = [0u16; 260];
        for &hmod in &modules[..count] {
            let len =
                K32GetModuleBaseNameW(hread, hmod, name_buf.as_mut_ptr(), name_buf.len() as u32);
            if len == 0 {
                continue;
            }
            let lower = String::from_utf16_lossy(&name_buf[..len as usize]).to_ascii_lowercase();
            if lower == "clr.dll" {
                has_clr = true;
                break;
            }
        }
        CloseHandle(hread);
        if has_clr {
            Some(DotNetRuntimeKind::NetFramework4x)
        } else {
            None
        }
    }
}

struct RepairChannel {
    mapping: HANDLE,
    view: *mut SharedDotNetRepairControl,
    wake_event: HANDLE,
    loaded: bool,
}

unsafe impl Send for RepairChannel {}

impl RepairChannel {
    fn create_or_open(pid: u32, now_ms: u64) -> Result<Self> {
        unsafe {
            let map_name: Vec<u16> = dotnet_repair_mapping_name(pid)
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mapping = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                std::mem::size_of::<SharedDotNetRepairControl>() as u32,
                map_name.as_ptr(),
            );
            if mapping.is_null() {
                bail!("CreateFileMappingW failed for dotnet repair pid {pid}");
            }

            let view_addr = MapViewOfFile(
                mapping,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                std::mem::size_of::<SharedDotNetRepairControl>(),
            );
            let ptr = view_addr.Value as *mut SharedDotNetRepairControl;
            if ptr.is_null() {
                CloseHandle(mapping);
                bail!("MapViewOfFile failed for dotnet repair pid {pid}");
            }

            let ctrl = &*ptr;
            let my_pid = std::process::id();
            if ctrl.magic.load(Ordering::Acquire) != DOTNET_REPAIR_MAGIC
                || ctrl.version.load(Ordering::Acquire) != DOTNET_REPAIR_VERSION
            {
                ctrl.init(now_ms, my_pid);
            } else {
                ctrl.daemon_pid.store(my_pid, Ordering::Release);
                ctrl.abort_requested.store(0, Ordering::Release);
                ctrl.daemon_heartbeat_ms.store(now_ms, Ordering::Release);
            }

            let evt_name: Vec<u16> = dotnet_repair_wake_event_name(pid)
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // Auto-reset event initially unsignaled.
            let wake_event = CreateEventW(std::ptr::null(), 0, 0, evt_name.as_ptr());
            if wake_event.is_null() {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: ptr as *mut c_void,
                });
                CloseHandle(mapping);
                bail!("CreateEventW failed for dotnet repair pid {pid}");
            }

            Ok(Self {
                mapping,
                view: ptr,
                wake_event,
                loaded: false,
            })
        }
    }

    fn ctrl(&self) -> &SharedDotNetRepairControl {
        unsafe { &*self.view }
    }

    fn telemetry(&self) -> DotNetRepairTelemetry {
        let c = self.ctrl();
        DotNetRepairTelemetry {
            request_seq: c.request_seq.load(Ordering::Acquire),
            completed_seq: c.completed_seq.load(Ordering::Acquire),
            status: c.status.load(Ordering::Acquire),
            framework_flags: c.framework_flags.load(Ordering::Acquire),
            last_closed_windows: c.last_closed_windows.load(Ordering::Acquire),
            last_walked_objects: c.last_walked_objects.load(Ordering::Acquire),
            last_edges_cut: c.last_edges_cut.load(Ordering::Acquire),
            last_edges_skipped: c.last_edges_skipped.load(Ordering::Acquire),
            last_heap_before_bytes: c.last_heap_before_bytes.load(Ordering::Acquire),
            last_heap_after_bytes: c.last_heap_after_bytes.load(Ordering::Acquire),
            last_elapsed_ms: c.last_elapsed_ms.load(Ordering::Acquire),
            last_max_ui_slice_ms: c.last_max_ui_slice_ms.load(Ordering::Acquire),
            total_repairs: c.total_repairs.load(Ordering::Acquire),
            total_edges_cut: c.total_edges_cut.load(Ordering::Acquire),
        }
    }

    fn signal_request(&self, now_ms: u64) -> u64 {
        let c = self.ctrl();
        c.daemon_pid.store(std::process::id(), Ordering::Release);
        c.abort_requested.store(0, Ordering::Release);
        c.daemon_heartbeat_ms.store(now_ms, Ordering::Release);
        let seq = c.request_seq.fetch_add(1, Ordering::AcqRel) + 1;
        unsafe {
            SetEvent(self.wake_event);
        }
        seq
    }

    fn abort(&self) {
        self.ctrl().abort_requested.store(1, Ordering::Release);
    }

    fn heartbeat(&self, now_ms: u64) {
        self.ctrl()
            .daemon_heartbeat_ms
            .store(now_ms, Ordering::Release);
    }
}

impl Drop for RepairChannel {
    fn drop(&mut self) {
        self.ctrl().abort_requested.store(1, Ordering::Release);
        unsafe {
            if !self.wake_event.is_null() {
                SetEvent(self.wake_event);
                CloseHandle(self.wake_event);
            }
            if !self.view.is_null() {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.view as *mut c_void,
                });
            }
            if !self.mapping.is_null() {
                CloseHandle(self.mapping);
            }
        }
    }
}

pub struct DotNetRepairManager {
    paths: DotNetRepairPaths,
    channels: HashMap<u32, RepairChannel>,
    loading_inflight: Arc<Mutex<HashSet<u32>>>,
    failed_pids: Arc<Mutex<HashSet<u32>>>,
}

impl Default for DotNetRepairManager {
    fn default() -> Self {
        Self::new(DotNetRepairPaths::discover())
    }
}

impl DotNetRepairManager {
    pub fn new(paths: DotNetRepairPaths) -> Self {
        Self {
            paths,
            channels: HashMap::new(),
            loading_inflight: Arc::new(Mutex::new(HashSet::new())),
            failed_pids: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Triggers an asynchronous leak-repair pass on `pid` (non-blocking).
    /// Returns `true` if a repair request was queued/signaled, `false` if unsupported or busy.
    pub fn trigger_repair(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool {
        if let Ok(failed) = self.failed_pids.lock() {
            if failed.contains(&pid) {
                return false;
            }
        }
        if let Ok(inflight) = self.loading_inflight.lock() {
            if inflight.contains(&pid) {
                return false;
            }
        }

        if let Some(ch) = self.channels.get(&pid) {
            let t = ch.telemetry();
            if t.request_seq > t.completed_seq && t.status != DOTNET_REPAIR_STATUS_IDLE {
                ch.heartbeat(now_ms);
                return false;
            }
            ch.signal_request(now_ms);
            return true;
        }

        let Some(runtime) = detect_dotnet_runtime(pid, exe_name) else {
            return false;
        };

        let Ok(mut ch) = RepairChannel::create_or_open(pid, now_ms) else {
            return false;
        };

        match runtime {
            DotNetRuntimeKind::NetCore8Plus => {
                let Some(dll) = self.paths.net8_hook_dll.clone() else {
                    return false;
                };
                ch.signal_request(now_ms);
                ch.loaded = true;
                self.channels.insert(pid, ch);

                if let Ok(mut set) = self.loading_inflight.lock() {
                    set.insert(pid);
                }
                let inflight = self.loading_inflight.clone();
                let failed = self.failed_pids.clone();
                let _ = std::thread::Builder::new()
                    .name(format!("fg-dnrepair-load-{pid}"))
                    .spawn(move || {
                        let res = send_apply_startup_hook(pid, &dll);
                        if res.is_err() {
                            if let Ok(mut f) = failed.lock() {
                                f.insert(pid);
                            }
                        }
                        if let Ok(mut set) = inflight.lock() {
                            set.remove(&pid);
                        }
                    });
                true
            }
            DotNetRuntimeKind::NetFramework4x => {
                let (Some(bootstrap), Some(net4_dll)) = (
                    self.paths.net4_bootstrap_dll.clone(),
                    self.paths.net4_hook_dll.clone(),
                ) else {
                    return false;
                };
                if let Some(boot_dir) = bootstrap.parent() {
                    let expected = boot_dir.join("FocusGate.LeakRepair.net4.dll");
                    let needs_copy = match (std::fs::metadata(&net4_dll), std::fs::metadata(&expected)) {
                        (Ok(src), Ok(dst)) => {
                            src.len() != dst.len()
                                || src.modified().ok() != dst.modified().ok()
                        }
                        (Ok(_), Err(_)) => true,
                        _ => false,
                    };
                    if needs_copy {
                        let _ = std::fs::copy(&net4_dll, &expected);
                    }
                }
                ch.signal_request(now_ms);
                ch.loaded = true;
                self.channels.insert(pid, ch);

                if let Ok(mut set) = self.loading_inflight.lock() {
                    set.insert(pid);
                }
                let inflight = self.loading_inflight.clone();
                let failed = self.failed_pids.clone();
                let exe = exe_name.to_string();
                let _ = std::thread::Builder::new()
                    .name(format!("fg-dnrepair-net4-{pid}"))
                    .spawn(move || {
                        let res = crate::injector::inject_dll_safe(pid, &exe, &bootstrap, false);
                        if res.is_err() {
                            if let Ok(mut f) = failed.lock() {
                                f.insert(pid);
                            }
                        }
                        if let Ok(mut set) = inflight.lock() {
                            set.remove(&pid);
                        }
                    });
                true
            }
        }
    }

    /// Synchronous helper for tests & harnesses: triggers repair and waits up to `timeout`
    /// while keeping the daemon heartbeat alive.
    pub fn trigger_and_wait(
        &mut self,
        pid: u32,
        exe_name: &str,
        timeout: Duration,
    ) -> Result<DotNetRepairTelemetry> {
        let now = crate::now_unix_ms();
        if !self.trigger_repair(pid, exe_name, now) {
            bail!("failed to trigger .NET leak repair on pid {pid} ({exe_name})");
        }
        let target_seq = self
            .channels
            .get(&pid)
            .map(|c| c.telemetry().request_seq)
            .unwrap_or(1);
        let start = Instant::now();
        while start.elapsed() < timeout {
            let now_ms = crate::now_unix_ms();
            if let Some(ch) = self.channels.get(&pid) {
                ch.heartbeat(now_ms);
                let t = ch.telemetry();
                if t.completed_seq >= target_seq {
                    return Ok(t);
                }
            }
            if let Ok(f) = self.failed_pids.lock() {
                if f.contains(&pid) {
                    bail!("repair module failed to load into pid {pid}");
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        bail!("timed out waiting for .NET leak repair pass {target_seq} on pid {pid}")
    }

    pub fn abort_if_running(&mut self, pid: u32) {
        if let Some(ch) = self.channels.get(&pid) {
            ch.abort();
        }
    }

    pub fn update_heartbeats(&mut self, now_ms: u64) {
        for ch in self.channels.values() {
            ch.heartbeat(now_ms);
        }
    }

    pub fn poll_telemetry(&self, pid: u32) -> Option<DotNetRepairTelemetry> {
        self.channels.get(&pid).map(|c| c.telemetry())
    }

    pub fn cleanup_dead_pid(&mut self, pid: u32) {
        self.channels.remove(&pid);
        if let Ok(mut f) = self.failed_pids.lock() {
            f.remove(&pid);
        }
    }

    pub fn abort_all(&mut self) {
        for ch in self.channels.values() {
            ch.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_control_layout_matches_csharp() {
        assert_eq!(std::mem::size_of::<SharedDotNetRepairControl>(), 128);
    }

    #[test]
    fn apply_startup_hook_packet_wire_format() {
        let pkt = build_apply_startup_hook_packet(r"C:\a.dll");
        assert_eq!(&pkt[..14], b"DOTNET_IPC_V1\0");
        let char_count = u32::from_le_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]);
        assert_eq!(char_count, 9); // 8 chars + NUL
        let total = u16::from_le_bytes([pkt[14], pkt[15]]) as usize;
        assert_eq!(total, pkt.len());
        assert_eq!(pkt[16], 0x04);
        assert_eq!(pkt[17], 0x07);
    }

    #[test]
    fn parse_apply_startup_hook_reply_valid_and_invalid() {
        let mut ok_reply = Vec::new();
        ok_reply.extend_from_slice(b"DOTNET_IPC_V1\0");
        ok_reply.extend_from_slice(&24u16.to_le_bytes());
        ok_reply.push(0xFF);
        ok_reply.push(0x00);
        ok_reply.extend_from_slice(&0u16.to_le_bytes());
        ok_reply.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_apply_startup_hook_reply(&ok_reply), Some(0));

        ok_reply[17] = 0xFF; // error reply id
        assert_eq!(parse_apply_startup_hook_reply(&ok_reply), None);
    }

    #[test]
    fn repair_channel_reconnect_preserves_seq_and_clears_abort() {
        let synthetic_pid = 0x7F00_0000u32 ^ std::process::id();
        let holder = RepairChannel::create_or_open(synthetic_pid, 1_000).unwrap();
        assert_eq!(holder.signal_request(1_000), 1);
        holder.ctrl().completed_seq.store(1, Ordering::Release);
        holder.ctrl().daemon_pid.store(999_999, Ordering::Release);
        holder.abort();
        assert_eq!(holder.ctrl().abort_requested.load(Ordering::Acquire), 1);

        let reconnected = RepairChannel::create_or_open(synthetic_pid, 2_000).unwrap();
        let t = reconnected.telemetry();
        assert_eq!(t.request_seq, 1);
        assert_eq!(t.completed_seq, 1);
        assert_eq!(
            reconnected.ctrl().abort_requested.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            reconnected.ctrl().daemon_pid.load(Ordering::Acquire),
            std::process::id()
        );
        assert_eq!(reconnected.signal_request(2_000), 2);
        assert_eq!(reconnected.telemetry().request_seq, 2);
    }

    #[test]
    fn detect_dotnet_runtime_skips_anticheat_and_non_dotnet() {
        let self_pid = std::process::id();
        assert_eq!(detect_dotnet_runtime(self_pid, "EasyAntiCheat.exe"), None);
        assert_eq!(detect_dotnet_runtime(self_pid, "focusgate_test.exe"), None);
    }
}
