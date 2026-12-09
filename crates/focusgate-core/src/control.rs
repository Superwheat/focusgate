use crate::cryo::{CryoEffort, CryoScope};
use crate::ipc_wake::{capture_parked_iocp_handles, IpcWakeMonitor};
use crate::live_cryo::{LiveCryoConfig, LiveCryoManager, LiveCryoPidStats};
use anyhow::{Context, Result};
use focusgate_shared::{
    control_mapping_name, wake_event_name, GfxGateMode, SharedProcessControl, HOOK_FLAG_DXGI,
    HOOK_FLAG_MEM_PRESSURE, SHARED_MEM_MAGIC, SHARED_MEM_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, LocalFree, BOOL, DUPLICATE_CLOSE_SOURCE,
    ERROR_ALREADY_EXISTS, FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, WAIT_ABANDONED,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, OpenJobObjectW, SetInformationJobObject,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, GetProcessWorkingSetSizeEx, MapViewOfFile, OpenFileMappingW,
    SetProcessWorkingSetSizeEx, UnmapViewOfFile, VirtualQueryEx, FILE_MAP_ALL_ACCESS,
    MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED,
    MEM_PRIVATE, PAGE_EXECUTE_READ, PAGE_EXECUTE_WRITECOPY, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32EmptyWorkingSet, K32GetMappedFileNameW, K32QueryWorkingSetEx,
    PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, GetExitCodeProcess, GetPriorityClass,
    GetProcessTimes, GetThreadDescription, OpenEventW, OpenProcess, OpenThread, ReleaseMutex,
    ResetEvent, ResumeThread, SetEvent, SetPriorityClass, SetProcessInformation, SuspendThread,
    WaitForSingleObject, IDLE_PRIORITY_CLASS, MEMORY_PRIORITY_INFORMATION,
    MEMORY_PRIORITY_NORMAL, MEMORY_PRIORITY_VERY_LOW, NORMAL_PRIORITY_CLASS,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME,
    PROCESS_TERMINATE, PROCESS_VM_OPERATION, PROCESS_VM_READ, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SUSPEND_RESUME,
};

use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowLongW, GetWindowThreadProcessId, IsHungAppWindow, IsWindowVisible,
    SendMessageTimeoutW, GWL_EXSTYLE, GWL_STYLE, SMTO_ABORTIFHUNG, SMTO_NORMAL, WM_NULL,
    WS_CAPTION, WS_EX_TOOLWINDOW,
};

const QUOTA_LIMITS_HARDWS_MIN_DISABLE: u32 = 0x0000_0002;
const QUOTA_LIMITS_HARDWS_MAX_ENABLE: u32 = 0x0000_0004;
const QUOTA_LIMITS_HARDWS_MAX_DISABLE: u32 = 0x0000_0008;
const DEFAULT_RESTORE_WS_MIN: usize = 200 * 1024;
const DEFAULT_RESTORE_WS_MAX: usize = 1380 * 1024;

const EVENT_MODIFY_STATE: u32 = 0x0002;
const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x0002;
const JOB_OBJECT_QUERY: u32 = 0x0004;

const PROCESS_MEMORY_PRIORITY_CLASS: i32 = 0;
const PROCESS_POWER_THROTTLING_CLASS: i32 = 4;
const NT_PROCESS_IO_PRIORITY: u32 = 33;
const IO_PRIORITY_VERY_LOW: u32 = 0;
const IO_PRIORITY_NORMAL: u32 = 2;

pub(crate) type NtSuspendResumeFn = unsafe extern "system" fn(process_handle: HANDLE) -> i32;
type NtUnlockVirtualMemoryFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    base_address: *mut *mut c_void,
    number_of_bytes: *mut usize,
    map_type: u32,
) -> i32;
type NtSetInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    info_class: u32,
    info: *const c_void,
    info_len: u32,
) -> i32;

fn ntdll_proc<T>(name: &[u8]) -> Option<T> {
    unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(ntdll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let p = GetProcAddress(hmod, name.as_ptr())?;
        Some(std::mem::transmute_copy(&p))
    }
}

pub(crate) fn nt_suspend_fn() -> Option<NtSuspendResumeFn> {
    static FN: std::sync::OnceLock<Option<NtSuspendResumeFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| ntdll_proc(b"NtSuspendProcess\0"))
}

pub(crate) fn nt_resume_fn() -> Option<NtSuspendResumeFn> {
    static FN: std::sync::OnceLock<Option<NtSuspendResumeFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| ntdll_proc(b"NtResumeProcess\0"))
}

fn nt_set_info_fn() -> Option<NtSetInformationProcessFn> {
    static FN: std::sync::OnceLock<Option<NtSetInformationProcessFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| ntdll_proc(b"NtSetInformationProcess\0"))
}

fn nt_unlock_virtual_memory_fn() -> Option<NtUnlockVirtualMemoryFn> {
    static FN: std::sync::OnceLock<Option<NtUnlockVirtualMemoryFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| ntdll_proc(b"NtUnlockVirtualMemory\0"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VisualParkMode {
    #[default]
    None,
    SafeVisual,
    SafeVisualIdle,
    HeartbeatPulse,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HookTelemetry {
    pub attached: bool,
    pub cig_blocked: bool,
    pub cpu_capped: bool,
    pub presents_blocked: u64,
    pub vram_trims: u64,
    pub presents_passed: u64,
    pub mem_pressure_pulses: u64,
}

/// Abstraction over OS process actions so the containment state machine can be
/// exhaustively unit-tested without production `#[cfg(test)]` branches.
pub trait ProcessActuator {
    fn set_throttled(&mut self, pid: u32, throttled: bool, original_priority: Option<u32>) -> bool;
    fn set_cpu_cap(&mut self, pid: u32, capped: bool) -> bool;
    fn trim_working_set(&mut self, pid: u32) -> bool;
    /// Zero-pagefile eviction of clean read-only file-backed pages, unmodified COW image pages,
    /// named file-backed mappings, and verified 100%-zero private pages via `NtUnlockVirtualMemory`.
    fn evict_clean_image_pages(&mut self, pid: u32) -> bool;
    /// Zero-injection, zero-pagefile `.NET 5+` GC collection via `\\.\pipe\dotnet-diagnostic-<PID>`
    /// (`EventPipe` `GCHeapCollectKeyword`). Returns `false` immediately (~2 us) for non-.NET PIDs.
    fn trigger_dotnet_gc(&mut self, pid: u32) -> bool;
    /// Triggers non-blocking closed-window leak repair in an unfocused `.NET 8+` or `.NET Framework 4.x` app.
    fn trigger_dotnet_leak_repair(&mut self, _pid: u32, _exe_name: &str, _now_ms: u64) -> bool {
        false
    }
    /// Immediately signals an in-flight `.NET` leak repair pass to abort when focus returns.
    fn abort_dotnet_leak_repair(&mut self, _pid: u32) {}
    fn set_working_set_cap(&mut self, pid: u32, max_bytes: Option<u64>) -> bool;
    fn set_visual_threads_parked(&mut self, pid: u32, mode: VisualParkMode) -> usize;
    fn set_suspended(&mut self, pid: u32, suspended: bool) -> bool;
    /// Zero-pagefile in-RAM XPRESS_HUFF compression & `MEM_DECOMMIT` for an already-suspended PID.
    /// Returns real committed bytes decommitted from the target process. `scope` controls whether
    /// PartitionAlloc pools and verified Windows NT heap segments may also be compressed alongside
    /// V8/Blink GC cages.
    fn cryo_compress(&mut self, pid: u32, scope: CryoScope, effort: CryoEffort) -> u64;
    /// Deep-freezes `pid`, verifies all threads are parked and IPC completion ports are empty,
    /// compresses its private memory with `scope` and `effort`, evicts clean image pages, and
    /// registers its completion ports with `IpcWakeMonitor` so any incoming IPC packet thaws it
    /// automatically. Returns `Some(decommitted_bytes)` when frozen and watched, or `None` if rolled back.
    fn freeze_with_ipc_wake(
        &mut self,
        _pid: u32,
        _scope: CryoScope,
        _effort: CryoEffort,
    ) -> Option<u64> {
        None
    }
    /// Drains `(pid, wake_unix_ms)` events for processes woken asynchronously by `IpcWakeMonitor`.
    fn drain_ipc_wakes(&mut self) -> Vec<(u32, u64)> {
        Vec::new()
    }
    /// Returns the OS exit code of an exited IPC-frozen/thawed process if known, closing its
    /// retained query handle. Returns `None` if unknown or still running.
    fn take_dead_exit_code(&mut self, _pid: u32) -> Option<u32> {
        None
    }
    /// Total compressed bytes currently held in FocusGate's in-RAM cryo store.
    fn cryo_stored_bytes(&self) -> u64 {
        0
    }
    fn live_cryo_attach(&mut self, _pid: u32) -> bool {
        false
    }
    fn live_cryo_compress(&mut self, _pid: u32) -> bool {
        false
    }
    fn live_cryo_thaw(&mut self, _pid: u32) -> bool {
        false
    }
    fn live_cryo_detach(&mut self, _pid: u32) -> bool {
        true
    }
    fn live_cryo_detach_all(&mut self) {}
    fn live_cryo_stats(&self, _pid: u32) -> LiveCryoPidStats {
        LiveCryoPidStats::default()
    }
    fn live_cryo_store_bytes(&self) -> u64 {
        0
    }
    fn live_cryo_maintain(&mut self) {}
    /// Tells the background releaser which running processes may have their empty script-heap
    /// pages given back to Windows. Replaces the previous list.
    fn set_empty_release_targets(&mut self, _pids: &[u32]) {}
    /// Bytes given back by empty-page release, and rounds run, since start.
    fn empty_release_totals(&self) -> (u64, u64) {
        (0, 0)
    }
    /// Puts the process's work on the graphics card behind everyone else's (`low`), or back to
    /// normal. Returns whether the process is now in the requested state by our doing; a
    /// process that already had a priority of its own choosing is left alone and reports false.
    fn set_gpu_priority_low(&mut self, _pid: u32, _low: bool) -> bool {
        false
    }
    fn set_gfx_gate(&mut self, pid: u32, mode: GfxGateMode, request_vram_trim: bool, now_ms: u64);
    fn try_attach_gfx_hook(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool;
    fn try_attach_browser_mem_hook(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool;
    fn set_browser_mem_pressure_mode(&mut self, pid: u32, mode: u32, pulse: bool, now_ms: u64);
    fn unload_gfx_hook(&mut self, pid: u32);
    fn unload_all_gfx_hooks(&mut self);
    fn poll_gfx_telemetry(&self, pid: u32) -> Option<HookTelemetry>;
    /// Non-invasive check that the app's main window (even if hidden in the tray or minimized)
    /// is still pumping messages. Returns `None` if no top-level application window is found.
    fn is_app_window_responsive(&self, root_pid: u32) -> Option<bool>;
    fn update_heartbeats(&mut self, now_ms: u64);
    fn cleanup_dead_pid(&mut self, pid: u32);
    fn restore_all(&mut self);
}

struct SharedChannel {
    mapping: HANDLE,
    view: *mut SharedProcessControl,
    wake_event: HANDLE,
}

impl SharedChannel {
    fn create_or_open(pid: u32, now_ms: u64) -> Result<Self> {
        unsafe {
            let map_name: Vec<u16> = control_mapping_name(pid)
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mapping = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                std::mem::size_of::<SharedProcessControl>() as u32,
                map_name.as_ptr(),
            );
            if mapping.is_null() {
                anyhow::bail!("CreateFileMappingW failed for pid {pid}");
            }

            let view_addr = MapViewOfFile(
                mapping,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                std::mem::size_of::<SharedProcessControl>(),
            );
            let ptr = view_addr.Value as *mut SharedProcessControl;
            if ptr.is_null() {
                CloseHandle(mapping);
                anyhow::bail!("MapViewOfFile failed for pid {pid}");
            }

            let ctrl = &*ptr;
            if ctrl.magic.load(Ordering::Acquire) != SHARED_MEM_MAGIC
                || ctrl.version.load(Ordering::Acquire) != SHARED_MEM_VERSION
            {
                ctrl.init(now_ms);
            } else {
                ctrl.shutdown_requested.store(0, Ordering::Release);
                ctrl.daemon_heartbeat_ms.store(now_ms, Ordering::Release);
            }

            let evt_name: Vec<u16> = wake_event_name(pid)
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // Manual-reset event initially signaled (active/passthrough).
            let wake_event = CreateEventW(std::ptr::null(), 1, 1, evt_name.as_ptr());
            if wake_event.is_null() {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: ptr as *mut c_void,
                });
                CloseHandle(mapping);
                anyhow::bail!("CreateEventW failed for pid {pid}");
            }

            Ok(Self {
                mapping,
                view: ptr,
                wake_event,
            })
        }
    }

    fn ctrl(&self) -> &SharedProcessControl {
        unsafe { &*self.view }
    }

    fn set_mode(&self, mode: GfxGateMode, request_vram_trim: bool, now_ms: u64) {
        let ctrl = self.ctrl();
        ctrl.daemon_heartbeat_ms.store(now_ms, Ordering::Release);
        let prev = GfxGateMode::from_u32(ctrl.gfx_mode.swap(mode as u32, Ordering::AcqRel));
        if request_vram_trim && mode != GfxGateMode::Passthrough && prev == GfxGateMode::Passthrough
        {
            ctrl.trim_request_gen.fetch_add(1, Ordering::AcqRel);
        }
        unsafe {
            if mode == GfxGateMode::Passthrough {
                SetEvent(self.wake_event);
            } else {
                ResetEvent(self.wake_event);
            }
        }
    }

    fn signal_shutdown(&self) {
        let ctrl = self.ctrl();
        ctrl.gfx_mode
            .store(GfxGateMode::Passthrough as u32, Ordering::Release);
        ctrl.mem_pressure_active.store(0, Ordering::Release);
        ctrl.shutdown_requested.store(1, Ordering::Release);
        unsafe {
            SetEvent(self.wake_event);
        }
    }

    fn set_hook_flags(&self, flags: u32) {
        self.ctrl().hook_flags.store(flags, Ordering::Release);
    }

    fn set_mem_pressure(&self, mode: u32, pulse: bool, now_ms: u64) {
        let ctrl = self.ctrl();
        ctrl.daemon_heartbeat_ms.store(now_ms, Ordering::Release);
        ctrl.mem_pressure_active.store(mode, Ordering::Release);
        if mode != 0 && pulse {
            ctrl.mem_pressure_seq.fetch_add(1, Ordering::AcqRel);
        }
        if (ctrl.hook_flags.load(Ordering::Acquire) & HOOK_FLAG_DXGI) == 0 {
            unsafe {
                if mode == 0 {
                    SetEvent(self.wake_event);
                } else {
                    ResetEvent(self.wake_event);
                }
            }
        }
    }

    fn telemetry(&self, cpu_capped: bool) -> HookTelemetry {
        let ctrl = self.ctrl();
        HookTelemetry {
            attached: ctrl.hook_attached.load(Ordering::Acquire) != 0,
            cig_blocked: false,
            cpu_capped,
            presents_blocked: ctrl.presents_blocked.load(Ordering::Relaxed),
            vram_trims: ctrl.vram_trims.load(Ordering::Relaxed),
            presents_passed: ctrl.presents_passed.load(Ordering::Relaxed),
            mem_pressure_pulses: ctrl.mem_pressure_pulses.load(Ordering::Relaxed),
        }
    }
}

impl Drop for SharedChannel {
    fn drop(&mut self) {
        self.signal_shutdown();
        unsafe {
            if !self.wake_event.is_null() {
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RecoveryEntry {
    pub pid: u32,
    pub original_priority: u32,
    pub suspended: bool,
    pub throttled: bool,
    #[serde(default)]
    pub hooked: bool,
    #[serde(default)]
    pub ws_capped: bool,
    #[serde(default)]
    pub parked_tids: Vec<u32>,
    /// Set while a Job Object CPU hard cap may be in force on the process.
    #[serde(default)]
    pub cpu_capped: bool,
    /// Set while the (suspended) process has pages decommitted into a cryo image. Those pages
    /// MUST be restored from the image before the process is ever resumed.
    #[serde(default)]
    pub cryo: Option<crate::cryo::CryoLedgerInfo>,
    /// Set while the process's job may be frozen (`set_deep_frozen_raw`). The job must be thawed,
    /// after any cryo image is restored, before the process can run again.
    #[serde(default)]
    pub deep_frozen: bool,
    /// Set while live-tab compression is attached to this process.
    #[serde(default)]
    pub live_cryo: bool,
    /// Set while we hold the process's GPU scheduling priority below normal.
    #[serde(default)]
    pub gpu_low: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RecoveryLedger {
    /// The FocusGate process that wrote this ledger and when that process started (so a recycled
    /// PID never matches). Zero in ledgers written before ownership was recorded.
    #[serde(default)]
    pub owner_pid: u32,
    #[serde(default)]
    pub owner_started: u64,
    pub entries: Vec<RecoveryEntry>,
}

/// Who is asking to act on a recovery ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerActor {
    /// A running FocusGate (PID given) about to write or delete its own ledger.
    Writer(u32),
    /// The crash watchdog of the FocusGate with this PID, after that process has ended.
    WatchdogOf(u32),
    /// A FocusGate that is starting up (PID given) and cleaning up after an earlier one.
    Startup(u32),
    /// The user explicitly asked for an emergency thaw (`focusgate thaw-all`).
    Forced,
}

/// The one rule that keeps two FocusGate processes from acting on each other's apps: a ledger
/// belongs to the process that wrote it for as long as that process is alive. Anything else
/// (a second instance, a test program, another instance's watchdog) must leave it alone, because
/// thawing an app behind its owner's back lets the owner compress memory of a running process.
pub fn may_touch_ledger(owner_pid: u32, owner_alive: bool, actor: LedgerActor) -> bool {
    match actor {
        LedgerActor::Forced => true,
        // A ledger with no recorded owner predates ownership: treat it as abandoned.
        _ if owner_pid == 0 => true,
        LedgerActor::Writer(me) | LedgerActor::Startup(me) => owner_pid == me || !owner_alive,
        LedgerActor::WatchdogOf(watched) => owner_pid == watched,
    }
}

/// Creation time of `pid` if that process is still running.
fn running_process_start_stamp(pid: u32) -> Option<u64> {
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hproc.is_null() {
            return None;
        }
        let mut created: FILETIME = std::mem::zeroed();
        let mut exited: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        let mut code = 0u32;
        let ok = GetProcessTimes(hproc, &mut created, &mut exited, &mut kernel, &mut user) != 0
            && GetExitCodeProcess(hproc, &mut code) != 0
            && code == STILL_ACTIVE;
        CloseHandle(hproc);
        ok.then(|| ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
    }
}

fn ledger_owner_alive(ledger: &RecoveryLedger) -> bool {
    ledger.owner_pid != 0
        && running_process_start_stamp(ledger.owner_pid) == Some(ledger.owner_started)
}

fn read_ledger_file(path: &std::path::Path) -> Option<RecoveryLedger> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn stage_hook_dll_copy(src: &std::path::Path) -> PathBuf {
    let Ok(meta) = std::fs::metadata(src) else {
        return src.to_path_buf();
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("focusgate").join("hooks");
    if std::fs::create_dir_all(&dir).is_err() {
        return src.to_path_buf();
    }
    // The name is unique to this run of FocusGate. A helper left over from an earlier run can
    // stay loaded in an app with its thread gone (it only unloads itself when nothing of its
    // own is still pending); loading the same file again would then do nothing at all, and the
    // app would never be hooked again until it restarted. A new name always loads fresh.
    static RUN_TAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let first_call = RUN_TAG.get().is_none();
    let tag = RUN_TAG.get_or_init(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("{}_{}", std::process::id(), secs)
    });
    let staged = dir.join(format!(
        "focusgate_gfx_hook_{}_{}_{}.dll",
        meta.len(),
        mtime,
        tag
    ));
    if first_call {
        // Copies from earlier runs: delete the ones no app still has loaded.
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                let path = e.path();
                let is_old_copy = path != staged
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("focusgate_gfx_hook_") && n.ends_with(".dll"));
                if is_old_copy {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    if !staged.exists() && std::fs::copy(src, &staged).is_err() {
        return src.to_path_buf();
    }
    staged
}

/// Where the FocusGate with process id `owner_pid` notes a process it has paused for a moment
/// (`empty_release::PauseNote`). It sits next to the recovery ledger, so a test program's notes
/// stay out of the installed FocusGate's folder the same way its ledger does.
pub fn pause_note_path(owner_pid: u32) -> PathBuf {
    recovery_ledger_path().with_file_name(format!("pause-{owner_pid}.bin"))
}

fn recovery_ledger_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    recovery_ledger_path_for(&base, std::env::current_exe().ok().as_deref())
}

/// A cargo test binary (`target\<profile>\deps\name-hash.exe`) that was not given its own
/// `LOCALAPPDATA` must never share the installed FocusGate's ledger: on 2026-12-09 a test's
/// watchdog "recovered" the real ledger and un-froze the user's apps behind FocusGate's back.
/// Such a binary gets a ledger of its own under the temp directory instead.
pub fn recovery_ledger_path_for(local_app_data: &std::path::Path, exe: Option<&std::path::Path>) -> PathBuf {
    let is_test_binary = exe
        .and_then(|e| e.parent())
        .and_then(|d| d.file_name())
        .is_some_and(|d| d.eq_ignore_ascii_case("deps"));
    let is_real_profile_dir = {
        let lower = local_app_data.to_string_lossy().to_ascii_lowercase();
        lower.trim_end_matches(['\\', '/']).ends_with("appdata\\local")
    };
    if is_test_binary && is_real_profile_dir {
        let stem = exe
            .and_then(|e| e.file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".into());
        return std::env::temp_dir()
            .join("focusgate-test-ledgers")
            .join(stem)
            .join("recovery.json");
    }
    local_app_data.join("focusgate").join("recovery.json")
}

/// Cross-process lock serialising every path that puts cryo pages back and resumes a process:
/// the live governor, the crash watchdog, startup recovery and `focusgate thaw-all`. Without it
/// two of them could interleave, one still writing a stale snapshot after the other had already
/// resumed the process.
pub(crate) struct RecoveryLock {
    handle: HANDLE,
    owned: bool,
}

pub(crate) fn acquire_recovery_lock() -> RecoveryLock {
    RecoveryLock::acquire()
}

impl RecoveryLock {
    fn acquire() -> Self {
        unsafe {
            let name: Vec<u16> = "Local\\FocusGateRecoveryLock\0".encode_utf16().collect();
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                return Self {
                    handle,
                    owned: false,
                };
            }
            // An abandoned mutex means its previous holder was killed mid-recovery; the restore
            // is idempotent while the process is still suspended, so just take over.
            let wait = WaitForSingleObject(handle, 15_000);
            Self {
                handle,
                owned: wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED,
            }
        }
    }
}

impl Drop for RecoveryLock {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                if self.owned {
                    ReleaseMutex(self.handle);
                }
                CloseHandle(self.handle);
            }
        }
    }
}

/// Writes the ledger via temp file + rename so a kill mid-write can never leave a truncated
/// ledger behind (which would make every frozen process unrecoverable).
fn write_ledger(tracked: &HashMap<u32, RecoveryEntry>) {
    let path = recovery_ledger_path();
    let me = std::process::id();
    // Never overwrite or delete the ledger of another FocusGate that is still running.
    static OWNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !OWNED.load(Ordering::Acquire) {
        if let Some(existing) = read_ledger_file(&path) {
            if !may_touch_ledger(
                existing.owner_pid,
                ledger_owner_alive(&existing),
                LedgerActor::Writer(me),
            ) {
                return;
            }
        }
    }
    if tracked.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    static MY_START: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let ledger = RecoveryLedger {
        owner_pid: me,
        owner_started: *MY_START.get_or_init(|| running_process_start_stamp(me).unwrap_or(0)),
        entries: tracked.values().cloned().collect(),
    };
    if let Ok(json) = serde_json::to_string(&ledger) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &json).is_err() || std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::write(&path, json);
        }
        OWNED.store(true, Ordering::Release);
    }
}

/// Startup and panic-time recovery: restores what the ledger lists, unless the ledger belongs to
/// another FocusGate that is still running (see `may_touch_ledger`).
pub fn recover_from_ledger() -> Result<usize> {
    recover_from_ledger_as(LedgerActor::Startup(std::process::id()))
}

/// Emergency thaw used by `focusgate thaw-all`, the crash watchdog and startup recovery.
pub fn recover_from_ledger_as(actor: LedgerActor) -> Result<usize> {
    let _lock = RecoveryLock::acquire();
    let path = recovery_ledger_path();
    if !path.exists() {
        return Ok(0);
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading recovery ledger {}", path.display()))?;
    let ledger: RecoveryLedger = serde_json::from_str(&text).unwrap_or_default();
    if !may_touch_ledger(ledger.owner_pid, ledger_owner_alive(&ledger), actor) {
        return Ok(0);
    }
    let mut restored = 0usize;
    for entry in &ledger.entries {
        // Decommitted pages go back first: nothing below may let the process run without them.
        if let Some(cryo) = &entry.cryo {
            let _ = crate::cryo::recover_from_target(entry.pid, cryo);
        }
        if entry.hooked {
            signal_remote_hook_unload(entry.pid);
        }
        if entry.ws_capped {
            let _ = clear_working_set_cap_raw(
                entry.pid,
                DEFAULT_RESTORE_WS_MIN,
                DEFAULT_RESTORE_WS_MAX,
            );
        }
        if entry.cpu_capped {
            clear_cpu_cap_raw(entry.pid);
        }
        if !entry.parked_tids.is_empty() {
            resume_thread_list_raw(&entry.parked_tids);
        }
        if entry.deep_frozen {
            let _ = set_deep_frozen_raw(entry.pid, false);
        }
        if entry.suspended || entry.live_cryo {
            let _ = resume_pid_raw(entry.pid);
        }
        if entry.throttled {
            let prio = (entry.original_priority != 0).then_some(entry.original_priority);
            let _ = apply_throttle_raw(entry.pid, false, prio);
        }
        if entry.gpu_low {
            let _ = set_gpu_priority_low_raw(entry.pid, false);
        }
        restored += 1;
    }
    let _ = std::fs::remove_file(&path);
    Ok(restored)
}

/// Blocks at 0% CPU on `parent_pid` until it terminates; if FocusGate was hard-killed or crashed,
/// immediately recovers any live-compressed browser tabs and then thaws every suspended process
/// and parked thread listed in `recovery.json`.
pub fn run_crash_watchdog(parent_pid: u32) -> usize {
    let live = crate::live_cryo::wait_parent_and_recover_live_cryo(parent_pid);
    let paused =
        crate::empty_release::undo_interrupted_pause(&pause_note_path(parent_pid)).map_or(0, |_| 1);
    let ledger = recover_from_ledger_as(LedgerActor::WatchdogOf(parent_pid)).unwrap_or(0);
    live + paused + ledger
}

/// Spawns a detached, hidden `--watchdog <self_pid>` helper outside the parent's Job Object
/// (when breakaway is permitted) so even `taskkill /F` or a Job kill cannot leave any app frozen.
pub fn spawn_crash_watchdog() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let pid = std::process::id().to_string();
    let breakaway = std::process::Command::new(&exe)
        .args(["--watchdog", &pid])
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB)
        .spawn();
    if breakaway.is_err() {
        let _ = std::process::Command::new(&exe)
            .args(["--watchdog", &pid])
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn();
    }
}

/// Signals an injected `focusgate_gfx_hook.dll` in `pid` to immediately unhook and self-unload
/// via `FreeLibraryAndExitThread`, even from a separate process (`focusgate thaw-all`).
pub fn signal_remote_hook_unload(pid: u32) {
    unsafe {
        let map_name: Vec<u16> = control_mapping_name(pid)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, map_name.as_ptr());
        if !mapping.is_null() {
            let view = MapViewOfFile(
                mapping,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                std::mem::size_of::<SharedProcessControl>(),
            );
            let ptr = view.Value as *mut SharedProcessControl;
            if !ptr.is_null() && (*ptr).magic.load(Ordering::Acquire) == SHARED_MEM_MAGIC {
                (*ptr)
                    .gfx_mode
                    .store(GfxGateMode::Passthrough as u32, Ordering::Release);
                (*ptr).mem_pressure_active.store(0, Ordering::Release);
                (*ptr).shutdown_requested.store(1, Ordering::Release);
            }
            if !ptr.is_null() {
                UnmapViewOfFile(view);
            }
            CloseHandle(mapping);
        }

        let evt_name: Vec<u16> = wake_event_name(pid)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let wake = OpenEventW(EVENT_MODIFY_STATE, 0, evt_name.as_ptr());
        if !wake.is_null() {
            SetEvent(wake);
            CloseHandle(wake);
        }
    }
}

struct CpuCapJob {
    handle: HANDLE,
    active: bool,
}

/// Name of the CPU-cap job for one process instance. It is derived from the PID plus the
/// process creation time, so any FocusGate process (a later launch, the crash watchdog,
/// `thaw-all`) can find the job again and a recycled PID can never match an old one.
fn cpu_cap_job_name(hproc: HANDLE, pid: u32) -> Option<Vec<u16>> {
    unsafe {
        let mut created: FILETIME = std::mem::zeroed();
        let mut exited: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        if GetProcessTimes(hproc, &mut created, &mut exited, &mut kernel, &mut user) == 0 {
            return None;
        }
        let stamp = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
        Some(
            format!("Local\\FocusGateCpuCap-{pid}-{stamp:x}")
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect(),
        )
    }
}

/// Lifts a CPU cap left on `pid` by a FocusGate that is no longer around to lift it.
fn clear_cpu_cap_raw(pid: u32) {
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hproc.is_null() {
            return;
        }
        let name = cpu_cap_job_name(hproc, pid);
        CloseHandle(hproc);
        let Some(name) = name else {
            return;
        };
        let hjob = OpenJobObjectW(JOB_OBJECT_SET_ATTRIBUTES, 0, name.as_ptr());
        if hjob.is_null() {
            return;
        }
        let mut job = CpuCapJob {
            handle: hjob,
            active: true,
        };
        let _ = job.set_cap(false, 10_000);
        // Dropping `job` closes our handle; the job itself stays (uncapped) with its process.
    }
}

type NtSetInformationJobObjectFn =
    unsafe extern "system" fn(job: HANDLE, class: u32, info: *const c_void, len: u32) -> i32;

/// `JOBOBJECT_FREEZE_INFORMATION`, for `JobObjectFreezeInformation` (class 18).
#[repr(C)]
struct JobFreezeInformation {
    /// Bit 0: this call carries a freeze operation.
    flags: u32,
    freeze: u8,
    swap: u8,
    reserved: [u8; 2],
    wake_filter: [u32; 2],
}

const JOB_OBJECT_FREEZE_INFORMATION_CLASS: u32 = 18;

/// Freezes or thaws the job FocusGate keeps for `pid` ("deep freeze").
///
/// `NtSuspendProcess` only stops the threads that exist at that moment. Windows goes on creating
/// threads in a suspended process (its thread pool starts a worker when a timer or a wait fires),
/// and such a thread runs at once: its start-up code alone, the thread-attach callbacks of every
/// DLL, allocates. If the allocator's memory has been compressed away the process crashes right
/// there (seen on Spotify, Chrome and the Epic launcher on 2026-12-09, each time a new
/// `TppWorkerThread` inside `LdrInitializeThunk`). A thread created in a frozen job stays parked
/// until the job is thawed, so memory that is compressed while the job is frozen cannot be
/// touched by any code of the process.
///
/// The freeze belongs to the job, not to FocusGate: it outlives a FocusGate that dies and is
/// lifted by whoever restores the process (`recover_from_ledger`).
pub fn set_deep_frozen_raw(pid: u32, frozen: bool) -> bool {
    static FN: std::sync::OnceLock<Option<NtSetInformationJobObjectFn>> =
        std::sync::OnceLock::new();
    let Some(nt_set) = *FN.get_or_init(|| ntdll_proc(b"NtSetInformationJobObject\0")) else {
        return false;
    };
    unsafe {
        let hjob = if frozen {
            match open_assigned_job(pid) {
                Some(h) => h,
                None => return false,
            }
        } else {
            let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if hproc.is_null() {
                return false;
            }
            let name = cpu_cap_job_name(hproc, pid);
            CloseHandle(hproc);
            let Some(name) = name else {
                return false;
            };
            let h = OpenJobObjectW(JOB_OBJECT_SET_ATTRIBUTES, 0, name.as_ptr());
            if h.is_null() {
                // No job, so nothing of ours is frozen.
                return true;
            }
            h
        };
        let info = JobFreezeInformation {
            flags: 1,
            freeze: frozen as u8,
            swap: 0,
            reserved: [0; 2],
            wake_filter: [0; 2],
        };
        let status = nt_set(
            hjob,
            JOB_OBJECT_FREEZE_INFORMATION_CLASS,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JobFreezeInformation>() as u32,
        );
        CloseHandle(hjob);
        status == 0
    }
}

/// Opens FocusGate's job for one process instance, creating it and putting the process into it
/// on first use. The returned handle can set limits on the job and freeze it.
fn open_assigned_job(pid: u32) -> Option<HANDLE> {
    unsafe {
        let hproc = OpenProcess(
            PROCESS_SET_QUOTA
                | PROCESS_TERMINATE
                | PROCESS_DUP_HANDLE
                | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if hproc.is_null() {
            return None;
        }
        let Some(name) = cpu_cap_job_name(hproc, pid) else {
            CloseHandle(hproc);
            return None;
        };
        let hjob = CreateJobObjectW(std::ptr::null(), name.as_ptr());
        let reused = GetLastError() == ERROR_ALREADY_EXISTS;
        if hjob.is_null() {
            CloseHandle(hproc);
            return None;
        }

        let mut in_job = 0i32;
        let already_member = reused && IsProcessInJob(hproc, hjob, &mut in_job) != 0 && in_job != 0;
        if !already_member {
            // A job cannot be reopened once its last handle is closed, and a cap or a freeze on
            // it would then be permanent. So before the process joins the job, park a query-only
            // handle to it inside the process itself: the job stays reachable by name for
            // as long as the process lives, no matter what happens to FocusGate.
            let mut anchor: HANDLE = std::ptr::null_mut();
            if DuplicateHandle(
                GetCurrentProcess(),
                hjob,
                hproc,
                &mut anchor,
                JOB_OBJECT_QUERY,
                0,
                0,
            ) == 0
            {
                CloseHandle(hjob);
                CloseHandle(hproc);
                return None;
            }
            // CRITICAL: Prevent child processes (compilers, scripts, installers, helpers)
            // from ever inheriting a parent app's background CPU cap!
            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
            let _ = SetInformationJobObject(
                hjob,
                JobObjectExtendedLimitInformation,
                &ext as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if AssignProcessToJobObject(hjob, hproc) == 0 {
                let _ = DuplicateHandle(
                    hproc,
                    anchor,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    0,
                    DUPLICATE_CLOSE_SOURCE,
                );
                CloseHandle(hjob);
                CloseHandle(hproc);
                return None;
            }
        }
        CloseHandle(hproc);
        Some(hjob)
    }
}

impl CpuCapJob {
    fn assign_and_cap(pid: u32, rate_per_10k: u32) -> Option<Self> {
        let hjob = open_assigned_job(pid)?;
        let mut job = Self {
            handle: hjob,
            active: false,
        };
        if job.set_cap(true, rate_per_10k) {
            Some(job)
        } else {
            None
        }
    }

    fn set_cap(&mut self, enabled: bool, rate_per_10k: u32) -> bool {
        unsafe {
            let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: if enabled {
                    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
                } else {
                    0
                },
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                    CpuRate: rate_per_10k.clamp(1, 10_000),
                },
            };
            let ok = SetInformationJobObject(
                self.handle,
                JobObjectCpuRateControlInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            ) != 0;
            if ok {
                self.active = enabled;
            }
            ok
        }
    }
}

/// Computes a Windows Job `CpuRate` (units of 0.01% of TOTAL system CPU across all logical cores)
/// targeting ~2.5% of ONE logical core (~25ms/s) — plenty for Win32 WndProc clicks/drags while
/// cutting multi-instance background 3D/CPU loops by >95% even on 24–32 thread CPUs.
pub fn background_cpu_rate_per_10k() -> u32 {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8)
        .max(1);
    (250 / cores).clamp(5, 80)
}

impl Drop for CpuCapJob {
    fn drop(&mut self) {
        let _ = self.set_cap(false, 10_000);
        unsafe {
            if !self.handle.is_null() {
                CloseHandle(self.handle);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookAttemptOutcome {
    Attached,
    CigBlocked,
    Failed,
}

const STILL_ACTIVE_EXIT_CODE: u32 = 259;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Default)]
struct FreezeInner {
    cryo_store: crate::cryo::CryoStore,
    tracked_state: HashMap<u32, RecoveryEntry>,
    ipc_woken: Vec<(u32, u64)>,
    in_progress_pids: HashSet<u32>,
    exit_handles: HashMap<u32, usize>,
}

struct FreezeCoordinator {
    inner: Mutex<FreezeInner>,
    cv: Condvar,
    frozen_store_bytes: Arc<AtomicUsize>,
    live_store_bytes: Arc<AtomicUsize>,
}

struct PidOpGuard<'a> {
    coord: &'a FreezeCoordinator,
    pid: u32,
}

impl Drop for PidOpGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self
            .coord
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        inner.in_progress_pids.remove(&self.pid);
        self.coord.cv.notify_all();
    }
}

impl FreezeCoordinator {
    fn new(frozen_store_bytes: Arc<AtomicUsize>, live_store_bytes: Arc<AtomicUsize>) -> Self {
        Self {
            inner: Mutex::new(FreezeInner::default()),
            cv: Condvar::new(),
            frozen_store_bytes,
            live_store_bytes,
        }
    }

    fn sync_frozen_store_bytes(&self, cryo_store: &crate::cryo::CryoStore) {
        self.frozen_store_bytes
            .store(cryo_store.total_stored_bytes() as usize, Ordering::Release);
    }

    fn live_store_bytes(&self) -> usize {
        self.live_store_bytes.load(Ordering::Acquire)
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, FreezeInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn begin_pid_op(&self, pid: u32) -> PidOpGuard<'_> {
        let mut inner = self.lock_inner();
        while inner.in_progress_pids.contains(&pid) {
            inner = self.cv.wait(inner).unwrap_or_else(|e| e.into_inner());
        }
        inner.in_progress_pids.insert(pid);
        PidOpGuard { coord: self, pid }
    }

    fn entry_is_clean(entry: &RecoveryEntry) -> bool {
        !entry.suspended
            && !entry.throttled
            && !entry.hooked
            && !entry.ws_capped
            && entry.parked_tids.is_empty()
            && !entry.cpu_capped
            && entry.cryo.is_none()
            && !entry.deep_frozen
            && !entry.live_cryo
            && !entry.gpu_low
    }

    fn thaw_pid_now(&self, pid: u32, record_ipc_wake: bool) -> bool {
        let _guard = self.begin_pid_op(pid);
        let (had_cryo, was_deep, was_suspended) = {
            let inner = self.lock_inner();
            let had_cryo = inner.cryo_store.is_compressed(pid);
            let (was_deep, was_suspended) = inner
                .tracked_state
                .get(&pid)
                .map(|e| (e.deep_frozen, e.suspended))
                .unwrap_or((false, false));
            (had_cryo, was_deep, was_suspended)
        };
        if !had_cryo && !was_deep && !was_suspended {
            return true;
        }

        let _rec_lock = RecoveryLock::acquire();
        let taken = if had_cryo {
            let mut inner = self.lock_inner();
            let t = inner.cryo_store.take_for_restore(pid);
            self.sync_frozen_store_bytes(&inner.cryo_store);
            t
        } else {
            None
        };
        if let Some(img) = taken {
            let _ = crate::cryo::restore_taken_image(pid, img);
            let mut inner = self.lock_inner();
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                entry.cryo = None;
            }
            write_ledger(&inner.tracked_state);
        }

        let job_ok = !was_deep || set_deep_frozen_raw(pid, false);
        let res_ok = !was_suspended || resume_pid_raw(pid);
        let ok = job_ok && res_ok;
        if ok {
            let mut inner = self.lock_inner();
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                entry.suspended = false;
                entry.deep_frozen = false;
                if Self::entry_is_clean(entry) {
                    inner.tracked_state.remove(&pid);
                }
            }
            write_ledger(&inner.tracked_state);
            if record_ipc_wake {
                inner.ipc_woken.push((pid, now_unix_ms()));
            }
        }
        ok
    }

    /// Rolls back a partially-frozen PID while the caller already holds `PidOpGuard` for `pid`.
    fn rollback_in_progress_freeze(&self, pid: u32) {
        let _rec_lock = RecoveryLock::acquire();
        let taken = {
            let mut inner = self.lock_inner();
            let t = inner.cryo_store.take_for_restore(pid);
            self.sync_frozen_store_bytes(&inner.cryo_store);
            t
        };
        if let Some(img) = taken {
            let _ = crate::cryo::restore_taken_image(pid, img);
            let mut inner = self.lock_inner();
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                entry.cryo = None;
            }
            write_ledger(&inner.tracked_state);
        }
        let _ = set_deep_frozen_raw(pid, false);
        let _ = resume_pid_raw(pid);
        let mut inner = self.lock_inner();
        if let Some(entry) = inner.tracked_state.get_mut(&pid) {
            entry.cryo = None;
            entry.suspended = false;
            entry.deep_frozen = false;
            if Self::entry_is_clean(entry) {
                inner.tracked_state.remove(&pid);
            }
        }
        write_ledger(&inner.tracked_state);
    }

    fn record_exit_handle(&self, pid: u32) {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return;
        }
        let mut inner = self.lock_inner();
        if let Some(old) = inner.exit_handles.insert(pid, h as usize) {
            if old != 0 {
                unsafe { CloseHandle(old as HANDLE) };
            }
        }
    }

    fn take_dead_exit_code(&self, pid: u32) -> Option<u32> {
        let raw = self.lock_inner().exit_handles.remove(&pid)?;
        if raw == 0 {
            return None;
        }
        unsafe {
            let h = raw as HANDLE;
            let mut code: u32 = STILL_ACTIVE_EXIT_CODE;
            let ok = GetExitCodeProcess(h, &mut code) != 0;
            CloseHandle(h);
            (ok && code != STILL_ACTIVE_EXIT_CODE).then_some(code)
        }
    }
}

pub struct WindowsActuator {
    hook_dll_path: Option<PathBuf>,
    channels: HashMap<u32, SharedChannel>,
    hook_outcomes: HashMap<u32, HookAttemptOutcome>,
    cpu_jobs: HashMap<u32, Option<CpuCapJob>>,
    saved_ws_limits: HashMap<u32, (usize, usize)>,
    parked_threads: HashMap<u32, (VisualParkMode, Vec<u32>)>,
    dotnet_repair: crate::dotnet_repair::DotNetRepairManager,
    coordinator: Arc<FreezeCoordinator>,
    ipc_wake: IpcWakeMonitor,
    live_cryo: LiveCryoManager,
    empty_releaser: crate::empty_release::Releaser,
}

impl WindowsActuator {
    pub fn new(hook_dll_path: Option<PathBuf>) -> Self {
        Self::with_live_cryo_config(hook_dll_path, LiveCryoConfig::default())
    }

    pub fn with_live_cryo_config(
        hook_dll_path: Option<PathBuf>,
        live_cryo_cfg: LiveCryoConfig,
    ) -> Self {
        let frozen_store_bytes = Arc::new(AtomicUsize::new(0));
        let live_store_bytes = Arc::new(AtomicUsize::new(0));
        let coordinator = Arc::new(FreezeCoordinator::new(
            frozen_store_bytes.clone(),
            live_store_bytes.clone(),
        ));
        let coord_wake = coordinator.clone();
        let ipc_wake = IpcWakeMonitor::start(move |pid| {
            let _ = coord_wake.thaw_pid_now(pid, true);
        });
        let live_cryo = LiveCryoManager::new(live_cryo_cfg, live_store_bytes, frozen_store_bytes);
        Self {
            hook_dll_path,
            channels: HashMap::new(),
            hook_outcomes: HashMap::new(),
            cpu_jobs: HashMap::new(),
            saved_ws_limits: HashMap::new(),
            parked_threads: HashMap::new(),
            dotnet_repair: crate::dotnet_repair::DotNetRepairManager::default(),
            coordinator,
            ipc_wake,
            live_cryo,
            empty_releaser: crate::empty_release::Releaser::new(),
        }
    }

    fn note_live_cryo_ledger(&self, pid: u32, attached: bool) {
        let mut inner = self.coordinator.lock_inner();
        if attached {
            let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                pid,
                original_priority: 0,
                ..Default::default()
            });
            if !entry.live_cryo {
                entry.live_cryo = true;
                write_ledger(&inner.tracked_state);
            }
        } else if let Some(entry) = inner.tracked_state.get_mut(&pid) {
            if entry.live_cryo {
                entry.live_cryo = false;
                if FreezeCoordinator::entry_is_clean(entry) {
                    inner.tracked_state.remove(&pid);
                }
                write_ledger(&inner.tracked_state);
            }
        }
    }

    fn try_attach_hook_internal(
        &mut self,
        pid: u32,
        exe_name: &str,
        now_ms: u64,
        hook_flags: u32,
        require_dxgi: bool,
    ) -> bool {
        if let Some(&outcome) = self.hook_outcomes.get(&pid) {
            return outcome == HookAttemptOutcome::Attached;
        }
        let Some(dll_path) = self.hook_dll_path.as_ref() else {
            return false;
        };
        if !dll_path.exists() {
            return false;
        }
        let staged_dll = stage_hook_dll_copy(dll_path);

        let Ok(channel) = SharedChannel::create_or_open(pid, now_ms) else {
            self.hook_outcomes.insert(pid, HookAttemptOutcome::Failed);
            return false;
        };
        channel.set_hook_flags(hook_flags);

        match crate::injector::inject_dll_safe(pid, exe_name, &staged_dll, require_dxgi) {
            Ok(()) => {
                self.channels.insert(pid, channel);
                self.hook_outcomes.insert(pid, HookAttemptOutcome::Attached);
                let mut inner = self.coordinator.lock_inner();
                let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                    pid,
                    original_priority: NORMAL_PRIORITY_CLASS,
                    ..Default::default()
                });
                entry.hooked = true;
                write_ledger(&inner.tracked_state);
                true
            }
            Err(err) => {
                let msg = format!("{err:#}");
                let outcome = if msg.contains("CIG-protected") {
                    HookAttemptOutcome::CigBlocked
                } else {
                    HookAttemptOutcome::Failed
                };
                self.hook_outcomes.insert(pid, outcome);
                false
            }
        }
    }

    fn note_cpu_uncapped(&mut self, pid: u32) {
        let mut inner = self.coordinator.lock_inner();
        if let Some(entry) = inner.tracked_state.get_mut(&pid) {
            if entry.cpu_capped {
                entry.cpu_capped = false;
                if FreezeCoordinator::entry_is_clean(entry) {
                    inner.tracked_state.remove(&pid);
                }
                write_ledger(&inner.tracked_state);
            }
        }
    }
}

impl ProcessActuator for WindowsActuator {
    fn set_throttled(&mut self, pid: u32, throttled: bool, original_priority: Option<u32>) -> bool {
        // When `original_priority` is `None` (multi-tab browser renderers), preserve the browser's
        // own process priority class (`IDLE_PRIORITY_CLASS` vs `NORMAL_PRIORITY_CLASS`) so Chrome's
        // native active-vs-background tab signal is never clobbered!
        let touch_prio = original_priority.filter(|&p| p != 0);
        let ok = apply_throttle_raw(pid, throttled, touch_prio);
        if ok {
            let mut inner = self.coordinator.lock_inner();
            if throttled {
                let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                    pid,
                    original_priority: touch_prio.unwrap_or(0),
                    ..Default::default()
                });
                if entry.original_priority == 0 {
                    entry.original_priority = touch_prio.unwrap_or(0);
                }
                entry.throttled = true;
            } else if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                entry.throttled = false;
                if FreezeCoordinator::entry_is_clean(entry) {
                    inner.tracked_state.remove(&pid);
                }
            }
            write_ledger(&inner.tracked_state);
        }
        ok
    }

    fn set_cpu_cap(&mut self, pid: u32, capped: bool) -> bool {
        let rate = background_cpu_rate_per_10k();
        if capped {
            // Ledger first: a cap that takes effect must already be on record, or a kill right
            // after it would leave the process capped with nobody knowing to lift it.
            {
                let mut inner = self.coordinator.lock_inner();
                let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                    pid,
                    original_priority: 0,
                    ..Default::default()
                });
                entry.cpu_capped = true;
                write_ledger(&inner.tracked_state);
            }

            let ok = match self.cpu_jobs.get_mut(&pid) {
                Some(Some(job)) => job.active || job.set_cap(true, rate),
                Some(None) => false,
                None => {
                    let job = CpuCapJob::assign_and_cap(pid, rate);
                    let ok = job.is_some();
                    self.cpu_jobs.insert(pid, job);
                    ok
                }
            };
            if !ok {
                self.note_cpu_uncapped(pid);
            }
            ok
        } else {
            let ok = match self.cpu_jobs.get_mut(&pid) {
                Some(Some(job)) => !job.active || job.set_cap(false, 10_000),
                _ => true,
            };
            if ok {
                self.note_cpu_uncapped(pid);
            }
            ok
        }
    }

    fn set_gpu_priority_low(&mut self, pid: u32, low: bool) -> bool {
        let ok = set_gpu_priority_low_raw(pid, low);
        let mut inner = self.coordinator.lock_inner();
        if low && ok {
            let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                pid,
                ..Default::default()
            });
            entry.gpu_low = true;
            write_ledger(&inner.tracked_state);
        } else if !low {
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                if entry.gpu_low {
                    entry.gpu_low = false;
                    if FreezeCoordinator::entry_is_clean(entry) {
                        inner.tracked_state.remove(&pid);
                    }
                    write_ledger(&inner.tracked_state);
                }
            }
        }
        ok
    }

    fn trim_working_set(&mut self, pid: u32) -> bool {
        trim_working_set_raw(pid)
    }

    fn evict_clean_image_pages(&mut self, pid: u32) -> bool {
        evict_clean_image_pages_raw(pid)
    }

    fn trigger_dotnet_gc(&mut self, pid: u32) -> bool {
        trigger_dotnet_gc_raw(pid)
    }

    fn trigger_dotnet_leak_repair(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool {
        self.dotnet_repair.trigger_repair(pid, exe_name, now_ms)
    }

    fn abort_dotnet_leak_repair(&mut self, pid: u32) {
        self.dotnet_repair.abort_if_running(pid);
    }

    fn set_working_set_cap(&mut self, pid: u32, max_bytes: Option<u64>) -> bool {
        match max_bytes {
            Some(max_b) => {
                let orig = *self
                    .saved_ws_limits
                    .entry(pid)
                    .or_insert_with(|| query_working_set_limits_raw(pid));
                let _ = orig;
                let max_sz = (max_b as usize).max(8 * 1024 * 1024);
                let min_sz = (4 * 1024 * 1024).min(max_sz / 2).max(1024 * 1024);
                let ok = set_working_set_cap_raw(pid, min_sz, max_sz);
                if ok {
                    let mut inner = self.coordinator.lock_inner();
                    let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                        pid,
                        original_priority: NORMAL_PRIORITY_CLASS,
                        ..Default::default()
                    });
                    entry.ws_capped = true;
                    write_ledger(&inner.tracked_state);
                }
                ok
            }
            None => {
                let (orig_min, orig_max) = self
                    .saved_ws_limits
                    .remove(&pid)
                    .unwrap_or((DEFAULT_RESTORE_WS_MIN, DEFAULT_RESTORE_WS_MAX));
                let ok = clear_working_set_cap_raw(pid, orig_min, orig_max);
                let mut inner = self.coordinator.lock_inner();
                if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                    entry.ws_capped = false;
                    if FreezeCoordinator::entry_is_clean(entry) {
                        inner.tracked_state.remove(&pid);
                    }
                    write_ledger(&inner.tracked_state);
                }
                ok
            }
        }
    }

    fn set_visual_threads_parked(&mut self, pid: u32, mode: VisualParkMode) -> usize {
        if mode == VisualParkMode::None {
            if let Some((_, tids)) = self.parked_threads.remove(&pid) {
                if !tids.is_empty() {
                    resume_thread_list_raw(&tids);
                }
                let mut inner = self.coordinator.lock_inner();
                if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                    if !entry.parked_tids.is_empty() {
                        entry.parked_tids.clear();
                        if FreezeCoordinator::entry_is_clean(entry) {
                            inner.tracked_state.remove(&pid);
                        }
                        write_ledger(&inner.tracked_state);
                    }
                }
            }
            return 0;
        }

        if let Some((existing_mode, existing_tids)) = self.parked_threads.get(&pid) {
            if *existing_mode == mode {
                return existing_tids.len();
            }
        }

        if let Some((_, prev_tids)) = self.parked_threads.remove(&pid) {
            if !prev_tids.is_empty() {
                resume_thread_list_raw(&prev_tids);
            }
        }

        let tids = park_visual_threads_raw(pid, mode);
        let count = tids.len();
        if count > 0 {
            let mut inner = self.coordinator.lock_inner();
            let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                pid,
                original_priority: NORMAL_PRIORITY_CLASS,
                ..Default::default()
            });
            entry.parked_tids = tids.clone();
            write_ledger(&inner.tracked_state);
        } else {
            let mut inner = self.coordinator.lock_inner();
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                if !entry.parked_tids.is_empty() {
                    entry.parked_tids.clear();
                    if FreezeCoordinator::entry_is_clean(entry) {
                        inner.tracked_state.remove(&pid);
                    }
                    write_ledger(&inner.tracked_state);
                }
            }
        }
        self.parked_threads.insert(pid, (mode, tids));
        count
    }

    fn set_suspended(&mut self, pid: u32, suspended: bool) -> bool {
        if !suspended {
            self.ipc_wake.unwatch(pid);
            return self.coordinator.thaw_pid_now(pid, false);
        }

        // One owner per page: live compression must fully restore and detach before freezing.
        if self.live_cryo.is_attached(pid) && !self.live_cryo_detach(pid) {
            return false;
        }
        self.empty_releaser.block(pid);

        self.ipc_wake.unwatch(pid);
        let _guard = self.coordinator.begin_pid_op(pid);
        if !suspend_pid_raw(pid) {
            return false;
        }
        {
            let mut inner = self.coordinator.lock_inner();
            let orig = inner
                .tracked_state
                .get(&pid)
                .map(|e| e.original_priority)
                .filter(|&p| p != 0)
                .unwrap_or_else(|| query_priority_raw(pid).unwrap_or(NORMAL_PRIORITY_CLASS));
            let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                pid,
                original_priority: orig,
                ..Default::default()
            });
            entry.suspended = true;
            // On record before it takes effect, so a FocusGate killed right after the freeze
            // still leaves someone who knows to thaw the job.
            entry.deep_frozen = true;
            write_ledger(&inner.tracked_state);
        }
        if !set_deep_frozen_raw(pid, true) {
            let mut inner = self.coordinator.lock_inner();
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                entry.deep_frozen = false;
            }
            write_ledger(&inner.tracked_state);
        }
        true
    }

    fn cryo_compress(&mut self, pid: u32, scope: CryoScope, effort: CryoEffort) -> u64 {
        self.empty_releaser.block(pid);
        let _guard = self.coordinator.begin_pid_op(pid);
        let (suspended, deep_frozen, already_compressed, budget_rem) = {
            let inner = self.coordinator.lock_inner();
            let (s, d) = inner
                .tracked_state
                .get(&pid)
                .map(|e| (e.suspended, e.deep_frozen))
                .unwrap_or((false, false));
            (
                s,
                d,
                inner.cryo_store.is_compressed(pid),
                inner
                    .cryo_store
                    .remaining_budget_with_external(self.coordinator.live_store_bytes()),
            )
        };
        if !suspended || already_compressed || budget_rem == 0 {
            return 0;
        }
        // Allocator pools and NT heaps are what every thread's start-up code touches, so they are
        // only taken from a process in which no thread can start: one whose job is frozen.
        let effective_scope = if deep_frozen {
            scope
        } else {
            CryoScope::GcCagesOnly
        };
        let Some(prepared) = crate::cryo::prepare_suspended_pid(
            pid,
            effective_scope,
            effort,
            budget_rem,
            &|| false,
        ) else {
            return 0;
        };
        let mut inner = self.coordinator.lock_inner();
        let live_ext = self.coordinator.live_store_bytes();
        let FreezeInner {
            cryo_store,
            tracked_state,
            ..
        } = &mut *inner;
        let bytes = cryo_store.commit_prepared_with_external(
            prepared,
            live_ext,
            &|| false,
            &mut |info| {
                if let Some(entry) = tracked_state.get_mut(&pid) {
                    entry.cryo = Some(info);
                }
                write_ledger(tracked_state);
            },
        );
        self.coordinator.sync_frozen_store_bytes(cryo_store);
        if !cryo_store.is_compressed(pid) {
            if let Some(entry) = tracked_state.get_mut(&pid) {
                if entry.cryo.take().is_some() {
                    write_ledger(tracked_state);
                }
            }
        }
        bytes
    }

    fn freeze_with_ipc_wake(
        &mut self,
        pid: u32,
        scope: CryoScope,
        effort: CryoEffort,
    ) -> Option<u64> {
        // One owner per page: live compression must fully restore and detach before freezing.
        if self.live_cryo.is_attached(pid) && !self.live_cryo_detach(pid) {
            return None;
        }
        self.empty_releaser.block(pid);
        self.ipc_wake.unwatch(pid);
        let guard = self.coordinator.begin_pid_op(pid);
        {
            let inner = self.coordinator.lock_inner();
            if inner.cryo_store.is_compressed(pid)
                || inner.tracked_state.get(&pid).is_some_and(|e| e.suspended)
            {
                return None;
            }
        }

        if !suspend_pid_raw(pid) {
            return None;
        }
        {
            let mut inner = self.coordinator.lock_inner();
            let entry = inner.tracked_state.entry(pid).or_insert(RecoveryEntry {
                pid,
                original_priority: 0,
                ..Default::default()
            });
            entry.suspended = true;
            entry.deep_frozen = true;
            write_ledger(&inner.tracked_state);
        }
        if !set_deep_frozen_raw(pid, true) {
            self.coordinator.rollback_in_progress_freeze(pid);
            return None;
        }

        let Some(dups) = capture_parked_iocp_handles(pid) else {
            self.coordinator.rollback_in_progress_freeze(pid);
            return None;
        };

        let budget_rem = self
            .coordinator
            .lock_inner()
            .cryo_store
            .remaining_budget_with_external(self.coordinator.live_store_bytes());
        let prepared = if budget_rem > 0 {
            crate::cryo::prepare_suspended_pid(
                pid,
                scope,
                effort,
                budget_rem,
                &|| dups.any_signaled(),
            )
        } else {
            None
        };
        if dups.any_signaled() {
            drop(prepared);
            self.coordinator.rollback_in_progress_freeze(pid);
            return None;
        }

        let mut decommitted = 0u64;
        if let Some(prepared) = prepared {
            let mut inner = self.coordinator.lock_inner();
            let live_ext = self.coordinator.live_store_bytes();
            let FreezeInner {
                cryo_store,
                tracked_state,
                ..
            } = &mut *inner;
            decommitted = cryo_store.commit_prepared_with_external(
                prepared,
                live_ext,
                &|| dups.any_signaled(),
                &mut |info| {
                    if let Some(entry) = tracked_state.get_mut(&pid) {
                        entry.cryo = Some(info);
                    }
                    write_ledger(tracked_state);
                },
            );
            self.coordinator.sync_frozen_store_bytes(cryo_store);
            if !cryo_store.is_compressed(pid) {
                if let Some(entry) = tracked_state.get_mut(&pid) {
                    if entry.cryo.take().is_some() {
                        write_ledger(tracked_state);
                    }
                }
            }
        }

        if dups.any_signaled() {
            self.coordinator.rollback_in_progress_freeze(pid);
            return None;
        }

        let _ = evict_clean_image_pages_raw(pid);
        if dups.any_signaled() {
            self.coordinator.rollback_in_progress_freeze(pid);
            return None;
        }

        self.coordinator.record_exit_handle(pid);

        // Release per-PID guard BEFORE handing off to `IpcWakeMonitor` so an immediate wake
        // packet can thaw `pid` without waiting on this thread.
        drop(guard);

        if !self.ipc_wake.watch(pid, dups) {
            let _ = self.coordinator.thaw_pid_now(pid, false);
            return None;
        }
        Some(decommitted)
    }

    fn drain_ipc_wakes(&mut self) -> Vec<(u32, u64)> {
        let mut inner = self.coordinator.lock_inner();
        std::mem::take(&mut inner.ipc_woken)
    }

    fn take_dead_exit_code(&mut self, pid: u32) -> Option<u32> {
        self.coordinator.take_dead_exit_code(pid)
    }

    fn cryo_stored_bytes(&self) -> u64 {
        self.coordinator.lock_inner().cryo_store.total_stored_bytes()
    }

    fn live_cryo_attach(&mut self, pid: u32) -> bool {
        // Never attach live compression to a process that is currently frozen/cryo-compressed.
        {
            let inner = self.coordinator.lock_inner();
            if inner.cryo_store.is_compressed(pid)
                || inner
                    .tracked_state
                    .get(&pid)
                    .is_some_and(|e| e.suspended || e.deep_frozen)
            {
                return false;
            }
        }
        let ok = self.live_cryo.attach(pid);
        if ok {
            self.note_live_cryo_ledger(pid, true);
        }
        ok
    }

    fn live_cryo_compress(&mut self, pid: u32) -> bool {
        self.live_cryo.compress_async(pid, true)
    }

    fn live_cryo_thaw(&mut self, pid: u32) -> bool {
        self.live_cryo.thaw_async(pid)
    }

    fn live_cryo_detach(&mut self, pid: u32) -> bool {
        let ok = self.live_cryo.detach(pid);
        if ok {
            self.note_live_cryo_ledger(pid, false);
        }
        ok
    }

    fn live_cryo_detach_all(&mut self) {
        self.live_cryo.detach_all();
        let mut inner = self.coordinator.lock_inner();
        let mut changed = false;
        let pids: Vec<u32> = inner.tracked_state.keys().copied().collect();
        for pid in pids {
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                if entry.live_cryo {
                    entry.live_cryo = false;
                    changed = true;
                    if FreezeCoordinator::entry_is_clean(entry) {
                        inner.tracked_state.remove(&pid);
                    }
                }
            }
        }
        if changed {
            write_ledger(&inner.tracked_state);
        }
    }

    fn live_cryo_stats(&self, pid: u32) -> LiveCryoPidStats {
        self.live_cryo.pid_stats(pid)
    }

    fn live_cryo_store_bytes(&self) -> u64 {
        self.live_cryo.store_bytes()
    }

    fn set_empty_release_targets(&mut self, pids: &[u32]) {
        self.empty_releaser.set_targets(pids);
    }

    fn empty_release_totals(&self) -> (u64, u64) {
        self.empty_releaser.totals()
    }

    fn live_cryo_maintain(&mut self) {
        self.live_cryo.maintain();
    }

    fn set_gfx_gate(&mut self, pid: u32, mode: GfxGateMode, request_vram_trim: bool, now_ms: u64) {
        if let Some(ch) = self.channels.get(&pid) {
            ch.set_mode(mode, request_vram_trim, now_ms);
        }
    }

    fn try_attach_gfx_hook(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool {
        self.try_attach_hook_internal(pid, exe_name, now_ms, HOOK_FLAG_DXGI | HOOK_FLAG_MEM_PRESSURE, true)
    }

    fn try_attach_browser_mem_hook(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool {
        self.try_attach_hook_internal(pid, exe_name, now_ms, HOOK_FLAG_MEM_PRESSURE, false)
    }

    fn set_browser_mem_pressure_mode(&mut self, pid: u32, mode: u32, pulse: bool, now_ms: u64) {
        if let Some(ch) = self.channels.get(&pid) {
            ch.set_mem_pressure(mode, pulse, now_ms);
        }
    }

    fn unload_gfx_hook(&mut self, pid: u32) {
        if let Some(ch) = self.channels.remove(&pid) {
            ch.signal_shutdown();
            drop(ch);
        }
        self.hook_outcomes.remove(&pid);
        let mut inner = self.coordinator.lock_inner();
        if let Some(entry) = inner.tracked_state.get_mut(&pid) {
            entry.hooked = false;
            if FreezeCoordinator::entry_is_clean(entry) {
                inner.tracked_state.remove(&pid);
            }
            write_ledger(&inner.tracked_state);
        }
    }

    fn unload_all_gfx_hooks(&mut self) {
        let pids: Vec<u32> = self.channels.keys().copied().collect();
        for pid in &pids {
            if let Some(ch) = self.channels.remove(pid) {
                ch.signal_shutdown();
                drop(ch);
            }
        }
        self.hook_outcomes.clear();
        let mut inner = self.coordinator.lock_inner();
        for pid in pids {
            if let Some(entry) = inner.tracked_state.get_mut(&pid) {
                entry.hooked = false;
                if FreezeCoordinator::entry_is_clean(entry) {
                    inner.tracked_state.remove(&pid);
                }
            }
        }
        write_ledger(&inner.tracked_state);
    }

    fn poll_gfx_telemetry(&self, pid: u32) -> Option<HookTelemetry> {
        let cpu_capped = self
            .cpu_jobs
            .get(&pid)
            .and_then(|o| o.as_ref())
            .is_some_and(|j| j.active);
        if let Some(c) = self.channels.get(&pid) {
            return Some(c.telemetry(cpu_capped));
        }
        let cig_blocked = self.hook_outcomes.get(&pid) == Some(&HookAttemptOutcome::CigBlocked);
        if cig_blocked || cpu_capped {
            Some(HookTelemetry {
                attached: false,
                cig_blocked,
                cpu_capped,
                presents_blocked: 0,
                vram_trims: 0,
                presents_passed: 0,
                mem_pressure_pulses: 0,
            })
        } else {
            None
        }
    }

    fn is_app_window_responsive(&self, root_pid: u32) -> Option<bool> {
        is_app_window_responsive_raw(root_pid)
    }

    fn update_heartbeats(&mut self, now_ms: u64) {
        for ch in self.channels.values() {
            ch.ctrl()
                .daemon_heartbeat_ms
                .store(now_ms, Ordering::Release);
        }
        self.dotnet_repair.update_heartbeats(now_ms);
    }

    fn cleanup_dead_pid(&mut self, pid: u32) {
        self.live_cryo.cleanup_dead_pid(pid);
        self.ipc_wake.unwatch(pid);
        self.channels.remove(&pid);
        self.hook_outcomes.remove(&pid);
        self.cpu_jobs.remove(&pid);
        self.saved_ws_limits.remove(&pid);
        self.parked_threads.remove(&pid);
        self.dotnet_repair.cleanup_dead_pid(pid);
        let mut inner = self.coordinator.lock_inner();
        inner.cryo_store.cleanup_dead_pid(pid);
        self.coordinator.sync_frozen_store_bytes(&inner.cryo_store);
        if let Some(raw) = inner.exit_handles.remove(&pid) {
            if raw != 0 {
                unsafe { CloseHandle(raw as HANDLE) };
            }
        }
        inner.ipc_woken.retain(|&(p, _)| p != pid);
        if inner.tracked_state.remove(&pid).is_some() {
            write_ledger(&inner.tracked_state);
        }
    }

    fn restore_all(&mut self) {
        // Restore and detach every live-compressed process first so no debugged process remains.
        self.live_cryo_detach_all();
        // Stop all watched handles and wait for any in-flight IPC wake callback BEFORE acquiring
        // `RecoveryLock` so no lock-order inversion is possible.
        self.ipc_wake.unwatch_all();

        let _lock = RecoveryLock::acquire();
        self.dotnet_repair.abort_all();
        self.unload_all_gfx_hooks();

        let cryo_imgs: Vec<(u32, crate::cryo::CryoProcessImage)> = {
            let mut inner = self.coordinator.lock_inner();
            let pids: Vec<u32> = inner.tracked_state.keys().copied().collect();
            let mut taken = Vec::new();
            for pid in pids {
                if let Some(img) = inner.cryo_store.take_for_restore(pid) {
                    taken.push((pid, img));
                }
            }
            taken
        };
        for (pid, img) in cryo_imgs {
            let _ = crate::cryo::restore_taken_image(pid, img);
        }
        {
            let mut inner = self.coordinator.lock_inner();
            inner.cryo_store.restore_all();
            self.coordinator.sync_frozen_store_bytes(&inner.cryo_store);
        }

        for job in self.cpu_jobs.values_mut().flatten() {
            let _ = job.set_cap(false, 10_000);
        }
        self.cpu_jobs.clear();
        let ws_pids: Vec<(u32, (usize, usize))> = self.saved_ws_limits.drain().collect();
        for (pid, (orig_min, orig_max)) in ws_pids {
            let _ = clear_working_set_cap_raw(pid, orig_min, orig_max);
        }
        let parked_all: Vec<Vec<u32>> = self
            .parked_threads
            .drain()
            .map(|(_, (_, tids))| tids)
            .collect();
        for tids in parked_all {
            if !tids.is_empty() {
                resume_thread_list_raw(&tids);
            }
        }
        let entries: Vec<RecoveryEntry> = self
            .coordinator
            .lock_inner()
            .tracked_state
            .values()
            .cloned()
            .collect();
        for entry in entries {
            if entry.ws_capped {
                let _ = clear_working_set_cap_raw(
                    entry.pid,
                    DEFAULT_RESTORE_WS_MIN,
                    DEFAULT_RESTORE_WS_MAX,
                );
            }
            if !entry.parked_tids.is_empty() {
                resume_thread_list_raw(&entry.parked_tids);
            }
            if entry.deep_frozen {
                let _ = set_deep_frozen_raw(entry.pid, false);
            }
            if entry.suspended {
                let _ = resume_pid_raw(entry.pid);
            }
            if entry.throttled {
                let prio = (entry.original_priority != 0).then_some(entry.original_priority);
                let _ = apply_throttle_raw(entry.pid, false, prio);
            }
            if entry.gpu_low {
                let _ = set_gpu_priority_low_raw(entry.pid, false);
            }
        }
        let mut inner = self.coordinator.lock_inner();
        for (_, raw) in inner.exit_handles.drain() {
            if raw != 0 {
                unsafe { CloseHandle(raw as HANDLE) };
            }
        }
        inner.ipc_woken.clear();
        inner.tracked_state.clear();
        write_ledger(&inner.tracked_state);
    }
}

impl Drop for WindowsActuator {
    fn drop(&mut self) {
        self.ipc_wake.shutdown();
        self.restore_all();
    }
}

#[link(name = "gdi32")]
extern "system" {
    fn D3DKMTSetProcessSchedulingPriorityClass(process: HANDLE, class: i32) -> i32;
    fn D3DKMTGetProcessSchedulingPriorityClass(process: HANDLE, class: *mut i32) -> i32;
}

/// `D3DKMT_SCHEDULINGPRIORITYCLASS_NORMAL`: what every process starts with.
const GPU_PRIORITY_NORMAL: i32 = 2;
/// `D3DKMT_SCHEDULINGPRIORITYCLASS_IDLE`: the class background apps are held at while a game
/// has the focus. Measured with three equally hungry hidden loads on an RTX 4080 with
/// hardware GPU scheduling on: two of them at idle left the third 57% of the card instead of
/// a third. Below-normal on the two, or high on the third, changed nothing.
const GPU_PRIORITY_BACKGROUND: i32 = 0;

/// Moves a process between normal and background GPU scheduling priority. Only ever changes a
/// process that is at normal (to lower it) or at the class we set (to put it back): an app
/// that chose another class for itself, a capture tool at high for instance, keeps it.
/// Needs nothing beyond `PROCESS_SET_INFORMATION`, the same right CPU priority needs.
fn set_gpu_priority_low_raw(pid: u32, low: bool) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut current = -1i32;
        let (from, to) = if low {
            (GPU_PRIORITY_NORMAL, GPU_PRIORITY_BACKGROUND)
        } else {
            (GPU_PRIORITY_BACKGROUND, GPU_PRIORITY_NORMAL)
        };
        let ok = D3DKMTGetProcessSchedulingPriorityClass(h, &mut current) == 0
            && (current == to
                || (current == from && D3DKMTSetProcessSchedulingPriorityClass(h, to) == 0));
        CloseHandle(h);
        ok
    }
}

fn query_priority_raw(pid: u32) -> Option<u32> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let p = GetPriorityClass(h);
        CloseHandle(h);
        if p == 0 {
            None
        } else {
            Some(p)
        }
    }
}

fn apply_throttle_raw(pid: u32, enable: bool, restore_priority: Option<u32>) -> bool {
    unsafe {
        let h = OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if h.is_null() {
            return false;
        }

        // 1. EcoQoS (Efficiency Mode) + Ignore Timer Resolution.
        let power = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: if enable {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                    | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
            } else {
                0
            },
        };
        let power_ok = SetProcessInformation(
            h,
            PROCESS_POWER_THROTTLING_CLASS,
            &power as *const _ as *const c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        ) != 0;

        // 2. CPU Priority Class (skipped when `restore_priority` is None to preserve browser tab priority).
        let prio_ok = if let Some(restore_prio) = restore_priority {
            let target_prio = if enable {
                IDLE_PRIORITY_CLASS
            } else {
                restore_prio
            };
            SetPriorityClass(h, target_prio) != 0
        } else {
            true
        };

        // 3. Memory Priority (makes OS prefer trimming/compressing this process's pages first).
        let mem_prio = MEMORY_PRIORITY_INFORMATION {
            MemoryPriority: if enable {
                MEMORY_PRIORITY_VERY_LOW
            } else {
                MEMORY_PRIORITY_NORMAL
            },
        };
        let mem_ok = SetProcessInformation(
            h,
            PROCESS_MEMORY_PRIORITY_CLASS,
            &mem_prio as *const _ as *const c_void,
            std::mem::size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
        ) != 0;

        // 4. I/O Priority.
        if let Some(nt_set) = nt_set_info_fn() {
            let io_prio: u32 = if enable {
                IO_PRIORITY_VERY_LOW
            } else {
                IO_PRIORITY_NORMAL
            };
            let _ = nt_set(
                h,
                NT_PROCESS_IO_PRIORITY,
                &io_prio as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
            );
        }

        CloseHandle(h);
        if restore_priority.is_some() {
            prio_ok
        } else {
            power_ok || mem_ok
        }
    }
}

fn trim_working_set_raw(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = K32EmptyWorkingSet(h) != 0;
        CloseHandle(h);
        ok
    }
}

const DOTNET_IPC_MAGIC: &[u8; 14] = b"DOTNET_IPC_V1\0";
const DOTNET_IPC_HEADER_LEN: usize = 20;
const DOTNET_CMD_SET_EVENTPIPE: u8 = 2;
const DOTNET_CMD_STOP_TRACING: u8 = 1;
const DOTNET_CMD_COLLECT_TRACING: u8 = 2;
const DOTNET_CMD_SET_SERVER: u8 = 0xFF;
const DOTNET_CMD_SERVER_OK: u8 = 0;
const DOTNET_GC_HEAP_COLLECT_KEYWORD: u64 = 0x0080_0000;
const DOTNET_PROVIDER_RUNTIME: &str = "Microsoft-Windows-DotNETRuntime";

#[link(name = "kernel32")]
extern "system" {
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
}

/// Builds a `DOTNET_IPC_V1` EventPipe `CollectTracing` packet requesting
/// `Microsoft-Windows-DotNETRuntime` with `GCHeapCollectKeyword` (`0x800000`), which instructs
/// CoreCLR (`.NET 5+`) to run a full blocking, compacting Gen2+LOH GC with zero DLL injection.
pub fn build_dotnet_gc_collect_packet() -> Vec<u8> {
    let mut payload = Vec::with_capacity(128);
    payload.extend_from_slice(&1u32.to_le_bytes()); // circularBufferMB
    payload.extend_from_slice(&1u32.to_le_bytes()); // format = NetTrace
    payload.extend_from_slice(&1u32.to_le_bytes()); // provider count = 1
    payload.extend_from_slice(&DOTNET_GC_HEAP_COLLECT_KEYWORD.to_le_bytes());
    payload.extend_from_slice(&4u32.to_le_bytes()); // logLevel = Informational
    let name_utf16: Vec<u16> = DOTNET_PROVIDER_RUNTIME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    payload.extend_from_slice(&(name_utf16.len() as u32).to_le_bytes());
    for unit in name_utf16 {
        payload.extend_from_slice(&unit.to_le_bytes());
    }
    payload.extend_from_slice(&0u32.to_le_bytes()); // empty filter_data

    let total_size = (DOTNET_IPC_HEADER_LEN + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_size as usize);
    pkt.extend_from_slice(DOTNET_IPC_MAGIC);
    pkt.extend_from_slice(&total_size.to_le_bytes());
    pkt.push(DOTNET_CMD_SET_EVENTPIPE);
    pkt.push(DOTNET_CMD_COLLECT_TRACING);
    pkt.extend_from_slice(&0u16.to_le_bytes());
    pkt.extend_from_slice(&payload);
    pkt
}

/// Builds a `DOTNET_IPC_V1` EventPipe `StopTracing` packet for `session_id`.
pub fn build_dotnet_stop_tracing_packet(session_id: u64) -> Vec<u8> {
    let total_size = (DOTNET_IPC_HEADER_LEN + 8) as u16;
    let mut pkt = Vec::with_capacity(total_size as usize);
    pkt.extend_from_slice(DOTNET_IPC_MAGIC);
    pkt.extend_from_slice(&total_size.to_le_bytes());
    pkt.push(DOTNET_CMD_SET_EVENTPIPE);
    pkt.push(DOTNET_CMD_STOP_TRACING);
    pkt.extend_from_slice(&0u16.to_le_bytes());
    pkt.extend_from_slice(&session_id.to_le_bytes());
    pkt
}

/// Parses a `DOTNET_IPC_V1` `CollectTracing` reply and returns the allocated EventPipe session ID.
pub fn parse_dotnet_ipc_session_id(reply: &[u8]) -> Option<u64> {
    if reply.len() < DOTNET_IPC_HEADER_LEN + 8 {
        return None;
    }
    if &reply[..14] != DOTNET_IPC_MAGIC {
        return None;
    }
    let size = u16::from_le_bytes([reply[14], reply[15]]) as usize;
    let cmd_set = reply[16];
    let cmd_id = reply[17];
    if size < DOTNET_IPC_HEADER_LEN + 8
        || cmd_set != DOTNET_CMD_SET_SERVER
        || cmd_id != DOTNET_CMD_SERVER_OK
    {
        return None;
    }
    Some(u64::from_le_bytes([
        reply[20], reply[21], reply[22], reply[23], reply[24], reply[25], reply[26], reply[27],
    ]))
}

fn dotnet_gc_inflight() -> &'static std::sync::Mutex<std::collections::HashSet<u32>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<u32>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

fn trigger_dotnet_gc_raw(pid: u32) -> bool {
    use std::io::{Read, Write};

    let pipe_path = format!(r"\\.\pipe\dotnet-diagnostic-{pid}");
    let pipe_wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
    if unsafe { WaitNamedPipeW(pipe_wide.as_ptr(), 0) } == 0 {
        return false;
    }

    {
        let Ok(mut set) = dotnet_gc_inflight().lock() else {
            return false;
        };
        if !set.insert(pid) {
            return false;
        }
    }

    let spawn_ok = std::thread::Builder::new()
        .name(format!("fg-dotnet-gc-{pid}"))
        .spawn(move || {
            struct Guard(u32);
            impl Drop for Guard {
                fn drop(&mut self) {
                    if let Ok(mut set) = dotnet_gc_inflight().lock() {
                        set.remove(&self.0);
                    }
                }
            }
            let _guard = Guard(pid);

            let Ok(mut stream) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe_path)
            else {
                return;
            };
            let req = build_dotnet_gc_collect_packet();
            if stream.write_all(&req).is_err() {
                return;
            }
            let mut hdr = [0u8; DOTNET_IPC_HEADER_LEN];
            if stream.read_exact(&mut hdr).is_err() {
                return;
            }
            let size = u16::from_le_bytes([hdr[14], hdr[15]]) as usize;
            if size < DOTNET_IPC_HEADER_LEN || size > 4096 {
                return;
            }
            let body_len = size - DOTNET_IPC_HEADER_LEN;
            let mut reply = Vec::with_capacity(size);
            reply.extend_from_slice(&hdr);
            reply.resize(size, 0);
            if body_len > 0 && stream.read_exact(&mut reply[DOTNET_IPC_HEADER_LEN..]).is_err() {
                return;
            }
            let Some(session_id) = parse_dotnet_ipc_session_id(&reply) else {
                return;
            };

            let stop_path = pipe_path.clone();
            let stopper = std::thread::spawn(move || {
                if let Ok(mut stop_pipe) = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&stop_path)
                {
                    let stop_req = build_dotnet_stop_tracing_packet(session_id);
                    if stop_pipe.write_all(&stop_req).is_ok() {
                        let mut shdr = [0u8; DOTNET_IPC_HEADER_LEN];
                        if stop_pipe.read_exact(&mut shdr).is_ok() {
                            let ssz = u16::from_le_bytes([shdr[14], shdr[15]]) as usize;
                            if ssz > DOTNET_IPC_HEADER_LEN && ssz <= 4096 {
                                let mut sbody = vec![0u8; ssz - DOTNET_IPC_HEADER_LEN];
                                let _ = stop_pipe.read_exact(&mut sbody);
                            }
                        }
                    }
                }
            });

            // Drain EventPipe NetTrace stream until CoreCLR closes the pipe on StopTracing.
            let mut sink = [0u8; 16384];
            let mut drained = 0usize;
            const MAX_DRAIN_BYTES: usize = 4 * 1024 * 1024;
            while drained < MAX_DRAIN_BYTES {
                match stream.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained = drained.saturating_add(n),
                }
            }
            drop(stream);
            let _ = stopper.join();
        })
        .is_ok();

    if !spawn_ok {
        if let Ok(mut set) = dotnet_gc_inflight().lock() {
            set.remove(&pid);
        }
    }
    spawn_ok
}

/// Fast 64-bit word check returning `true` iff every byte in a 4 KB page slice is zero.
pub fn is_page_all_zero(page: &[u8]) -> bool {
    let mut chunks = page.chunks_exact(8);
    for c in &mut chunks {
        if u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) != 0 {
            return false;
        }
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

unsafe fn unlock_resident_run(
    nt_unlock: NtUnlockVirtualMemoryFn,
    h: HANDLE,
    start: usize,
    len: usize,
) {
    if len > 0 {
        let mut base = start as *mut c_void;
        let mut sz = len;
        let _ = nt_unlock(h, &mut base, &mut sz, 1);
    }
}

/// 4-tier zero-pagefile memory reclaimer across ANY process (including `CIG = 0x5` Chrome
/// extensions, renderers, and GPU processes — no DLL injection required, 0 bytes to `pagefile.sys`):
/// 1. Clean read-only `MEM_IMAGE` & `MEM_MAPPED` (`PAGE_READONLY` / `PAGE_EXECUTE_READ`).
/// 2. Unmodified `Shared == 1` copy-on-write `MEM_IMAGE` pages (`QueryWorkingSetEx`).
/// 3. Named file-backed `MEM_MAPPED` regions (`K32GetMappedFileNameW` — skips anonymous sections).
/// 4. Verified 100%-zero `MEM_PRIVATE` pages (reclaimed straight into Windows `AvailPhys` with
///    0 pagefile writes and 0 data loss even on running processes).
fn evict_clean_image_pages_raw(pid: u32) -> bool {
    const MAP_PROCESS: u32 = 1;
    const PAGE_SZ: usize = 4096;
    const WS_BATCH_PAGES: usize = 1024;
    const READ_CHUNK_PAGES: usize = 64;
    const MAX_PRIV_SCAN_BYTES: usize = 1024 * 1024 * 1024;

    let Some(nt_unlock) = nt_unlock_virtual_memory_fn() else {
        return false;
    };
    unsafe {
        let h = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ,
            0,
            pid,
        );
        let can_read = !h.is_null();
        let h = if can_read {
            h
        } else {
            OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION, 0, pid)
        };
        if h.is_null() {
            return false;
        }

        let mut addr: usize = 0;
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let mbi_len = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let mut evicted_runs = 0usize;
        let mut ws_buf: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = Vec::new();
        let mut read_buf: Vec<u8> = Vec::new();
        let mut name_buf = [0u16; 260];
        let mut priv_scanned_bytes = 0usize;

        while VirtualQueryEx(h, addr as *const c_void, &mut mbi, mbi_len) == mbi_len {
            let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if region_end <= addr {
                break;
            }
            if mbi.State == MEM_COMMIT && mbi.RegionSize >= PAGE_SZ {
                let base_prot = mbi.Protect & 0xFF;
                let is_clean_ro = base_prot == PAGE_READONLY || base_prot == PAGE_EXECUTE_READ;

                // Tier 1: clean read-only file-backed DLL/EXE/PAK/snapshot pages.
                if is_clean_ro && (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED) {
                    let mut base = mbi.BaseAddress;
                    let mut sz = mbi.RegionSize;
                    let _ = nt_unlock(h, &mut base, &mut sz, MAP_PROCESS);
                    evicted_runs += 1;
                } else if mbi.Type == MEM_IMAGE
                    && matches!(
                        base_prot,
                        PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY | PAGE_READWRITE
                    )
                {
                    // Tier 2: unmodified Shared==1 copy-on-write MEM_IMAGE pages.
                    let total_pages = mbi.RegionSize / PAGE_SZ;
                    let base_addr = mbi.BaseAddress as usize;
                    let mut off = 0usize;
                    while off < total_pages {
                        let n = (total_pages - off).min(WS_BATCH_PAGES);
                        ws_buf.clear();
                        ws_buf.reserve(n);
                        for k in 0..n {
                            let mut entry: PSAPI_WORKING_SET_EX_INFORMATION = std::mem::zeroed();
                            entry.VirtualAddress = (base_addr + (off + k) * PAGE_SZ) as *mut c_void;
                            ws_buf.push(entry);
                        }
                        let cb = (n * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
                        if K32QueryWorkingSetEx(h, ws_buf.as_mut_ptr() as *mut c_void, cb) != 0 {
                            let mut run_start = 0usize;
                            let mut run_len = 0usize;
                            for entry in &ws_buf {
                                let flags = entry.VirtualAttributes.Flags;
                                let valid_shared = (flags & 1) != 0 && ((flags >> 15) & 1) != 0;
                                if valid_shared {
                                    if run_len == 0 {
                                        run_start = entry.VirtualAddress as usize;
                                    }
                                    run_len += PAGE_SZ;
                                } else if run_len > 0 {
                                    unlock_resident_run(nt_unlock, h, run_start, run_len);
                                    evicted_runs += 1;
                                    run_len = 0;
                                }
                            }
                            if run_len > 0 {
                                unlock_resident_run(nt_unlock, h, run_start, run_len);
                                evicted_runs += 1;
                            }
                        }
                        off += n;
                    }
                } else if mbi.Type == MEM_MAPPED && base_prot == PAGE_READWRITE {
                    // Tier 3: named file-backed writable mappings (SQLite/LevelDB/Cache — never anonymous pagefile sections).
                    if K32GetMappedFileNameW(
                        h,
                        mbi.BaseAddress,
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    ) > 0
                    {
                        let mut base = mbi.BaseAddress;
                        let mut sz = mbi.RegionSize;
                        let _ = nt_unlock(h, &mut base, &mut sz, MAP_PROCESS);
                        evicted_runs += 1;
                    }
                } else if can_read
                    && mbi.Type == MEM_PRIVATE
                    && base_prot == PAGE_READWRITE
                    && priv_scanned_bytes < MAX_PRIV_SCAN_BYTES
                {
                    // Tier 4: verified 100%-zero resident MEM_PRIVATE pages (0 pagefile, +100% AvailPhys).
                    let total_pages = mbi.RegionSize / PAGE_SZ;
                    let base_addr = mbi.BaseAddress as usize;
                    let mut off = 0usize;
                    while off < total_pages && priv_scanned_bytes < MAX_PRIV_SCAN_BYTES {
                        let n = (total_pages - off).min(WS_BATCH_PAGES);
                        ws_buf.clear();
                        ws_buf.reserve(n);
                        for k in 0..n {
                            let mut entry: PSAPI_WORKING_SET_EX_INFORMATION = std::mem::zeroed();
                            entry.VirtualAddress = (base_addr + (off + k) * PAGE_SZ) as *mut c_void;
                            ws_buf.push(entry);
                        }
                        let cb = (n * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
                        if K32QueryWorkingSetEx(h, ws_buf.as_mut_ptr() as *mut c_void, cb) != 0 {
                            let mut k = 0usize;
                            while k < n && priv_scanned_bytes < MAX_PRIV_SCAN_BYTES {
                                if (ws_buf[k].VirtualAttributes.Flags & 1) == 0 {
                                    k += 1;
                                    continue;
                                }
                                // Batch up to 64 contiguous resident pages (256 KB) into one ReadProcessMemory call.
                                let run_start_idx = k;
                                while k < n
                                    && (k - run_start_idx) < READ_CHUNK_PAGES
                                    && (ws_buf[k].VirtualAttributes.Flags & 1) != 0
                                {
                                    k += 1;
                                }
                                let run_pages = k - run_start_idx;
                                let read_bytes = run_pages * PAGE_SZ;
                                if read_buf.len() < read_bytes {
                                    read_buf.resize(read_bytes, 0);
                                }
                                let start_va = ws_buf[run_start_idx].VirtualAddress as usize;
                                let mut got = 0usize;
                                if ReadProcessMemory(
                                    h,
                                    start_va as *const c_void,
                                    read_buf.as_mut_ptr() as *mut c_void,
                                    read_bytes,
                                    &mut got,
                                ) != 0
                                    && got >= PAGE_SZ
                                {
                                    priv_scanned_bytes = priv_scanned_bytes.saturating_add(got);
                                    let got_pages = got / PAGE_SZ;
                                    let mut z_start = 0usize;
                                    let mut z_len = 0usize;
                                    for p in 0..got_pages {
                                        let page = &read_buf[p * PAGE_SZ..(p + 1) * PAGE_SZ];
                                        if is_page_all_zero(page) {
                                            if z_len == 0 {
                                                z_start = start_va + p * PAGE_SZ;
                                            }
                                            z_len += PAGE_SZ;
                                        } else if z_len > 0 {
                                            unlock_resident_run(nt_unlock, h, z_start, z_len);
                                            evicted_runs += 1;
                                            z_len = 0;
                                        }
                                    }
                                    if z_len > 0 {
                                        unlock_resident_run(nt_unlock, h, z_start, z_len);
                                        evicted_runs += 1;
                                    }
                                }
                            }
                        }
                        off += n;
                    }
                }
            }
            addr = region_end;
        }
        CloseHandle(h);
        evicted_runs > 0
    }
}

fn suspend_pid_raw(pid: u32) -> bool {
    let Some(nt_suspend) = nt_suspend_fn() else {
        return false;
    };
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h.is_null() {
            return false;
        }
        let status = nt_suspend(h);
        CloseHandle(h);
        status == 0
    }
}

fn resume_pid_raw(pid: u32) -> bool {
    let Some(nt_resume) = nt_resume_fn() else {
        return false;
    };
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h.is_null() {
            return false;
        }
        let status = nt_resume(h);
        CloseHandle(h);
        status == 0
    }
}

pub fn is_parkable_visual_thread_name(name: &str, mode: VisualParkMode) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || mode == VisualParkMode::None {
        return false;
    }
    let safe_visual = matches!(
        trimmed,
        "ThreadPoolPresentationWorker"
            | "VideoFrameCompositor"
            | "WindowPreviews"
            | "VideoDevicePoll"
            | "OverlayThreadedEventLoop"
            | "DwmRenderTimerLoop"
            | "PerfettoTrace"
            | "MemoryInfra"
            | "LoaderLockSampler"
            | "CanvasRenderer"
    );
    if safe_visual {
        return true;
    }
    if matches!(mode, VisualParkMode::SafeVisualIdle | VisualParkMode::HeartbeatPulse)
        && trimmed.starts_with("CompositorTileWorker")
    {
        return true;
    }
    mode == VisualParkMode::HeartbeatPulse
        && matches!(
            trimmed,
            "Compositor" | "VizCompositorThread" | "Media" | "Font thread"
        )
}

fn query_working_set_limits_raw(pid: u32) -> (usize, usize) {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        if h.is_null() {
            return (DEFAULT_RESTORE_WS_MIN, DEFAULT_RESTORE_WS_MAX);
        }
        let mut min_sz: usize = 0;
        let mut max_sz: usize = 0;
        let mut flags: u32 = 0;
        let ok = GetProcessWorkingSetSizeEx(h, &mut min_sz, &mut max_sz, &mut flags) != 0;
        CloseHandle(h);
        if ok && min_sz > 0 && max_sz >= min_sz {
            (min_sz, max_sz)
        } else {
            (DEFAULT_RESTORE_WS_MIN, DEFAULT_RESTORE_WS_MAX)
        }
    }
}

fn set_working_set_cap_raw(pid: u32, min_bytes: usize, max_bytes: usize) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = SetProcessWorkingSetSizeEx(
            h,
            min_bytes,
            max_bytes,
            QUOTA_LIMITS_HARDWS_MAX_ENABLE | QUOTA_LIMITS_HARDWS_MIN_DISABLE,
        ) != 0;
        CloseHandle(h);
        ok
    }
}

fn clear_working_set_cap_raw(pid: u32, orig_min: usize, orig_max: usize) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = SetProcessWorkingSetSizeEx(
            h,
            orig_min.max(DEFAULT_RESTORE_WS_MIN),
            orig_max.max(DEFAULT_RESTORE_WS_MAX),
            QUOTA_LIMITS_HARDWS_MAX_DISABLE | QUOTA_LIMITS_HARDWS_MIN_DISABLE,
        ) != 0;
        CloseHandle(h);
        ok
    }
}

fn park_visual_threads_raw(pid: u32, mode: VisualParkMode) -> Vec<u32> {
    let mut parked = Vec::new();
    if mode == VisualParkMode::None {
        return parked;
    }
    unsafe {
        let Some(tids) = crate::process::thread_ids_of(pid) else {
            return parked;
        };
        for tid in tids {
            let ht = OpenThread(
                THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME,
                0,
                tid,
            );
            if !ht.is_null() {
                let mut desc_ptr: *mut u16 = std::ptr::null_mut();
                let hr = GetThreadDescription(ht, &mut desc_ptr);
                if hr >= 0 && !desc_ptr.is_null() {
                    let mut len = 0usize;
                    while *desc_ptr.add(len) != 0 && len < 256 {
                        len += 1;
                    }
                    let name = String::from_utf16_lossy(std::slice::from_raw_parts(
                        desc_ptr, len,
                    ));
                    LocalFree(desc_ptr as *mut c_void);
                    if is_parkable_visual_thread_name(&name, mode)
                        && SuspendThread(ht) != u32::MAX
                    {
                        parked.push(tid);
                    }
                }
                CloseHandle(ht);
            }
        }
    }
    parked
}

fn resume_thread_list_raw(tids: &[u32]) {
    unsafe {
        for &tid in tids {
            let ht = OpenThread(THREAD_SUSPEND_RESUME, 0, tid);
            if !ht.is_null() {
                let _ = ResumeThread(ht);
                CloseHandle(ht);
            }
        }
    }
}

struct FindAppWindowCtx {
    target_pid: u32,
    visible_hwnd: HWND,
    hidden_hwnd: HWND,
}

unsafe extern "system" fn find_app_window_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut FindAppWindowCtx);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != ctx.target_pid {
        return 1;
    }
    let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
    if (ex_style & WS_EX_TOOLWINDOW) != 0 {
        return 1;
    }
    if IsWindowVisible(hwnd) != 0 {
        ctx.visible_hwnd = hwnd;
        return 0;
    }
    if ctx.hidden_hwnd.is_null() {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_CAPTION) != 0 {
            ctx.hidden_hwnd = hwnd;
        }
    }
    1
}

/// Probes a root process's primary application window (visible, minimized, or hidden in the tray)
/// with a bounded `WM_NULL` ping to detect main-thread hangs without stealing focus.
pub fn is_app_window_responsive_raw(root_pid: u32) -> Option<bool> {
    const PROBE_TIMEOUT_MS: u32 = 350;
    unsafe {
        let mut ctx = FindAppWindowCtx {
            target_pid: root_pid,
            visible_hwnd: std::ptr::null_mut(),
            hidden_hwnd: std::ptr::null_mut(),
        };
        EnumWindows(
            Some(find_app_window_cb),
            &mut ctx as *mut FindAppWindowCtx as LPARAM,
        );
        let hwnd = if !ctx.visible_hwnd.is_null() {
            ctx.visible_hwnd
        } else {
            ctx.hidden_hwnd
        };
        if hwnd.is_null() {
            return None;
        }
        if IsHungAppWindow(hwnd) != 0 {
            return Some(false);
        }
        let mut res: usize = 0;
        let ok = SendMessageTimeoutW(
            hwnd,
            WM_NULL,
            0,
            0,
            SMTO_ABORTIFHUNG | SMTO_NORMAL,
            PROBE_TIMEOUT_MS,
            &mut res,
        );
        Some(ok != 0)
    }
}

#[cfg(test)]
mod gpu_priority_tests {
    use super::*;

    unsafe fn gpu_class_of(pid: u32) -> Option<i32> {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut class = -1i32;
        let ok = D3DKMTGetProcessSchedulingPriorityClass(h, &mut class) == 0;
        CloseHandle(h);
        ok.then_some(class)
    }

    unsafe fn force_gpu_class(pid: u32, class: i32) {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        assert!(!h.is_null());
        assert_eq!(D3DKMTSetProcessSchedulingPriorityClass(h, class), 0);
        CloseHandle(h);
    }

    /// Runs on this test process only: lowered, read back, restored, and a class somebody else
    /// chose is never overwritten in either direction.
    #[test]
    fn gpu_priority_goes_down_and_back_and_a_foreign_class_is_left_alone() {
        let me = std::process::id();
        unsafe {
            assert_eq!(gpu_class_of(me), Some(GPU_PRIORITY_NORMAL), "processes start at normal");

            assert!(set_gpu_priority_low_raw(me, true));
            assert_eq!(gpu_class_of(me), Some(GPU_PRIORITY_BACKGROUND));
            assert!(set_gpu_priority_low_raw(me, true), "asking twice is fine");
            assert!(set_gpu_priority_low_raw(me, false));
            assert_eq!(gpu_class_of(me), Some(GPU_PRIORITY_NORMAL));
            assert!(set_gpu_priority_low_raw(me, false), "restoring twice is fine");

            // An app that put itself at high (a capture tool, say) is not ours to change.
            const HIGH: i32 = 4;
            force_gpu_class(me, HIGH);
            assert!(!set_gpu_priority_low_raw(me, true));
            assert_eq!(gpu_class_of(me), Some(HIGH));
            assert!(!set_gpu_priority_low_raw(me, false));
            assert_eq!(gpu_class_of(me), Some(HIGH));
            force_gpu_class(me, GPU_PRIORITY_NORMAL);
        }
        assert!(!set_gpu_priority_low_raw(0x7FFF_FFF1, true), "a process that is gone");
    }
}
