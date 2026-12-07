use anyhow::{Context, Result};
use focusgate_shared::{
    control_mapping_name, wake_event_name, GfxGateMode, SharedProcessControl, SHARED_MEM_MAGIC,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, GetProcessWorkingSetSizeEx, MapViewOfFile, OpenFileMappingW,
    SetProcessWorkingSetSizeEx, UnmapViewOfFile, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS,
    PAGE_READWRITE,
};
use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetPriorityClass, GetThreadDescription, OpenEventW, OpenProcess, OpenThread,
    ResetEvent, ResumeThread, SetEvent, SetPriorityClass, SetProcessInformation, SuspendThread,
    IDLE_PRIORITY_CLASS, MEMORY_PRIORITY_INFORMATION, MEMORY_PRIORITY_NORMAL,
    MEMORY_PRIORITY_VERY_LOW, NORMAL_PRIORITY_CLASS, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
    THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
};

const QUOTA_LIMITS_HARDWS_MIN_DISABLE: u32 = 0x0000_0002;
const QUOTA_LIMITS_HARDWS_MAX_ENABLE: u32 = 0x0000_0004;
const QUOTA_LIMITS_HARDWS_MAX_DISABLE: u32 = 0x0000_0008;
const DEFAULT_RESTORE_WS_MIN: usize = 200 * 1024;
const DEFAULT_RESTORE_WS_MAX: usize = 1380 * 1024;

const EVENT_MODIFY_STATE: u32 = 0x0002;

const PROCESS_MEMORY_PRIORITY_CLASS: i32 = 0;
const PROCESS_POWER_THROTTLING_CLASS: i32 = 4;
const NT_PROCESS_IO_PRIORITY: u32 = 33;
const IO_PRIORITY_VERY_LOW: u32 = 0;
const IO_PRIORITY_NORMAL: u32 = 2;

type NtSuspendResumeFn = unsafe extern "system" fn(process_handle: HANDLE) -> i32;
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

fn nt_suspend_fn() -> Option<NtSuspendResumeFn> {
    static FN: std::sync::OnceLock<Option<NtSuspendResumeFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| ntdll_proc(b"NtSuspendProcess\0"))
}

fn nt_resume_fn() -> Option<NtSuspendResumeFn> {
    static FN: std::sync::OnceLock<Option<NtSuspendResumeFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| ntdll_proc(b"NtResumeProcess\0"))
}

fn nt_set_info_fn() -> Option<NtSetInformationProcessFn> {
    static FN: std::sync::OnceLock<Option<NtSetInformationProcessFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| ntdll_proc(b"NtSetInformationProcess\0"))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HookTelemetry {
    pub attached: bool,
    pub cig_blocked: bool,
    pub cpu_capped: bool,
    pub presents_blocked: u64,
    pub vram_trims: u64,
    pub presents_passed: u64,
}

/// Abstraction over OS process actions so the containment state machine can be
/// exhaustively unit-tested without production `#[cfg(test)]` branches.
pub trait ProcessActuator {
    fn set_throttled(&mut self, pid: u32, throttled: bool, original_priority: Option<u32>) -> bool;
    fn set_cpu_cap(&mut self, pid: u32, capped: bool) -> bool;
    fn trim_working_set(&mut self, pid: u32) -> bool;
    fn set_working_set_cap(&mut self, pid: u32, max_bytes: Option<u64>) -> bool;
    fn set_visual_threads_parked(&mut self, pid: u32, parked: bool) -> usize;
    fn set_suspended(&mut self, pid: u32, suspended: bool) -> bool;
    fn set_gfx_gate(&mut self, pid: u32, mode: GfxGateMode, request_vram_trim: bool, now_ms: u64);
    fn try_attach_gfx_hook(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool;
    fn unload_gfx_hook(&mut self, pid: u32);
    fn unload_all_gfx_hooks(&mut self);
    fn poll_gfx_telemetry(&self, pid: u32) -> Option<HookTelemetry>;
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
            if ctrl.magic.load(Ordering::Acquire) != SHARED_MEM_MAGIC {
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
        ctrl.shutdown_requested.store(1, Ordering::Release);
        unsafe {
            SetEvent(self.wake_event);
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
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RecoveryLedger {
    pub entries: Vec<RecoveryEntry>,
}

pub fn recovery_ledger_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("focusgate").join("recovery.json")
}

/// Emergency thaw utility used by `focusgate thaw-all` and startup recovery.
pub fn recover_from_ledger() -> Result<usize> {
    let path = recovery_ledger_path();
    if !path.exists() {
        return Ok(0);
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading recovery ledger {}", path.display()))?;
    let ledger: RecoveryLedger = serde_json::from_str(&text).unwrap_or_default();
    let mut restored = 0usize;
    for entry in &ledger.entries {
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
        if !entry.parked_tids.is_empty() {
            resume_thread_list_raw(&entry.parked_tids);
        }
        if entry.suspended {
            let _ = resume_pid_raw(entry.pid);
        }
        if entry.throttled {
            let prio = (entry.original_priority != 0).then_some(entry.original_priority);
            let _ = apply_throttle_raw(entry.pid, false, prio);
        }
        restored += 1;
    }
    let _ = std::fs::remove_file(&path);
    Ok(restored)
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

impl CpuCapJob {
    fn assign_and_cap(pid: u32, rate_per_10k: u32) -> Option<Self> {
        unsafe {
            let hproc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if hproc.is_null() {
                return None;
            }
            let hjob = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if hjob.is_null() {
                CloseHandle(hproc);
                return None;
            }
            // CRITICAL: Prevent child processes (compilers, scripts, installers, helpers) from
            // ever inheriting a parent app's background CPU cap!
            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
            let _ = SetInformationJobObject(
                hjob,
                JobObjectExtendedLimitInformation,
                &ext as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            let assigned = AssignProcessToJobObject(hjob, hproc) != 0;
            CloseHandle(hproc);
            if !assigned {
                CloseHandle(hjob);
                return None;
            }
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

pub struct WindowsActuator {
    hook_dll_path: Option<PathBuf>,
    channels: HashMap<u32, SharedChannel>,
    hook_outcomes: HashMap<u32, HookAttemptOutcome>,
    cpu_jobs: HashMap<u32, Option<CpuCapJob>>,
    saved_ws_limits: HashMap<u32, (usize, usize)>,
    parked_threads: HashMap<u32, Vec<u32>>,
    tracked_state: HashMap<u32, RecoveryEntry>,
}

impl WindowsActuator {
    pub fn new(hook_dll_path: Option<PathBuf>) -> Self {
        Self {
            hook_dll_path,
            channels: HashMap::new(),
            hook_outcomes: HashMap::new(),
            cpu_jobs: HashMap::new(),
            saved_ws_limits: HashMap::new(),
            parked_threads: HashMap::new(),
            tracked_state: HashMap::new(),
        }
    }

    fn entry_is_clean(entry: &RecoveryEntry) -> bool {
        !entry.suspended
            && !entry.throttled
            && !entry.hooked
            && !entry.ws_capped
            && entry.parked_tids.is_empty()
    }

    fn persist_ledger(&self) {
        let path = recovery_ledger_path();
        if self.tracked_state.is_empty() {
            let _ = std::fs::remove_file(&path);
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let ledger = RecoveryLedger {
            entries: self.tracked_state.values().cloned().collect(),
        };
        if let Ok(json) = serde_json::to_string(&ledger) {
            let _ = std::fs::write(&path, json);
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
            if throttled {
                let entry = self.tracked_state.entry(pid).or_insert(RecoveryEntry {
                    pid,
                    original_priority: touch_prio.unwrap_or(0),
                    ..Default::default()
                });
                entry.throttled = true;
            } else if let Some(entry) = self.tracked_state.get_mut(&pid) {
                entry.throttled = false;
                if Self::entry_is_clean(entry) {
                    self.tracked_state.remove(&pid);
                }
            }
            self.persist_ledger();
        }
        ok
    }

    fn set_cpu_cap(&mut self, pid: u32, capped: bool) -> bool {
        let rate = background_cpu_rate_per_10k();
        if capped {
            if let Some(slot) = self.cpu_jobs.get_mut(&pid) {
                return match slot {
                    Some(job) => {
                        if !job.active {
                            job.set_cap(true, rate)
                        } else {
                            true
                        }
                    }
                    None => false,
                };
            }
            let job = CpuCapJob::assign_and_cap(pid, rate);
            let ok = job.is_some();
            self.cpu_jobs.insert(pid, job);
            ok
        } else if let Some(Some(job)) = self.cpu_jobs.get_mut(&pid) {
            if job.active {
                job.set_cap(false, 10_000)
            } else {
                true
            }
        } else {
            true
        }
    }

    fn trim_working_set(&mut self, pid: u32) -> bool {
        trim_working_set_raw(pid)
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
                    let entry = self.tracked_state.entry(pid).or_insert(RecoveryEntry {
                        pid,
                        original_priority: NORMAL_PRIORITY_CLASS,
                        ..Default::default()
                    });
                    entry.ws_capped = true;
                    self.persist_ledger();
                }
                ok
            }
            None => {
                let (orig_min, orig_max) = self
                    .saved_ws_limits
                    .remove(&pid)
                    .unwrap_or((DEFAULT_RESTORE_WS_MIN, DEFAULT_RESTORE_WS_MAX));
                let ok = clear_working_set_cap_raw(pid, orig_min, orig_max);
                if let Some(entry) = self.tracked_state.get_mut(&pid) {
                    entry.ws_capped = false;
                    if Self::entry_is_clean(entry) {
                        self.tracked_state.remove(&pid);
                    }
                    self.persist_ledger();
                }
                ok
            }
        }
    }

    fn set_visual_threads_parked(&mut self, pid: u32, parked: bool) -> usize {
        if parked {
            if let Some(existing) = self.parked_threads.get(&pid) {
                return existing.len();
            }
            let tids = park_visual_threads_raw(pid);
            let count = tids.len();
            if count > 0 {
                let entry = self.tracked_state.entry(pid).or_insert(RecoveryEntry {
                    pid,
                    original_priority: NORMAL_PRIORITY_CLASS,
                    ..Default::default()
                });
                entry.parked_tids = tids.clone();
                self.parked_threads.insert(pid, tids);
                self.persist_ledger();
            }
            count
        } else if let Some(tids) = self.parked_threads.remove(&pid) {
            let count = tids.len();
            resume_thread_list_raw(&tids);
            if let Some(entry) = self.tracked_state.get_mut(&pid) {
                entry.parked_tids.clear();
                if Self::entry_is_clean(entry) {
                    self.tracked_state.remove(&pid);
                }
                self.persist_ledger();
            }
            count
        } else {
            0
        }
    }

    fn set_suspended(&mut self, pid: u32, suspended: bool) -> bool {
        let ok = if suspended {
            suspend_pid_raw(pid)
        } else {
            resume_pid_raw(pid)
        };
        if ok {
            if suspended {
                let orig = self
                    .tracked_state
                    .get(&pid)
                    .map(|e| e.original_priority)
                    .filter(|&p| p != 0)
                    .unwrap_or_else(|| query_priority_raw(pid).unwrap_or(NORMAL_PRIORITY_CLASS));
                let entry = self.tracked_state.entry(pid).or_insert(RecoveryEntry {
                    pid,
                    original_priority: orig,
                    ..Default::default()
                });
                entry.suspended = true;
            } else if let Some(entry) = self.tracked_state.get_mut(&pid) {
                entry.suspended = false;
                if Self::entry_is_clean(entry) {
                    self.tracked_state.remove(&pid);
                }
            }
            self.persist_ledger();
        }
        ok
    }

    fn set_gfx_gate(&mut self, pid: u32, mode: GfxGateMode, request_vram_trim: bool, now_ms: u64) {
        if let Some(ch) = self.channels.get(&pid) {
            ch.set_mode(mode, request_vram_trim, now_ms);
        }
    }

    fn try_attach_gfx_hook(&mut self, pid: u32, exe_name: &str, now_ms: u64) -> bool {
        if let Some(&outcome) = self.hook_outcomes.get(&pid) {
            return outcome == HookAttemptOutcome::Attached;
        }
        let Some(dll_path) = self.hook_dll_path.as_ref() else {
            return false;
        };
        if !dll_path.exists() {
            return false;
        }

        // Create shared control block & wake event BEFORE injecting so DllMain finds them immediately.
        let Ok(channel) = SharedChannel::create_or_open(pid, now_ms) else {
            self.hook_outcomes.insert(pid, HookAttemptOutcome::Failed);
            return false;
        };

        match crate::injector::inject_dll_safe(pid, exe_name, dll_path) {
            Ok(()) => {
                // Keep channel alive and mark attached; mode + VRAM trim will be pushed immediately.
                self.channels.insert(pid, channel);
                self.hook_outcomes.insert(pid, HookAttemptOutcome::Attached);
                let entry = self.tracked_state.entry(pid).or_insert(RecoveryEntry {
                    pid,
                    original_priority: NORMAL_PRIORITY_CLASS,
                    ..Default::default()
                });
                entry.hooked = true;
                self.persist_ledger();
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

    fn unload_gfx_hook(&mut self, pid: u32) {
        if let Some(ch) = self.channels.remove(&pid) {
            ch.signal_shutdown();
            drop(ch);
        }
        self.hook_outcomes.remove(&pid);
        if let Some(entry) = self.tracked_state.get_mut(&pid) {
            entry.hooked = false;
            if Self::entry_is_clean(entry) {
                self.tracked_state.remove(&pid);
            }
            self.persist_ledger();
        }
    }

    fn unload_all_gfx_hooks(&mut self) {
        let pids: Vec<u32> = self.channels.keys().copied().collect();
        for pid in pids {
            if let Some(ch) = self.channels.remove(&pid) {
                ch.signal_shutdown();
                drop(ch);
            }
            if let Some(entry) = self.tracked_state.get_mut(&pid) {
                entry.hooked = false;
                if Self::entry_is_clean(entry) {
                    self.tracked_state.remove(&pid);
                }
            }
        }
        self.hook_outcomes.clear();
        self.persist_ledger();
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
            })
        } else {
            None
        }
    }

    fn update_heartbeats(&mut self, now_ms: u64) {
        for ch in self.channels.values() {
            ch.ctrl()
                .daemon_heartbeat_ms
                .store(now_ms, Ordering::Release);
        }
    }

    fn cleanup_dead_pid(&mut self, pid: u32) {
        self.channels.remove(&pid);
        self.hook_outcomes.remove(&pid);
        self.cpu_jobs.remove(&pid);
        self.saved_ws_limits.remove(&pid);
        self.parked_threads.remove(&pid);
        if self.tracked_state.remove(&pid).is_some() {
            self.persist_ledger();
        }
    }

    fn restore_all(&mut self) {
        self.unload_all_gfx_hooks();
        for job in self.cpu_jobs.values_mut().flatten() {
            let _ = job.set_cap(false, 10_000);
        }
        self.cpu_jobs.clear();
        let ws_pids: Vec<(u32, (usize, usize))> = self.saved_ws_limits.drain().collect();
        for (pid, (orig_min, orig_max)) in ws_pids {
            let _ = clear_working_set_cap_raw(pid, orig_min, orig_max);
        }
        let parked_all: Vec<Vec<u32>> = self.parked_threads.drain().map(|(_, v)| v).collect();
        for tids in parked_all {
            resume_thread_list_raw(&tids);
        }
        let entries: Vec<RecoveryEntry> = self.tracked_state.values().cloned().collect();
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
            if entry.suspended {
                let _ = resume_pid_raw(entry.pid);
            }
            if entry.throttled {
                let prio = (entry.original_priority != 0).then_some(entry.original_priority);
                let _ = apply_throttle_raw(entry.pid, false, prio);
            }
        }
        self.tracked_state.clear();
        self.persist_ledger();
    }
}

impl Drop for WindowsActuator {
    fn drop(&mut self) {
        self.restore_all();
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

/// Identifies Chromium/Electron/CEF/Gecko pure-visual, media-decode, thumbnail, font, and
/// telemetry worker threads that can be safely kept parked during a WebSocket heartbeat
/// micro-pulse without blocking `CrRendererMain` or `Chrome_ChildIOThread`.
pub fn is_parkable_visual_thread_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    matches!(
        trimmed,
        "Compositor"
            | "VizCompositorThread"
            | "VideoFrameCompositor"
            | "Media"
            | "WindowPreviews"
            | "VideoDevicePoll"
            | "ThreadPoolPresentationWorker"
            | "Font thread"
            | "PerfettoTrace"
            | "MemoryInfra"
            | "CanvasRenderer"
    ) || trimmed.starts_with("CompositorTileWorker")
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

fn park_visual_threads_raw(pid: u32) -> Vec<u32> {
    let mut parked = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return parked;
        }
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        if Thread32First(snap, &mut te) != 0 {
            loop {
                if te.th32OwnerProcessID == pid {
                    let ht = OpenThread(
                        THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME,
                        0,
                        te.th32ThreadID,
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
                            if is_parkable_visual_thread_name(&name)
                                && SuspendThread(ht) != u32::MAX
                            {
                                parked.push(te.th32ThreadID);
                            }
                        }
                        CloseHandle(ht);
                    }
                }
                if Thread32Next(snap, &mut te) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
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
