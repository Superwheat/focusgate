use crate::control::is_page_all_zero;
use crate::cryo::{compress_pool, restore_pool, MAX_STORE_BYTES_GLOBAL};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, DUPLICATE_SAME_ACCESS, ERROR_IO_PENDING,
    ERROR_PIPE_CONNECTED, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAlloc, VirtualAllocEx, VirtualFree,
    VirtualFreeEx, VirtualQueryEx, FILE_MAP_ALL_ACCESS, MEMORY_BASIC_INFORMATION,
    MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_PRIVATE, MEM_RELEASE,
    MEM_RESERVE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, GetProcessTimes, OpenProcess,
    SetThreadPriority, WaitForMultipleObjects, WaitForSingleObject, INFINITE, PROCESS_ALL_ACCESS,
    PROCESS_DUP_HANDLE, PROCESS_SYNCHRONIZE, THREAD_PRIORITY_ABOVE_NORMAL,
    THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_HIGHEST,
};
use zstd::zstd_safe::{self, CParameter};

pub const PAGE_SZ: usize = 4096;
const SPAN_128K: usize = 128 * 1024;
const V8_PAGE_256K: usize = 256 * 1024;
const ONE_GIB: usize = 1 << 30;
const FOUR_GIB: usize = 4 << 30;
const SLAB_BYTES: usize = 2 * 1024 * 1024;
const PREFIX_DICT_BYTES: usize = 64 * 1024;

const DEBUG_ALL_ACCESS: u32 = 0x001F_000F;
const DBG_CONTINUE: u32 = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: u32 = 0x8001_0001;
const STATUS_TIMEOUT: u32 = 0x0000_0102;
const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;

const DBG_CREATE_THREAD: u32 = 2;
const DBG_CREATE_PROCESS: u32 = 3;
const DBG_EXIT_PROCESS: u32 = 5;
const DBG_EXCEPTION_STATE_CHANGE: u32 = 6;
const DBG_BREAKPOINT_STATE_CHANGE: u32 = 7;
const DBG_SINGLE_STEP_STATE_CHANGE: u32 = 8;
const DBG_LOAD_DLL: u32 = 9;

const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 4;

const MAX_TARGETS: usize = 32;
const MAX_SLOTS: usize = 131_072;
const CTRL_MAGIC: u32 = 0x4352_5933;
const CTRL_HDR_OFF: usize = 0;
const CTRL_TARGETS_OFF: usize = 4096;
const CTRL_DICTS_OFF: usize = 8192;
const CTRL_SLOTS_OFF: usize = CTRL_DICTS_OFF + MAX_TARGETS * PREFIX_DICT_BYTES;
pub const CTRL_SECTION_BYTES: usize =
    (CTRL_SLOTS_OFF + MAX_SLOTS * std::mem::size_of::<SharedSlot>() + 65535) & !65535;

const SLOT_EMPTY: u32 = 0;
const SLOT_WRITING: u32 = 1;
const SLOT_LIVE: u32 = 2;
const SLOT_RESTORING: u32 = 3;

const FAULT_US_RING_CAP: usize = 1024;
const MAX_HOT_TEMP_KEYS: usize = 16_384;
const FAULT_THREAD_COUNT: usize = 4;

#[link(name = "kernel32")]
extern "system" {
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: HANDLE, server_process_id: *mut u32) -> i32;
}

pub fn watchdog_pipe_name(parent_pid: u32) -> String {
    format!(r"\\.\pipe\focusgate-live-cryo-wd-{parent_pid}")
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut c_void,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ClientId {
    unique_process: HANDLE,
    unique_thread: HANDLE,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ExceptionRecord64 {
    exception_code: u32,
    exception_flags: u32,
    exception_record: u64,
    exception_address: u64,
    number_parameters: u32,
    _pad: u32,
    exception_information: [u64; 15],
}

#[repr(C)]
struct DbgUiWaitStateChange {
    new_state: u32,
    _pad: u32,
    app_client_id: ClientId,
    state_info: [u8; 256],
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
struct ControlHeader {
    magic: AtomicU32,
    slot_high_water: AtomicU32,
    faults_total: AtomicU64,
}

#[repr(C)]
struct TargetEntry {
    pid: AtomicU32,
    active: AtomicU32,
    suspend_depth: AtomicU32,
    dict_len: AtomicU32,
    _pad: [u64; 2],
}

#[repr(C)]
struct SharedSlot {
    state: AtomicU32,
    raw_len: u32,
    va: u64,
    canary_va: u64,
    slab_id: u32,
    slab_off: u32,
    comp_len: u32,
    pid_idx: u16,
    encoding: u8,
    _pad: u8,
}

fn ctrl_hdr<'a>(base: *mut u8) -> &'a ControlHeader {
    unsafe { &*(base.add(CTRL_HDR_OFF) as *const ControlHeader) }
}

fn ctrl_targets<'a>(base: *mut u8) -> &'a [TargetEntry] {
    unsafe {
        std::slice::from_raw_parts(
            base.add(CTRL_TARGETS_OFF) as *const TargetEntry,
            MAX_TARGETS,
        )
    }
}

fn ctrl_dict_mut<'a>(base: *mut u8, idx: usize) -> &'a mut [u8] {
    unsafe {
        std::slice::from_raw_parts_mut(
            base.add(CTRL_DICTS_OFF + idx * PREFIX_DICT_BYTES),
            PREFIX_DICT_BYTES,
        )
    }
}

fn ctrl_dict_ref<'a>(base: *mut u8, idx: usize, len: usize) -> &'a [u8] {
    unsafe {
        std::slice::from_raw_parts(
            base.add(CTRL_DICTS_OFF + idx * PREFIX_DICT_BYTES),
            len.min(PREFIX_DICT_BYTES),
        )
    }
}

fn ctrl_slots<'a>(base: *mut u8) -> &'a [SharedSlot] {
    unsafe {
        std::slice::from_raw_parts(base.add(CTRL_SLOTS_OFF) as *const SharedSlot, MAX_SLOTS)
    }
}

type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> u32;
type NtCreateDebugObjectFn =
    unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, u32) -> u32;
type NtDebugActiveProcessFn = unsafe extern "system" fn(HANDLE, HANDLE) -> u32;
type NtRemoveProcessDebugFn = unsafe extern "system" fn(HANDLE, HANDLE) -> u32;
type NtWaitForDebugEventFn =
    unsafe extern "system" fn(HANDLE, u8, *const i64, *mut DbgUiWaitStateChange) -> u32;
type NtDebugContinueFn = unsafe extern "system" fn(HANDLE, *const ClientId, u32) -> u32;
type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
type RtlGetCompressionWorkSpaceSizeFn =
    unsafe extern "system" fn(u16, *mut u32, *mut u32) -> i32;
type RtlCompressBufferFn = unsafe extern "system" fn(
    u16,
    *const u8,
    u32,
    *mut u8,
    u32,
    u32,
    *mut u32,
    *mut c_void,
) -> i32;
type RtlDecompressBufferExFn =
    unsafe extern "system" fn(u16, *mut u8, u32, *const u8, u32, *mut u32, *mut c_void) -> i32;

struct NtApi {
    suspend: NtSuspendResumeFn,
    resume: NtSuspendResumeFn,
    create_dbg: NtCreateDebugObjectFn,
    attach_dbg: NtDebugActiveProcessFn,
    remove_dbg: NtRemoveProcessDebugFn,
    wait_dbg: NtWaitForDebugEventFn,
    cont_dbg: NtDebugContinueFn,
    query_proc: NtQueryInformationProcessFn,
    compress_xpress: RtlCompressBufferFn,
    decompress_xpress: RtlDecompressBufferExFn,
    xpress_comp_ws: usize,
    xpress_decomp_ws: usize,
}

fn nt_api() -> Option<&'static NtApi> {
    static API: OnceLock<Option<NtApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let name = wide_null("ntdll.dll");
        let hmod = GetModuleHandleW(name.as_ptr());
        if hmod.is_null() {
            return None;
        }
        macro_rules! sym {
            ($s:literal, $t:ty) => {{
                let p = GetProcAddress(hmod, concat!($s, "\0").as_ptr())?;
                std::mem::transmute_copy::<_, $t>(&p)
            }};
        }
        let get_ws = sym!(
            "RtlGetCompressionWorkSpaceSize",
            RtlGetCompressionWorkSpaceSizeFn
        );
        let mut cws = 0u32;
        let mut dws = 0u32;
        if get_ws(COMPRESSION_FORMAT_XPRESS_HUFF, &mut cws, &mut dws) != 0 {
            return None;
        }
        Some(NtApi {
            suspend: sym!("NtSuspendProcess", NtSuspendResumeFn),
            resume: sym!("NtResumeProcess", NtSuspendResumeFn),
            create_dbg: sym!("NtCreateDebugObject", NtCreateDebugObjectFn),
            attach_dbg: sym!("NtDebugActiveProcess", NtDebugActiveProcessFn),
            remove_dbg: sym!("NtRemoveProcessDebug", NtRemoveProcessDebugFn),
            wait_dbg: sym!("NtWaitForDebugEvent", NtWaitForDebugEventFn),
            cont_dbg: sym!("NtDebugContinue", NtDebugContinueFn),
            query_proc: sym!("NtQueryInformationProcess", NtQueryInformationProcessFn),
            compress_xpress: sym!("RtlCompressBuffer", RtlCompressBufferFn),
            decompress_xpress: sym!("RtlDecompressBufferEx", RtlDecompressBufferExFn),
            xpress_comp_ws: cws as usize,
            xpress_decomp_ws: (dws as usize).max(1),
        })
    })
    .as_ref()
}

struct VirtBuf {
    ptr: *mut u8,
    len: usize,
}
unsafe impl Send for VirtBuf {}
unsafe impl Sync for VirtBuf {}

impl VirtBuf {
    fn try_new(len: usize) -> Option<Self> {
        let aligned = ((len + PAGE_SZ - 1) & !(PAGE_SZ - 1)).max(PAGE_SZ);
        let ptr = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                aligned,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            ) as *mut u8
        };
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr, len: aligned })
        }
    }
    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for VirtBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                VirtualFree(self.ptr as *mut c_void, 0, MEM_RELEASE);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

unsafe fn query_mbi(hproc: HANDLE, va: u64) -> Option<MEMORY_BASIC_INFORMATION> {
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let sz = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    (VirtualQueryEx(hproc, va as usize as *const c_void, &mut mbi, sz) == sz).then_some(mbi)
}

struct MbiCache {
    slots: [Option<(u64, u64, u32)>; 4],
    next: usize,
}

impl MbiCache {
    fn new() -> Self {
        Self {
            slots: [None; 4],
            next: 0,
        }
    }
    unsafe fn state_of(&mut self, hproc: HANDLE, va: u64) -> Option<u32> {
        for s in &self.slots {
            if let Some((b, e, st)) = *s {
                if va >= b && va < e {
                    return Some(st);
                }
            }
        }
        let mbi = query_mbi(hproc, va)?;
        let b = mbi.BaseAddress as u64;
        let e = b.saturating_add(mbi.RegionSize as u64);
        self.slots[self.next] = Some((b, e, mbi.State));
        self.next = (self.next + 1) & 3;
        Some(mbi.State)
    }
}

unsafe fn clear_peb_being_debugged(api: &NtApi, hproc: HANDLE) -> bool {
    let mut pbi: ProcessBasicInformation = std::mem::zeroed();
    let mut ret_len = 0u32;
    let st = (api.query_proc)(
        hproc,
        0,
        &mut pbi as *mut _ as *mut c_void,
        std::mem::size_of::<ProcessBasicInformation>() as u32,
        &mut ret_len,
    );
    if st != 0 || pbi.peb_base_address.is_null() {
        return false;
    }
    let zero: u8 = 0;
    let mut written = 0usize;
    WriteProcessMemory(
        hproc,
        (pbi.peb_base_address as usize + 2) as *const c_void,
        &zero as *const u8 as *const c_void,
        1,
        &mut written,
    ) != 0
        && written == 1
}

unsafe fn commit_and_write(hproc: HANDLE, va: u64, data: &[u8]) -> bool {
    let p = VirtualAllocEx(
        hproc,
        va as usize as *const c_void,
        data.len(),
        MEM_COMMIT,
        PAGE_READWRITE,
    );
    if p.is_null() {
        return false;
    }
    let mut written = 0usize;
    WriteProcessMemory(
        hproc,
        va as usize as *const c_void,
        data.as_ptr() as *const c_void,
        data.len(),
        &mut written,
    ) != 0
        && written == data.len()
}

unsafe fn close_debug_event_handles(wsc: &DbgUiWaitStateChange) {
    match wsc.new_state {
        DBG_CREATE_THREAD | DBG_LOAD_DLL => {
            let h = std::ptr::read_unaligned(wsc.state_info.as_ptr() as *const usize);
            if h != 0 {
                CloseHandle(h as HANDLE);
            }
        }
        DBG_CREATE_PROCESS => {
            // DBGUI_CREATE_PROCESS on x64:
            //   offset 0:  HandleToProcess
            //   offset 8:  HandleToThread
            //   offset 16: NewProcess.SubSystemKey (u32 + 4 pad)
            //   offset 24: NewProcess.FileHandle
            for off in [0usize, 8, 24] {
                let h = std::ptr::read_unaligned(wsc.state_info.as_ptr().add(off) as *const usize);
                if h != 0 {
                    CloseHandle(h as HANDLE);
                }
            }
        }
        _ => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum LiveCodec {
    Zstd1,
    Zstd3,
    Lz4,
    Xpress,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Encoding {
    Zstd = 0,
    ZstdDict = 1,
    Xpress = 2,
    Lz4 = 3,
}

impl Encoding {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Zstd),
            1 => Some(Self::ZstdDict),
            2 => Some(Self::Xpress),
            3 => Some(Self::Lz4),
            _ => None,
        }
    }
}

struct CompWorkerCtx {
    cctx: Option<zstd_safe::CCtx<'static>>,
    xpress_ws: Vec<u8>,
    has_dict: bool,
}

impl CompWorkerCtx {
    fn new(codec: LiveCodec, dict: Option<&[u8]>) -> Self {
        let mut has_dict = false;
        let cctx = match codec {
            LiveCodec::Zstd1 | LiveCodec::Zstd3 => {
                let level = if codec == LiveCodec::Zstd1 { 1 } else { 3 };
                let mut c = zstd_safe::CCtx::create();
                let _ = c.set_parameter(CParameter::CompressionLevel(level));
                let wlog = if dict.is_some() { 17 } else { 16 };
                let _ = c.set_parameter(CParameter::WindowLog(wlog));
                let _ = c.set_parameter(CParameter::ContentSizeFlag(false));
                let _ = c.set_parameter(CParameter::ChecksumFlag(false));
                if let Some(d) = dict {
                    if !d.is_empty() && c.load_dictionary(d).is_ok() {
                        has_dict = true;
                    }
                }
                Some(c)
            }
            _ => None,
        };
        let xpress_ws = if codec == LiveCodec::Xpress {
            nt_api()
                .map(|a| vec![0u8; a.xpress_comp_ws])
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Self {
            cctx,
            xpress_ws,
            has_dict,
        }
    }

    fn compress_into(
        &mut self,
        codec: LiveCodec,
        raw: &[u8],
        dst: &mut [u8],
    ) -> Option<(Encoding, usize)> {
        let limit = (raw.len() * 88) / 100;
        match codec {
            LiveCodec::Zstd1 | LiveCodec::Zstd3 => {
                let c = self.cctx.as_mut()?;
                let enc = if self.has_dict {
                    Encoding::ZstdDict
                } else {
                    Encoding::Zstd
                };
                let n = c.compress2(dst, raw).ok()?;
                (n <= limit).then_some((enc, n))
            }
            LiveCodec::Lz4 => {
                let n = lz4_flex::block::compress_into(raw, dst).ok()?;
                (n <= limit).then_some((Encoding::Lz4, n))
            }
            LiveCodec::Xpress => {
                let api = nt_api()?;
                let mut out_len = 0u32;
                let st = unsafe {
                    (api.compress_xpress)(
                        COMPRESSION_FORMAT_XPRESS_HUFF,
                        raw.as_ptr(),
                        raw.len() as u32,
                        dst.as_mut_ptr(),
                        raw.len() as u32,
                        PAGE_SZ as u32,
                        &mut out_len,
                        self.xpress_ws.as_mut_ptr() as *mut c_void,
                    )
                };
                (st == 0 && (out_len as usize) <= limit)
                    .then_some((Encoding::Xpress, out_len as usize))
            }
        }
    }
}

struct DecompCtx {
    dctx_plain: zstd_safe::DCtx<'static>,
    dctx_dict: zstd_safe::DCtx<'static>,
    loaded_dict_ptr: usize,
    loaded_dict_len: usize,
    xpress_ws: Vec<u8>,
}

impl DecompCtx {
    fn new() -> Self {
        let ws = nt_api()
            .map(|a| vec![0u8; a.xpress_decomp_ws])
            .unwrap_or_default();
        Self {
            dctx_plain: zstd_safe::DCtx::create(),
            dctx_dict: zstd_safe::DCtx::create(),
            loaded_dict_ptr: 0,
            loaded_dict_len: 0,
            xpress_ws: ws,
        }
    }

    fn decompress_into(
        &mut self,
        encoding: Encoding,
        comp: &[u8],
        dst: &mut [u8],
        dict: Option<&[u8]>,
    ) -> bool {
        let raw_len = dst.len();
        match encoding {
            Encoding::Zstd => {
                matches!(self.dctx_plain.decompress(dst, comp), Ok(n) if n == raw_len)
            }
            Encoding::ZstdDict => {
                let Some(d) = dict else { return false };
                let dp = d.as_ptr() as usize;
                if self.loaded_dict_ptr != dp || self.loaded_dict_len != d.len() {
                    if self.dctx_dict.load_dictionary(d).is_err() {
                        return false;
                    }
                    self.loaded_dict_ptr = dp;
                    self.loaded_dict_len = d.len();
                }
                matches!(self.dctx_dict.decompress(dst, comp), Ok(n) if n == raw_len)
            }
            Encoding::Lz4 => {
                matches!(lz4_flex::block::decompress_into(comp, dst), Ok(n) if n == raw_len)
            }
            Encoding::Xpress => {
                let Some(api) = nt_api() else { return false };
                let mut out_len = 0u32;
                let st = unsafe {
                    (api.decompress_xpress)(
                        COMPRESSION_FORMAT_XPRESS_HUFF,
                        dst.as_mut_ptr(),
                        raw_len as u32,
                        comp.as_ptr(),
                        comp.len() as u32,
                        &mut out_len,
                        self.xpress_ws.as_mut_ptr() as *mut c_void,
                    )
                };
                st == 0 && out_len as usize == raw_len
            }
        }
    }
}

unsafe fn build_prefix_dict(hproc: HANDLE, vas: &[u64]) -> Option<Vec<u8>> {
    if vas.len() < 16 {
        return None;
    }
    let mut dict = Vec::with_capacity(PREFIX_DICT_BYTES);
    let step = (vas.len() / 16).max(1);
    let mut pg = [0u8; PAGE_SZ];
    for &va in vas.iter().step_by(step).take(16) {
        let mut got = 0usize;
        if ReadProcessMemory(
            hproc,
            va as usize as *const c_void,
            pg.as_mut_ptr() as *mut c_void,
            PAGE_SZ,
            &mut got,
        ) != 0
            && got == PAGE_SZ
            && !is_page_all_zero(&pg)
        {
            dict.extend_from_slice(&pg);
        }
    }
    (!dict.is_empty()).then_some(dict)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FaultAheadMode {
    Blocks(usize),
    Adaptive,
}

#[derive(Clone, Copy, Debug)]
pub struct LiveCryoConfig {
    pub codec: LiveCodec,
    pub block_bytes: usize,
    pub batch_mb: usize,
    pub use_prefix_dict: bool,
    pub fault_ahead: FaultAheadMode,
    pub thaw_batch_mb: usize,
    pub thaw_pace_ms: u64,
    pub hot_passes: u32,
    pub scroll_hot_passes: u32,
    pub min_age_passes: u32,
    pub base_interval_s: u64,
    pub skip_oilpan_cage: bool,
    pub burst_thaw_rate: usize,
    pub max_store_bytes: usize,
}

impl Default for LiveCryoConfig {
    fn default() -> Self {
        Self {
            codec: LiveCodec::Zstd3,
            block_bytes: 32 * 1024,
            batch_mb: 8,
            use_prefix_dict: true,
            fault_ahead: FaultAheadMode::Adaptive,
            thaw_batch_mb: 4,
            thaw_pace_ms: 0,
            hot_passes: 3,
            scroll_hot_passes: 12,
            min_age_passes: 0,
            base_interval_s: 30,
            skip_oilpan_cage: false,
            burst_thaw_rate: 0,
            max_store_bytes: MAX_STORE_BYTES_GLOBAL,
        }
    }
}

#[derive(Clone, Copy, Default, Debug, Serialize)]
pub struct ThawReport {
    pub active: bool,
    pub done: bool,
    pub restored_blocks: usize,
    pub skipped_stale: usize,
    pub restored_mb: f64,
    pub batches: usize,
    pub wall_ms: f64,
    pub max_suspend_ms: f64,
    pub sum_suspend_ms: f64,
}

#[derive(Clone, Copy, Default, Debug, Serialize)]
pub struct LiveCryoPidStats {
    pub attached: bool,
    pub compressed_raw_bytes: u64,
    pub store_bytes: u64,
    pub live_blocks: usize,
    pub backoff_level: u32,
    pub thaw_active: bool,
    pub compress_active: bool,
    pub faults_total: u64,
    pub blocks_restored_on_fault: u64,
    pub faults_unowned: u64,
    pub other_exceptions: u64,
    pub fault_us_p50: u64,
    pub fault_us_p99: u64,
    pub fault_us_max: u64,
    pub fault_total_ms: f64,
    pub fault_restored_bytes: u64,
    pub thaw_restored_bytes: u64,
    pub passes_executed: u64,
    pub passes_skipped_backoff: u64,
    pub passes_skipped_small: u64,
    pub last_pass_refault_frac: f64,
    pub thaw_last: ThawReport,
    pub target_exited: bool,
}

// ---------------------------------------------------------------------------
// Watchdog Pipe Client (FocusGate -> --watchdog <pid>)
// ---------------------------------------------------------------------------

struct WatchdogClient {
    wd_pid: u32,
    wd_proc: HANDLE,
    tx: std::fs::File,
    rx: BufReader<std::fs::File>,
}

unsafe impl Send for WatchdogClient {}

impl WatchdogClient {
    fn connect_existing(parent_pid: u32) -> Option<Self> {
        let name = wide_null(&watchdog_pipe_name(parent_pid));
        unsafe {
            let h = CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return None;
            }
            let mut wd_pid = 0u32;
            if GetNamedPipeServerProcessId(h, &mut wd_pid) == 0 || wd_pid == 0 {
                CloseHandle(h);
                return None;
            }
            let wd_proc = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_SYNCHRONIZE, 0, wd_pid);
            if wd_proc.is_null() {
                CloseHandle(h);
                return None;
            }
            let mut h_rx: HANDLE = std::ptr::null_mut();
            if DuplicateHandle(
                GetCurrentProcess(),
                h,
                GetCurrentProcess(),
                &mut h_rx,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ) == 0
            {
                CloseHandle(wd_proc);
                CloseHandle(h);
                return None;
            }
            Some(Self {
                wd_pid,
                wd_proc,
                tx: std::fs::File::from_raw_handle(h as *mut c_void),
                rx: BufReader::new(std::fs::File::from_raw_handle(h_rx as *mut c_void)),
            })
        }
    }

    fn connect_or_spawn(spawn_watchdog: &dyn Fn()) -> Option<Self> {
        let pid = std::process::id();
        if let Some(c) = Self::connect_existing(pid) {
            return Some(c);
        }
        spawn_watchdog();
        let name = wide_null(&watchdog_pipe_name(pid));
        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            unsafe {
                let _ = WaitNamedPipeW(name.as_ptr(), 100);
            }
            if let Some(c) = Self::connect_existing(pid) {
                return Some(c);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    fn is_alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.wd_proc, 0) == WAIT_TIMEOUT }
    }

    fn dup_to_wd(&self, handle: HANDLE) -> Option<HANDLE> {
        let mut dup: HANDLE = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                handle,
                self.wd_proc,
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        (ok != 0 && !dup.is_null()).then_some(dup)
    }

    fn send_cmd_expect_ok(&mut self, line: &str) -> bool {
        if writeln!(self.tx, "{line}").is_err() || self.tx.flush().is_err() {
            return false;
        }
        let mut ack = String::new();
        self.rx.read_line(&mut ack).is_ok() && ack.starts_with("OK")
    }

    fn init(&mut self, dbg: HANDLE, ctrl_sec: HANDLE, ctrl_bytes: usize) -> bool {
        let Some(dup_dbg) = self.dup_to_wd(dbg) else {
            return false;
        };
        let Some(dup_ctrl) = self.dup_to_wd(ctrl_sec) else {
            return false;
        };
        self.send_cmd_expect_ok(&format!(
            "INIT {} {} {}",
            dup_dbg as usize, dup_ctrl as usize, ctrl_bytes
        ))
    }

    fn reg_slab(&mut self, slab_id: u32, hsec: HANDLE, cap: usize) -> bool {
        let Some(dup) = self.dup_to_wd(hsec) else {
            return false;
        };
        self.send_cmd_expect_ok(&format!("REG {} {} {}", slab_id, dup as usize, cap))
    }

    fn free_slab(&mut self, slab_id: u32) -> bool {
        self.send_cmd_expect_ok(&format!("FREE {slab_id}"))
    }

    fn clear(&mut self) {
        let _ = self.send_cmd_expect_ok("CLEAR");
    }
}

impl Drop for WatchdogClient {
    fn drop(&mut self) {
        if !self.wd_proc.is_null() {
            unsafe {
                CloseHandle(self.wd_proc);
            }
            self.wd_proc = std::ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// Watchdog Server (runs inside `focusgate --watchdog <parent_pid>`)
// ---------------------------------------------------------------------------

struct WatchdogSlabEntry {
    hsec: HANDLE,
    cap: usize,
}

unsafe fn write_pipe_sync(pipe: HANDLE, data: &[u8]) {
    let ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
    if ev.is_null() {
        return;
    }
    let mut ov: OVERLAPPED = std::mem::zeroed();
    ov.hEvent = ev;
    let mut written = 0u32;
    let ok = WriteFile(
        pipe,
        data.as_ptr(),
        data.len() as u32,
        &mut written,
        &mut ov,
    );
    if ok == 0 && GetLastError() == ERROR_IO_PENDING {
        let _ = WaitForSingleObject(ev, 1000);
        let _ = GetOverlappedResult(pipe, &ov, &mut written, 0);
    }
    CloseHandle(ev);
}

/// Runs the crash-watchdog wait loop for `parent_pid`: blocks at 0% CPU on both `parent_pid` and
/// the optional live-cryo control pipe. When `parent_pid` exits (cleanly or hard-killed), recovers
/// any live-compressed processes first (restoring pages, unwinding suspends, continuing parked
/// debug events, detaching debug object) before returning so `recover_from_ledger` can run.
pub fn wait_parent_and_recover_live_cryo(parent_pid: u32) -> usize {
    unsafe {
        let h_parent = OpenProcess(PROCESS_SYNCHRONIZE, 0, parent_pid);
        if h_parent.is_null() {
            return 0;
        }

        let pipe_name = wide_null(&watchdog_pipe_name(parent_pid));
        let pipe = CreateNamedPipeW(
            pipe_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            std::ptr::null(),
        );
        if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
            let _ = WaitForSingleObject(h_parent, INFINITE);
            CloseHandle(h_parent);
            return 0;
        }

        let io_event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        if io_event.is_null() {
            CloseHandle(pipe);
            let _ = WaitForSingleObject(h_parent, INFINITE);
            CloseHandle(h_parent);
            return 0;
        }

        let mut dbg_handle: HANDLE = std::ptr::null_mut();
        let mut ctrl_sec: HANDLE = std::ptr::null_mut();
        let mut ctrl_bytes: usize = 0;
        let mut slabs: HashMap<u32, WatchdogSlabEntry> = HashMap::new();

        let mut connected = false;
        let mut read_buf = [0u8; 4096];
        let mut pending_line = Vec::<u8>::with_capacity(256);

        let clear_state = |dbg_h: &mut HANDLE,
                           c_sec: &mut HANDLE,
                           c_bytes: &mut usize,
                           sl: &mut HashMap<u32, WatchdogSlabEntry>| {
            for (_, ent) in sl.drain() {
                if !ent.hsec.is_null() {
                    CloseHandle(ent.hsec);
                }
            }
            if !dbg_h.is_null() {
                CloseHandle(*dbg_h);
                *dbg_h = std::ptr::null_mut();
            }
            if !c_sec.is_null() {
                CloseHandle(*c_sec);
                *c_sec = std::ptr::null_mut();
            }
            *c_bytes = 0;
        };

        'wait_loop: loop {
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = io_event;
            windows_sys::Win32::System::Threading::ResetEvent(io_event);

            let mut sync_read_got = 0u32;
            let wait_for_io = if !connected {
                let ok = ConnectNamedPipe(pipe, &mut ov);
                if ok != 0 {
                    false
                } else {
                    match GetLastError() {
                        ERROR_PIPE_CONNECTED => false,
                        ERROR_IO_PENDING => true,
                        _ => {
                            let _ = WaitForSingleObject(h_parent, INFINITE);
                            break 'wait_loop;
                        }
                    }
                }
            } else {
                let mut got = 0u32;
                let ok = ReadFile(
                    pipe,
                    read_buf.as_mut_ptr(),
                    read_buf.len() as u32,
                    &mut got,
                    &mut ov,
                );
                if ok != 0 {
                    sync_read_got = got;
                    false
                } else if GetLastError() == ERROR_IO_PENDING {
                    true
                } else {
                    DisconnectNamedPipe(pipe);
                    connected = false;
                    pending_line.clear();
                    continue;
                }
            };

            if wait_for_io {
                let handles = [h_parent, io_event];
                let w = WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE);
                if w == WAIT_OBJECT_0 {
                    let _ = CancelIoEx(pipe, &ov);
                    break 'wait_loop;
                }
                if w != WAIT_OBJECT_0 + 1 {
                    let _ = CancelIoEx(pipe, &ov);
                    break 'wait_loop;
                }
            } else if WaitForSingleObject(h_parent, 0) == WAIT_OBJECT_0 {
                break 'wait_loop;
            }

            if !connected {
                let mut transferred = 0u32;
                if wait_for_io && GetOverlappedResult(pipe, &ov, &mut transferred, 0) == 0 {
                    DisconnectNamedPipe(pipe);
                    continue;
                }
                let mut client_pid = 0u32;
                if GetNamedPipeClientProcessId(pipe, &mut client_pid) == 0
                    || client_pid != parent_pid
                {
                    DisconnectNamedPipe(pipe);
                    continue;
                }
                connected = true;
                pending_line.clear();
                continue;
            }

            let transferred = if wait_for_io {
                let mut t = 0u32;
                if GetOverlappedResult(pipe, &ov, &mut t, 0) == 0 || t == 0 {
                    DisconnectNamedPipe(pipe);
                    connected = false;
                    pending_line.clear();
                    continue;
                }
                t
            } else if sync_read_got > 0 {
                sync_read_got
            } else {
                let mut t = 0u32;
                if GetOverlappedResult(pipe, &ov, &mut t, 0) == 0 || t == 0 {
                    DisconnectNamedPipe(pipe);
                    connected = false;
                    pending_line.clear();
                    continue;
                }
                t
            };

            pending_line.extend_from_slice(&read_buf[..transferred as usize]);
            while let Some(nl) = pending_line.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = pending_line.drain(..=nl).collect();
                let line = String::from_utf8_lossy(&raw);
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.is_empty() {
                    continue;
                }
                match parts[0] {
                    "INIT" if parts.len() == 4 => {
                        if let (Ok(d), Ok(c), Ok(sz)) = (
                            parts[1].parse::<usize>(),
                            parts[2].parse::<usize>(),
                            parts[3].parse::<usize>(),
                        ) {
                            clear_state(&mut dbg_handle, &mut ctrl_sec, &mut ctrl_bytes, &mut slabs);
                            dbg_handle = d as HANDLE;
                            ctrl_sec = c as HANDLE;
                            ctrl_bytes = sz;
                            write_pipe_sync(pipe, b"OK\n");
                        } else {
                            write_pipe_sync(pipe, b"ERR\n");
                        }
                    }
                    "REG" if parts.len() == 4 => {
                        if let (Ok(id), Ok(hval), Ok(cap)) = (
                            parts[1].parse::<u32>(),
                            parts[2].parse::<usize>(),
                            parts[3].parse::<usize>(),
                        ) {
                            if let Some(old) = slabs.insert(
                                id,
                                WatchdogSlabEntry {
                                    hsec: hval as HANDLE,
                                    cap,
                                },
                            ) {
                                if !old.hsec.is_null() {
                                    CloseHandle(old.hsec);
                                }
                            }
                            write_pipe_sync(pipe, b"OK\n");
                        } else {
                            write_pipe_sync(pipe, b"ERR\n");
                        }
                    }
                    "FREE" if parts.len() == 2 => {
                        if let Ok(id) = parts[1].parse::<u32>() {
                            if let Some(ent) = slabs.remove(&id) {
                                if !ent.hsec.is_null() {
                                    CloseHandle(ent.hsec);
                                }
                            }
                            write_pipe_sync(pipe, b"OK\n");
                        } else {
                            write_pipe_sync(pipe, b"ERR\n");
                        }
                    }
                    "CLEAR" => {
                        clear_state(&mut dbg_handle, &mut ctrl_sec, &mut ctrl_bytes, &mut slabs);
                        write_pipe_sync(pipe, b"OK\n");
                    }
                    _ => {
                        write_pipe_sync(pipe, b"ERR\n");
                    }
                }
            }
        }

        CloseHandle(io_event);
        CloseHandle(pipe);
        CloseHandle(h_parent);

        let recovered = if !dbg_handle.is_null() && !ctrl_sec.is_null() && ctrl_bytes >= CTRL_SECTION_BYTES
        {
            let _rec_lock = crate::control::acquire_recovery_lock();
            watchdog_recover_live_targets(dbg_handle, ctrl_sec, ctrl_bytes, &slabs)
        } else {
            0
        };

        clear_state(&mut dbg_handle, &mut ctrl_sec, &mut ctrl_bytes, &mut slabs);
        recovered
    }
}

unsafe fn enumerate_process_tids(pid: u32) -> Vec<u32> {
    let mut tids = Vec::new();
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return tids;
    }
    let mut te: THREADENTRY32 = std::mem::zeroed();
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    if Thread32First(snap, &mut te) != 0 {
        loop {
            if te.th32OwnerProcessID == pid {
                tids.push(te.th32ThreadID);
            }
            if Thread32Next(snap, &mut te) == 0 {
                break;
            }
        }
    }
    CloseHandle(snap);
    tids
}

unsafe fn watchdog_recover_live_targets(
    dbg: HANDLE,
    ctrl_sec: HANDLE,
    ctrl_bytes: usize,
    slabs: &HashMap<u32, WatchdogSlabEntry>,
) -> usize {
    let Some(api) = nt_api() else {
        return 0;
    };
    let ctrl_view = MapViewOfFile(ctrl_sec, FILE_MAP_ALL_ACCESS, 0, 0, ctrl_bytes).Value as *mut u8;
    if ctrl_view.is_null() {
        return 0;
    }
    if ctrl_hdr(ctrl_view).magic.load(Ordering::Acquire) != CTRL_MAGIC {
        UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
            Value: ctrl_view as *mut c_void,
        });
        return 0;
    }

    let targets = ctrl_targets(ctrl_view);
    let active_targets: Vec<(usize, u32, u32, usize)> = (0..MAX_TARGETS)
        .filter_map(|i| {
            if targets[i].active.load(Ordering::Acquire) != 0 {
                let pid = targets[i].pid.load(Ordering::Acquire);
                if pid > 4 {
                    return Some((
                        i,
                        pid,
                        targets[i].suspend_depth.load(Ordering::Acquire),
                        targets[i].dict_len.load(Ordering::Acquire) as usize,
                    ));
                }
            }
            None
        })
        .collect();

    if active_targets.is_empty() {
        UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
            Value: ctrl_view as *mut c_void,
        });
        return 0;
    }

    let mut mapped_slabs: HashMap<u32, (*mut u8, usize)> = HashMap::new();
    for (&id, ent) in slabs {
        let ptr = MapViewOfFile(ent.hsec, FILE_MAP_ALL_ACCESS, 0, 0, ent.cap).Value as *mut u8;
        if !ptr.is_null() {
            mapped_slabs.insert(id, (ptr, ent.cap));
        }
    }

    let high = (ctrl_hdr(ctrl_view).slot_high_water.load(Ordering::Acquire) as usize).min(MAX_SLOTS);
    let slots = ctrl_slots(ctrl_view);

    let mut per_target_slots: HashMap<usize, HashMap<u64, (u32, usize)>> = HashMap::new();
    for s_idx in 0..high {
        let st = slots[s_idx].state.load(Ordering::Acquire);
        if st == SLOT_LIVE || st == SLOT_RESTORING {
            let pidx = slots[s_idx].pid_idx as usize;
            let va = slots[s_idx].va;
            let entry = per_target_slots.entry(pidx).or_default();
            match entry.get(&va) {
                Some(&(prev_st, _)) if prev_st == SLOT_RESTORING => {}
                _ => {
                    entry.insert(va, (st, s_idx));
                }
            }
        }
    }

    let mut opened_procs: Vec<(u32, HANDLE)> = Vec::new();
    let mut recovered_count = 0usize;

    for (t_idx, pid, sus_depth, dict_len) in active_targets {
        let hproc = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
        if hproc.is_null() {
            continue;
        }
        opened_procs.push((pid, hproc));
        let _ = (api.suspend)(hproc);

        let slot_list: Vec<(u32, usize)> = per_target_slots
            .remove(&t_idx)
            .map(|m| m.into_values().collect())
            .unwrap_or_default();

        let dict_slice: Option<&[u8]> = if dict_len > 0 {
            Some(ctrl_dict_ref(ctrl_view, t_idx, dict_len))
        } else {
            None
        };

        let mut valid_work: Vec<(usize, u32)> = Vec::with_capacity(slot_list.len());
        for (st, s_idx) in slot_list {
            let s = &slots[s_idx];
            let c_ok = query_mbi(hproc, s.canary_va).is_some_and(|m| m.State == MEM_COMMIT);
            let v_ok = if st == SLOT_RESTORING {
                query_mbi(hproc, s.va)
                    .is_some_and(|m| m.State == MEM_RESERVE || m.State == MEM_COMMIT)
            } else {
                query_mbi(hproc, s.va).is_some_and(|m| m.State == MEM_RESERVE)
            };
            if c_ok
                && v_ok
                && mapped_slabs
                    .get(&s.slab_id)
                    .is_some_and(|&(_, cap)| (s.slab_off as usize).saturating_add(s.comp_len as usize) <= cap)
            {
                valid_work.push((s_idx, st));
            }
        }
        valid_work.sort_unstable_by_key(|&(s_idx, _)| slots[s_idx].va);

        if !valid_work.is_empty() {
            let max_raw = valid_work
                .iter()
                .map(|&(i, _)| slots[i].raw_len as usize)
                .max()
                .unwrap_or(65536);
            let stride = (max_raw + 4095) & !4095;
            if let Some(raw_buf) = VirtBuf::try_new(valid_work.len() * stride) {
                let ok_flags: Vec<AtomicBool> =
                    (0..valid_work.len()).map(|_| AtomicBool::new(false)).collect();
                let next_i = AtomicUsize::new(0);
                let raw_ptr = raw_buf.ptr as usize;
                let threads = 8usize.min(valid_work.len());
                let slab_ptrs: HashMap<u32, usize> = mapped_slabs
                    .iter()
                    .map(|(&id, &(p, _))| (id, p as usize))
                    .collect();

                restore_pool().scope(|sc| {
                    let vw = &valid_work;
                    let ni = &next_i;
                    let fl = &ok_flags;
                    let sp = &slab_ptrs;
                    for _ in 0..threads {
                        sc.spawn(move |_| {
                            let mut dec = DecompCtx::new();
                            loop {
                                let idx = ni.fetch_add(1, Ordering::Relaxed);
                                if idx >= vw.len() {
                                    break;
                                }
                                let s = &slots[vw[idx].0];
                                let Some(enc) = Encoding::from_u8(s.encoding) else {
                                    continue;
                                };
                                let Some(&base_ptr) = sp.get(&s.slab_id) else {
                                    continue;
                                };
                                let comp = std::slice::from_raw_parts(
                                    (base_ptr as *const u8).add(s.slab_off as usize),
                                    s.comp_len as usize,
                                );
                                let dst = std::slice::from_raw_parts_mut(
                                    (raw_ptr as *mut u8).add(idx * stride),
                                    s.raw_len as usize,
                                );
                                if dec.decompress_into(enc, comp, dst, dict_slice) {
                                    fl[idx].store(true, Ordering::Release);
                                }
                            }
                        });
                    }
                });

                for (idx, &(s_idx, _)) in valid_work.iter().enumerate() {
                    if ok_flags[idx].load(Ordering::Acquire) {
                        let s = &slots[s_idx];
                        let sl = &raw_buf.as_slice()
                            [idx * stride..idx * stride + s.raw_len as usize];
                        if commit_and_write(hproc, s.va, sl) {
                            s.state.store(SLOT_EMPTY, Ordering::Release);
                        }
                    }
                }
            }
        }

        // Unwind our suspend plus any suspend_depth FocusGate held at kill time.
        let _ = (api.resume)(hproc);
        for _ in 0..sus_depth.min(16) {
            let _ = (api.resume)(hproc);
        }

        // Continue any debug event that the dead FocusGate had ALREADY dequeued (DEBUG_EVENT_READ)
        // BEFORE calling NtRemoveProcessDebug — otherwise DbgkClearProcessDebugObject completes
        // already-read first-chance AV events with DBG_EXCEPTION_NOT_HANDLED and crashes the tab!
        for tid in enumerate_process_tids(pid) {
            let cid = ClientId {
                unique_process: pid as usize as HANDLE,
                unique_thread: tid as usize as HANDLE,
            };
            let _ = (api.cont_dbg)(dbg, &cid, DBG_CONTINUE);
        }

        targets[t_idx].active.store(0, Ordering::Release);
        recovered_count += 1;
    }

    // Drain any unread events still queued on the DebugObject.
    let mut wsc: DbgUiWaitStateChange = std::mem::zeroed();
    let short_timeout: i64 = -10_000; // 1 ms
    for _ in 0..1024 {
        let st = (api.wait_dbg)(dbg, 0, &short_timeout, &mut wsc);
        if st != 0 {
            break;
        }
        close_debug_event_handles(&wsc);
        let _ = (api.cont_dbg)(dbg, &wsc.app_client_id, DBG_CONTINUE);
    }

    // Detach every target cleanly from the DebugObject.
    for (_, hproc) in opened_procs {
        let _ = (api.remove_dbg)(hproc, dbg);
        CloseHandle(hproc);
    }

    for (_, (ptr, _)) in mapped_slabs {
        UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
            Value: ptr as *mut c_void,
        });
    }
    UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
        Value: ctrl_view as *mut c_void,
    });
    recovered_count
}

// ---------------------------------------------------------------------------
// Shared Slab Store with Budget Enforcement & Watchdog Registration
// ---------------------------------------------------------------------------

struct SharedSlab {
    hsec: HANDLE,
    ptr: *mut u8,
    len: usize,
    cursor: usize,
    live_bytes: usize,
    live_count: u32,
}

unsafe impl Send for SharedSlab {}

impl Drop for SharedSlab {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.ptr as *mut c_void,
                });
                self.ptr = std::ptr::null_mut();
            }
            if !self.hsec.is_null() {
                CloseHandle(self.hsec);
                self.hsec = std::ptr::null_mut();
            }
        }
    }
}

#[derive(Clone, Copy)]
struct SlabSlice {
    slab_id: u32,
    off: u32,
    len: u32,
}

enum SlabAllocErr {
    BudgetFull,
    WatchdogLost,
    OsFailed,
}

struct SlabStore {
    slabs: HashMap<u32, SharedSlab>,
    next_id: u32,
    active_id: Option<u32>,
    total_live_bytes: usize,
    allocated_bytes: usize,
    wd: Option<WatchdogClient>,
    require_watchdog: bool,
    max_store_bytes: usize,
    live_store_atomic: Arc<AtomicUsize>,
    frozen_store_atomic: Arc<AtomicUsize>,
}

impl SlabStore {
    fn new(
        wd: Option<WatchdogClient>,
        require_watchdog: bool,
        max_store_bytes: usize,
        live_store_atomic: Arc<AtomicUsize>,
        frozen_store_atomic: Arc<AtomicUsize>,
    ) -> Self {
        live_store_atomic.store(0, Ordering::Release);
        Self {
            slabs: HashMap::new(),
            next_id: 1,
            active_id: None,
            total_live_bytes: 0,
            allocated_bytes: 0,
            wd,
            require_watchdog,
            max_store_bytes,
            live_store_atomic,
            frozen_store_atomic,
        }
    }

    fn sync_atomic(&self) {
        self.live_store_atomic
            .store(self.allocated_bytes, Ordering::Release);
    }

    fn remaining_global_budget(&self) -> usize {
        let frozen = self.frozen_store_atomic.load(Ordering::Acquire);
        self.max_store_bytes
            .saturating_sub(frozen.saturating_add(self.allocated_bytes))
    }

    fn alloc_copy(&mut self, data: &[u8]) -> Result<SlabSlice, SlabAllocErr> {
        if self.require_watchdog && self.wd.is_none() {
            return Err(SlabAllocErr::WatchdogLost);
        }
        let len = data.len();
        let need_new = match self.active_id.and_then(|id| self.slabs.get(&id)) {
            Some(s) => s.cursor + len > s.len,
            None => true,
        };
        let sid = if need_new {
            let cap = SLAB_BYTES.max((len + 65535) & !65535);
            if cap > self.remaining_global_budget() {
                return Err(SlabAllocErr::BudgetFull);
            }
            let id = self.next_id;
            let (hsec, ptr) = unsafe {
                let hsec = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    ((cap as u64) >> 32) as u32,
                    cap as u32,
                    std::ptr::null(),
                );
                if hsec.is_null() {
                    return Err(SlabAllocErr::OsFailed);
                }
                let ptr = MapViewOfFile(hsec, FILE_MAP_ALL_ACCESS, 0, 0, cap).Value as *mut u8;
                if ptr.is_null() {
                    CloseHandle(hsec);
                    return Err(SlabAllocErr::OsFailed);
                }
                (hsec, ptr)
            };
            if let Some(ref mut wd) = self.wd {
                if !wd.reg_slab(id, hsec, cap) {
                    unsafe {
                        UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                            Value: ptr as *mut c_void,
                        });
                        CloseHandle(hsec);
                    }
                    self.wd = None;
                    return Err(SlabAllocErr::WatchdogLost);
                }
            }
            self.next_id = self.next_id.wrapping_add(1).max(1);
            self.slabs.insert(
                id,
                SharedSlab {
                    hsec,
                    ptr,
                    len: cap,
                    cursor: 0,
                    live_bytes: 0,
                    live_count: 0,
                },
            );
            self.allocated_bytes = self.allocated_bytes.saturating_add(cap);
            self.sync_atomic();
            self.active_id = Some(id);
            id
        } else {
            self.active_id.unwrap()
        };

        let slab = self.slabs.get_mut(&sid).ok_or(SlabAllocErr::OsFailed)?;
        let off = slab.cursor;
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), slab.ptr.add(off), len);
        }
        slab.cursor += len;
        slab.live_bytes += len;
        slab.live_count += 1;
        self.total_live_bytes = self.total_live_bytes.saturating_add(len);
        Ok(SlabSlice {
            slab_id: sid,
            off: off as u32,
            len: len as u32,
        })
    }

    fn read_slice(&self, s: SlabSlice) -> Option<&[u8]> {
        let slab = self.slabs.get(&s.slab_id)?;
        let end = (s.off as usize).checked_add(s.len as usize)?;
        if end > slab.len {
            return None;
        }
        Some(unsafe { std::slice::from_raw_parts(slab.ptr.add(s.off as usize), s.len as usize) })
    }

    fn free_slice(&mut self, s: SlabSlice) {
        self.total_live_bytes = self.total_live_bytes.saturating_sub(s.len as usize);
        let remove = if let Some(slab) = self.slabs.get_mut(&s.slab_id) {
            slab.live_bytes = slab.live_bytes.saturating_sub(s.len as usize);
            slab.live_count = slab.live_count.saturating_sub(1);
            slab.live_count == 0
        } else {
            false
        };
        if remove {
            if let Some(rm) = self.slabs.remove(&s.slab_id) {
                self.allocated_bytes = self.allocated_bytes.saturating_sub(rm.len);
                self.sync_atomic();
                drop(rm);
            }
            if self.active_id == Some(s.slab_id) {
                self.active_id = None;
            }
            if let Some(ref mut wd) = self.wd {
                if !wd.free_slab(s.slab_id) {
                    self.wd = None;
                }
            }
        }
    }

    fn sparse_slab_ids(&self) -> HashSet<u32> {
        self.slabs
            .iter()
            .filter(|&(&id, s)| {
                Some(id) != self.active_id && s.cursor > 0 && s.live_bytes * 100 < s.len * 55
            })
            .map(|(&id, _)| id)
            .collect()
    }

    fn reattach_watchdog(
        &mut self,
        mut wd: WatchdogClient,
        dbg: HANDLE,
        ctrl_sec: HANDLE,
    ) -> bool {
        if !wd.init(dbg, ctrl_sec, CTRL_SECTION_BYTES) {
            return false;
        }
        for (&id, slab) in &self.slabs {
            if !wd.reg_slab(id, slab.hsec, slab.len) {
                return false;
            }
        }
        self.wd = Some(wd);
        true
    }
}

// ---------------------------------------------------------------------------
// Control Shared Memory Bookkeeping
// ---------------------------------------------------------------------------

struct CtrlMem {
    sec: HANDLE,
    view: *mut u8,
    free_slots: Vec<u32>,
    next_slot: u32,
    used_targets: [bool; MAX_TARGETS],
}

unsafe impl Send for CtrlMem {}

impl CtrlMem {
    fn create() -> Option<Self> {
        unsafe {
            let sec = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                ((CTRL_SECTION_BYTES as u64) >> 32) as u32,
                CTRL_SECTION_BYTES as u32,
                std::ptr::null(),
            );
            if sec.is_null() {
                return None;
            }
            let view =
                MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, CTRL_SECTION_BYTES).Value as *mut u8;
            if view.is_null() {
                CloseHandle(sec);
                return None;
            }
            std::ptr::write_bytes(view, 0, CTRL_SLOTS_OFF);
            ctrl_hdr(view).magic.store(CTRL_MAGIC, Ordering::SeqCst);
            Some(Self {
                sec,
                view,
                free_slots: Vec::with_capacity(4096),
                next_slot: 0,
                used_targets: [false; MAX_TARGETS],
            })
        }
    }

    fn alloc_target_idx(&mut self, pid: u32) -> Option<usize> {
        for i in 0..MAX_TARGETS {
            if !self.used_targets[i] {
                self.used_targets[i] = true;
                let t = &ctrl_targets(self.view)[i];
                t.pid.store(pid, Ordering::Release);
                t.suspend_depth.store(0, Ordering::Release);
                t.dict_len.store(0, Ordering::Release);
                t.active.store(1, Ordering::Release);
                return Some(i);
            }
        }
        None
    }

    fn free_target_idx(&mut self, idx: usize) {
        if idx < MAX_TARGETS {
            let t = &ctrl_targets(self.view)[idx];
            t.active.store(0, Ordering::Release);
            t.pid.store(0, Ordering::Release);
            t.suspend_depth.store(0, Ordering::Release);
            t.dict_len.store(0, Ordering::Release);
            self.used_targets[idx] = false;
        }
    }

    fn alloc_slot(&mut self) -> Option<u32> {
        if let Some(id) = self.free_slots.pop() {
            return Some(id);
        }
        if (self.next_slot as usize) < MAX_SLOTS {
            let id = self.next_slot;
            self.next_slot += 1;
            ctrl_hdr(self.view)
                .slot_high_water
                .store(self.next_slot, Ordering::Release);
            return Some(id);
        }
        None
    }

    fn free_slot(&mut self, idx: u32) {
        if (idx as usize) < MAX_SLOTS {
            ctrl_slots(self.view)[idx as usize]
                .state
                .store(SLOT_EMPTY, Ordering::Release);
            self.free_slots.push(idx);
        }
    }

    fn write_slot(&self, idx: u32, blk: &StoredBlock, pid_idx: u16) {
        if (idx as usize) >= MAX_SLOTS {
            return;
        }
        let s = &ctrl_slots(self.view)[idx as usize];
        s.state.store(SLOT_WRITING, Ordering::Release);
        unsafe {
            let sm = s as *const SharedSlot as *mut SharedSlot;
            (*sm).raw_len = blk.len;
            (*sm).va = blk.va;
            (*sm).canary_va = blk.canary_va;
            (*sm).slab_id = blk.slice.slab_id;
            (*sm).slab_off = blk.slice.off;
            (*sm).comp_len = blk.slice.len;
            (*sm).pid_idx = pid_idx;
            (*sm).encoding = blk.encoding as u8;
        }
        s.state.store(SLOT_LIVE, Ordering::Release);
    }

    fn mark_restoring(&self, idx: u32) {
        if (idx as usize) < MAX_SLOTS {
            ctrl_slots(self.view)[idx as usize]
                .state
                .store(SLOT_RESTORING, Ordering::Release);
        }
    }

    fn write_dict(&self, pid_idx: usize, dict: &[u8]) {
        if pid_idx >= MAX_TARGETS {
            return;
        }
        let n = dict.len().min(PREFIX_DICT_BYTES);
        ctrl_dict_mut(self.view, pid_idx)[..n].copy_from_slice(&dict[..n]);
        ctrl_targets(self.view)[pid_idx]
            .dict_len
            .store(n as u32, Ordering::Release);
    }

    fn inc_suspend(&self, pid_idx: usize) {
        if pid_idx < MAX_TARGETS {
            ctrl_targets(self.view)[pid_idx]
                .suspend_depth
                .fetch_add(1, Ordering::AcqRel);
        }
    }

    fn dec_suspend(&self, pid_idx: usize) {
        if pid_idx < MAX_TARGETS {
            ctrl_targets(self.view)[pid_idx]
                .suspend_depth
                .fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for CtrlMem {
    fn drop(&mut self) {
        unsafe {
            if !self.view.is_null() {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.view as *mut c_void,
                });
                self.view = std::ptr::null_mut();
            }
            if !self.sec.is_null() {
                CloseHandle(self.sec);
                self.sec = std::ptr::null_mut();
            }
        }
    }
}

struct GlobalStore {
    slabs: SlabStore,
    ctrl: CtrlMem,
}

// ---------------------------------------------------------------------------
// Per-Target State & Self-Limiting Policy
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct StoredBlock {
    va: u64,
    canary_va: u64,
    cage_base: u64,
    len: u32,
    encoding: Encoding,
    slice: SlabSlice,
    ctrl_slot: u32,
    pass_id: u32,
    compressed_at: Instant,
}

struct FaultStats {
    faults_total: u64,
    blocks_restored_on_fault: u64,
    faults_concurrent_dup: u64,
    faults_unowned: u64,
    other_exceptions: u64,
    fault_restored_bytes: u64,
    thaw_restored_bytes: u64,
    stale_pruned: u64,
    fault_us_sum: u64,
    fault_us_max: u64,
    fault_us_ring: VecDeque<u64>,
    recent_50ms_ts: VecDeque<Instant>,
    last_fault_at: Option<Instant>,
}

impl FaultStats {
    fn new() -> Self {
        Self {
            faults_total: 0,
            blocks_restored_on_fault: 0,
            faults_concurrent_dup: 0,
            faults_unowned: 0,
            other_exceptions: 0,
            fault_restored_bytes: 0,
            thaw_restored_bytes: 0,
            stale_pruned: 0,
            fault_us_sum: 0,
            fault_us_max: 0,
            fault_us_ring: VecDeque::with_capacity(FAULT_US_RING_CAP),
            recent_50ms_ts: VecDeque::with_capacity(256),
            last_fault_at: None,
        }
    }

    fn record_fault_us(&mut self, us: u64) {
        self.fault_us_sum = self.fault_us_sum.saturating_add(us);
        if us > self.fault_us_max {
            self.fault_us_max = us;
        }
        if self.fault_us_ring.len() >= FAULT_US_RING_CAP {
            self.fault_us_ring.pop_front();
        }
        self.fault_us_ring.push_back(us);
    }

    fn reset(&mut self) {
        self.faults_total = 0;
        self.blocks_restored_on_fault = 0;
        self.faults_concurrent_dup = 0;
        self.faults_unowned = 0;
        self.other_exceptions = 0;
        self.fault_restored_bytes = 0;
        self.thaw_restored_bytes = 0;
        self.fault_us_sum = 0;
        self.fault_us_max = 0;
        self.fault_us_ring.clear();
    }
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

struct PolicyState {
    pass_seq: u32,
    first_pass_time: Option<Instant>,
    last_pass_id: u32,
    last_pass_time: Option<Instant>,
    last_pass_compressed_blocks: u64,
    last_pass_refaulted_30s: u64,
    total_stored_at_pass_end: u64,
    total_refaulted_30s: u64,
    last_evaluated_pass_id: u32,
    consec_bad_passes: u32,
    backoff_level: u32,
    next_allowed_pass: Instant,
    passes_executed: u64,
    passes_skipped_backoff: u64,
    passes_skipped_small: u64,
    last_pass_refault_frac: f64,
    last_total_refault_frac: f64,
}

impl PolicyState {
    fn new() -> Self {
        Self {
            pass_seq: 0,
            first_pass_time: None,
            last_pass_id: 0,
            last_pass_time: None,
            last_pass_compressed_blocks: 0,
            last_pass_refaulted_30s: 0,
            total_stored_at_pass_end: 0,
            total_refaulted_30s: 0,
            last_evaluated_pass_id: 0,
            consec_bad_passes: 0,
            backoff_level: 0,
            next_allowed_pass: Instant::now(),
            passes_executed: 0,
            passes_skipped_backoff: 0,
            passes_skipped_small: 0,
            last_pass_refault_frac: 0.0,
            last_total_refault_frac: 0.0,
        }
    }

    fn evaluate_if_ready(&mut self, now: Instant, base_interval_s: u64) -> bool {
        let Some(lp_t) = self.last_pass_time else {
            return false;
        };
        if self.last_pass_id == 0 || self.last_evaluated_pass_id == self.last_pass_id {
            return false;
        }
        let elapsed_s = now.duration_since(lp_t).as_secs_f64();
        let pass_frac = if self.last_pass_compressed_blocks > 0 {
            self.last_pass_refaulted_30s as f64 / self.last_pass_compressed_blocks as f64
        } else {
            0.0
        };
        let total_frac = if self.total_stored_at_pass_end > 0 {
            self.total_refaulted_30s as f64 / self.total_stored_at_pass_end as f64
        } else {
            0.0
        };
        if elapsed_s < 25.0
            && !(elapsed_s >= 10.0 && pass_frac >= 0.75 && self.last_pass_compressed_blocks >= 512)
        {
            return false;
        }
        self.last_evaluated_pass_id = self.last_pass_id;
        self.last_pass_refault_frac = pass_frac;
        self.last_total_refault_frac = total_frac;

        let mut want_auto_thaw_tail = false;
        let big_pass_loss = self.last_pass_compressed_blocks >= 768 && pass_frac >= 0.65;
        let total_loss = self.total_stored_at_pass_end >= 512 && total_frac >= 0.65;

        if big_pass_loss || total_loss {
            self.consec_bad_passes = self.consec_bad_passes.saturating_add(1);
            if self.consec_bad_passes == 1 {
                self.backoff_level = self.backoff_level.max(1);
            } else {
                self.backoff_level = (self.backoff_level + 3).min(7);
            }
            if total_frac >= 0.75 {
                want_auto_thaw_tail = true;
            }
        } else if self.last_pass_compressed_blocks >= 512 && pass_frac >= 0.45 && total_frac >= 0.35
        {
            self.backoff_level = (self.backoff_level + 1).min(7);
        } else if pass_frac < 0.30 && total_frac < 0.35 {
            self.consec_bad_passes = 0;
            self.backoff_level = self.backoff_level.saturating_sub(1);
        }
        let mult = 1u64 << self.backoff_level;
        self.next_allowed_pass = lp_t + Duration::from_secs(base_interval_s.saturating_mul(mult));
        want_auto_thaw_tail
    }
}

struct TargetInner {
    stored: HashMap<u64, StoredBlock>,
    stored_bytes_comp: usize,
    stored_bytes_raw: usize,
    prefix_dict: Option<Arc<Vec<u8>>>,
    recently_restored: HashSet<u64>,
    // key -> (hot_until_pass, fault_strikes)
    hot_temp: HashMap<u64, (u32, u32)>,
    first_seen_pass: HashMap<u64, u32>,
    known_gc_cages: HashSet<usize>,
    stats: FaultStats,
    policy: PolicyState,
    exited: bool,
    detaching: bool,
    last_fault_cage: Option<u64>,
    last_fault_va: u64,
    interaction_until: Option<Instant>,
    thaw_active: bool,
    compress_active: bool,
    thaw_last: ThawReport,
}

struct Target {
    hproc: HANDLE,
    ctrl_idx: usize,
    thaw_requested: AtomicBool,
    mu: Mutex<TargetInner>,
    state_cv: Condvar,
}

unsafe impl Send for Target {}
unsafe impl Sync for Target {}

impl Drop for Target {
    fn drop(&mut self) {
        if !self.hproc.is_null() {
            unsafe {
                CloseHandle(self.hproc);
            }
            self.hproc = std::ptr::null_mut();
        }
    }
}

struct AllocInfo {
    ab: usize,
    alloc_prot: u32,
    reserved: usize,
    rw_regions: usize,
    aligned_128k: usize,
    rw_ranges: Vec<(usize, usize)>,
}

impl AllocInfo {
    fn is_gc_cage_heuristic(&self) -> bool {
        if self.alloc_prot != PAGE_NOACCESS
            || self.rw_regions == 0
            || self.reserved < ONE_GIB
            || (self.ab & (FOUR_GIB - 1)) != 0
        {
            return false;
        }
        if self.reserved == FOUR_GIB {
            self.aligned_128k * 100 >= self.rw_regions * 80
        } else {
            self.aligned_128k == self.rw_regions
        }
    }

    fn is_oilpan_cage(&self) -> bool {
        self.reserved > FOUR_GIB
    }
}

struct CandidateSlot {
    key: u64,
    va: u64,
    len: usize,
    canary_va: u64,
    cage_base: u64,
}

unsafe fn enumerate_gc_slots(
    hproc: HANDLE,
    block_bytes: usize,
    skip_oilpan: bool,
    known_gc: &mut HashSet<usize>,
) -> Vec<CandidateSlot> {
    let mut allocs: HashMap<usize, AllocInfo> = HashMap::new();
    let mut addr: usize = 0;
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let mbi_sz = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

    while VirtualQueryEx(hproc, addr as *const c_void, &mut mbi, mbi_sz) == mbi_sz {
        let base = mbi.BaseAddress as usize;
        let end = base.saturating_add(mbi.RegionSize);
        if end <= addr {
            break;
        }
        addr = end;
        if mbi.State == MEM_FREE || mbi.Type != MEM_PRIVATE {
            continue;
        }
        let ab = mbi.AllocationBase as usize;
        let st = allocs.entry(ab).or_insert_with(|| AllocInfo {
            ab,
            alloc_prot: mbi.AllocationProtect,
            reserved: 0,
            rw_regions: 0,
            aligned_128k: 0,
            rw_ranges: Vec::new(),
        });
        st.reserved = st.reserved.saturating_add(mbi.RegionSize);
        if mbi.State == MEM_COMMIT
            && (mbi.Protect & 0xFF) == PAGE_READWRITE
            && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
        {
            st.rw_regions += 1;
            if (base & (SPAN_128K - 1)) == 0 {
                st.aligned_128k += 1;
            }
            st.rw_ranges.push((base, mbi.RegionSize));
        }
    }

    known_gc.retain(|ab| allocs.contains_key(ab));
    for (&ab, st) in &allocs {
        if !known_gc.contains(&ab) && st.is_gc_cage_heuristic() {
            known_gc.insert(ab);
        }
    }

    let mut slots = Vec::new();
    let mut ws_buf: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = Vec::with_capacity(4096);

    for st in allocs.values() {
        if !known_gc.contains(&st.ab) {
            continue;
        }
        if skip_oilpan && st.is_oilpan_cage() {
            continue;
        }
        for &(base, size) in &st.rw_ranges {
            if size < block_bytes.saturating_sub(PAGE_SZ) {
                continue;
            }
            let region_end = base + size;
            let mut slot = base & !(block_bytes - 1);
            let mut cand_in_region = Vec::new();

            while slot < region_end {
                let slot_end = slot + block_bytes;
                let canary = slot & !(SPAN_128K - 1);
                let (va, len) = if slot == canary {
                    (slot + PAGE_SZ, block_bytes - PAGE_SZ)
                } else {
                    (slot, block_bytes)
                };
                if va >= base && va + len <= region_end && slot_end <= region_end {
                    let canary_ok = if canary >= base && canary + PAGE_SZ <= region_end {
                        true
                    } else {
                        query_mbi(hproc, canary as u64).is_some_and(|m| m.State == MEM_COMMIT)
                    };
                    if canary_ok {
                        cand_in_region.push((slot as u64, va as u64, len, canary as u64));
                    }
                }
                slot += block_bytes;
            }
            if cand_in_region.is_empty() {
                continue;
            }

            let total_pages = size / PAGE_SZ;
            let mut resident_bitmap = vec![false; total_pages];
            let mut off = 0usize;
            while off < total_pages {
                let n = (total_pages - off).min(4096);
                ws_buf.clear();
                for k in 0..n {
                    let mut e: PSAPI_WORKING_SET_EX_INFORMATION = std::mem::zeroed();
                    e.VirtualAddress = (base + (off + k) * PAGE_SZ) as *mut c_void;
                    ws_buf.push(e);
                }
                let cb = (n * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
                if K32QueryWorkingSetEx(hproc, ws_buf.as_mut_ptr() as *mut c_void, cb) != 0 {
                    for (k, e) in ws_buf.iter().enumerate() {
                        let flags = e.VirtualAttributes.Flags;
                        let valid = (flags & 1) != 0;
                        let share_cnt = (flags >> 1) & 7;
                        let locked_or_large = ((flags >> 22) & 3) != 0;
                        if valid && share_cnt <= 1 && !locked_or_large {
                            resident_bitmap[off + k] = true;
                        }
                    }
                }
                off += n;
            }
            for (key, va, len, canary) in cand_in_region {
                let p0 = (va as usize - base) / PAGE_SZ;
                let np = len / PAGE_SZ;
                let res_cnt = resident_bitmap[p0..p0 + np].iter().filter(|&&b| b).count();
                if res_cnt * 2 >= np {
                    slots.push(CandidateSlot {
                        key,
                        va,
                        len,
                        canary_va: canary,
                        cage_base: st.ab as u64,
                    });
                }
            }
        }
    }
    slots
}

// ---------------------------------------------------------------------------
// LiveCryoRuntime (Fixed Long-Lived Threads + Persistent Pools)
// ---------------------------------------------------------------------------

enum ThawTask {
    Thaw {
        target: Arc<Target>,
        cage_filter: Option<u64>,
    },
    Shutdown,
}

enum CompressTask {
    Compress {
        target: Arc<Target>,
        respect_policy: bool,
    },
    Shutdown,
}

struct LiveCryoRuntime {
    cfg: LiveCryoConfig,
    dbg: HANDLE,
    store: Mutex<GlobalStore>,
    targets: RwLock<HashMap<u32, Arc<Target>>>,
    stop: AtomicBool,
    watchdog_needs_repair: AtomicBool,
    thaw_queue: (Mutex<VecDeque<ThawTask>>, Condvar),
    compress_queue: (Mutex<VecDeque<CompressTask>>, Condvar),
    spawn_watchdog: Arc<dyn Fn() + Send + Sync>,
    start_time: Instant,
}

unsafe impl Send for LiveCryoRuntime {}
unsafe impl Sync for LiveCryoRuntime {}

impl LiveCryoRuntime {
    fn lock_store(&self) -> std::sync::MutexGuard<'_, GlobalStore> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn enqueue_thaw(&self, target: Arc<Target>, cage_filter: Option<u64>) -> bool {
        target.thaw_requested.store(true, Ordering::Release);
        {
            let mut g = target.mu.lock().unwrap_or_else(|e| e.into_inner());
            g.interaction_until = Some(Instant::now() + Duration::from_secs(6));
            if g.exited || g.stored.is_empty() || g.thaw_active {
                return false;
            }
            g.thaw_active = true;
            g.thaw_last = ThawReport {
                active: true,
                done: false,
                ..Default::default()
            };
        }
        let (lk, cv) = &self.thaw_queue;
        let mut q = lk.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(ThawTask::Thaw {
            target,
            cage_filter,
        });
        cv.notify_one();
        true
    }

    fn enqueue_compress(&self, target: Arc<Target>, respect_policy: bool) -> bool {
        if self.watchdog_needs_repair.load(Ordering::Acquire) {
            return false;
        }
        {
            let mut g = target.mu.lock().unwrap_or_else(|e| e.into_inner());
            if g.exited || g.detaching || g.thaw_active || g.compress_active {
                return false;
            }
            if respect_policy && Instant::now() < g.policy.next_allowed_pass {
                g.policy.passes_skipped_backoff += 1;
                return false;
            }
            g.compress_active = true;
        }
        target.thaw_requested.store(false, Ordering::Release);
        let (lk, cv) = &self.compress_queue;
        let mut q = lk.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(CompressTask::Compress {
            target,
            respect_policy,
        });
        cv.notify_one();
        true
    }
}

fn compact_all_slabs(rt: &Arc<LiveCryoRuntime>) {
    let sparse_ids = {
        let gs = rt.lock_store();
        if gs.slabs.require_watchdog && gs.slabs.wd.is_none() {
            return;
        }
        let alloc = gs.slabs.allocated_bytes;
        let live = gs.slabs.total_live_bytes;
        if alloc <= live + 4 * 1024 * 1024 || live * 100 >= alloc * 75 {
            return;
        }
        gs.slabs.sparse_slab_ids()
    };
    if sparse_ids.is_empty() {
        return;
    }
    let targets: Vec<Arc<Target>> = rt
        .targets
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    let mut tmp = vec![0u8; 65536];
    for t in targets {
        let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        if g.exited || g.detaching || g.thaw_active {
            continue;
        }
        let keys: Vec<u64> = g
            .stored
            .iter()
            .filter(|(_, b)| sparse_ids.contains(&b.slice.slab_id))
            .map(|(&k, _)| k)
            .collect();
        if keys.is_empty() {
            continue;
        }
        let mut gs = rt.lock_store();
        for k in keys {
            let Some(blk) = g.stored.get_mut(&k) else {
                continue;
            };
            let old_slice = blk.slice;
            let Some(src) = gs.slabs.read_slice(old_slice) else {
                continue;
            };
            let len = src.len();
            if tmp.len() < len {
                tmp.resize(len, 0);
            }
            tmp[..len].copy_from_slice(src);
            let new_slice = match gs.slabs.alloc_copy(&tmp[..len]) {
                Ok(sl) => sl,
                Err(SlabAllocErr::WatchdogLost) => {
                    rt.watchdog_needs_repair.store(true, Ordering::Release);
                    return;
                }
                Err(_) => return,
            };
            let old_slot = blk.ctrl_slot;
            blk.slice = new_slice;
            if let Some(new_slot) = gs.ctrl.alloc_slot() {
                blk.ctrl_slot = new_slot;
                gs.ctrl.write_slot(new_slot, blk, t.ctrl_idx as u16);
                gs.ctrl.free_slot(old_slot);
            } else {
                gs.ctrl.write_slot(old_slot, blk, t.ctrl_idx as u16);
            }
            gs.slabs.free_slice(old_slice);
        }
    }
}

fn run_micro_batched_thaw(
    rt: &Arc<LiveCryoRuntime>,
    target: &Arc<Target>,
    cage_filter: Option<u64>,
) {
    let t_wall = Instant::now();
    let Some(api) = nt_api() else {
        let mut g = target.mu.lock().unwrap_or_else(|e| e.into_inner());
        g.thaw_active = false;
        target.state_cv.notify_all();
        return;
    };
    let block_bytes = rt.cfg.block_bytes;
    let batch_blocks = ((rt.cfg.thaw_batch_mb * 1024 * 1024) / block_bytes).max(16);
    let base_pace_ms = rt.cfg.thaw_pace_ms;

    let mut total_restored_blocks = 0usize;
    let mut total_skipped_stale = 0usize;
    let mut total_restored_bytes = 0u64;
    let mut batches = 0usize;
    let mut max_suspend_ms = 0.0f64;
    let mut sum_suspend_ms = 0.0f64;

    let Some(raw_stage) = VirtBuf::try_new(batch_blocks * block_bytes) else {
        let mut g = target.mu.lock().unwrap_or_else(|e| e.into_inner());
        g.thaw_active = false;
        target.state_cv.notify_all();
        return;
    };

    loop {
        let (batch_items, dict_arc, recently_faulted) = {
            let g = target.mu.lock().unwrap_or_else(|e| e.into_inner());
            if g.exited || g.stored.is_empty() {
                break;
            }
            let pref_cage = cage_filter.or(g.last_fault_cage);
            let focus_va = g.last_fault_va;
            let recent_fault = g
                .stats
                .last_fault_at
                .is_some_and(|t| t.elapsed() < Duration::from_millis(80));
            let mut cands: Vec<(u64, StoredBlock)> = g
                .stored
                .iter()
                .filter(|(_, b)| cage_filter.map_or(true, |cf| b.cage_base == cf))
                .map(|(&k, &b)| (k, b))
                .collect();
            if cands.is_empty() {
                break;
            }
            cands.sort_unstable_by_key(|(_, b)| {
                let prio = if Some(b.cage_base) == pref_cage {
                    0u8
                } else {
                    1u8
                };
                let dist = if prio == 0 && focus_va != 0 {
                    b.va.abs_diff(focus_va) >> 20
                } else {
                    0
                };
                (prio, dist, b.cage_base, b.va)
            });
            let cur_cap = if recent_fault {
                batch_blocks.min((4 * 1024 * 1024 / block_bytes).max(16))
            } else {
                batch_blocks
            };
            cands.truncate(cur_cap);
            cands.sort_unstable_by_key(|(_, b)| b.va);
            let gs = rt.lock_store();
            let mut items = Vec::with_capacity(cands.len());
            for (k, b) in cands {
                if let Some(src) = gs.slabs.read_slice(b.slice) {
                    items.push((k, b, src.to_vec()));
                }
            }
            (items, g.prefix_dict.clone(), recent_fault)
        };
        if batch_items.is_empty() {
            break;
        }

        let n = batch_items.len();
        let mut stage_offs: Vec<usize> = Vec::with_capacity(n);
        let mut cur_stage = 0usize;
        for (_, blk, _) in &batch_items {
            stage_offs.push(cur_stage);
            cur_stage += blk.len as usize;
        }

        let ok_flags: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
        let next_i = AtomicUsize::new(0);
        let raw_ptr = raw_stage.ptr as usize;
        let dict_ref = dict_arc.as_deref().map(|v| v.as_slice());
        let dec_threads = 12usize.min(n);

        restore_pool().scope(|sc| {
            let items_ref = &batch_items;
            let offs_ref = &stage_offs;
            let ni = &next_i;
            let fl = &ok_flags;
            for _ in 0..dec_threads {
                sc.spawn(move |_| {
                    let mut dec = DecompCtx::new();
                    loop {
                        let i = ni.fetch_add(1, Ordering::Relaxed);
                        if i >= items_ref.len() {
                            break;
                        }
                        let (_, blk, ref comp) = items_ref[i];
                        let dst = unsafe {
                            std::slice::from_raw_parts_mut(
                                (raw_ptr as *mut u8).add(offs_ref[i]),
                                blk.len as usize,
                            )
                        };
                        if dec.decompress_into(blk.encoding, comp, dst, dict_ref) {
                            fl[i].store(true, Ordering::Release);
                        }
                    }
                });
            }
        });

        let mut to_free_slices: Vec<SlabSlice> = Vec::with_capacity(n);
        let t_sus = Instant::now();
        {
            let mut g = target.mu.lock().unwrap_or_else(|e| e.into_inner());
            if g.exited {
                break;
            }
            {
                let gs = rt.lock_store();
                gs.ctrl.inc_suspend(target.ctrl_idx);
            }
            let st_sus = unsafe { (api.suspend)(target.hproc) };
            if st_sus == 0 {
                let mut mbi_cache = MbiCache::new();
                let mut runs: Vec<(u64, usize, usize, usize, usize)> = Vec::with_capacity(n / 2 + 1);
                let mut stale_slots: Vec<u32> = Vec::new();
                let mut pos = 0usize;
                while pos < n {
                    if !ok_flags[pos].load(Ordering::Acquire)
                        || !g.stored.contains_key(&batch_items[pos].0)
                    {
                        pos += 1;
                        continue;
                    }
                    let blk0 = &batch_items[pos].1;
                    let (c_ok, v_ok) = unsafe {
                        (
                            mbi_cache.state_of(target.hproc, blk0.canary_va) == Some(MEM_COMMIT),
                            mbi_cache.state_of(target.hproc, blk0.va) == Some(MEM_RESERVE),
                        )
                    };
                    if !c_ok || !v_ok {
                        if let Some(stale) = g.stored.remove(&batch_items[pos].0) {
                            g.stored_bytes_comp =
                                g.stored_bytes_comp.saturating_sub(stale.slice.len as usize);
                            g.stored_bytes_raw =
                                g.stored_bytes_raw.saturating_sub(stale.len as usize);
                            g.stats.stale_pruned += 1;
                            total_skipped_stale += 1;
                            stale_slots.push(stale.ctrl_slot);
                            to_free_slices.push(stale.slice);
                        }
                        pos += 1;
                        continue;
                    }
                    let start_va = blk0.va;
                    let start_off = stage_offs[pos];
                    let mut end_va = start_va + blk0.len as u64;
                    let mut run_len = blk0.len as usize;
                    let mut end_pos = pos + 1;
                    while end_pos < n {
                        let (k_e, blk_e, _) = &batch_items[end_pos];
                        if !ok_flags[end_pos].load(Ordering::Acquire)
                            || blk_e.va != end_va
                            || blk_e.canary_va != blk0.canary_va
                            || !g.stored.contains_key(k_e)
                        {
                            break;
                        }
                        let v_e = unsafe {
                            mbi_cache.state_of(target.hproc, blk_e.va) == Some(MEM_RESERVE)
                        };
                        if !v_e {
                            break;
                        }
                        run_len += blk_e.len as usize;
                        end_va += blk_e.len as u64;
                        end_pos += 1;
                    }
                    runs.push((start_va, start_off, run_len, pos, end_pos));
                    pos = end_pos;
                }

                // Mark SLOT_RESTORING inside suspend right before commit_and_write so a kill
                // mid-write restores cleanly and a kill before commit skips safely.
                {
                    let mut gs = rt.lock_store();
                    for cs in stale_slots {
                        gs.ctrl.free_slot(cs);
                    }
                    for &(_, _, _, pos_s, pos_e) in &runs {
                        for idx in pos_s..pos_e {
                            gs.ctrl.mark_restoring(batch_items[idx].1.ctrl_slot);
                        }
                    }
                }

                let run_ok: Vec<AtomicBool> =
                    (0..runs.len()).map(|_| AtomicBool::new(false)).collect();
                let wr_threads = if runs.len() >= 16 {
                    8usize.min(runs.len())
                } else {
                    1
                };
                if wr_threads == 1 {
                    for (ri, &(start_va, start_off, run_len, _, _)) in runs.iter().enumerate() {
                        let slice_ref = &raw_stage.as_slice()[start_off..start_off + run_len];
                        if unsafe { commit_and_write(target.hproc, start_va, slice_ref) } {
                            run_ok[ri].store(true, Ordering::Relaxed);
                        }
                    }
                } else {
                    let next_r = AtomicUsize::new(0);
                    let h_u = target.hproc as usize;
                    restore_pool().scope(|sc| {
                        let rr = &runs;
                        let ro = &run_ok;
                        let nr = &next_r;
                        for _ in 0..wr_threads {
                            sc.spawn(move |_| {
                                let h = h_u as HANDLE;
                                loop {
                                    let ri = nr.fetch_add(1, Ordering::Relaxed);
                                    if ri >= rr.len() {
                                        break;
                                    }
                                    let (start_va, start_off, run_len, _, _) = rr[ri];
                                    let slice_ref = unsafe {
                                        std::slice::from_raw_parts(
                                            (raw_ptr as *const u8).add(start_off),
                                            run_len,
                                        )
                                    };
                                    if unsafe { commit_and_write(h, start_va, slice_ref) } {
                                        ro[ri].store(true, Ordering::Release);
                                    }
                                }
                            });
                        }
                    });
                }

                // Mark SLOT_EMPTY BEFORE NtResumeProcess so the target can NEVER resume and
                // write fresh data while a slot is still marked SLOT_RESTORING!
                let mut done_slots: Vec<u32> = Vec::with_capacity(n);
                for (ri, &(_, _, _, pos_s, pos_e)) in runs.iter().enumerate() {
                    if run_ok[ri].load(Ordering::Acquire) {
                        for idx in pos_s..pos_e {
                            let key = batch_items[idx].0;
                            if let Some(rm) = g.stored.remove(&key) {
                                g.stored_bytes_comp =
                                    g.stored_bytes_comp.saturating_sub(rm.slice.len as usize);
                                g.stored_bytes_raw =
                                    g.stored_bytes_raw.saturating_sub(rm.len as usize);
                                g.recently_restored.insert(key);
                                total_restored_blocks += 1;
                                total_restored_bytes += rm.len as u64;
                                g.stats.thaw_restored_bytes += rm.len as u64;
                                done_slots.push(rm.ctrl_slot);
                                to_free_slices.push(rm.slice);
                            }
                        }
                    }
                }
                {
                    let mut gs = rt.lock_store();
                    for cs in done_slots {
                        gs.ctrl.free_slot(cs);
                    }
                }
                unsafe {
                    let _ = (api.resume)(target.hproc);
                }
            }
            {
                let gs = rt.lock_store();
                gs.ctrl.dec_suspend(target.ctrl_idx);
            }
        }
        let s_ms = t_sus.elapsed().as_secs_f64() * 1000.0;
        if !to_free_slices.is_empty() {
            let mut gs = rt.lock_store();
            for sl in to_free_slices {
                gs.slabs.free_slice(sl);
            }
        }
        max_suspend_ms = max_suspend_ms.max(s_ms);
        sum_suspend_ms += s_ms;
        batches += 1;

        let pace = if recently_faulted {
            base_pace_ms.max(2)
        } else {
            base_pace_ms
        };
        if pace > 0 {
            std::thread::sleep(Duration::from_millis(pace));
        }
    }

    drop(raw_stage);

    {
        let mut g = target.mu.lock().unwrap_or_else(|e| e.into_inner());
        if g.stored.is_empty() {
            g.recently_restored.clear();
        }
        g.thaw_active = false;
        g.thaw_last = ThawReport {
            active: false,
            done: true,
            restored_blocks: total_restored_blocks,
            skipped_stale: total_skipped_stale,
            restored_mb: total_restored_bytes as f64 / (1024.0 * 1024.0),
            batches,
            wall_ms: t_wall.elapsed().as_secs_f64() * 1000.0,
            max_suspend_ms,
            sum_suspend_ms,
        };
    }
    target.state_cv.notify_all();
    compact_all_slabs(rt);
}

fn fault_loop_thread(rt: Arc<LiveCryoRuntime>) {
    let Some(api) = nt_api() else { return };
    let dbg = rt.dbg;
    let block_bytes = rt.cfg.block_bytes;
    let mask = !((block_bytes as u64) - 1);
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    }
    let mut decomp = DecompCtx::new();
    let mut comp_buf = vec![0u8; 1536 * 1024];
    let mut out_buf = vec![0u8; 1536 * 1024];
    let mut picked: Vec<(u64, StoredBlock)> = Vec::with_capacity(48);
    let mut comp_ranges: Vec<(usize, usize)> = Vec::with_capacity(48);
    let mut wsc: DbgUiWaitStateChange = unsafe { std::mem::zeroed() };
    let timeout_100ns: i64 = -2_500_000; // 250 ms wakeup for clean shutdown

    while !rt.stop.load(Ordering::Relaxed) {
        let st = unsafe { (api.wait_dbg)(dbg, 0, &timeout_100ns, &mut wsc) };
        if st == STATUS_TIMEOUT {
            continue;
        }
        if st != 0 {
            break;
        }
        let mut cont = DBG_CONTINUE;
        let mut already_continued = false;
        let pid = wsc.app_client_id.unique_process as u32;

        unsafe {
            match wsc.new_state {
                DBG_CREATE_THREAD | DBG_LOAD_DLL | DBG_CREATE_PROCESS => {
                    close_debug_event_handles(&wsc);
                }
                DBG_EXIT_PROCESS => {
                    let target_opt = rt
                        .targets
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&pid)
                        .cloned();
                    if let Some(t) = target_opt {
                        let mut to_free = Vec::new();
                        {
                            let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
                            g.exited = true;
                            for (_, blk) in g.stored.drain() {
                                to_free.push((blk.slice, blk.ctrl_slot));
                            }
                            g.stored_bytes_comp = 0;
                            g.stored_bytes_raw = 0;
                            g.recently_restored.clear();
                        }
                        {
                            let mut gs = rt.lock_store();
                            for (sl, cs) in to_free {
                                gs.ctrl.free_slot(cs);
                                gs.slabs.free_slice(sl);
                            }
                            gs.ctrl.free_target_idx(t.ctrl_idx);
                        }
                        t.state_cv.notify_all();
                    }
                    (api.cont_dbg)(dbg, &wsc.app_client_id, DBG_CONTINUE);
                    continue;
                }
                DBG_EXCEPTION_STATE_CHANGE
                | DBG_BREAKPOINT_STATE_CHANGE
                | DBG_SINGLE_STEP_STATE_CHANGE => {
                    let er = std::ptr::read_unaligned(
                        wsc.state_info.as_ptr() as *const ExceptionRecord64,
                    );
                    let target_opt = rt
                        .targets
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&pid)
                        .cloned();
                    if let Some(t) = target_opt {
                        if er.exception_code == EXCEPTION_ACCESS_VIOLATION
                            && er.number_parameters >= 2
                        {
                            let fva = er.exception_information[1];
                            let key = fva & mask;
                            let t0 = Instant::now();
                            let mut trigger_burst_cage: Option<u64> = None;

                            {
                                let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
                                if g.stored.contains_key(&key) {
                                    let now = Instant::now();
                                    let mut rate_50ms = 0usize;
                                    let n_blocks = match rt.cfg.fault_ahead {
                                        FaultAheadMode::Blocks(n) => n.max(1),
                                        FaultAheadMode::Adaptive => {
                                            while let Some(&ts) = g.stats.recent_50ms_ts.front() {
                                                if now.duration_since(ts) > Duration::from_millis(50)
                                                {
                                                    g.stats.recent_50ms_ts.pop_front();
                                                } else {
                                                    break;
                                                }
                                            }
                                            rate_50ms = g.stats.recent_50ms_ts.len();
                                            if g.thaw_active || rate_50ms >= 16 {
                                                (1024 * 1024) / block_bytes
                                            } else if rate_50ms >= 6 {
                                                V8_PAGE_256K / block_bytes
                                            } else if rate_50ms >= 2 {
                                                SPAN_128K / block_bytes
                                            } else {
                                                1
                                            }
                                        }
                                    };

                                    let win_base = if n_blocks >= (SPAN_128K / block_bytes) {
                                        let wb = (n_blocks * block_bytes) as u64;
                                        key & !(wb - 1)
                                    } else {
                                        key
                                    };

                                    picked.clear();
                                    for k_i in 0..n_blocks {
                                        let k = win_base + (k_i * block_bytes) as u64;
                                        if let Some(blk) = g.stored.remove(&k) {
                                            g.stored_bytes_comp = g
                                                .stored_bytes_comp
                                                .saturating_sub(blk.slice.len as usize);
                                            g.stored_bytes_raw = g
                                                .stored_bytes_raw
                                                .saturating_sub(blk.len as usize);
                                            picked.push((k, blk));
                                        }
                                    }
                                    picked.sort_unstable_by_key(|(_, b)| b.va);

                                    // Zero-allocation copy of compressed slices into thread-local comp_buf
                                    comp_ranges.clear();
                                    let mut comp_cursor = 0usize;
                                    let mut copy_ok = true;
                                    {
                                        let gs = rt.lock_store();
                                        for (_, blk) in &picked {
                                            gs.ctrl.mark_restoring(blk.ctrl_slot);
                                            if let Some(src) = gs.slabs.read_slice(blk.slice) {
                                                let end = comp_cursor + src.len();
                                                if end > comp_buf.len() {
                                                    comp_buf.resize(end, 0);
                                                }
                                                comp_buf[comp_cursor..end].copy_from_slice(src);
                                                comp_ranges.push((comp_cursor, end));
                                                comp_cursor = end;
                                            } else {
                                                copy_ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    let dict_arc = g.prefix_dict.clone();
                                    let dict_ref = dict_arc.as_deref().map(|v| v.as_slice());

                                    let mut all_ok = copy_ok && !picked.is_empty();
                                    let primary_cage = picked.first().map_or(0, |(_, b)| b.cage_base);
                                    let total_out: usize =
                                        picked.iter().map(|(_, b)| b.len as usize).sum();
                                    if all_ok && total_out > out_buf.len() {
                                        out_buf.resize(total_out, 0);
                                    }
                                    if all_ok && picked.len() >= 8 {
                                        use rayon::prelude::*;
                                        let mut offsets: Vec<(usize, usize)> =
                                            Vec::with_capacity(picked.len());
                                        let mut off = 0usize;
                                        for (_, blk) in &picked {
                                            let len = blk.len as usize;
                                            offsets.push((off, len));
                                            off += len;
                                        }
                                        let out_addr = out_buf.as_mut_ptr() as usize;
                                        let comp_slice = comp_buf.as_slice();
                                        let ok_flag = AtomicBool::new(true);
                                        restore_pool().install(|| {
                                            picked.par_iter().enumerate().for_each_init(
                                                DecompCtx::new,
                                                |dctx, (idx, (_, blk))| {
                                                    if !ok_flag.load(Ordering::Relaxed) {
                                                        return;
                                                    }
                                                    let (cs, ce) = comp_ranges[idx];
                                                    let (oo, olen) = offsets[idx];
                                                    let dst = std::slice::from_raw_parts_mut(
                                                        (out_addr + oo) as *mut u8,
                                                        olen,
                                                    );
                                                    if !dctx.decompress_into(
                                                        blk.encoding,
                                                        &comp_slice[cs..ce],
                                                        dst,
                                                        dict_ref,
                                                    ) {
                                                        ok_flag.store(false, Ordering::Relaxed);
                                                    }
                                                },
                                            );
                                        });
                                        all_ok = ok_flag.load(Ordering::Acquire);
                                        let mut pos = 0usize;
                                        while all_ok && pos < picked.len() {
                                            let start_va = picked[pos].1.va;
                                            let run_off = offsets[pos].0;
                                            let mut end_va = start_va;
                                            let mut run_len = 0usize;
                                            while pos < picked.len() && picked[pos].1.va == end_va {
                                                let l = picked[pos].1.len as usize;
                                                end_va += l as u64;
                                                run_len += l;
                                                pos += 1;
                                            }
                                            if !commit_and_write(
                                                t.hproc,
                                                start_va,
                                                &out_buf[run_off..run_off + run_len],
                                            ) {
                                                all_ok = false;
                                                break;
                                            }
                                        }
                                    } else {
                                        let mut pos = 0usize;
                                        while all_ok && pos < picked.len() {
                                            let start_va = picked[pos].1.va;
                                            let mut end_va = start_va;
                                            let mut cur = 0usize;
                                            let mut end_pos = pos;
                                            while end_pos < picked.len()
                                                && picked[end_pos].1.va == end_va
                                            {
                                                let len = picked[end_pos].1.len as usize;
                                                if cur + len > out_buf.len() {
                                                    break;
                                                }
                                                let (cs, ce) = comp_ranges[end_pos];
                                                if !decomp.decompress_into(
                                                    picked[end_pos].1.encoding,
                                                    &comp_buf[cs..ce],
                                                    &mut out_buf[cur..cur + len],
                                                    dict_ref,
                                                ) {
                                                    all_ok = false;
                                                    break;
                                                }
                                                cur += len;
                                                end_va += len as u64;
                                                end_pos += 1;
                                            }
                                            if !all_ok
                                                || cur == 0
                                                || !commit_and_write(t.hproc, start_va, &out_buf[..cur])
                                            {
                                                all_ok = false;
                                                break;
                                            }
                                            pos = end_pos;
                                        }
                                    }

                                    // Free slots & slabs BEFORE NtDebugContinue!
                                    {
                                        let mut gs = rt.lock_store();
                                        for (_, blk) in &picked {
                                            gs.ctrl.free_slot(blk.ctrl_slot);
                                            gs.slabs.free_slice(blk.slice);
                                        }
                                        ctrl_hdr(gs.ctrl.view)
                                            .faults_total
                                            .fetch_add(1, Ordering::Relaxed);
                                    }

                                    let us = t0.elapsed().as_micros() as u64;
                                    if all_ok {
                                        let past_settle =
                                            g.policy.first_pass_time.is_some_and(|ft| {
                                                now.duration_since(ft) >= Duration::from_secs(12)
                                            });
                                        let is_interactive = g
                                            .interaction_until
                                            .is_some_and(|until| now < until);
                                        let in_gc_burst = past_settle
                                            && !is_interactive
                                            && g.stats.recent_50ms_ts.len() >= 150;
                                        let pass_seq = g.policy.pass_seq;
                                        let lp_id = g.policy.last_pass_id;
                                        let lp_t = g.policy.last_pass_time;

                                        for (pk, blk) in &picked {
                                            g.recently_restored.insert(*pk);
                                            g.stats.fault_restored_bytes += blk.len as u64;
                                            if blk.pass_id == lp_id
                                                && now.duration_since(blk.compressed_at)
                                                    <= Duration::from_secs(30)
                                            {
                                                g.policy.last_pass_refaulted_30s += 1;
                                            }
                                            if lp_t.is_some_and(|lt| {
                                                now.duration_since(lt) <= Duration::from_secs(30)
                                            }) {
                                                g.policy.total_refaulted_30s += 1;
                                            }
                                            if rt.cfg.hot_passes > 0
                                                && (!in_gc_burst || is_interactive)
                                                && (g.hot_temp.len() < MAX_HOT_TEMP_KEYS
                                                    || g.hot_temp.contains_key(pk))
                                            {
                                                let base_ttl = if is_interactive || g.thaw_active {
                                                    rt.cfg.scroll_hot_passes
                                                } else {
                                                    rt.cfg.hot_passes
                                                };
                                                let e = g.hot_temp.entry(*pk).or_insert((0, 0));
                                                e.1 = e.1.saturating_add(1);
                                                let mult = 1u32 << (e.1 - 1).min(3);
                                                let until =
                                                    pass_seq.saturating_add(base_ttl.saturating_mul(mult));
                                                if until > e.0 {
                                                    e.0 = until;
                                                }
                                            }
                                        }

                                        g.last_fault_cage = Some(primary_cage);
                                        g.last_fault_va = fva;
                                        g.stats.faults_total += 1;
                                        g.stats.blocks_restored_on_fault += picked.len() as u64;
                                        g.stats.record_fault_us(us);
                                        g.stats.recent_50ms_ts.push_back(now);
                                        g.stats.last_fault_at = Some(now);
                                        if rt.cfg.burst_thaw_rate > 0
                                            && rate_50ms >= rt.cfg.burst_thaw_rate
                                            && !g.thaw_active
                                            && !g.stored.is_empty()
                                        {
                                            trigger_burst_cage = Some(primary_cage);
                                        }
                                        cont = DBG_CONTINUE;
                                    } else {
                                        g.stats.faults_unowned += 1;
                                        cont = DBG_EXCEPTION_NOT_HANDLED;
                                    }
                                } else if g.recently_restored.contains(&key) {
                                    if let Some(mbi) = query_mbi(t.hproc, fva) {
                                        if mbi.State == MEM_COMMIT
                                            && (mbi.Protect & 0xFF) == PAGE_READWRITE
                                        {
                                            g.stats.faults_concurrent_dup += 1;
                                            cont = DBG_CONTINUE;
                                        } else {
                                            g.stats.faults_unowned += 1;
                                            cont = DBG_EXCEPTION_NOT_HANDLED;
                                        }
                                    } else {
                                        g.stats.faults_unowned += 1;
                                        cont = DBG_EXCEPTION_NOT_HANDLED;
                                    }
                                } else {
                                    g.stats.faults_unowned += 1;
                                    cont = DBG_EXCEPTION_NOT_HANDLED;
                                }
                                (api.cont_dbg)(dbg, &wsc.app_client_id, cont);
                                already_continued = true;
                            }
                            if let Some(cage) = trigger_burst_cage {
                                rt.enqueue_thaw(t.clone(), Some(cage));
                            }
                        } else {
                            t.mu.lock().unwrap_or_else(|e| e.into_inner()).stats.other_exceptions +=
                                1;
                            cont = DBG_EXCEPTION_NOT_HANDLED;
                        }
                    } else {
                        cont = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                _ => {}
            }
            if !already_continued {
                (api.cont_dbg)(dbg, &wsc.app_client_id, cont);
            }
        }
    }
}

unsafe fn prune_stale(rt: &Arc<LiveCryoRuntime>, t: &Arc<Target>) -> usize {
    let keys: Vec<(u64, u64, u64)> = {
        let g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        g.stored
            .iter()
            .map(|(&k, b)| (k, b.va, b.canary_va))
            .collect()
    };
    let mut dead = Vec::new();
    let mut mbi = MbiCache::new();
    for (k, va, canary) in keys {
        let c_ok = mbi.state_of(t.hproc, canary) == Some(MEM_COMMIT);
        let b_resv = mbi.state_of(t.hproc, va) == Some(MEM_RESERVE);
        if !c_ok || !b_resv {
            dead.push(k);
        }
    }
    let n = dead.len();
    if n > 0 {
        let mut to_free = Vec::with_capacity(n);
        {
            let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
            for k in dead {
                if let Some(blk) = g.stored.remove(&k) {
                    g.stored_bytes_comp =
                        g.stored_bytes_comp.saturating_sub(blk.slice.len as usize);
                    g.stored_bytes_raw = g.stored_bytes_raw.saturating_sub(blk.len as usize);
                    to_free.push((blk.slice, blk.ctrl_slot));
                }
            }
            g.stats.stale_pruned += n as u64;
        }
        let mut gs = rt.lock_store();
        for (sl, cs) in to_free {
            gs.ctrl.free_slot(cs);
            gs.slabs.free_slice(sl);
        }
    }
    n
}

unsafe fn compress_target(rt: &Arc<LiveCryoRuntime>, t: &Arc<Target>, respect_policy: bool) {
    struct CompressGuard<'a>(&'a Target);
    impl Drop for CompressGuard<'_> {
        fn drop(&mut self) {
            let mut g = self.0.mu.lock().unwrap_or_else(|e| e.into_inner());
            g.compress_active = false;
            self.0.state_cv.notify_all();
        }
    }
    let _cguard = CompressGuard(t);

    let Some(api) = nt_api() else { return };
    let cfg = rt.cfg;
    let now = Instant::now();

    if t.thaw_requested.load(Ordering::Acquire) || rt.watchdog_needs_repair.load(Ordering::Acquire) {
        return;
    }

    let want_thaw_tail;
    {
        let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        if g.exited || g.detaching || g.thaw_active {
            return;
        }
        want_thaw_tail = g.policy.evaluate_if_ready(now, cfg.base_interval_s);
        if respect_policy && now < g.policy.next_allowed_pass {
            g.policy.passes_skipped_backoff += 1;
            drop(g);
            if want_thaw_tail {
                rt.enqueue_thaw(t.clone(), None);
            }
            return;
        }
        if rt.lock_store().slabs.remaining_global_budget() < SLAB_BYTES {
            return;
        }
    }
    if want_thaw_tail {
        rt.enqueue_thaw(t.clone(), None);
        return;
    }

    let _ = prune_stale(rt, t);
    let mut known_gc = t
        .mu
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .known_gc_cages
        .clone();
    let all_slots = enumerate_gc_slots(t.hproc, cfg.block_bytes, cfg.skip_oilpan_cage, &mut known_gc);

    if t.thaw_requested.load(Ordering::Acquire) {
        return;
    }

    let pass_id: u32;
    let mut eligible = Vec::with_capacity(all_slots.len());
    {
        let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        if g.exited || g.detaching || g.thaw_active {
            return;
        }
        g.known_gc_cages = known_gc;
        g.policy.pass_seq = g.policy.pass_seq.saturating_add(1);
        pass_id = g.policy.pass_seq;
        // Keep recently_restored bounded across long soaks; only needed while concurrent dup faults settle.
        if g.recently_restored.len() > 8192 {
            g.recently_restored.clear();
        }
        // Prune dead keys from first_seen_pass and expired entries from hot_temp to prevent soak growth.
        let mut live_slot_keys: HashSet<u64> = HashSet::with_capacity(all_slots.len());
        for s in &all_slots {
            live_slot_keys.insert(s.key);
        }
        let inner = &mut *g;
        let stored_ref = &inner.stored;
        inner
            .first_seen_pass
            .retain(|k, _| live_slot_keys.contains(k) || stored_ref.contains_key(k));
        inner.hot_temp.retain(|k, &mut (hot_until, _)| {
            pass_id <= hot_until && (live_slot_keys.contains(k) || stored_ref.contains_key(k))
        });

        for s in all_slots {
            if g.stored.contains_key(&s.key) {
                continue;
            }
            let first = *g.first_seen_pass.entry(s.key).or_insert(pass_id);
            if cfg.min_age_passes > 0
                && pass_id > 1
                && pass_id.saturating_sub(first) < cfg.min_age_passes
            {
                continue;
            }
            if let Some(&(hot_until, _)) = g.hot_temp.get(&s.key) {
                if pass_id <= hot_until {
                    continue;
                }
            }
            eligible.push(s);
        }
        let min_elig = if g.stored_bytes_raw >= 64 * 1024 * 1024 {
            24 * 1024 * 1024
        } else {
            8 * 1024 * 1024
        };
        if respect_policy && !g.stored.is_empty() && eligible.len() * cfg.block_bytes < min_elig {
            g.policy.passes_skipped_small += 1;
            return;
        }
    }

    if eligible.is_empty() {
        return;
    }
    eligible.sort_unstable_by_key(|s| (s.cage_base, s.va));

    let dict_arc: Option<Arc<Vec<u8>>> = if cfg.use_prefix_dict
        && matches!(cfg.codec, LiveCodec::Zstd1 | LiveCodec::Zstd3)
    {
        let existing = t
            .mu
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prefix_dict
            .clone();
        if existing.is_some() {
            existing
        } else {
            let vas: Vec<u64> = eligible.iter().map(|s| s.va).collect();
            if let Some(d) = build_prefix_dict(t.hproc, &vas) {
                rt.lock_store().ctrl.write_dict(t.ctrl_idx, &d);
                let arc = Arc::new(d);
                t.mu.lock().unwrap_or_else(|e| e.into_inner()).prefix_dict = Some(arc.clone());
                Some(arc)
            } else {
                None
            }
        }
    } else {
        None
    };

    let block_bytes = cfg.block_bytes;
    let blocks_per_batch = ((cfg.batch_mb * 1024 * 1024) / block_bytes).max(32);
    let comp_stride = zstd_safe::compress_bound(block_bytes).max(block_bytes + 4096);
    let Some(mut raw_batch) = VirtBuf::try_new(blocks_per_batch * block_bytes) else {
        return;
    };
    let Some(comp_batch) = VirtBuf::try_new(blocks_per_batch * comp_stride) else {
        return;
    };
    let mut verify_buf = vec![0u8; block_bytes];

    let mut compressed_blocks_cnt = 0u64;
    let mut budget_hit = false;

    #[derive(Clone, Copy)]
    enum SlotStatus {
        Skip,
        Zero,
        Compressed(Encoding, usize),
    }

    for chunk in eligible.chunks(blocks_per_batch) {
        if t.thaw_requested.load(Ordering::Acquire)
            || rt.stop.load(Ordering::Acquire)
            || rt.watchdog_needs_repair.load(Ordering::Acquire)
            || budget_hit
        {
            break;
        }
        let mut valid_slots: Vec<(&CandidateSlot, usize)> = Vec::with_capacity(chunk.len());
        for (slot_i, s) in chunk.iter().enumerate() {
            if t.thaw_requested.load(Ordering::Acquire) {
                break;
            }
            let dst =
                &mut raw_batch.as_mut_slice()[slot_i * block_bytes..slot_i * block_bytes + s.len];
            let mut got = 0usize;
            if ReadProcessMemory(
                t.hproc,
                s.va as usize as *const c_void,
                dst.as_mut_ptr() as *mut c_void,
                s.len,
                &mut got,
            ) != 0
                && got == s.len
            {
                valid_slots.push((s, slot_i));
            }
        }
        if valid_slots.is_empty() || t.thaw_requested.load(Ordering::Acquire) {
            break;
        }

        let mut statuses = vec![SlotStatus::Skip; valid_slots.len()];
        let next_i = AtomicUsize::new(0);
        let threads = 4usize.min(valid_slots.len());
        let raw_base = raw_batch.ptr as usize;
        let comp_base = comp_batch.ptr as usize;
        let st_base = statuses.as_mut_ptr() as usize;
        let dict_ref = dict_arc.as_deref().map(|v| v.as_slice());

        compress_pool().scope(|sc| {
            let vs = &valid_slots;
            let ni = &next_i;
            let t_ref = t;
            for _ in 0..threads {
                sc.spawn(move |_| {
                    let mut ctx = CompWorkerCtx::new(cfg.codec, dict_ref);
                    loop {
                        if t_ref.thaw_requested.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = ni.fetch_add(1, Ordering::Relaxed);
                        if idx >= vs.len() {
                            break;
                        }
                        let (s, slot_i) = vs[idx];
                        let raw = std::slice::from_raw_parts(
                            (raw_base as *const u8).add(slot_i * block_bytes),
                            s.len,
                        );
                        let res = if is_page_all_zero(raw) {
                            SlotStatus::Zero
                        } else {
                            let dst = std::slice::from_raw_parts_mut(
                                (comp_base as *mut u8).add(slot_i * comp_stride),
                                comp_stride,
                            );
                            match ctx.compress_into(cfg.codec, raw, dst) {
                                Some((enc, clen)) => SlotStatus::Compressed(enc, clen),
                                None => SlotStatus::Skip,
                            }
                        };
                        *(st_base as *mut SlotStatus).add(idx) = res;
                    }
                });
            }
        });

        if t.thaw_requested.load(Ordering::Acquire) {
            break;
        }
        if !statuses.iter().any(|s| !matches!(s, SlotStatus::Skip)) {
            continue;
        }

        let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        if g.exited || g.detaching || g.thaw_active || t.thaw_requested.load(Ordering::Acquire) {
            break;
        }
        {
            let gs = rt.lock_store();
            if gs.slabs.require_watchdog && gs.slabs.wd.is_none() {
                rt.watchdog_needs_repair.store(true, Ordering::Release);
                break;
            }
            gs.ctrl.inc_suspend(t.ctrl_idx);
        }
        let st_sus = (api.suspend)(t.hproc);
        if st_sus == 0 {
            let mut gs = rt.lock_store();
            let comp_now = Instant::now();
            for (idx, &(s, slot_i)) in valid_slots.iter().enumerate() {
                let status = statuses[idx];
                if matches!(status, SlotStatus::Skip) || g.stored.contains_key(&s.key) {
                    continue;
                }
                let raw =
                    &raw_batch.as_slice()[slot_i * block_bytes..slot_i * block_bytes + s.len];
                let mut got = 0usize;
                let ok_r = ReadProcessMemory(
                    t.hproc,
                    s.va as usize as *const c_void,
                    verify_buf.as_mut_ptr() as *mut c_void,
                    s.len,
                    &mut got,
                ) != 0
                    && got == s.len;
                if !ok_r || &verify_buf[..s.len] != raw {
                    if cfg.hot_passes > 0
                        && (g.hot_temp.len() < MAX_HOT_TEMP_KEYS || g.hot_temp.contains_key(&s.key))
                    {
                        let e = g.hot_temp.entry(s.key).or_insert((0, 0));
                        e.1 = e.1.saturating_add(1);
                        e.0 = pass_id.saturating_add(cfg.hot_passes);
                    }
                    continue;
                }
                match status {
                    SlotStatus::Zero => {
                        if VirtualFreeEx(t.hproc, s.va as usize as *mut c_void, s.len, MEM_DECOMMIT)
                            != 0
                        {
                            let _ = VirtualAllocEx(
                                t.hproc,
                                s.va as usize as *const c_void,
                                s.len,
                                MEM_COMMIT,
                                PAGE_READWRITE,
                            );
                        }
                    }
                    SlotStatus::Compressed(enc, clen) => {
                        let Some(ctrl_slot) = gs.ctrl.alloc_slot() else {
                            budget_hit = true;
                            break;
                        };
                        let comp_data =
                            &comp_batch.as_slice()[slot_i * comp_stride..slot_i * comp_stride + clen];
                        let slice = match gs.slabs.alloc_copy(comp_data) {
                            Ok(sl) => sl,
                            Err(SlabAllocErr::BudgetFull) => {
                                gs.ctrl.free_slot(ctrl_slot);
                                budget_hit = true;
                                break;
                            }
                            Err(SlabAllocErr::WatchdogLost) => {
                                gs.ctrl.free_slot(ctrl_slot);
                                rt.watchdog_needs_repair.store(true, Ordering::Release);
                                budget_hit = true;
                                break;
                            }
                            Err(SlabAllocErr::OsFailed) => {
                                gs.ctrl.free_slot(ctrl_slot);
                                budget_hit = true;
                                break;
                            }
                        };
                        let blk = StoredBlock {
                            va: s.va,
                            canary_va: s.canary_va,
                            cage_base: s.cage_base,
                            len: s.len as u32,
                            encoding: enc,
                            slice,
                            ctrl_slot,
                            pass_id,
                            compressed_at: comp_now,
                        };
                        gs.ctrl.write_slot(ctrl_slot, &blk, t.ctrl_idx as u16);
                        if VirtualFreeEx(t.hproc, s.va as usize as *mut c_void, s.len, MEM_DECOMMIT)
                            != 0
                        {
                            compressed_blocks_cnt += 1;
                            g.stored_bytes_comp += clen;
                            g.stored_bytes_raw += s.len;
                            g.stored.insert(s.key, blk);
                        } else {
                            gs.ctrl.free_slot(ctrl_slot);
                            gs.slabs.free_slice(slice);
                        }
                    }
                    SlotStatus::Skip => {}
                }
            }
            drop(gs);
            let _ = (api.resume)(t.hproc);
        }
        rt.lock_store().ctrl.dec_suspend(t.ctrl_idx);
        drop(g);
        std::thread::sleep(Duration::from_millis(2));
    }

    drop(raw_batch);
    drop(comp_batch);
    compact_all_slabs(rt);

    let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
    if !g.exited && !g.detaching && compressed_blocks_cnt > 0 {
        let finish_now = Instant::now();
        if g.policy.first_pass_time.is_none() {
            g.policy.first_pass_time = Some(finish_now);
        }
        g.policy.last_pass_id = pass_id;
        g.policy.last_pass_time = Some(finish_now);
        g.policy.last_pass_compressed_blocks = compressed_blocks_cnt;
        g.policy.last_pass_refaulted_30s = 0;
        g.policy.total_stored_at_pass_end = g.stored.len() as u64;
        g.policy.total_refaulted_30s = 0;
        g.policy.passes_executed += 1;
        let mult = 1u64 << g.policy.backoff_level;
        g.policy.next_allowed_pass =
            finish_now + Duration::from_secs(cfg.base_interval_s.saturating_mul(mult));
    }
}

fn thaw_loop_thread(rt: Arc<LiveCryoRuntime>) {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
    let (lk, cv) = &rt.thaw_queue;
    loop {
        let task = {
            let mut q = lk.lock().unwrap_or_else(|e| e.into_inner());
            while q.is_empty() && !rt.stop.load(Ordering::Acquire) {
                q = cv.wait(q).unwrap_or_else(|e| e.into_inner());
            }
            match q.pop_front() {
                Some(t) => t,
                None if rt.stop.load(Ordering::Acquire) => break,
                None => continue,
            }
        };
        match task {
            ThawTask::Thaw {
                target,
                cage_filter,
            } => run_micro_batched_thaw(&rt, &target, cage_filter),
            ThawTask::Shutdown => break,
        }
    }
}

fn compress_loop_thread(rt: Arc<LiveCryoRuntime>) {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
    let (lk, cv) = &rt.compress_queue;
    let mut last_compact = Instant::now();
    loop {
        let task = {
            let mut q = lk.lock().unwrap_or_else(|e| e.into_inner());
            while q.is_empty() && !rt.stop.load(Ordering::Acquire) {
                let (next, res) = cv
                    .wait_timeout(q, Duration::from_secs(5))
                    .unwrap_or_else(|e| e.into_inner());
                q = next;
                if res.timed_out() {
                    break;
                }
            }
            if let Some(t) = q.pop_front() {
                Some(t)
            } else if rt.stop.load(Ordering::Acquire) {
                break;
            } else {
                None
            }
        };
        match task {
            Some(CompressTask::Compress {
                target,
                respect_policy,
            }) => unsafe {
                compress_target(&rt, &target, respect_policy);
                last_compact = Instant::now();
            },
            Some(CompressTask::Shutdown) => break,
            None => {
                if last_compact.elapsed() >= Duration::from_secs(5) {
                    compact_all_slabs(&rt);
                    last_compact = Instant::now();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public LiveCryoManager owned by WindowsActuator (lazy startup, 0 cost when off)
// ---------------------------------------------------------------------------

struct ActiveRuntime {
    rt: Arc<LiveCryoRuntime>,
    fault_threads: Vec<JoinHandle<()>>,
    thaw_thread: Option<JoinHandle<()>>,
    compress_thread: Option<JoinHandle<()>>,
}

impl ActiveRuntime {
    fn start(
        cfg: LiveCryoConfig,
        require_watchdog: bool,
        spawn_watchdog: Arc<dyn Fn() + Send + Sync>,
        live_store_atomic: Arc<AtomicUsize>,
        frozen_store_atomic: Arc<AtomicUsize>,
    ) -> Option<Self> {
        let api = nt_api()?;
        let wd = if require_watchdog {
            Some(WatchdogClient::connect_or_spawn(&*spawn_watchdog)?)
        } else {
            None
        };
        let ctrl = CtrlMem::create()?;
        let dbg = unsafe {
            let mut oa: ObjectAttributes = std::mem::zeroed();
            oa.length = std::mem::size_of::<ObjectAttributes>() as u32;
            let mut h: HANDLE = std::ptr::null_mut();
            let st = (api.create_dbg)(&mut h, DEBUG_ALL_ACCESS, &mut oa, 0);
            if st != 0 || h.is_null() {
                return None;
            }
            h
        };
        let mut wd = wd;
        if let Some(ref mut client) = wd {
            if !client.init(dbg, ctrl.sec, CTRL_SECTION_BYTES) {
                unsafe { CloseHandle(dbg) };
                return None;
            }
        }

        let rt = Arc::new(LiveCryoRuntime {
            cfg,
            dbg,
            store: Mutex::new(GlobalStore {
                slabs: SlabStore::new(
                    wd,
                    require_watchdog,
                    cfg.max_store_bytes,
                    live_store_atomic,
                    frozen_store_atomic,
                ),
                ctrl,
            }),
            targets: RwLock::new(HashMap::new()),
            stop: AtomicBool::new(false),
            watchdog_needs_repair: AtomicBool::new(false),
            thaw_queue: (Mutex::new(VecDeque::new()), Condvar::new()),
            compress_queue: (Mutex::new(VecDeque::new()), Condvar::new()),
            spawn_watchdog,
            start_time: Instant::now(),
        });

        let mut fault_threads = Vec::with_capacity(FAULT_THREAD_COUNT);
        for i in 0..FAULT_THREAD_COUNT {
            let rtc = rt.clone();
            if let Ok(th) = std::thread::Builder::new()
                .name(format!("fg-live-fault-{i}"))
                .spawn(move || fault_loop_thread(rtc))
            {
                fault_threads.push(th);
            }
        }
        if fault_threads.is_empty() {
            unsafe { CloseHandle(dbg) };
            return None;
        }

        let thaw_thread = {
            let rtc = rt.clone();
            std::thread::Builder::new()
                .name("fg-live-thaw".into())
                .spawn(move || thaw_loop_thread(rtc))
                .ok()
        };
        let compress_thread = {
            let rtc = rt.clone();
            std::thread::Builder::new()
                .name("fg-live-compress".into())
                .spawn(move || compress_loop_thread(rtc))
                .ok()
        };
        if thaw_thread.is_none() || compress_thread.is_none() {
            rt.stop.store(true, Ordering::SeqCst);
            rt.thaw_queue.1.notify_all();
            rt.compress_queue.1.notify_all();
            for th in fault_threads {
                let _ = th.join();
            }
            if let Some(th) = thaw_thread {
                let _ = th.join();
            }
            if let Some(th) = compress_thread {
                let _ = th.join();
            }
            unsafe { CloseHandle(dbg) };
            return None;
        }

        Some(Self {
            rt,
            fault_threads,
            thaw_thread,
            compress_thread,
        })
    }

    fn detach_pid(&self, pid: u32) -> bool {
        let target_opt = self
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        let Some(t) = target_opt else {
            return true;
        };

        // Stop any in-flight compression pass on `pid` and wait for it to finish.
        t.thaw_requested.store(true, Ordering::Release);
        {
            let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
            g.detaching = true;
            while g.compress_active {
                g = t.state_cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
        }

        // Synchronously restore every remaining compressed block before detaching DebugObject.
        self.rt.enqueue_thaw(t.clone(), None);
        {
            let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
            while g.thaw_active {
                g = t.state_cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            // If enqueue_thaw returned false because a prior thaw was already active or stored
            // was non-empty after a compress finished right before, finish synchronously here.
            let still_stored = !g.exited && !g.stored.is_empty();
            drop(g);
            if still_stored {
                run_micro_batched_thaw(&self.rt, &t, None);
            }
        }

        let detached = if let Some(api) = nt_api() {
            let st = unsafe { (api.remove_dbg)(t.hproc, self.rt.dbg) };
            // 0 = success; 0xC0000353 (STATUS_PORT_NOT_SET) / 0xC000010A (STATUS_PROCESS_IS_TERMINATING)
            // mean the process already exited or was no longer debugged.
            st == 0 || st == 0xC000_0353 || st == 0xC000_010A
        } else {
            false
        };

        self.rt
            .targets
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pid);

        // Clean up any residual slices if target died mid-detach.
        let mut to_free = Vec::new();
        {
            let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
            for (_, blk) in g.stored.drain() {
                to_free.push((blk.slice, blk.ctrl_slot));
            }
            g.stored_bytes_comp = 0;
            g.stored_bytes_raw = 0;
            g.recently_restored.clear();
        }
        {
            let mut gs = self.rt.lock_store();
            for (sl, cs) in to_free {
                gs.ctrl.free_slot(cs);
                gs.slabs.free_slice(sl);
            }
            gs.ctrl.free_target_idx(t.ctrl_idx);
        }
        detached
    }

    fn detach_all(&self) {
        let pids: Vec<u32> = self
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        for pid in pids {
            let _ = self.detach_pid(pid);
        }
    }

    fn maintain_watchdog(&self) {
        let need_repair = self.rt.watchdog_needs_repair.load(Ordering::Acquire) || {
            let gs = self.rt.lock_store();
            gs.slabs.require_watchdog
                && gs.slabs.wd.as_ref().map_or(true, |w| !w.is_alive())
        };
        if !need_repair {
            return;
        }
        // Drop dead client first, then spawn & connect a fresh watchdog while fault threads
        // keep serving live targets uninterrupted.
        {
            let mut gs = self.rt.lock_store();
            gs.slabs.wd = None;
        }
        if let Some(new_wd) = WatchdogClient::connect_or_spawn(&*self.rt.spawn_watchdog) {
            let mut gs = self.rt.lock_store();
            let sec = gs.ctrl.sec;
            if gs.slabs.reattach_watchdog(new_wd, self.rt.dbg, sec) {
                self.rt.watchdog_needs_repair.store(false, Ordering::Release);
                return;
            }
        }
        // Could not re-establish watchdog protection: fail safe by restoring & detaching all!
        self.detach_all();
    }

    fn shutdown(mut self) {
        self.detach_all();
        {
            let mut gs = self.rt.lock_store();
            if let Some(ref mut wd) = gs.slabs.wd {
                wd.clear();
            }
            gs.slabs.wd = None;
        }
        self.rt.stop.store(true, Ordering::SeqCst);
        {
            let (lk, cv) = &self.rt.thaw_queue;
            lk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_back(ThawTask::Shutdown);
            cv.notify_all();
        }
        {
            let (lk, cv) = &self.rt.compress_queue;
            lk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_back(CompressTask::Shutdown);
            cv.notify_all();
        }
        if let Some(th) = self.thaw_thread.take() {
            let _ = th.join();
        }
        if let Some(th) = self.compress_thread.take() {
            let _ = th.join();
        }
        for th in self.fault_threads.drain(..) {
            let _ = th.join();
        }
        unsafe {
            CloseHandle(self.rt.dbg);
        }
    }
}

pub struct LiveCryoManager {
    cfg: LiveCryoConfig,
    require_watchdog: bool,
    spawn_watchdog: Arc<dyn Fn() + Send + Sync>,
    live_store_atomic: Arc<AtomicUsize>,
    frozen_store_atomic: Arc<AtomicUsize>,
    active: Option<ActiveRuntime>,
}

impl LiveCryoManager {
    pub fn new(
        cfg: LiveCryoConfig,
        live_store_atomic: Arc<AtomicUsize>,
        frozen_store_atomic: Arc<AtomicUsize>,
    ) -> Self {
        Self::with_watchdog(
            cfg,
            true,
            Arc::new(crate::control::spawn_crash_watchdog),
            live_store_atomic,
            frozen_store_atomic,
        )
    }

    pub fn with_watchdog(
        cfg: LiveCryoConfig,
        require_watchdog: bool,
        spawn_watchdog: Arc<dyn Fn() + Send + Sync>,
        live_store_atomic: Arc<AtomicUsize>,
        frozen_store_atomic: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            cfg,
            require_watchdog,
            spawn_watchdog,
            live_store_atomic,
            frozen_store_atomic,
            active: None,
        }
    }

    fn ensure_started(&mut self) -> Option<&ActiveRuntime> {
        if self.active.is_none() {
            self.active = ActiveRuntime::start(
                self.cfg,
                self.require_watchdog,
                self.spawn_watchdog.clone(),
                self.live_store_atomic.clone(),
                self.frozen_store_atomic.clone(),
            );
        }
        self.active.as_ref()
    }

    pub fn is_attached(&self, pid: u32) -> bool {
        self.active.as_ref().is_some_and(|a| {
            a.rt.targets
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&pid)
        })
    }

    pub fn attach(&mut self, pid: u32) -> bool {
        if self.is_attached(pid) {
            return true;
        }
        let Some(api) = nt_api() else {
            return false;
        };
        let Some(act) = self.ensure_started() else {
            return false;
        };
        act.maintain_watchdog();
        if act.rt.watchdog_needs_repair.load(Ordering::Acquire) {
            return false;
        }
        let hproc = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
        if hproc.is_null() {
            return false;
        }
        let st = unsafe { (api.attach_dbg)(hproc, act.rt.dbg) };
        if st != 0 {
            unsafe { CloseHandle(hproc) };
            return false;
        }
        // Make Chromium's `IsDebuggerPresent()` return FALSE so the renderer behaves identically
        // to an undebugged process (e.g. crashpad, timeouts, DCHECK/assert behavior).
        let _ = unsafe { clear_peb_being_debugged(api, hproc) };

        let ctrl_idx = {
            let mut gs = act.rt.lock_store();
            match gs.ctrl.alloc_target_idx(pid) {
                Some(idx) => idx,
                None => {
                    unsafe {
                        let _ = (api.remove_dbg)(hproc, act.rt.dbg);
                        CloseHandle(hproc);
                    }
                    return false;
                }
            }
        };
        let target = Arc::new(Target {
            hproc,
            ctrl_idx,
            thaw_requested: AtomicBool::new(false),
            mu: Mutex::new(TargetInner {
                stored: HashMap::new(),
                stored_bytes_comp: 0,
                stored_bytes_raw: 0,
                prefix_dict: None,
                recently_restored: HashSet::new(),
                hot_temp: HashMap::new(),
                first_seen_pass: HashMap::new(),
                known_gc_cages: HashSet::new(),
                stats: FaultStats::new(),
                policy: PolicyState::new(),
                exited: false,
                detaching: false,
                last_fault_cage: None,
                last_fault_va: 0,
                interaction_until: None,
                thaw_active: false,
                compress_active: false,
                thaw_last: ThawReport::default(),
            }),
            state_cv: Condvar::new(),
        });
        act.rt
            .targets
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid, target);
        true
    }

    pub fn compress_async(&mut self, pid: u32, respect_policy: bool) -> bool {
        let Some(act) = self.active.as_ref() else {
            return false;
        };
        act.maintain_watchdog();
        let target_opt = act
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        match target_opt {
            Some(t) => act.rt.enqueue_compress(t, respect_policy),
            None => false,
        }
    }

    pub fn compress_sync(&mut self, pid: u32, respect_policy: bool) -> bool {
        let Some(act) = self.active.as_ref() else {
            return false;
        };
        act.maintain_watchdog();
        let target_opt = act
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        let Some(t) = target_opt else {
            return false;
        };
        if !act.rt.enqueue_compress(t.clone(), respect_policy) {
            return false;
        }
        let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        while g.compress_active {
            g = t.state_cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        true
    }

    pub fn thaw_async(&mut self, pid: u32) -> bool {
        let Some(act) = self.active.as_ref() else {
            return false;
        };
        let target_opt = act
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        match target_opt {
            Some(t) => act.rt.enqueue_thaw(t, None),
            None => false,
        }
    }

    pub fn wait_thaw(&self, pid: u32) -> ThawReport {
        let Some(act) = self.active.as_ref() else {
            return ThawReport::default();
        };
        let target_opt = act
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        let Some(t) = target_opt else {
            return ThawReport::default();
        };
        let mut g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        while g.thaw_active {
            g = t.state_cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g.thaw_last
    }

    pub fn reset_fault_stats(&self, pid: u32) {
        let Some(act) = self.active.as_ref() else {
            return;
        };
        if let Some(t) = act
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned()
        {
            t.mu.lock()
                .unwrap_or_else(|e| e.into_inner())
                .stats
                .reset();
        }
    }

    pub fn detach(&mut self, pid: u32) -> bool {
        let Some(act) = self.active.as_ref() else {
            return true;
        };
        act.detach_pid(pid)
    }

    pub fn detach_all(&mut self) {
        if let Some(act) = self.active.take() {
            act.shutdown();
        }
        self.live_store_atomic.store(0, Ordering::Release);
    }

    pub fn cleanup_dead_pid(&mut self, pid: u32) {
        let _ = self.detach(pid);
    }

    pub fn maintain(&mut self) {
        if let Some(act) = self.active.as_ref() {
            act.maintain_watchdog();
        }
    }

    pub fn watchdog_pid(&self) -> Option<u32> {
        let act = self.active.as_ref()?;
        let gs = act.rt.lock_store();
        gs.slabs.wd.as_ref().map(|w| w.wd_pid)
    }

    pub fn store_bytes(&self) -> u64 {
        self.live_store_atomic.load(Ordering::Acquire) as u64
    }

    pub fn pid_stats(&self, pid: u32) -> LiveCryoPidStats {
        let Some(act) = self.active.as_ref() else {
            return LiveCryoPidStats::default();
        };
        let target_opt = act
            .rt
            .targets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned();
        let Some(t) = target_opt else {
            return LiveCryoPidStats::default();
        };
        let (total_live, total_alloc) = {
            let gs = act.rt.lock_store();
            (gs.slabs.total_live_bytes, gs.slabs.allocated_bytes)
        };
        let g = t.mu.lock().unwrap_or_else(|e| e.into_inner());
        let store_bytes = if total_live > 0 && g.stored_bytes_comp > 0 {
            ((g.stored_bytes_comp as u128 * total_alloc as u128) / total_live as u128) as u64
        } else {
            g.stored_bytes_comp as u64
        };
        let mut sorted: Vec<u64> = g.stats.fault_us_ring.iter().copied().collect();
        sorted.sort_unstable();
        LiveCryoPidStats {
            attached: !g.exited && !g.detaching,
            compressed_raw_bytes: g.stored_bytes_raw as u64,
            store_bytes,
            live_blocks: g.stored.len(),
            backoff_level: g.policy.backoff_level,
            thaw_active: g.thaw_active,
            compress_active: g.compress_active,
            faults_total: g.stats.faults_total,
            blocks_restored_on_fault: g.stats.blocks_restored_on_fault,
            faults_unowned: g.stats.faults_unowned,
            other_exceptions: g.stats.other_exceptions,
            fault_us_p50: percentile(&sorted, 0.50),
            fault_us_p99: percentile(&sorted, 0.99),
            fault_us_max: g.stats.fault_us_max,
            fault_total_ms: g.stats.fault_us_sum as f64 / 1000.0,
            fault_restored_bytes: g.stats.fault_restored_bytes,
            thaw_restored_bytes: g.stats.thaw_restored_bytes,
            passes_executed: g.policy.passes_executed,
            passes_skipped_backoff: g.policy.passes_skipped_backoff,
            passes_skipped_small: g.policy.passes_skipped_small,
            last_pass_refault_frac: g.policy.last_pass_refault_frac,
            thaw_last: g.thaw_last,
            target_exited: g.exited,
        }
    }

    pub fn uptime_s(&self) -> f64 {
        self.active
            .as_ref()
            .map_or(0.0, |a| a.rt.start_time.elapsed().as_secs_f64())
    }
}

impl Drop for LiveCryoManager {
    fn drop(&mut self) {
        self.detach_all();
    }
}

pub fn current_process_cpu_ms() -> f64 {
    unsafe {
        let mut cr: FILETIME = std::mem::zeroed();
        let mut ex: FILETIME = std::mem::zeroed();
        let mut kn: FILETIME = std::mem::zeroed();
        let mut us: FILETIME = std::mem::zeroed();
        if GetProcessTimes(GetCurrentProcess(), &mut cr, &mut ex, &mut kn, &mut us) == 0 {
            return 0.0;
        }
        let k = ((kn.dwHighDateTime as u64) << 32) | (kn.dwLowDateTime as u64);
        let u = ((us.dwHighDateTime as u64) << 32) | (us.dwLowDateTime as u64);
        (k + u) as f64 / 10_000.0
    }
}
