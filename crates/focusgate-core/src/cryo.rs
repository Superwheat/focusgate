use crate::addon_io::{classify_queued_thread, AddressSpace, ImageMemo};
pub use crate::addon_io::QueuedIoOwner;
use crate::control::is_page_all_zero;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, MapViewOfFileNuma2, UnmapViewOfFile, UnmapViewOfFile2,
    VirtualAlloc, VirtualAllocEx, VirtualFree, VirtualFreeEx, VirtualQueryEx, FILE_MAP_ALL_ACCESS,
    MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_DECOMMIT, MEM_IMAGE,
    MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE,
    PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, GetCurrentThread, OpenProcess, OpenThread,
    SetThreadPriority, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE, THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_NORMAL,
    THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetOverlappedResult, GetQueuedCompletionStatus, OVERLAPPED,
};

const PAGE_SZ: usize = 4096;
const OILPAN_GRANULARITY: usize = 128 * 1024;
const ONE_GIB: usize = 1024 * 1024 * 1024;
const FOUR_GIB: usize = 4 * ONE_GIB;
const MIN_RUN_BYTES: usize = 16 * 1024;
const CHUNK_BYTES: usize = 256 * 1024;
const CHUNK_PAGES: usize = CHUNK_BYTES / PAGE_SZ;
const ZSTD_LEVEL: i32 = 1;
const ZSTD_WINDOW_LOG: u32 = 18;
const MAX_DIRECT_WPM_RUNS: u32 = 8;
const WS_BATCH_PAGES: usize = 1024;
pub const MAX_STORE_BYTES_GLOBAL: usize = 1024 * 1024 * 1024;
const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 4;
const CRYO_IMAGE_MAGIC: u64 = 0x4F59_5243_4554_4746;
pub const CRYO_IMAGE_VERSION: u32 = 2;
const MAX_IMAGE_BYTES: usize = MAX_STORE_BYTES_GLOBAL + 64 * 1024 * 1024;
const NUMA_NO_PREFERRED_NODE: u32 = 0xFFFF_FFFF;
const NT_HEAP_SEGMENT_SIGNATURE: u32 = 0xFFEE_FFEE;
const SEGMENT_HEAP_SIGNATURE: u32 = 0xDDEE_DDEE;
const NT_HEAP_HEADER_MIN_BYTES: usize = 0x38;
const SEG_HEAP_SCAN_BYTES: usize = 0x400;
const SEG_HEAP_MIN_SEGMENT_BYTES: usize = 1024 * 1024;

/// Which private memory classes a cryo pass may compress inside a deep-frozen process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryoScope {
    /// Only V8/Blink managed GC cages.
    GcCagesOnly,
    /// GC cages plus Chromium 1 GiB+ PartitionAlloc pools (gated by `queued_io_cannot_reach`).
    GcAndPools,
    /// GC cages, PartitionAlloc pools, and verified Windows NT heap segments (gated by strict
    /// `no_thread_has_queued_io`, excluding standalone `VirtualAlloc` driver/GPU buffers).
    GcPoolsAndHeaps,
}

type RtlGetCompressionWorkSpaceSizeFn = unsafe extern "system" fn(
    compression_format_and_engine: u16,
    compress_buffer_workspace_size: *mut u32,
    compress_fragment_workspace_size: *mut u32,
) -> i32;

type RtlCompressBufferFn = unsafe extern "system" fn(
    compression_format_and_engine: u16,
    uncompressed_buffer: *const u8,
    uncompressed_buffer_size: u32,
    compressed_buffer: *mut u8,
    compressed_buffer_size: u32,
    uncompressed_chunk_size: u32,
    final_compressed_size: *mut u32,
    workspace: *mut c_void,
) -> i32;

type RtlDecompressBufferExFn = unsafe extern "system" fn(
    compression_format: u16,
    uncompressed_buffer: *mut u8,
    uncompressed_buffer_size: u32,
    compressed_buffer: *const u8,
    compressed_buffer_size: u32,
    final_uncompressed_size: *mut u32,
    workspace: *mut c_void,
) -> i32;

type NtQueryInformationThreadFn = unsafe extern "system" fn(
    thread_handle: HANDLE,
    thread_info_class: u32,
    thread_info: *mut c_void,
    thread_info_len: u32,
    return_len: *mut u32,
) -> i32;

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_info_class: u32,
    process_info: *mut c_void,
    process_info_len: u32,
    return_len: *mut u32,
) -> i32;

#[repr(C)]
struct ThreadBasicInformation {
    exit_status: i32,
    teb_base_address: *mut c_void,
    client_id_proc: *mut c_void,
    client_id_thread: *mut c_void,
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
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

struct XpressApi {
    compress: RtlCompressBufferFn,
    decompress: RtlDecompressBufferExFn,
    comp_ws_size: usize,
    decomp_ws_size: usize,
}

fn xpress_api() -> Option<&'static XpressApi> {
    static API: OnceLock<Option<XpressApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(ntdll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let get_ws: RtlGetCompressionWorkSpaceSizeFn = std::mem::transmute(GetProcAddress(
            hmod,
            b"RtlGetCompressionWorkSpaceSize\0".as_ptr(),
        )?);
        let compress: RtlCompressBufferFn =
            std::mem::transmute(GetProcAddress(hmod, b"RtlCompressBuffer\0".as_ptr())?);
        let decompress: RtlDecompressBufferExFn =
            std::mem::transmute(GetProcAddress(hmod, b"RtlDecompressBufferEx\0".as_ptr())?);
        let mut comp_ws: u32 = 0;
        let mut decomp_ws: u32 = 0;
        if get_ws(COMPRESSION_FORMAT_XPRESS_HUFF, &mut comp_ws, &mut decomp_ws) != 0 {
            return None;
        }
        Some(XpressApi {
            compress,
            decompress,
            comp_ws_size: comp_ws as usize,
            decomp_ws_size: (decomp_ws as usize).max(1),
        })
    })
    .as_ref()
}

fn nt_query_thread_fn() -> Option<NtQueryInformationThreadFn> {
    static FN: OnceLock<Option<NtQueryInformationThreadFn>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(ntdll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let p = GetProcAddress(hmod, b"NtQueryInformationThread\0".as_ptr())?;
        Some(std::mem::transmute_copy(&p))
    })
}

fn nt_query_process_fn() -> Option<NtQueryInformationProcessFn> {
    static FN: OnceLock<Option<NtQueryInformationProcessFn>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(ntdll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let p = GetProcAddress(hmod, b"NtQueryInformationProcess\0".as_ptr())?;
        Some(std::mem::transmute_copy(&p))
    })
}

/// Where a frozen process's compressed pages can be found again: the address of the read-only
/// view of the cryo image inside the TARGET process, plus the image's identity. Persisted in the
/// recovery ledger so the pages can be put back even after FocusGate itself is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryoLedgerInfo {
    pub view_base: u64,
    pub nonce: [u64; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkEncoding {
    AllZero,
    Raw,
    XpressHuff,
    Zstd,
    ZstdShuffle2,
    ZstdShuffle4,
    ZstdShuffle8,
}

impl ChunkEncoding {
    fn to_u32(self) -> u32 {
        match self {
            ChunkEncoding::AllZero => 0,
            ChunkEncoding::Raw => 1,
            ChunkEncoding::XpressHuff => 2,
            ChunkEncoding::Zstd => 3,
            ChunkEncoding::ZstdShuffle2 => 4,
            ChunkEncoding::ZstdShuffle4 => 5,
            ChunkEncoding::ZstdShuffle8 => 6,
        }
    }

    fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(ChunkEncoding::AllZero),
            1 => Some(ChunkEncoding::Raw),
            2 => Some(ChunkEncoding::XpressHuff),
            3 => Some(ChunkEncoding::Zstd),
            4 => Some(ChunkEncoding::ZstdShuffle2),
            5 => Some(ChunkEncoding::ZstdShuffle4),
            6 => Some(ChunkEncoding::ZstdShuffle8),
            _ => None,
        }
    }
}

// Self-describing cryo image layout: `ImageHeader`, `run_count` x `RunRec`, `chunk_count` x
// `ChunkRec`, then the compressed blob. It lives in a pagefile-backed section mapped in FocusGate
// (read-write) AND in the frozen target (read-only). The target's view keeps the section alive
// if FocusGate is killed, so the watchdog or the next launch can restore from it.
#[repr(C)]
#[derive(Clone, Copy)]
struct ImageHeader {
    magic: u64,
    version: u32,
    target_pid: u32,
    nonce: [u64; 2],
    total_len: u64,
    run_count: u32,
    chunk_count: u32,
    blob_offset: u64,
    blob_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RunRec {
    va: u64,
    len: u64,
    /// Set to 1 just BEFORE the run is decommitted in the target (and back to 0 if that fails),
    /// so a restore never misses a run that was really decommitted.
    decommitted: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ChunkRec {
    va: u64,
    blob_off: u64,
    page_mask: u64,
    raw_len: u32,
    stored_len: u32,
    encoding: u32,
    run_index: u32,
}

const HEADER_SZ: usize = std::mem::size_of::<ImageHeader>();
const RUN_SZ: usize = std::mem::size_of::<RunRec>();
const CHUNK_SZ: usize = std::mem::size_of::<ChunkRec>();

fn read_rec<T: Copy>(bytes: &[u8], off: usize) -> Option<T> {
    let end = off.checked_add(std::mem::size_of::<T>())?;
    if end > bytes.len() {
        return None;
    }
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(off) as *const T) })
}

fn new_nonce() -> [u64; 2] {
    use std::hash::{BuildHasher, Hasher};
    let mut out = [0u64; 2];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(crate::now_unix_ms());
        h.write_usize(i);
        *slot = h.finish() | 1;
    }
    out
}

/// Pagefile-backed section holding one cryo image, mapped read-write in this process.
struct SharedImage {
    section: HANDLE,
    view: *mut u8,
    len: usize,
}

unsafe impl Send for SharedImage {}
unsafe impl Sync for SharedImage {}

impl SharedImage {
    fn create(len: usize) -> Option<Self> {
        if len == 0 || len > MAX_IMAGE_BYTES {
            return None;
        }
        unsafe {
            let section = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                ((len as u64) >> 32) as u32,
                len as u32,
                std::ptr::null(),
            );
            if section.is_null() {
                return None;
            }
            let view = MapViewOfFile(section, FILE_MAP_ALL_ACCESS, 0, 0, len).Value as *mut u8;
            if view.is_null() {
                CloseHandle(section);
                return None;
            }
            Some(Self { section, view, len })
        }
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.view, self.len) }
    }

    unsafe fn write_at<T: Copy>(&self, off: usize, val: T) {
        debug_assert!(off + std::mem::size_of::<T>() <= self.len);
        std::ptr::write_unaligned(self.view.add(off) as *mut T, val);
    }

    unsafe fn write_bytes_at(&self, off: usize, data: &[u8]) {
        debug_assert!(off + data.len() <= self.len);
        std::ptr::copy_nonoverlapping(data.as_ptr(), self.view.add(off), data.len());
    }

    /// Flips one run's `decommitted` flag in place. The write lands in the shared section, so it
    /// is visible through the target's view immediately and survives this process being killed.
    unsafe fn set_run_decommitted(&self, run_index: usize, decommitted: bool) {
        let off = HEADER_SZ + run_index * RUN_SZ + std::mem::offset_of!(RunRec, decommitted);
        std::ptr::write_volatile(self.view.add(off) as *mut u32, decommitted as u32);
    }

    /// Maps a read-only view of the image into `hproc` and returns its base address there.
    unsafe fn map_into(&self, hproc: HANDLE) -> Option<usize> {
        let remote = MapViewOfFileNuma2(
            self.section,
            hproc,
            0,
            std::ptr::null(),
            0,
            0,
            PAGE_READONLY,
            NUMA_NO_PREFERRED_NODE,
        );
        (!remote.Value.is_null()).then_some(remote.Value as usize)
    }
}

impl Drop for SharedImage {
    fn drop(&mut self) {
        unsafe {
            if !self.view.is_null() {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.view as *mut c_void,
                });
                self.view = std::ptr::null_mut();
            }
            if !self.section.is_null() {
                CloseHandle(self.section);
                self.section = std::ptr::null_mut();
            }
        }
    }
}

unsafe fn unmap_remote_view(hproc: HANDLE, remote_base: usize) {
    let _ = UnmapViewOfFile2(
        hproc,
        MEMORY_MAPPED_VIEW_ADDRESS {
            Value: remote_base as *mut c_void,
        },
        0,
    );
}

/// Reads the image header through the target's view and checks it is still OUR image. A missing
/// or foreign header means another recovery path already put the pages back and unmapped it.
unsafe fn read_remote_header(
    hproc: HANDLE,
    pid: u32,
    info: &CryoLedgerInfo,
) -> Option<ImageHeader> {
    let mut hdr: ImageHeader = std::mem::zeroed();
    let mut got = 0usize;
    if ReadProcessMemory(
        hproc,
        info.view_base as usize as *const c_void,
        &mut hdr as *mut _ as *mut c_void,
        HEADER_SZ,
        &mut got,
    ) == 0
        || got != HEADER_SZ
    {
        return None;
    }
    let valid = hdr.magic == CRYO_IMAGE_MAGIC
        && hdr.version == CRYO_IMAGE_VERSION
        && hdr.target_pid == pid
        && hdr.nonce == info.nonce
        && hdr.total_len as usize >= HEADER_SZ
        && hdr.total_len as usize <= MAX_IMAGE_BYTES;
    valid.then_some(hdr)
}

pub struct CryoProcessImage {
    image: SharedImage,
    info: CryoLedgerInfo,
    decommitted_bytes: u64,
    stored_bytes: u64,
}

pub struct PreparedCryoImage {
    pid: u32,
    image: SharedImage,
    nonce: [u64; 2],
    run_ranges: Vec<(usize, usize)>,
}

/// Holding area for the compressed chunks of one compression pass, kept outside the process
/// heap and given back to Windows whole when the pass ends.
///
/// The chunks used to be ordinary heap buffers (tens of KB to 1 MB each, the whole compressed
/// image at once, freed right after being copied into the shared image). With apps freezing and
/// thawing all day that left FocusGate's heap about 74% fragmented: measured on the running
/// process, 127 MB of its 170 MB heap was free memory the heap still kept in RAM.
pub struct ScratchArena {
    base: *mut u8,
    reserved: usize,
    committed: usize,
    used: usize,
}

unsafe impl Send for ScratchArena {}

impl ScratchArena {
    const COMMIT_STEP: usize = 4 * 1024 * 1024;

    /// Reserves address space for up to `max_bytes`; RAM is only taken as data is pushed.
    pub fn new(max_bytes: usize) -> Option<Self> {
        let reserved = max_bytes.max(1).div_ceil(Self::COMMIT_STEP) * Self::COMMIT_STEP;
        let base = unsafe { VirtualAlloc(std::ptr::null(), reserved, MEM_RESERVE, PAGE_NOACCESS) };
        (!base.is_null()).then_some(Self {
            base: base as *mut u8,
            reserved,
            committed: 0,
            used: 0,
        })
    }

    /// Copies `data` in and returns its offset, or `None` when out of space or memory.
    pub fn push(&mut self, data: &[u8]) -> Option<usize> {
        let end = self.used.checked_add(data.len())?;
        if end > self.reserved {
            return None;
        }
        if end > self.committed {
            let new_committed = end.div_ceil(Self::COMMIT_STEP) * Self::COMMIT_STEP;
            let grown = unsafe {
                VirtualAlloc(
                    self.base.add(self.committed) as *const c_void,
                    new_committed - self.committed,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            if grown.is_null() {
                return None;
            }
            self.committed = new_committed;
        }
        let off = self.used;
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.base.add(off), data.len()) };
        self.used = end;
        Some(off)
    }

    pub fn used(&self) -> usize {
        self.used
    }

    /// Forgets everything pushed after `used` reached `mark` (the space is reused).
    pub fn rewind(&mut self, mark: usize) {
        self.used = mark.min(self.used);
    }

    pub fn slice(&self, off: usize, len: usize) -> &[u8] {
        assert!(off.checked_add(len).is_some_and(|end| end <= self.used));
        unsafe { std::slice::from_raw_parts(self.base.add(off), len) }
    }
}

impl Drop for ScratchArena {
    fn drop(&mut self) {
        unsafe { VirtualFree(self.base as *mut c_void, 0, MEM_RELEASE) };
    }
}

/// One compressed chunk of a run: target address, raw length, non-zero page mask, encoding,
/// and where its stored bytes sit (which worker's arena, offset, length).
#[derive(Clone, Copy)]
struct PreparedChunk {
    va: usize,
    raw_len: usize,
    page_mask: u64,
    encoding: ChunkEncoding,
    worker: usize,
    arena_off: usize,
    stored_len: usize,
}

fn compress_thread_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| (n.get() / 2).clamp(1, 8))
        .unwrap_or(4)
}

fn restore_thread_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 16))
        .unwrap_or(8)
}

/// Worker threads for compressing and restoring are started once and reused. They must never
/// be started per freeze: a graphics driver loaded into the same process as the window keeps
/// memory for every thread the process ever starts and never gives it back (NVIDIA's OpenGL
/// driver, measured: about 59 KB committed and 13 KB in RAM per thread; at a few hundred
/// threads a minute that was over 30 MB a minute).
fn worker_pool(name: &'static str, threads: usize, priority: i32) -> rayon::ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(move |i| format!("{name}-{i}"))
        .start_handler(move |_| unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), priority);
        })
        .build()
        .expect("worker pool")
}

pub(crate) fn compress_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        worker_pool("fg-compress", compress_thread_count(), THREAD_PRIORITY_NORMAL)
    })
}

/// Separate from the compress workers so a wake-up never queues behind a compression, and raised
/// to `THREAD_PRIORITY_ABOVE_NORMAL` so thaw stays instant when background workloads saturate CPU.
pub(crate) fn restore_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        worker_pool(
            "fg-restore",
            restore_thread_count(),
            THREAD_PRIORITY_ABOVE_NORMAL,
        )
    })
}

// =========================================================================
// Byte-plane lossless transforms (exact inverses, AVX2 with scalar fallback)
// =========================================================================

fn shuffle2(src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let n = src.len();
    let pairs = n / 2;
    let (p0, rest) = dst.split_at_mut(pairs);
    let (p1, tail) = rest.split_at_mut(pairs);
    #[cfg(target_arch = "x86_64")]
    let mut i = if is_x86_feature_detected!("avx2") {
        unsafe { shuffle2_avx2(src, p0, p1) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0;
    while i < pairs {
        p0[i] = src[2 * i];
        p1[i] = src[2 * i + 1];
        i += 1;
    }
    if !tail.is_empty() {
        tail[0] = src[n - 1];
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn shuffle2_avx2(src: &[u8], p0: &mut [u8], p1: &mut [u8]) -> usize {
    use std::arch::x86_64::*;
    let pairs = p0.len();
    let mask = _mm256_setr_epi8(
        0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15,
        0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15,
    );
    let mut i = 0usize;
    while i + 32 <= pairs {
        let s0 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(2 * i) as *const __m256i),
            mask,
        );
        let s1 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(2 * i + 32) as *const __m256i),
            mask,
        );
        _mm256_storeu_si256(
            p0.as_mut_ptr().add(i) as *mut __m256i,
            _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(s0, s1), 0b11_01_10_00),
        );
        _mm256_storeu_si256(
            p1.as_mut_ptr().add(i) as *mut __m256i,
            _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(s0, s1), 0b11_01_10_00),
        );
        i += 32;
    }
    i
}

fn unshuffle2(src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let n = src.len();
    let pairs = n / 2;
    let (p0, p1) = (&src[..pairs], &src[pairs..2 * pairs]);
    #[cfg(target_arch = "x86_64")]
    let mut i = if is_x86_feature_detected!("avx2") {
        unsafe { unshuffle2_avx2(p0, p1, dst) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0;
    while i < pairs {
        dst[2 * i] = p0[i];
        dst[2 * i + 1] = p1[i];
        i += 1;
    }
    if n % 2 == 1 {
        dst[n - 1] = src[n - 1];
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unshuffle2_avx2(p0: &[u8], p1: &[u8], dst: &mut [u8]) -> usize {
    use std::arch::x86_64::*;
    let pairs = p0.len();
    let mut i = 0usize;
    while i + 32 <= pairs {
        let lo = _mm256_loadu_si256(p0.as_ptr().add(i) as *const __m256i);
        let hi = _mm256_loadu_si256(p1.as_ptr().add(i) as *const __m256i);
        let a = _mm256_unpacklo_epi8(lo, hi);
        let b = _mm256_unpackhi_epi8(lo, hi);
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(2 * i) as *mut __m256i,
            _mm256_permute2x128_si256(a, b, 0x20),
        );
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(2 * i + 32) as *mut __m256i,
            _mm256_permute2x128_si256(a, b, 0x31),
        );
        i += 32;
    }
    i
}

fn shuffle4(src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let n = src.len();
    let count = n / 4;
    let (p0, r) = dst.split_at_mut(count);
    let (p1, r) = r.split_at_mut(count);
    let (p2, r) = r.split_at_mut(count);
    let (p3, tail) = r.split_at_mut(count);
    #[cfg(target_arch = "x86_64")]
    let mut i = if is_x86_feature_detected!("avx2") {
        unsafe { shuffle4_avx2(src, p0, p1, p2, p3) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0;
    while i < count {
        p0[i] = src[4 * i];
        p1[i] = src[4 * i + 1];
        p2[i] = src[4 * i + 2];
        p3[i] = src[4 * i + 3];
        i += 1;
    }
    if !tail.is_empty() {
        tail.copy_from_slice(&src[count * 4..]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn shuffle4_avx2(
    src: &[u8],
    p0: &mut [u8],
    p1: &mut [u8],
    p2: &mut [u8],
    p3: &mut [u8],
) -> usize {
    use std::arch::x86_64::*;
    let count = p0.len();
    let mask = _mm256_setr_epi8(
        0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15,
        0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15,
    );
    let fix = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
    let mut i = 0usize;
    while i + 32 <= count {
        let v0 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(4 * i) as *const __m256i),
            mask,
        );
        let v1 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(4 * i + 32) as *const __m256i),
            mask,
        );
        let v2 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(4 * i + 64) as *const __m256i),
            mask,
        );
        let v3 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(4 * i + 96) as *const __m256i),
            mask,
        );
        let t0 = _mm256_unpacklo_epi32(v0, v1);
        let t1 = _mm256_unpackhi_epi32(v0, v1);
        let t2 = _mm256_unpacklo_epi32(v2, v3);
        let t3 = _mm256_unpackhi_epi32(v2, v3);
        _mm256_storeu_si256(
            p0.as_mut_ptr().add(i) as *mut __m256i,
            _mm256_permutevar8x32_epi32(_mm256_unpacklo_epi64(t0, t2), fix),
        );
        _mm256_storeu_si256(
            p1.as_mut_ptr().add(i) as *mut __m256i,
            _mm256_permutevar8x32_epi32(_mm256_unpackhi_epi64(t0, t2), fix),
        );
        _mm256_storeu_si256(
            p2.as_mut_ptr().add(i) as *mut __m256i,
            _mm256_permutevar8x32_epi32(_mm256_unpacklo_epi64(t1, t3), fix),
        );
        _mm256_storeu_si256(
            p3.as_mut_ptr().add(i) as *mut __m256i,
            _mm256_permutevar8x32_epi32(_mm256_unpackhi_epi64(t1, t3), fix),
        );
        i += 32;
    }
    i
}

fn unshuffle4(src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let n = src.len();
    let count = n / 4;
    let p0 = &src[0..count];
    let p1 = &src[count..2 * count];
    let p2 = &src[2 * count..3 * count];
    let p3 = &src[3 * count..4 * count];
    #[cfg(target_arch = "x86_64")]
    let mut i = if is_x86_feature_detected!("avx2") {
        unsafe { unshuffle4_avx2(p0, p1, p2, p3, dst) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0;
    while i < count {
        dst[4 * i] = p0[i];
        dst[4 * i + 1] = p1[i];
        dst[4 * i + 2] = p2[i];
        dst[4 * i + 3] = p3[i];
        i += 1;
    }
    if count * 4 < n {
        dst[count * 4..].copy_from_slice(&src[count * 4..]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unshuffle4_avx2(
    p0: &[u8],
    p1: &[u8],
    p2: &[u8],
    p3: &[u8],
    dst: &mut [u8],
) -> usize {
    use std::arch::x86_64::*;
    let count = p0.len();
    let mut i = 0usize;
    while i + 32 <= count {
        let b0 = _mm256_loadu_si256(p0.as_ptr().add(i) as *const __m256i);
        let b1 = _mm256_loadu_si256(p1.as_ptr().add(i) as *const __m256i);
        let b2 = _mm256_loadu_si256(p2.as_ptr().add(i) as *const __m256i);
        let b3 = _mm256_loadu_si256(p3.as_ptr().add(i) as *const __m256i);
        let a0 = _mm256_unpacklo_epi8(b0, b1);
        let a1 = _mm256_unpackhi_epi8(b0, b1);
        let a2 = _mm256_unpacklo_epi8(b2, b3);
        let a3 = _mm256_unpackhi_epi8(b2, b3);
        let c0 = _mm256_unpacklo_epi16(a0, a2);
        let c1 = _mm256_unpackhi_epi16(a0, a2);
        let c2 = _mm256_unpacklo_epi16(a1, a3);
        let c3 = _mm256_unpackhi_epi16(a1, a3);
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(4 * i) as *mut __m256i,
            _mm256_permute2x128_si256(c0, c1, 0x20),
        );
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(4 * i + 32) as *mut __m256i,
            _mm256_permute2x128_si256(c2, c3, 0x20),
        );
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(4 * i + 64) as *mut __m256i,
            _mm256_permute2x128_si256(c0, c1, 0x31),
        );
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(4 * i + 96) as *mut __m256i,
            _mm256_permute2x128_si256(c2, c3, 0x31),
        );
        i += 32;
    }
    i
}

fn shuffle8(src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let n = src.len();
    let count = n / 8;
    let (p0, r) = dst.split_at_mut(count);
    let (p1, r) = r.split_at_mut(count);
    let (p2, r) = r.split_at_mut(count);
    let (p3, r) = r.split_at_mut(count);
    let (p4, r) = r.split_at_mut(count);
    let (p5, r) = r.split_at_mut(count);
    let (p6, r) = r.split_at_mut(count);
    let (p7, tail) = r.split_at_mut(count);
    let mut planes = [p0, p1, p2, p3, p4, p5, p6, p7];
    #[cfg(target_arch = "x86_64")]
    let mut i = if is_x86_feature_detected!("avx2") {
        unsafe { shuffle8_avx2(src, &mut planes) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0;
    while i < count {
        let base = 8 * i;
        for j in 0..8 {
            planes[j][i] = src[base + j];
        }
        i += 1;
    }
    if !tail.is_empty() {
        tail.copy_from_slice(&src[count * 8..]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn shuffle8_avx2(src: &[u8], planes: &mut [&mut [u8]; 8]) -> usize {
    use std::arch::x86_64::*;
    let count = planes[0].len();
    let mask = _mm256_setr_epi8(
        0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15,
        0, 8, 1, 9, 2, 10, 3, 11, 4, 12, 5, 13, 6, 14, 7, 15,
    );
    let mut i = 0usize;
    while i + 16 <= count {
        let v0 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(8 * i) as *const __m256i),
            mask,
        );
        let v1 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(8 * i + 32) as *const __m256i),
            mask,
        );
        let v2 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(8 * i + 64) as *const __m256i),
            mask,
        );
        let v3 = _mm256_shuffle_epi8(
            _mm256_loadu_si256(src.as_ptr().add(8 * i + 96) as *const __m256i),
            mask,
        );
        let a0 = _mm256_permute2x128_si256(v0, v2, 0x20);
        let a1 = _mm256_permute2x128_si256(v0, v2, 0x31);
        let a2 = _mm256_permute2x128_si256(v1, v3, 0x20);
        let a3 = _mm256_permute2x128_si256(v1, v3, 0x31);
        let b0 = _mm256_unpacklo_epi16(a0, a1);
        let b1 = _mm256_unpackhi_epi16(a0, a1);
        let b2 = _mm256_unpacklo_epi16(a2, a3);
        let b3 = _mm256_unpackhi_epi16(a2, a3);
        let q0 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi32(b0, b2), 0b11_01_10_00);
        let q1 = _mm256_permute4x64_epi64(_mm256_unpackhi_epi32(b0, b2), 0b11_01_10_00);
        let q2 = _mm256_permute4x64_epi64(_mm256_unpacklo_epi32(b1, b3), 0b11_01_10_00);
        let q3 = _mm256_permute4x64_epi64(_mm256_unpackhi_epi32(b1, b3), 0b11_01_10_00);
        _mm_storeu_si128(planes[0].as_mut_ptr().add(i) as *mut __m128i, _mm256_castsi256_si128(q0));
        _mm_storeu_si128(planes[1].as_mut_ptr().add(i) as *mut __m128i, _mm256_extracti128_si256(q0, 1));
        _mm_storeu_si128(planes[2].as_mut_ptr().add(i) as *mut __m128i, _mm256_castsi256_si128(q1));
        _mm_storeu_si128(planes[3].as_mut_ptr().add(i) as *mut __m128i, _mm256_extracti128_si256(q1, 1));
        _mm_storeu_si128(planes[4].as_mut_ptr().add(i) as *mut __m128i, _mm256_castsi256_si128(q2));
        _mm_storeu_si128(planes[5].as_mut_ptr().add(i) as *mut __m128i, _mm256_extracti128_si256(q2, 1));
        _mm_storeu_si128(planes[6].as_mut_ptr().add(i) as *mut __m128i, _mm256_castsi256_si128(q3));
        _mm_storeu_si128(planes[7].as_mut_ptr().add(i) as *mut __m128i, _mm256_extracti128_si256(q3, 1));
        i += 16;
    }
    i
}

fn unshuffle8(src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let n = src.len();
    let count = n / 8;
    let planes: [&[u8]; 8] = [
        &src[0..count],
        &src[count..2 * count],
        &src[2 * count..3 * count],
        &src[3 * count..4 * count],
        &src[4 * count..5 * count],
        &src[5 * count..6 * count],
        &src[6 * count..7 * count],
        &src[7 * count..8 * count],
    ];
    #[cfg(target_arch = "x86_64")]
    let mut i = if is_x86_feature_detected!("avx2") {
        unsafe { unshuffle8_avx2(&planes, dst) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0;
    while i < count {
        let base = 8 * i;
        for j in 0..8 {
            dst[base + j] = planes[j][i];
        }
        i += 1;
    }
    if count * 8 < n {
        dst[count * 8..].copy_from_slice(&src[count * 8..]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unshuffle8_avx2(planes: &[&[u8]; 8], dst: &mut [u8]) -> usize {
    use std::arch::x86_64::*;
    let count = planes[0].len();
    let mut i = 0usize;
    while i + 32 <= count {
        let b0 = _mm256_loadu_si256(planes[0].as_ptr().add(i) as *const __m256i);
        let b1 = _mm256_loadu_si256(planes[1].as_ptr().add(i) as *const __m256i);
        let b2 = _mm256_loadu_si256(planes[2].as_ptr().add(i) as *const __m256i);
        let b3 = _mm256_loadu_si256(planes[3].as_ptr().add(i) as *const __m256i);
        let b4 = _mm256_loadu_si256(planes[4].as_ptr().add(i) as *const __m256i);
        let b5 = _mm256_loadu_si256(planes[5].as_ptr().add(i) as *const __m256i);
        let b6 = _mm256_loadu_si256(planes[6].as_ptr().add(i) as *const __m256i);
        let b7 = _mm256_loadu_si256(planes[7].as_ptr().add(i) as *const __m256i);
        let w01_lo = _mm256_unpacklo_epi8(b0, b1);
        let w01_hi = _mm256_unpackhi_epi8(b0, b1);
        let w23_lo = _mm256_unpacklo_epi8(b2, b3);
        let w23_hi = _mm256_unpackhi_epi8(b2, b3);
        let w45_lo = _mm256_unpacklo_epi8(b4, b5);
        let w45_hi = _mm256_unpackhi_epi8(b4, b5);
        let w67_lo = _mm256_unpacklo_epi8(b6, b7);
        let w67_hi = _mm256_unpackhi_epi8(b6, b7);
        let pairs = [
            (
                _mm256_unpacklo_epi16(w01_lo, w23_lo),
                _mm256_unpacklo_epi16(w45_lo, w67_lo),
                0,
            ),
            (
                _mm256_unpackhi_epi16(w01_lo, w23_lo),
                _mm256_unpackhi_epi16(w45_lo, w67_lo),
                32,
            ),
            (
                _mm256_unpacklo_epi16(w01_hi, w23_hi),
                _mm256_unpacklo_epi16(w45_hi, w67_hi),
                64,
            ),
            (
                _mm256_unpackhi_epi16(w01_hi, w23_hi),
                _mm256_unpackhi_epi16(w45_hi, w67_hi),
                96,
            ),
        ];
        for (lo, hi, off_lo) in pairs {
            let q0 = _mm256_unpacklo_epi32(lo, hi);
            let q1 = _mm256_unpackhi_epi32(lo, hi);
            _mm256_storeu_si256(
                dst.as_mut_ptr().add(8 * i + off_lo) as *mut __m256i,
                _mm256_permute2x128_si256(q0, q1, 0x20),
            );
            _mm256_storeu_si256(
                dst.as_mut_ptr().add(8 * i + 128 + off_lo) as *mut __m256i,
                _mm256_permute2x128_si256(q0, q1, 0x31),
            );
        }
        i += 32;
    }
    i
}

/// Validates `page_mask` for `raw_len` and returns `(nonzero_len, has_zero_pages)`.
/// For page-aligned chunks up to `CHUNK_BYTES` (64 pages), bit `p` marks page `p` non-zero.
/// For non-page-multiple chunks (direct unit API only), `0` is all-zero and `u64::MAX` is unstripped.
fn resolve_page_mask(raw_len: usize, page_mask: u64) -> Option<(usize, bool)> {
    if raw_len == 0 {
        return (page_mask == 0).then_some((0, false));
    }
    if raw_len <= CHUNK_BYTES && raw_len % PAGE_SZ == 0 {
        let npages = raw_len / PAGE_SZ;
        let valid_bits = if npages == CHUNK_PAGES {
            u64::MAX
        } else {
            (1u64 << npages) - 1
        };
        if (page_mask & !valid_bits) != 0 {
            return None;
        }
        let nz = (page_mask.count_ones() as usize) * PAGE_SZ;
        Some((nz, nz < raw_len))
    } else if page_mask == 0 {
        Some((0, false))
    } else if page_mask == u64::MAX {
        Some((raw_len, false))
    } else {
        None
    }
}

struct ChunkCompressor {
    cctx: zstd::zstd_safe::CCtx<'static>,
    packed: Vec<u8>,
    xf_buf: Vec<u8>,
    comp_buf: Vec<u8>,
    probe_sample: [u8; 8192],
    probe_xf: [u8; 8192],
    probe_out: Vec<u8>,
}

impl ChunkCompressor {
    fn new() -> Self {
        let mut cctx = zstd::zstd_safe::CCtx::create();
        let _ = cctx.set_parameter(zstd::zstd_safe::CParameter::CompressionLevel(ZSTD_LEVEL));
        let _ = cctx.set_parameter(zstd::zstd_safe::CParameter::WindowLog(ZSTD_WINDOW_LOG));
        let _ = cctx.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(false));
        let _ = cctx.set_parameter(zstd::zstd_safe::CParameter::ContentSizeFlag(false));
        Self {
            cctx,
            packed: Vec::with_capacity(CHUNK_BYTES),
            xf_buf: vec![0u8; CHUNK_BYTES],
            comp_buf: vec![0u8; zstd::zstd_safe::compress_bound(CHUNK_BYTES)],
            probe_sample: [0u8; 8192],
            probe_xf: [0u8; 8192],
            probe_out: vec![0u8; zstd::zstd_safe::compress_bound(8192)],
        }
    }

    fn probe_encoding(&mut self, data: &[u8]) -> ChunkEncoding {
        let n = data.len();
        if n < 2048 {
            return ChunkEncoding::Zstd;
        }
        let slen = if n >= 64 * 1024 {
            8192usize
        } else if n >= 32 * 1024 {
            4096usize
        } else if n >= 8192 {
            2048usize
        } else {
            n & !7
        };
        let s: &[u8] = if n < 8192 {
            &data[..slen]
        } else {
            let blocks = 16usize;
            let bsz = slen / blocks;
            let stride = (n - bsz) / (blocks - 1);
            for k in 0..blocks {
                let off = (k * stride) & !7;
                self.probe_sample[k * bsz..(k + 1) * bsz]
                    .copy_from_slice(&data[off..off + bsz]);
            }
            &self.probe_sample[..slen]
        };

        let mut bs = [[0u64; 4]; 8];
        let mut zc = [0u16; 8];
        for w in s.chunks_exact(8) {
            for j in 0..8 {
                let b = w[j];
                if b == 0 {
                    zc[j] += 1;
                }
                bs[j][(b >> 6) as usize] |= 1u64 << (b & 63);
            }
        }
        let pop4 = |m: [u64; 4]| {
            m[0].count_ones() + m[1].count_ones() + m[2].count_ones() + m[3].count_ones()
        };
        let or4 = |a: [u64; 4], b: [u64; 4]| [a[0] | b[0], a[1] | b[1], a[2] | b[2], a[3] | b[3]];

        let mut min8 = 256u32;
        let mut max8 = 0u32;
        for b in &bs {
            let d = pop4(*b);
            min8 = min8.min(d);
            max8 = max8.max(d);
        }
        let b4 = [
            or4(bs[0], bs[4]),
            or4(bs[1], bs[5]),
            or4(bs[2], bs[6]),
            or4(bs[3], bs[7]),
        ];
        let d4 = [pop4(b4[0]), pop4(b4[1]), pop4(b4[2]), pop4(b4[3])];
        let min4 = *d4.iter().min().unwrap();
        let max4 = *d4.iter().max().unwrap();
        let b2 = [or4(b4[0], b4[2]), or4(b4[1], b4[3])];
        let d2_0 = pop4(b2[0]);
        let d2_1 = pop4(b2[1]);
        let union_all = pop4(or4(b2[0], b2[1]));

        let lane_len = (slen / 8) as u32;
        let min_rand = (lane_len * 3 / 5).min(190);
        if union_all >= 248 && min8 >= min_rand {
            if let Ok(sz) = self.cctx.compress2(&mut self.probe_out, s) {
                if sz >= slen * 98 / 100 {
                    return ChunkEncoding::Raw;
                }
            }
        }

        let z_even = zc[0] + zc[2] + zc[4] + zc[6];
        let z_odd = zc[1] + zc[3] + zc[5] + zc[7];
        let z4 = [zc[0] + zc[4], zc[1] + zc[5], zc[2] + zc[6], zc[3] + zc[7]];
        let z4_spread = (*z4.iter().max().unwrap() - *z4.iter().min().unwrap()) as usize;
        let z8_spread = (*zc.iter().max().unwrap() - *zc.iter().min().unwrap()) as usize;

        let asym2 = d2_0.abs_diff(d2_1) >= 24 || z_even.abs_diff(z_odd) as usize > slen / 16;
        let asym4 = (max4 - min4) >= 24 || z4_spread > slen / 32;
        let asym8 = (max8 - min8) >= 28 || z8_spread > slen / 48;
        if !(asym2 || asym4 || asym8) {
            return ChunkEncoding::Zstd;
        }

        let base_sz = self
            .cctx
            .compress2(&mut self.probe_out, s)
            .unwrap_or(slen)
            .min(slen);
        let thresh = base_sz * 97 / 100;
        let mut best_enc = ChunkEncoding::Zstd;
        let mut best_sz = base_sz;

        if asym2 {
            shuffle2(s, &mut self.probe_xf[..slen]);
            if let Ok(sz) = self
                .cctx
                .compress2(&mut self.probe_out, &self.probe_xf[..slen])
            {
                if sz < thresh && sz < best_sz {
                    best_sz = sz;
                    best_enc = ChunkEncoding::ZstdShuffle2;
                }
            }
        }
        if asym4 {
            shuffle4(s, &mut self.probe_xf[..slen]);
            if let Ok(sz) = self
                .cctx
                .compress2(&mut self.probe_out, &self.probe_xf[..slen])
            {
                if sz < thresh && sz < best_sz {
                    best_sz = sz;
                    best_enc = ChunkEncoding::ZstdShuffle4;
                }
            }
        }
        if asym8 {
            shuffle8(s, &mut self.probe_xf[..slen]);
            if let Ok(sz) = self
                .cctx
                .compress2(&mut self.probe_out, &self.probe_xf[..slen])
            {
                if sz < thresh && sz < best_sz {
                    best_enc = ChunkEncoding::ZstdShuffle8;
                }
            }
        }
        best_enc
    }

    /// Compresses `raw` using internal scratch buffers, returning `(encoding, page_mask, stored_slice)`.
    fn compress<'a>(&'a mut self, raw: &'a [u8]) -> (ChunkEncoding, u64, &'a [u8]) {
        if raw.is_empty() {
            return (ChunkEncoding::AllZero, 0, &[]);
        }

        let (page_mask, use_packed) = if raw.len() <= CHUNK_BYTES && raw.len() % PAGE_SZ == 0 {
            let mut mask = 0u64;
            self.packed.clear();
            let mut any_zero = false;
            for (p, page) in raw.chunks_exact(PAGE_SZ).enumerate() {
                if !is_page_all_zero(page) {
                    mask |= 1u64 << p;
                    self.packed.extend_from_slice(page);
                } else {
                    any_zero = true;
                }
            }
            if mask == 0 {
                return (ChunkEncoding::AllZero, 0, &[]);
            }
            (mask, any_zero)
        } else {
            if is_page_all_zero(raw) {
                return (ChunkEncoding::AllZero, 0, &[]);
            }
            (u64::MAX, false)
        };

        let nz_len = if use_packed { self.packed.len() } else { raw.len() };
        let pick = if use_packed {
            // Avoid double-borrowing `self` by taking a temporary slice copy only via indices
            let packed_ptr = self.packed.as_ptr();
            let packed_slice = unsafe { std::slice::from_raw_parts(packed_ptr, nz_len) };
            self.probe_encoding(packed_slice)
        } else {
            self.probe_encoding(raw)
        };

        if pick == ChunkEncoding::Raw {
            let out_slice = if use_packed { &self.packed[..nz_len] } else { raw };
            return (ChunkEncoding::Raw, page_mask, out_slice);
        }

        let bound = zstd::zstd_safe::compress_bound(nz_len);
        if self.comp_buf.len() < bound {
            self.comp_buf.resize(bound, 0);
        }
        if pick != ChunkEncoding::Zstd && self.xf_buf.len() < nz_len {
            self.xf_buf.resize(nz_len, 0);
        }

        let comp_res = {
            let src_slice: &[u8] = if use_packed { &self.packed[..nz_len] } else { raw };
            let codec_in: &[u8] = match pick {
                ChunkEncoding::Zstd => src_slice,
                ChunkEncoding::ZstdShuffle2 => {
                    shuffle2(src_slice, &mut self.xf_buf[..nz_len]);
                    &self.xf_buf[..nz_len]
                }
                ChunkEncoding::ZstdShuffle4 => {
                    shuffle4(src_slice, &mut self.xf_buf[..nz_len]);
                    &self.xf_buf[..nz_len]
                }
                ChunkEncoding::ZstdShuffle8 => {
                    shuffle8(src_slice, &mut self.xf_buf[..nz_len]);
                    &self.xf_buf[..nz_len]
                }
                _ => src_slice,
            };
            self.cctx.compress2(&mut self.comp_buf[..bound], codec_in)
        };

        match comp_res {
            Ok(n) if n > 0 && n < nz_len => (pick, page_mask, &self.comp_buf[..n]),
            _ => {
                let out_slice = if use_packed { &self.packed[..nz_len] } else { raw };
                (ChunkEncoding::Raw, page_mask, out_slice)
            }
        }
    }
}

/// Decompresses `stored` (using `encoding`) into the `nz_len`-byte payload, inverting any
/// byte-plane shuffle. Returns `Some(payload_slice)` pointing into `stored`, `dec`, or `unxf`.
fn decompress_payload<'a>(
    encoding: ChunkEncoding,
    stored: &'a [u8],
    nz_len: usize,
    dctx: &mut zstd::zstd_safe::DCtx<'static>,
    xpress_ws: &mut Vec<u8>,
    dec: &'a mut Vec<u8>,
    unxf: &'a mut Vec<u8>,
) -> Option<&'a [u8]> {
    match encoding {
        ChunkEncoding::AllZero => (nz_len == 0 && stored.is_empty()).then_some(&[][..]),
        ChunkEncoding::Raw => (stored.len() == nz_len).then_some(stored),
        ChunkEncoding::XpressHuff => {
            if stored.is_empty() || nz_len == 0 {
                return None;
            }
            let api = xpress_api()?;
            if xpress_ws.len() < api.decomp_ws_size {
                xpress_ws.resize(api.decomp_ws_size, 0);
            }
            if dec.len() < nz_len {
                dec.resize(nz_len, 0);
            }
            let mut out_len: u32 = 0;
            let st = unsafe {
                (api.decompress)(
                    COMPRESSION_FORMAT_XPRESS_HUFF,
                    dec.as_mut_ptr(),
                    nz_len as u32,
                    stored.as_ptr(),
                    stored.len() as u32,
                    &mut out_len,
                    xpress_ws.as_mut_ptr() as *mut c_void,
                )
            };
            (st == 0 && out_len as usize == nz_len).then_some(&dec[..nz_len])
        }
        ChunkEncoding::Zstd
        | ChunkEncoding::ZstdShuffle2
        | ChunkEncoding::ZstdShuffle4
        | ChunkEncoding::ZstdShuffle8 => {
            if stored.is_empty() || nz_len == 0 {
                return None;
            }
            if dec.len() < nz_len {
                dec.resize(nz_len, 0);
            }
            let got = dctx.decompress(&mut dec[..nz_len], stored).ok()?;
            if got != nz_len {
                return None;
            }
            match encoding {
                ChunkEncoding::Zstd => Some(&dec[..nz_len]),
                ChunkEncoding::ZstdShuffle2 => {
                    if unxf.len() < nz_len {
                        unxf.resize(nz_len, 0);
                    }
                    unshuffle2(&dec[..nz_len], &mut unxf[..nz_len]);
                    Some(&unxf[..nz_len])
                }
                ChunkEncoding::ZstdShuffle4 => {
                    if unxf.len() < nz_len {
                        unxf.resize(nz_len, 0);
                    }
                    unshuffle4(&dec[..nz_len], &mut unxf[..nz_len]);
                    Some(&unxf[..nz_len])
                }
                ChunkEncoding::ZstdShuffle8 => {
                    if unxf.len() < nz_len {
                        unxf.resize(nz_len, 0);
                    }
                    unshuffle8(&dec[..nz_len], &mut unxf[..nz_len]);
                    Some(&unxf[..nz_len])
                }
                _ => unreachable!(),
            }
        }
    }
}

fn scatter_masked_pages(page_mask: u64, payload: &[u8], dest: &mut [u8]) -> bool {
    dest.fill(0);
    let mut src_off = 0usize;
    let mut m = page_mask;
    while m != 0 {
        let p = m.trailing_zeros() as usize;
        let rlen = (!(m >> p)).trailing_zeros() as usize;
        let bytes = rlen * PAGE_SZ;
        let dst_off = p * PAGE_SZ;
        if src_off + bytes > payload.len() || dst_off + bytes > dest.len() {
            return false;
        }
        dest[dst_off..dst_off + bytes].copy_from_slice(&payload[src_off..src_off + bytes]);
        src_off += bytes;
        let clear = if rlen == 64 {
            u64::MAX
        } else {
            ((1u64 << rlen) - 1) << p
        };
        m &= !clear;
    }
    src_off == payload.len()
}

pub fn prepare_suspended_pid(
    pid: u32,
    scope: CryoScope,
    budget_rem: usize,
    should_abort: &(dyn Fn() -> bool + Sync),
) -> Option<PreparedCryoImage> {
    if budget_rem == 0 || should_abort() {
        return None;
    }

    unsafe {
        let hproc = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ,
            0,
            pid,
        );
        if hproc.is_null() {
            return None;
        }

        let (excl_allocs, excl_ranges) = collect_exclusions(hproc, pid);
        let (allocations, images) = survey_address_space(hproc, &excl_allocs);
        let strict_no_io = scope == CryoScope::GcPoolsAndHeaps && no_thread_has_queued_io(pid);
        let pools_ok = match scope {
            CryoScope::GcCagesOnly => false,
            CryoScope::GcAndPools => {
                let guarded = guarded_ranges(&allocations);
                queued_io_cannot_reach(hproc, pid, &images, &guarded)
            }
            CryoScope::GcPoolsAndHeaps => {
                strict_no_io || {
                    let guarded = guarded_ranges(&allocations);
                    queued_io_cannot_reach(hproc, pid, &images, &guarded)
                }
            }
        };
        let heaps_ok = strict_no_io;

        let mut primary_heap_cache: HashMap<usize, bool> = HashMap::new();
        let mut verified_heaps: HashMap<usize, usize> = HashMap::new();
        if heaps_ok {
            for (&ab, st) in &allocations {
                if !st.is_gc_cage(ab)
                    && !st.is_pool()
                    && is_verified_nt_heap_segment(
                        hproc,
                        ab,
                        st,
                        &allocations,
                        &mut primary_heap_cache,
                    )
                {
                    verified_heaps.insert(ab, PAGE_SZ);
                }
            }
            collect_verified_segment_heaps(hproc, &allocations, &mut verified_heaps);
        }

        let mut candidate_runs: Vec<(usize, usize)> = Vec::new();
        let mut ws_buf: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = Vec::new();
        for (ab, st) in allocations {
            if should_abort() {
                CloseHandle(hproc);
                return None;
            }
            let heap_skip = if heaps_ok {
                verified_heaps.get(&ab).copied()
            } else {
                None
            };
            let take = st.is_gc_cage(ab) || (pools_ok && st.is_pool()) || heap_skip.is_some();
            if !take {
                continue;
            }
            let min_va = heap_skip.map_or(0, |skip| ab.saturating_add(skip));
            for (raw_base, raw_size) in st.rw_ranges {
                let region_end = raw_base.saturating_add(raw_size);
                let base_addr = raw_base.max(min_va);
                if region_end <= base_addr || region_end - base_addr < MIN_RUN_BYTES {
                    continue;
                }
                let region_size = region_end - base_addr;
                let total_pages = region_size / PAGE_SZ;
                let mut off = 0usize;
                let mut cur_start = 0usize;
                let mut cur_len = 0usize;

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
                    if K32QueryWorkingSetEx(hproc, ws_buf.as_mut_ptr() as *mut c_void, cb) != 0 {
                        for entry in &ws_buf {
                            let va = entry.VirtualAddress as usize;
                            let flags = entry.VirtualAttributes.Flags;
                            let valid = (flags & 1) != 0;
                            let locked_or_large = ((flags >> 22) & 3) != 0;
                            let excluded = excl_ranges.iter().any(|&(s, e)| va >= s && va < e);
                            if valid && !locked_or_large && !excluded {
                                if cur_len == 0 {
                                    cur_start = va;
                                }
                                cur_len += PAGE_SZ;
                            } else {
                                if cur_len >= MIN_RUN_BYTES {
                                    candidate_runs.push((cur_start, cur_len));
                                }
                                cur_len = 0;
                            }
                        }
                    } else {
                        if cur_len >= MIN_RUN_BYTES {
                            candidate_runs.push((cur_start, cur_len));
                        }
                        cur_len = 0;
                    }
                    off += n;
                }
                if cur_len >= MIN_RUN_BYTES {
                    candidate_runs.push((cur_start, cur_len));
                }
            }
        }

        if candidate_runs.is_empty() || should_abort() {
            CloseHandle(hproc);
            return None;
        }

        // Flatten all runs into 256 KiB chunk work items so large runs parallelize across workers.
        let mut chunk_specs: Vec<(usize, usize, usize)> = Vec::new();
        let mut run_chunk_ranges: Vec<(usize, usize)> = Vec::with_capacity(candidate_runs.len());
        let mut candidate_bytes = 0usize;
        for (ri, &(r_va, r_len)) in candidate_runs.iter().enumerate() {
            candidate_bytes = candidate_bytes.saturating_add(r_len);
            let start_ci = chunk_specs.len();
            let mut off = 0usize;
            while off < r_len {
                let csz = (r_len - off).min(CHUNK_BYTES);
                chunk_specs.push((ri, r_va + off, csz));
                off += csz;
            }
            run_chunk_ranges.push((start_ci, chunk_specs.len()));
        }

        let threads = compress_thread_count().min(chunk_specs.len());
        let arenas: Vec<std::sync::Mutex<Option<ScratchArena>>> =
            (0..threads).map(|_| std::sync::Mutex::new(None)).collect();
        let worker_outputs: Vec<std::sync::Mutex<Vec<(usize, PreparedChunk)>>> =
            (0..threads).map(|_| std::sync::Mutex::new(Vec::new())).collect();
        let run_failed: Vec<std::sync::atomic::AtomicBool> = (0..candidate_runs.len())
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let aborted = std::sync::atomic::AtomicBool::new(false);
        let h_raw = hproc as usize;

        compress_pool().scope(|s| {
            let specs_ref = &chunk_specs;
            let next_ref = &next_idx;
            let abort_ref = &aborted;
            let failed_ref = &run_failed;
            let arenas_ref = &arenas;
            let outputs_ref = &worker_outputs;
            for worker in 0..threads {
                s.spawn(move |_| {
                    let h = h_raw as HANDLE;
                    let Some(mut arena) = ScratchArena::new(candidate_bytes) else {
                        abort_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                        return;
                    };
                    let mut raw_buf = vec![0u8; CHUNK_BYTES];
                    let mut comp = ChunkCompressor::new();
                    let mut local_out: Vec<(usize, PreparedChunk)> = Vec::new();
                    loop {
                        if abort_ref.load(std::sync::atomic::Ordering::Relaxed) || should_abort() {
                            abort_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                            break;
                        }
                        let ci = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if ci >= specs_ref.len() {
                            break;
                        }
                        let (ri, cva, csz) = specs_ref[ci];
                        if failed_ref[ri].load(std::sync::atomic::Ordering::Relaxed) {
                            continue;
                        }
                        let mut got = 0usize;
                        if ReadProcessMemory(
                            h,
                            cva as *const c_void,
                            raw_buf.as_mut_ptr() as *mut c_void,
                            csz,
                            &mut got,
                        ) == 0
                            || got != csz
                        {
                            failed_ref[ri].store(true, std::sync::atomic::Ordering::Relaxed);
                            continue;
                        }
                        let (enc, page_mask, stored) = comp.compress(&raw_buf[..csz]);
                        let (arena_off, stored_len) = if enc == ChunkEncoding::AllZero {
                            (0, 0)
                        } else {
                            let Some(at) = arena.push(stored) else {
                                failed_ref[ri].store(true, std::sync::atomic::Ordering::Relaxed);
                                continue;
                            };
                            (at, stored.len())
                        };
                        local_out.push((
                            ci,
                            PreparedChunk {
                                va: cva,
                                raw_len: csz,
                                page_mask,
                                encoding: enc,
                                worker,
                                arena_off,
                                stored_len,
                            },
                        ));
                    }
                    *arenas_ref[worker].lock().unwrap_or_else(|e| e.into_inner()) = Some(arena);
                    *outputs_ref[worker].lock().unwrap_or_else(|e| e.into_inner()) = local_out;
                });
            }
        });
        CloseHandle(hproc);

        if aborted.load(std::sync::atomic::Ordering::Relaxed) || should_abort() {
            return None;
        }
        let arenas: Vec<Option<ScratchArena>> = arenas
            .into_iter()
            .map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
            .collect();

        let mut by_ci: Vec<Option<PreparedChunk>> = vec![None; chunk_specs.len()];
        for mtx in worker_outputs {
            for (ci, chunk) in mtx.into_inner().unwrap_or_else(|e| e.into_inner()) {
                by_ci[ci] = Some(chunk);
            }
        }

        let mut used_blob = 0usize;
        let mut used_total = HEADER_SZ;
        let mut selected: Vec<(usize, usize, Vec<PreparedChunk>)> = Vec::new();
        for (ri, &(r_va, r_len)) in candidate_runs.iter().enumerate() {
            if run_failed[ri].load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            let (c0, c1) = run_chunk_ranges[ri];
            let mut r_chunks = Vec::with_capacity(c1 - c0);
            let mut run_stored = 0usize;
            let mut complete = true;
            for slot in &by_ci[c0..c1] {
                let Some(ch) = *slot else {
                    complete = false;
                    break;
                };
                run_stored = run_stored.saturating_add(ch.stored_len);
                r_chunks.push(ch);
            }
            if !complete || r_chunks.is_empty() || !is_run_worth_decommitting(r_len, run_stored) {
                continue;
            }
            let delta = RUN_SZ
                .saturating_add(r_chunks.len().saturating_mul(CHUNK_SZ))
                .saturating_add(run_stored);
            if used_total.saturating_add(delta) > budget_rem {
                continue;
            }
            used_blob = used_blob.saturating_add(run_stored);
            used_total = used_total.saturating_add(delta);
            selected.push((r_va, r_len, r_chunks));
        }
        if selected.is_empty() {
            return None;
        }

        let run_count = selected.len();
        let chunk_count: usize = selected.iter().map(|(_, _, c)| c.len()).sum();
        let chunks_off = HEADER_SZ + run_count * RUN_SZ;
        let blob_off = chunks_off + chunk_count * CHUNK_SZ;
        let total_len = blob_off + used_blob;
        let image = SharedImage::create(total_len)?;

        let nonce = new_nonce();
        image.write_at(
            0,
            ImageHeader {
                magic: CRYO_IMAGE_MAGIC,
                version: CRYO_IMAGE_VERSION,
                target_pid: pid,
                nonce,
                total_len: total_len as u64,
                run_count: run_count as u32,
                chunk_count: chunk_count as u32,
                blob_offset: blob_off as u64,
                blob_len: used_blob as u64,
            },
        );
        let mut chunk_idx = 0usize;
        let mut blob_cursor = 0usize;
        for (run_idx, (r_va, r_len, c_chunks)) in selected.iter().enumerate() {
            image.write_at(
                HEADER_SZ + run_idx * RUN_SZ,
                RunRec {
                    va: *r_va as u64,
                    len: *r_len as u64,
                    decommitted: 0,
                    _pad: 0,
                },
            );
            for ch in c_chunks {
                let data: &[u8] = if ch.stored_len == 0 {
                    &[]
                } else {
                    match arenas[ch.worker].as_ref() {
                        Some(arena) => arena.slice(ch.arena_off, ch.stored_len),
                        None => return None,
                    }
                };
                image.write_at(
                    chunks_off + chunk_idx * CHUNK_SZ,
                    ChunkRec {
                        va: ch.va as u64,
                        blob_off: blob_cursor as u64,
                        page_mask: ch.page_mask,
                        raw_len: ch.raw_len as u32,
                        stored_len: data.len() as u32,
                        encoding: ch.encoding.to_u32(),
                        run_index: run_idx as u32,
                    },
                );
                if !data.is_empty() {
                    image.write_bytes_at(blob_off + blob_cursor, data);
                }
                blob_cursor += data.len();
                chunk_idx += 1;
            }
        }
        let run_ranges: Vec<(usize, usize)> =
            selected.iter().map(|(va, len, _)| (*va, *len)).collect();
        Some(PreparedCryoImage {
            pid,
            image,
            nonce,
            run_ranges,
        })
    }
}

pub fn restore_taken_image(pid: u32, img: CryoProcessImage) -> bool {
    unsafe {
        let hproc = OpenProcess(RESTORE_ACCESS, 0, pid);
        if hproc.is_null() {
            return false;
        }
        let ok = if read_remote_header(hproc, pid, &img.info).is_some() {
            let ok = restore_image_bytes(hproc, img.image.as_slice());
            unmap_remote_view(hproc, img.info.view_base as usize);
            ok
        } else {
            true
        };
        CloseHandle(hproc);
        ok
    }
}

/// Compresses a single raw memory chunk using the v2 cryo pipeline (per-page zero-page stripping,
/// fast incompressible skip, and adaptive AVX2 byte-plane shuffle + zstd).
pub fn compress_chunk(raw: &[u8]) -> (ChunkEncoding, u64, Vec<u8>) {
    let mut comp = ChunkCompressor::new();
    let (enc, mask, slice) = comp.compress(raw);
    (enc, mask, slice.to_vec())
}

/// Decompresses a chunk produced by `compress_chunk` (or any supported `ChunkEncoding`) into `dest`.
pub fn decompress_chunk(
    encoding: ChunkEncoding,
    page_mask: u64,
    stored: &[u8],
    dest: &mut [u8],
) -> bool {
    if encoding == ChunkEncoding::AllZero {
        if page_mask != 0 || !stored.is_empty() {
            return false;
        }
        dest.fill(0);
        return true;
    }
    let Some((nz_len, is_masked)) = resolve_page_mask(dest.len(), page_mask) else {
        return false;
    };
    if nz_len == 0 {
        return false;
    }
    let mut dctx = zstd::zstd_safe::DCtx::create();
    let mut xpress_ws = Vec::new();
    let mut dec = Vec::new();
    let mut unxf = Vec::new();
    let Some(payload) = decompress_payload(
        encoding,
        stored,
        nz_len,
        &mut dctx,
        &mut xpress_ws,
        &mut dec,
        &mut unxf,
    ) else {
        return false;
    };
    if is_masked {
        scatter_masked_pages(page_mask, payload, dest)
    } else {
        if payload.len() != dest.len() {
            return false;
        }
        dest.copy_from_slice(payload);
        true
    }
}

/// Compresses a single raw memory chunk using Windows built-in `XPRESS_HUFF` (with a 0-byte
/// `AllZero` fast path). Exposed publicly for deterministic unit testing.
pub fn compress_chunk_xpress(raw: &[u8]) -> (ChunkEncoding, Vec<u8>) {
    if raw.is_empty() || is_page_all_zero(raw) {
        return (ChunkEncoding::AllZero, Vec::new());
    }
    let Some(api) = xpress_api() else {
        return (ChunkEncoding::Raw, raw.to_vec());
    };
    let mut out = vec![0u8; raw.len()];
    let mut ws = vec![0u8; api.comp_ws_size];
    let mut out_len: u32 = 0;
    let status = unsafe {
        (api.compress)(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            raw.as_ptr(),
            raw.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
            PAGE_SZ as u32,
            &mut out_len,
            ws.as_mut_ptr() as *mut c_void,
        )
    };
    if status == 0 && (out_len as usize) < raw.len() {
        out.truncate(out_len as usize);
        (ChunkEncoding::XpressHuff, out)
    } else {
        (ChunkEncoding::Raw, raw.to_vec())
    }
}

/// Decompresses a chunk produced by `compress_chunk_xpress` into `dest` (`dest.len() == raw_len`).
pub fn decompress_chunk_xpress(
    encoding: ChunkEncoding,
    stored: &[u8],
    dest: &mut [u8],
) -> bool {
    let full_mask = if encoding == ChunkEncoding::AllZero {
        0
    } else if dest.len() > 0 && dest.len() <= CHUNK_BYTES && dest.len() % PAGE_SZ == 0 {
        let npages = dest.len() / PAGE_SZ;
        if npages == CHUNK_PAGES {
            u64::MAX
        } else {
            (1u64 << npages) - 1
        }
    } else {
        u64::MAX
    };
    decompress_chunk(encoding, full_mask, stored, dest)
}

/// Returns true when compressing a run saves enough net physical RAM to justify `MEM_DECOMMIT`.
pub fn is_run_worth_decommitting(raw_bytes: usize, stored_bytes: usize) -> bool {
    raw_bytes >= MIN_RUN_BYTES && stored_bytes <= (raw_bytes.saturating_mul(85)) / 100
}

/// Structurally identifies Chromium/V8/Blink pure managed GC cages (V8 4 GiB pointer-compressed
/// JS heap cage, Blink Oilpan 128 KiB-aligned `CppHeap` cage, V8/Wasm 1 GiB cage) while strictly
/// rejecting PartitionAlloc C++ pools (which hold live `mojo::core::ChannelWin` async `OVERLAPPED`
/// `ReadFile` kernel MDLs) and Win32/D3D11/native-addon `PAGE_READWRITE` heaps.
pub fn is_safe_gc_cage(
    alloc_base: usize,
    alloc_prot: u32,
    reserved_bytes: usize,
    rw_regions: usize,
    aligned_128k_regions: usize,
) -> bool {
    if alloc_prot != PAGE_NOACCESS
        || rw_regions == 0
        || reserved_bytes < ONE_GIB
        || (alloc_base & (FOUR_GIB - 1)) != 0
    {
        return false;
    }
    if reserved_bytes == FOUR_GIB {
        aligned_128k_regions.saturating_mul(100) >= rw_regions.saturating_mul(80)
    } else {
        aligned_128k_regions == rw_regions
    }
}

/// A giant `PAGE_NOACCESS` private reservation that is not one of the script-heap cages. In
/// Chromium-family processes these are the PartitionAlloc pools, which hold the buffers of the
/// process's pending pipe reads, so they are only taken when `no_thread_has_queued_io` holds.
pub fn is_large_private_pool(alloc_prot: u32, reserved_bytes: usize, rw_regions: usize) -> bool {
    alloc_prot == PAGE_NOACCESS && rw_regions > 0 && reserved_bytes >= ONE_GIB
}

/// Parses the first `0x38` bytes of a Windows x64 `_HEAP_SEGMENT` at `alloc_base`, returning the
/// owning `_HEAP` base address when the segment signature and self-base match.
pub fn parse_nt_heap_segment_owner(header: &[u8], alloc_base: usize) -> Option<usize> {
    if header.len() < NT_HEAP_HEADER_MIN_BYTES || alloc_base == 0 {
        return None;
    }
    let sig = u32::from_le_bytes(header[0x10..0x14].try_into().ok()?);
    if sig != NT_HEAP_SEGMENT_SIGNATURE {
        return None;
    }
    let heap_ptr = u64::from_le_bytes(header[0x28..0x30].try_into().ok()?) as usize;
    let base_ptr = u64::from_le_bytes(header[0x30..0x38].try_into().ok()?) as usize;
    (heap_ptr != 0 && base_ptr == alloc_base).then_some(heap_ptr)
}

/// Returns true when `header` starts with a Windows `_SEGMENT_HEAP` signature at offset `0x10`.
pub fn parse_segment_heap_signature(header: &[u8]) -> bool {
    header.len() >= 0x14
        && u32::from_le_bytes([header[0x10], header[0x11], header[0x12], header[0x13]])
            == SEGMENT_HEAP_SIGNATURE
}

unsafe fn find_alloc_containing(
    allocations: &HashMap<usize, AllocationStats>,
    addr: usize,
) -> Option<(usize, &AllocationStats)> {
    if let Some(st) = allocations.get(&addr) {
        return Some((addr, st));
    }
    allocations
        .iter()
        .find(|(&ab, st)| addr >= ab && addr < ab.saturating_add(st.reserved_bytes))
        .map(|(&ab, st)| (ab, st))
}

unsafe fn collect_verified_segment_heaps(
    hproc: HANDLE,
    allocations: &HashMap<usize, AllocationStats>,
    verified_heaps: &mut HashMap<usize, usize>,
) {
    let mut hdr = [0u8; SEG_HEAP_SCAN_BYTES];
    for (&ab, st) in allocations {
        if st.is_gc_cage(ab)
            || st.is_pool()
            || !matches!(st.alloc_prot, PAGE_READWRITE | PAGE_NOACCESS)
            || st.rw_regions == 0
        {
            continue;
        }
        let mut got = 0usize;
        if ReadProcessMemory(
            hproc,
            ab as *const c_void,
            hdr.as_mut_ptr() as *mut c_void,
            hdr.len(),
            &mut got,
        ) == 0
            || got < 0x100
            || !parse_segment_heap_signature(&hdr)
        {
            continue;
        }
        verified_heaps.insert(ab, 2 * PAGE_SZ);

        let scan_end = got.saturating_sub(16);
        let mut off = 0x80usize;
        while off <= scan_end {
            let head = ab.saturating_add(off);
            let flink = u64::from_le_bytes(hdr[off..off + 8].try_into().unwrap()) as usize;
            let blink = u64::from_le_bytes(hdr[off + 8..off + 16].try_into().unwrap()) as usize;
            off += 8;

            if flink == head
                || blink == head
                || flink < 0x1_0000
                || blink < 0x1_0000
                || (flink & 0xFFFF) != 0
                || (blink & 0xFFFF) != 0
            {
                continue;
            }
            let Some((_, first_st)) = find_alloc_containing(allocations, flink) else {
                continue;
            };
            if first_st.reserved_bytes < SEG_HEAP_MIN_SEGMENT_BYTES {
                continue;
            }

            let mut found = Vec::new();
            let mut prev = head;
            let mut cur = flink;
            let mut closed = false;
            for _ in 0..256 {
                if (cur & 0xFFFF) != 0 {
                    break;
                }
                let Some((seg_ab, seg_st)) = find_alloc_containing(allocations, cur) else {
                    break;
                };
                if seg_st.is_gc_cage(seg_ab)
                    || seg_st.is_pool()
                    || !matches!(seg_st.alloc_prot, PAGE_READWRITE | PAGE_NOACCESS)
                    || seg_st.reserved_bytes < SEG_HEAP_MIN_SEGMENT_BYTES
                {
                    break;
                }
                let mut links = [0usize; 2];
                let mut lgot = 0usize;
                if ReadProcessMemory(
                    hproc,
                    cur as *const c_void,
                    links.as_mut_ptr() as *mut c_void,
                    std::mem::size_of_val(&links),
                    &mut lgot,
                ) == 0
                    || lgot != std::mem::size_of_val(&links)
                    || links[1] != prev
                {
                    break;
                }
                found.push(seg_ab);
                if links[0] == head {
                    closed = cur == blink;
                    break;
                }
                prev = cur;
                cur = links[0];
            }
            if closed {
                for seg_ab in found {
                    verified_heaps.entry(seg_ab).or_insert(2 * PAGE_SZ);
                }
            }
        }
    }
}

unsafe fn is_verified_nt_heap_segment(
    hproc: HANDLE,
    alloc_base: usize,
    st: &AllocationStats,
    allocations: &HashMap<usize, AllocationStats>,
    primary_heap_cache: &mut HashMap<usize, bool>,
) -> bool {
    if !matches!(st.alloc_prot, PAGE_READWRITE | PAGE_NOACCESS) || st.rw_regions == 0 {
        return false;
    }
    let mut hdr = [0u8; NT_HEAP_HEADER_MIN_BYTES];
    let mut got = 0usize;
    if ReadProcessMemory(
        hproc,
        alloc_base as *const c_void,
        hdr.as_mut_ptr() as *mut c_void,
        hdr.len(),
        &mut got,
    ) == 0
        || got != hdr.len()
    {
        return false;
    }
    let Some(owner) = parse_nt_heap_segment_owner(&hdr, alloc_base) else {
        return false;
    };
    if owner == alloc_base {
        primary_heap_cache.insert(alloc_base, true);
        return true;
    }
    if let Some(&cached) = primary_heap_cache.get(&owner) {
        return cached;
    }
    let owner_ok = allocations.contains_key(&owner) && {
        let mut ohdr = [0u8; NT_HEAP_HEADER_MIN_BYTES];
        let mut ogot = 0usize;
        ReadProcessMemory(
            hproc,
            owner as *const c_void,
            ohdr.as_mut_ptr() as *mut c_void,
            ohdr.len(),
            &mut ogot,
        ) != 0
            && ogot == ohdr.len()
            && parse_nt_heap_segment_owner(&ohdr, owner) == Some(owner)
    };
    primary_heap_cache.insert(owner, owner_ok);
    owner_ok
}

const THREAD_IS_IO_PENDING: u32 = 16;

unsafe fn thread_has_queued_io(nt_qt: NtQueryInformationThreadFn, thread: HANDLE) -> Option<bool> {
    let mut pending: u32 = 0;
    let status = nt_qt(
        thread,
        THREAD_IS_IO_PENDING,
        &mut pending as *mut u32 as *mut c_void,
        std::mem::size_of::<u32>() as u32,
        std::ptr::null_mut(),
    );
    (status == 0).then_some(pending != 0)
}

unsafe fn probe_pipe_pair(tag: u32) -> Option<(HANDLE, HANDLE)> {
    let name: Vec<u16> = format!(
        "\\\\.\\pipe\\focusgate-ioprobe-{}-{}\0",
        GetCurrentProcessId(),
        tag
    )
    .encode_utf16()
    .collect();
    let server = CreateNamedPipeW(
        name.as_ptr(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        4096,
        4096,
        0,
        std::ptr::null(),
    );
    if server == INVALID_HANDLE_VALUE {
        return None;
    }
    let client = CreateFileW(
        name.as_ptr(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        std::ptr::null(),
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        std::ptr::null_mut(),
    );
    if client == INVALID_HANDLE_VALUE {
        CloseHandle(server);
        return None;
    }
    Some((server, client))
}

/// Issues one pending overlapped read on `client`, reports whether the kernel queued it to the
/// calling thread, then cancels and reaps it. `event` selects event-style completion, `port`
/// completion-port style; exactly one of them is non-null.
unsafe fn probe_pending_read(
    nt_qt: NtQueryInformationThreadFn,
    client: HANDLE,
    event: HANDLE,
    port: HANDLE,
) -> Option<bool> {
    // The kernel owns both until the cancelled read is reaped; they are leaked if that fails.
    let ov: *mut OVERLAPPED = Box::into_raw(Box::new(std::mem::zeroed()));
    let buf: *mut [u8; 64] = Box::into_raw(Box::new([0u8; 64]));
    (*ov).hEvent = event;
    let issued = ReadFile(client, buf as *mut u8, 64, std::ptr::null_mut(), ov) == 0
        && GetLastError() == ERROR_IO_PENDING;
    let mut queued = None;
    let mut reaped = !issued;
    if issued {
        queued = thread_has_queued_io(nt_qt, GetCurrentThread());
        CancelIoEx(client, ov);
        let mut transferred = 0u32;
        if port.is_null() {
            GetOverlappedResult(client, ov, &mut transferred, 1);
            reaped = true;
        } else {
            let mut key = 0usize;
            let mut done: *mut OVERLAPPED = std::ptr::null_mut();
            GetQueuedCompletionStatus(port, &mut transferred, &mut key, &mut done, 2000);
            reaped = done == ov;
        }
    }
    if reaped {
        drop(Box::from_raw(ov));
        drop(Box::from_raw(buf));
    }
    queued
}

unsafe fn probe_queued_io_flag() -> bool {
    let Some(nt_qt) = nt_query_thread_fn() else {
        return false;
    };
    if thread_has_queued_io(nt_qt, GetCurrentThread()) != Some(false) {
        return false;
    }
    let Some((server, client)) = probe_pipe_pair(1) else {
        return false;
    };
    let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
    let event_style = if event.is_null() {
        None
    } else {
        probe_pending_read(nt_qt, client, event, std::ptr::null_mut())
    };
    if !event.is_null() {
        CloseHandle(event);
    }
    CloseHandle(client);
    CloseHandle(server);

    let Some((server, client)) = probe_pipe_pair(2) else {
        return false;
    };
    let port = CreateIoCompletionPort(client, std::ptr::null_mut(), 1, 1);
    let port_style = if port.is_null() {
        None
    } else {
        probe_pending_read(nt_qt, client, std::ptr::null_mut(), port)
    };
    CloseHandle(client);
    CloseHandle(server);
    if !port.is_null() {
        CloseHandle(port);
    }
    event_style == Some(true) && port_style == Some(false)
}

/// One-time check, on FocusGate's own pipes, that this Windows build reports queued I/O the way
/// `no_thread_has_queued_io` relies on: an event-style pending read shows on the issuing thread
/// and a completion-port one does not.
pub fn queued_io_flag_is_trustworthy() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        // A fresh thread: the caller's own thread may have I/O of its own in flight.
        std::thread::spawn(|| unsafe { probe_queued_io_flag() })
            .join()
            .unwrap_or(false)
    })
}

/// True when no thread of `pid` has an I/O request queued to it, i.e. nothing can be written into
/// the process's memory by I/O completion while all of its threads are suspended.
///
/// Measured on Windows 11 build 26300 with throwaway processes:
/// - A pending read on a handle bound to a completion port (how Chromium reads its Mojo pipes) is
///   on no thread's list. Its data and status are copied into the process only when one of its
///   threads dequeues the completion, which is after resume. Decommitting the destination buffer
///   meanwhile lost nothing in 11 of 11 runs, with messages of 22 bytes and 100 KB.
/// - A synchronous read, or an overlapped read completed through an event, is on the issuing
///   thread's list. The kernel copies its data and status into the process from an APC while
///   every thread is suspended; a decommitted destination makes the read fail with
///   ERROR_NOACCESS and the data is lost.
/// - A completion-port read joins the second kind for good once any other process has closed its
///   last handle to the same pipe end while the owner keeps one: the kernel then sets
///   `FO_QUEUE_IRP_TO_THREAD` on the file object (`IopCloseFile` -> `IopCleanupProcessResources`
///   -> `IopCancelIrpsInFileObjectList`) and nothing clears it. Handle-listing tools do exactly
///   that to every handle of a process they inspect, so a browser process that such a tool has
///   looked at fails this check until it restarts. FocusGate never duplicates file handles.
///
/// Returns false when any thread cannot be inspected.
pub fn no_thread_has_queued_io(pid: u32) -> bool {
    queued_io_flag_is_trustworthy()
        && unsafe { threads_with_queued_io(pid) }.is_some_and(|t| t.is_empty())
}

/// Ids of the threads of `pid` that have I/O queued to them. `None` when that cannot be
/// established for every thread.
unsafe fn threads_with_queued_io(pid: u32) -> Option<Vec<u32>> {
    let nt_qt = nt_query_thread_fn()?;
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return None;
    }
    let mut te: THREADENTRY32 = std::mem::zeroed();
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut inspected = 0usize;
    let mut queued = Some(Vec::new());
    if Thread32First(snap, &mut te) != 0 {
        loop {
            if te.th32OwnerProcessID == pid {
                let ht = OpenThread(THREAD_QUERY_INFORMATION, 0, te.th32ThreadID);
                let state = if ht.is_null() {
                    None
                } else {
                    let state = thread_has_queued_io(nt_qt, ht);
                    CloseHandle(ht);
                    state
                };
                match (state, queued.as_mut()) {
                    (Some(true), Some(list)) => list.push(te.th32ThreadID),
                    (Some(false), _) => {}
                    _ => {
                        queued = None;
                        break;
                    }
                }
                inspected += 1;
            }
            if Thread32Next(snap, &mut te) == 0 {
                break;
            }
        }
    }
    CloseHandle(snap);
    queued.filter(|_| inspected > 0)
}

/// How each thread of `pid` that has I/O queued would be treated by the allocator-pool gate.
/// `None` when the process cannot be inspected. Read-only; meaningful on a frozen process and a
/// close approximation on a running one whose threads are parked.
pub fn queued_io_report(pid: u32) -> Option<Vec<(u32, QueuedIoOwner)>> {
    if !queued_io_flag_is_trustworthy() {
        return None;
    }
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if hproc.is_null() {
            return None;
        }
        let (allocations, images) = survey_address_space(hproc, &HashSet::new());
        let guarded = guarded_ranges(&allocations);
        let report = queued_io_owners(hproc, pid, &images, &guarded);
        CloseHandle(hproc);
        report
    }
}

unsafe fn queued_io_owners(
    hproc: HANDLE,
    pid: u32,
    images: &[(usize, usize)],
    guarded: &[(usize, usize)],
) -> Option<Vec<(u32, QueuedIoOwner)>> {
    let nt_qt = nt_query_thread_fn()?;
    let space = AddressSpace { hproc, images, guarded };
    let mut memo = ImageMemo::default();
    Some(
        threads_with_queued_io(pid)?
            .into_iter()
            .map(|tid| (tid, classify_queued_thread(&space, &mut memo, nt_qt, tid)))
            .collect(),
    )
}

/// True when no I/O completing while the suspended `pid` is frozen can write into `guarded`:
/// either no thread has I/O queued, or every one that does is a native addon reading into its
/// own memory (see `addon_io`).
unsafe fn queued_io_cannot_reach(
    hproc: HANDLE,
    pid: u32,
    images: &[(usize, usize)],
    guarded: &[(usize, usize)],
) -> bool {
    queued_io_flag_is_trustworthy()
        && queued_io_owners(hproc, pid, images, guarded)
            .is_some_and(|owners| owners.iter().all(|(_, o)| *o == QueuedIoOwner::PrivateAddon))
}

/// Per-allocation totals of a process's private memory.
struct AllocationStats {
    alloc_prot: u32,
    reserved_bytes: usize,
    rw_regions: usize,
    aligned_128k_regions: usize,
    rw_ranges: Vec<(usize, usize)>,
}

impl AllocationStats {
    fn is_gc_cage(&self, alloc_base: usize) -> bool {
        is_safe_gc_cage(
            alloc_base,
            self.alloc_prot,
            self.reserved_bytes,
            self.rw_regions,
            self.aligned_128k_regions,
        )
    }

    fn is_pool(&self) -> bool {
        is_large_private_pool(self.alloc_prot, self.reserved_bytes, self.rw_regions)
    }
}

/// Groups the process's private memory by allocation (skipping `excl`) and lists the `[start,
/// end)` of every mapped image, sorted.
unsafe fn survey_address_space(
    hproc: HANDLE,
    excl: &HashSet<usize>,
) -> (HashMap<usize, AllocationStats>, Vec<(usize, usize)>) {
    let mut allocations: HashMap<usize, AllocationStats> = HashMap::new();
    let mut images: Vec<(usize, usize)> = Vec::new();
    let mut addr: usize = 0;
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let mbi_len = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

    while VirtualQueryEx(hproc, addr as *const c_void, &mut mbi, mbi_len) == mbi_len {
        let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if region_end <= addr {
            break;
        }
        let ab = mbi.AllocationBase as usize;
        if mbi.Type == MEM_IMAGE {
            match images.last_mut() {
                Some(last) if last.0 == ab => last.1 = region_end,
                _ => images.push((ab, region_end)),
            }
        } else if mbi.Type == MEM_PRIVATE
            && (mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE)
            && !excl.contains(&ab)
        {
            let st = allocations.entry(ab).or_insert_with(|| AllocationStats {
                alloc_prot: mbi.AllocationProtect,
                reserved_bytes: 0,
                rw_regions: 0,
                aligned_128k_regions: 0,
                rw_ranges: Vec::new(),
            });
            st.reserved_bytes = st.reserved_bytes.saturating_add(mbi.RegionSize);
            if mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE {
                let base = mbi.BaseAddress as usize;
                st.rw_regions += 1;
                if (base & (OILPAN_GRANULARITY - 1)) == 0
                    && mbi.RegionSize >= OILPAN_GRANULARITY
                    && (mbi.RegionSize & (OILPAN_GRANULARITY - 1)) == 0
                {
                    st.aligned_128k_regions += 1;
                }
                if mbi.RegionSize >= MIN_RUN_BYTES {
                    st.rw_ranges.push((base, mbi.RegionSize));
                }
            }
        }
        addr = region_end;
    }
    (allocations, images)
}

/// The read-write ranges of every garbage-collected heap cage in the process as sorted
/// `(start, len)`, with the number of cages found.
pub(crate) unsafe fn gc_cage_rw_ranges(hproc: HANDLE) -> (usize, Vec<(usize, usize)>) {
    let (allocations, _) = survey_address_space(hproc, &HashSet::new());
    let mut cages = 0usize;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (ab, st) in &allocations {
        if st.is_gc_cage(*ab) {
            cages += 1;
            ranges.extend(st.rw_ranges.iter().copied());
        }
    }
    ranges.sort_unstable();
    (cages, ranges)
}

/// The allocations the compressor may decommit when pools are allowed, as sorted `[start, end)`.
fn guarded_ranges(allocations: &HashMap<usize, AllocationStats>) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = allocations
        .iter()
        .filter(|(ab, st)| st.is_gc_cage(**ab) || st.is_pool())
        .map(|(ab, st)| (*ab, ab.saturating_add(st.reserved_bytes)))
        .collect();
    ranges.sort_unstable();
    ranges
}

fn push_page_range(ranges: &mut Vec<(usize, usize)>, addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    let start = addr & !(PAGE_SZ - 1);
    let end = addr
        .saturating_add(len)
        .saturating_add(PAGE_SZ - 1)
        & !(PAGE_SZ - 1);
    if end > start {
        ranges.push((start, end));
    }
}

unsafe fn collect_exclusions(hproc: HANDLE, pid: u32) -> (HashSet<usize>, Vec<(usize, usize)>) {
    let mut excl_allocs = HashSet::new();
    let mut excl_ranges: Vec<(usize, usize)> = Vec::new();
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let mbi_len = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

    // Exclude PEB and the pages holding RTL_USER_PROCESS_PARAMETERS (and its image/command-line
    // string buffers) so OS command-line queries remain readable while cryo-compressed without
    // excluding the entire default ProcessHeap (where ProcessParameters normally lives).
    if let Some(nt_qp) = nt_query_process_fn() {
        let mut pbi: ProcessBasicInformation = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        if nt_qp(
            hproc,
            0,
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        ) == 0
            && !pbi.peb_base_address.is_null()
        {
            if VirtualQueryEx(hproc, pbi.peb_base_address, &mut mbi, mbi_len) == mbi_len {
                excl_allocs.insert(mbi.AllocationBase as usize);
            }
            let mut proc_params_ptr: usize = 0;
            let mut got = 0usize;
            if ReadProcessMemory(
                hproc,
                (pbi.peb_base_address as usize + 0x20) as *const c_void,
                &mut proc_params_ptr as *mut usize as *mut c_void,
                std::mem::size_of::<usize>(),
                &mut got,
            ) != 0
                && got == std::mem::size_of::<usize>()
                && proc_params_ptr != 0
            {
                let mut pp_hdr = [0u8; 0x80];
                let mut pp_got = 0usize;
                if ReadProcessMemory(
                    hproc,
                    proc_params_ptr as *const c_void,
                    pp_hdr.as_mut_ptr() as *mut c_void,
                    pp_hdr.len(),
                    &mut pp_got,
                ) != 0
                    && pp_got == pp_hdr.len()
                {
                    let max_len = u32::from_le_bytes([pp_hdr[0], pp_hdr[1], pp_hdr[2], pp_hdr[3]]) as usize;
                    let len = u32::from_le_bytes([pp_hdr[4], pp_hdr[5], pp_hdr[6], pp_hdr[7]]) as usize;
                    let flags = u32::from_le_bytes([pp_hdr[8], pp_hdr[9], pp_hdr[10], pp_hdr[11]]);
                    let span = max_len.max(len).clamp(PAGE_SZ, 4 * 1024 * 1024);
                    push_page_range(&mut excl_ranges, proc_params_ptr, span);
                    if (flags & 1) != 0 {
                        for off in [0x60usize, 0x70usize] {
                            let s_len = u16::from_le_bytes([pp_hdr[off], pp_hdr[off + 1]]) as usize;
                            let s_max = u16::from_le_bytes([pp_hdr[off + 2], pp_hdr[off + 3]]) as usize;
                            let s_buf = u64::from_le_bytes([
                                pp_hdr[off + 8],
                                pp_hdr[off + 9],
                                pp_hdr[off + 10],
                                pp_hdr[off + 11],
                                pp_hdr[off + 12],
                                pp_hdr[off + 13],
                                pp_hdr[off + 14],
                                pp_hdr[off + 15],
                            ]) as usize;
                            if s_buf >= PAGE_SZ {
                                push_page_range(&mut excl_ranges, s_buf, s_max.max(s_len));
                            }
                        }
                    }
                } else if VirtualQueryEx(hproc, proc_params_ptr as *const c_void, &mut mbi, mbi_len)
                    == mbi_len
                {
                    excl_allocs.insert(mbi.AllocationBase as usize);
                }
            }
        }
    }

    // Exclude every thread's TEB and stack allocation bases.
    let Some(nt_qt) = nt_query_thread_fn() else {
        return (excl_allocs, excl_ranges);
    };
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return (excl_allocs, excl_ranges);
    }
    let mut te: THREADENTRY32 = std::mem::zeroed();
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    if Thread32First(snap, &mut te) != 0 {
        loop {
            if te.th32OwnerProcessID == pid {
                let ht = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, te.th32ThreadID);
                if !ht.is_null() {
                    let mut tbi: ThreadBasicInformation = std::mem::zeroed();
                    let mut ret_len: u32 = 0;
                    if nt_qt(
                        ht,
                        0,
                        &mut tbi as *mut _ as *mut c_void,
                        std::mem::size_of::<ThreadBasicInformation>() as u32,
                        &mut ret_len,
                    ) == 0
                        && !tbi.teb_base_address.is_null()
                    {
                        if VirtualQueryEx(hproc, tbi.teb_base_address, &mut mbi, mbi_len) == mbi_len
                        {
                            excl_allocs.insert(mbi.AllocationBase as usize);
                        }
                        let mut tib = [0usize; 4];
                        let mut got = 0usize;
                        if ReadProcessMemory(
                            hproc,
                            tbi.teb_base_address,
                            tib.as_mut_ptr() as *mut c_void,
                            std::mem::size_of_val(&tib),
                            &mut got,
                        ) != 0
                            && got == std::mem::size_of_val(&tib)
                        {
                            let stack_base = tib[1];
                            let stack_limit = tib[2];
                            for addr in [stack_limit, stack_base.saturating_sub(PAGE_SZ)] {
                                if addr != 0
                                    && VirtualQueryEx(
                                        hproc,
                                        addr as *const c_void,
                                        &mut mbi,
                                        mbi_len,
                                    ) == mbi_len
                                {
                                    excl_allocs.insert(mbi.AllocationBase as usize);
                                }
                            }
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
    (excl_allocs, excl_ranges)
}

#[derive(Default)]
pub struct CryoStore {
    by_pid: HashMap<u32, CryoProcessImage>,
    total_stored_bytes: usize,
}

impl CryoStore {
    pub fn is_compressed(&self, pid: u32) -> bool {
        self.by_pid.contains_key(&pid)
    }

    pub fn total_stored_bytes(&self) -> u64 {
        self.total_stored_bytes as u64
    }

    pub fn remaining_budget_with_external(&self, external_bytes: usize) -> usize {
        MAX_STORE_BYTES_GLOBAL
            .saturating_sub(self.total_stored_bytes.saturating_add(external_bytes))
    }

    pub fn remaining_budget(&self) -> usize {
        MAX_STORE_BYTES_GLOBAL.saturating_sub(self.total_stored_bytes)
    }

    pub fn stats(&self, pid: u32) -> Option<(u64, u64)> {
        self.by_pid
            .get(&pid)
            .map(|img| (img.decommitted_bytes, img.stored_bytes))
    }

    pub fn ledger_info(&self, pid: u32) -> Option<CryoLedgerInfo> {
        self.by_pid.get(&pid).map(|img| img.info)
    }

    pub fn cleanup_dead_pid(&mut self, pid: u32) {
        if let Some(img) = self.by_pid.remove(&pid) {
            self.total_stored_bytes = self
                .total_stored_bytes
                .saturating_sub(img.stored_bytes as usize);
        }
    }

    pub fn commit_prepared(
        &mut self,
        prepared: PreparedCryoImage,
        should_abort: &(dyn Fn() -> bool + Sync),
        on_armed: &mut dyn FnMut(CryoLedgerInfo),
    ) -> u64 {
        self.commit_prepared_with_external(prepared, 0, should_abort, on_armed)
    }

    pub fn commit_prepared_with_external(
        &mut self,
        prepared: PreparedCryoImage,
        external_store_bytes: usize,
        should_abort: &(dyn Fn() -> bool + Sync),
        on_armed: &mut dyn FnMut(CryoLedgerInfo),
    ) -> u64 {
        let pid = prepared.pid;
        if self.by_pid.contains_key(&pid)
            || self
                .total_stored_bytes
                .saturating_add(external_store_bytes)
                .saturating_add(prepared.image.len)
                > MAX_STORE_BYTES_GLOBAL
            || should_abort()
        {
            return 0;
        }
        unsafe {
            let hproc = OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ,
                0,
                pid,
            );
            if hproc.is_null() {
                return 0;
            }
            let Some(remote_base) = prepared.image.map_into(hproc) else {
                CloseHandle(hproc);
                return 0;
            };
            let info = CryoLedgerInfo {
                view_base: remote_base as u64,
                nonce: prepared.nonce,
            };
            if should_abort() {
                unmap_remote_view(hproc, remote_base);
                CloseHandle(hproc);
                return 0;
            }
            on_armed(info);

            let mut total_decommitted = 0u64;
            for (run_idx, (r_va, r_len)) in prepared.run_ranges.into_iter().enumerate() {
                prepared.image.set_run_decommitted(run_idx, true);
                if VirtualFreeEx(hproc, r_va as *mut c_void, r_len, MEM_DECOMMIT) != 0 {
                    total_decommitted += r_len as u64;
                } else {
                    prepared.image.set_run_decommitted(run_idx, false);
                }
            }

            if total_decommitted == 0 {
                unmap_remote_view(hproc, remote_base);
                CloseHandle(hproc);
                return 0;
            }
            CloseHandle(hproc);

            self.total_stored_bytes = self.total_stored_bytes.saturating_add(prepared.image.len);
            self.by_pid.insert(
                pid,
                CryoProcessImage {
                    stored_bytes: prepared.image.len as u64,
                    image: prepared.image,
                    info,
                    decommitted_bytes: total_decommitted,
                },
            );
            total_decommitted
        }
    }

    pub fn compress_suspended_pid(
        &mut self,
        pid: u32,
        scope: CryoScope,
        on_armed: &mut dyn FnMut(CryoLedgerInfo),
    ) -> u64 {
        if self.by_pid.contains_key(&pid) || self.total_stored_bytes >= MAX_STORE_BYTES_GLOBAL {
            return 0;
        }
        let budget_rem = self.remaining_budget();
        let Some(prepared) = prepare_suspended_pid(pid, scope, budget_rem, &|| false) else {
            return 0;
        };
        self.commit_prepared(prepared, &|| false, on_armed)
    }

    pub fn take_for_restore(&mut self, pid: u32) -> Option<CryoProcessImage> {
        let img = self.by_pid.remove(&pid)?;
        self.total_stored_bytes = self
            .total_stored_bytes
            .saturating_sub(img.stored_bytes as usize);
        Some(img)
    }

    /// Bit-exact multi-threaded restore of EVERY decommitted page back into `pid` BEFORE `NtResumeProcess`.
    pub fn restore_pid(&mut self, pid: u32) -> bool {
        let Some(img) = self.take_for_restore(pid) else {
            return true;
        };
        restore_taken_image(pid, img)
    }

    pub fn restore_all(&mut self) {
        let pids: Vec<u32> = self.by_pid.keys().copied().collect();
        for pid in pids {
            let _ = self.restore_pid(pid);
        }
    }
}

const RESTORE_ACCESS: u32 =
    PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;

/// Restores a still-suspended process's decommitted pages using ONLY the image mapped inside the
/// target itself, for when the FocusGate instance that froze it is gone (killed, crashed) or
/// unreachable. Returns `false` only if an image was found and could not be fully restored;
/// "nothing to restore" (process exited, image already consumed) is `true`.
pub fn recover_from_target(pid: u32, info: &CryoLedgerInfo) -> bool {
    unsafe {
        let hproc = OpenProcess(RESTORE_ACCESS, 0, pid);
        if hproc.is_null() {
            return true;
        }
        let Some(hdr) = read_remote_header(hproc, pid, info) else {
            CloseHandle(hproc);
            return true;
        };
        let total = hdr.total_len as usize;
        let mut buf = vec![0u8; total];
        let mut got = 0usize;
        let read_ok = ReadProcessMemory(
            hproc,
            info.view_base as usize as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            total,
            &mut got,
        ) != 0
            && got == total;
        let ok = read_ok && restore_image_bytes(hproc, &buf);
        if read_ok {
            unmap_remote_view(hproc, info.view_base as usize);
        }
        CloseHandle(hproc);
        ok
    }
}

/// Re-commits every run flagged `decommitted` in `image` and writes its original bytes back.
/// Every offset and address is bounds-checked: on the recovery path `image` was read out of the
/// target process, so it is not trusted to be well-formed.
unsafe fn restore_image_bytes(hproc: HANDLE, image: &[u8]) -> bool {
    let Some(hdr) = read_rec::<ImageHeader>(image, 0) else {
        return false;
    };
    let run_count = hdr.run_count as usize;
    let chunk_count = hdr.chunk_count as usize;
    let Some(runs_bytes) = run_count.checked_mul(RUN_SZ) else {
        return false;
    };
    let Some(chunks_off) = HEADER_SZ.checked_add(runs_bytes) else {
        return false;
    };
    let Some(chunks_bytes) = chunk_count.checked_mul(CHUNK_SZ) else {
        return false;
    };
    let Some(chunks_end) = chunks_off.checked_add(chunks_bytes) else {
        return false;
    };
    let blob_off = hdr.blob_offset as usize;
    let Some(blob_end) = blob_off.checked_add(hdr.blob_len as usize) else {
        return false;
    };
    let total_len = hdr.total_len as usize;
    if hdr.magic != CRYO_IMAGE_MAGIC
        || hdr.version != CRYO_IMAGE_VERSION
        || total_len < HEADER_SZ
        || total_len > MAX_IMAGE_BYTES
        || total_len > image.len()
        || chunks_end > blob_off
        || blob_end > total_len
    {
        return false;
    }
    let blob = &image[blob_off..blob_end];

    let mut runs: Vec<RunRec> = Vec::with_capacity(run_count);
    for i in 0..run_count {
        let Some(run) = read_rec::<RunRec>(image, HEADER_SZ + i * RUN_SZ) else {
            return false;
        };
        runs.push(run);
    }

    // Re-commit every exact virtual range first (AllZero chunks and zero-masked pages are already zero).
    let mut ok_all = true;
    for run in runs.iter().filter(|r| r.decommitted != 0) {
        let res = VirtualAllocEx(
            hproc,
            run.va as usize as *mut c_void,
            run.len as usize,
            MEM_COMMIT,
            PAGE_READWRITE,
        );
        if res as usize != run.va as usize {
            ok_all = false;
        }
    }

    // Validate all chunks upfront before launching parallel restore workers.
    let mut work: Vec<(ChunkRec, ChunkEncoding, usize, bool)> = Vec::new();
    for i in 0..chunk_count {
        let Some(c) = read_rec::<ChunkRec>(image, chunks_off + i * CHUNK_SZ) else {
            return false;
        };
        let Some(run) = runs.get(c.run_index as usize) else {
            return false;
        };
        if run.decommitted == 0 {
            continue;
        }
        let Some(enc) = ChunkEncoding::from_u32(c.encoding) else {
            ok_all = false;
            continue;
        };
        let raw_len = c.raw_len as usize;
        let run_end = match run.va.checked_add(run.len) {
            Some(end) => end,
            None => {
                ok_all = false;
                continue;
            }
        };
        let in_run = c.va >= run.va
            && c.va
                .checked_add(c.raw_len as u64)
                .is_some_and(|end| end <= run_end);
        let page_aligned = raw_len > 0 && raw_len <= CHUNK_BYTES && raw_len % PAGE_SZ == 0;
        if enc == ChunkEncoding::AllZero {
            if !in_run || !page_aligned || c.page_mask != 0 || c.stored_len != 0 {
                ok_all = false;
            }
            continue;
        }
        let Some((nz_len, is_masked)) = (if page_aligned {
            resolve_page_mask(raw_len, c.page_mask)
        } else {
            None
        }) else {
            ok_all = false;
            continue;
        };
        let in_blob = c
            .blob_off
            .checked_add(c.stored_len as u64)
            .is_some_and(|end| end <= blob.len() as u64);
        let len_ok = if enc == ChunkEncoding::Raw {
            nz_len > 0 && c.stored_len as usize == nz_len
        } else {
            nz_len > 0 && c.stored_len > 0
        };
        if !in_run || !in_blob || !len_ok {
            ok_all = false;
            continue;
        }
        work.push((c, enc, nz_len, is_masked));
    }

    if !work.is_empty() {
        let threads = restore_thread_count().min(work.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let any_err = std::sync::atomic::AtomicBool::new(false);
        let h_raw = hproc as usize;

        restore_pool().scope(|s| {
            let work_ref = &work;
            let next_ref = &next_idx;
            let err_ref = &any_err;
            for _ in 0..threads {
                s.spawn(move |_| {
                    let h = h_raw as HANDLE;
                    let mut dctx = zstd::zstd_safe::DCtx::create();
                    let mut xpress_ws: Vec<u8> = Vec::new();
                    let mut dec = vec![0u8; CHUNK_BYTES];
                    let mut unxf = vec![0u8; CHUNK_BYTES];
                    let mut scatter = Vec::new();
                    loop {
                        let k = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if k >= work_ref.len() {
                            break;
                        }
                        let (meta, enc, nz_len, is_masked) = work_ref[k];
                        let raw_len = meta.raw_len as usize;
                        let b0 = meta.blob_off as usize;
                        let stored = &blob[b0..b0 + meta.stored_len as usize];
                        let Some(payload) = decompress_payload(
                            enc,
                            stored,
                            nz_len,
                            &mut dctx,
                            &mut xpress_ws,
                            &mut dec,
                            &mut unxf,
                        ) else {
                            err_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                            continue;
                        };
                        if !is_masked {
                            let mut written = 0usize;
                            if WriteProcessMemory(
                                h,
                                meta.va as usize as *mut c_void,
                                payload.as_ptr() as *const c_void,
                                raw_len,
                                &mut written,
                            ) == 0
                                || written != raw_len
                            {
                                err_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                            continue;
                        }
                        let mask = meta.page_mask;
                        let run_spans = (mask & !(mask << 1)).count_ones();
                        if run_spans <= MAX_DIRECT_WPM_RUNS {
                            let mut src_off = 0usize;
                            let mut m = mask;
                            while m != 0 {
                                let p = m.trailing_zeros() as usize;
                                let rlen = (!(m >> p)).trailing_zeros() as usize;
                                let bytes = rlen * PAGE_SZ;
                                let mut written = 0usize;
                                if WriteProcessMemory(
                                    h,
                                    (meta.va as usize + p * PAGE_SZ) as *mut c_void,
                                    payload.as_ptr().add(src_off) as *const c_void,
                                    bytes,
                                    &mut written,
                                ) == 0
                                    || written != bytes
                                {
                                    err_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                                    break;
                                }
                                src_off += bytes;
                                let clear = if rlen == 64 {
                                    u64::MAX
                                } else {
                                    ((1u64 << rlen) - 1) << p
                                };
                                m &= !clear;
                            }
                        } else {
                            if scatter.len() < raw_len {
                                scatter.resize(raw_len, 0);
                            }
                            if !scatter_masked_pages(mask, payload, &mut scatter[..raw_len]) {
                                err_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                                continue;
                            }
                            let mut written = 0usize;
                            if WriteProcessMemory(
                                h,
                                meta.va as usize as *mut c_void,
                                scatter.as_ptr() as *const c_void,
                                raw_len,
                                &mut written,
                            ) == 0
                                || written != raw_len
                            {
                                err_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
        });

        if any_err.load(std::sync::atomic::Ordering::Relaxed) {
            ok_all = false;
        }
    }

    ok_all
}

impl Drop for CryoStore {
    fn drop(&mut self) {
        self.restore_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shuffle_scalar_ref(src: &[u8], stride: usize) -> Vec<u8> {
        let n = src.len();
        let count = n / stride;
        let mut out = vec![0u8; n];
        for i in 0..count {
            for j in 0..stride {
                out[j * count + i] = src[i * stride + j];
            }
        }
        if count * stride < n {
            out[count * stride..].copy_from_slice(&src[count * stride..]);
        }
        out
    }

    #[test]
    fn shuffle_avx2_matches_scalar_and_inverts_across_edge_sizes() {
        let mut sizes: Vec<usize> = (0..=260).collect();
        sizes.extend([511, 512, 513, 4095, 4096, 4097, 65536, CHUNK_BYTES]);
        for n in sizes {
            let src: Vec<u8> = (0..n).map(|i| ((i.wrapping_mul(73) ^ (i >> 3)) + 17) as u8).collect();
            let mut mid = vec![0xAAu8; n];
            let mut back = vec![0x55u8; n];

            shuffle2(&src, &mut mid);
            assert_eq!(mid, shuffle_scalar_ref(&src, 2), "shuffle2 mismatch at n={n}");
            unshuffle2(&mid, &mut back);
            assert_eq!(back, src, "unshuffle2 roundtrip mismatch at n={n}");

            shuffle4(&src, &mut mid);
            assert_eq!(mid, shuffle_scalar_ref(&src, 4), "shuffle4 mismatch at n={n}");
            unshuffle4(&mid, &mut back);
            assert_eq!(back, src, "unshuffle4 roundtrip mismatch at n={n}");

            shuffle8(&src, &mut mid);
            assert_eq!(mid, shuffle_scalar_ref(&src, 8), "shuffle8 mismatch at n={n}");
            unshuffle8(&mid, &mut back);
            assert_eq!(back, src, "unshuffle8 roundtrip mismatch at n={n}");
        }
    }

    #[test]
    fn resolve_page_mask_validates_bounds_and_edge_sizes() {
        assert_eq!(resolve_page_mask(0, 0), Some((0, false)));
        assert_eq!(resolve_page_mask(0, 1), None);
        assert_eq!(resolve_page_mask(PAGE_SZ, 0), Some((0, true)));
        assert_eq!(resolve_page_mask(PAGE_SZ, 1), Some((PAGE_SZ, false)));
        assert_eq!(resolve_page_mask(PAGE_SZ, 2), None);
        assert_eq!(resolve_page_mask(2 * PAGE_SZ, 0b10), Some((PAGE_SZ, true)));
        assert_eq!(resolve_page_mask(2 * PAGE_SZ, 0b100), None);
        assert_eq!(resolve_page_mask(CHUNK_BYTES, u64::MAX), Some((CHUNK_BYTES, false)));
        assert_eq!(resolve_page_mask(CHUNK_BYTES, 1u64 << 63), Some((PAGE_SZ, true)));
        assert_eq!(resolve_page_mask(123, u64::MAX), Some((123, false)));
        assert_eq!(resolve_page_mask(123, 0), Some((0, false)));
        assert_eq!(resolve_page_mask(123, 1), None);
        assert_eq!(resolve_page_mask(PAGE_SZ + 1, 1), None);
        assert_eq!(resolve_page_mask(PAGE_SZ + 1, u64::MAX), Some((PAGE_SZ + 1, false)));
    }

    #[test]
    fn scatter_masked_pages_handles_sparse_extremes_and_checkerboard() {
        for mask in [
            1u64,
            1u64 << 63,
            0x0000_00FF_0000_00FFu64,
            0x5555_5555_5555_5555u64,
            0xAAAA_AAAA_AAAA_AAAAu64,
            u64::MAX,
        ] {
            let nz = mask.count_ones() as usize * PAGE_SZ;
            let payload: Vec<u8> = (0..nz).map(|i| ((i / PAGE_SZ) as u8).wrapping_add((i & 0xFF) as u8) | 1).collect();
            let mut dest = vec![0xFFu8; CHUNK_BYTES];
            assert!(scatter_masked_pages(mask, &payload, &mut dest));
            let mut off = 0usize;
            for p in 0..CHUNK_PAGES {
                let page = &dest[p * PAGE_SZ..(p + 1) * PAGE_SZ];
                if (mask & (1u64 << p)) != 0 {
                    assert_eq!(page, &payload[off..off + PAGE_SZ]);
                    off += PAGE_SZ;
                } else {
                    assert!(is_page_all_zero(page));
                }
            }
            assert_eq!(off, nz);
            if nz >= PAGE_SZ {
                assert!(!scatter_masked_pages(mask, &payload[..nz - 1], &mut dest));
            }
        }
    }

    fn build_raw_image(version: u32, magic: u64, runs: &[RunRec], chunks: &[ChunkRec], blob: &[u8]) -> Vec<u8> {
        let chunks_off = HEADER_SZ + runs.len() * RUN_SZ;
        let blob_off = chunks_off + chunks.len() * CHUNK_SZ;
        let total_len = blob_off + blob.len();
        let mut buf = vec![0u8; total_len];
        let hdr = ImageHeader {
            magic,
            version,
            target_pid: 1234,
            nonce: [1, 2],
            total_len: total_len as u64,
            run_count: runs.len() as u32,
            chunk_count: chunks.len() as u32,
            blob_offset: blob_off as u64,
            blob_len: blob.len() as u64,
        };
        unsafe {
            std::ptr::write_unaligned(buf.as_mut_ptr() as *mut ImageHeader, hdr);
            for (i, r) in runs.iter().enumerate() {
                std::ptr::write_unaligned(buf.as_mut_ptr().add(HEADER_SZ + i * RUN_SZ) as *mut RunRec, *r);
            }
            for (i, c) in chunks.iter().enumerate() {
                std::ptr::write_unaligned(buf.as_mut_ptr().add(chunks_off + i * CHUNK_SZ) as *mut ChunkRec, *c);
            }
        }
        buf[blob_off..].copy_from_slice(blob);
        buf
    }

    #[test]
    fn restore_image_bytes_refuses_old_version_and_corrupt_headers() {
        let h_null: HANDLE = std::ptr::null_mut();
        // Old version 1 image must be refused cleanly.
        let v1 = build_raw_image(1, CRYO_IMAGE_MAGIC, &[], &[], &[]);
        assert!(!unsafe { restore_image_bytes(h_null, &v1) });

        // Unknown future version must be refused cleanly.
        let v99 = build_raw_image(99, CRYO_IMAGE_MAGIC, &[], &[], &[]);
        assert!(!unsafe { restore_image_bytes(h_null, &v99) });

        // Bad magic refused.
        let bad_magic = build_raw_image(CRYO_IMAGE_VERSION, 0xDEAD_BEEF, &[], &[], &[]);
        assert!(!unsafe { restore_image_bytes(h_null, &bad_magic) });

        // Truncated header refused.
        assert!(!unsafe { restore_image_bytes(h_null, &v1[..HEADER_SZ - 1]) });

        // Valid empty v2 image with 0 runs succeeds without touching hproc.
        let empty_v2 = build_raw_image(CRYO_IMAGE_VERSION, CRYO_IMAGE_MAGIC, &[], &[], &[]);
        assert!(unsafe { restore_image_bytes(h_null, &empty_v2) });

        // Decommitted run with corrupt chunk encoding / bad page_mask / corrupt zstd payload refused.
        let run = RunRec {
            va: 0x1000_0000,
            len: 2 * PAGE_SZ as u64,
            decommitted: 1,
            _pad: 0,
        };
        let bad_enc_chunk = ChunkRec {
            va: 0x1000_0000,
            blob_off: 0,
            page_mask: 0b11,
            raw_len: (2 * PAGE_SZ) as u32,
            stored_len: 4,
            encoding: 999,
            run_index: 0,
        };
        let bad_enc = build_raw_image(CRYO_IMAGE_VERSION, CRYO_IMAGE_MAGIC, &[run], &[bad_enc_chunk], &[1, 2, 3, 4]);
        assert!(!unsafe { restore_image_bytes(h_null, &bad_enc) });

        // AllZero chunk with non-zero page_mask must be refused.
        let bad_zero_chunk = ChunkRec {
            va: 0x1000_0000,
            blob_off: 0,
            page_mask: 1,
            raw_len: (2 * PAGE_SZ) as u32,
            stored_len: 0,
            encoding: ChunkEncoding::AllZero.to_u32(),
            run_index: 0,
        };
        let bad_zero = build_raw_image(CRYO_IMAGE_VERSION, CRYO_IMAGE_MAGIC, &[run], &[bad_zero_chunk], &[]);
        assert!(!unsafe { restore_image_bytes(h_null, &bad_zero) });

        // Out-of-range page_mask bits (bit 2 set when chunk only has 2 pages) must be refused.
        let bad_mask_chunk = ChunkRec {
            va: 0x1000_0000,
            blob_off: 0,
            page_mask: 0b100,
            raw_len: (2 * PAGE_SZ) as u32,
            stored_len: 4,
            encoding: ChunkEncoding::Zstd.to_u32(),
            run_index: 0,
        };
        let bad_mask = build_raw_image(CRYO_IMAGE_VERSION, CRYO_IMAGE_MAGIC, &[run], &[bad_mask_chunk], &[1, 2, 3, 4]);
        assert!(!unsafe { restore_image_bytes(h_null, &bad_mask) });
    }
}
