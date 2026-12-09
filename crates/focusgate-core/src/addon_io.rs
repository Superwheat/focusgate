//! Recognises the one kind of thread-queued I/O that cannot touch a frozen process's allocator
//! pools: a request issued by a Node native addon, on a thread of its own, into its own memory.
//!
//! Why any thread-queued I/O matters: the kernel completes it from an APC even while every thread
//! of the process is suspended, copying the data and the status straight into the process. If
//! the destination has been decommitted the request fails and the data is lost (see
//! `cryo::no_thread_has_queued_io`). Where the destination is cannot be asked of the kernel, so
//! a queued request is only left out of the gate when everything below holds for its thread:
//!
//! 1. The thread was started inside a module that is neither the process executable nor a
//!    Windows module.
//! 2. That module is a Node addon whose only imports from non-Windows modules are opaque
//!    `napi_*` / `uv_*` functions. It then has no call that returns the address of a buffer the
//!    host allocated, so a buffer it reads into comes from its own stack, data or heap, none of
//!    which live in the host's pools.
//! 3. Nothing on the thread's stack or in its registers points into the guarded memory, and
//!    every pointer there into a mapped image points into that same module or a Windows module.
//!    A thread that is inside host code at the moment (a libuv loop, a callback) fails this.
//!
//! Measured on Discord (app 1.0.9272, 2026-12-08): the two pipe threads of `discord_utils.node`
//! pass, with their 64 KiB read buffer and OVERLAPPED in an 8 MiB `PAGE_READWRITE` heap block;
//! Chromium's own I/O and compositor threads carry 25 or more pool pointers on their stacks and
//! fail rule 1 and rule 3.
//!
//! Anything that cannot be read or does not parse counts as "not an addon".

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::ProcessStatus::{
    K32GetMappedFileNameW, K32GetProcessImageFileNameW,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::Win32::System::Threading::{
    OpenThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
};

pub(crate) type NtQueryInformationThreadFn = unsafe extern "system" fn(
    thread: HANDLE,
    class: u32,
    info: *mut c_void,
    len: u32,
    ret_len: *mut u32,
) -> i32;

const THREAD_BASIC_INFORMATION: u32 = 0;
const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
const MAX_STACK_SCAN_BYTES: usize = 1024 * 1024;
const MAX_IMPORT_DLLS: usize = 512;
const MAX_IMPORTS_PER_DLL: usize = 8192;
const MAX_NAME_BYTES: usize = 256;
const LOWEST_USER_POINTER: usize = 0x1_0000;

/// Who a thread's queued I/O belongs to, as far as the pool gate is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuedIoOwner {
    /// A native addon reading into its own memory; cannot reach the guarded ranges.
    PrivateAddon,
    /// Anything else. The text says which rule failed and is for diagnostics only.
    Unknown(&'static str),
}

/// True when a host export an addon imports cannot hand it the address of host-allocated bytes.
pub fn host_import_is_opaque(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    (n.starts_with("napi_") || n.starts_with("uv_"))
        && !["buffer", "typedarray", "dataview", "external"]
            .iter()
            .any(|w| n.contains(w))
}

/// Rule 2: given every symbol a module imports from non-Windows modules, is it a Node addon that
/// only uses the opaque part of the host API?
pub fn imports_describe_opaque_addon(host_imports: &[String]) -> bool {
    host_imports
        .iter()
        .any(|s| s.to_ascii_lowercase().starts_with("napi_"))
        && host_imports.iter().all(|s| host_import_is_opaque(s))
}

/// `path_lower` is a device path such as `\device\harddiskvolume3\windows\system32\ntdll.dll`;
/// `windir_tail_lower` is the Windows directory without its drive, with a trailing separator
/// (`\windows\`).
pub fn is_windows_device_path(path_lower: &str, windir_tail_lower: &str) -> bool {
    path_lower
        .match_indices('\\')
        .nth(2)
        .is_some_and(|(i, _)| path_lower[i..].starts_with(windir_tail_lower))
}

fn windir_tail_lower() -> &'static str {
    static TAIL: OnceLock<String> = OnceLock::new();
    TAIL.get_or_init(|| unsafe {
        let mut buf = [0u16; 260];
        let n = GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) as usize;
        let dir = String::from_utf16_lossy(&buf[..n.min(buf.len())]).to_lowercase();
        // "c:\windows" -> "\windows\"
        match dir.find('\\') {
            Some(i) if n > 0 => format!("{}\\", dir[i..].trim_end_matches('\\')),
            _ => "\\windows\\".to_string(),
        }
    })
}

/// A DLL name an image imports from: an API set, or a file that exists in the system directory.
fn is_windows_dll_name(name_lower: &str) -> bool {
    if name_lower.starts_with("api-ms-") || name_lower.starts_with("ext-ms-") {
        return true;
    }
    if name_lower.is_empty()
        || name_lower.len() > 128
        || name_lower.contains(['\\', '/', ':'])
    {
        return false;
    }
    static CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(known) = cache.lock().ok().and_then(|c| c.get(name_lower).copied()) {
        return known;
    }
    let exists = unsafe {
        let mut buf = [0u16; 260];
        let n = GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) as usize;
        if n == 0 || n >= buf.len() {
            false
        } else {
            let mut path: Vec<u16> = buf[..n].to_vec();
            path.push(b'\\' as u16);
            path.extend(name_lower.encode_utf16());
            path.push(0);
            GetFileAttributesW(path.as_ptr()) != INVALID_FILE_ATTRIBUTES
        }
    };
    if let Ok(mut c) = cache.lock() {
        c.insert(name_lower.to_string(), exists);
    }
    exists
}

unsafe fn read_exact(hproc: HANDLE, addr: usize, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    ReadProcessMemory(
        hproc,
        addr as *const c_void,
        buf.as_mut_ptr() as *mut c_void,
        buf.len(),
        &mut got,
    ) != 0
        && got == buf.len()
}

unsafe fn read_u64(hproc: HANDLE, addr: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    read_exact(hproc, addr, &mut b).then(|| u64::from_le_bytes(b))
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

/// A NUL-terminated ASCII name of at most `MAX_NAME_BYTES`, read without running off the end of
/// the last readable page.
unsafe fn read_name(hproc: HANDLE, addr: usize) -> Option<String> {
    let mut buf = [0u8; MAX_NAME_BYTES];
    let to_page_end = 0x1000 - (addr & 0xFFF);
    let len = if read_exact(hproc, addr, &mut buf) {
        MAX_NAME_BYTES
    } else if to_page_end < MAX_NAME_BYTES && read_exact(hproc, addr, &mut buf[..to_page_end]) {
        to_page_end
    } else {
        return None;
    };
    let end = buf[..len].iter().position(|&b| b == 0)?;
    std::str::from_utf8(&buf[..end]).ok().map(str::to_owned)
}

unsafe fn mapped_path_lower(hproc: HANDLE, addr: usize) -> Option<String> {
    let mut buf = [0u16; 1024];
    let n = K32GetMappedFileNameW(
        hproc,
        addr as *const c_void,
        buf.as_mut_ptr(),
        buf.len() as u32,
    ) as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]).to_lowercase())
}

unsafe fn process_image_path_lower(hproc: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let n = K32GetProcessImageFileNameW(hproc, buf.as_mut_ptr(), buf.len() as u32) as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]).to_lowercase())
}

unsafe fn collect_import_names(
    hproc: HANDLE,
    base: usize,
    name_table_rva: usize,
    size_of_image: usize,
    out: &mut Vec<String>,
) -> Option<()> {
    for k in 0..MAX_IMPORTS_PER_DLL {
        let entry = read_u64(hproc, base + name_table_rva + 8 * k)?;
        if entry == 0 {
            return Some(());
        }
        if entry >> 63 != 0 {
            out.push(format!("#{}", entry & 0xFFFF));
            continue;
        }
        let rva = usize::try_from(entry).ok()?;
        if rva + 2 >= size_of_image {
            return None;
        }
        out.push(read_name(hproc, base + rva + 2)?);
    }
    None
}

/// Every symbol the 64-bit image mapped at `base` imports, eagerly or delay-loaded, from modules
/// that are not part of Windows. `None` when the image cannot be read or parsed completely.
unsafe fn host_imports_of(hproc: HANDLE, base: usize) -> Option<Vec<String>> {
    let mut hdr = [0u8; 0x1000];
    if !read_exact(hproc, base, &mut hdr) || &hdr[..2] != b"MZ" {
        return None;
    }
    let nt = u32_at(&hdr, 0x3C)? as usize;
    if hdr.get(nt..nt + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = nt + 24;
    if u16::from_le_bytes(hdr.get(opt..opt + 2)?.try_into().ok()?) != 0x20B {
        return None;
    }
    let size_of_image = u32_at(&hdr, opt + 56)? as usize;
    let dir_count = u32_at(&hdr, opt + 108)? as usize;
    let dir_rva = |i: usize| -> Option<usize> {
        if i >= dir_count {
            return Some(0);
        }
        Some(u32_at(&hdr, opt + 112 + 8 * i)? as usize)
    };

    let mut out = Vec::new();

    let imports = dir_rva(1)?;
    if imports != 0 {
        let mut terminated = false;
        for i in 0..MAX_IMPORT_DLLS {
            let mut d = [0u8; 20];
            if imports + 20 * (i + 1) > size_of_image
                || !read_exact(hproc, base + imports + 20 * i, &mut d)
            {
                return None;
            }
            let name_table = u32_at(&d, 0)? as usize;
            let dll_name = u32_at(&d, 12)? as usize;
            let address_table = u32_at(&d, 16)? as usize;
            if name_table == 0 && dll_name == 0 && address_table == 0 {
                terminated = true;
                break;
            }
            if dll_name == 0 || dll_name >= size_of_image {
                return None;
            }
            let dll = read_name(hproc, base + dll_name)?.to_ascii_lowercase();
            if is_windows_dll_name(&dll) {
                continue;
            }
            // Without a separate name table the names were overwritten when the image loaded.
            if name_table == 0 || name_table >= size_of_image {
                return None;
            }
            collect_import_names(hproc, base, name_table, size_of_image, &mut out)?;
        }
        if !terminated {
            return None;
        }
    }

    let delayed = dir_rva(13)?;
    if delayed != 0 {
        let mut terminated = false;
        for i in 0..MAX_IMPORT_DLLS {
            let mut d = [0u8; 32];
            if delayed + 32 * (i + 1) > size_of_image
                || !read_exact(hproc, base + delayed + 32 * i, &mut d)
            {
                return None;
            }
            if d.iter().all(|&b| b == 0) {
                terminated = true;
                break;
            }
            let attributes = u32_at(&d, 0)?;
            let dll_name = u32_at(&d, 4)? as usize;
            let name_table = u32_at(&d, 16)? as usize;
            // Bit 0 clear means the fields are absolute addresses (pre-2000 format).
            if attributes & 1 == 0 || dll_name == 0 || dll_name >= size_of_image {
                return None;
            }
            let dll = read_name(hproc, base + dll_name)?.to_ascii_lowercase();
            if is_windows_dll_name(&dll) {
                continue;
            }
            if name_table == 0 || name_table >= size_of_image {
                return None;
            }
            collect_import_names(hproc, base, name_table, size_of_image, &mut out)?;
        }
        if !terminated {
            return None;
        }
    }
    Some(out)
}

fn range_containing(sorted: &[(usize, usize)], v: usize) -> Option<(usize, usize)> {
    let i = sorted.partition_point(|&(start, _)| start <= v);
    let r = *sorted.get(i.checked_sub(1)?)?;
    (v < r.1).then_some(r)
}

#[cfg(target_arch = "x86_64")]
mod ctx {
    use super::HANDLE;

    /// `CONTEXT` for x64: 0x4D0 bytes, 16-byte aligned.
    #[repr(C, align(16))]
    pub struct Context64(pub [u64; 154]);

    pub const CONTEXT_CONTROL_AND_INTEGER: u64 = 0x0010_0003;
    pub const FLAGS_WORD: usize = 6; // ContextFlags, offset 0x30
    pub const FIRST_INTEGER_WORD: usize = 15; // Rax, offset 0x78
    pub const RSP_WORD: usize = 19; // offset 0x98
    pub const RIP_WORD: usize = 31; // offset 0xF8

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetThreadContext(thread: HANDLE, context: *mut Context64) -> i32;
    }
}

/// What the gate needs to know about the frozen process's address space.
pub(crate) struct AddressSpace<'a> {
    pub hproc: HANDLE,
    /// `[start, end)` of every mapped image, sorted.
    pub images: &'a [(usize, usize)],
    /// `[start, end)` of every allocation the compressor may decommit, sorted.
    pub guarded: &'a [(usize, usize)],
}

/// Per-call memo of which images are Windows modules and which are opaque addons.
#[derive(Default)]
pub(crate) struct ImageMemo {
    exe_path: Option<Option<String>>,
    path: HashMap<usize, Option<String>>,
    opaque_addon: HashMap<usize, bool>,
}

impl ImageMemo {
    unsafe fn path(&mut self, hproc: HANDLE, image_start: usize) -> Option<&str> {
        self.path
            .entry(image_start)
            .or_insert_with(|| mapped_path_lower(hproc, image_start))
            .as_deref()
    }

    unsafe fn is_windows_image(&mut self, hproc: HANDLE, image_start: usize) -> bool {
        self.path(hproc, image_start)
            .is_some_and(|p| is_windows_device_path(p, windir_tail_lower()))
    }

    unsafe fn is_process_executable(&mut self, hproc: HANDLE, image_start: usize) -> Option<bool> {
        let exe = self
            .exe_path
            .get_or_insert_with(|| process_image_path_lower(hproc))
            .clone()?;
        Some(self.path(hproc, image_start)? == exe)
    }

    unsafe fn is_opaque_addon(&mut self, hproc: HANDLE, image_start: usize) -> bool {
        *self.opaque_addon.entry(image_start).or_insert_with(|| {
            host_imports_of(hproc, image_start)
                .is_some_and(|imports| imports_describe_opaque_addon(&imports))
        })
    }
}

/// Classifies the queued I/O of thread `tid`, which must be suspended.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn classify_queued_thread(
    space: &AddressSpace<'_>,
    memo: &mut ImageMemo,
    nt_qt: NtQueryInformationThreadFn,
    tid: u32,
) -> QueuedIoOwner {
    use ctx::*;
    use QueuedIoOwner::{PrivateAddon, Unknown};

    let ht = OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT, 0, tid);
    if ht.is_null() {
        return Unknown("thread cannot be opened");
    }
    let mut start: usize = 0;
    let got_start = nt_qt(
        ht,
        THREAD_QUERY_SET_WIN32_START_ADDRESS,
        &mut start as *mut usize as *mut c_void,
        std::mem::size_of::<usize>() as u32,
        std::ptr::null_mut(),
    ) == 0;
    // ExitStatus, TebBaseAddress, ClientId, AffinityMask, Priority, BasePriority
    let mut basic = [0usize; 6];
    let got_basic = nt_qt(
        ht,
        THREAD_BASIC_INFORMATION,
        basic.as_mut_ptr() as *mut c_void,
        std::mem::size_of_val(&basic) as u32,
        std::ptr::null_mut(),
    ) == 0;
    let mut context: Box<Context64> = Box::new(Context64([0; 154]));
    context.0[FLAGS_WORD] = CONTEXT_CONTROL_AND_INTEGER;
    let got_context = GetThreadContext(ht, &mut *context) != 0;
    CloseHandle(ht);
    if !got_start || !got_basic || !got_context {
        return Unknown("thread cannot be queried");
    }

    // Rule 1.
    let Some(module) = range_containing(space.images, start) else {
        return Unknown("thread did not start in a module");
    };
    if memo.is_windows_image(space.hproc, module.0) {
        return Unknown("thread started in a Windows module");
    }
    if memo.is_process_executable(space.hproc, module.0) != Some(false) {
        return Unknown("thread started in the process executable");
    }
    // Rule 2.
    if !memo.is_opaque_addon(space.hproc, module.0) {
        return Unknown("start module is not an opaque-API Node addon");
    }

    // Rule 3.
    let teb = basic[1];
    let (Some(stack_base), Some(stack_limit)) = (
        read_u64(space.hproc, teb + 0x08),
        read_u64(space.hproc, teb + 0x10),
    ) else {
        return Unknown("thread stack bounds cannot be read");
    };
    let (stack_base, stack_limit) = (stack_base as usize, stack_limit as usize);
    let rsp = context.0[RSP_WORD] as usize;
    if rsp < stack_limit || rsp >= stack_base || rsp & 7 != 0 {
        return Unknown("stack pointer is outside the thread stack");
    }
    if stack_base - rsp > MAX_STACK_SCAN_BYTES {
        return Unknown("stack is too deep to scan");
    }
    let mut stack = vec![0u8; stack_base - rsp];
    if !read_exact(space.hproc, rsp, &mut stack) {
        return Unknown("thread stack cannot be read");
    }
    let registers = context.0[FIRST_INTEGER_WORD..=RIP_WORD].iter().copied();
    let slots = stack
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8])));
    for value in registers.chain(slots) {
        let v = value as usize;
        if v < LOWEST_USER_POINTER {
            continue;
        }
        if range_containing(space.guarded, v).is_some() {
            return Unknown("stack refers to guarded memory");
        }
        if let Some(image) = range_containing(space.images, v) {
            if image.0 != module.0 && !memo.is_windows_image(space.hproc, image.0) {
                return Unknown("stack refers to another module");
            }
        }
    }
    PrivateAddon
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) unsafe fn classify_queued_thread(
    _space: &AddressSpace<'_>,
    _memo: &mut ImageMemo,
    _nt_qt: NtQueryInformationThreadFn,
    _tid: u32,
) -> QueuedIoOwner {
    QueuedIoOwner::Unknown("unsupported architecture")
}
