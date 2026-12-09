//! Test-only. Shaped like a Node native addon as FocusGate's allocator-pool gate sees one
//! (`focusgate_core::addon_io`): a DLL outside Windows whose only non-Windows import is an
//! opaque `napi_*` function, running a thread of its own that keeps an event-style overlapped
//! pipe read pending, the way Discord's `discord_utils.node` does.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_IO_PENDING, HANDLE};
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

#[link(name = "fgt_host", kind = "raw-dylib")]
extern "C" {
    fn napi_fgt_noop();
}

pub const JOB_READING: u32 = 1;
pub const JOB_DONE: u32 = 2;
const OWN_BUFFER_LEN: usize = 1 << 20;

/// Shared with the process that starts the thread; it owns the memory.
#[repr(C)]
pub struct AddonJob {
    /// Overlapped pipe handle to read from. Null: only touch the host import and return.
    pub pipe: HANDLE,
    /// Where to read into. Null: a buffer from this module's own heap, as a real addon would.
    pub foreign_buffer: *mut u8,
    pub foreign_len: u32,
    pub state: AtomicU32,
    pub received_ok: u32,
    pub received_len: u32,
    pub received_fnv: u64,
}

fn fnv(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// Thread start routine: issues one event-style overlapped read and waits for it.
///
/// # Safety
/// `param` must point to an `AddonJob` that outlives the thread.
#[no_mangle]
pub unsafe extern "system" fn fgt_addon_thread(param: *mut c_void) -> u32 {
    let job = &mut *(param as *mut AddonJob);
    if job.pipe.is_null() {
        napi_fgt_noop();
        return 1;
    }
    let mut own = vec![0u8; OWN_BUFFER_LEN];
    let (buf, len) = if job.foreign_buffer.is_null() {
        (own.as_mut_ptr(), own.len() as u32)
    } else {
        (job.foreign_buffer, job.foreign_len)
    };
    let ov: *mut OVERLAPPED = Box::into_raw(Box::new(std::mem::zeroed()));
    (*ov).hEvent = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
    if ReadFile(job.pipe, buf, len, std::ptr::null_mut(), ov) != 0
        || GetLastError() != ERROR_IO_PENDING
    {
        return 2;
    }
    job.state.store(JOB_READING, Ordering::SeqCst);
    WaitForSingleObject((*ov).hEvent, INFINITE);
    let mut n = 0u32;
    let ok = GetOverlappedResult(job.pipe, ov, &mut n, 0);
    // The destination stays live across the wait, on this thread's stack or in its registers.
    let buf = std::hint::black_box(buf);
    job.received_ok = ok as u32;
    job.received_len = n;
    job.received_fnv = fnv(std::slice::from_raw_parts(buf, n as usize));
    job.state.store(JOB_DONE, Ordering::SeqCst);
    0
}
