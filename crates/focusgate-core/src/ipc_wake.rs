use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetThreadDescription, OpenProcess, OpenThread, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, INFINITE, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_INFORMATION, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
    THREAD_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::CreateIoCompletionPort;

type GetThreadContextFn = unsafe extern "system" fn(HANDLE, *mut c_void) -> i32;

fn get_thread_context_fn() -> Option<GetThreadContextFn> {
    static FN: OnceLock<Option<GetThreadContextFn>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let k32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(k32.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let p = GetProcAddress(hmod, b"GetThreadContext\0".as_ptr())?;
        Some(std::mem::transmute_copy(&p))
    })
}

const CONTEXT_AMD64_CONTROL: u32 = 0x0010_0001;

#[repr(C, align(16))]
struct AlignedContextBuf {
    bytes: [u8; 1232],
}

unsafe fn query_thread_rip(ht: HANDLE) -> Option<u64> {
    let get_ctx = get_thread_context_fn()?;
    let mut buf = AlignedContextBuf { bytes: [0u8; 1232] };
    buf.bytes[0x30..0x34].copy_from_slice(&CONTEXT_AMD64_CONTROL.to_le_bytes());
    if get_ctx(ht, buf.bytes.as_mut_ptr() as *mut c_void) == 0 {
        return None;
    }
    Some(u64::from_le_bytes(buf.bytes[0xF8..0x100].try_into().ok()?))
}

const PROCESS_HANDLE_INFORMATION: u32 = 51;
const THREAD_LAST_SYSCALL: u32 = 21;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const SYNCHRONIZE: u32 = 0x0010_0000;
const IO_COMPLETION_QUERY_STATE: u32 = 0x0001;
const SHARD_MAX_HANDLES: usize = 63;
const WAKE_WORKER_COUNT: usize = 4;

type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
type NtQueryInformationThreadFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
type NtQueryIoCompletionFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

#[repr(C)]
struct ProcessHandleSnapshotHeader {
    number_of_handles: usize,
    reserved: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcessHandleTableEntryInfo {
    handle_value: usize,
    handle_count: usize,
    pointer_count: usize,
    granted_access: u32,
    object_type_index: u32,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct ThreadLastSyscallInformation {
    first_argument: usize,
    system_call_number: u16,
    pad: [u16; 3],
    wait_time: u64,
}

struct NtIocpApi {
    nt_query_process: NtQueryInformationProcessFn,
    nt_query_thread: NtQueryInformationThreadFn,
    nt_query_io_completion: NtQueryIoCompletionFn,
    iocp_stubs: Vec<(u16, usize)>,
    wait_stubs: Vec<(u16, usize)>,
}

fn read_syscall_stub(hmod: *mut c_void, export_name: &[u8]) -> Option<(u16, usize)> {
    unsafe {
        let p = GetProcAddress(hmod, export_name.as_ptr())? as *const u8;
        let stub = std::slice::from_raw_parts(p, 8);
        if stub[0..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
            return None;
        }
        let ssn = u32::from_le_bytes([stub[4], stub[5], stub[6], stub[7]]);
        Some((u16::try_from(ssn).ok()?, p as usize))
    }
}

fn is_in_syscall_stub(ssn: u16, rip: u64, stubs: &[(u16, usize)]) -> bool {
    stubs.iter().any(|&(s, addr)| {
        let base = addr as u64;
        s == ssn && rip >= base && rip < base.saturating_add(32)
    })
}

fn nt_iocp_api() -> Option<&'static NtIocpApi> {
    static API: OnceLock<Option<NtIocpApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(ntdll.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let nt_query_process: NtQueryInformationProcessFn = std::mem::transmute_copy(
            &GetProcAddress(hmod, b"NtQueryInformationProcess\0".as_ptr())?,
        );
        let nt_query_thread: NtQueryInformationThreadFn = std::mem::transmute_copy(
            &GetProcAddress(hmod, b"NtQueryInformationThread\0".as_ptr())?,
        );
        let nt_query_io_completion: NtQueryIoCompletionFn = std::mem::transmute_copy(
            &GetProcAddress(hmod, b"NtQueryIoCompletion\0".as_ptr())?,
        );
        let mut iocp_stubs = Vec::with_capacity(2);
        iocp_stubs.push(read_syscall_stub(hmod, b"NtRemoveIoCompletion\0")?);
        if let Some(ex) = read_syscall_stub(hmod, b"NtRemoveIoCompletionEx\0") {
            iocp_stubs.push(ex);
        }

        let mut wait_stubs = iocp_stubs.clone();
        for name in [
            b"NtWaitForSingleObject\0".as_slice(),
            b"NtWaitForMultipleObjects\0".as_slice(),
            b"NtWaitForWorkViaWorkerFactory\0".as_slice(),
            b"NtWaitForAlertByThreadId\0".as_slice(),
            b"NtWaitForKeyedEvent\0".as_slice(),
            b"NtDelayExecution\0".as_slice(),
            b"NtAlpcSendWaitReceivePort\0".as_slice(),
            b"NtSignalAndWaitForSingleObject\0".as_slice(),
        ] {
            if let Some(st) = read_syscall_stub(hmod, name) {
                wait_stubs.push(st);
            }
        }
        let win32u: Vec<u16> = "win32u.dll\0".encode_utf16().collect();
        let h_win32u = GetModuleHandleW(win32u.as_ptr());
        if !h_win32u.is_null() {
            for name in [
                b"NtUserMsgWaitForMultipleObjectsEx\0".as_slice(),
                b"NtUserGetMessage\0".as_slice(),
                b"NtUserWaitMessage\0".as_slice(),
            ] {
                if let Some(st) = read_syscall_stub(h_win32u, name) {
                    wait_stubs.push(st);
                }
            }
        }

        Some(NtIocpApi {
            nt_query_process,
            nt_query_thread,
            nt_query_io_completion,
            iocp_stubs,
            wait_stubs,
        })
    })
    .as_ref()
}

unsafe fn query_process_handles(
    api: &NtIocpApi,
    hproc: HANDLE,
) -> Option<Vec<ProcessHandleTableEntryInfo>> {
    let mut size: usize = 64 * 1024;
    for _ in 0..8 {
        let mut buf = vec![0u8; size];
        let mut ret_len: u32 = 0;
        let status = (api.nt_query_process)(
            hproc,
            PROCESS_HANDLE_INFORMATION,
            buf.as_mut_ptr() as *mut c_void,
            size as u32,
            &mut ret_len,
        );
        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = (size * 2).max(ret_len as usize + 4096);
            if size > 64 * 1024 * 1024 {
                return None;
            }
            continue;
        }
        if status != 0 {
            return None;
        }
        let hdr_sz = std::mem::size_of::<ProcessHandleSnapshotHeader>();
        let ent_sz = std::mem::size_of::<ProcessHandleTableEntryInfo>();
        if buf.len() < hdr_sz {
            return None;
        }
        let hdr = std::ptr::read_unaligned(buf.as_ptr() as *const ProcessHandleSnapshotHeader);
        let max_entries = (buf.len() - hdr_sz) / ent_sz;
        let count = hdr.number_of_handles.min(max_entries);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let entry = std::ptr::read_unaligned(
                buf.as_ptr().add(hdr_sz + i * ent_sz) as *const ProcessHandleTableEntryInfo,
            );
            out.push(entry);
        }
        return Some(out);
    }
    None
}

/// Discovers this Windows boot's `ObjectTypeIndex` for `IoCompletion` objects using a temporary
/// port owned by FocusGate itself. Never touches any external process.
pub fn io_completion_type_index() -> Option<u32> {
    static TYPE_IDX: OnceLock<Option<u32>> = OnceLock::new();
    *TYPE_IDX.get_or_init(|| unsafe {
        let api = nt_iocp_api()?;
        let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1);
        if port.is_null() {
            return None;
        }
        let entries = query_process_handles(api, GetCurrentProcess());
        CloseHandle(port);
        let port_val = port as usize;
        entries?
            .into_iter()
            .find(|e| e.handle_value == port_val)
            .map(|e| e.object_type_index)
    })
}

unsafe fn query_thread_name(ht: HANDLE) -> Option<String> {
    let mut desc_ptr: *mut u16 = std::ptr::null_mut();
    let hr = GetThreadDescription(ht, &mut desc_ptr);
    if hr < 0 || desc_ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 256 && *desc_ptr.add(len) != 0 {
        len += 1;
    }
    let name = String::from_utf16_lossy(std::slice::from_raw_parts(desc_ptr, len));
    LocalFree(desc_ptr as *mut c_void);
    Some(name)
}

unsafe fn query_iocp_depth(api: &NtIocpApi, port: HANDLE) -> Option<i32> {
    let mut depth: i32 = 0;
    let mut ret_len: u32 = 0;
    let st = (api.nt_query_io_completion)(
        port,
        0,
        &mut depth as *mut i32 as *mut c_void,
        std::mem::size_of::<i32>() as u32,
        &mut ret_len,
    );
    (st == 0).then_some(depth)
}

/// Owned duplicated `IoCompletion` handles (opened strictly with `SYNCHRONIZE | QUERY_STATE`)
/// ready to be checked before cryo decommit and handed off to `IpcWakeMonitor`.
pub struct WatchedIocpHandles {
    handles: Vec<HANDLE>,
}

unsafe impl Send for WatchedIocpHandles {}
unsafe impl Sync for WatchedIocpHandles {}

impl WatchedIocpHandles {
    pub fn len(&self) -> usize {
        self.handles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// True if any watched `IoCompletion` port currently has a queued completion packet.
    pub fn any_signaled(&self) -> bool {
        if self.handles.is_empty() {
            return false;
        }
        unsafe {
            for chunk in self.handles.chunks(64) {
                let res = WaitForMultipleObjects(chunk.len() as u32, chunk.as_ptr(), 0, 0);
                if res >= WAIT_OBJECT_0 && res < WAIT_OBJECT_0 + chunk.len() as u32 {
                    return true;
                }
            }
        }
        false
    }

    fn into_raw(mut self) -> Vec<HANDLE> {
        std::mem::take(&mut self.handles)
    }
}

impl Drop for WatchedIocpHandles {
    fn drop(&mut self) {
        unsafe {
            for h in self.handles.drain(..) {
                if !h.is_null() {
                    CloseHandle(h);
                }
            }
        }
    }
}

/// Inspects an already-frozen target `pid`, verifies that its IPC I/O thread(s) are safely parked
/// inside `NtRemoveIoCompletion*` with zero queued completion packets, and duplicates ONLY those
/// `IoCompletion` handles (strictly filtered by `ObjectTypeIndex` before `DuplicateHandle`, never
/// touching any file or pipe handle).
///
/// Returns `None` if `Chrome_ChildIOThread` is not parked in `NtRemoveIoCompletion*`, if no thread
/// is waiting on a completion port, or if any watched completion port already has queued packets.
pub fn capture_parked_iocp_handles(pid: u32) -> Option<WatchedIocpHandles> {
    let api = nt_iocp_api()?;
    let iocp_type = io_completion_type_index()?;

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return None;
        }
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut parked_handles: HashSet<usize> = HashSet::new();
        let mut inspected_any = false;
        let mut io_thread_busy = false;

        if Thread32First(snap, &mut te) != 0 {
            loop {
                if te.th32OwnerProcessID == pid {
                    inspected_any = true;
                    let ht = OpenThread(
                        THREAD_QUERY_INFORMATION
                            | THREAD_QUERY_LIMITED_INFORMATION
                            | THREAD_GET_CONTEXT,
                        0,
                        te.th32ThreadID,
                    );
                    if ht.is_null() {
                        io_thread_busy = true;
                        break;
                    }
                    let name = query_thread_name(ht);
                    let mut lsc: ThreadLastSyscallInformation = std::mem::zeroed();
                    let mut rl: u32 = 0;
                    let st = (api.nt_query_thread)(
                        ht,
                        THREAD_LAST_SYSCALL,
                        &mut lsc as *mut _ as *mut c_void,
                        std::mem::size_of::<ThreadLastSyscallInformation>() as u32,
                        &mut rl,
                    );
                    let rip = query_thread_rip(ht);
                    CloseHandle(ht);

                    let Some(rip) = rip else {
                        io_thread_busy = true;
                        break;
                    };
                    if st != 0 {
                        io_thread_busy = true;
                        break;
                    }
                    let in_iocp_wait =
                        is_in_syscall_stub(lsc.system_call_number, rip, &api.iocp_stubs);
                    let in_any_wait = in_iocp_wait
                        || is_in_syscall_stub(lsc.system_call_number, rip, &api.wait_stubs);

                    if !in_any_wait {
                        io_thread_busy = true;
                        break;
                    }
                    if name.as_deref().map(str::trim) == Some("Chrome_ChildIOThread")
                        && !in_iocp_wait
                    {
                        io_thread_busy = true;
                        break;
                    }
                    if in_iocp_wait && lsc.first_argument != 0 {
                        parked_handles.insert(lsc.first_argument);
                    }
                }
                if Thread32Next(snap, &mut te) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);

        if !inspected_any || io_thread_busy || parked_handles.is_empty() {
            return None;
        }

        let hproc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE, 0, pid);
        if hproc.is_null() {
            return None;
        }
        let entries = query_process_handles(api, hproc);
        let Some(entries) = entries else {
            CloseHandle(hproc);
            return None;
        };

        let mut duped = WatchedIocpHandles {
            handles: Vec::new(),
        };
        let mut seen = HashSet::new();
        let me = GetCurrentProcess();
        for e in entries {
            if e.object_type_index != iocp_type
                || !parked_handles.contains(&e.handle_value)
                || !seen.insert(e.handle_value)
            {
                continue;
            }
            let mut dup: HANDLE = std::ptr::null_mut();
            let ok = DuplicateHandle(
                hproc,
                e.handle_value as HANDLE,
                me,
                &mut dup,
                SYNCHRONIZE | IO_COMPLETION_QUERY_STATE,
                0,
                0,
            );
            if ok == 0 || dup.is_null() {
                CloseHandle(hproc);
                return None;
            }
            let depth = query_iocp_depth(api, dup);
            let already_sig = WaitForSingleObject(dup, 0) != WAIT_TIMEOUT;
            duped.handles.push(dup);
            if depth != Some(0) || already_sig {
                CloseHandle(hproc);
                return None;
            }
        }
        CloseHandle(hproc);

        if duped.handles.len() != parked_handles.len() || duped.handles.is_empty() {
            return None;
        }
        Some(duped)
    }
}

struct WakeDispatchQueue {
    lock: Mutex<(VecDeque<u32>, bool, usize)>,
    cv: Condvar,
}

enum ShardCmd {
    Add {
        pid: u32,
        handles: Vec<usize>,
    },
    Remove {
        pid: u32,
        ack: Arc<(Mutex<bool>, Condvar)>,
    },
    ClearAll {
        ack: Arc<(Mutex<bool>, Condvar)>,
    },
    Shutdown,
}

struct ShardHandle {
    ctrl_event: usize,
    cmds: Arc<Mutex<VecDeque<ShardCmd>>>,
    used_slots: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl ShardHandle {
    fn spawn(dispatch: Arc<WakeDispatchQueue>) -> Option<Self> {
        let ctrl_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if ctrl_event.is_null() {
            return None;
        }
        let ctrl_raw = ctrl_event as usize;
        let cmds = Arc::new(Mutex::new(VecDeque::new()));
        let used_slots = Arc::new(AtomicUsize::new(0));
        let cmds_bg = cmds.clone();
        let slots_bg = used_slots.clone();
        let thread = thread::Builder::new()
            .name("focusgate-ipc-wake".into())
            .spawn(move || run_shard_loop(ctrl_raw, cmds_bg, slots_bg, dispatch))
            .ok()?;
        Some(Self {
            ctrl_event: ctrl_raw,
            cmds,
            used_slots,
            thread: Some(thread),
        })
    }

    fn signal(&self) {
        unsafe {
            SetEvent(self.ctrl_event as HANDLE);
        }
    }

    fn add(&mut self, pid: u32, raw_handles: Vec<HANDLE>) {
        let count = raw_handles.len();
        let raw_usize: Vec<usize> = raw_handles.into_iter().map(|h| h as usize).collect();
        self.used_slots.fetch_add(count, Ordering::AcqRel);
        if let Ok(mut q) = self.cmds.lock() {
            q.push_back(ShardCmd::Add {
                pid,
                handles: raw_usize,
            });
        }
        self.signal();
    }

    fn remove_sync(&mut self, pid: u32) {
        let ack = Arc::new((Mutex::new(false), Condvar::new()));
        if let Ok(mut q) = self.cmds.lock() {
            q.push_back(ShardCmd::Remove {
                pid,
                ack: ack.clone(),
            });
        }
        self.signal();
        let (lk, cv) = &*ack;
        if let Ok(mut done) = lk.lock() {
            while !*done {
                match cv.wait_timeout(done, std::time::Duration::from_millis(500)) {
                    Ok((g, res)) => {
                        done = g;
                        if res.timed_out() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        };
    }

    fn clear_all_sync(&mut self) {
        let ack = Arc::new((Mutex::new(false), Condvar::new()));
        if let Ok(mut q) = self.cmds.lock() {
            q.push_back(ShardCmd::ClearAll { ack: ack.clone() });
        }
        self.signal();
        let (lk, cv) = &*ack;
        if let Ok(mut done) = lk.lock() {
            while !*done {
                match cv.wait_timeout(done, std::time::Duration::from_millis(500)) {
                    Ok((g, res)) => {
                        done = g;
                        if res.timed_out() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        };
    }

    fn shutdown(&mut self) {
        if let Ok(mut q) = self.cmds.lock() {
            q.push_back(ShardCmd::Shutdown);
        }
        self.signal();
        if let Some(th) = self.thread.take() {
            let _ = th.join();
        }
        self.used_slots.store(0, Ordering::Release);
        if self.ctrl_event != 0 {
            unsafe {
                CloseHandle(self.ctrl_event as HANDLE);
            }
            self.ctrl_event = 0;
        }
    }
}

fn run_shard_loop(
    ctrl_event_raw: usize,
    cmds: Arc<Mutex<VecDeque<ShardCmd>>>,
    used_slots: Arc<AtomicUsize>,
    dispatch: Arc<WakeDispatchQueue>,
) {
    let ctrl_event = ctrl_event_raw as HANDLE;
    let mut entries: Vec<(u32, HANDLE)> = Vec::with_capacity(SHARD_MAX_HANDLES);
    let mut wait_buf: Vec<HANDLE> = Vec::with_capacity(SHARD_MAX_HANDLES + 1);

    loop {
        let mut shutdown = false;
        if let Ok(mut q) = cmds.lock() {
            while let Some(cmd) = q.pop_front() {
                match cmd {
                    ShardCmd::Add { pid, handles } => {
                        for h_raw in handles {
                            let h = h_raw as HANDLE;
                            if entries.len() < SHARD_MAX_HANDLES {
                                entries.push((pid, h));
                            } else {
                                unsafe { CloseHandle(h) };
                                used_slots.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                    }
                    ShardCmd::Remove { pid, ack } => {
                        let mut removed = 0usize;
                        entries.retain(|&(p, h)| {
                            if p == pid {
                                unsafe { CloseHandle(h) };
                                removed += 1;
                                false
                            } else {
                                true
                            }
                        });
                        if removed > 0 {
                            used_slots.fetch_sub(removed, Ordering::AcqRel);
                        }
                        let (lk, cv) = &*ack;
                        if let Ok(mut done) = lk.lock() {
                            *done = true;
                            cv.notify_all();
                        }
                    }
                    ShardCmd::ClearAll { ack } => {
                        let removed = entries.len();
                        for (_, h) in entries.drain(..) {
                            unsafe { CloseHandle(h) };
                        }
                        if removed > 0 {
                            used_slots.fetch_sub(removed, Ordering::AcqRel);
                        }
                        let (lk, cv) = &*ack;
                        if let Ok(mut done) = lk.lock() {
                            *done = true;
                            cv.notify_all();
                        }
                    }
                    ShardCmd::Shutdown => {
                        shutdown = true;
                    }
                }
            }
        }
        if shutdown {
            break;
        }

        wait_buf.clear();
        wait_buf.push(ctrl_event);
        for &(_, h) in &entries {
            wait_buf.push(h);
        }

        let res = unsafe { WaitForMultipleObjects(wait_buf.len() as u32, wait_buf.as_ptr(), 0, INFINITE) };
        if res == WAIT_OBJECT_0 {
            continue;
        }
        let idx = res.wrapping_sub(WAIT_OBJECT_0) as usize;
        if idx >= 1 && idx <= entries.len() {
            let mut woken_pids: Vec<u32> = Vec::new();
            let first_pid = entries[idx - 1].0;
            woken_pids.push(first_pid);
            for &(p, h) in &entries {
                if !woken_pids.contains(&p)
                    && unsafe { WaitForSingleObject(h, 0) } == WAIT_OBJECT_0
                {
                    woken_pids.push(p);
                }
            }
            let mut removed = 0usize;
            entries.retain(|&(p, h)| {
                if woken_pids.contains(&p) {
                    unsafe { CloseHandle(h) };
                    removed += 1;
                    false
                } else {
                    true
                }
            });
            if removed > 0 {
                used_slots.fetch_sub(removed, Ordering::AcqRel);
            }
            if let Ok(mut g) = dispatch.lock.lock() {
                for pid in woken_pids {
                    g.0.push_back(pid);
                }
                dispatch.cv.notify_all();
            }
        } else {
            let mut all_pids: Vec<u32> = Vec::new();
            let removed = entries.len();
            for (p, h) in entries.drain(..) {
                unsafe { CloseHandle(h) };
                if !all_pids.contains(&p) {
                    all_pids.push(p);
                }
            }
            if removed > 0 {
                used_slots.fetch_sub(removed, Ordering::AcqRel);
            }
            if !all_pids.is_empty() {
                if let Ok(mut g) = dispatch.lock.lock() {
                    for pid in all_pids {
                        g.0.push_back(pid);
                    }
                    dispatch.cv.notify_all();
                }
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    for (_, h) in entries.drain(..) {
        unsafe { CloseHandle(h) };
    }
}

/// Multi-shard kernel-event-driven waiter over duplicated `IoCompletion` handles of frozen
/// processes. Consumes 0% CPU while idle, supports an arbitrary number of frozen processes, and
/// invokes `on_wake(pid)` on a worker pool within sub-millisecond latency when any completion
/// packet arrives.
pub struct IpcWakeMonitor {
    shards: Mutex<Vec<ShardHandle>>,
    pid_to_shard: Mutex<HashMap<u32, usize>>,
    dispatch: Arc<WakeDispatchQueue>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    stopped: AtomicBool,
}

impl IpcWakeMonitor {
    pub fn start<F>(on_wake: F) -> Self
    where
        F: Fn(u32) + Send + Sync + 'static,
    {
        let dispatch = Arc::new(WakeDispatchQueue {
            lock: Mutex::new((VecDeque::new(), false, 0)),
            cv: Condvar::new(),
        });
        let cb = Arc::new(on_wake);
        let mut workers = Vec::with_capacity(WAKE_WORKER_COUNT);
        for i in 0..WAKE_WORKER_COUNT {
            let dq = dispatch.clone();
            let cb_ref = cb.clone();
            if let Ok(th) = thread::Builder::new()
                .name(format!("focusgate-ipc-thaw-{i}"))
                .spawn(move || loop {
                    let pid = {
                        let Ok(mut g) = dq.lock.lock() else {
                            break;
                        };
                        while g.0.is_empty() && !g.1 {
                            match dq.cv.wait(g) {
                                Ok(next) => g = next,
                                Err(e) => g = e.into_inner(),
                            }
                        }
                        if let Some(p) = g.0.pop_front() {
                            g.2 = g.2.saturating_add(1);
                            p
                        } else if g.1 {
                            break;
                        } else {
                            continue;
                        }
                    };
                    cb_ref(pid);
                    if let Ok(mut g) = dq.lock.lock() {
                        g.2 = g.2.saturating_sub(1);
                        if g.2 == 0 {
                            dq.cv.notify_all();
                        }
                    }
                })
            {
                workers.push(th);
            }
        }
        Self {
            shards: Mutex::new(Vec::new()),
            pid_to_shard: Mutex::new(HashMap::new()),
            dispatch,
            workers: Mutex::new(workers),
            stopped: AtomicBool::new(false),
        }
    }

    /// Starts watching `pid`'s duplicated `IoCompletion` handles. Returns `false` if monitoring
    /// has shut down or `handles` is empty / exceeds a shard's capacity.
    pub fn watch(&self, pid: u32, handles: WatchedIocpHandles) -> bool {
        if self.stopped.load(Ordering::Acquire)
            || handles.is_empty()
            || handles.len() > SHARD_MAX_HANDLES
        {
            return false;
        }
        self.unwatch(pid);

        let Ok(mut shards) = self.shards.lock() else {
            return false;
        };
        let need = handles.len();
        let target_idx = shards
            .iter()
            .position(|s| s.used_slots.load(Ordering::Acquire) + need <= SHARD_MAX_HANDLES);
        let idx = if let Some(i) = target_idx {
            i
        } else {
            let Some(new_shard) = ShardHandle::spawn(self.dispatch.clone()) else {
                return false;
            };
            shards.push(new_shard);
            shards.len() - 1
        };
        let raw = handles.into_raw();
        shards[idx].add(pid, raw);
        if let Ok(mut map) = self.pid_to_shard.lock() {
            map.insert(pid, idx);
        }
        true
    }

    /// Stops watching `pid` and closes its duplicated `IoCompletion` handles on the owning shard
    /// thread before returning.
    pub fn unwatch(&self, pid: u32) {
        let shard_idx = self
            .pid_to_shard
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&pid));
        let Some(idx) = shard_idx else {
            return;
        };
        if let Ok(mut shards) = self.shards.lock() {
            if let Some(shard) = shards.get_mut(idx) {
                shard.remove_sync(pid);
            }
        }
    }

    /// Stops watching every PID across all shards, drains any queued wakes, and waits for any
    /// in-flight wake callback to finish while keeping the monitor alive for future `watch` calls.
    pub fn unwatch_all(&self) {
        if let Ok(mut map) = self.pid_to_shard.lock() {
            map.clear();
        }
        if let Ok(mut shards) = self.shards.lock() {
            for shard in shards.iter_mut() {
                shard.clear_all_sync();
            }
        }
        if let Ok(mut g) = self.dispatch.lock.lock() {
            g.0.clear();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while g.2 > 0 {
                let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                    break;
                };
                match self.dispatch.cv.wait_timeout(g, rem) {
                    Ok((next, res)) => {
                        g = next;
                        if res.timed_out() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut shards) = self.shards.lock() {
            for shard in shards.iter_mut() {
                shard.shutdown();
            }
            shards.clear();
        }
        if let Ok(mut map) = self.pid_to_shard.lock() {
            map.clear();
        }
        if let Ok(mut g) = self.dispatch.lock.lock() {
            g.1 = true;
            self.dispatch.cv.notify_all();
        }
        if let Ok(mut workers) = self.workers.lock() {
            for th in workers.drain(..) {
                let _ = th.join();
            }
        }
    }
}

impl Drop for IpcWakeMonitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}
