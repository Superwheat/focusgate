//! End-to-end checks that whatever FocusGate did to a process is undone even when FocusGate is
//! hard-killed: a cryo-compressed process gets its memory back and a CPU cap is lifted. Each test drives real child processes: this test
//! binary re-executes itself in a "target" role (owns a V8-shaped heap cage) or a "governor" role
//! (freezes + compresses the target, then waits to be killed).

use focusgate_core::control::{run_crash_watchdog, ProcessActuator, WindowsActuator};
use focusgate_core::cryo::{
    no_thread_has_queued_io, queued_io_flag_is_trustworthy, queued_io_report, recover_from_target,
    CryoEffort, CryoLedgerInfo, CryoScope, CryoStore, QueuedIoOwner,
};
use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PeekNamedPipe, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetOverlappedResult, GetQueuedCompletionStatus, OVERLAPPED,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
};
use windows_sys::Win32::System::Memory::{
    GetProcessHeap, HeapAlloc, HeapCreate, VirtualAlloc, VirtualQueryEx, MEMORY_BASIC_INFORMATION,
    MEM_COMMIT, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateRemoteThread, CreateThread, GetCurrentProcess, GetExitCodeThread,
    GetProcessTimes, OpenProcess, WaitForSingleObject, PROCESS_ALL_ACCESS, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_INFORMATION, PROCESS_SUSPEND_RESUME,
};

const ROLE_ENV: &str = "FOCUSGATE_CRYO_TEST_ROLE";
const TARGET_PID_ENV: &str = "FOCUSGATE_CRYO_TEST_TARGET_PID";
const MARK: &str = "FGT ";

const FOUR_GIB: usize = 4 << 30;
const ONE_GIB: usize = 1 << 30;
const MIB: usize = 1 << 20;
const TEXT_OFF: usize = 0;
const TEXT_LEN: usize = 2 * MIB;
const ZERO_OFF: usize = 4 * MIB;
const ZERO_LEN: usize = MIB;
const NOISE_OFF: usize = 8 * MIB;
const NOISE_LEN: usize = MIB;

// "Pool" target: a large reservation that is NOT cage-shaped (not 4 GiB-aligned, regions not
// 128 KiB-aligned), like Chromium's allocator pools. One of its regions holds the buffer and the
// OVERLAPPED of a pending pipe read.
const POOL_ENV: &str = "FOCUSGATE_CRYO_TEST_POOL";
const PIPE_ENV: &str = "FOCUSGATE_CRYO_TEST_PIPE";
const POOL_MISALIGN: usize = 256 * MIB + 0x1_0000;
const POOL_TEXT_OFF: usize = 0x3000;
const POOL_TEXT_LEN: usize = 2 * MIB;
/// Mirror of `fgt_addon::AddonJob`; the DLL is loaded into the target, not linked into this test.
#[repr(C)]
struct AddonJob {
    pipe: HANDLE,
    foreign_buffer: *mut u8,
    foreign_len: u32,
    state: AtomicU32,
    received_ok: u32,
    received_len: u32,
    received_fnv: u64,
}
const ADDON_JOB_READING: u32 = 1;
const ADDON_JOB_DONE: u32 = 2;
const POOL_IO_OFF: usize = 16 * MIB + 0x5000;
const POOL_IO_LEN: usize = 512 * 1024;
const POOL_OV_OFF: usize = POOL_IO_OFF + 0x40;
const POOL_BUF_OFF: usize = POOL_IO_OFF + 0x2100;
const POOL_BUF_LEN: usize = 256 * 1024;
const LATE_MSG_LEN: usize = 100_000;

fn fnv(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn late_message() -> Vec<u8> {
    (0..LATE_MSG_LEN).map(|i| (i * 7 + 3) as u8).collect()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---------------------------------------------------------------------------------------------
// Target role: a process with a 4 GiB-aligned PAGE_NOACCESS reservation holding 128 KiB-aligned
// read-write regions, i.e. exactly what `is_safe_gc_cage` accepts.
// ---------------------------------------------------------------------------------------------

fn fill_text(region: &mut [u8], seed: u64) {
    let line = format!("{{\"seed\":{seed},\"content\":\"focusgate cryo recovery test payload\"}} ");
    for (i, b) in region.iter_mut().enumerate() {
        *b = line.as_bytes()[i % line.len()];
    }
    // Make every page unique so a page restored to the wrong address changes the checksum.
    for (page, chunk) in region.chunks_mut(4096).enumerate() {
        chunk[..8].copy_from_slice(&(seed ^ page as u64).to_le_bytes());
    }
}

fn fill_noise(region: &mut [u8]) {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for chunk in region.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

fn checksum(cage: *const u8) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for (off, len) in [
        (TEXT_OFF, TEXT_LEN),
        (ZERO_OFF, ZERO_LEN),
        (NOISE_OFF, NOISE_LEN),
    ] {
        let region = unsafe { std::slice::from_raw_parts(cage.add(off), len) };
        for &b in region {
            h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    h
}

fn own_cpu_time_ms() -> u64 {
    unsafe {
        let mut t = [std::mem::zeroed::<windows_sys::Win32::Foundation::FILETIME>(); 4];
        let [c, e, k, u] = &mut t;
        assert!(GetProcessTimes(GetCurrentProcess(), c, e, k, u) != 0);
        let ticks = |f: &windows_sys::Win32::Foundation::FILETIME| {
            ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64
        };
        (ticks(k) + ticks(u)) / 10_000
    }
}

/// Spins one thread for `wall_ms` and returns how much CPU time the process actually got.
fn burn_cpu_ms(wall_ms: u64) -> u64 {
    let start_cpu = own_cpu_time_ms();
    let start = std::time::Instant::now();
    let mut x = 1u64;
    while start.elapsed().as_millis() < wall_ms as u128 {
        for _ in 0..10_000 {
            x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
    }
    own_cpu_time_ms() - start_cpu
}

/// Reads one command line from stdin without ever parking the thread inside a read: a thread
/// blocked in a synchronous read has I/O queued to it, which is exactly what the pool tests need
/// the frozen target NOT to have (unless the test asks for it).
fn next_command_polling() -> String {
    let stdin = std::io::stdin().as_raw_handle() as HANDLE;
    let mut line = Vec::new();
    loop {
        let mut avail = 0u32;
        let ok = unsafe {
            PeekNamedPipe(
                stdin,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut avail,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return String::from("EXIT");
        }
        if avail == 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            continue;
        }
        let mut buf = vec![0u8; avail as usize];
        let mut got = 0u32;
        if unsafe { ReadFile(stdin, buf.as_mut_ptr(), avail, &mut got, std::ptr::null_mut()) } == 0 {
            return String::from("EXIT");
        }
        line.extend_from_slice(&buf[..got as usize]);
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            return String::from_utf8_lossy(&line[..end]).trim().to_owned();
        }
    }
}

/// Target with a cage AND a pool. `mode` is "idle" (no pipe), "port" (pending pipe read bound to
/// a completion port, as Chromium does) or "event" (pending pipe read completed through an event).
/// Start routine for a thread the test creates in the target from outside, the way Windows'
/// thread pool creates a worker in a frozen app: it reads one byte of the pool.
unsafe extern "system" fn pool_toucher(param: *mut c_void) -> u32 {
    std::ptr::read_volatile(param as *const u8) as u32
}

fn run_pool_target_role(mode: &str) {
    unsafe {
        let mut cage = std::ptr::null_mut::<u8>();
        let mut pool = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0100_0000_0000usize + slot * FOUR_GIB;
            if cage.is_null() {
                let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
                if p as usize == want {
                    cage = p as *mut u8;
                    continue;
                }
            }
            let want = want + POOL_MISALIGN;
            let p = VirtualAlloc(want as *const c_void, 2 * ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                pool = p as *mut u8;
            }
            if !cage.is_null() && !pool.is_null() {
                break;
            }
        }
        assert!(!cage.is_null() && !pool.is_null(), "could not reserve cage and pool");
        let commit = |base: *mut u8, off: usize, len: usize| {
            let p = VirtualAlloc(base.add(off) as *const c_void, len, MEM_COMMIT, PAGE_READWRITE);
            assert!(!p.is_null(), "commit failed");
            std::slice::from_raw_parts_mut(base.add(off), len)
        };
        fill_text(commit(cage, TEXT_OFF, TEXT_LEN), 1);
        fill_text(commit(pool, POOL_TEXT_OFF, POOL_TEXT_LEN), 77);
        fill_text(commit(pool, POOL_IO_OFF, POOL_IO_LEN), 78);
        let sums = || {
            (
                fnv(std::slice::from_raw_parts(cage.add(TEXT_OFF), TEXT_LEN)),
                fnv(std::slice::from_raw_parts(pool.add(POOL_TEXT_OFF), POOL_TEXT_LEN)),
            )
        };

        let ov = pool.add(POOL_OV_OFF) as *mut OVERLAPPED;
        let buf = pool.add(POOL_BUF_OFF);
        let mut pipe: HANDLE = std::ptr::null_mut();
        let mut port: HANDLE = std::ptr::null_mut();
        // In the "addon" modes the read is issued by a thread of the fgt-addon DLL instead:
        // into the DLL's own heap ("addon") or, as no real addon could, into the pool
        // ("addon-pool").
        let job: *mut AddonJob = Box::into_raw(Box::new(std::mem::zeroed()));
        let is_addon = mode.starts_with("addon");
        if mode != "idle" {
            std::ptr::write_bytes(ov as *mut u8, 0, std::mem::size_of::<OVERLAPPED>());
            let name = wide(&std::env::var(PIPE_ENV).unwrap());
            pipe = CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            );
            assert!(pipe != INVALID_HANDLE_VALUE, "opening test pipe");
            if is_addon {
                (*job).pipe = pipe;
                if mode == "addon-pool" {
                    (*job).foreign_buffer = buf;
                    (*job).foreign_len = POOL_BUF_LEN as u32;
                }
                let dll = std::env::current_exe().unwrap().with_file_name("fgt_addon.dll");
                let module = LoadLibraryExW(
                    wide(dll.to_str().unwrap()).as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                );
                assert!(!module.is_null(), "loading {dll:?}");
                let start = GetProcAddress(module, b"fgt_addon_thread\0".as_ptr()).unwrap();
                let thread = CreateThread(
                    std::ptr::null(),
                    0,
                    Some(std::mem::transmute(start)),
                    job as *const c_void,
                    0,
                    std::ptr::null_mut(),
                );
                assert!(!thread.is_null());
                while (*job).state.load(Ordering::SeqCst) != ADDON_JOB_READING {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            } else {
                if mode == "port" {
                    port = CreateIoCompletionPort(pipe, std::ptr::null_mut(), 1, 1);
                    assert!(!port.is_null());
                } else {
                    (*ov).hEvent = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
                }
                let done = ReadFile(pipe, buf, POOL_BUF_LEN as u32, std::ptr::null_mut(), ov);
                assert_eq!(done, 0, "read must be pending");
            }
        }

        let (cage_sum, pool_sum) = sums();
        println!(
            "{MARK}READY {} {} {} {} {} {}",
            cage as usize,
            pool as usize,
            cage_sum,
            pool_sum,
            pipe as usize,
            pool_toucher as *const () as usize
        );
        loop {
            match next_command_polling().as_str() {
                "SUMS" => {
                    let (c, p) = sums();
                    println!("{MARK}SUMS {c} {p}");
                }
                "RECV" if is_addon => {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    while (*job).state.load(Ordering::SeqCst) != ADDON_JOB_DONE
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    let done = (*job).state.load(Ordering::SeqCst) == ADDON_JOB_DONE;
                    println!(
                        "{MARK}RECV {} {} {}",
                        if done { (*job).received_ok } else { 0 },
                        (*job).received_len,
                        (*job).received_fnv
                    );
                }
                "RECV" => {
                    let mut n = 0u32;
                    let ok = if mode == "port" {
                        let mut key = 0usize;
                        let mut done: *mut OVERLAPPED = std::ptr::null_mut();
                        GetQueuedCompletionStatus(port, &mut n, &mut key, &mut done, 5000)
                    } else {
                        GetOverlappedResult(pipe, ov, &mut n, 1)
                    };
                    let data = std::slice::from_raw_parts(buf, n as usize);
                    println!("{MARK}RECV {ok} {n} {}", fnv(data));
                }
                // Issues the next read on the same handle (not in the addon modes).
                "READ" => {
                    let event = (*ov).hEvent;
                    std::ptr::write_bytes(ov as *mut u8, 0, std::mem::size_of::<OVERLAPPED>());
                    (*ov).hEvent = event;
                    let done = ReadFile(pipe, buf, POOL_BUF_LEN as u32, std::ptr::null_mut(), ov);
                    println!("{MARK}{}", if done == 0 { "READING" } else { "READ-COMPLETED" });
                }
                _ => break,
            }
        }
    }
}

fn run_target_role() {
    let cage = unsafe {
        let mut found = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0100_0000_0000usize + slot * FOUR_GIB;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                found = p as *mut u8;
                break;
            }
        }
        assert!(!found.is_null(), "could not reserve a 4 GiB-aligned cage");
        for (off, len) in [
            (TEXT_OFF, TEXT_LEN),
            (ZERO_OFF, ZERO_LEN),
            (NOISE_OFF, NOISE_LEN),
        ] {
            let p = VirtualAlloc(found.add(off) as *const c_void, len, MEM_COMMIT, PAGE_READWRITE);
            assert!(!p.is_null(), "commit failed");
        }
        found
    };
    let region = |off: usize, len: usize| unsafe { std::slice::from_raw_parts_mut(cage.add(off), len) };

    let mut seed = 1u64;
    fill_text(region(TEXT_OFF, TEXT_LEN), seed);
    // Touch every zero page so it is resident (a candidate for the AllZero fast path).
    for page in region(ZERO_OFF, ZERO_LEN).chunks_mut(4096) {
        unsafe { std::ptr::write_volatile(page.as_mut_ptr(), 0) };
    }
    fill_noise(region(NOISE_OFF, NOISE_LEN));

    println!("{MARK}READY {} {}", cage as usize, checksum(cage));
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        match line.trim() {
            "VERIFY" => println!("{MARK}SUM {}", checksum(cage)),
            "BURN" => println!("{MARK}CPU {}", burn_cpu_ms(400)),
            "MUTATE" => {
                seed += 1;
                fill_text(region(TEXT_OFF, TEXT_LEN), seed);
                println!("{MARK}SUM {}", checksum(cage));
            }
            _ => break,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Governor role: stands in for a running FocusGate. Freezes + cryo-compresses the target through
// the real `WindowsActuator` (so the real ledger is written), then idles until it is killed.
// ---------------------------------------------------------------------------------------------

fn run_heap_target_role() {
    const BLOCK_LEN: usize = 64 * 1024;
    const BLOCK_COUNT: usize = 48; // 3 MiB on ProcessHeap + 3 MiB on private NT heap (<= 512 KiB blocks stay inside _HEAP_SEGMENTs)
    unsafe {
        let proc_heap = GetProcessHeap();
        let priv_heap = HeapCreate(0, 0, 0);
        assert!(!proc_heap.is_null() && !priv_heap.is_null());

        let mut proc_blocks: Vec<*mut u8> = Vec::with_capacity(BLOCK_COUNT);
        let mut priv_blocks: Vec<*mut u8> = Vec::with_capacity(BLOCK_COUNT);
        for i in 0..BLOCK_COUNT {
            let p1 = HeapAlloc(proc_heap, 0, BLOCK_LEN) as *mut u8;
            let p2 = HeapAlloc(priv_heap, 0, BLOCK_LEN) as *mut u8;
            assert!(!p1.is_null() && !p2.is_null());
            fill_text(std::slice::from_raw_parts_mut(p1, BLOCK_LEN), 100 + i as u64);
            fill_text(std::slice::from_raw_parts_mut(p2, BLOCK_LEN), 500 + i as u64);
            proc_blocks.push(p1);
            priv_blocks.push(p2);
        }
        let sum_all = |blocks: &[*mut u8]| -> u64 {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for &ptr in blocks {
                let s = std::slice::from_raw_parts(ptr, BLOCK_LEN);
                for &b in s {
                    h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
                }
            }
            h
        };
        let s1 = sum_all(&proc_blocks);
        let s2 = sum_all(&priv_blocks);
        // Report an interior page-aligned address from the middle block of each heap.
        let sample1 = ((proc_blocks[BLOCK_COUNT / 2] as usize) + 0x2000) & !0xFFF;
        let sample2 = ((priv_blocks[BLOCK_COUNT / 2] as usize) + 0x2000) & !0xFFF;
        println!("{MARK}READY {sample1} {sample2} {s1} {s2}");
        loop {
            match next_command_polling().as_str() {
                "SUMS" => println!("{MARK}SUMS {} {}", sum_all(&proc_blocks), sum_all(&priv_blocks)),
                _ => break,
            }
        }
    }
}

fn run_governor_role(mode: &str) {
    let target: u32 = std::env::var(TARGET_PID_ENV).unwrap().parse().unwrap();
    let mut actuator = WindowsActuator::new(None);
    if mode == "cpucap" {
        println!("{MARK}CAPPED {}", actuator.set_cpu_cap(target, true));
    } else if mode == "ipc" {
        let bytes = wait_until_freeze_succeeds(&mut actuator, target);
        println!("{MARK}CRYO {bytes}");
    } else {
        let scope = if mode == "heaps" {
            CryoScope::GcPoolsAndHeaps
        } else {
            CryoScope::GcCagesOnly
        };
        assert!(actuator.set_suspended(target, true));
        let bytes = actuator.cryo_compress(target, scope, CryoEffort::Fast);
        println!("{MARK}CRYO {bytes}");
    }
    std::thread::sleep(std::time::Duration::from_secs(120));
    // Never reached in the test: the parent kills this process, so no destructor runs.
    std::mem::forget(actuator);
}

fn run_ipc_port_target_role() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetEvent, SetThreadDescription, INFINITE,
    };

    unsafe {
        let mut cage = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0100_0000_0000usize + slot * FOUR_GIB;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                cage = p as *mut u8;
                break;
            }
        }
        assert!(!cage.is_null(), "4 GiB-aligned cage");
        assert!(!VirtualAlloc(cage.add(TEXT_OFF) as *const c_void, TEXT_LEN, MEM_COMMIT, PAGE_READWRITE).is_null());
        fill_text(std::slice::from_raw_parts_mut(cage.add(TEXT_OFF), TEXT_LEN), 31);

        let mut pool = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0100_0000_0000usize + slot * FOUR_GIB + POOL_MISALIGN;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                pool = p as *mut u8;
                break;
            }
        }
        assert!(!pool.is_null(), "1 GiB misaligned pool");
        assert!(!VirtualAlloc(pool.add(POOL_TEXT_OFF) as *const c_void, POOL_TEXT_LEN, MEM_COMMIT, PAGE_READWRITE).is_null());
        assert!(!VirtualAlloc(pool.add(POOL_IO_OFF) as *const c_void, POOL_IO_LEN, MEM_COMMIT, PAGE_READWRITE).is_null());
        fill_text(std::slice::from_raw_parts_mut(pool.add(POOL_TEXT_OFF), POOL_TEXT_LEN), 37);

        let ov = pool.add(POOL_OV_OFF) as *mut OVERLAPPED;
        let buf = pool.add(POOL_BUF_OFF);
        let name = wide(&std::env::var(PIPE_ENV).unwrap());
        let pipe = CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        );
        assert!(pipe != INVALID_HANDLE_VALUE, "opening ipc test pipe");
        let port = CreateIoCompletionPort(pipe, std::ptr::null_mut(), 1, 1);
        assert!(!port.is_null());

        let cage_sum = fnv(std::slice::from_raw_parts(cage.add(TEXT_OFF), TEXT_LEN));
        let pool_sum = fnv(std::slice::from_raw_parts(pool.add(POOL_TEXT_OFF), POOL_TEXT_LEN));

        let exit_ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        assert!(!exit_ev.is_null());

        let cage_raw = cage as usize;
        let pool_raw = pool as usize;
        let pipe_raw = pipe as usize;
        let port_raw = port as usize;
        let ov_raw = ov as usize;
        let buf_raw = buf as usize;
        let ev_raw = exit_ev as usize;

        let io_thread = std::thread::spawn(move || {
            let tname = wide("Chrome_ChildIOThread");
            let _ = SetThreadDescription(GetCurrentThread(), tname.as_ptr());
            let pipe_h = pipe_raw as HANDLE;
            let port_h = port_raw as HANDLE;
            let ov_p = ov_raw as *mut OVERLAPPED;
            let buf_p = buf_raw as *mut u8;
            let cage_p = cage_raw as *const u8;
            let pool_p = pool_raw as *const u8;

            std::ptr::write_bytes(ov_p as *mut u8, 0, std::mem::size_of::<OVERLAPPED>());
            let done = ReadFile(pipe_h, buf_p, POOL_BUF_LEN as u32, std::ptr::null_mut(), ov_p);
            assert_eq!(done, 0, "initial read must be pending");
            println!("{MARK}READY {cage_raw} {pool_raw} {cage_sum} {pool_sum}");

            loop {
                let mut n = 0u32;
                let mut key = 0usize;
                let mut done_ov: *mut OVERLAPPED = std::ptr::null_mut();
                let ok = GetQueuedCompletionStatus(port_h, &mut n, &mut key, &mut done_ov, INFINITE);
                if ok == 0 || n == 0 {
                    break;
                }
                let data = std::slice::from_raw_parts(buf_p, n as usize);
                if data == b"EXIT" {
                    break;
                }
                let msg_hash = fnv(data);
                let cs = fnv(std::slice::from_raw_parts(cage_p.add(TEXT_OFF), TEXT_LEN));
                let ps = fnv(std::slice::from_raw_parts(pool_p.add(POOL_TEXT_OFF), POOL_TEXT_LEN));

                // Re-arm ReadFile BEFORE reporting WOKE so the test observes the exact steady-state
                // Chromium ChannelWin invariant (ReadMore() before returning to WaitForWork()).
                std::ptr::write_bytes(ov_p as *mut u8, 0, std::mem::size_of::<OVERLAPPED>());
                let next_done = ReadFile(pipe_h, buf_p, POOL_BUF_LEN as u32, std::ptr::null_mut(), ov_p);
                assert_eq!(next_done, 0, "re-armed read must be pending");
                println!("{MARK}WOKE {n} {msg_hash} {cs} {ps}");
            }
            SetEvent(ev_raw as HANDLE);
        });

        WaitForSingleObject(exit_ev, INFINITE);
        let _ = io_thread.join();
        CloseHandle(exit_ev);
        CloseHandle(port);
        CloseHandle(pipe);
    }
}

/// Not a test on its own: the entry point the child processes are launched into.
#[test]
fn child_role_entry() {
    match std::env::var(ROLE_ENV).as_deref() {
        Ok("pool-target") => run_pool_target_role(&std::env::var(POOL_ENV).unwrap()),
        Ok("ipc-port-target") => run_ipc_port_target_role(),
        Ok("heap-target") => run_heap_target_role(),
        Ok("target") => run_target_role(),
        Ok("governor") => run_governor_role("cages"),
        Ok("governor-heaps") => run_governor_role("heaps"),
        Ok("governor-ipc") => run_governor_role("ipc"),
        Ok("governor-cpucap") => run_governor_role("cpucap"),
        _ => {}
    }
}

// ---------------------------------------------------------------------------------------------
// Parent-side helpers.
// ---------------------------------------------------------------------------------------------

struct RoleProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl RoleProcess {
    fn spawn(role: &str, extra_env: &[(&str, String)]) -> Self {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["child_role_entry", "--exact", "--nocapture", "--test-threads=1"])
            .env(ROLE_ENV, role)
            .creation_flags(0x0800_0000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawning role process");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Next marker line from the child, split into words (without the marker).
    fn read_marked(&mut self) -> Vec<String> {
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).expect("reading child stdout");
            assert!(n > 0, "child exited before replying");
            // libtest prints "test <name> ... " without a newline first, so the marker is not
            // necessarily at the start of the line.
            if let Some(at) = line.find(MARK) {
                return line[at + MARK.len()..]
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
            }
        }
    }

    fn burn(&mut self) -> u64 {
        writeln!(self.stdin, "BURN").unwrap();
        self.stdin.flush().unwrap();
        let words = self.read_marked();
        assert_eq!(words[0], "CPU");
        words[1].parse().unwrap()
    }

    fn ask_sum(&mut self, cmd: &str) -> u64 {
        writeln!(self.stdin, "{cmd}").unwrap();
        self.stdin.flush().unwrap();
        let words = self.read_marked();
        assert_eq!(words[0], "SUM");
        words[1].parse().unwrap()
    }
}

impl Drop for RoleProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Target {
    proc: RoleProcess,
    cage: usize,
    sum: u64,
}

fn spawn_target() -> Target {
    let mut proc = RoleProcess::spawn("target", &[]);
    let words = proc.read_marked();
    assert_eq!(words[0], "READY");
    Target {
        cage: words[1].parse().unwrap(),
        sum: words[2].parse().unwrap(),
        proc,
    }
}

type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> i32;

fn nt_suspend_resume(pid: u32, suspend: bool) {
    unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let name: &[u8] = if suspend {
            b"NtSuspendProcess\0"
        } else {
            b"NtResumeProcess\0"
        };
        let f: NtSuspendResumeFn =
            std::mem::transmute(GetProcAddress(GetModuleHandleW(ntdll.as_ptr()), name.as_ptr()).unwrap());
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        assert!(!h.is_null());
        assert_eq!(f(h), 0);
        CloseHandle(h);
    }
}

/// True if the page at `addr` in `pid` is committed.
fn is_committed(pid: u32, addr: usize) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        assert!(!h.is_null());
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let len = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let got = VirtualQueryEx(h, addr as *const c_void, &mut mbi, len);
        CloseHandle(h);
        got == len && mbi.State == MEM_COMMIT
    }
}

/// Points the recovery ledger at a private temp folder so tests never touch a real one. The
/// ledger path is process-wide state, so tests that use it hold the returned guard to run one
/// at a time.
fn isolate_ledger() -> (std::sync::MutexGuard<'static, ()>, std::path::PathBuf) {
    static LEDGER_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LEDGER_TESTS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("focusgate-cryo-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("LOCALAPPDATA", &dir);
    (guard, dir)
}

// ---------------------------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------------------------

#[test]
fn live_restore_is_bit_exact() {
    let mut target = spawn_target();
    let pid = target.proc.pid();
    nt_suspend_resume(pid, true);

    let mut store = CryoStore::default();
    let mut armed: Option<CryoLedgerInfo> = None;
    let bytes =
        store.compress_suspended_pid(pid, CryoScope::GcCagesOnly, CryoEffort::Fast, &mut |info| {
            armed = Some(info)
        });
    assert!(bytes >= (TEXT_LEN + ZERO_LEN) as u64, "decommitted {bytes}");
    assert_eq!(armed, store.ledger_info(pid));
    assert!(!is_committed(pid, target.cage + TEXT_OFF));
    assert!(!is_committed(pid, target.cage + ZERO_OFF));
    assert!(is_committed(pid, target.cage + NOISE_OFF), "incompressible run must stay");

    assert!(store.restore_pid(pid));
    assert!(is_committed(pid, target.cage + TEXT_OFF));
    nt_suspend_resume(pid, false);
    assert_eq!(target.proc.ask_sum("VERIFY"), target.sum);
}

#[test]
fn external_recovery_restores_and_stale_store_never_overwrites_live_memory() {
    let mut target = spawn_target();
    let pid = target.proc.pid();
    nt_suspend_resume(pid, true);

    let mut store = CryoStore::default();
    let mut armed: Option<CryoLedgerInfo> = None;
    assert!(
        store.compress_suspended_pid(pid, CryoScope::GcCagesOnly, CryoEffort::Fast, &mut |info| {
            armed = Some(info)
        }) > 0
    );
    let info = armed.unwrap();

    // Another process (watchdog / `thaw-all` / a new launch) recovers using only the image
    // mapped inside the target, then resumes it.
    assert!(recover_from_target(pid, &info));
    assert!(is_committed(pid, target.cage + TEXT_OFF));
    nt_suspend_resume(pid, false);
    assert_eq!(target.proc.ask_sum("VERIFY"), target.sum);

    // The target is live again and changes its heap. Neither a repeated recovery nor the
    // original store (which still holds the old snapshot) may write over it.
    let mutated = target.proc.ask_sum("MUTATE");
    assert_ne!(mutated, target.sum);
    assert!(recover_from_target(pid, &info));
    assert!(store.restore_pid(pid));
    assert_eq!(target.proc.ask_sum("VERIFY"), mutated);
}

struct PoolTarget {
    proc: RoleProcess,
    cage: usize,
    pool: usize,
    sums: (u64, u64),
    /// Our end of the pipe the target has a pending read on (null in "idle" mode).
    pipe: HANDLE,
    /// The target's end of that pipe, as a handle value inside the target.
    pipe_in_target: usize,
    /// Address of `pool_toucher` inside the target.
    toucher: usize,
}

impl PoolTarget {
    fn spawn(mode: &str) -> Self {
        static SPAWNED: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "\\\\.\\pipe\\focusgate-cryo-test-{}-{}-{mode}",
            std::process::id(),
            SPAWNED.fetch_add(1, Ordering::SeqCst)
        );
        let mut pipe: HANDLE = std::ptr::null_mut();
        if mode != "idle" {
            pipe = unsafe {
                CreateNamedPipeW(
                    wide(&name).as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE,
                    1,
                    1 << 20,
                    1 << 20,
                    0,
                    std::ptr::null(),
                )
            };
            assert!(pipe != INVALID_HANDLE_VALUE);
        }
        let mut proc = RoleProcess::spawn(
            "pool-target",
            &[(POOL_ENV, mode.to_owned()), (PIPE_ENV, name)],
        );
        if !pipe.is_null() {
            unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
        }
        let words = proc.read_marked();
        assert_eq!(words[0], "READY");
        Self {
            cage: words[1].parse().unwrap(),
            pool: words[2].parse().unwrap(),
            sums: (words[3].parse().unwrap(), words[4].parse().unwrap()),
            pipe_in_target: words[5].parse().unwrap(),
            toucher: words[6].parse().unwrap(),
            proc,
            pipe,
        }
    }

    /// Creates a thread in the target that reads the first byte of the pool's text, and returns
    /// its handle.
    fn start_thread_that_touches_the_pool(&self) -> HANDLE {
        unsafe {
            let target = OpenProcess(PROCESS_ALL_ACCESS, 0, self.pid());
            assert!(!target.is_null());
            let thread = CreateRemoteThread(
                target,
                std::ptr::null(),
                0,
                Some(std::mem::transmute(self.toucher)),
                (self.pool + POOL_TEXT_OFF) as *const c_void,
                0,
                std::ptr::null_mut(),
            );
            CloseHandle(target);
            assert!(!thread.is_null(), "creating a thread in the target");
            thread
        }
    }

    /// What a handle-listing tool does to every handle of a process it inspects: duplicate it
    /// into itself, look, close the copy.
    fn duplicate_pipe_handle_and_close_the_copy(&self) {
        unsafe {
            let target = OpenProcess(PROCESS_DUP_HANDLE, 0, self.pid());
            assert!(!target.is_null());
            let mut copy: HANDLE = std::ptr::null_mut();
            let ok = DuplicateHandle(
                target,
                self.pipe_in_target as HANDLE,
                GetCurrentProcess(),
                &mut copy,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            );
            assert!(ok != 0 && !copy.is_null());
            CloseHandle(copy);
            CloseHandle(target);
        }
    }

    fn pid(&self) -> u32 {
        self.proc.pid()
    }

    /// Writes the message the target's pending read is waiting for.
    fn send_late_message(&self) {
        let msg = late_message();
        let mut n = 0u32;
        let ok = unsafe { WriteFile(self.pipe, msg.as_ptr(), msg.len() as u32, &mut n, std::ptr::null_mut()) };
        assert!(ok != 0 && n as usize == msg.len());
        // Give the kernel ample time to complete the read into the frozen process, if it will.
        std::thread::sleep(std::time::Duration::from_millis(300));
    }

    fn ask(&mut self, cmd: &str) -> Vec<String> {
        writeln!(self.proc.stdin, "{cmd}").unwrap();
        self.proc.stdin.flush().unwrap();
        self.proc.read_marked()
    }

    fn assert_memory_intact(&mut self) {
        let words = self.ask("SUMS");
        let got: (u64, u64) = (words[1].parse().unwrap(), words[2].parse().unwrap());
        assert_eq!(got, self.sums, "cage / pool contents changed");
    }

    fn assert_received_late_message(&mut self) {
        let words = self.ask("RECV");
        assert_eq!(words[1], "1", "read failed in the target: {words:?}");
        assert_eq!(words[2].parse::<usize>().unwrap(), LATE_MSG_LEN);
        assert_eq!(words[3].parse::<u64>().unwrap(), fnv(&late_message()), "message corrupted");
    }
}

impl Drop for PoolTarget {
    fn drop(&mut self) {
        if !self.pipe.is_null() {
            unsafe { CloseHandle(self.pipe) };
        }
    }
}

#[test]
fn allocator_pool_is_taken_only_when_allowed_and_restores_bit_exact() {
    assert!(queued_io_flag_is_trustworthy(), "this Windows build does not report queued I/O as expected");
    let mut target = PoolTarget::spawn("idle");
    let pid = target.pid();
    std::thread::sleep(std::time::Duration::from_millis(100));
    nt_suspend_resume(pid, true);

    let mut store = CryoStore::default();
    assert!(store.compress_suspended_pid(pid, CryoScope::GcCagesOnly, CryoEffort::Fast, &mut |_| {}) > 0);
    assert!(!is_committed(pid, target.cage + TEXT_OFF), "the cage is always taken");
    assert!(is_committed(pid, target.pool + POOL_TEXT_OFF), "the pool is not, unless allowed");
    assert!(store.restore_pid(pid));

    assert!(no_thread_has_queued_io(pid));
    assert!(store.compress_suspended_pid(pid, CryoScope::GcAndPools, CryoEffort::Fast, &mut |_| {}) > 0);
    assert!(!is_committed(pid, target.cage + TEXT_OFF));
    assert!(!is_committed(pid, target.pool + POOL_TEXT_OFF));
    assert!(store.restore_pid(pid));
    nt_suspend_resume(pid, false);
    target.assert_memory_intact();
}

#[test]
fn completion_port_read_that_arrives_while_frozen_survives_pool_compression() {
    let mut target = PoolTarget::spawn("port");
    let pid = target.pid();
    std::thread::sleep(std::time::Duration::from_millis(100));
    nt_suspend_resume(pid, true);

    // A pending completion-port read is not queued to any thread ...
    assert!(no_thread_has_queued_io(pid));
    let mut store = CryoStore::default();
    assert!(store.compress_suspended_pid(pid, CryoScope::GcAndPools, CryoEffort::Fast, &mut |_| {}) > 0);
    // ... so its buffer and OVERLAPPED are decommitted along with the rest of the pool,
    assert!(!is_committed(pid, target.pool + POOL_BUF_OFF));
    assert!(!is_committed(pid, target.pool + POOL_OV_OFF));
    // the message arrives while they are gone,
    target.send_late_message();
    assert!(store.restore_pid(pid));
    nt_suspend_resume(pid, false);
    // and the target still receives every byte of it after it wakes.
    target.assert_received_late_message();
    target.assert_memory_intact();
}

#[test]
fn event_style_pending_read_keeps_the_pool_out_of_reach() {
    let mut target = PoolTarget::spawn("event");
    let pid = target.pid();
    std::thread::sleep(std::time::Duration::from_millis(100));
    nt_suspend_resume(pid, true);

    // This read IS queued to the target's thread: the kernel would write the message into the
    // frozen process, so the pool must stay where it is.
    assert!(!no_thread_has_queued_io(pid));
    let mut store = CryoStore::default();
    assert!(store.compress_suspended_pid(pid, CryoScope::GcAndPools, CryoEffort::Fast, &mut |_| {}) > 0);
    assert!(!is_committed(pid, target.cage + TEXT_OFF), "the cage is still taken");
    assert!(is_committed(pid, target.pool + POOL_TEXT_OFF));
    assert!(is_committed(pid, target.pool + POOL_BUF_OFF));
    target.send_late_message();
    assert!(store.restore_pid(pid));
    nt_suspend_resume(pid, false);
    target.assert_received_late_message();
    target.assert_memory_intact();
}

/// Why a real app can fail the gate although it reads its pipes through a completion port: once
/// any other process has closed a handle to the same pipe end (the kernel then marks the file
/// object `FO_QUEUE_IRP_TO_THREAD` for good), every later read is queued to the issuing thread.
#[test]
fn a_foreign_close_of_the_pipe_handle_turns_port_reads_into_queued_ones() {
    let mut target = PoolTarget::spawn("port");
    let pid = target.pid();
    assert!(no_thread_has_queued_io(pid));
    target.duplicate_pipe_handle_and_close_the_copy();
    // The read that was already pending is unaffected and completes normally ...
    assert!(no_thread_has_queued_io(pid));
    target.send_late_message();
    target.assert_received_late_message();
    // ... but the next one on that handle is queued to its thread,
    assert_eq!(target.ask("READ")[0], "READING");
    assert!(!no_thread_has_queued_io(pid));

    // so the pool stays where it is and a message arriving while frozen is not lost.
    nt_suspend_resume(pid, true);
    let mut store = CryoStore::default();
    assert!(store.compress_suspended_pid(pid, CryoScope::GcAndPools, CryoEffort::Fast, &mut |_| {}) > 0);
    assert!(!is_committed(pid, target.cage + TEXT_OFF), "the cage is still taken");
    assert!(is_committed(pid, target.pool + POOL_BUF_OFF));
    target.send_late_message();
    assert!(store.restore_pid(pid));
    nt_suspend_resume(pid, false);
    target.assert_received_late_message();
    target.assert_memory_intact();
}

/// Suspending a process does not stop threads that are created in it afterwards (Windows'
/// thread pool does that to a suspended app whenever a timer or a wait fires), and such a thread
/// allocates as it starts. FocusGate therefore freezes the process's job as well, which parks
/// new threads too, and only then lets the allocator pools go.
#[test]
fn a_thread_created_in_a_frozen_process_cannot_reach_its_compressed_pool() {
    let (_ledger, _dir) = isolate_ledger();
    let mut target = PoolTarget::spawn("idle");
    let pid = target.pid();
    let finished = |thread: HANDLE, ms: u32| unsafe { WaitForSingleObject(thread, ms) == 0 };

    // The hazard: with a plain suspend, a thread created now runs straight away.
    nt_suspend_resume(pid, true);
    let ran_while_suspended = target.start_thread_that_touches_the_pool();
    assert!(finished(ran_while_suspended, 5000), "a new thread runs in a merely suspended process");
    nt_suspend_resume(pid, false);

    // FocusGate's freeze: the pool is compressed away and a thread created now stays parked.
    let mut actuator = WindowsActuator::new(None);
    assert!(actuator.set_suspended(pid, true));
    assert!(actuator.cryo_compress(pid, CryoScope::GcAndPools, CryoEffort::Fast) > 0);
    assert!(!is_committed(pid, target.pool + POOL_TEXT_OFF), "the pool is taken");
    let parked = target.start_thread_that_touches_the_pool();
    assert!(!finished(parked, 1500), "a new thread must not run while the pool is gone");

    // After the wake the pool is back and the parked thread reads it.
    assert!(actuator.set_suspended(pid, false));
    assert!(finished(parked, 5000));
    let mut first_byte = 0u32;
    unsafe {
        assert!(GetExitCodeThread(parked, &mut first_byte) != 0);
        CloseHandle(parked);
        CloseHandle(ran_while_suspended);
    }
    // `fill_text(.., 77)` starts the pool's first page with its seed.
    assert_eq!(first_byte, 77);
    target.assert_memory_intact();
    drop(actuator);
}

/// A native addon's own thread with an event-style read into the addon's own heap (the shape of
/// Discord's `discord_utils.node` pipe threads) has queued I/O, yet cannot reach the pool.
#[test]
fn addon_thread_reading_into_its_own_memory_does_not_block_the_pool() {
    let mut target = PoolTarget::spawn("addon");
    let pid = target.pid();
    std::thread::sleep(std::time::Duration::from_millis(100));
    nt_suspend_resume(pid, true);

    assert!(!no_thread_has_queued_io(pid));
    let report = queued_io_report(pid).expect("target can be inspected");
    assert_eq!(report.len(), 1, "{report:?}");
    assert_eq!(report[0].1, QueuedIoOwner::PrivateAddon);

    let mut store = CryoStore::default();
    assert!(store.compress_suspended_pid(pid, CryoScope::GcAndPools, CryoEffort::Fast, &mut |_| {}) > 0);
    assert!(!is_committed(pid, target.pool + POOL_TEXT_OFF), "the pool is taken");
    // The message arrives while the pool is gone; the kernel writes it into the addon's heap.
    target.send_late_message();
    assert!(store.restore_pid(pid));
    nt_suspend_resume(pid, false);
    target.assert_received_late_message();
    target.assert_memory_intact();
}

/// The same thread reading into pool memory (which no addon restricted to the opaque host API
/// can obtain) is caught by the pointer on its stack, and the pool is left alone.
#[test]
fn addon_thread_holding_a_pool_pointer_keeps_the_pool_out_of_reach() {
    let mut target = PoolTarget::spawn("addon-pool");
    let pid = target.pid();
    std::thread::sleep(std::time::Duration::from_millis(100));
    nt_suspend_resume(pid, true);

    let report = queued_io_report(pid).expect("target can be inspected");
    assert_eq!(report.len(), 1, "{report:?}");
    assert_eq!(report[0].1, QueuedIoOwner::Unknown("stack refers to guarded memory"));

    let mut store = CryoStore::default();
    assert!(store.compress_suspended_pid(pid, CryoScope::GcAndPools, CryoEffort::Fast, &mut |_| {}) > 0);
    assert!(!is_committed(pid, target.cage + TEXT_OFF), "the cage is still taken");
    assert!(is_committed(pid, target.pool + POOL_TEXT_OFF));
    assert!(is_committed(pid, target.pool + POOL_BUF_OFF));
    target.send_late_message();
    assert!(store.restore_pid(pid));
    nt_suspend_resume(pid, false);
    target.assert_received_late_message();
    target.assert_memory_intact();
}

/// Manual harness, not part of the normal run: prints how the pool gate would treat each thread
/// of `FOCUSGATE_CRYO_TEST_EXTERNAL_PID` that has I/O queued. Read-only.
#[test]
#[ignore]
fn external_pid_queued_io_report() {
    let pid: u32 = std::env::var("FOCUSGATE_CRYO_TEST_EXTERNAL_PID").unwrap().parse().unwrap();
    match queued_io_report(pid) {
        None => println!("{MARK}REPORT pid={pid} cannot be inspected"),
        Some(report) => {
            println!("{MARK}REPORT pid={pid} threads-with-queued-io={}", report.len());
            for (tid, owner) in report {
                println!("{MARK}REPORT tid={tid} {owner:?}");
            }
        }
    }
}

/// Manual harness, not part of the normal run: asks the .NET app named by
/// `FOCUSGATE_CRYO_TEST_EXTERNAL_PID` for one full garbage collection, the way the engine does.
#[test]
#[ignore]
fn external_pid_dotnet_gc() {
    let pid: u32 = std::env::var("FOCUSGATE_CRYO_TEST_EXTERNAL_PID").unwrap().parse().unwrap();
    let started = std::time::Instant::now();
    let triggered = WindowsActuator::new(None).trigger_dotnet_gc(pid);
    // The collection runs on a helper thread of this process; give it time to finish.
    std::thread::sleep(std::time::Duration::from_secs(8));
    println!("{MARK}GC triggered={triggered} ms={}", started.elapsed().as_millis());
    assert!(triggered);
}

/// Manual harness, not part of the normal run: the same as `external_pid_pool_roundtrip` but
/// through the actuator, i.e. with FocusGate's real freeze (suspend + frozen job).
#[test]
#[ignore]
fn external_pid_actuator_roundtrip() {
    let (_ledger, dir) = isolate_ledger();
    let pid: u32 = std::env::var("FOCUSGATE_CRYO_TEST_EXTERNAL_PID").unwrap().parse().unwrap();
    let hold_ms: u64 = std::env::var("FOCUSGATE_CRYO_TEST_HOLD_MS").map_or(3000, |v| v.parse().unwrap());
    let wait_stdin = std::env::var("FOCUSGATE_CRYO_TEST_WAIT_STDIN").as_deref() == Ok("1");
    let scope = match std::env::var("FOCUSGATE_CRYO_TEST_SCOPE").as_deref() {
        Ok("heaps") => CryoScope::GcPoolsAndHeaps,
        Ok("cages") => CryoScope::GcCagesOnly,
        _ => CryoScope::GcAndPools,
    };
    let mut actuator = WindowsActuator::new(None);
    let t_freeze = std::time::Instant::now();
    let frozen = actuator.set_suspended(pid, true);
    let bytes = actuator.cryo_compress(pid, scope, CryoEffort::Fast);
    let _ = actuator.evict_clean_image_pages(pid);
    let freeze_ms = t_freeze.elapsed().as_millis();
    println!("{MARK}ACT frozen={frozen} decommitted={bytes} freeze_ms={freeze_ms}");
    let _ = std::io::stdout().flush();
    if wait_stdin {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    } else {
        std::thread::sleep(std::time::Duration::from_millis(hold_ms));
    }
    let t_thaw = std::time::Instant::now();
    let woke = actuator.set_suspended(pid, false);
    let thaw_ms = t_thaw.elapsed().as_millis();
    println!("{MARK}ACT woke={woke} thaw_ms={thaw_ms}");
    let _ = std::io::stdout().flush();
    drop(actuator);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(frozen && woke);
}

/// Manual harness, not part of the normal run: freezes + compresses `FOCUSGATE_CRYO_TEST_EXTERNAL_PID`
/// with `GcPoolsAndHeaps` in a child governor, hard-kills the governor (`TerminateProcess`), and
/// verifies `run_crash_watchdog` recovers the target completely from the isolated crash ledger.
#[test]
#[ignore]
fn external_pid_hard_kill_recovery() {
    let (_ledger, dir) = isolate_ledger();
    let ledger = dir.join("focusgate").join("recovery.json");
    let pid: u32 = std::env::var("FOCUSGATE_CRYO_TEST_EXTERNAL_PID").unwrap().parse().unwrap();

    let mut governor = RoleProcess::spawn("governor-heaps", &[(TARGET_PID_ENV, pid.to_string())]);
    let words = governor.read_marked();
    assert_eq!(words[0], "CRYO");
    let decommitted: u64 = words[1].parse().unwrap();
    assert!(ledger.exists(), "ledger must exist before governor kill");

    let gov_pid = governor.pid();
    let watchdog = std::thread::spawn(move || run_crash_watchdog(gov_pid));
    std::thread::sleep(std::time::Duration::from_millis(100));

    let t0 = std::time::Instant::now();
    governor.child.kill().unwrap();
    governor.child.wait().unwrap();
    let recovered = watchdog.join().unwrap();
    let recover_ms = t0.elapsed().as_millis();

    let ledger_gone = !ledger.exists();
    println!(
        "{MARK}RECOVER decommitted={decommitted} recovered={recovered} ledger_gone={ledger_gone} recover_ms={recover_ms}"
    );
    let _ = std::io::stdout().flush();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(recovered, 1);
    assert!(ledger_gone);
}

/// Manual harness, not part of the normal run: freezes the process named by
/// `FOCUSGATE_CRYO_TEST_EXTERNAL_PID` (a throwaway browser window process started by the
/// operator), compresses it with pools allowed, holds, restores and resumes it. The operator's
/// own page then verifies itself.
#[test]
#[ignore]
fn external_pid_pool_roundtrip() {
    let pid: u32 = std::env::var("FOCUSGATE_CRYO_TEST_EXTERNAL_PID").unwrap().parse().unwrap();
    let hold_ms: u64 = std::env::var("FOCUSGATE_CRYO_TEST_HOLD_MS").map_or(3000, |v| v.parse().unwrap());
    nt_suspend_resume(pid, true);
    let gate = no_thread_has_queued_io(pid);
    let mut store = CryoStore::default();
    let started = std::time::Instant::now();
    let scope = match std::env::var("FOCUSGATE_CRYO_TEST_SCOPE").as_deref() {
        Ok("heaps") => CryoScope::GcPoolsAndHeaps,
        Ok("cages") => CryoScope::GcCagesOnly,
        _ => CryoScope::GcAndPools,
    };
    let bytes = store.compress_suspended_pid(pid, scope, CryoEffort::Fast, &mut |_| {});
    let compress_ms = started.elapsed().as_millis();
    let stored = store.stats(pid).map_or(0, |(_, stored)| stored);
    std::thread::sleep(std::time::Duration::from_millis(hold_ms));
    let started = std::time::Instant::now();
    let restored = store.restore_pid(pid);
    let restore_ms = started.elapsed().as_millis();
    nt_suspend_resume(pid, false);
    println!("{MARK}EXT gate={gate} decommitted={bytes} stored={stored} compress_ms={compress_ms} restore_ms={restore_ms} restored={restored}");
    assert!(restored);
}

#[test]
fn hard_killed_governor_is_recovered_by_watchdog_from_ledger() {
    let (_guard, ledger_dir) = isolate_ledger();
    let ledger = ledger_dir.join("focusgate").join("recovery.json");

    let mut target = spawn_target();
    let pid = target.proc.pid();

    let mut governor = RoleProcess::spawn("governor", &[(TARGET_PID_ENV, pid.to_string())]);
    let words = governor.read_marked();
    assert_eq!(words[0], "CRYO");
    assert!(words[1].parse::<u64>().unwrap() >= (TEXT_LEN + ZERO_LEN) as u64);
    assert!(!is_committed(pid, target.cage + TEXT_OFF));
    let text = std::fs::read_to_string(&ledger).expect("ledger written before decommit");
    assert!(text.contains("\"cryo\":{"), "ledger must name the cryo image: {text}");

    // The watchdog blocks on the governor, exactly like `focusgate-ui --watchdog <pid>`.
    let gov_pid = governor.pid();
    let watchdog = std::thread::spawn(move || run_crash_watchdog(gov_pid));
    std::thread::sleep(std::time::Duration::from_millis(100));

    // TerminateProcess: no destructor, no unwinding, the compressed pages' owner is just gone.
    governor.child.kill().unwrap();
    governor.child.wait().unwrap();

    assert_eq!(watchdog.join().unwrap(), 1);
    assert!(!ledger.exists());
    assert!(is_committed(pid, target.cage + TEXT_OFF));
    // The watchdog resumed it; it must answer, with every byte intact.
    assert_eq!(target.proc.ask_sum("VERIFY"), target.sum);

    let _ = std::fs::remove_dir_all(&ledger_dir);
}

#[test]
fn hard_killed_governor_cpu_cap_is_lifted_by_watchdog() {
    let (_guard, ledger_dir) = isolate_ledger();
    let ledger = ledger_dir.join("focusgate").join("recovery.json");

    let mut target = spawn_target();
    let pid = target.proc.pid();
    let free = target.proc.burn();
    assert!(free >= 250, "uncapped target only got {free} ms of CPU in 400 ms");

    let mut governor = RoleProcess::spawn("governor-cpucap", &[(TARGET_PID_ENV, pid.to_string())]);
    assert_eq!(governor.read_marked(), ["CAPPED", "true"]);
    let capped = target.proc.burn();
    assert!(capped <= 120, "cap not in force: {capped} ms of CPU in 400 ms");
    let text = std::fs::read_to_string(&ledger).expect("ledger written before the cap");
    assert!(text.contains("\"cpu_capped\":true"), "ledger must record the cap: {text}");

    let gov_pid = governor.pid();
    let watchdog = std::thread::spawn(move || run_crash_watchdog(gov_pid));
    std::thread::sleep(std::time::Duration::from_millis(100));
    governor.child.kill().unwrap();
    governor.child.wait().unwrap();
    assert_eq!(watchdog.join().unwrap(), 1);
    assert!(!ledger.exists());

    // The governor's job handle died with it; only the name anchored in the target let the
    // watchdog reach the job and switch the cap off.
    let after = target.proc.burn();
    assert!(after >= 250, "cap still in force after recovery: {after} ms of CPU in 400 ms");

    let _ = std::fs::remove_dir_all(&ledger_dir);
}

fn query_cmdline_raw(pid: u32) -> Option<String> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }
    type NtQueryInfoProcFn =
        unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
    unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let f: NtQueryInfoProcFn = std::mem::transmute(
            GetProcAddress(GetModuleHandleW(ntdll.as_ptr()), b"NtQueryInformationProcess\0".as_ptr())?,
        );
        let h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u8; 8192];
        let mut needed = 0u32;
        let status = f(h, 60, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut needed);
        CloseHandle(h);
        if status != 0 {
            return None;
        }
        let us = &*(buf.as_ptr() as *const UnicodeString);
        if us.buffer.is_null() || us.length == 0 {
            return None;
        }
        let slice = std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize);
        Some(String::from_utf16_lossy(slice))
    }
}

#[test]
fn nt_heap_compression_preserves_cmdline_and_restores_process_heap_bit_exact() {
    let (_guard, ledger_dir) = isolate_ledger();
    let mut target = RoleProcess::spawn("heap-target", &[]);
    let words = target.read_marked();
    assert_eq!(words[0], "READY");
    let sample1: usize = words[1].parse().unwrap();
    let sample2: usize = words[2].parse().unwrap();
    let expected = (words[3].parse::<u64>().unwrap(), words[4].parse::<u64>().unwrap());
    let pid = target.pid();

    let mut actuator = WindowsActuator::new(None);
    assert!(actuator.set_suspended(pid, true));
    let bytes = actuator.cryo_compress(pid, CryoScope::GcPoolsAndHeaps, CryoEffort::Fast);
    assert!(bytes >= 4 * MIB as u64, "expected >= 4 MiB decommitted across both NT heaps, got {bytes}");
    assert!(!is_committed(pid, sample1), "ProcessHeap interior page must be compressed");
    assert!(!is_committed(pid, sample2), "private NT heap interior page must be compressed");

    // OS command-line query reads PEB -> ProcessParameters inside ProcessHeap: must still work!
    let cmd = query_cmdline_raw(pid).expect("cmdline must stay readable while ProcessHeap is compressed");
    assert!(cmd.contains("child_role_entry"), "unexpected cmdline: {cmd}");

    assert!(actuator.set_suspended(pid, false));
    assert!(is_committed(pid, sample1));
    assert!(is_committed(pid, sample2));
    writeln!(target.stdin, "SUMS").unwrap();
    target.stdin.flush().unwrap();
    let got = target.read_marked();
    assert_eq!(got[0], "SUMS");
    assert_eq!(
        (got[1].parse::<u64>().unwrap(), got[2].parse::<u64>().unwrap()),
        expected,
        "ProcessHeap or private NT heap bytes corrupted"
    );
    drop(actuator);
    let _ = std::fs::remove_dir_all(&ledger_dir);
}

#[test]
fn hard_killed_governor_recovers_deep_frozen_heaps_process_via_watchdog() {
    let (_guard, ledger_dir) = isolate_ledger();
    let ledger = ledger_dir.join("focusgate").join("recovery.json");

    let mut target = RoleProcess::spawn("heap-target", &[]);
    let words = target.read_marked();
    assert_eq!(words[0], "READY");
    let sample1: usize = words[1].parse().unwrap();
    let sample2: usize = words[2].parse().unwrap();
    let expected = (words[3].parse::<u64>().unwrap(), words[4].parse::<u64>().unwrap());
    let pid = target.pid();

    let mut governor = RoleProcess::spawn("governor-heaps", &[(TARGET_PID_ENV, pid.to_string())]);
    let gwords = governor.read_marked();
    assert_eq!(gwords[0], "CRYO");
    assert!(gwords[1].parse::<u64>().unwrap() >= 4 * MIB as u64);
    assert!(!is_committed(pid, sample1));
    assert!(!is_committed(pid, sample2));
    let text = std::fs::read_to_string(&ledger).expect("ledger written");
    assert!(text.contains("\"deep_frozen\":true"), "{text}");
    assert!(text.contains("\"cryo\":{"), "{text}");

    let gov_pid = governor.pid();
    let watchdog = std::thread::spawn(move || run_crash_watchdog(gov_pid));
    std::thread::sleep(std::time::Duration::from_millis(100));

    governor.child.kill().unwrap();
    governor.child.wait().unwrap();

    assert_eq!(watchdog.join().unwrap(), 1);
    assert!(!ledger.exists());
    assert!(is_committed(pid, sample1));
    assert!(is_committed(pid, sample2));

    writeln!(target.stdin, "SUMS").unwrap();
    target.stdin.flush().unwrap();
    let got = target.read_marked();
    assert_eq!(got[0], "SUMS");
    assert_eq!(
        (got[1].parse::<u64>().unwrap(), got[2].parse::<u64>().unwrap()),
        expected,
        "NT heaps corrupted after hard-kill watchdog recovery"
    );
    let _ = std::fs::remove_dir_all(&ledger_dir);
}

struct IpcPortTarget {
    proc: RoleProcess,
    pipe_server: HANDLE,
    pool: usize,
    cage_sum: u64,
    pool_sum: u64,
}

impl IpcPortTarget {
    fn spawn() -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(1);
        let pipe_name = format!(
            "\\\\.\\pipe\\focusgate-ipc-wake-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let pipe_server = unsafe {
            let h = CreateNamedPipeW(
                wide(&pipe_name).as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                POOL_BUF_LEN as u32,
                POOL_BUF_LEN as u32,
                0,
                std::ptr::null(),
            );
            assert!(h != INVALID_HANDLE_VALUE, "creating named pipe");
            h
        };
        let mut proc = RoleProcess::spawn("ipc-port-target", &[(PIPE_ENV, pipe_name)]);
        unsafe {
            let _ = ConnectNamedPipe(pipe_server, std::ptr::null_mut());
        }
        let words = proc.read_marked();
        assert_eq!(words[0], "READY");
        Self {
            proc,
            pipe_server,
            pool: words[2].parse().unwrap(),
            cage_sum: words[3].parse().unwrap(),
            pool_sum: words[4].parse().unwrap(),
        }
    }

    fn pid(&self) -> u32 {
        self.proc.pid()
    }

    fn write_pipe(&self, data: &[u8]) {
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                self.pipe_server,
                data.as_ptr(),
                data.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        assert!(ok != 0 && written as usize == data.len(), "pipe write failed");
    }

    fn wait_woke(&mut self) -> (usize, u64, u64, u64) {
        let words = self.proc.read_marked();
        assert_eq!(words[0], "WOKE", "unexpected reply: {words:?}");
        (
            words[1].parse().unwrap(),
            words[2].parse().unwrap(),
            words[3].parse().unwrap(),
            words[4].parse().unwrap(),
        )
    }
}

impl Drop for IpcPortTarget {
    fn drop(&mut self) {
        let _ = unsafe {
            let mut w = 0u32;
            WriteFile(self.pipe_server, b"EXIT".as_ptr(), 4, &mut w, std::ptr::null_mut())
        };
        unsafe { CloseHandle(self.pipe_server) };
    }
}

fn wait_until_freeze_succeeds(actuator: &mut WindowsActuator, pid: u32) -> u64 {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        if let Some(bytes) = actuator.freeze_with_ipc_wake(pid, CryoScope::GcPoolsAndHeaps, CryoEffort::Fast) {
            return bytes;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "freeze_with_ipc_wake did not succeed within 3s for pid {pid}"
        );
        std::thread::yield_now();
    }
}

#[test]
fn ipc_wake_freezes_compresses_and_wakes_across_cycles_without_tainting_queued_io_gate() {
    let (_guard, ledger_dir) = isolate_ledger();
    let mut target = IpcPortTarget::spawn();
    let pid = target.pid();
    let msg = late_message();
    let expected_hash = fnv(&msg);

    let mut actuator = WindowsActuator::new(None);

    // Run 15 consecutive freeze -> decommit -> pipe-write wake -> bit-exact verification cycles.
    for cycle in 0..15usize {
        let decommitted = wait_until_freeze_succeeds(&mut actuator, pid);
        assert!(
            decommitted >= 3 * MIB as u64,
            "cycle {cycle}: expected >= 3 MiB decommitted, got {decommitted}"
        );
        assert!(actuator.cryo_stored_bytes() > 0);
        assert!(!is_committed(pid, target.pool + POOL_TEXT_OFF));
        assert!(!is_committed(pid, target.pool + POOL_BUF_OFF));

        // Send 100 KB pipe payload while the process is frozen and its read buffer is decommitted!
        target.write_pipe(&msg);
        let (len, hash, cs, ps) = target.wait_woke();
        assert_eq!(len, msg.len(), "cycle {cycle}: byte count mismatch");
        assert_eq!(hash, expected_hash, "cycle {cycle}: payload corrupted");
        assert_eq!(cs, target.cage_sum, "cycle {cycle}: GC cage corrupted");
        assert_eq!(ps, target.pool_sum, "cycle {cycle}: pool corrupted");

        // drain_ipc_wakes must report this PID, and cryo_stored_bytes must return to 0.
        let wakes = actuator.drain_ipc_wakes();
        assert!(
            wakes.iter().any(|&(p, _)| p == pid),
            "cycle {cycle}: expected pid {pid} in drain_ipc_wakes, got {wakes:?}"
        );
        assert_eq!(actuator.cryo_stored_bytes(), 0);

        // Critical safety proof: duplicating IoCompletion handles must NEVER poison
        // FO_QUEUE_IRP_TO_THREAD on the target's pipe handle!
        assert!(
            no_thread_has_queued_io(pid),
            "cycle {cycle}: IoCompletion watch poisoned ThreadIsIoPending!"
        );
    }

    // Freeze once more, then verify clean Drop of WindowsActuator leaves the target running!
    let decommitted = wait_until_freeze_succeeds(&mut actuator, pid);
    assert!(decommitted >= 3 * MIB as u64);
    assert!(!is_committed(pid, target.pool + POOL_TEXT_OFF));
    drop(actuator);

    assert!(is_committed(pid, target.pool + POOL_TEXT_OFF));
    target.write_pipe(&msg);
    let (len, hash, cs, ps) = target.wait_woke();
    assert_eq!((len, hash, cs, ps), (msg.len(), expected_hash, target.cage_sum, target.pool_sum));

    let _ = std::fs::remove_dir_all(&ledger_dir);
}

#[test]
fn hard_killed_governor_recovers_ipc_frozen_process_via_watchdog() {
    let (_guard, ledger_dir) = isolate_ledger();
    let ledger = ledger_dir.join("focusgate").join("recovery.json");

    let mut target = IpcPortTarget::spawn();
    let pid = target.pid();
    let msg = late_message();
    let expected_hash = fnv(&msg);

    // Wait briefly until the child's IO thread is parked in GetQueuedCompletionStatus.
    let mut governor = RoleProcess::spawn("governor-ipc", &[(TARGET_PID_ENV, pid.to_string())]);
    let gwords = governor.read_marked();
    assert_eq!(gwords[0], "CRYO");
    assert!(gwords[1].parse::<u64>().unwrap() >= 3 * MIB as u64);
    assert!(!is_committed(pid, target.pool + POOL_TEXT_OFF));
    assert!(!is_committed(pid, target.pool + POOL_BUF_OFF));
    let text = std::fs::read_to_string(&ledger).expect("ledger written for ipc-frozen pid");
    assert!(text.contains("\"deep_frozen\":true"), "{text}");
    assert!(text.contains("\"cryo\":{"), "{text}");

    let gov_pid = governor.pid();
    let watchdog = std::thread::spawn(move || run_crash_watchdog(gov_pid));
    std::thread::sleep(std::time::Duration::from_millis(100));

    governor.child.kill().unwrap();
    governor.child.wait().unwrap();

    assert_eq!(watchdog.join().unwrap(), 1);
    assert!(!ledger.exists());
    assert!(is_committed(pid, target.pool + POOL_TEXT_OFF));
    assert!(is_committed(pid, target.pool + POOL_BUF_OFF));

    // Target must answer the pipe message bit-exact after crash recovery.
    target.write_pipe(&msg);
    let (len, hash, cs, ps) = target.wait_woke();
    assert_eq!((len, hash, cs, ps), (msg.len(), expected_hash, target.cage_sum, target.pool_sum));

    let _ = std::fs::remove_dir_all(&ledger_dir);
}
