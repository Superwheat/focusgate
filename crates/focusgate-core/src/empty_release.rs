//! Gives a running app's empty script-heap pages back to Windows.
//!
//! Chromium's page-object heap never returns the free memory inside its pages on Windows (its
//! source sets the purge mode to "off" there, because discarding does not lower the footprint
//! on Windows), so a tab that once grew keeps that memory as all-zero pages in RAM. An all-zero
//! private page and a freshly committed one read the same, so while the process is paused for a
//! moment the page can be decommitted and committed again: Windows gets the RAM back, nothing
//! is stored anywhere, and the process finds exactly the zeros it left.
//!
//! Only the garbage-collected heap cages are touched (`cryo::is_safe_gc_cage`). No kernel I/O
//! targets them, and the threads that write to them are the app's own, which the pause stops.
//! Every page is checked again inside the pause, so a page the app wrote to since the scan is
//! left alone.
//!
//! A page given back costs the app a page fault when it is used again. A region the app comes
//! back to soon after a release is therefore remembered as busy and left alone for a growing
//! length of time, and one round gives back only a bounded amount, longest empty stretches
//! first.

use crate::control::{is_page_all_zero, nt_resume_fn, nt_suspend_fn};
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAllocEx, VirtualFreeEx,
    FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_DECOMMIT, PAGE_READWRITE,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetThreadPriority, OpenProcess, SetThreadPriority,
    PROCESS_QUERY_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE, THREAD_PRIORITY_HIGHEST,
};

const PAGE: usize = 4096;
const READ_PAGES: usize = 256;
const WS_BATCH_PAGES: usize = 1024;
const RECOMMIT_ATTEMPTS: usize = 50;
/// Size of the regions whose reuse is tracked.
pub const BLOCK_BYTES: usize = 2 * 1024 * 1024;
/// A block counts as reused when at least this share of what was given back in it is in RAM
/// again by the next round.
const REUSED_PERCENT: usize = 25;
const FIRST_BUSY_PERIOD: Duration = Duration::from_secs(120);
const LONGEST_BUSY_PERIOD: Duration = Duration::from_secs(3600);

/// How hard one release round may lean on the app.
#[derive(Debug, Clone, Copy)]
pub struct ReleasePacing {
    /// Most memory checked and released inside one pause of the app.
    pub slice_bytes: usize,
    /// Most separate stretches handled inside one pause.
    pub max_runs_per_slice: usize,
    /// Time the app runs undisturbed between two pauses.
    pub gap_ms: u64,
    /// Shortest run of empty pages worth two system calls.
    pub min_run_pages: usize,
    /// Stop the round after this much has been given back; 0 only measures.
    pub max_release_bytes: usize,
}

impl Default for ReleasePacing {
    fn default() -> Self {
        Self {
            slice_bytes: 2 * 1024 * 1024,
            max_runs_per_slice: 96,
            gap_ms: 12,
            min_run_pages: 1,
            max_release_bytes: 64 * 1024 * 1024,
        }
    }
}

/// What one round found and did.
#[derive(Debug, Default, Clone, Serialize)]
pub struct ReleaseReport {
    pub cages: usize,
    pub resident_bytes: usize,
    pub empty_bytes: usize,
    /// Empty memory left alone because the app reused that region after an earlier release.
    pub busy_bytes: usize,
    /// Of what the previous round gave back, how much the app has used again since.
    pub reused_bytes: usize,
    pub released_bytes: usize,
    pub pauses: usize,
    pub worst_pause_us: u64,
    pub total_pause_us: u64,
    pub scan_ms: u64,
    pub failed_recommits: usize,
    /// Where the time of the longest pause went: stopping the process, checking the pages,
    /// swapping them, and starting the process again.
    pub worst_pause_parts_us: [u64; 4],
}

/// What earlier rounds on one process learned.
#[derive(Debug, Default)]
pub struct ReleaseMemory {
    /// What the previous round gave back, as `(address, bytes)`.
    released: Vec<(usize, usize)>,
    /// Blocks the app reused after a release: `block index -> (left alone until, times seen)`.
    busy: HashMap<usize, (Instant, u32)>,
}

impl ReleaseMemory {
    /// Notes that `block` was reused, and returns how long it is left alone now.
    pub fn mark_busy(&mut self, block: usize, now: Instant) -> Duration {
        let times = self.busy.get(&block).map_or(0, |b| b.1) + 1;
        let period = busy_period(times);
        self.busy.insert(block, (now + period, times));
        period
    }

    pub fn is_busy(&self, block: usize, now: Instant) -> bool {
        self.busy.get(&block).is_some_and(|b| b.0 > now)
    }

    pub fn busy_blocks(&self, now: Instant) -> usize {
        self.busy.values().filter(|b| b.0 > now).count()
    }
}

/// How long a block is left alone after it was seen reused `times` times: longer every time.
pub fn busy_period(times: u32) -> Duration {
    let mut period = FIRST_BUSY_PERIOD;
    for _ in 1..times {
        period = (period * 4).min(LONGEST_BUSY_PERIOD);
    }
    period
}

/// The all-zero page runs of `buf` (a whole number of pages) that are at least `min_pages` long,
/// as `(first page index, pages)`.
pub fn zero_runs(buf: &[u8], min_pages: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let pages = buf.len() / PAGE;
    let mut start = 0usize;
    let mut len = 0usize;
    for p in 0..pages {
        if is_page_all_zero(&buf[p * PAGE..(p + 1) * PAGE]) {
            if len == 0 {
                start = p;
            }
            len += 1;
        } else {
            if len >= min_pages.max(1) {
                out.push((start, len));
            }
            len = 0;
        }
    }
    if len >= min_pages.max(1) {
        out.push((start, len));
    }
    out
}

/// Cuts `runs` (`(address, bytes)`) into groups of at most `slice_bytes` and `max_runs` pieces,
/// splitting longer runs.
pub fn plan_slices(
    runs: &[(usize, usize)],
    slice_bytes: usize,
    max_runs: usize,
) -> Vec<Vec<(usize, usize)>> {
    let slice_bytes = (slice_bytes / PAGE).max(1) * PAGE;
    let max_runs = max_runs.max(1);
    let mut slices: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut cur: Vec<(usize, usize)> = Vec::new();
    let mut cur_bytes = 0usize;
    for &(va, len) in runs {
        let mut off = 0usize;
        while off < len {
            let take = (len - off).min(slice_bytes - cur_bytes);
            cur.push((va + off, take));
            cur_bytes += take;
            off += take;
            if cur_bytes >= slice_bytes || cur.len() >= max_runs {
                slices.push(std::mem::take(&mut cur));
                cur_bytes = 0;
            }
        }
    }
    if !cur.is_empty() {
        slices.push(cur);
    }
    slices
}

/// Picks what one round gives back: nothing in a busy block, longest stretches first, at most
/// `budget` bytes, returned in address order. The second value is the empty memory skipped as
/// busy.
pub fn choose_runs(
    runs: &[(usize, usize)],
    budget: usize,
    is_busy: &dyn Fn(usize) -> bool,
) -> (Vec<(usize, usize)>, usize) {
    let mut free: Vec<(usize, usize)> = Vec::new();
    let mut busy_bytes = 0usize;
    for &(va, len) in runs {
        let end = va + len;
        let mut at = va;
        while at < end {
            let block = at / BLOCK_BYTES;
            let piece_end = end.min((block + 1) * BLOCK_BYTES);
            if is_busy(block) {
                busy_bytes += piece_end - at;
            } else {
                match free.last_mut() {
                    Some(last) if last.0 + last.1 == at => last.1 += piece_end - at,
                    _ => free.push((at, piece_end - at)),
                }
            }
            at = piece_end;
        }
    }
    free.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut chosen: Vec<(usize, usize)> = Vec::new();
    let mut left = budget;
    for (va, len) in free {
        if left < PAGE {
            break;
        }
        let take = len.min(left / PAGE * PAGE);
        chosen.push((va, take));
        left -= take;
    }
    chosen.sort_unstable();
    (chosen, busy_bytes)
}

fn private_resident(flags: usize) -> bool {
    let valid = (flags & 1) != 0;
    let share_count = (flags >> 1) & 7;
    let shared = ((flags >> 15) & 1) != 0;
    let locked_or_large = ((flags >> 22) & 3) != 0;
    valid && share_count <= 1 && !shared && !locked_or_large
}

/// A page that may be swapped for a fresh one: in RAM, private to the process, plain read-write.
fn swappable(flags: usize) -> bool {
    private_resident(flags) && ((flags >> 4) & 0x7FF) == PAGE_READWRITE as usize
}

unsafe fn read_exact(h: HANDLE, va: usize, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    ReadProcessMemory(
        h,
        va as *const c_void,
        buf.as_mut_ptr() as *mut c_void,
        buf.len(),
        &mut got,
    ) != 0
        && got == buf.len()
}

/// Asks Windows about every page of `runs`, a batch at a time; `visit` gets `(address, flags)`.
/// Returns false when any batch could not be answered.
unsafe fn query_pages(
    h: HANDLE,
    runs: &[(usize, usize)],
    ws: &mut Vec<PSAPI_WORKING_SET_EX_INFORMATION>,
    mut visit: impl FnMut(usize, usize),
) -> bool {
    let mut all = true;
    let mut pending = runs
        .iter()
        .flat_map(|&(va, len)| (0..len / PAGE).map(move |p| va + p * PAGE));
    loop {
        ws.clear();
        for va in pending.by_ref().take(WS_BATCH_PAGES) {
            let mut entry: PSAPI_WORKING_SET_EX_INFORMATION = std::mem::zeroed();
            entry.VirtualAddress = va as *mut c_void;
            ws.push(entry);
        }
        if ws.is_empty() {
            return all;
        }
        let cb = (ws.len() * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
        if K32QueryWorkingSetEx(h, ws.as_mut_ptr() as *mut c_void, cb) == 0 {
            all = false;
            continue;
        }
        for entry in ws.iter() {
            visit(entry.VirtualAddress as usize, entry.VirtualAttributes.Flags);
        }
    }
}

/// Lists the runs of resident all-zero pages in `ranges`, merged where they touch.
unsafe fn find_empty_runs(
    h: HANDLE,
    ranges: &[(usize, usize)],
    min_pages: usize,
    report: &mut ReleaseReport,
) -> Vec<(usize, usize)> {
    let mut ws: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = Vec::with_capacity(WS_BATCH_PAGES);
    let mut buf = vec![0u8; READ_PAGES * PAGE];
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for &(base, size) in ranges {
        let total = size / PAGE;
        let mut off = 0usize;
        while off < total {
            let n = (total - off).min(WS_BATCH_PAGES);
            ws.clear();
            for k in 0..n {
                let mut entry: PSAPI_WORKING_SET_EX_INFORMATION = std::mem::zeroed();
                entry.VirtualAddress = (base + (off + k) * PAGE) as *mut c_void;
                ws.push(entry);
            }
            let cb = (n * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
            if K32QueryWorkingSetEx(h, ws.as_mut_ptr() as *mut c_void, cb) != 0 {
                let mut k = 0usize;
                while k < n {
                    if !swappable(ws[k].VirtualAttributes.Flags) {
                        k += 1;
                        continue;
                    }
                    let first = k;
                    while k < n
                        && k - first < READ_PAGES
                        && swappable(ws[k].VirtualAttributes.Flags)
                    {
                        k += 1;
                    }
                    let va = base + (off + first) * PAGE;
                    let bytes = (k - first) * PAGE;
                    report.resident_bytes += bytes;
                    if !read_exact(h, va, &mut buf[..bytes]) {
                        continue;
                    }
                    for (p, pages) in zero_runs(&buf[..bytes], 1) {
                        report.empty_bytes += pages * PAGE;
                        let run_va = va + p * PAGE;
                        match runs.last_mut() {
                            Some(last) if last.0 + last.1 == run_va => last.1 += pages * PAGE,
                            _ => runs.push((run_va, pages * PAGE)),
                        }
                    }
                }
            }
            off += n;
        }
    }
    runs.retain(|r| r.1 >= min_pages.max(1) * PAGE);
    runs
}

/// Looks at what the previous round gave back and marks the blocks the app has used again.
unsafe fn learn_from_last_round(
    h: HANDLE,
    memory: &mut ReleaseMemory,
    report: &mut ReleaseReport,
    now: Instant,
) {
    if memory.released.is_empty() {
        return;
    }
    let released = std::mem::take(&mut memory.released);
    let mut per_block: HashMap<usize, (usize, usize)> = HashMap::new();
    let mut ws: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = Vec::with_capacity(WS_BATCH_PAGES);
    query_pages(h, &released, &mut ws, |va, flags| {
        let entry = per_block.entry(va / BLOCK_BYTES).or_insert((0, 0));
        entry.0 += 1;
        if (flags & 1) != 0 {
            entry.1 += 1;
        }
    });
    for (block, (given_back, in_ram_again)) in per_block {
        report.reused_bytes += in_ram_again * PAGE;
        if in_ram_again * 100 >= given_back * REUSED_PERCENT {
            memory.mark_busy(block, now);
        }
    }
    memory.busy.retain(|_, b| b.0 + LONGEST_BUSY_PERIOD > now);
}

/// A small file that says which process is paused right now and which stretch of it is being
/// swapped. If FocusGate is killed in that moment, its watchdog reads the file and finishes the
/// job (`undo_interrupted_pause`). The file is written through a mapping, so a note costs no
/// system call and survives the death of the process that wrote it.
pub struct PauseNote {
    view: *mut u64,
    mapping: HANDLE,
    file: HANDLE,
    path: PathBuf,
}

unsafe impl Send for PauseNote {}

const NOTE_WORDS: usize = 3;
const NOTE_BYTES: u32 = 4096;

impl PauseNote {
    pub fn create(path: &Path) -> Option<Self> {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            let file = CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_ALWAYS,
                0,
                std::ptr::null_mut(),
            );
            if file == INVALID_HANDLE_VALUE {
                return None;
            }
            let mapping = CreateFileMappingW(
                file,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                NOTE_BYTES,
                std::ptr::null(),
            );
            if mapping.is_null() {
                CloseHandle(file);
                return None;
            }
            let view = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, NOTE_BYTES as usize);
            if view.Value.is_null() {
                CloseHandle(mapping);
                CloseHandle(file);
                return None;
            }
            let note = PauseNote {
                view: view.Value as *mut u64,
                mapping,
                file,
                path: path.to_path_buf(),
            };
            note.resumed();
            Some(note)
        }
    }

    fn set(&self, word: usize, value: u64) {
        unsafe { std::ptr::write_volatile(self.view.add(word), value) }
    }

    /// `pid` is about to be paused.
    pub fn paused(&self, pid: u32) {
        self.set(1, 0);
        self.set(2, 0);
        self.set(0, pid as u64);
    }

    /// The stretch `[va, va + len)` of the paused process is about to be decommitted.
    pub fn swapping(&self, va: usize, len: usize) {
        self.set(1, va as u64);
        self.set(2, len as u64);
    }

    /// The stretch is committed again.
    pub fn swapped(&self) {
        self.set(2, 0);
    }

    /// The process runs again.
    pub fn resumed(&self) {
        self.set(0, 0);
        self.set(2, 0);
    }
}

impl Drop for PauseNote {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as *mut c_void,
            });
            CloseHandle(self.mapping);
            CloseHandle(self.file);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Finishes a pause that the writer of the note at `path` did not live to finish: commits the
/// stretch that was being swapped and lets the process run. Returns the process it acted on.
pub fn undo_interrupted_pause(path: &Path) -> Option<u32> {
    let bytes = std::fs::read(path).ok()?;
    let _ = std::fs::remove_file(path);
    if bytes.len() < NOTE_WORDS * 8 {
        return None;
    }
    let word = |i: usize| u64::from_ne_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    let (pid, va, len) = (word(0) as u32, word(1) as usize, word(2) as usize);
    if pid == 0 {
        return None;
    }
    let resume = nt_resume_fn()?;
    unsafe {
        let h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_SUSPEND_RESUME, 0, pid);
        if h.is_null() {
            return None;
        }
        if len != 0 {
            VirtualAllocEx(h, va as *mut c_void, len, MEM_COMMIT, PAGE_READWRITE);
        }
        resume(h);
        CloseHandle(h);
    }
    Some(pid)
}

/// Resumes the process when dropped, so no path out of a pause can leave it stopped.
struct Paused(HANDLE);

impl Drop for Paused {
    fn drop(&mut self) {
        if let Some(resume) = nt_resume_fn() {
            unsafe {
                resume(self.0);
            }
        }
    }
}

/// Lifts the calling thread's priority for as long as it lives, so a pause of the app is not
/// stretched by other work on a busy machine.
struct Boosted(i32);

impl Boosted {
    fn new() -> Self {
        unsafe {
            let thread = GetCurrentThread();
            let before = GetThreadPriority(thread);
            SetThreadPriority(thread, THREAD_PRIORITY_HIGHEST);
            Boosted(before)
        }
    }
}

impl Drop for Boosted {
    fn drop(&mut self) {
        unsafe {
            SetThreadPriority(GetCurrentThread(), self.0);
        }
    }
}

/// Checks the slice again while the process cannot run and swaps every page that is still in
/// RAM, private, read-write and all-zero for a fresh one. Appends what it swapped to `done`.
#[allow(clippy::too_many_arguments)]
unsafe fn release_slice(
    h: HANDLE,
    slice: &[(usize, usize)],
    min_pages: usize,
    buf: &mut [u8],
    ws: &mut Vec<PSAPI_WORKING_SET_EX_INFORMATION>,
    report: &mut ReleaseReport,
    done: &mut Vec<(usize, usize)>,
    swap_us: &mut u64,
    note: Option<&PauseNote>,
) {
    // One query for the whole slice: its cost follows the slice, not the size of the heap.
    let mut still: Vec<(usize, usize)> = Vec::new();
    let complete = query_pages(h, slice, ws, |va, flags| {
        if swappable(flags) {
            match still.last_mut() {
                Some(last) if last.0 + last.1 == va => last.1 += PAGE,
                _ => still.push((va, PAGE)),
            }
        }
    });
    if !complete {
        return;
    }
    for (va, len) in still {
        let mut off = 0usize;
        while off < len {
            let n = (len - off).min(buf.len());
            if read_exact(h, va + off, &mut buf[..n]) {
                for (p, pages) in zero_runs(&buf[..n], min_pages) {
                    let run_va = va + off + p * PAGE;
                    let run_len = pages * PAGE;
                    let t = Instant::now();
                    if let Some(note) = note {
                        note.swapping(run_va, run_len);
                    }
                    if VirtualFreeEx(h, run_va as *mut c_void, run_len, MEM_DECOMMIT) == 0 {
                        continue;
                    }
                    let mut back = false;
                    for _ in 0..RECOMMIT_ATTEMPTS {
                        if !VirtualAllocEx(
                            h,
                            run_va as *mut c_void,
                            run_len,
                            MEM_COMMIT,
                            PAGE_READWRITE,
                        )
                        .is_null()
                        {
                            back = true;
                            break;
                        }
                        std::thread::yield_now();
                    }
                    *swap_us += t.elapsed().as_micros() as u64;
                    if back {
                        if let Some(note) = note {
                            note.swapped();
                        }
                        report.released_bytes += run_len;
                        done.push((run_va, run_len));
                    } else {
                        report.failed_recommits += 1;
                    }
                }
            }
            off += n;
        }
    }
}

/// Runs one release round on `pid` with nothing remembered from earlier rounds. Returns `None`
/// when the process cannot be opened or has no script-heap cage.
pub fn release_empty_pages(pid: u32, pacing: ReleasePacing) -> Option<ReleaseReport> {
    release_empty_pages_with(
        pid,
        pacing,
        &mut ReleaseMemory::default(),
        &Mutex::new(()),
        &|| true,
        None,
    )
}

/// One release round that learns from, and adds to, `memory`, holds `gate` during every pause,
/// and stops before the next pause once `keep_going` says no. With a `note`, every pause is
/// written down first so that it can be finished by someone else.
pub fn release_empty_pages_with(
    pid: u32,
    pacing: ReleasePacing,
    memory: &mut ReleaseMemory,
    gate: &Mutex<()>,
    keep_going: &dyn Fn() -> bool,
    note: Option<&PauseNote>,
) -> Option<ReleaseReport> {
    let (suspend, _) = (nt_suspend_fn()?, nt_resume_fn()?);
    unsafe {
        let h = OpenProcess(
            PROCESS_QUERY_INFORMATION
                | PROCESS_VM_READ
                | PROCESS_VM_WRITE
                | PROCESS_VM_OPERATION
                | PROCESS_SUSPEND_RESUME,
            0,
            pid,
        );
        if h.is_null() {
            return None;
        }
        let started = Instant::now();
        let (cages, ranges) = crate::cryo::gc_cage_rw_ranges(h);
        if cages == 0 {
            CloseHandle(h);
            return None;
        }
        let mut report = ReleaseReport {
            cages,
            ..ReleaseReport::default()
        };
        learn_from_last_round(h, memory, &mut report, started);
        let found = find_empty_runs(h, &ranges, pacing.min_run_pages, &mut report);
        let (runs, busy_bytes) = choose_runs(&found, pacing.max_release_bytes, &|block| {
            memory.is_busy(block, started)
        });
        report.busy_bytes = busy_bytes;
        report.scan_ms = started.elapsed().as_millis() as u64;

        if !runs.is_empty() {
            let mut buf = vec![0u8; READ_PAGES * PAGE];
            let mut ws: Vec<PSAPI_WORKING_SET_EX_INFORMATION> =
                Vec::with_capacity(WS_BATCH_PAGES);
            let mut done: Vec<(usize, usize)> = Vec::new();
            let _boosted = Boosted::new();
            for slice in plan_slices(&runs, pacing.slice_bytes, pacing.max_runs_per_slice) {
                if report.failed_recommits > 0 || !keep_going() {
                    break;
                }
                let held = gate.lock().unwrap_or_else(|e| e.into_inner());
                if !keep_going() {
                    break;
                }
                let t = Instant::now();
                if let Some(note) = note {
                    note.paused(pid);
                }
                if suspend(h) < 0 {
                    if let Some(note) = note {
                        note.resumed();
                    }
                    break;
                }
                let stopped_us = t.elapsed().as_micros() as u64;
                let mut swap_us = 0u64;
                let work_us;
                {
                    let _paused = Paused(h);
                    release_slice(
                        h,
                        &slice,
                        pacing.min_run_pages,
                        &mut buf,
                        &mut ws,
                        &mut report,
                        &mut done,
                        &mut swap_us,
                        note,
                    );
                    work_us = (t.elapsed().as_micros() as u64).saturating_sub(stopped_us);
                }
                // A stretch that could not be committed again stays in the note for the watchdog.
                if let (Some(note), 0) = (note, report.failed_recommits) {
                    note.resumed();
                }
                drop(held);
                let us = t.elapsed().as_micros() as u64;
                report.pauses += 1;
                report.total_pause_us += us;
                if us > report.worst_pause_us {
                    report.worst_pause_us = us;
                    report.worst_pause_parts_us = [
                        stopped_us,
                        work_us.saturating_sub(swap_us),
                        swap_us,
                        us.saturating_sub(stopped_us + work_us),
                    ];
                }
                std::thread::sleep(Duration::from_millis(pacing.gap_ms));
            }
            memory.released = done;
        }
        CloseHandle(h);
        Some(report)
    }
}

/// A round that gave back at least this much is repeated soon; the app is still shedding memory.
const BUSY_ROUND_BYTES: usize = 8 * 1024 * 1024;
const BUSY_PERIOD: Duration = Duration::from_secs(15);
const QUIET_PERIOD: Duration = Duration::from_secs(60);
/// A process without a script heap is looked at again this much later, in case it grew one.
const NO_HEAP_PERIOD: Duration = Duration::from_secs(300);
/// A newly listed process is left alone this long first.
const FIRST_ROUND_DELAY: Duration = Duration::from_secs(20);

/// When the next round for a process is due, given what the last one did.
pub fn next_round_delay(last: Option<&ReleaseReport>) -> Duration {
    match last {
        None => NO_HEAP_PERIOD,
        Some(r) if r.released_bytes >= BUSY_ROUND_BYTES => BUSY_PERIOD,
        Some(_) => QUIET_PERIOD,
    }
}

struct Target {
    due: Instant,
    memory: ReleaseMemory,
}

struct ReleaserShared {
    /// Processes that may be released, with their schedule and what was learned about them.
    targets: Mutex<HashMap<u32, Target>>,
    /// Held during every pause; whoever is about to stop a process takes it first.
    gate: Mutex<()>,
    stop: AtomicBool,
    released_bytes: AtomicU64,
    rounds: AtomicU64,
}

/// Runs release rounds on one background thread for the processes it is told about.
pub struct Releaser {
    shared: Arc<ReleaserShared>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Default for Releaser {
    fn default() -> Self {
        Self::new()
    }
}

impl Releaser {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(ReleaserShared {
                targets: Mutex::new(HashMap::new()),
                gate: Mutex::new(()),
                stop: AtomicBool::new(false),
                released_bytes: AtomicU64::new(0),
                rounds: AtomicU64::new(0),
            }),
            worker: None,
        }
    }

    /// Replaces the list of processes that may be released. Processes already listed keep their
    /// schedule and what was learned. The worker thread starts with the first non-empty list.
    pub fn set_targets(&mut self, pids: &[u32]) {
        {
            let mut targets = self.shared.targets.lock().unwrap_or_else(|e| e.into_inner());
            if pids.is_empty() && targets.is_empty() {
                return;
            }
            targets.retain(|pid, _| pids.contains(pid));
            let first = Instant::now() + FIRST_ROUND_DELAY;
            for pid in pids {
                targets.entry(*pid).or_insert_with(|| Target {
                    due: first,
                    memory: ReleaseMemory::default(),
                });
            }
        }
        if self.worker.is_none() && !pids.is_empty() {
            let shared = self.shared.clone();
            self.worker = std::thread::Builder::new()
                .name("empty-release".into())
                .spawn(move || releaser_loop(&shared))
                .ok();
        }
    }

    /// Takes `pid` off the list and returns once no pause of it can be in progress. Call before
    /// stopping or compressing the process.
    pub fn block(&self, pid: u32) {
        let had = self
            .shared
            .targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pid)
            .is_some();
        if had {
            drop(self.shared.gate.lock().unwrap_or_else(|e| e.into_inner()));
        }
    }

    /// Bytes given back and rounds run since start.
    pub fn totals(&self) -> (u64, u64) {
        (
            self.shared.released_bytes.load(Ordering::Relaxed),
            self.shared.rounds.load(Ordering::Relaxed),
        )
    }
}

impl Drop for Releaser {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn releaser_loop(shared: &ReleaserShared) {
    // Without a note an interrupted pause could not be undone, so nothing is released then.
    let Some(note) = PauseNote::create(&crate::control::pause_note_path(std::process::id()))
    else {
        return;
    };
    while !shared.stop.load(Ordering::Relaxed) {
        // Take the due process's memory out while its round runs, so the list stays unlocked.
        let due = {
            let mut targets = shared.targets.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let pid = targets
                .iter()
                .filter(|(_, t)| t.due <= now)
                .min_by_key(|(_, t)| t.due)
                .map(|(pid, _)| *pid);
            pid.and_then(|pid| {
                targets
                    .get_mut(&pid)
                    .map(|t| (pid, std::mem::take(&mut t.memory)))
            })
        };
        let Some((pid, mut memory)) = due else {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        };
        let listed = || {
            !shared.stop.load(Ordering::Relaxed)
                && shared
                    .targets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&pid)
        };
        let report = release_empty_pages_with(
            pid,
            ReleasePacing::default(),
            &mut memory,
            &shared.gate,
            &listed,
            Some(&note),
        );
        if let Some(r) = &report {
            shared
                .released_bytes
                .fetch_add(r.released_bytes as u64, Ordering::Relaxed);
            shared.rounds.fetch_add(1, Ordering::Relaxed);
        }
        let next = Instant::now() + next_round_delay(report.as_ref());
        if let Some(target) = shared
            .targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&pid)
        {
            target.due = next;
            target.memory = memory;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
