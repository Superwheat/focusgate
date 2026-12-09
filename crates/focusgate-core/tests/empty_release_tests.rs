//! Empty-page release, checked on a throwaway child process that owns a script-heap-shaped
//! reservation and writes into it the whole time.

use focusgate_core::empty_release::{
    busy_period, choose_runs, next_round_delay, plan_slices, release_empty_pages,
    release_empty_pages_with, zero_runs, ReleaseMemory, ReleasePacing, ReleaseReport, BLOCK_BYTES,
};
use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE,
};

const ROLE_ENV: &str = "FOCUSGATE_EMPTY_RELEASE_TEST_ROLE";
const PAGE: usize = 4096;
const MIB: usize = 1024 * 1024;
const ONE_GIB: usize = 1024 * MIB;
const FOUR_GIB: usize = 4 * ONE_GIB;
const DATA_OFF: usize = 0;
const DATA_LEN: usize = 8 * MIB;
const EMPTY_OFF: usize = 16 * MIB;
const EMPTY_LEN: usize = 32 * MIB;
const HOT_OFF: usize = 64 * MIB;
const HOT_LEN: usize = 8 * MIB;

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// The child: a 1 GiB reservation laid out like a script heap, with a block of real data, a
/// block of touched-but-empty pages, and a block one thread keeps writing into.
fn run_target() {
    unsafe {
        let mut cage: *mut u8 = std::ptr::null_mut();
        for slot in 0..64usize {
            let want = 0x0000_0300_0000_0000usize + slot * FOUR_GIB;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if !p.is_null() {
                cage = p as *mut u8;
                break;
            }
        }
        assert!(!cage.is_null(), "no room for the test reservation");
        for (off, len) in [(DATA_OFF, DATA_LEN), (EMPTY_OFF, EMPTY_LEN), (HOT_OFF, HOT_LEN)] {
            let p = VirtualAlloc(cage.add(off) as *const c_void, len, MEM_COMMIT, PAGE_READWRITE);
            assert!(!p.is_null());
        }
        let data = std::slice::from_raw_parts_mut(cage.add(DATA_OFF), DATA_LEN);
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for chunk in data.chunks_exact_mut(8) {
            chunk.copy_from_slice(&(next(&mut seed) | 1).to_ne_bytes());
        }
        let data_sum: u64 = data
            .chunks_exact(8)
            .fold(0u64, |a, c| a.rotate_left(5) ^ u64::from_ne_bytes(c.try_into().unwrap()));
        // Touch every empty page so it is in RAM, then leave it all-zero.
        for p in 0..EMPTY_LEN / PAGE {
            let at = cage.add(EMPTY_OFF + p * PAGE);
            std::ptr::write_volatile(at, 1);
            std::ptr::write_volatile(at, 0);
        }

        let hot_pages = HOT_LEN / PAGE;
        let shadow: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(vec![0u64; hot_pages]));
        let hot_addr = cage.add(HOT_OFF) as usize;
        let writer_shadow = shadow.clone();
        // The lock is not fair, so the checker asks the writer to stand back first.
        let checking = Arc::new(AtomicBool::new(false));
        let writer_checking = checking.clone();
        std::thread::spawn(move || {
            let mut seed = 0xD1B5_4A32_D192_ED03u64;
            loop {
                if writer_checking.load(Ordering::Acquire) {
                    std::thread::yield_now();
                    continue;
                }
                let mut sh = writer_shadow.lock().unwrap();
                for _ in 0..256 {
                    let r = next(&mut seed);
                    let page = (r as usize >> 8) % hot_pages;
                    // A third of the writes put the page back to all-zero.
                    let value = if r % 3 == 0 { 0 } else { r | 1 };
                    std::ptr::write_volatile((hot_addr + page * PAGE) as *mut u64, value);
                    sh[page] = value;
                }
            }
        });

        println!("ready {}", cage as usize);
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let command = line.unwrap_or_default();
            match command.trim() {
                // "check" leaves the empty block alone: reading it would bring it back into RAM.
                "check" | "check-all" => {
                    checking.store(true, Ordering::Release);
                    let sh = shadow.lock().unwrap();
                    let now: u64 = data.chunks_exact(8).fold(0u64, |a, c| {
                        a.rotate_left(5) ^ u64::from_ne_bytes(c.try_into().unwrap())
                    });
                    let empty = std::slice::from_raw_parts(cage.add(EMPTY_OFF), EMPTY_LEN);
                    let lost = (0..hot_pages)
                        .filter(|p| {
                            std::ptr::read_volatile((hot_addr + p * PAGE) as *const u64) != sh[*p]
                        })
                        .count();
                    if now != data_sum {
                        println!("bad: data block changed");
                    } else if command.trim() == "check-all" && empty.iter().any(|b| *b != 0) {
                        println!("bad: empty block is not zero");
                    } else if lost != 0 {
                        println!("bad: {lost} writes lost");
                    } else {
                        println!("ok");
                    }
                    drop(sh);
                    checking.store(false, Ordering::Release);
                }
                _ => break,
            }
        }
    }
}

#[test]
fn child_role_entry() {
    if std::env::var(ROLE_ENV).as_deref() == Ok("target") {
        run_target();
        std::process::exit(0);
    }
}

struct Target {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    cage: usize,
}

impl Target {
    fn spawn() -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["child_role_entry", "--exact", "--nocapture", "--test-threads=1"])
            .env(ROLE_ENV, "target")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert!(stdout.read_line(&mut line).unwrap() > 0, "child ended before it was ready");
            // The test harness prints its own "test child_role_entry ... " before it.
            if let Some(at) = line.find("ready ") {
                let cage = line[at + 6..].trim().parse().unwrap();
                return Target { child, stdin, stdout, cage };
            }
        }
    }

    fn check(&mut self) -> String {
        self.ask("check")
    }

    fn ask(&mut self, command: &str) -> String {
        writeln!(self.stdin, "{command}").unwrap();
        loop {
            let mut line = String::new();
            assert!(self.stdout.read_line(&mut line).unwrap() > 0, "child died");
            let line = line.trim().to_string();
            if line == "ok" || line.starts_with("bad") {
                return line;
            }
        }
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn empty_pages_are_given_back_while_the_process_keeps_writing_and_nothing_is_lost() {
    let mut target = Target::spawn();
    let pid = target.child.id();
    let pacing = ReleasePacing {
        gap_ms: 1,
        ..ReleasePacing::default()
    };

    let first = release_empty_pages(pid, pacing).expect("the reservation is recognised");
    assert_eq!(first.cages, 1);
    assert_eq!(first.failed_recommits, 0);
    assert!(
        first.released_bytes >= EMPTY_LEN - MIB,
        "the touched-but-empty block is given back: {first:?}"
    );
    assert!(first.pauses >= EMPTY_LEN / pacing.slice_bytes, "released in small slices");
    assert!(first.pauses <= 4 * EMPTY_LEN / pacing.slice_bytes + HOT_LEN / (96 * PAGE) + 8);
    assert_eq!(target.check(), "ok");

    let mut released_later = 0usize;
    for _ in 0..40 {
        let r = release_empty_pages(pid, pacing).expect("still recognised");
        assert_eq!(r.failed_recommits, 0);
        released_later += r.released_bytes;
        assert_eq!(target.check(), "ok");
    }
    // The block given back in the first round was not touched again, so it is no longer in RAM
    // and later rounds neither read it nor count it.
    let last = release_empty_pages(pid, pacing).unwrap();
    assert!(
        last.resident_bytes + EMPTY_LEN - MIB <= first.resident_bytes,
        "first {first:?} last {last:?}"
    );
    // Pages the writer set back to zero keep being found while it runs.
    assert!(released_later > 0);
    std::thread::sleep(Duration::from_millis(200));
    // What was given back still reads as zeros, and reading it puts it back in RAM.
    assert_eq!(target.ask("check-all"), "ok");
    let after_reading = release_empty_pages(pid, pacing).unwrap();
    assert!(after_reading.released_bytes >= EMPTY_LEN - MIB);
    assert_eq!(target.ask("check-all"), "ok");
}

#[test]
fn measuring_only_changes_nothing() {
    let mut target = Target::spawn();
    let pid = target.child.id();
    let survey = ReleasePacing {
        max_release_bytes: 0,
        ..ReleasePacing::default()
    };
    let a = release_empty_pages(pid, survey).unwrap();
    assert!(a.empty_bytes >= EMPTY_LEN);
    assert_eq!((a.released_bytes, a.pauses), (0, 0));
    let b = release_empty_pages(pid, survey).unwrap();
    assert!(b.empty_bytes >= EMPTY_LEN, "still in RAM after a measuring pass");
    assert_eq!(target.ask("check-all"), "ok");
}

#[test]
fn a_process_without_a_script_heap_is_left_alone() {
    // A plain child with no such reservation: nothing to find, so it is never paused.
    let mut child = Command::new("cmd.exe")
        .args(["/c", "pause"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    assert!(release_empty_pages(child.id(), ReleasePacing::default()).is_none());
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn zero_runs_finds_only_whole_empty_pages_of_the_asked_length() {
    let mut buf = vec![0u8; 10 * PAGE];
    buf[2 * PAGE + 7] = 1; // page 2 has one byte set
    buf[7 * PAGE] = 9; // page 7 too
    assert_eq!(zero_runs(&buf, 1), vec![(0, 2), (3, 4), (8, 2)]);
    assert_eq!(zero_runs(&buf, 3), vec![(3, 4)]);
    assert_eq!(zero_runs(&buf, 5), vec![]);
    assert_eq!(zero_runs(&vec![0u8; 3 * PAGE], 1), vec![(0, 3)]);
    assert_eq!(zero_runs(&vec![1u8; 3 * PAGE], 1), vec![]);
}

#[test]
fn slices_never_exceed_the_pause_budget_and_cover_every_byte_once() {
    let runs = vec![(0x10_0000, 5 * MIB), (0x900_0000, 64 * 1024), (0xA00_0000, 3 * MIB)];
    let slices = plan_slices(&runs, 2 * MIB, 96);
    let mut covered: Vec<(usize, usize)> = Vec::new();
    for slice in &slices {
        assert!(slice.iter().map(|r| r.1).sum::<usize>() <= 2 * MIB);
        covered.extend(slice.iter().copied());
    }
    let total: usize = covered.iter().map(|r| r.1).sum();
    assert_eq!(total, 5 * MIB + 64 * 1024 + 3 * MIB);
    for pair in covered.windows(2) {
        assert!(pair[0].0 + pair[0].1 <= pair[1].0, "pieces stay in order and never overlap");
    }
    assert!(plan_slices(&[], 2 * MIB, 96).is_empty());

    // Many tiny stretches: a pause never handles more than the allowed number of them.
    let tiny: Vec<(usize, usize)> = (0..1000).map(|i| (0x10_0000 + i * 3 * PAGE, PAGE)).collect();
    let slices = plan_slices(&tiny, 2 * MIB, 96);
    assert!(slices.iter().all(|s| s.len() <= 96));
    assert_eq!(slices.iter().map(|s| s.len()).sum::<usize>(), 1000);
}

#[test]
fn a_round_takes_the_longest_stretches_first_and_skips_busy_regions() {
    let b = BLOCK_BYTES;
    // A long stretch crossing two blocks, a short one, and one inside a busy block.
    let runs = vec![(b - 8 * PAGE, 24 * PAGE), (3 * b, 4 * PAGE), (5 * b + PAGE, 100 * PAGE)];
    let nothing_busy = |_: usize| false;
    let (all, skipped) = choose_runs(&runs, usize::MAX, &nothing_busy);
    assert_eq!(skipped, 0);
    assert_eq!(all, runs, "everything, in address order");

    let block_five_busy = |block: usize| block == 5;
    let (chosen, skipped) = choose_runs(&runs, usize::MAX, &block_five_busy);
    assert_eq!(skipped, 100 * PAGE);
    assert_eq!(chosen, vec![(b - 8 * PAGE, 24 * PAGE), (3 * b, 4 * PAGE)]);

    // Only half of a stretch is busy: the other half is still given back.
    let second_block_busy = |block: usize| block == 1;
    let (chosen, skipped) = choose_runs(&runs[..1], usize::MAX, &second_block_busy);
    assert_eq!((chosen, skipped), (vec![(b - 8 * PAGE, 8 * PAGE)], 16 * PAGE));

    // A budget smaller than everything: the longest stretch is served first, then cut.
    let (chosen, _) = choose_runs(&runs, 110 * PAGE, &nothing_busy);
    assert_eq!(chosen, vec![(b - 8 * PAGE, 10 * PAGE), (5 * b + PAGE, 100 * PAGE)]);
    assert!(choose_runs(&runs, 0, &nothing_busy).0.is_empty());
}

#[test]
fn a_region_that_keeps_coming_back_is_left_alone_longer_each_time() {
    assert!(busy_period(1) < busy_period(2));
    assert!(busy_period(2) < busy_period(3));
    assert_eq!(busy_period(30), busy_period(31), "the wait stops growing at its limit");

    let mut memory = ReleaseMemory::default();
    let now = std::time::Instant::now();
    assert!(!memory.is_busy(7, now));
    let first = memory.mark_busy(7, now);
    assert!(memory.is_busy(7, now) && !memory.is_busy(8, now));
    assert!(!memory.is_busy(7, now + first), "free again once the wait is over");
    let second = memory.mark_busy(7, now + first);
    assert!(second > first);
    assert_eq!(memory.busy_blocks(now + first), 1);
}

#[test]
fn memory_the_process_keeps_reusing_stops_being_given_back() {
    let mut target = Target::spawn();
    let pid = target.child.id();
    let pacing = ReleasePacing {
        gap_ms: 1,
        ..ReleasePacing::default()
    };
    let mut memory = ReleaseMemory::default();
    let gate = Mutex::new(());
    let mut round = || release_empty_pages_with(pid, pacing, &mut memory, &gate, &|| true, None).unwrap();

    // Round one gives back the cold block and whatever the writer's block has empty right now.
    let first = round();
    assert!(first.released_bytes >= EMPTY_LEN - MIB);
    assert_eq!((first.busy_bytes, first.reused_bytes), (0, 0));
    std::thread::sleep(Duration::from_millis(300));

    // Round two sees the writer's pages back in RAM and marks that block busy; the cold block
    // stayed out of RAM and is not marked.
    let second = round();
    assert!(second.reused_bytes > 0, "{second:?}");
    assert!(second.reused_bytes <= HOT_LEN);
    assert!(second.busy_bytes > 0, "{second:?}");
    assert_eq!(second.released_bytes, 0, "nothing but the writer's block has empty pages left");
    std::thread::sleep(Duration::from_millis(300));

    let third = round();
    assert_eq!((third.released_bytes, third.reused_bytes), (0, 0), "{third:?}");
    assert!(third.busy_bytes > 0);
    assert!(third.resident_bytes + EMPTY_LEN - MIB <= first.resident_bytes);
    assert_eq!(target.ask("check-all"), "ok");
}

#[test]
fn a_round_that_gave_a_lot_back_is_repeated_sooner() {
    let big = ReleaseReport {
        released_bytes: 64 * MIB,
        ..ReleaseReport::default()
    };
    let small = ReleaseReport {
        released_bytes: MIB,
        ..ReleaseReport::default()
    };
    assert!(next_round_delay(Some(&big)) < next_round_delay(Some(&small)));
    assert!(next_round_delay(Some(&small)) < next_round_delay(None));
}

type NtSuspendResumeFn = unsafe extern "system" fn(windows_sys::Win32::Foundation::HANDLE) -> i32;

/// The state FocusGate would leave behind if it were killed in the middle of a pause: the
/// process stopped, one stretch decommitted, and a note saying so.
#[test]
fn a_pause_cut_short_is_finished_from_its_note() {
    use focusgate_core::empty_release::{undo_interrupted_pause, PauseNote};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{VirtualFreeEx, MEM_DECOMMIT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SUSPEND_RESUME, PROCESS_VM_OPERATION,
    };

    let mut target = Target::spawn();
    let pid = target.child.id();
    let dir = std::env::temp_dir().join(format!("focusgate-pause-note-test-{}", std::process::id()));
    let path = dir.join("pause-1.bin");
    let stretch = (target.cage + EMPTY_OFF + 4 * MIB, 2 * MIB);

    let note = PauseNote::create(&path).expect("note file");
    assert_eq!(undo_interrupted_pause(&dir.join("missing.bin")), None);
    unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let suspend: NtSuspendResumeFn = std::mem::transmute(
            GetProcAddress(GetModuleHandleW(ntdll.as_ptr()), b"NtSuspendProcess\0".as_ptr()).unwrap(),
        );
        let h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_VM_OPERATION, 0, pid);
        assert!(!h.is_null());
        note.paused(pid);
        assert_eq!(suspend(h), 0);
        note.swapping(stretch.0, stretch.1);
        assert_ne!(VirtualFreeEx(h, stretch.0 as *mut c_void, stretch.1, MEM_DECOMMIT), 0);
        CloseHandle(h);
    }
    // FocusGate "dies" here: the note is never cleared. Leak it so its file stays, as it would.
    std::mem::forget(note);

    assert_eq!(undo_interrupted_pause(&path), Some(pid));
    // The process runs again and can read the stretch that had been taken away.
    assert_eq!(target.ask("check-all"), "ok");
    assert!(!path.exists(), "the note is used once");
    assert_eq!(undo_interrupted_pause(&path), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_note_of_a_finished_pause_asks_for_nothing() {
    use focusgate_core::empty_release::{undo_interrupted_pause, PauseNote};
    let dir = std::env::temp_dir().join(format!("focusgate-pause-note-test2-{}", std::process::id()));
    let path = dir.join("pause-2.bin");
    let note = PauseNote::create(&path).unwrap();
    note.paused(4);
    note.swapping(0x1000, 0x2000);
    note.swapped();
    note.resumed();
    std::mem::forget(note);
    assert_eq!(undo_interrupted_pause(&path), None);
    let _ = std::fs::remove_dir_all(&dir);
}
