//! CPU and GPU readings for display: the arithmetic, and that the reader starts and stops.

use focusgate_core::usage::{
    cpu_percent, fold_gpu_engines, parse_gpu_instance, system_cpu_times, CpuTracker, FreeFloor,
    GpuSampler, CPU_WINDOW, FLOOR_MIN_SAMPLES, FLOOR_WINDOW,
};
use std::time::{Duration, Instant};

#[test]
fn cpu_share_is_of_the_whole_machine() {
    // One core fully busy for a second on an 8-core machine is an eighth of it.
    assert_eq!(cpu_percent(10_000_000, Duration::from_secs(1), 8), 12.5);
    // All eight cores busy.
    assert_eq!(cpu_percent(80_000_000, Duration::from_secs(1), 8), 100.0);
    // Timer jitter can report slightly more time than passed; never over the whole machine.
    assert_eq!(cpu_percent(90_000_000, Duration::from_secs(1), 8), 100.0);
    assert_eq!(cpu_percent(0, Duration::from_secs(1), 8), 0.0);
    assert_eq!(cpu_percent(5_000_000, Duration::ZERO, 8), 0.0);
}

#[test]
fn a_process_gets_a_share_only_once_it_has_been_seen_twice() {
    let mut t = CpuTracker::with_cores(4);
    let t0 = Instant::now();
    assert!(t.due(t0));
    t.record(t0, [(10, 1_000_000), (11, 0)].into_iter(), Some((0, 0)));
    assert!(t.sample().by_pid.is_empty());
    assert!(!t.due(t0 + CPU_WINDOW / 2));
    assert!(t.due(t0 + CPU_WINDOW));

    // Two seconds later: pid 10 used two core-seconds of the eight available, pid 11 none,
    // pid 12 is new. The machine was idle for six of its eight core-seconds.
    let t1 = t0 + Duration::from_secs(2);
    t.record(
        t1,
        [(10, 21_000_000), (11, 0), (12, 5_000_000)].into_iter(),
        Some((60_000_000, 80_000_000)),
    );
    let s = t.sample();
    assert_eq!(s.by_pid[&10], 25.0);
    assert_eq!(s.by_pid[&11], 0.0);
    assert!(!s.by_pid.contains_key(&12));
    assert_eq!(s.system_pct, 25.0);

    // A process that went away is forgotten; an id that came back with a smaller total (reused
    // by a new process) starts over instead of showing a huge share.
    let t2 = t1 + Duration::from_secs(1);
    t.record(t2, [(12, 1_000_000)].into_iter(), None);
    let s = t.sample();
    assert!(s.by_pid.is_empty());
    assert_eq!(s.system_pct, 25.0, "kept when the machine's times are unknown");
}

#[test]
fn gpu_counter_names_split_into_process_and_engine() {
    assert_eq!(
        parse_gpu_instance("pid_1234_luid_0x00000000_0x0000D3F5_phys_0_eng_3_engtype_VideoDecode"),
        Some((1234, "luid_0x00000000_0x0000D3F5_phys_0_eng_3"))
    );
    // Memory counters name no engine.
    assert_eq!(
        parse_gpu_instance("pid_88_luid_0x00000000_0x0000D3F5_phys_0"),
        Some((88, "luid_0x00000000_0x0000D3F5_phys_0"))
    );
    assert_eq!(parse_gpu_instance("_Total"), None);
    assert_eq!(parse_gpu_instance("pid_x_luid_0"), None);
    assert_eq!(parse_gpu_instance("pid_12"), None);
}

#[test]
fn a_process_counts_by_its_busiest_engine_and_the_machine_by_its_busiest_engine() {
    let items = [
        ("pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 30.0),
        ("pid_1_luid_0x0_0x1_phys_0_eng_5_engtype_VideoDecode", 12.0),
        ("pid_2_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 45.0),
        ("pid_2_luid_0x0_0x1_phys_0_eng_5_engtype_VideoDecode", 0.0),
        ("pid_3_luid_0x0_0x1_phys_0_eng_5_engtype_VideoDecode", 7.5),
        ("pid_4_luid_0x0_0x1_phys_0_eng_0_engtype_3D", f64::NAN),
        ("not a counter name", 99.0),
    ];
    let (by_pid, system) = fold_gpu_engines(items.iter().map(|(n, v)| (*n, *v)));
    assert_eq!(by_pid[&1], 30.0);
    assert_eq!(by_pid[&2], 45.0);
    assert_eq!(by_pid[&3], 7.5);
    assert!(!by_pid.contains_key(&4));
    // The 3D engine carries 30 + 45; video decode carries 12 + 7.5.
    assert_eq!(system, 75.0);

    let heavy = [
        ("pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 80.0),
        ("pid_2_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 70.0),
    ];
    assert_eq!(fold_gpu_engines(heavy.iter().map(|(n, v)| (*n, *v))).1, 100.0);
}

#[test]
fn the_machine_reports_its_cpu_times() {
    let (idle, total) = system_cpu_times().unwrap();
    assert!(total > 0 && idle <= total);
}

#[test]
fn the_gpu_reader_only_works_while_asked_and_stops_cleanly() {
    let sampler = GpuSampler::start();
    // Never asked: no reading, and dropping it returns at once.
    assert!(!sampler.latest().available);
    drop(sampler);

    let sampler = GpuSampler::start();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(4) && !sampler.latest().available {
        sampler.keep_alive();
        std::thread::sleep(Duration::from_millis(100));
    }
    // A machine without GPU counters never becomes available; one with them reports sane values.
    let s = sampler.latest();
    if s.available {
        assert!((0.0..=100.0).contains(&s.system_pct));
        assert!(s.by_pid.values().all(|u| (0.0..=100.0).contains(&u.pct)));
    }
    let stop = Instant::now();
    drop(sampler);
    assert!(stop.elapsed() < Duration::from_secs(3));
}

#[test]
fn what_an_app_saves_is_measured_against_its_steady_use_not_its_last_burst() {
    let mut f = FreeFloor::default();
    // Too few readings: nothing is claimed.
    for v in [8.0, 7.5] {
        f.record_free(1, v);
    }
    assert!(FLOOR_MIN_SAMPLES > 2);
    assert_eq!(f.floor(1), None);
    assert_eq!(f.saved(1, 0.0), 0.0);

    // A playing video: steadily around 8% the whole time. Paused, it saves that.
    f.record_free(1, 8.2);
    assert_eq!(f.floor(1), Some(7.5));
    assert_eq!(f.saved(1, 0.0), 7.5);
    assert_eq!(f.saved(1, 2.5), 5.0);
    // Using more than before is not a negative saving.
    assert_eq!(f.saved(1, 20.0), 0.0);

    // A page the user was scrolling: 30% bursts, but idle in between. Pausing it saves the
    // idle floor, not the bursts.
    for v in [30.0, 0.4, 28.0, 0.2, 31.0] {
        f.record_free(2, v);
    }
    assert_eq!(f.floor(2), Some(0.2));
    assert_eq!(f.saved(2, 0.0), 0.2);

    // Only the last readings count: once the quiet ones age out, the floor follows.
    for _ in 0..FLOOR_WINDOW {
        f.record_free(2, 12.0);
    }
    assert_eq!(f.floor(2), Some(12.0));

    // A process nobody read while it was free saves nothing we can state.
    assert_eq!(f.saved(3, 0.0), 0.0);

    f.retain(|pid| pid == 2);
    assert_eq!(f.floor(1), None);
    assert_eq!(f.floor(2), Some(12.0));
}
