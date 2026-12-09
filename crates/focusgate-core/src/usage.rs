//! Live CPU and GPU use per process, for display only. Nothing here changes any process.
//!
//! CPU comes from the per-process CPU times the governor already reads each tick, turned into a
//! share of the whole machine over windows of at least a second. GPU comes from the Windows
//! performance counters Task Manager's GPU column is built on, read once a second on one
//! long-lived thread that idles whenever nobody is looking.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_FMT_LARGE, PDH_MORE_DATA,
};
use windows_sys::Win32::System::Threading::GetSystemTimes;

/// Shortest stretch a CPU share is averaged over. Governor ticks can be milliseconds apart;
/// shares over such stretches are noise.
pub const CPU_WINDOW: Duration = Duration::from_millis(1000);

/// Share of the whole machine (all cores = 100) used over `elapsed`.
pub fn cpu_percent(delta_100ns: u64, elapsed: Duration, cores: u32) -> f32 {
    let capacity = elapsed.as_secs_f64() * 1e7 * cores.max(1) as f64;
    if capacity <= 0.0 {
        return 0.0;
    }
    ((delta_100ns as f64 / capacity) * 100.0).clamp(0.0, 100.0) as f32
}

#[derive(Debug, Clone, Default)]
pub struct CpuSample {
    /// Share of the whole machine per process id.
    pub by_pid: HashMap<u32, f32>,
    /// Share of the whole machine in use by everything.
    pub system_pct: f32,
}

/// Turns the running CPU-time totals of processes into shares, one window at a time.
pub struct CpuTracker {
    cores: u32,
    prev: HashMap<u32, u64>,
    prev_at: Option<Instant>,
    prev_system: Option<(u64, u64)>,
    sample: Arc<CpuSample>,
}

impl CpuTracker {
    pub fn new() -> Self {
        Self::with_cores(std::thread::available_parallelism().map_or(1, |n| n.get() as u32))
    }

    pub fn with_cores(cores: u32) -> Self {
        Self {
            cores,
            prev: HashMap::new(),
            prev_at: None,
            prev_system: None,
            sample: Arc::default(),
        }
    }

    /// Whether a full window has passed since the last recording.
    pub fn due(&self, now: Instant) -> bool {
        self.prev_at.is_none_or(|at| now.duration_since(at) >= CPU_WINDOW)
    }

    /// Records the CPU-time totals (100 ns units) of the processes alive at `now`, and the
    /// machine's `(idle, total)` times if known. A process seen for the first time has no share
    /// yet; one whose total went backwards (the id was reused) starts over.
    pub fn record(
        &mut self,
        now: Instant,
        times: impl Iterator<Item = (u32, u64)>,
        system: Option<(u64, u64)>,
    ) {
        let elapsed = self.prev_at.map(|at| now.duration_since(at));
        let mut next = HashMap::with_capacity(self.prev.len());
        let mut by_pid = HashMap::new();
        for (pid, total) in times {
            if let (Some(elapsed), Some(&before)) = (elapsed, self.prev.get(&pid)) {
                if total >= before {
                    by_pid.insert(pid, cpu_percent(total - before, elapsed, self.cores));
                }
            }
            next.insert(pid, total);
        }
        let system_pct = match (self.prev_system, system) {
            (Some((idle0, total0)), Some((idle1, total1))) if total1 > total0 => {
                let busy = (total1 - total0).saturating_sub(idle1.saturating_sub(idle0));
                (busy as f64 / (total1 - total0) as f64 * 100.0).clamp(0.0, 100.0) as f32
            }
            _ => self.sample.system_pct,
        };
        self.prev = next;
        self.prev_at = Some(now);
        self.prev_system = system.or(self.prev_system);
        self.sample = Arc::new(CpuSample { by_pid, system_pct });
    }

    pub fn sample(&self) -> Arc<CpuSample> {
        self.sample.clone()
    }
}

impl Default for CpuTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn filetime(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

/// The machine's `(idle, total)` CPU times in 100 ns units, summed over all cores.
pub fn system_cpu_times() -> Option<(u64, u64)> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut idle, mut kernel, mut user) = (zero, zero, zero);
    // SAFETY: three valid out-pointers.
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return None;
    }
    // Kernel time includes idle time.
    Some((filetime(idle), filetime(kernel) + filetime(user)))
}

/// Seconds of free-running readings kept per process, and how many are needed before a floor is
/// trusted.
pub const FLOOR_WINDOW: usize = 10;
pub const FLOOR_MIN_SAMPLES: usize = 3;

/// What each process was steadily using while nothing limited it: the lowest of its last few
/// one-second readings taken while it ran freely. The lowest, not the average, so a burst of
/// activity just before an app was limited does not count as use it would have kept up; only
/// work it was doing the whole time (a playing video, a busy page) does.
///
/// What a limited process saves is this floor minus what it uses now.
#[derive(Debug, Default)]
pub struct FreeFloor {
    recent: HashMap<u32, VecDeque<f32>>,
}

impl FreeFloor {
    /// A reading taken while the process ran without limits.
    pub fn record_free(&mut self, pid: u32, value: f32) {
        let q = self.recent.entry(pid).or_default();
        if q.len() == FLOOR_WINDOW {
            q.pop_front();
        }
        q.push_back(value.max(0.0));
    }

    /// The steady use of a process while free, once enough readings exist.
    pub fn floor(&self, pid: u32) -> Option<f32> {
        let q = self.recent.get(&pid)?;
        (q.len() >= FLOOR_MIN_SAMPLES).then(|| q.iter().copied().fold(f32::INFINITY, f32::min))
    }

    /// What a limited process saves at its current use; nothing when the floor is unknown.
    pub fn saved(&self, pid: u32, now: f32) -> f32 {
        self.floor(pid).map_or(0.0, |floor| (floor - now).max(0.0))
    }

    /// Forgets processes that are gone.
    pub fn retain(&mut self, alive: impl Fn(u32) -> bool) {
        self.recent.retain(|pid, _| alive(*pid));
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GpuUse {
    /// Share of the busiest GPU engine this process uses (what Task Manager shows per process).
    pub pct: f32,
    /// Dedicated video memory held, in bytes.
    pub dedicated_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct GpuSample {
    /// False until the first reading, and on machines without GPU counters.
    pub available: bool,
    /// Counts readings, so a consumer can tell a new one from the one it already used.
    pub seq: u64,
    pub by_pid: HashMap<u32, GpuUse>,
    /// Load of the busiest GPU engine, all processes together.
    pub system_pct: f32,
}

/// Splits a GPU counter instance name such as
/// `pid_1234_luid_0x00000000_0x0000D3F5_phys_0_eng_3_engtype_VideoDecode` into the process id
/// and the part that names the engine (`luid_0x00000000_0x0000D3F5_phys_0_eng_3`).
pub fn parse_gpu_instance(name: &str) -> Option<(u32, &str)> {
    let rest = name.strip_prefix("pid_")?;
    let (pid, rest) = rest.split_once('_')?;
    let pid = pid.parse().ok()?;
    let engine = rest.split_once("_engtype_").map_or(rest, |(engine, _)| engine);
    Some((pid, engine))
}

/// Folds per-engine readings into one share per process (its busiest engine) and the load of
/// the busiest engine overall.
pub fn fold_gpu_engines<'a>(items: impl Iterator<Item = (&'a str, f64)>) -> (HashMap<u32, f32>, f32) {
    let mut by_pid: HashMap<u32, f32> = HashMap::new();
    let mut by_engine: HashMap<&str, f64> = HashMap::new();
    for (name, value) in items {
        let Some((pid, engine)) = parse_gpu_instance(name) else {
            continue;
        };
        if !value.is_finite() || value <= 0.0 {
            continue;
        }
        let slot = by_pid.entry(pid).or_insert(0.0);
        *slot = slot.max(value.min(100.0) as f32);
        *by_engine.entry(engine).or_insert(0.0) += value;
    }
    let system = by_engine.values().fold(0.0f64, |a, &b| a.max(b)).min(100.0) as f32;
    (by_pid, system)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads every instance of one counter. `large` selects whole numbers (bytes) over fractions.
unsafe fn read_counter_array(counter: isize, large: bool) -> Option<Vec<(String, f64)>> {
    let format = if large { PDH_FMT_LARGE } else { PDH_FMT_DOUBLE };
    let (mut bytes, mut count) = (0u32, 0u32);
    let status =
        PdhGetFormattedCounterArrayW(counter, format, &mut bytes, &mut count, std::ptr::null_mut());
    if status != PDH_MORE_DATA || bytes == 0 {
        return (status == 0).then(Vec::new);
    }
    // The buffer holds the item structs followed by the name strings they point at; u64 storage
    // keeps the structs aligned. Instances can appear between the two calls, hence the slack.
    let mut buf = vec![0u64; (bytes as usize).div_ceil(8) + 512];
    bytes = (buf.len() * 8) as u32;
    let items = buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
    if PdhGetFormattedCounterArrayW(counter, format, &mut bytes, &mut count, items) != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let item = &*items.add(i);
        if item.szName.is_null() || item.FmtValue.CStatus > 1 {
            continue;
        }
        let mut len = 0;
        while *item.szName.add(len) != 0 {
            len += 1;
        }
        let name = String::from_utf16_lossy(std::slice::from_raw_parts(item.szName, len));
        let value = if large {
            item.FmtValue.Anonymous.largeValue as f64
        } else {
            item.FmtValue.Anonymous.doubleValue
        };
        out.push((name, value));
    }
    Some(out)
}

struct GpuCounters {
    query: isize,
    engines: isize,
    memory: isize,
}

impl GpuCounters {
    fn open() -> Option<Self> {
        // SAFETY: plain calls with valid pointers; the query is closed on every failure path.
        unsafe {
            let mut query = 0isize;
            if PdhOpenQueryW(std::ptr::null(), 0, &mut query) != 0 {
                return None;
            }
            let (mut engines, mut memory) = (0isize, 0isize);
            let ok = PdhAddEnglishCounterW(
                query,
                wide(r"\GPU Engine(*)\Utilization Percentage").as_ptr(),
                0,
                &mut engines,
            ) == 0
                && PdhAddEnglishCounterW(
                    query,
                    wide(r"\GPU Process Memory(*)\Dedicated Usage").as_ptr(),
                    0,
                    &mut memory,
                ) == 0;
            if !ok {
                PdhCloseQuery(query);
                return None;
            }
            // Utilisation is a rate: the first collection only sets the starting point.
            PdhCollectQueryData(query);
            Some(Self {
                query,
                engines,
                memory,
            })
        }
    }

    fn read(&self) -> Option<GpuSample> {
        // SAFETY: the handles are live for as long as `self` is.
        unsafe {
            if PdhCollectQueryData(self.query) != 0 {
                return None;
            }
            let engines = read_counter_array(self.engines, false)?;
            let memory = read_counter_array(self.memory, true).unwrap_or_default();
            let (pct_by_pid, system_pct) =
                fold_gpu_engines(engines.iter().map(|(n, v)| (n.as_str(), *v)));
            let mut by_pid: HashMap<u32, GpuUse> = pct_by_pid
                .into_iter()
                .map(|(pid, pct)| (pid, GpuUse { pct, dedicated_bytes: 0 }))
                .collect();
            for (name, value) in &memory {
                if let Some((pid, _)) = parse_gpu_instance(name) {
                    if *value > 0.0 {
                        by_pid.entry(pid).or_default().dedicated_bytes += *value as u64;
                    }
                }
            }
            Some(GpuSample {
                available: true,
                seq: 0,
                by_pid,
                system_pct,
            })
        }
    }
}

impl Drop for GpuCounters {
    fn drop(&mut self) {
        // SAFETY: closing the query we opened; it owns both counters.
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

/// How long after the last [`GpuSampler::keep_alive`] the sampler keeps reading.
const GPU_IDLE_AFTER: Duration = Duration::from_secs(5);
/// Reading interval while the window is on screen, and while it is not (readings are then only
/// needed to know what apps use before they are limited).
const GPU_PERIOD_WATCHED_MS: u64 = 1000;
const GPU_PERIOD_UNWATCHED_MS: u64 = 3000;

/// Reads GPU use once a second on its own thread while someone keeps asking for it.
pub struct GpuSampler {
    latest: Arc<Mutex<Arc<GpuSample>>>,
    wanted_until_ms: Arc<AtomicU64>,
    period_ms: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    started: Instant,
    thread: Option<JoinHandle<()>>,
}

impl GpuSampler {
    pub fn start() -> Self {
        let latest: Arc<Mutex<Arc<GpuSample>>> = Arc::default();
        let wanted_until_ms = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let period_ms = Arc::new(AtomicU64::new(GPU_PERIOD_WATCHED_MS));
        let started = Instant::now();
        let thread = {
            let (latest, wanted, stop) = (latest.clone(), wanted_until_ms.clone(), stop.clone());
            let period = period_ms.clone();
            std::thread::Builder::new()
                .name("focusgate-usage".into())
                .spawn(move || {
                    let mut counters: Option<GpuCounters> = None;
                    let mut seq = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let now_ms = started.elapsed().as_millis() as u64;
                        if now_ms >= wanted.load(Ordering::Relaxed) {
                            // Nobody is looking: let the counters go, keep the last reading.
                            counters = None;
                            std::thread::park_timeout(Duration::from_millis(500));
                            continue;
                        }
                        match &counters {
                            None => counters = GpuCounters::open(),
                            Some(c) => {
                                if let Some(mut sample) = c.read() {
                                    seq += 1;
                                    sample.seq = seq;
                                    if let Ok(mut slot) = latest.lock() {
                                        *slot = Arc::new(sample);
                                    }
                                }
                            }
                        }
                        std::thread::park_timeout(Duration::from_millis(
                            period.load(Ordering::Relaxed),
                        ));
                    }
                })
                .ok()
        };
        Self {
            latest,
            wanted_until_ms,
            period_ms,
            stop,
            started,
            thread,
        }
    }

    /// Reads every second while the window is on screen, every few seconds otherwise.
    pub fn set_watched(&self, watched: bool) {
        let ms = if watched {
            GPU_PERIOD_WATCHED_MS
        } else {
            GPU_PERIOD_UNWATCHED_MS
        };
        self.period_ms.store(ms, Ordering::Relaxed);
    }

    /// Says the readings are being looked at; call it whenever they are shown.
    pub fn keep_alive(&self) {
        let until = (self.started.elapsed() + GPU_IDLE_AFTER).as_millis() as u64;
        let was = self.wanted_until_ms.swap(until, Ordering::Relaxed);
        if was <= self.started.elapsed().as_millis() as u64 {
            if let Some(t) = &self.thread {
                t.thread().unpark();
            }
        }
    }

    pub fn latest(&self) -> Arc<GpuSample> {
        self.latest
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }
}

impl Drop for GpuSampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}
