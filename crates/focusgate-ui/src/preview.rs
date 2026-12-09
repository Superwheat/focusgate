//! Made-up data for drawing the window without governing anything: `--preview` renders one
//! frame of it to a file and exits. Used to check layout changes; it never looks at or touches
//! a real app.

use crate::worker::{background_totals, HistoryPoint, UiSnapshot, UsageView};
use focusgate_core::control::HookTelemetry;
use focusgate_core::engine::{ManagedProcessStatus, TickSummary};
use focusgate_core::usage::{CpuSample, GpuSample, GpuUse};
use focusgate_shared::{
    AppRule, ContainmentState, EnforceMode, GfxGateMode, PolicyConfig, ProcessRole,
};
use std::sync::Arc;

const MB: u64 = 1024 * 1024;

struct Fake {
    exe: &'static str,
    role: ProcessRole,
    state: ContainmentState,
    now_mb: u64,
    before_mb: u64,
    cpu: f32,
    gpu: f32,
    vram_mb: u64,
    cpu_saved: f32,
    gpu_saved: f32,
    audio: bool,
    work: bool,
}

fn fake(
    exe: &'static str,
    role: ProcessRole,
    state: ContainmentState,
    now_mb: u64,
    before_mb: u64,
) -> Fake {
    Fake {
        exe,
        role,
        state,
        now_mb,
        before_mb,
        cpu: 0.0,
        gpu: 0.0,
        vram_mb: 0,
        cpu_saved: 0.0,
        gpu_saved: 0.0,
        audio: false,
        work: false,
    }
}

pub fn snapshot() -> UiSnapshot {
    use ContainmentState::{Active, AudioOnly, Frozen, Throttled};
    use ProcessRole::{BrowserMain, GpuProcess, NativeApp, RendererActive, RendererBackground};
    let fakes = vec![
        Fake { cpu: 1.2, ..fake("chrome.exe", BrowserMain, Active, 310, 310) },
        Fake { cpu: 3.4, gpu: 2.1, ..fake("chrome.exe", RendererActive, Active, 620, 620) },
        Fake { cpu: 0.4, gpu: 6.0, vram_mb: 410, ..fake("chrome.exe", GpuProcess, Active, 280, 280) },
        Fake { cpu_saved: 1.8, gpu_saved: 2.5, ..fake("chrome.exe", RendererBackground, Frozen, 38, 540) },
        fake("chrome.exe", RendererBackground, Frozen, 22, 410),
        Fake { cpu: 0.1, ..fake("chrome.exe", RendererBackground, Throttled, 190, 260) },
        fake("discord.exe", BrowserMain, Frozen, 48, 190),
        Fake { cpu_saved: 2.4, gpu_saved: 3.0, ..fake("discord.exe", RendererBackground, Frozen, 61, 420) },
        Fake { vram_mb: 96, ..fake("discord.exe", GpuProcess, Frozen, 30, 140) },
        Fake { cpu: 0.3, audio: true, ..fake("spotify.exe", BrowserMain, AudioOnly, 330, 345) },
        fake("spotify.exe", RendererBackground, Frozen, 52, 280),
        Fake { cpu: 0.2, ..fake("code.exe", BrowserMain, Throttled, 240, 260) },
        Fake { cpu: 0.1, ..fake("code.exe", RendererBackground, Throttled, 510, 780) },
        Fake { cpu: 41.0, gpu: 18.0, vram_mb: 5200, work: true, ..fake("blender.exe", NativeApp, Active, 4100, 4100) },
        Fake { cpu_saved: 0.7, ..fake("steamwebhelper.exe", BrowserMain, Frozen, 44, 310) },
        fake("sharex.exe", NativeApp, Throttled, 265, 275),
    ];

    let mut processes = Vec::new();
    let mut cpu = CpuSample { system_pct: 52.0, ..CpuSample::default() };
    let mut gpu = GpuSample { available: true, system_pct: 24.0, ..GpuSample::default() };
    let mut roots: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let mut cpu_saved = std::collections::HashMap::new();
    let mut gpu_saved = std::collections::HashMap::new();
    for (i, f) in fakes.iter().enumerate() {
        let pid = 4000 + i as u32 * 4;
        let root = *roots.entry(f.exe).or_insert(pid);
        cpu.by_pid.insert(pid, f.cpu);
        if f.cpu_saved > 0.0 {
            cpu_saved.insert(pid, f.cpu_saved);
        }
        if f.gpu_saved > 0.0 {
            gpu_saved.insert(pid, f.gpu_saved);
        }
        gpu.by_pid.insert(
            pid,
            GpuUse {
                pct: f.gpu,
                dedicated_bytes: f.vram_mb * MB,
            },
        );
        processes.push(ManagedProcessStatus {
            pid,
            app_root_pid: root,
            exe_name: f.exe.to_string(),
            role: f.role,
            state: f.state,
            desired_state: f.state,
            gfx_mode: GfxGateMode::Passthrough,
            working_set_bytes: f.now_mb * MB,
            baseline_ws_bytes: f.before_mb * MB,
            commit_bytes: f.before_mb * MB,
            audio_peak: if f.audio { 0.4 } else { 0.0 },
            audio_active: f.audio,
            is_work_active: f.work,
            is_clipboard_owner: false,
            parked_threads: 0,
            hook: None::<HookTelemetry>,
            live_cryo_attached: false,
            live_cryo_compressed_bytes: 0,
            live_cryo_store_bytes: 0,
        });
    }

    let mut summary = TickSummary {
        total_managed: processes.len(),
        ..TickSummary::default()
    };
    for p in &processes {
        summary.total_baseline_bytes += p.baseline_ws_bytes;
        summary.total_current_bytes += p.working_set_bytes;
        summary.total_commit_bytes += p.commit_bytes;
        summary.total_saved_bytes += p.saved_bytes();
        match p.state {
            ContainmentState::Active => summary.active_count += 1,
            ContainmentState::AudioOnly => summary.audio_only_count += 1,
            ContainmentState::Throttled => summary.throttled_count += 1,
            ContainmentState::Trimmed => summary.trimmed_count += 1,
            ContainmentState::Frozen => summary.frozen_count += 1,
        }
    }
    summary.processes = processes;

    let usage = UsageView {
        cpu: Arc::new(cpu),
        gpu: Arc::new(gpu),
        cpu_saved: Arc::new(cpu_saved),
        gpu_saved: Arc::new(gpu_saved),
    };
    let foreground_pid = Some(4000);
    let background = background_totals(&summary.processes, foreground_pid, &usage);
    let history = (0..120)
        .map(|i| {
            let t = i as f32 / 119.0;
            let wave = (t * 9.0).sin() * 0.5 + 0.5;
            HistoryPoint {
                ram_mb: background.ram_bytes as f32 / MB as f32 * (1.5 - 0.5 * t) + wave * 120.0,
                cpu_pct: (background.cpu_pct * (0.7 + 0.5 * wave)).min(100.0),
                gpu_pct: (background.gpu_pct * (0.6 + 0.6 * (1.0 - wave))).min(100.0),
            }
        })
        .collect();

    let mut config = PolicyConfig::default();
    config.app_rules.push(AppRule {
        exe: "obs64.exe".into(),
        exempt: true,
        allow_freeze: false,
        allow_gfx_hook: false,
        freeze_delay_ms: None,
        heartbeat_pulse_ms: None,
    });
    config.app_rules.push(AppRule {
        exe: "discord.exe".into(),
        exempt: false,
        allow_freeze: true,
        allow_gfx_hook: true,
        freeze_delay_ms: None,
        heartbeat_pulse_ms: Some(focusgate_shared::KEEP_ALIVE_WAKE_INTERVAL_MS),
    });

    UiSnapshot {
        mode: EnforceMode::Full,
        config,
        summary,
        foreground_pid,
        hovered_pid: None,
        gfx_dll_available: true,
        history,
        usage,
        background,
        api_bound_port: Some(47621),
        status_banner: None,
    }
}
