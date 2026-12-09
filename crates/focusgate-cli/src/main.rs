use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use focusgate_core::api::{send_api_request, ApiCommand, ApiServer, ApiSnapshot};
use focusgate_core::audio::AudioMonitor;
use focusgate_core::control::{
    recover_from_ledger, run_crash_watchdog, spawn_crash_watchdog, ProcessActuator, WindowsActuator,
};
use focusgate_core::engine::{ContainmentEngine, TickSummary};
use focusgate_core::process::ProcessInspector;
use focusgate_core::window::WindowTracker;
use focusgate_core::{
    collect_self_protected_pids, load_persistent_config, now_unix_ms, save_persistent_config,
};
use focusgate_shared::{AppRule, EnforceMode, GfxGateMode, PolicyConfig};
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "focusgate",
    version,
    about = "Universal Windows resource governor & graphics nullifier for unfocused apps"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    /// Read-only dry run: shows what FocusGate would throttle, trim, freeze, or nullify.
    Observe,
    /// Applies EcoQoS, priority drops, working-set RAM trimming, and optional GPU gating (no suspend).
    Throttle,
    /// Full enforcement: EcoQoS + RAM trim + safe NtSuspendProcess + optional GPU hook.
    Full,
}

impl From<ModeArg> for EnforceMode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Observe => EnforceMode::Observe,
            ModeArg::Throttle => EnforceMode::Throttle,
            ModeArg::Full => EnforceMode::Full,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Start the live FocusGate governor daemon and dashboard.
    Run {
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        /// Enable in-process DXGI graphics & VRAM nullifier DLL for allowlisted GPU/UI processes.
        #[arg(long)]
        gfx_hook: bool,
        /// Keep visible, non-occluded windows on other monitors active even when unfocused.
        #[arg(long)]
        respect_visible: bool,
        /// Path to a custom focusgate.toml configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Run a single evaluation tick and exit (useful for testing/scripting).
        #[arg(long)]
        once: bool,
        /// Disable ANSI full-screen clear and print compact summaries instead.
        #[arg(long)]
        no_tui: bool,
    },
    /// Query or control a running FocusGate instance over its local HTTP+JSON API.
    Api {
        /// Local API port (defaults to config's api_port, 47621).
        #[arg(long)]
        port: Option<u16>,
        #[command(subcommand)]
        action: ApiAction,
    },
    /// Show a one-shot snapshot of desktop apps, browser/Discord trees, audio sessions, and RAM.
    Status {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Maximum number of process rows to display.
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Immediately resume and restore any processes listed in the crash-recovery ledger.
    ThawAll,
    /// Give one running process's empty script-heap pages back to Windows and print what
    /// happened. A testing aid: point it at a throwaway process.
    ReleaseEmpty {
        #[arg(long)]
        pid: u32,
        /// Keep running rounds for this many seconds (0 = one round).
        #[arg(long, default_value_t = 0)]
        repeat_secs: u64,
        /// Seconds between rounds.
        #[arg(long, default_value_t = 10)]
        period_secs: u64,
        /// Only measure; release nothing.
        #[arg(long)]
        survey_only: bool,
        /// Most memory handled inside one pause of the process, in KiB.
        #[arg(long, default_value_t = 2048)]
        slice_kib: usize,
        /// Milliseconds the process runs between two pauses.
        #[arg(long, default_value_t = 12)]
        gap_ms: u64,
        /// Most memory given back in one round, in MiB (0 = no limit).
        #[arg(long, default_value_t = 0)]
        max_mib: usize,
    },
    /// List the script engine settings found inside an app's engine file. Reads only.
    EngineMap {
        /// The engine file: chrome.dll, libcef.dll, or an Electron app's .exe.
        #[arg(long)]
        file: PathBuf,
        /// Print every setting instead of only the named ones.
        #[arg(long)]
        all: bool,
        /// Setting names to print.
        names: Vec<String>,
    },
    /// Change engine setting defaults inside an engine file. A testing aid: point it at a copy.
    /// The app must be closed, and runs with the new values after it is reopened.
    EnginePatch {
        #[arg(long)]
        file: PathBuf,
        /// Where the old bytes are kept for undo (default: next to the file).
        #[arg(long)]
        record: Option<PathBuf>,
        /// Changes, each written name=value.
        #[arg(required = true)]
        set: Vec<String>,
    },
    /// Put back what engine-patch changed.
    EngineUnpatch {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// Read engine settings back out of a running process.
    EngineLive {
        #[arg(long)]
        pid: u32,
        /// The engine file the process loaded.
        #[arg(long)]
        file: PathBuf,
        names: Vec<String>,
    },
    /// Write a documented default focusgate.toml configuration file.
    InitConfig {
        #[arg(long, default_value = "focusgate.toml")]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
enum ApiAction {
    /// Print live JSON status & RAM/GPU telemetry.
    Status,
    /// Print live JSON list of managed processes.
    Processes,
    /// Print active PolicyConfig JSON.
    Config,
    /// Switch live enforcement mode (observe | throttle | full) and persist.
    Mode {
        #[arg(value_enum)]
        mode: ModeArg,
    },
    /// Arm or disable/unload DXGI GFX Hook globally (on | off) and persist.
    Gfx {
        /// "on" or "off"
        state: String,
    },
    /// Upsert a per-app rule live and persist.
    Rule {
        exe: String,
        #[arg(long)]
        exempt: bool,
        #[arg(long)]
        no_freeze: bool,
        #[arg(long)]
        gfx: bool,
        #[arg(long)]
        heartbeat_ms: Option<u64>,
    },
    /// Remove a per-app rule live and persist.
    RmRule { exe: String },
    /// Immediately thaw and restore all managed processes.
    Thaw,
    /// Immediately unload focusgate_gfx_hook.dll from every hooked process.
    Unload,
}

fn main() -> Result<()> {
    let mut raw_args = std::env::args().skip(1);
    if raw_args.next().as_deref() == Some("--watchdog") {
        if let Some(pid) = raw_args.next().and_then(|s| s.parse::<u32>().ok()) {
            let _ = run_crash_watchdog(pid);
        }
        return Ok(());
    }

    let cli = Cli::parse();

    match cli.command {
        Commands::InitConfig { output } => {
            let cfg = PolicyConfig::default();
            let text = toml::to_string_pretty(&cfg).context("serializing default config")?;
            std::fs::write(&output, text)
                .with_context(|| format!("writing config to {}", output.display()))?;
            println!("Wrote default FocusGate config to {}", output.display());
            Ok(())
        }
        Commands::ThawAll => {
            let count = focusgate_core::control::recover_from_ledger_as(
                focusgate_core::control::LedgerActor::Forced,
            )?;
            println!("FocusGate recovery complete: restored {count} process(es).");
            Ok(())
        }
        Commands::ReleaseEmpty {
            pid,
            repeat_secs,
            period_secs,
            survey_only,
            slice_kib,
            gap_ms,
            max_mib,
        } => {
            use focusgate_core::empty_release::{
                release_empty_pages_with, ReleaseMemory, ReleasePacing,
            };
            let mut memory = ReleaseMemory::default();
            let gate = std::sync::Mutex::new(());
            let pacing = ReleasePacing {
                slice_bytes: slice_kib * 1024,
                gap_ms,
                max_release_bytes: if survey_only {
                    0
                } else if max_mib > 0 {
                    max_mib * 1024 * 1024
                } else {
                    usize::MAX
                },
                ..ReleasePacing::default()
            };
            let started = std::time::Instant::now();
            loop {
                match release_empty_pages_with(pid, pacing, &mut memory, &gate, &|| true, None) {
                    Some(r) => println!("{}", serde_json::to_string(&r)?),
                    None => {
                        println!("{{\"error\":\"process cannot be opened or has no script heap\"}}");
                        break;
                    }
                }
                if started.elapsed().as_secs() >= repeat_secs {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(period_secs));
            }
            Ok(())
        }
        Commands::EngineMap { file, all, names } => {
            let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let mut map = focusgate_core::engine_patch::map_engine(&bytes)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let total = map.settings.len();
            if !all {
                map.settings.retain(|name, _| names.contains(name));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "settings_in_engine": total, "map": map }))?
            );
            Ok(())
        }
        Commands::EnginePatch { file, record, set } => {
            use focusgate_core::engine_patch::{apply_patch, map_engine, plan_patch};
            let record = record.unwrap_or_else(|| engine_record_path(&file));
            let mut wants = Vec::new();
            for item in &set {
                let (name, value) = item
                    .split_once('=')
                    .with_context(|| format!("{item}: write it as name=value"))?;
                wants.push((name.to_string(), value.to_string()));
            }
            let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let map = map_engine(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
            let plan = plan_patch(&bytes, &map, &wants).map_err(|e| anyhow::anyhow!("{e}"))?;
            drop(bytes);
            apply_patch(&file, &record, &plan)?;
            for p in &plan {
                println!("{}: {} -> {}", p.name, p.old_text, p.new_text);
            }
            Ok(())
        }
        Commands::EngineUnpatch { file, record } => {
            let record = record.unwrap_or_else(|| engine_record_path(&file));
            let restored = focusgate_core::engine_patch::undo_patch(&file, &record)?;
            println!("restored {restored} setting(s)");
            Ok(())
        }
        Commands::EngineLive { pid, file, names } => {
            use focusgate_core::engine_patch::{live_values, map_engine, SettingType};
            let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let map = map_engine(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
            drop(bytes);
            let mut wanted = Vec::new();
            let mut types = Vec::new();
            for name in &names {
                let s = map.settings.get(name).with_context(|| format!("no setting {name}"))?;
                let width = match s.ty {
                    SettingType::Bool => 1,
                    SettingType::Int | SettingType::Uint => 4,
                    _ => 8,
                };
                wanted.push((name.clone(), s.value_rva, width));
                types.push(s.ty);
            }
            let module = file.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
            let live = live_values(pid, &module, &wanted)
                .context("process cannot be read or has not loaded that file")?;
            for ((name, raw), ty) in live.iter().zip(types) {
                let mut wide = [0u8; 8];
                wide[..raw.len()].copy_from_slice(raw);
                let text = match ty {
                    SettingType::Bool => (raw[0] != 0).to_string(),
                    SettingType::Int => (u32::from_le_bytes(wide[..4].try_into().unwrap()) as i32).to_string(),
                    SettingType::Float => f64::from_bits(u64::from_le_bytes(wide)).to_string(),
                    _ => u64::from_le_bytes(wide).to_string(),
                };
                println!("{name}: {text}");
            }
            Ok(())
        }
        Commands::Api { port, action } => {
            let (cfg, _) = load_persistent_config(None);
            let target_port = port.unwrap_or(cfg.api_port);
            run_api_cli(target_port, action)
        }
        Commands::Status { config, limit } => {
            let (cfg, _) = load_persistent_config(config.as_deref());
            run_status(cfg, limit)
        }
        Commands::Run {
            mode,
            gfx_hook,
            respect_visible,
            config,
            once,
            no_tui,
        } => {
            let (mut cfg, cfg_path) = load_persistent_config(config.as_deref());
            if let Some(m) = mode {
                cfg.mode = m.into();
            }
            if gfx_hook {
                cfg.enable_gfx_hook = true;
            }
            if respect_visible {
                cfg.respect_visible_windows = true;
            }
            let effective_mode = cfg.mode;
            run_daemon(cfg, cfg_path, effective_mode, once, no_tui)
        }
    }
}

fn engine_record_path(file: &std::path::Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".fgpatch.json");
    PathBuf::from(name)
}

fn run_api_cli(port: u16, action: ApiAction) -> Result<()> {
    let (code, body) = match action {
        ApiAction::Status => send_api_request(port, "GET", "/api/v1/status", None)?,
        ApiAction::Processes => send_api_request(port, "GET", "/api/v1/processes", None)?,
        ApiAction::Config => send_api_request(port, "GET", "/api/v1/config", None)?,
        ApiAction::Mode { mode } => {
            let m: EnforceMode = mode.into();
            let payload = serde_json::json!({ "mode": m }).to_string();
            send_api_request(port, "POST", "/api/v1/mode", Some(&payload))?
        }
        ApiAction::Gfx { state } => {
            let enabled = matches!(state.to_ascii_lowercase().as_str(), "on" | "true" | "1");
            let payload = serde_json::json!({ "enabled": enabled }).to_string();
            send_api_request(port, "POST", "/api/v1/gfx-hook", Some(&payload))?
        }
        ApiAction::Rule {
            exe,
            exempt,
            no_freeze,
            gfx,
            heartbeat_ms,
        } => {
            let rule = AppRule {
                exe,
                exempt,
                allow_freeze: !no_freeze,
                allow_gfx_hook: gfx,
                freeze_delay_ms: None,
                heartbeat_pulse_ms: heartbeat_ms,
            };
            let payload = serde_json::to_string(&rule)?;
            send_api_request(port, "POST", "/api/v1/rules", Some(&payload))?
        }
        ApiAction::RmRule { exe } => {
            send_api_request(port, "DELETE", &format!("/api/v1/rules/{exe}"), None)?
        }
        ApiAction::Thaw => send_api_request(port, "POST", "/api/v1/thaw-all", None)?,
        ApiAction::Unload => send_api_request(port, "POST", "/api/v1/unload-hooks", None)?,
    };
    println!("{body}");
    if code >= 400 {
        anyhow::bail!("FocusGate API returned HTTP {code}");
    }
    Ok(())
}

fn resolve_hook_dll_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join("focusgate_gfx_hook.dll");
    if candidate.exists() {
        Some(candidate)
    } else {
        None
    }
}

fn run_status(cfg: PolicyConfig, limit: usize) -> Result<()> {
    let windows = WindowTracker::start();
    let mut inspector = ProcessInspector::default();
    let mut audio = AudioMonitor::new();

    let now = now_unix_ms();
    let proc_snap = inspector.snapshot(&HashSet::new());
    let self_pids = collect_self_protected_pids(&proc_snap);
    let win_snap = windows.snapshot();
    let audio_snap = audio.poll(now, cfg.audio_peak_threshold, cfg.audio_holdoff_ms);

    let mut engine = ContainmentEngine::new(cfg, EnforceMode::Observe, self_pids);
    let mut actuator = WindowsActuator::new(None);
    let summary = engine.step(now, &win_snap, &proc_snap, &audio_snap, &mut actuator);

    print_summary(&summary, EnforceMode::Observe, false, limit, win_snap.foreground_pid);
    Ok(())
}

fn run_daemon(
    cfg: PolicyConfig,
    cfg_path: PathBuf,
    mode: EnforceMode,
    once: bool,
    no_tui: bool,
) -> Result<()> {
    // Recover anything left over from an unexpected hard kill before starting.
    if let Ok(recovered) = recover_from_ledger() {
        if recovered > 0 {
            eprintln!("Recovered {recovered} process(es) from previous session ledger.");
        }
    }
    if !once {
        std::panic::set_hook(Box::new(|_| {
            let _ = recover_from_ledger();
        }));
        spawn_crash_watchdog();
    }

    let running = Arc::new(AtomicBool::new(true));
    {
        let r = running.clone();
        ctrlc::set_handler(move || {
            r.store(false, Ordering::SeqCst);
        })
        .context("installing Ctrl-C handler")?;
    }

    let hook_dll = resolve_hook_dll_path();
    let gfx_dll_available = hook_dll.is_some();

    let (api_tx, api_rx) = mpsc::channel::<ApiCommand>();
    let api_snap = Arc::new(Mutex::new(Arc::new(ApiSnapshot {
        mode,
        config: cfg.clone(),
        summary: TickSummary::default(),
        foreground_pid: None,
        gfx_dll_available,
    })));
    let _api_server = if !once && cfg.api_enabled {
        ApiServer::start(cfg.api_port, api_snap.clone(), move |cmd| {
            let _ = api_tx.send(cmd);
        })
        .ok()
    } else {
        None
    };

    let poll_ms = cfg.poll_interval_ms.clamp(50, 2000);
    let windows = WindowTracker::start();
    let mut inspector = ProcessInspector::default();
    let mut audio = AudioMonitor::new();

    let initial_procs = inspector.snapshot(&HashSet::new());
    let self_pids = collect_self_protected_pids(&initial_procs);

    let mut engine = ContainmentEngine::new(cfg, mode, self_pids);
    engine.load_persisted_baselines();
    let mut actuator = WindowsActuator::new(hook_dll);

    let mut last_render_ms = 0u64;
    let mut last_baseline_save_ms = 0u64;

    while running.load(Ordering::SeqCst) {
        while let Ok(cmd) = api_rx.try_recv() {
            match cmd {
                ApiCommand::SetMode(m) => {
                    let prev = engine.mode;
                    engine.mode = m;
                    engine.config.mode = m;
                    if m == EnforceMode::Observe && prev != EnforceMode::Observe {
                        engine.restore_all_tracked(now_unix_ms(), &mut actuator);
                    }
                    let _ = save_persistent_config(&cfg_path, &engine.config);
                }
                ApiCommand::SetGfxHook(enabled) => {
                    engine.config.enable_gfx_hook = enabled;
                    if !enabled {
                        actuator.unload_all_gfx_hooks();
                    }
                    let _ = save_persistent_config(&cfg_path, &engine.config);
                }
                ApiCommand::UpsertRule(rule) => {
                    if let Some(ex) = engine
                        .config
                        .app_rules
                        .iter_mut()
                        .find(|r| r.exe.eq_ignore_ascii_case(&rule.exe))
                    {
                        *ex = rule;
                    } else {
                        engine.config.app_rules.push(rule);
                    }
                    let _ = save_persistent_config(&cfg_path, &engine.config);
                }
                ApiCommand::RemoveRule(exe) => {
                    engine
                        .config
                        .app_rules
                        .retain(|r| !r.exe.eq_ignore_ascii_case(&exe));
                    let _ = save_persistent_config(&cfg_path, &engine.config);
                }
                ApiCommand::UpdateConfig(c) => {
                    let c = c.keep_memory_in_ram();
                    let disabled = engine.config.enable_gfx_hook && !c.enable_gfx_hook;
                    let disabled_live = engine.config.compress_live_tabs && !c.compress_live_tabs;
                    engine.mode = c.mode;
                    engine.config = c;
                    if disabled_live {
                        actuator.live_cryo_detach_all();
                    }
                    if disabled {
                        actuator.unload_all_gfx_hooks();
                    }
                    let _ = save_persistent_config(&cfg_path, &engine.config);
                }
                ApiCommand::ThawAll => {
                    engine.restore_all_tracked(now_unix_ms(), &mut actuator);
                }
                ApiCommand::UnloadHooks => {
                    engine.config.enable_gfx_hook = false;
                    actuator.unload_all_gfx_hooks();
                    let _ = save_persistent_config(&cfg_path, &engine.config);
                }
            }
        }

        let now = now_unix_ms();
        let urgent_pids = windows.take_urgent_wake_pids();
        if !urgent_pids.is_empty() {
            engine.urgent_wake_for_pids(&urgent_pids, now, &mut actuator);
        }
        let win_snap = windows.snapshot();
        engine.urgent_wake_for_windows(&win_snap, now, &mut actuator);
        let managed = engine.managed_pids();
        let proc_snap = inspector.snapshot(&managed);
        let audio_snap = audio.poll(
            now,
            engine.config.audio_peak_threshold,
            engine.config.audio_holdoff_ms,
        );

        let summary = engine.step(now, &win_snap, &proc_snap, &audio_snap, &mut actuator);
        if now.saturating_sub(last_baseline_save_ms) >= 5_000 {
            engine.save_persisted_baselines();
            last_baseline_save_ms = now;
        }
        if let Ok(mut g) = api_snap.lock() {
            *g = Arc::new(ApiSnapshot {
                mode: engine.mode,
                config: engine.config.clone(),
                summary: summary.clone(),
                foreground_pid: win_snap.foreground_pid,
                gfx_dll_available,
            });
        }

        if once {
            print_summary(
                &summary,
                engine.mode,
                engine.config.enable_gfx_hook && gfx_dll_available,
                30,
                win_snap.foreground_pid,
            );
            break;
        }

        if now.saturating_sub(last_render_ms) >= 500 {
            if !no_tui {
                print!("\x1b[2J\x1b[H");
            }
            print_summary(
                &summary,
                engine.mode,
                engine.config.enable_gfx_hook && gfx_dll_available,
                24,
                win_snap.foreground_pid,
            );
            let _ = io::stdout().flush();
            last_render_ms = now;
        }

        let last_hovered = win_snap.hovered_pid;
        let last_cursor_pos = win_snap.cursor_pos;
        let last_input_tick = win_snap.last_input_tick;
        let live_cryo_watch = engine.has_live_cryo_compressed();
        let step_ms = if live_cryo_watch { 8 } else { 15 };
        let mut waited = 0u64;
        while waited < poll_ms && running.load(Ordering::SeqCst) {
            if windows.wait_for_event_or_timeout(Duration::from_millis(step_ms)) {
                break;
            }
            if live_cryo_watch {
                let (cur_hovered, cur_pos) = WindowTracker::query_cursor_and_hover();
                let cur_input_tick = WindowTracker::query_last_input_tick();
                let cursor_moved = cur_pos != last_cursor_pos;
                let hover_entered = cur_hovered != last_hovered && cur_hovered.is_some();
                let input_changed =
                    cur_input_tick != 0 && last_input_tick != 0 && cur_input_tick != last_input_tick;
                if cursor_moved || hover_entered || input_changed {
                    let wake_fg = if input_changed {
                        win_snap.foreground_pid
                    } else {
                        None
                    };
                    let _ = engine.urgent_thaw_live_cryo_for_input(
                        wake_fg,
                        cur_hovered,
                        now_unix_ms(),
                        &mut actuator,
                    );
                    break;
                }
            } else if engine.config.unfreeze_on_hover {
                let cur_hovered = WindowTracker::query_hovered_pid();
                if cur_hovered != last_hovered && cur_hovered.is_some() {
                    break;
                }
            }
            waited += step_ms;
        }
    }

    // Guaranteed clean restoration of every managed process & GPU hook on exit.
    let _ = save_persistent_config(&cfg_path, &engine.config);
    engine.save_persisted_baselines();
    actuator.restore_all();
    if !once {
        println!("\nFocusGate stopped cleanly. All managed processes restored.");
    }
    Ok(())
}

fn format_mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

fn print_summary(
    summary: &TickSummary,
    mode: EnforceMode,
    gfx_hook_ready: bool,
    limit: usize,
    fg_pid: Option<u32>,
) {
    let saved_pct = if summary.total_baseline_bytes > 0 {
        (summary.total_saved_bytes as f64 / summary.total_baseline_bytes as f64) * 100.0
    } else {
        0.0
    };

    println!(
        "=== FocusGate [{mode:?}] | GFX Hook: {} | FG PID: {:?} ===",
        if gfx_hook_ready { "ARMED" } else { "OFF" },
        fg_pid
    );
    println!(
        "Managed: {:>3} | Active: {:>2} | AudioOnly: {:>2} | Throttled: {:>2} | Trimmed: {:>2} | Frozen: {:>2} | GfxNull: {:>2}",
        summary.total_managed,
        summary.active_count,
        summary.audio_only_count,
        summary.throttled_count,
        summary.trimmed_count,
        summary.frozen_count,
        summary.gfx_nullified_count,
    );
    println!(
        "Working Set: {} -> {} | Reclaimed: {} ({:.1}%) | Blocked Presents: {} | VRAM Trims: {}",
        format_mb(summary.total_baseline_bytes),
        format_mb(summary.total_current_bytes),
        format_mb(summary.total_saved_bytes),
        saved_pct,
        summary.total_presents_blocked,
        summary.total_vram_trims,
    );
    println!(
        "{:<7} {:<22} {:<8} {:<10} {:<8} {:>10} {:>10} {:>7} {}",
        "PID", "APP", "ROLE", "STATE", "GFX", "BASE RAM", "NOW RAM", "SAVED", "FLAGS"
    );
    println!("{}", "-".repeat(96));

    for p in summary.processes.iter().take(limit) {
        let saved_p = if p.baseline_ws_bytes > 0 {
            (p.saved_bytes() as f64 / p.baseline_ws_bytes as f64) * 100.0
        } else {
            0.0
        };
        let gfx_str = match p.gfx_mode {
            GfxGateMode::Passthrough => "-",
            GfxGateMode::NullifyOccluded => "OCCLUDED",
            GfxGateMode::NullifyPaced => "PACED",
        };
        let mut flags = Vec::new();
        if p.audio_active {
            flags.push(format!("AUDIO({:.2})", p.audio_peak));
        }
        if p.is_clipboard_owner {
            flags.push("CLIPBOARD".into());
        }
        if let Some(h) = p.hook {
            if h.attached {
                flags.push(format!("HOOK(blk:{},vram:{})", h.presents_blocked, h.vram_trims));
            }
        }
        let state_label = if mode == EnforceMode::Observe {
            p.desired_state.short_label()
        } else {
            p.state.short_label()
        };

        let mut app_name = p.exe_name.clone();
        if app_name.len() > 21 {
            app_name.truncate(21);
        }

        println!(
            "{:<7} {:<22} {:<8} {:<10} {:<8} {:>10} {:>10} {:>6.0}% {}",
            p.pid,
            app_name,
            p.role.short_label(),
            state_label,
            gfx_str,
            format_mb(p.baseline_ws_bytes),
            format_mb(p.working_set_bytes),
            saved_p,
            flags.join(" ")
        );
    }
}
