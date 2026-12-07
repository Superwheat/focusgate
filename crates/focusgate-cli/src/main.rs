use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use focusgate_core::api::{send_api_request, ApiCommand, ApiServer, ApiSnapshot};
use focusgate_core::audio::AudioMonitor;
use focusgate_core::control::{recover_from_ledger, ProcessActuator, WindowsActuator};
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
            let count = recover_from_ledger()?;
            println!("FocusGate recovery complete: restored {count} process(es).");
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
                    let disabled = engine.config.enable_gfx_hook && !c.enable_gfx_hook;
                    engine.mode = c.mode;
                    engine.config = c;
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
        let managed = engine.managed_pids();
        let win_snap = windows.snapshot();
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
        let mut waited = 0u64;
        while waited < poll_ms && running.load(Ordering::SeqCst) {
            if windows.wait_for_event_or_timeout(Duration::from_millis(15)) {
                break;
            }
            if engine.config.unfreeze_on_hover {
                let cur_hovered = WindowTracker::query_hovered_pid();
                if cur_hovered != last_hovered && cur_hovered.is_some() {
                    break;
                }
            }
            waited += 15;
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
