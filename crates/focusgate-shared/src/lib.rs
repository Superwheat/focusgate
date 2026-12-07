use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, AtomicU64};

pub const SHARED_MEM_MAGIC: u32 = 0x4647_4154; // "FGAT"
pub const SHARED_MEM_VERSION: u32 = 1;

pub fn control_mapping_name(pid: u32) -> String {
    format!("Local\\FocusGate_Ctrl_{pid}")
}

pub fn wake_event_name(pid: u32) -> String {
    format!("Local\\FocusGate_Wake_{pid}")
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GfxGateMode {
    Passthrough = 0,
    /// Return DXGI_STATUS_OCCLUDED and call IDXGIDevice3::Trim() on entry.
    /// Ideal for Chromium/Electron/Discord GPU processes and DXGI apps:
    /// cleanly halts rendering while keeping audio and IPC alive.
    NullifyOccluded = 1,
    /// Skip swapchain Present and sleep on the wake event (paced).
    NullifyPaced = 2,
}

impl GfxGateMode {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::NullifyOccluded,
            2 => Self::NullifyPaced,
            _ => Self::Passthrough,
        }
    }
}

/// Lock-free shared memory control block mapped by both `focusgate-daemon` and
/// `focusgate_gfx_hook.dll` into `Local\FocusGate_Ctrl_<pid>`.
#[repr(C, align(64))]
pub struct SharedProcessControl {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    /// One of `GfxGateMode` values written by the daemon.
    pub gfx_mode: AtomicU32,
    /// Set to 1 by the DLL once hooks are installed, 0 when detached.
    pub hook_attached: AtomicU32,
    /// Incrementing generation counter written by daemon to request an explicit VRAM trim.
    pub trim_request_gen: AtomicU32,
    /// Last trim generation completed by the DLL.
    pub trim_completed_gen: AtomicU32,
    /// Maximum wait in milliseconds inside a nullified Present call before re-checking.
    pub pace_wait_ms: AtomicU32,
    /// Set to 1 by daemon to instruct the hook to immediately restore passthrough.
    pub shutdown_requested: AtomicU32,
    /// Telemetry: number of Present / SwapBuffers calls blocked by the hook.
    pub presents_blocked: AtomicU64,
    /// Telemetry: number of IDXGIDevice3::Trim() VRAM evictions executed.
    pub vram_trims: AtomicU64,
    /// Telemetry: number of Present calls passed through while active.
    pub presents_passed: AtomicU64,
    /// Daemon heartbeat timestamp (unix millis) so the DLL fails-open to Passthrough
    /// if the daemon dies unexpectedly.
    pub daemon_heartbeat_ms: AtomicU64,
}

impl SharedProcessControl {
    pub fn init(&self, now_ms: u64) {
        use std::sync::atomic::Ordering::Release;
        self.magic.store(SHARED_MEM_MAGIC, Release);
        self.version.store(SHARED_MEM_VERSION, Release);
        self.gfx_mode.store(GfxGateMode::Passthrough as u32, Release);
        self.hook_attached.store(0, Release);
        self.trim_request_gen.store(0, Release);
        self.trim_completed_gen.store(0, Release);
        self.pace_wait_ms.store(250, Release);
        self.shutdown_requested.store(0, Release);
        self.presents_blocked.store(0, Release);
        self.vram_trims.store(0, Release);
        self.presents_passed.store(0, Release);
        self.daemon_heartbeat_ms.store(now_ms, Release);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProcessRole {
    /// Main UI/browser coordinator process of Chromium/Electron/Firefox.
    BrowserMain,
    /// Browser/Electron renderer process that is currently active or audible.
    RendererActive,
    /// Browser/Electron renderer process marked background by the browser itself.
    RendererBackground,
    /// Browser extension background/service-worker process (--extension-process).
    Extension,
    /// Browser/Electron GPU compositor & decode process (--type=gpu-process).
    GpuProcess,
    /// Dedicated audio utility process (--utility-sub-type=audio.mojom.AudioService).
    AudioService,
    /// Dedicated network utility process.
    NetworkService,
    /// Other browser/Electron helper/utility/crashpad process.
    Utility,
    /// Standard desktop application process.
    NativeApp,
}

impl ProcessRole {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::BrowserMain => "BROWSER",
            Self::RendererActive => "TAB-ACT",
            Self::RendererBackground => "TAB-BG",
            Self::Extension => "EXT",
            Self::GpuProcess => "GPU",
            Self::AudioService => "AUDIO",
            Self::NetworkService => "NET",
            Self::Utility => "UTIL",
            Self::NativeApp => "APP",
        }
    }

    pub fn is_multi_process_child(self) -> bool {
        !matches!(self, Self::NativeApp | Self::BrowserMain)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ContainmentState {
    /// Full resources; focused or exempt.
    Active,
    /// Unfocused, but audio output or mic capture is active:
    /// audio path stays unthrottled while graphics/VRAM & silent sibling renderers are gated.
    AudioOnly,
    /// Unfocused beyond throttle_delay: EcoQoS + Idle priority + VeryLow Mem/IO priority.
    Throttled,
    /// Unfocused beyond trim_delay: working set emptied into Windows compression store/standby.
    Trimmed,
    /// Unfocused beyond freeze_delay: working set trimmed + NtSuspendProcess (0% CPU/GPU/growth).
    Frozen,
}

impl ContainmentState {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::AudioOnly => "AUDIO-ONLY",
            Self::Throttled => "THROTTLED",
            Self::Trimmed => "TRIMMED",
            Self::Frozen => "FROZEN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforceMode {
    /// Read-only simulation: computes exact decisions and telemetry without modifying processes.
    Observe,
    /// Applies EcoQoS, priority drops, working-set memory trimming, and optional graphics gating,
    /// but never calls NtSuspendProcess.
    Throttle,
    /// Full FocusGate enforcement: EcoQoS + Memory Trim + Safe NtSuspendProcess + optional GPU hook.
    Full,
}

fn default_enforce_mode() -> EnforceMode {
    EnforceMode::Full
}

fn default_api_enabled() -> bool {
    true
}

fn default_api_port() -> u16 {
    47621
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRule {
    /// Case-insensitive executable name match (e.g. "discord.exe", "chrome.exe").
    pub exe: String,
    /// Never throttle, trim, suspend, or hook this process.
    #[serde(default)]
    pub exempt: bool,
    /// Allow trimming & suspending even when not explicitly opted-in, or disable freeze for this app.
    #[serde(default = "default_true")]
    pub allow_freeze: bool,
    /// Allow attaching the DXGI/OpenGL graphics nullifier DLL to GPU/UI processes of this app.
    #[serde(default)]
    pub allow_gfx_hook: bool,
    /// Override idle delay before freezing (milliseconds).
    #[serde(default)]
    pub freeze_delay_ms: Option<u64>,
    /// Optional cryogenic heartbeat pulse interval (ms) for frozen WebSocket apps (e.g. Discord
    /// 41.25s Gateway timeout): briefly resumes for 1.5s every interval to answer heartbeats &
    /// deliver notifications, then re-trims and re-suspends so it never disconnects or reloads!
    #[serde(default)]
    pub heartbeat_pulse_ms: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Active enforcement mode persisted across restarts.
    #[serde(default = "default_enforce_mode")]
    pub mode: EnforceMode,
    /// Enable local loopback HTTP+JSON control/telemetry API (127.0.0.1).
    #[serde(default = "default_api_enabled")]
    pub api_enabled: bool,
    /// Local loopback TCP port for the FocusGate JSON API.
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    /// Main loop tick interval in milliseconds.
    pub poll_interval_ms: u64,
    /// Time unfocused before entering Throttled (EcoQoS + idle priority).
    pub throttle_delay_ms: u64,
    /// Time unfocused before emptying working set (RAM trim).
    pub trim_delay_ms: u64,
    /// Time unfocused before suspending silent processes (Full mode).
    pub freeze_delay_ms: u64,
    /// Shorter freeze delay for silent background Chromium/Electron tab renderers.
    pub bg_tab_freeze_delay_ms: u64,
    /// How often to re-trim working sets of unfocused non-frozen processes (ms).
    pub retrim_interval_ms: u64,
    /// Minimum peak audio level (0.0..=1.0) to consider a session actively audible.
    pub audio_peak_threshold: f32,
    /// Keep audio protection active for this long after audio drops to silence (ms).
    pub audio_holdoff_ms: u64,
    /// Keep non-focused visible windows active unless they are minimized, cloaked, or occluded.
    pub respect_visible_windows: bool,
    /// Immediately wake/unfreeze an unfocused app while the mouse cursor hovers over its window.
    #[serde(default = "default_true")]
    pub unfreeze_on_hover: bool,
    /// Allow trimming & freezing background browser tabs even while the browser window is focused.
    pub manage_background_browser_tabs: bool,
    /// Enable graphics nullification hook (focusgate_gfx_hook.dll) for eligible apps.
    pub enable_gfx_hook: bool,
    /// Only attach graphics hook to apps explicitly marked `allow_gfx_hook = true`.
    pub gfx_hook_allowlist_only: bool,
    /// Minimum sustained disk/file I/O rate (bytes/sec) to treat an unfocused app as performing
    /// an active job (download, compile, export, extraction) and keep it unthrottled.
    #[serde(default = "default_io_work_threshold")]
    pub io_work_threshold_bytes_per_sec: u64,
    /// Keep active-job / I/O protection active for this long after work drops off (ms).
    #[serde(default = "default_work_holdoff_ms")]
    pub work_holdoff_ms: u64,
    /// Per-application policy overrides.
    pub app_rules: Vec<AppRule>,
}

fn default_io_work_threshold() -> u64 {
    1024 * 1024 // 1 MB/s sustained I/O
}

fn default_work_holdoff_ms() -> u64 {
    5_000
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: EnforceMode::Full,
            api_enabled: true,
            api_port: 47621,
            poll_interval_ms: 250,
            throttle_delay_ms: 2_000,
            trim_delay_ms: 8_000,
            freeze_delay_ms: 20_000,
            bg_tab_freeze_delay_ms: 5_000,
            retrim_interval_ms: 60_000,
            audio_peak_threshold: 0.0002,
            audio_holdoff_ms: 4_500,
            respect_visible_windows: false,
            unfreeze_on_hover: true,
            manage_background_browser_tabs: true,
            enable_gfx_hook: true,
            gfx_hook_allowlist_only: true,
            io_work_threshold_bytes_per_sec: default_io_work_threshold(),
            work_holdoff_ms: default_work_holdoff_ms(),
            app_rules: vec![
                AppRule {
                    exe: "chrome.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "msedge.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "brave.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "vivaldi.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "opera.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "firefox.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "discord.exe".into(),
                    exempt: false,
                    // Freeze at 0% CPU / ~20-50 MB RAM, with a 1.5s heartbeat micro-pulse every
                    // 28s (under Discord's 41.25s Gateway timeout) so it NEVER reloads on refocus!
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(12_000),
                    heartbeat_pulse_ms: Some(28_000),
                },
                AppRule {
                    exe: "discordptb.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(12_000),
                    heartbeat_pulse_ms: Some(28_000),
                },
                AppRule {
                    exe: "discordcanary.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(12_000),
                    heartbeat_pulse_ms: Some(28_000),
                },
                AppRule {
                    exe: "spotify.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: Some(30_000),
                },
                AppRule {
                    exe: "slack.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: Some(15_000),
                    heartbeat_pulse_ms: Some(28_000),
                },
                AppRule {
                    exe: "RobloxStudioBeta.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: None,
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "stremio-shell-ng.exe".into(),
                    exempt: false,
                    allow_freeze: true,
                    allow_gfx_hook: true,
                    freeze_delay_ms: None,
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "code.exe".into(),
                    exempt: true,
                    allow_freeze: false,
                    allow_gfx_hook: false,
                    freeze_delay_ms: None,
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "cursor.exe".into(),
                    exempt: true,
                    allow_freeze: false,
                    allow_gfx_hook: false,
                    freeze_delay_ms: None,
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "devenv.exe".into(),
                    exempt: true,
                    allow_freeze: false,
                    allow_gfx_hook: false,
                    freeze_delay_ms: None,
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "T3 Code (Nightly).exe".into(),
                    exempt: true,
                    allow_freeze: false,
                    allow_gfx_hook: false,
                    freeze_delay_ms: None,
                    heartbeat_pulse_ms: None,
                },
                AppRule {
                    exe: "T3 Code.exe".into(),
                    exempt: true,
                    allow_freeze: false,
                    allow_gfx_hook: false,
                    freeze_delay_ms: None,
                    heartbeat_pulse_ms: None,
                },
            ],
        }
    }
}

impl PolicyConfig {
    pub fn find_rule(&self, exe_name: &str) -> Option<&AppRule> {
        let lower = exe_name.to_ascii_lowercase();
        self.app_rules
            .iter()
            .find(|r| r.exe.eq_ignore_ascii_case(&lower))
    }
}

/// Immutable OS, shell, audio, terminal, and anti-cheat processes that FocusGate
/// must NEVER throttle, trim, suspend, or inject into.
pub fn is_protected_system_exe(exe_name: &str) -> bool {
    const PROTECTED: &[&str] = &[
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "svchost.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "sihost.exe",
        "taskhostw.exe",
        "explorer.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "searchhost.exe",
        "searchapp.exe",
        "searchindexer.exe",
        "secure system",
        "memory compression",
        "textinputhost.exe",
        "ctfmon.exe",
        "runtimebroker.exe",
        "applicationframehost.exe",
        "dllhost.exe",
        "conhost.exe",
        "openconsole.exe",
        "windowsterminal.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "wudfhost.exe",
        "dashost.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "smartscreen.exe",
        "nvcontainer.exe",
        "nvdisplay.container.exe",
        "amdrsserv.exe",
        "radeonsoftware.exe",
        "igfxem.exe",
        // Real-time VPNs, audio mixers, and input/typing assistants
        "cloudflare warp.exe",
        "warp-svc.exe",
        "omnicorrect.exe",
        "steelseriesgg.exe",
        "steelseriessonarsvc.exe",
        "steelseriesengine.exe",
        // Anti-cheat & DRM services — never touch or inject.
        "vgc.exe",
        "vgtray.exe",
        "easyanticheat.exe",
        "easyanticheat_eos.exe",
        "beservice.exe",
        "bedaisy.exe",
        "faceitservice.exe",
        "faceitclient.exe",
        "pnbstrb.exe",
        "gameguard.des",
        "focusgate.exe",
        "focusgate-ui.exe",
    ];
    let lower = exe_name.to_ascii_lowercase();
    PROTECTED.iter().any(|&p| p == lower) || is_protected_work_exe(&lower)
}

/// Compilers, linkers, build systems, runtimes, shells, renderers, archivers, and transfer tools
/// that represent real user jobs and must NEVER be throttled, CPU-capped, trimmed, or suspended.
/// Any windowed parent app that currently has one of these as a descendant is also protected.
pub fn is_protected_work_exe(exe_name: &str) -> bool {
    const WORK_EXES: &[&str] = &[
        // Compilers, linkers, assemblers & build systems
        "cargo.exe",
        "rustc.exe",
        "rustdoc.exe",
        "rust-analyzer.exe",
        "rustup.exe",
        "cl.exe",
        "link.exe",
        "lib.exe",
        "ml64.exe",
        "mspdbsrv.exe",
        "vctip.exe",
        "lld.exe",
        "lld-link.exe",
        "clang.exe",
        "clang++.exe",
        "clang-cl.exe",
        "clangd.exe",
        "gcc.exe",
        "g++.exe",
        "ld.exe",
        "as.exe",
        "cmake.exe",
        "ctest.exe",
        "ninja.exe",
        "make.exe",
        "nmake.exe",
        "msbuild.exe",
        "dotnet.exe",
        "csc.exe",
        "vbcscompiler.exe",
        "javac.exe",
        "java.exe",
        "javaw.exe",
        "gradle.exe",
        "mvn.exe",
        "go.exe",
        "zig.exe",
        "scons.exe",
        "bazel.exe",
        "buck2.exe",
        "sccache.exe",
        "ccache.exe",
        // JS/TS/Python/dev runtimes & bundlers
        "node.exe",
        "bun.exe",
        "deno.exe",
        "npm.exe",
        "npx.exe",
        "pnpm.exe",
        "yarn.exe",
        "esbuild.exe",
        "swc.exe",
        "tsc.exe",
        "python.exe",
        "pythonw.exe",
        "py.exe",
        "uv.exe",
        "pip.exe",
        "pytest.exe",
        "renium.exe",
        "rbx.exe",
        "rojo.exe",
        "wally.exe",
        // Video/audio/3D rendering, encoding & recording
        "ffmpeg.exe",
        "ffprobe.exe",
        "handbrakecli.exe",
        "handbrake.exe",
        "blender.exe",
        "obs64.exe",
        "obs32.exe",
        "obs-ffmpeg-mux.exe",
        // VCS, archives, file transfers, installers, containers & shells
        "git.exe",
        "git-remote-https.exe",
        "git-lfs.exe",
        "ssh.exe",
        "scp.exe",
        "sftp.exe",
        "rsync.exe",
        "robocopy.exe",
        "xcopy.exe",
        "7z.exe",
        "7zg.exe",
        "7za.exe",
        "rar.exe",
        "winrar.exe",
        "tar.exe",
        "curl.exe",
        "wget.exe",
        "aria2c.exe",
        "msiexec.exe",
        "winget.exe",
        "choco.exe",
        "wsl.exe",
        "wslhost.exe",
        "vmmem",
        "vmmemwsl",
        "docker.exe",
        "dockerd.exe",
        "com.docker.backend.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "bash.exe",
        "sh.exe",
        "mintty.exe",
        "alacritty.exe",
        "wezterm-gui.exe",
        "kitty.exe",
        // IDEs, coding tools, AI agents, MCP servers & local LLM runtimes
        "code.exe",
        "cursor.exe",
        "devenv.exe",
        "rider64.exe",
        "clion64.exe",
        "idea64.exe",
        "pycharm64.exe",
        "webstorm64.exe",
        "goland64.exe",
        "rustrover64.exe",
        "zed.exe",
        "windsurf.exe",
        "t3 code.exe",
        "t3 code (nightly).exe",
        "antigravity.exe",
        "agy.exe",
        "claude.exe",
        "codex.exe",
        "opencode.exe",
        "gemini.exe",
        "aider.exe",
        "ollama.exe",
        "ollama_llama_server.exe",
        "llama-server.exe",
        "llama-cli.exe",
        "lm studio.exe",
        "fastsh.exe",
        "loom.exe",
        "language_server_windows_x64.exe",
    ];
    let lower = exe_name.to_ascii_lowercase();
    WORK_EXES.iter().any(|&w| w == lower)
        || lower.starts_with("antigravity")
        || lower.starts_with("t3 code")
        || lower.contains("mcp-server")
        || lower.contains("language_server")
}

/// Known Chromium / Electron / Gecko multi-process app executables where child
/// processes carry `--type=renderer`, `--type=gpu-process`, etc.
pub fn is_known_multiprocess_app(exe_name: &str) -> bool {
    const MULTI: &[&str] = &[
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "vivaldi.exe",
        "opera.exe",
        "arc.exe",
        "chromium.exe",
        "firefox.exe",
        "zen.exe",
        "waterfox.exe",
        "librewolf.exe",
        "discord.exe",
        "discordptb.exe",
        "discordcanary.exe",
        "slack.exe",
        "spotify.exe",
        "teams.exe",
        "ms-teams.exe",
        "notion.exe",
        "obsidian.exe",
        "code.exe",
        "cursor.exe",
        "steamwebhelper.exe",
        "epicwebhelper.exe",
        "webview2.exe",
        "msedgewebview2.exe",
    ];
    let lower = exe_name.to_ascii_lowercase();
    MULTI.iter().any(|&m| m == lower)
}

/// Multi-tab web browsers whose inactive tabs can stay frozen even while the browser window is
/// focused. Electron apps like Discord/Spotify have a single primary UI renderer and must ALWAYS
/// unlock their renderer when focused.
pub fn is_multitab_browser_exe(exe_name: &str) -> bool {
    const BROWSERS: &[&str] = &[
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "vivaldi.exe",
        "opera.exe",
        "arc.exe",
        "chromium.exe",
        "firefox.exe",
        "zen.exe",
        "waterfox.exe",
        "librewolf.exe",
    ];
    let lower = exe_name.to_ascii_lowercase();
    BROWSERS.iter().any(|&b| b == lower)
}
