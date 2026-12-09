use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, AtomicU64};

pub const SHARED_MEM_MAGIC: u32 = 0x4647_4154; // "FGAT"
pub const SHARED_MEM_VERSION: u32 = 2;

pub const HOOK_FLAG_DXGI: u32 = 1 << 0;
pub const HOOK_FLAG_MEM_PRESSURE: u32 = 1 << 1;

/// Values for `SharedProcessControl::mem_pressure_active`.
pub const MEM_PRESSURE_OFF: u32 = 0;
/// Unfocused (early or playing audio): non-destructive GC, occlusion, clean-page eviction.
pub const MEM_PRESSURE_ACTIVE_GC: u32 = 1;
/// Unfocused & silent past hibernate delay: full CEF UI teardown (`about:blank`, reloads on focus)
/// plus aggressive V8 background compaction and clean-page eviction (0 pagefile).
pub const MEM_PRESSURE_HIBERNATE_UI: u32 = 2;

pub fn control_mapping_name(pid: u32) -> String {
    format!("Local\\FocusGate_Ctrl_{pid}")
}

pub fn wake_event_name(pid: u32) -> String {
    format!("Local\\FocusGate_Wake_{pid}")
}

pub const DOTNET_REPAIR_MAGIC: u32 = 0x4647_444E; // "FGDN"
pub const DOTNET_REPAIR_VERSION: u32 = 1;

pub const DOTNET_REPAIR_STATUS_IDLE: u32 = 0;
pub const DOTNET_REPAIR_STATUS_WALKING: u32 = 1;
pub const DOTNET_REPAIR_STATUS_CUTTING: u32 = 2;
pub const DOTNET_REPAIR_STATUS_COLLECTING: u32 = 3;
pub const DOTNET_REPAIR_STATUS_ABORTED: u32 = 4;
pub const DOTNET_REPAIR_STATUS_ERROR: u32 = 5;

/// Revision of the managed repair module. An app keeps a loaded module until it exits and the
/// runtime refuses a second assembly of the same name, so a changed module needs a new name and
/// its own channel to get into apps that still hold the old one. Bump this together with the
/// `AssemblyName` in `FocusGate.LeakRepair.csproj` and `Rev` in `SharedControl.cs`.
pub const DOTNET_REPAIR_REV: u32 = 2;

pub fn dotnet_repair_mapping_name(pid: u32) -> String {
    format!("Local\\FocusGate_DotNetRepair_r{DOTNET_REPAIR_REV}_{pid}")
}

pub fn dotnet_repair_wake_event_name(pid: u32) -> String {
    format!("Local\\FocusGate_DotNetRepair_Wake_r{DOTNET_REPAIR_REV}_{pid}")
}

/// Shared memory control block mapped by FocusGate and `FocusGate.LeakRepair` into
/// `Local\FocusGate_DotNetRepair_<pid>`. Exact 128-byte layout shared with C#.
#[repr(C, align(64))]
pub struct SharedDotNetRepairControl {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    pub request_seq: AtomicU64,
    pub completed_seq: AtomicU64,
    pub status: AtomicU32,
    pub abort_requested: AtomicU32,
    pub daemon_heartbeat_ms: AtomicU64,
    pub framework_flags: AtomicU32,
    pub last_closed_windows: AtomicU32,
    pub last_walked_objects: AtomicU64,
    pub last_edges_cut: AtomicU64,
    pub last_edges_skipped: AtomicU64,
    pub last_heap_before_bytes: AtomicU64,
    pub last_heap_after_bytes: AtomicU64,
    pub last_elapsed_ms: AtomicU64,
    pub last_max_ui_slice_ms: AtomicU64,
    pub total_repairs: AtomicU64,
    pub total_edges_cut: AtomicU64,
    pub daemon_pid: AtomicU32,
    pub _pad: AtomicU32,
}

impl SharedDotNetRepairControl {
    pub fn init(&self, now_ms: u64, daemon_pid: u32) {
        use std::sync::atomic::Ordering::Release;
        self.magic.store(DOTNET_REPAIR_MAGIC, Release);
        self.version.store(DOTNET_REPAIR_VERSION, Release);
        self.request_seq.store(0, Release);
        self.completed_seq.store(0, Release);
        self.status.store(DOTNET_REPAIR_STATUS_IDLE, Release);
        self.abort_requested.store(0, Release);
        self.daemon_heartbeat_ms.store(now_ms, Release);
        self.framework_flags.store(0, Release);
        self.last_closed_windows.store(0, Release);
        self.last_walked_objects.store(0, Release);
        self.last_edges_cut.store(0, Release);
        self.last_edges_skipped.store(0, Release);
        self.last_heap_before_bytes.store(0, Release);
        self.last_heap_after_bytes.store(0, Release);
        self.last_elapsed_ms.store(0, Release);
        self.last_max_ui_slice_ms.store(0, Release);
        self.total_repairs.store(0, Release);
        self.total_edges_cut.store(0, Release);
        self.daemon_pid.store(daemon_pid, Release);
        self._pad.store(0, Release);
    }
}

/// How often a frozen app with a live connection is woken so its keep-alive goes out on time.
/// Every keep-alive is late by up to this much; Discord's server drops the connection when two
/// keep-alives (41.25 s apart when on time) end up ~60 s apart.
pub const KEEP_ALIVE_WAKE_INTERVAL_MS: u64 = 12_000;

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
    /// Bitmask of `HOOK_FLAG_*` selecting which in-process hooks to install.
    pub hook_flags: AtomicU32,
    /// Set to 1 while the process is unfocused and eligible for memory-pressure signaling;
    /// immediately cleared to 0 on focus/hover so real Windows memory stats return instantly.
    pub mem_pressure_active: AtomicU32,
    /// Incrementing sequence number written by daemon to trigger a bounded Chromium/Electron/Gecko
    /// `GlobalMemoryStatusEx` critical memory-pressure pulse (real V8 GC + cache purge + MEM_DECOMMIT).
    pub mem_pressure_seq: AtomicU64,
    /// Telemetry: number of `GlobalMemoryStatusEx` pressure notifications delivered to the engine.
    pub mem_pressure_pulses: AtomicU64,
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
        self.hook_flags.store(HOOK_FLAG_DXGI, Release);
        self.mem_pressure_active.store(0, Release);
        self.mem_pressure_seq.store(0, Release);
        self.mem_pressure_pulses.store(0, Release);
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
    /// Optional keep-alive wake-up interval (ms) for frozen apps that hold a live connection
    /// (e.g. Discord): the app is resumed briefly every interval so its own keep-alive goes out
    /// and notifications arrive. Values above `KEEP_ALIVE_WAKE_INTERVAL_MS` are clamped to it.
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
    /// Compress cold memory of live browser tabs (and unfreezable Chromium renderers/extensions)
    /// in RAM while they keep running, restoring ahead of input. Opt-in (default `false`).
    #[serde(default)]
    pub compress_live_tabs: bool,
    /// Give the empty script-heap pages of running Chromium-family apps back to Windows. Nothing
    /// is stored and nothing goes to disk. On unless switched off.
    #[serde(default = "default_true")]
    pub release_empty_pages: bool,
    /// Enable graphics nullification hook (focusgate_gfx_hook.dll) for eligible apps.
    pub enable_gfx_hook: bool,
    /// While a full-screen app or an anti-cheat game has the focus, every other app's work on
    /// the graphics card waits behind it (GPU scheduling priority). Nothing stops drawing and
    /// the game itself is never touched. On unless switched off.
    #[serde(default = "default_true")]
    pub game_gets_gpu_first: bool,
    /// Only attach graphics hook to apps explicitly marked `allow_gfx_hook = true`.
    pub gfx_hook_allowlist_only: bool,
    /// Enable specialized Chromium/Electron/CEF/Gecko `BrowserMain` memory-pressure hook so
    /// unfocused browsers & Electron apps run their own V8 GC, cache eviction, and `MEM_DECOMMIT`
    /// across all children (including CIG sandboxes) without touching `pagefile.sys`.
    #[serde(default = "default_true")]
    pub enable_browser_mem_pressure: bool,
    /// Force a full garbage collection in unfocused .NET apps (ShareX, PowerToys, ...) once the
    /// user is idle. Opt-in: a forced collection is blocking (measured ~0.3 s of frozen UI thread
    /// on ShareX with a free CPU, longer when the app is short of CPU), and its global hotkeys do
    /// not respond meanwhile.
    #[serde(default)]
    pub enable_dotnet_gc: bool,
    /// Repair leaked closed-window object graphs inside unfocused .NET desktop apps (Avalonia,
    /// WPF, WinForms on .NET 8+ and .NET Framework 4.x) without restarting them. On unless
    /// switched off.
    #[serde(default = "default_true")]
    pub enable_dotnet_leak_repair: bool,
    /// Also compress Chromium's allocator pools (not only its script heaps) in frozen window
    /// processes of browsers and Electron/CEF apps, in RAM. Each freeze takes them only if no
    /// I/O completing meanwhile can be written into them: no thread of that process has I/O
    /// queued to it, or every one that does is a native addon reading into its own memory.
    #[serde(default = "default_true")]
    pub cryo_allocator_pools: bool,
    /// Minimum sustained disk/file I/O rate (bytes/sec) to treat an unfocused app as performing
    /// an active job (download, compile, export, extraction) and keep it unthrottled.
    #[serde(default = "default_io_work_threshold")]
    pub io_work_threshold_bytes_per_sec: u64,
    /// Keep active-job / I/O protection active for this long after work drops off (ms).
    #[serde(default = "default_work_holdoff_ms")]
    pub work_holdoff_ms: u64,
    /// Physical RAM load threshold (%) required before FocusGate calls `EmptyWorkingSet`.
    /// - `100` (default): Real RAM only — NEVER force-trim pages to compression/pagefile; uses
    ///   `MEMORY_PRIORITY_VERY_LOW` + CPU freeze + GPU/VRAM pause instead.
    /// - `50..=95` (e.g. `85`): Keep apps in real RAM below this %, only trim under high pressure.
    /// - `0`: Always trim unfocused apps (aggressive legacy mode for low-RAM PCs).
    #[serde(default = "default_ram_trim_pressure_pct")]
    pub ram_trim_pressure_pct: u8,
    /// Per-application policy overrides.
    pub app_rules: Vec<AppRule>,
}

fn default_io_work_threshold() -> u64 {
    1024 * 1024 // 1 MB/s sustained I/O
}

fn default_work_holdoff_ms() -> u64 {
    5_000
}

fn default_ram_trim_pressure_pct() -> u8 {
    100 // Real RAM only by default: zero forced disk/pagefile paging
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: EnforceMode::Full,
            api_enabled: true,
            api_port: 47621,
            poll_interval_ms: 250,
            throttle_delay_ms: 1_000,
            trim_delay_ms: 4_000,
            freeze_delay_ms: 8_000,
            bg_tab_freeze_delay_ms: 3_000,
            retrim_interval_ms: 60_000,
            audio_peak_threshold: 0.0002,
            audio_holdoff_ms: 4_500,
            respect_visible_windows: false,
            unfreeze_on_hover: true,
            manage_background_browser_tabs: true,
            compress_live_tabs: false,
            release_empty_pages: true,
            enable_gfx_hook: true,
            game_gets_gpu_first: true,
            gfx_hook_allowlist_only: true,
            enable_browser_mem_pressure: true,
            enable_dotnet_gc: false,
            enable_dotnet_leak_repair: true,
            cryo_allocator_pools: true,
            io_work_threshold_bytes_per_sec: default_io_work_threshold(),
            work_holdoff_ms: default_work_holdoff_ms(),
            ram_trim_pressure_pct: default_ram_trim_pressure_pct(),
            app_rules: Vec::new(),
        }
    }
}

impl PolicyConfig {
    /// Working-set trimming pushed memory to the pagefile and was removed as a feature. Settings
    /// that reach a running governor from a file or the API go through here, so an old value can
    /// never switch it back on.
    pub fn keep_memory_in_ram(mut self) -> Self {
        self.ram_trim_pressure_pct = default_ram_trim_pressure_pct();
        self
    }

    pub fn find_rule(&self, exe_name: &str) -> Option<&AppRule> {
        let lower = exe_name.to_ascii_lowercase();
        self.app_rules
            .iter()
            .find(|r| r.exe.eq_ignore_ascii_case(&lower))
    }
}

/// Identified anti-cheat runtime protecting a process (detected read-only without injection).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AntiCheatKind {
    BattlEye,
    EasyAntiCheat,
    RobloxHyperion,
    Vanguard,
    Other,
}

impl AntiCheatKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::BattlEye => "BattlEye",
            Self::EasyAntiCheat => "Easy Anti-Cheat",
            Self::RobloxHyperion => "Roblox Hyperion",
            Self::Vanguard => "Riot Vanguard",
            Self::Other => "Anti-Cheat",
        }
    }
}

/// Detects anti-cheat processes and anti-cheat-launched games strictly from process and parent
/// executable names — zero handles opened, zero injection.
pub fn detect_anticheat_by_name(
    exe_name: &str,
    parent_exe_name: Option<&str>,
) -> Option<AntiCheatKind> {
    fn classify_single(name: &str) -> Option<AntiCheatKind> {
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "beservice.exe" | "beservice_x64.exe" | "bedaisy.exe")
            || lower.ends_with("_be.exe")
            || lower.starts_with("battleye")
        {
            return Some(AntiCheatKind::BattlEye);
        }
        if lower.starts_with("easyanticheat")
            || lower == "start_protected_game.exe"
            || lower.ends_with("_eac.exe")
            || lower.ends_with("_eac_eos.exe")
            || lower.contains("_eac_")
        {
            return Some(AntiCheatKind::EasyAntiCheat);
        }
        if matches!(
            lower.as_str(),
            "robloxplayerbeta.exe" | "robloxplayerlauncher.exe"
        ) {
            return Some(AntiCheatKind::RobloxHyperion);
        }
        if matches!(lower.as_str(), "vgc.exe" | "vgtray.exe") {
            return Some(AntiCheatKind::Vanguard);
        }
        if matches!(lower.as_str(), "pnbstrb.exe" | "gameguard.des" | "sguard64.exe")
            || lower.starts_with("faceit")
            || lower.starts_with("eaanticheat")
            || lower.starts_with("mhyprot")
            || lower.starts_with("hoyokprotect")
            || lower.starts_with("xigncode")
            || lower.starts_with("blackcipher")
            || lower.starts_with("nexongamesecurity")
        {
            return Some(AntiCheatKind::Other);
        }
        None
    }

    classify_single(exe_name).or_else(|| parent_exe_name.and_then(classify_single))
}

fn is_generic_library_boundary(dir: &std::path::Path) -> bool {
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "program files"
            | "program files (x86)"
            | "programdata"
            | "windows"
            | "users"
            | "appdata"
            | "local"
            | "roaming"
            | "temp"
            | "steamapps"
            | "common"
            | "games"
            | "epic games"
            | "riot games"
            | "xboxgames"
            | "windowsapps"
            | "versions"
    )
}

/// Read-only on-disk anti-cheat detection for BattlEye, Easy Anti-Cheat, Roblox Hyperion,
/// and other kernel anti-cheats. Inspects only files/subfolders adjacent to `exe_path`
/// (up to 3 ancestor levels, stopping at generic library roots) — NEVER opens the process
/// with invasive access rights and NEVER injects anything.
pub fn detect_anticheat_on_disk(exe_path: &str) -> Option<AntiCheatKind> {
    if exe_path.is_empty() {
        return None;
    }
    let clean = exe_path.strip_prefix(r"\\?\").unwrap_or(exe_path);
    let path = std::path::Path::new(clean);
    let mut cur = path.parent()?;

    for depth in 0..=3 {
        if is_generic_library_boundary(cur) {
            break;
        }
        if let Ok(entries) = std::fs::read_dir(cur) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                // Roblox Hyperion is compiled into RobloxPlayerBeta.dll right next to the client exe.
                if depth == 0
                    && matches!(
                        name.as_str(),
                        "robloxplayerbeta.dll" | "robloxplayerbeta.exe"
                    )
                {
                    return Some(AntiCheatKind::RobloxHyperion);
                }
                // BattlEye folder or binaries (e.g. Game\BattlEye\BEClient_x64.dll, Game_BE.exe).
                if name == "battleye"
                    || name.starts_with("beclient")
                    || name.starts_with("beservice")
                    || name.ends_with("_be.exe")
                {
                    return Some(AntiCheatKind::BattlEye);
                }
                // Easy Anti-Cheat / EOS folder or binaries (e.g. EasyAntiCheat\, start_protected_game.exe).
                if name == "easyanticheat"
                    || name == "easyanticheat_eos"
                    || name.starts_with("easyanticheat")
                    || name == "start_protected_game.exe"
                    || name.ends_with("_eac.exe")
                    || name.ends_with("_eac_eos.exe")
                {
                    return Some(AntiCheatKind::EasyAntiCheat);
                }
                // Riot Vanguard / other kernel anti-cheats.
                if name == "vgk.sys" {
                    return Some(AntiCheatKind::Vanguard);
                }
                if matches!(
                    name.as_str(),
                    "eaanticheat"
                        | "gameguard"
                        | "xigncode"
                        | "blackcipher"
                        | "nprotect"
                        | "ace-base"
                ) || name.starts_with("eaanticheat.")
                    || name.starts_with("hoyokprotect")
                    || name.starts_with("mhyprot")
                    || name == "sguard64.exe"
                {
                    return Some(AntiCheatKind::Other);
                }
            }
        }
        cur = cur.parent()?;
    }

    None
}

/// Kernel anti-cheat / DRM companion processes that FocusGate must never touch or inject into.
pub fn is_anticheat_exe(exe_name: &str) -> bool {
    detect_anticheat_by_name(exe_name, None).is_some()
}

/// Returns true when `exe_path` points to a Windows OS / shell binary inside `%SystemRoot%`
/// (`System32`, `SysWOW64`, `SystemApps`, `ImmersiveControlPanel`, `WinSxS`, `servicing`, or
/// `%SystemRoot%\explorer.exe`).
pub fn is_windows_os_path(exe_path: &str) -> bool {
    if exe_path.is_empty() {
        return false;
    }
    let normalized = exe_path.replace('/', "\\").to_ascii_lowercase();
    let clean = normalized.strip_prefix(r"\\?\").unwrap_or(&normalized);
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .replace('/', "\\")
        .to_ascii_lowercase();
    let prefix = if sys_root.ends_with('\\') {
        sys_root
    } else {
        format!("{sys_root}\\")
    };
    let Some(rel) = clean.strip_prefix(&prefix) else {
        return false;
    };
    rel == "explorer.exe"
        || rel.starts_with("system32\\")
        || rel.starts_with("syswow64\\")
        || rel.starts_with("systemapps\\")
        || rel.starts_with("immersivecontrolpanel\\")
        || rel.starts_with("winsxs\\")
        || rel.starts_with("servicing\\")
}

/// Structural safety check for OS, Session 0 service, FocusGate self, and anti-cheat processes
/// that FocusGate must never throttle, trim, suspend, or inject into.
pub fn is_protected_system_process(
    exe_name: &str,
    exe_path: &str,
    session_id: Option<u32>,
) -> bool {
    if session_id == Some(0) {
        return true;
    }
    let lower = exe_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "system"
            | "registry"
            | "secure system"
            | "memory compression"
            | "focusgate.exe"
            | "focusgate-ui.exe"
    ) {
        return true;
    }
    is_anticheat_exe(&lower) || is_windows_os_path(exe_path)
}
