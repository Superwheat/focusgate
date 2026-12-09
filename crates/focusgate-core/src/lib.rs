pub mod addon_io;
pub mod api;
pub mod audio;
pub mod control;
pub mod cryo;
pub mod dotnet_repair;
pub mod empty_release;
pub mod engine;
pub mod engine_patch;
pub mod injector;
pub mod ipc_wake;
pub mod live_cryo;
pub mod process;
pub mod usage;
pub mod window;

use focusgate_shared::PolicyConfig;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Canonical persistent config path: `%LOCALAPPDATA%\focusgate\config.toml`.
pub fn default_config_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("focusgate").join("config.toml")
}

/// Loads `PolicyConfig` from `explicit` if given, else `%LOCALAPPDATA%\focusgate\config.toml`,
/// else `./focusgate.toml`, else `PolicyConfig::default()`.
pub fn load_persistent_config(explicit: Option<&Path>) -> (PolicyConfig, PathBuf) {
    if let Some(p) = explicit {
        if let Ok(text) = std::fs::read_to_string(p) {
            if let Ok(cfg) = toml::from_str::<PolicyConfig>(&text) {
                return (cfg.keep_memory_in_ram(), p.to_path_buf());
            }
        }
        return (PolicyConfig::default(), p.to_path_buf());
    }

    let user_path = default_config_path();
    if user_path.exists() {
        if let Ok(text) = std::fs::read_to_string(&user_path) {
            if let Ok(cfg) = toml::from_str::<PolicyConfig>(&text) {
                return (cfg.keep_memory_in_ram(), user_path);
            }
        }
    }

    let local = PathBuf::from("focusgate.toml");
    if local.exists() {
        if let Ok(text) = std::fs::read_to_string(&local) {
            if let Ok(cfg) = toml::from_str::<PolicyConfig>(&text) {
                return (cfg.keep_memory_in_ram(), user_path);
            }
        }
    }

    (PolicyConfig::default(), user_path)
}

/// Atomically writes `PolicyConfig` to disk so mode, toggles, timings, and per-app rules
/// survive every restart cleanly.
pub fn save_persistent_config(path: &Path, cfg: &PolicyConfig) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = toml::to_string_pretty(cfg)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Collects the current process ID and its parent shell chain so FocusGate never freezes
/// itself or the terminal running it.
pub fn collect_self_protected_pids(procs: &process::ProcessSnapshot) -> HashSet<u32> {
    let mut set = HashSet::new();
    let mut cur = std::process::id();
    set.insert(cur);
    for _ in 0..8 {
        if let Some(info) = procs.by_pid.get(&cur) {
            if info.parent_pid != 0 && set.insert(info.parent_pid) {
                cur = info.parent_pid;
                continue;
            }
        }
        break;
    }
    set
}

const STARTUP_RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const STARTUP_VALUE_NAME: &str = "FocusGate";

/// Returns true if FocusGate is registered under `HKCU\...\Run` to launch at Windows sign-in.
pub fn is_start_with_windows_enabled() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };
    unsafe {
        let subkey: Vec<u16> = STARTUP_RUN_KEY.encode_utf16().chain(std::iter::once(0)).collect();
        let name: Vec<u16> = STARTUP_VALUE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let mut data_len: u32 = 0;
        let status = RegQueryValueExW(
            hkey,
            name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut data_len,
        );
        RegCloseKey(hkey);
        status == 0 && data_len > 0
    }
}

/// Registers or removes the current FocusGate executable from Windows user startup (`HKCU\...\Run`).
pub fn set_start_with_windows_enabled(enable: bool) -> anyhow::Result<()> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };
    unsafe {
        let subkey: Vec<u16> = STARTUP_RUN_KEY.encode_utf16().chain(std::iter::once(0)).collect();
        let name: Vec<u16> = STARTUP_VALUE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let open_status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        );
        if open_status != 0 {
            anyhow::bail!("RegOpenKeyExW failed with code {open_status}");
        }
        let result = if enable {
            let exe = std::env::current_exe()?;
            let cmd = format!("\"{}\"", exe.display());
            let wide: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
            let status = RegSetValueExW(
                hkey,
                name.as_ptr(),
                0,
                REG_SZ,
                wide.as_ptr() as *const u8,
                (wide.len() * 2) as u32,
            );
            if status != 0 {
                Err(anyhow::anyhow!("RegSetValueExW failed with code {status}"))
            } else {
                Ok(())
            }
        } else {
            let status = RegDeleteValueW(hkey, name.as_ptr());
            // ERROR_FILE_NOT_FOUND (2) means already removed.
            if status != 0 && status != 2 {
                Err(anyhow::anyhow!("RegDeleteValueW failed with code {status}"))
            } else {
                Ok(())
            }
        };
        RegCloseKey(hkey);
        result
    }
}
