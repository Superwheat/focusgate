use anyhow::{bail, Context, Result};
use focusgate_shared::{
    detect_anticheat_by_name, detect_anticheat_on_disk, is_protected_system_process,
};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumProcessModulesEx, K32GetModuleBaseNameW, LIST_MODULES_64BIT,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, IsWow64Process, OpenProcess, WaitForSingleObject,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

type GetProcessMitigationPolicyFn = unsafe extern "system" fn(
    hprocess: HANDLE,
    mitigation_policy: u32,
    lpbuffer: *mut c_void,
    dwlength: usize,
) -> i32;

const PROCESS_SIGNATURE_POLICY: u32 = 8;

/// Returns true if the target process enforces Code Integrity Guard (MicrosoftSignedOnly),
/// e.g. Chromium's sandboxed GPU process, where unsigned DLL injection is blocked by the OS.
unsafe fn has_cig_microsoft_only_policy(hproc: HANDLE) -> bool {
    static FN: std::sync::OnceLock<Option<GetProcessMitigationPolicyFn>> =
        std::sync::OnceLock::new();
    let Some(get_policy) = *FN.get_or_init(|| {
        let k32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let hk32 = GetModuleHandleW(k32.as_ptr());
        if hk32.is_null() {
            return None;
        }
        let p = GetProcAddress(hk32, b"GetProcessMitigationPolicy\0".as_ptr())?;
        Some(std::mem::transmute::<_, GetProcessMitigationPolicyFn>(p))
    }) else {
        return false;
    };

    let mut flags: u32 = 0;
    let ok = get_policy(
        hproc,
        PROCESS_SIGNATURE_POLICY,
        &mut flags as *mut u32 as *mut c_void,
        std::mem::size_of::<u32>(),
    );
    // Bit 0 = MicrosoftSignedOnly, Bit 1 = StoreSignedOnly.
    ok != 0 && (flags & 0x3) != 0
}

fn is_anticheat_module_name(name_lower: &str) -> bool {
    const AC_PATTERNS: &[&str] = &[
        "easyanticheat",
        "beclient",
        "battleye",
        "robloxplayerbeta.dll",
        "vgk",
        "vanguard",
        "faceit",
        "byfron",
        "hyperion",
        "anticheat",
        "xigncode",
        "gameguard",
        "mhyprot",
        "hoyokprotect",
        "fairfight",
        "ricochet",
        "nprotect",
        "pnbstr",
        "blackcipher",
    ];
    AC_PATTERNS.iter().any(|pat| name_lower.contains(pat))
}

/// Inspects loaded 64-bit modules of `hproc` to verify that `dxgi.dll` is actually loaded and no
/// known anti-cheat module is present before attempting injection.
unsafe fn inspect_target_modules(hproc: HANDLE) -> (bool, Option<String>) {
    let mut modules: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
    let mut needed: u32 = 0;
    let ok = K32EnumProcessModulesEx(
        hproc,
        modules.as_mut_ptr(),
        (modules.len() * std::mem::size_of::<HMODULE>()) as u32,
        &mut needed,
        LIST_MODULES_64BIT,
    );
    if ok == 0 {
        return (false, None);
    }
    let count = (needed as usize / std::mem::size_of::<HMODULE>()).min(modules.len());
    let mut has_dxgi = false;
    let mut name_buf = [0u16; 260];
    for &hmod in &modules[..count] {
        let len = K32GetModuleBaseNameW(hproc, hmod, name_buf.as_mut_ptr(), name_buf.len() as u32);
        if len == 0 {
            continue;
        }
        let lower = String::from_utf16_lossy(&name_buf[..len as usize]).to_ascii_lowercase();
        if is_anticheat_module_name(&lower) {
            return (false, Some(lower));
        }
        if lower == "dxgi.dll" {
            has_dxgi = true;
        }
    }
    (has_dxgi, None)
}

/// Safely injects `focusgate_gfx_hook.dll` into an eligible 64-bit user-mode graphics/UI process.
/// Uses a strict three-stage least-privilege sequence so BattlEye, Easy Anti-Cheat, Roblox Hyperion,
/// Vanguard, OS, and CIG targets are rejected BEFORE ever requesting `PROCESS_VM_WRITE` or
/// `PROCESS_CREATE_THREAD` (and before any injection occurs).
pub fn inject_dll_safe(pid: u32, exe_name: &str, dll_path: &Path, require_dxgi: bool) -> Result<()> {
    if let Some(ac) = detect_anticheat_by_name(exe_name, None) {
        bail!(
            "refusing to inject into {} process {exe_name}",
            ac.label()
        );
    }
    let abs_path = dll_path
        .canonicalize()
        .with_context(|| format!("resolving hook DLL path {}", dll_path.display()))?;
    // Strip extended-length prefix (\\?\) so LoadLibraryW handles it uniformly.
    let path_str = abs_path.to_string_lossy();
    let clean_path = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
    let wide_path: Vec<u16> = std::ffi::OsStr::new(clean_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let byte_len = wide_path.len() * std::mem::size_of::<u16>();

    unsafe {
        let session_id = crate::process::query_process_session_id(pid);
        if session_id == Some(0) {
            bail!("refusing to inject into Session 0 process pid {pid} ({exe_name})");
        }

        // Stage 1 (zero invasive rights): open ONLY PROCESS_QUERY_LIMITED_INFORMATION to verify
        // OS path, on-disk BattlEye / EAC / Roblox Hyperion markers, x64 arch, and CIG policy.
        let hquery = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hquery.is_null() {
            bail!("OpenProcess(QUERY_LIMITED) denied for pid {pid} ({exe_name})");
        }
        let exe_path = crate::process::query_full_image_path(hquery).unwrap_or_default();
        if is_protected_system_process(exe_name, &exe_path, session_id) {
            CloseHandle(hquery);
            bail!("refusing to inject into protected OS/system process pid {pid} ({exe_name})");
        }
        if let Some(ac) = detect_anticheat_on_disk(&exe_path) {
            CloseHandle(hquery);
            bail!(
                "refusing to inject into {} protected game pid {pid} ({exe_name})",
                ac.label()
            );
        }

        let mut is_wow64: i32 = 0;
        if IsWow64Process(hquery, &mut is_wow64) == 0 || is_wow64 != 0 {
            CloseHandle(hquery);
            bail!("skipping non-x64 target pid {pid} ({exe_name})");
        }
        if has_cig_microsoft_only_policy(hquery) {
            CloseHandle(hquery);
            bail!("skipping CIG-protected sandbox pid {pid} ({exe_name})");
        }
        CloseHandle(hquery);

        // Stage 2 (read-only module check): verify dxgi.dll is loaded and no anti-cheat DLL
        // is present BEFORE ever opening PROCESS_VM_WRITE or PROCESS_CREATE_THREAD.
        let hread = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if hread.is_null() {
            bail!("OpenProcess(VM_READ) denied for pid {pid} ({exe_name})");
        }
        let (has_dxgi, ac_module) = inspect_target_modules(hread);
        CloseHandle(hread);
        if let Some(ac) = ac_module {
            bail!("refusing to inject into anti-cheat guarded pid {pid} ({exe_name}, module {ac})");
        }
        if require_dxgi && !has_dxgi {
            bail!("skipping non-DXGI target pid {pid} ({exe_name})");
        }

        // Stage 3: all read-only & anti-cheat gates passed; open injection handle.
        let access = PROCESS_CREATE_THREAD
            | PROCESS_QUERY_INFORMATION
            | PROCESS_VM_OPERATION
            | PROCESS_VM_WRITE;
        let hproc = OpenProcess(access, 0, pid);
        if hproc.is_null() {
            bail!("OpenProcess denied for pid {pid} ({exe_name})");
        }

        let k32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let hk32 = GetModuleHandleW(k32.as_ptr());
        if hk32.is_null() {
            CloseHandle(hproc);
            bail!("GetModuleHandleW(kernel32.dll) failed");
        }
        let load_lib = GetProcAddress(hk32, b"LoadLibraryW\0".as_ptr());
        let Some(load_lib_fn) = load_lib else {
            CloseHandle(hproc);
            bail!("GetProcAddress(LoadLibraryW) failed");
        };

        let remote_buf = VirtualAllocEx(
            hproc,
            std::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_buf.is_null() {
            CloseHandle(hproc);
            bail!("VirtualAllocEx failed for pid {pid}");
        }

        let mut written: usize = 0;
        let write_ok = WriteProcessMemory(
            hproc,
            remote_buf,
            wide_path.as_ptr() as *const c_void,
            byte_len,
            &mut written,
        );
        if write_ok == 0 || written != byte_len {
            VirtualFreeEx(hproc, remote_buf, 0, MEM_RELEASE);
            CloseHandle(hproc);
            bail!("WriteProcessMemory failed for pid {pid}");
        }

        let start_routine: unsafe extern "system" fn(*mut c_void) -> u32 =
            std::mem::transmute(load_lib_fn);
        let hthread = CreateRemoteThread(
            hproc,
            std::ptr::null(),
            0,
            Some(start_routine),
            remote_buf,
            0,
            std::ptr::null_mut(),
        );
        if hthread.is_null() {
            VirtualFreeEx(hproc, remote_buf, 0, MEM_RELEASE);
            CloseHandle(hproc);
            bail!("CreateRemoteThread failed for pid {pid}");
        }

        let wait = WaitForSingleObject(hthread, 2_000);
        let mut exit_code: u32 = 0;
        if wait == WAIT_OBJECT_0 {
            let _ = GetExitCodeThread(hthread, &mut exit_code);
            // Only free the remote path string AFTER LoadLibraryW has definitively returned!
            // If wait timed out, do NOT free remote_buf so a late thread can never UAF.
            VirtualFreeEx(hproc, remote_buf, 0, MEM_RELEASE);
        }
        CloseHandle(hthread);
        CloseHandle(hproc);

        if wait != WAIT_OBJECT_0 {
            bail!("LoadLibraryW remote thread timed out for pid {pid}");
        }
        if exit_code == 0 {
            bail!("LoadLibraryW returned NULL in pid {pid} ({exe_name})");
        }
    }

    Ok(())
}
