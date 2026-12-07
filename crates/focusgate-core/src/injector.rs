use anyhow::{bail, Context, Result};
use focusgate_shared::is_protected_system_exe;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, IsWow64Process, OpenProcess, WaitForSingleObject,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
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

/// Safely injects `focusgate_gfx_hook.dll` into an explicitly permitted 64-bit user-mode
/// graphics/UI process. Never touches protected OS processes, anti-cheat processes,
/// CIG-sandboxed processes, or 32-bit targets.
pub fn inject_dll_safe(pid: u32, exe_name: &str, dll_path: &Path) -> Result<()> {
    if is_protected_system_exe(exe_name) {
        bail!("refusing to inject into protected executable {exe_name}");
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
        let access = PROCESS_CREATE_THREAD
            | PROCESS_QUERY_INFORMATION
            | PROCESS_VM_OPERATION
            | PROCESS_VM_WRITE
            | PROCESS_VM_READ;
        let hproc = OpenProcess(access, 0, pid);
        if hproc.is_null() {
            bail!("OpenProcess denied for pid {pid} ({exe_name})");
        }

        // Verify target matches our native x64 architecture (not WOW64 32-bit).
        let mut is_wow64: i32 = 0;
        if IsWow64Process(hproc, &mut is_wow64) == 0 || is_wow64 != 0 {
            CloseHandle(hproc);
            bail!("skipping non-x64 target pid {pid} ({exe_name})");
        }

        // Skip processes with Code Integrity Guard (e.g. Chrome sandboxed GPU) cleanly before
        // ever calling CreateRemoteThread.
        if has_cig_microsoft_only_policy(hproc) {
            CloseHandle(hproc);
            bail!("skipping CIG-protected sandbox pid {pid} ({exe_name})");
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
