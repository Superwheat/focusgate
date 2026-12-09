use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LoadLibraryW,
};
use windows_sys::Win32::System::Threading::{CreateThread, GetCurrentProcess};

const DLL_PROCESS_ATTACH: u32 = 1;

static SELF_MODULE: AtomicUsize = AtomicUsize::new(0);
static BOOTSTRAP_STARTED: AtomicBool = AtomicBool::new(false);

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const CLSID_CLR_META_HOST: Guid = Guid {
    data1: 0x9280188d,
    data2: 0x0e8e,
    data3: 0x4867,
    data4: [0xb3, 0x0c, 0x7f, 0xa8, 0x38, 0x84, 0xe8, 0xde],
};

const IID_ICLR_META_HOST: Guid = Guid {
    data1: 0xd332db9e,
    data2: 0xb9b3,
    data3: 0x4125,
    data4: [0x82, 0x07, 0xa1, 0x48, 0x84, 0xf5, 0x32, 0x16],
};

const IID_ICLR_RUNTIME_INFO: Guid = Guid {
    data1: 0xbd39d1d2,
    data2: 0xba2f,
    data3: 0x486a,
    data4: [0x89, 0xb0, 0xb4, 0xb0, 0xcb, 0x46, 0x68, 0x91],
};

const CLSID_CLR_RUNTIME_HOST: Guid = Guid {
    data1: 0x90f1a06e,
    data2: 0x7712,
    data3: 0x4762,
    data4: [0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02],
};

const IID_ICLR_RUNTIME_HOST: Guid = Guid {
    data1: 0x90f1a06c,
    data2: 0x7712,
    data3: 0x4762,
    data4: [0x86, 0xb5, 0x7a, 0x5e, 0xba, 0x6b, 0xdb, 0x02],
};

type ClrCreateInstanceFn = unsafe extern "system" fn(
    clsid: *const Guid,
    riid: *const Guid,
    pp_interface: *mut *mut c_void,
) -> i32;

type QueryInterfaceFn = unsafe extern "system" fn(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32;

type ReleaseFn = unsafe extern "system" fn(this: *mut c_void) -> u32;

type EnumerateLoadedRuntimesFn = unsafe extern "system" fn(
    this: *mut c_void,
    hnd_process: HANDLE,
    pp_enumerator: *mut *mut c_void,
) -> i32;

type EnumNextFn = unsafe extern "system" fn(
    this: *mut c_void,
    celt: u32,
    rgelt: *mut *mut c_void,
    pcelt_fetched: *mut u32,
) -> i32;

type GetVersionStringFn = unsafe extern "system" fn(
    this: *mut c_void,
    pwz_buffer: *mut u16,
    pcch_buffer: *mut u32,
) -> i32;

type GetInterfaceFn = unsafe extern "system" fn(
    this: *mut c_void,
    rclsid: *const Guid,
    riid: *const Guid,
    pp_unk: *mut *mut c_void,
) -> i32;

type ExecuteInDefaultAppDomainFn = unsafe extern "system" fn(
    this: *mut c_void,
    pwz_assembly_path: *const u16,
    pwz_type_name: *const u16,
    pwz_method_name: *const u16,
    pwz_argument: *const u16,
    p_return_value: *mut u32,
) -> i32;

#[inline]
unsafe fn vtbl_slot(obj: *mut c_void, idx: usize) -> *const c_void {
    let vtbl = *(obj as *const *const *const c_void);
    *vtbl.add(idx)
}

#[inline]
unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let f: ReleaseFn = std::mem::transmute(vtbl_slot(obj, 2));
        f(obj);
    }
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn resolve_managed_dll_path() -> Option<Vec<u16>> {
    let hmod = SELF_MODULE.load(Ordering::Acquire) as HMODULE;
    if hmod.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let len = GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let self_path = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    let dir = self_path.parent()?;
    let managed = dir.join("FocusGate.LeakRepair.net4.dll");
    if !managed.exists() {
        return None;
    }
    Some(wide_nul(&managed.to_string_lossy()))
}

unsafe extern "system" fn bootstrap_thread(_param: *mut c_void) -> u32 {
    let Some(managed_path) = resolve_managed_dll_path() else {
        return 1;
    };

    let mscoree_w = wide_nul("mscoree.dll");
    let mut hmscoree = GetModuleHandleW(mscoree_w.as_ptr());
    if hmscoree.is_null() {
        hmscoree = LoadLibraryW(mscoree_w.as_ptr());
    }
    if hmscoree.is_null() {
        return 2;
    }

    let Some(proc_addr) = GetProcAddress(hmscoree, b"CLRCreateInstance\0".as_ptr()) else {
        return 3;
    };
    let clr_create: ClrCreateInstanceFn = std::mem::transmute(proc_addr);

    let mut meta_host: *mut c_void = std::ptr::null_mut();
    let hr = clr_create(&CLSID_CLR_META_HOST, &IID_ICLR_META_HOST, &mut meta_host);
    if hr < 0 || meta_host.is_null() {
        return 4;
    }

    let enum_fn: EnumerateLoadedRuntimesFn = std::mem::transmute(vtbl_slot(meta_host, 6));
    let mut enumerator: *mut c_void = std::ptr::null_mut();
    let hr = enum_fn(meta_host, GetCurrentProcess(), &mut enumerator);
    if hr < 0 || enumerator.is_null() {
        com_release(meta_host);
        return 5;
    }

    let next_fn: EnumNextFn = std::mem::transmute(vtbl_slot(enumerator, 3));
    let type_name = wide_nul("FocusGate.LeakRepair.Bootstrap");
    let method_name = wide_nul("Initialize");
    let empty_arg = wide_nul("");

    loop {
        let mut unk: *mut c_void = std::ptr::null_mut();
        let mut fetched: u32 = 0;
        let hr = next_fn(enumerator, 1, &mut unk, &mut fetched);
        if hr != 0 || fetched == 0 || unk.is_null() {
            break;
        }

        let qi: QueryInterfaceFn = std::mem::transmute(vtbl_slot(unk, 0));
        let mut rt_info: *mut c_void = std::ptr::null_mut();
        let qi_hr = qi(unk, &IID_ICLR_RUNTIME_INFO, &mut rt_info);
        com_release(unk);
        if qi_hr < 0 || rt_info.is_null() {
            continue;
        }

        let get_ver: GetVersionStringFn = std::mem::transmute(vtbl_slot(rt_info, 3));
        let mut ver_buf = [0u16; 64];
        let mut ver_len: u32 = ver_buf.len() as u32;
        let ver_hr = get_ver(rt_info, ver_buf.as_mut_ptr(), &mut ver_len);
        let is_v4 = ver_hr >= 0 && ver_len >= 2 && ver_buf[0] == b'v' as u16 && ver_buf[1] == b'4' as u16;

        if is_v4 {
            let get_iface: GetInterfaceFn = std::mem::transmute(vtbl_slot(rt_info, 9));
            let mut host: *mut c_void = std::ptr::null_mut();
            let iface_hr = get_iface(
                rt_info,
                &CLSID_CLR_RUNTIME_HOST,
                &IID_ICLR_RUNTIME_HOST,
                &mut host,
            );
            if iface_hr >= 0 && !host.is_null() {
                let exec_fn: ExecuteInDefaultAppDomainFn = std::mem::transmute(vtbl_slot(host, 11));
                let mut ret_val: u32 = 0;
                let _ = exec_fn(
                    host,
                    managed_path.as_ptr(),
                    type_name.as_ptr(),
                    method_name.as_ptr(),
                    empty_arg.as_ptr(),
                    &mut ret_val,
                );
                com_release(host);
                com_release(rt_info);
                break;
            }
        }

        com_release(rt_info);
    }

    com_release(enumerator);
    com_release(meta_host);
    0
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> i32 {
    if fdw_reason == DLL_PROCESS_ATTACH {
        let _ = DisableThreadLibraryCalls(hinst_dll);
        SELF_MODULE.store(hinst_dll as usize, Ordering::Release);
        if BOOTSTRAP_STARTED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let hthread = CreateThread(
                std::ptr::null(),
                0,
                Some(bootstrap_thread),
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            );
            if !hthread.is_null() {
                CloseHandle(hthread);
            }
        }
    }
    1
}
