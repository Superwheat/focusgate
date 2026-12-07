use focusgate_shared::{
    control_mapping_name, wake_event_name, GfxGateMode, SharedProcessControl, SHARED_MEM_MAGIC,
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::{Interface, HRESULT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDeviceAndSwapChain, ID3D11Device, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_SDK_VERSION,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_DESC, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIDevice3, IDXGIFactory2, IDXGISwapChain, IDXGISwapChain1, DXGI_PRESENT_PARAMETERS,
    DXGI_PRESENT_TEST, DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC, DXGI_SWAP_CHAIN_DESC1,
    DXGI_SWAP_EFFECT_DISCARD, DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL,
    DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HMODULE, HWND, LPARAM, LRESULT, WAIT_OBJECT_0, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, FreeLibraryAndExitThread,
};
use windows_sys::Win32::System::Memory::{
    MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, VirtualProtect, FILE_MAP_ALL_ACCESS,
    MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetCurrentProcessId, OpenEventW, Sleep, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassW, UnregisterClassW, WNDCLASSW,
    WS_OVERLAPPEDWINDOW,
};

const DXGI_STATUS_OCCLUDED: i32 = 0x087A_0001;
const S_OK: i32 = 0;
const EVENT_SYNCHRONIZE: u32 = 0x0010_0000;
const HEARTBEAT_FAILOPEN_MS: u64 = 10_000;
const VTABLE_IDX_PRESENT: usize = 8;
const VTABLE_IDX_PRESENT1: usize = 22;

type PresentFn = unsafe extern "system" fn(*mut c_void, u32, u32) -> i32;
type Present1Fn =
    unsafe extern "system" fn(*mut c_void, u32, u32, *const DXGI_PRESENT_PARAMETERS) -> i32;

struct HookSlot {
    present_vtable: AtomicUsize,
    present1_vtable: AtomicUsize,
    orig_present: AtomicUsize,
    orig_present1: AtomicUsize,
}

impl HookSlot {
    const fn new() -> Self {
        Self {
            present_vtable: AtomicUsize::new(0),
            present1_vtable: AtomicUsize::new(0),
            orig_present: AtomicUsize::new(0),
            orig_present1: AtomicUsize::new(0),
        }
    }
}

// Slot 0 = Legacy Blt HWND SwapChain; Slot 1 = DirectComposition SwapChain; Slot 2 = Flip-Discard HWND SwapChain (Studio/Modern D3D11).
static SLOTS: [HookSlot; 3] = [HookSlot::new(), HookSlot::new(), HookSlot::new()];
static SHARED_CTRL: AtomicPtr<SharedProcessControl> = AtomicPtr::new(std::ptr::null_mut());
static MAPPING_HANDLE: AtomicUsize = AtomicUsize::new(0);
static WAKE_EVENT: AtomicUsize = AtomicUsize::new(0);
static DLL_HMODULE: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_HOOK_CALLS: AtomicU32 = AtomicU32::new(0);
static INITIALIZED: AtomicBool = AtomicBool::new(false);

struct HookCallGuard;
impl HookCallGuard {
    fn enter() -> Self {
        ACTIVE_HOOK_CALLS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}
impl Drop for HookCallGuard {
    fn drop(&mut self) {
        ACTIVE_HOOK_CALLS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst: HMODULE,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    match reason {
        DLL_PROCESS_ATTACH => {
            DLL_HMODULE.store(hinst as usize, Ordering::Release);
            DisableThreadLibraryCalls(hinst);
            let t = CreateThread(
                std::ptr::null(),
                0,
                Some(init_hook_thread),
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            );
            if !t.is_null() {
                CloseHandle(t);
            }
        }
        DLL_PROCESS_DETACH => {
            uninstall_hooks();
            close_shared_ipc();
        }
        _ => {}
    }
    1
}

unsafe extern "system" fn init_hook_thread(_param: *mut c_void) -> u32 {
    if INITIALIZED.swap(true, Ordering::AcqRel) {
        return 0;
    }

    if !open_shared_ipc() {
        let hmod = DLL_HMODULE.load(Ordering::Acquire) as HMODULE;
        if !hmod.is_null() {
            FreeLibraryAndExitThread(hmod, 0);
        }
        return 0;
    }

    let hooked_any = install_dxgi_vtable_hooks();
    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if !ctrl_ptr.is_null() {
        let ctrl = &*ctrl_ptr;
        ctrl.hook_attached
            .store(if hooked_any { 1 } else { 0 }, Ordering::Release);
    }

    // Watch for instant unload signal (shutdown_requested == 1) or daemon death (> 15s no heartbeat).
    loop {
        let wake = WAKE_EVENT.load(Ordering::Acquire) as HANDLE;
        if !wake.is_null() {
            let _ = WaitForSingleObject(wake, 200);
        } else {
            Sleep(200);
        }

        let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
        if ctrl_ptr.is_null() {
            break;
        }
        let ctrl = &*ctrl_ptr;
        let shutdown = ctrl.shutdown_requested.load(Ordering::Acquire) != 0;
        let hb = ctrl.daemon_heartbeat_ms.load(Ordering::Acquire);
        let stale = hb != 0 && now_unix_ms().saturating_sub(hb) > 15_000;
        if shutdown || stale || !hooked_any {
            break;
        }

        // If wake_event stays signaled (Active mode), pace the watcher cleanly at 150ms (0% CPU).
        Sleep(150);
    }

    // Atomically restore all DXGI vtable entries first.
    uninstall_hooks();
    // Drain any in-flight Present/Present1 calls before unmapping the DLL!
    for _ in 0..100 {
        if ACTIVE_HOOK_CALLS.load(Ordering::Acquire) == 0 {
            break;
        }
        Sleep(10);
    }
    close_shared_ipc();

    // Safely self-unload focusgate_gfx_hook.dll from the host process!
    let hmod = DLL_HMODULE.load(Ordering::Acquire) as HMODULE;
    if !hmod.is_null() && ACTIVE_HOOK_CALLS.load(Ordering::Acquire) == 0 {
        FreeLibraryAndExitThread(hmod, 0);
    }
    0
}

unsafe fn open_shared_ipc() -> bool {
    let pid = GetCurrentProcessId();
    let map_name: Vec<u16> = control_mapping_name(pid)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, map_name.as_ptr());
    if mapping.is_null() {
        return false;
    }

    let view = MapViewOfFile(
        mapping,
        FILE_MAP_ALL_ACCESS,
        0,
        0,
        std::mem::size_of::<SharedProcessControl>(),
    );
    let ptr = view.Value as *mut SharedProcessControl;
    if ptr.is_null() {
        CloseHandle(mapping);
        return false;
    }

    if (*ptr).magic.load(Ordering::Acquire) != SHARED_MEM_MAGIC {
        UnmapViewOfFile(view);
        CloseHandle(mapping);
        return false;
    }

    let evt_name: Vec<u16> = wake_event_name(pid)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let wake = OpenEventW(EVENT_SYNCHRONIZE, 0, evt_name.as_ptr());

    MAPPING_HANDLE.store(mapping as usize, Ordering::Release);
    WAKE_EVENT.store(wake as usize, Ordering::Release);
    SHARED_CTRL.store(ptr, Ordering::Release);
    true
}

unsafe fn close_shared_ipc() {
    let ctrl_ptr = SHARED_CTRL.swap(std::ptr::null_mut(), Ordering::AcqRel);
    if !ctrl_ptr.is_null() {
        (*ctrl_ptr).hook_attached.store(0, Ordering::Release);
        UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
            Value: ctrl_ptr as *mut c_void,
        });
    }
    let wake = WAKE_EVENT.swap(0, Ordering::AcqRel) as HANDLE;
    if !wake.is_null() {
        CloseHandle(wake);
    }
    let map = MAPPING_HANDLE.swap(0, Ordering::AcqRel) as HANDLE;
    if !map.is_null() {
        CloseHandle(map);
    }
}

unsafe extern "system" fn dummy_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn install_dxgi_vtable_hooks() -> bool {
    let class_name: Vec<u16> = format!("FocusGateDummy_{}\0", GetCurrentProcessId())
        .encode_utf16()
        .collect();
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(dummy_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: std::ptr::null_mut(),
        hIcon: std::ptr::null_mut(),
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
    };
    RegisterClassW(&wc);

    let hwnd = CreateWindowExW(
        0,
        class_name.as_ptr(),
        class_name.as_ptr(),
        WS_OVERLAPPEDWINDOW,
        0,
        0,
        64,
        64,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        std::ptr::null(),
    );
    if hwnd.is_null() {
        UnregisterClassW(class_name.as_ptr(), std::ptr::null_mut());
        return false;
    }

    let desc = DXGI_SWAP_CHAIN_DESC {
        BufferDesc: DXGI_MODE_DESC {
            Width: 64,
            Height: 64,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            ..Default::default()
        },
        SampleDesc: DXGI_SAMPLE_DESC {
            Count: 1,
            Quality: 0,
        },
        BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
        BufferCount: 1,
        OutputWindow: windows::Win32::Foundation::HWND(hwnd),
        Windowed: true.into(),
        SwapEffect: DXGI_SWAP_EFFECT_DISCARD,
        Flags: 0,
    };

    let mut swapchain: Option<IDXGISwapChain> = None;
    let mut device: Option<ID3D11Device> = None;

    let hr = D3D11CreateDeviceAndSwapChain(
        None,
        D3D_DRIVER_TYPE_HARDWARE,
        None,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        None,
        D3D11_SDK_VERSION,
        Some(&desc),
        Some(&mut swapchain),
        Some(&mut device),
        None,
        None,
    );

    let mut hooked = false;
    if hr.is_ok() {
        if let Some(sc) = swapchain.take() {
            let vt_p = *(sc.as_raw() as *const *mut usize);
            hooked |= patch_vtable_entry(
                &SLOTS[0].present_vtable,
                &SLOTS[0].orig_present,
                vt_p,
                VTABLE_IDX_PRESENT,
                hooked_present_0 as *const () as usize,
            );
            // Always obtain the actual IDXGISwapChain1 COM pointer before patching index 22!
            if let Ok(sc1) = sc.cast::<IDXGISwapChain1>() {
                let vt_p1 = *(sc1.as_raw() as *const *mut usize);
                hooked |= patch_vtable_entry(
                    &SLOTS[0].present1_vtable,
                    &SLOTS[0].orig_present1,
                    vt_p1,
                    VTABLE_IDX_PRESENT1,
                    hooked_present1_0 as *const () as usize,
                );
            }
        }

        // Also probe a DirectComposition SwapChain1 vtable (used by Chromium/Edge/Discord/Spotify ANGLE).
        if let Some(dev) = device.take() {
            if let Ok(dxgi_dev) = dev.cast::<IDXGIDevice3>() {
                if let Ok(adapter) = dxgi_dev.GetAdapter() {
                    if let Ok(factory2) = adapter.GetParent::<IDXGIFactory2>() {
                        let comp_desc = DXGI_SWAP_CHAIN_DESC1 {
                            Width: 64,
                            Height: 64,
                            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            Stereo: false.into(),
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                            BufferCount: 2,
                            Scaling: DXGI_SCALING_STRETCH,
                            SwapEffect: DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL,
                            AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                            Flags: 0,
                        };
                        if let Ok(comp_sc1) =
                            factory2.CreateSwapChainForComposition(&dev, &comp_desc, None)
                        {
                            let vt_p1 = *(comp_sc1.as_raw() as *const *mut usize);
                            if vt_p1 as usize != SLOTS[0].present1_vtable.load(Ordering::Acquire) {
                                hooked |= patch_vtable_entry(
                                    &SLOTS[1].present1_vtable,
                                    &SLOTS[1].orig_present1,
                                    vt_p1,
                                    VTABLE_IDX_PRESENT1,
                                    hooked_present1_1 as *const () as usize,
                                );
                            }
                            if let Ok(comp_sc) = comp_sc1.cast::<IDXGISwapChain>() {
                                let vt_p = *(comp_sc.as_raw() as *const *mut usize);
                                if vt_p as usize != SLOTS[0].present_vtable.load(Ordering::Acquire)
                                {
                                    hooked |= patch_vtable_entry(
                                        &SLOTS[1].present_vtable,
                                        &SLOTS[1].orig_present,
                                        vt_p,
                                        VTABLE_IDX_PRESENT,
                                        hooked_present_1 as *const () as usize,
                                    );
                                }
                            }
                        }

                        // Also probe a modern Flip-Discard HWND SwapChain1 (used by Roblox Studio & D3D11/D3D12 apps).
                        let flip_desc = DXGI_SWAP_CHAIN_DESC1 {
                            Width: 64,
                            Height: 64,
                            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            Stereo: false.into(),
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                            BufferCount: 2,
                            Scaling: DXGI_SCALING_STRETCH,
                            SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                            AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                            Flags: 0,
                        };
                        if let Ok(flip_sc1) = factory2.CreateSwapChainForHwnd(
                            &dev,
                            windows::Win32::Foundation::HWND(hwnd),
                            &flip_desc,
                            None,
                            None,
                        ) {
                            let vt_p1 = *(flip_sc1.as_raw() as *const *mut usize);
                            if vt_p1 as usize != SLOTS[0].present1_vtable.load(Ordering::Acquire)
                                && vt_p1 as usize != SLOTS[1].present1_vtable.load(Ordering::Acquire)
                            {
                                hooked |= patch_vtable_entry(
                                    &SLOTS[2].present1_vtable,
                                    &SLOTS[2].orig_present1,
                                    vt_p1,
                                    VTABLE_IDX_PRESENT1,
                                    hooked_present1_2 as *const () as usize,
                                );
                            }
                            if let Ok(flip_sc) = flip_sc1.cast::<IDXGISwapChain>() {
                                let vt_p = *(flip_sc.as_raw() as *const *mut usize);
                                if vt_p as usize != SLOTS[0].present_vtable.load(Ordering::Acquire)
                                    && vt_p as usize
                                        != SLOTS[1].present_vtable.load(Ordering::Acquire)
                                {
                                    hooked |= patch_vtable_entry(
                                        &SLOTS[2].present_vtable,
                                        &SLOTS[2].orig_present,
                                        vt_p,
                                        VTABLE_IDX_PRESENT,
                                        hooked_present_2 as *const () as usize,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    DestroyWindow(hwnd);
    UnregisterClassW(class_name.as_ptr(), std::ptr::null_mut());
    hooked
}

unsafe fn patch_vtable_entry(
    vtable_slot: &AtomicUsize,
    orig_slot: &AtomicUsize,
    vtable: *mut usize,
    index: usize,
    detour: usize,
) -> bool {
    if vtable.is_null() {
        return false;
    }
    let entry_ptr = vtable.add(index);
    let current = AtomicUsize::from_ptr(entry_ptr).load(Ordering::Acquire);
    if current == 0 || current == detour {
        return false;
    }

    // Store original pointer BEFORE patching so concurrent Present callers NEVER see orig == 0!
    orig_slot.store(current, Ordering::Release);

    let mut old_prot = 0u32;
    if VirtualProtect(
        entry_ptr as *const c_void,
        std::mem::size_of::<usize>(),
        PAGE_READWRITE,
        &mut old_prot,
    ) == 0
    {
        orig_slot.store(0, Ordering::Release);
        return false;
    }

    AtomicUsize::from_ptr(entry_ptr).store(detour, Ordering::Release);
    vtable_slot.store(vtable as usize, Ordering::Release);

    let mut _ignored = 0u32;
    VirtualProtect(
        entry_ptr as *const c_void,
        std::mem::size_of::<usize>(),
        old_prot,
        &mut _ignored,
    );
    true
}

unsafe fn restore_vtable_entry(vtable_slot: &AtomicUsize, orig_slot: &AtomicUsize, index: usize) {
    let vt = vtable_slot.swap(0, Ordering::AcqRel) as *mut usize;
    let orig = orig_slot.swap(0, Ordering::AcqRel);
    if vt.is_null() || orig == 0 {
        return;
    }
    let entry_ptr = vt.add(index);
    let mut old_prot = 0u32;
    if VirtualProtect(
        entry_ptr as *const c_void,
        std::mem::size_of::<usize>(),
        PAGE_READWRITE,
        &mut old_prot,
    ) != 0
    {
        AtomicUsize::from_ptr(entry_ptr).store(orig, Ordering::Release);
        let mut _ignored = 0u32;
        VirtualProtect(
            entry_ptr as *const c_void,
            std::mem::size_of::<usize>(),
            old_prot,
            &mut _ignored,
        );
    }
}

unsafe fn uninstall_hooks() {
    for slot in &SLOTS {
        restore_vtable_entry(&slot.present_vtable, &slot.orig_present, VTABLE_IDX_PRESENT);
        restore_vtable_entry(
            &slot.present1_vtable,
            &slot.orig_present1,
            VTABLE_IDX_PRESENT1,
        );
    }
}

/// Evaluates FocusGate gating policy for a DXGI Present / Present1 call.
/// Returns `Some(hresult)` to short-circuit rendering, or `None` to pass through to real Present.
unsafe fn evaluate_present_gate(
    swapchain_raw: *mut c_void,
    flags: u32,
    is_present1: bool,
) -> Option<i32> {
    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() {
        return None;
    }
    let ctrl = &*ctrl_ptr;
    if ctrl.shutdown_requested.load(Ordering::Acquire) != 0 {
        return None;
    }

    let mode = GfxGateMode::from_u32(ctrl.gfx_mode.load(Ordering::Acquire));
    if mode == GfxGateMode::Passthrough {
        ctrl.presents_passed.fetch_add(1, Ordering::Relaxed);
        return None;
    }

    // Fail-open if daemon has stopped updating heartbeats (crash/kill protection).
    let hb = ctrl.daemon_heartbeat_ms.load(Ordering::Acquire);
    if hb != 0 && now_unix_ms().saturating_sub(hb) > HEARTBEAT_FAILOPEN_MS {
        return None;
    }

    // Evict GPU VRAM cleanly via Microsoft's official IDXGIDevice3::Trim() on gate entry!
    let req_gen = ctrl.trim_request_gen.load(Ordering::Acquire);
    let done_gen = ctrl.trim_completed_gen.load(Ordering::Acquire);
    if req_gen != done_gen {
        if ctrl
            .trim_completed_gen
            .compare_exchange(done_gen, req_gen, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            try_trim_swapchain_vram(swapchain_raw);
            ctrl.vram_trims.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Standard DXGI occlusion probe: immediately tell DXGI "still occluded".
    if (flags & DXGI_PRESENT_TEST.0) != 0 {
        ctrl.presents_blocked.fetch_add(1, Ordering::Relaxed);
        return Some(DXGI_STATUS_OCCLUDED);
    }

    // Short wakeable sleep (<= 200ms) keeps CPU near 0%, wakes in <0.1ms on focus,
    // and stays well below Chromium's 15-second GpuWatchdogThread timeout.
    let wake = WAKE_EVENT.load(Ordering::Acquire) as HANDLE;
    if !wake.is_null() {
        let wait_ms = ctrl.pace_wait_ms.load(Ordering::Relaxed).clamp(16, 200);
        if WaitForSingleObject(wake, wait_ms) == WAIT_OBJECT_0 {
            ctrl.presents_passed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
    }

    ctrl.presents_blocked.fetch_add(1, Ordering::Relaxed);
    // Return S_OK for Present1 / Flip-model / Paced so apps (Roblox Studio, ANGLE, Qt, games)
    // believe the frame presented cleanly without resetting the swapchain or logging device errors.
    if is_present1 || mode == GfxGateMode::NullifyPaced || mode == GfxGateMode::NullifyOccluded {
        Some(S_OK)
    } else {
        None
    }
}

unsafe fn try_trim_swapchain_vram(swapchain_raw: *mut c_void) {
    if swapchain_raw.is_null() {
        return;
    }
    let borrowed = std::mem::ManuallyDrop::new(IDXGISwapChain::from_raw(swapchain_raw));
    if let Ok(dxgi_dev) = borrowed.GetDevice::<IDXGIDevice3>() {
        dxgi_dev.Trim();
    }
}

unsafe extern "system" fn hooked_present_0(
    this: *mut c_void,
    sync_interval: u32,
    flags: u32,
) -> i32 {
    let _guard = HookCallGuard::enter();
    if let Some(hr) = evaluate_present_gate(this, flags, false) {
        return hr;
    }
    let orig = SLOTS[0].orig_present.load(Ordering::Acquire);
    if orig != 0 {
        let f: PresentFn = std::mem::transmute(orig);
        f(this, sync_interval, flags)
    } else {
        HRESULT(0).0
    }
}

unsafe extern "system" fn hooked_present1_0(
    this: *mut c_void,
    sync_interval: u32,
    flags: u32,
    params: *const DXGI_PRESENT_PARAMETERS,
) -> i32 {
    let _guard = HookCallGuard::enter();
    if let Some(hr) = evaluate_present_gate(this, flags, true) {
        return hr;
    }
    let orig = SLOTS[0].orig_present1.load(Ordering::Acquire);
    if orig != 0 {
        let f: Present1Fn = std::mem::transmute(orig);
        f(this, sync_interval, flags, params)
    } else {
        HRESULT(0).0
    }
}

unsafe extern "system" fn hooked_present_1(
    this: *mut c_void,
    sync_interval: u32,
    flags: u32,
) -> i32 {
    let _guard = HookCallGuard::enter();
    if let Some(hr) = evaluate_present_gate(this, flags, false) {
        return hr;
    }
    let orig = SLOTS[1].orig_present.load(Ordering::Acquire);
    if orig != 0 {
        let f: PresentFn = std::mem::transmute(orig);
        f(this, sync_interval, flags)
    } else {
        HRESULT(0).0
    }
}

unsafe extern "system" fn hooked_present1_1(
    this: *mut c_void,
    sync_interval: u32,
    flags: u32,
    params: *const DXGI_PRESENT_PARAMETERS,
) -> i32 {
    let _guard = HookCallGuard::enter();
    if let Some(hr) = evaluate_present_gate(this, flags, true) {
        return hr;
    }
    let orig = SLOTS[1].orig_present1.load(Ordering::Acquire);
    if orig != 0 {
        let f: Present1Fn = std::mem::transmute(orig);
        f(this, sync_interval, flags, params)
    } else {
        HRESULT(0).0
    }
}

unsafe extern "system" fn hooked_present_2(
    this: *mut c_void,
    sync_interval: u32,
    flags: u32,
) -> i32 {
    let _guard = HookCallGuard::enter();
    if let Some(hr) = evaluate_present_gate(this, flags, false) {
        return hr;
    }
    let orig = SLOTS[2].orig_present.load(Ordering::Acquire);
    if orig != 0 {
        let f: PresentFn = std::mem::transmute(orig);
        f(this, sync_interval, flags)
    } else {
        HRESULT(0).0
    }
}

unsafe extern "system" fn hooked_present1_2(
    this: *mut c_void,
    sync_interval: u32,
    flags: u32,
    params: *const DXGI_PRESENT_PARAMETERS,
) -> i32 {
    let _guard = HookCallGuard::enter();
    if let Some(hr) = evaluate_present_gate(this, flags, true) {
        return hr;
    }
    let orig = SLOTS[2].orig_present1.load(Ordering::Acquire);
    if orig != 0 {
        let f: Present1Fn = std::mem::transmute(orig);
        f(this, sync_interval, flags, params)
    } else {
        HRESULT(0).0
    }
}
