use focusgate_shared::{
    control_mapping_name, wake_event_name, GfxGateMode, SharedProcessControl, HOOK_FLAG_DXGI,
    HOOK_FLAG_MEM_PRESSURE, MEM_PRESSURE_ACTIVE_GC, MEM_PRESSURE_HIBERNATE_UI, MEM_PRESSURE_OFF,
    SHARED_MEM_MAGIC, SHARED_MEM_VERSION,
};
use std::ffi::c_void;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::{Interface, HRESULT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDeviceAndSwapChain, ID3D11Device, ID3D11DeviceContext,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION,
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
    CloseHandle, HANDLE, HMODULE, HWND, LPARAM, LRESULT, RECT, WAIT_OBJECT_0, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, FreeLibraryAndExitThread, GetModuleHandleW, GetProcAddress,
    LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{
    GetProcessHeaps, HeapCompact, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, VirtualProtect,
    VirtualQuery, VirtualUnlock, FILE_MAP_ALL_ACCESS, MEMORY_BASIC_INFORMATION,
    MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, PAGE_EXECUTE_READ,
    PAGE_READONLY, PAGE_READWRITE,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumProcessModulesEx, K32GetModuleFileNameExW, LIST_MODULES_64BIT,
};
use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenEventW, Sleep,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Accessibility::NotifyWinEvent;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, EnumWindows, GetForegroundWindow,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, RegisterClassW, UnregisterClassW,
    WM_NULL, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};

const DXGI_STATUS_OCCLUDED: i32 = 0x087A_0001;
const S_OK: i32 = 0;
const EVENT_SYNCHRONIZE: u32 = 0x0010_0000;
const HEARTBEAT_FAILOPEN_MS: u64 = 10_000;
const VTABLE_IDX_PRESENT: usize = 8;
const VTABLE_IDX_PRESENT1: usize = 22;
// ID3D11DeviceContext pure visual rasterization draw methods (d3d11.h)
const VTABLE_IDX_DRAW_INDEXED: usize = 12;
const VTABLE_IDX_DRAW: usize = 13;
const VTABLE_IDX_DRAW_INDEXED_INSTANCED: usize = 20;
const VTABLE_IDX_DRAW_INSTANCED: usize = 21;
const VTABLE_IDX_DRAW_AUTO: usize = 38;

type PresentFn = unsafe extern "system" fn(*mut c_void, u32, u32) -> i32;
type Present1Fn =
    unsafe extern "system" fn(*mut c_void, u32, u32, *const DXGI_PRESENT_PARAMETERS) -> i32;
type DrawIndexedFn = unsafe extern "system" fn(*mut c_void, u32, u32, i32);
type DrawFn = unsafe extern "system" fn(*mut c_void, u32, u32);
type DrawIndexedInstancedFn = unsafe extern "system" fn(*mut c_void, u32, u32, u32, i32, u32);
type DrawInstancedFn = unsafe extern "system" fn(*mut c_void, u32, u32, u32, u32);
type DrawAutoFn = unsafe extern "system" fn(*mut c_void);
type HeapMinFn = unsafe extern "C" fn() -> i32;
type GlobalMemoryStatusExFn = unsafe extern "system" fn(*mut MemoryStatusEx) -> i32;
type GetPerformanceInfoFn = unsafe extern "system" fn(*mut PerformanceInformation, u32) -> i32;
type NtQuerySystemInformationFn =
    unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
type DwmGetWindowAttributeFn =
    unsafe extern "system" fn(HWND, u32, *mut c_void, u32) -> i32;
type GetWindowRectFn = unsafe extern "system" fn(HWND, *mut RECT) -> i32;

#[repr(C)]
struct SystemPerformanceInformation {
    idle_process_time: i64,
    io_read_transfer_count: i64,
    io_write_transfer_count: i64,
    io_other_transfer_count: i64,
    io_read_op_count: u32,
    io_write_op_count: u32,
    io_other_op_count: u32,
    available_pages: u32,
    committed_pages: u32,
    commit_limit: u32,
    peak_commitment: u32,
}

#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[repr(C)]
struct PerformanceInformation {
    cb: u32,
    commit_total: usize,
    commit_limit: usize,
    commit_peak: usize,
    physical_total: usize,
    physical_available: usize,
    system_cache: usize,
    kernel_total: usize,
    kernel_paged: usize,
    kernel_nonpaged: usize,
    page_size: usize,
    handle_count: u32,
    process_count: u32,
    thread_count: u32,
}

const MAX_IAT_PATCHES: usize = 256;
const MEM_PRESSURE_PULSE_DURATION_MS: u64 = 30_000;
const MEM_PRESSURE_FAKE_AVAIL_PHYS: u64 = 32 * 1024 * 1024;
const MEM_PRESSURE_FAKE_AVAIL_PAGEFILE: u64 = 64 * 1024 * 1024;
const SYSTEM_PERFORMANCE_INFORMATION_CLASS: u32 = 2;
const DWMWA_CLOAKED: u32 = 14;
const DWM_CLOAKED_APP: u32 = 0x0000_0001;
const EVENT_OBJECT_LOCATIONCHANGE: u32 = 0x800B;
const EVENT_OBJECT_CLOAKED: u32 = 0x8017;
const EVENT_OBJECT_UNCLOAKED: u32 = 0x8018;
const OBJID_WINDOW: i32 = 0;
const CHILDID_SELF: i32 = 0;

type QueryPerformanceCounterFn = unsafe extern "system" fn(*mut i64) -> i32;
type V8TryGetCurrentFn = unsafe extern "C" fn() -> *mut c_void;
type V8VoidIsolateFn = unsafe extern "C" fn(*mut c_void);
type V8MemPressureFn = unsafe extern "C" fn(*mut c_void, i32);
type V8InterruptCb = unsafe extern "C" fn(*mut c_void, *mut c_void);
type V8RequestInterruptFn = unsafe extern "C" fn(*mut c_void, V8InterruptCb, *mut c_void);
type V8HandleScopeCtorFn = unsafe extern "C" fn(*mut [usize; 3], *mut c_void) -> *mut c_void;
type V8HandleScopeDtorFn = unsafe extern "C" fn(*mut [usize; 3]);
type V8GetCurrentContextFn = unsafe extern "C" fn(*mut c_void, *mut usize) -> *mut usize;
type V8StringNewUtf8Fn =
    unsafe extern "C" fn(*mut usize, *mut c_void, *const u8, i32, i32) -> *mut usize;
type V8ScriptCompileFn =
    unsafe extern "C" fn(*mut usize, usize, usize, *const c_void) -> *mut usize;
type V8ScriptRunFn = unsafe extern "C" fn(*mut c_void, *mut usize, usize) -> *mut usize;

struct ElectronV8State {
    try_get_current: AtomicUsize,
    request_interrupt: AtomicUsize,
    in_background: AtomicUsize,
    in_foreground: AtomicUsize,
    low_memory: AtomicUsize,
    mem_pressure: AtomicUsize,
    handle_scope_ctor: AtomicUsize,
    handle_scope_dtor: AtomicUsize,
    get_current_context: AtomicUsize,
    string_new_utf8: AtomicUsize,
    script_compile: AtomicUsize,
    script_run: AtomicUsize,
    captured_isolate: AtomicUsize,
    qpc_iat_slot: AtomicUsize,
    orig_qpc: AtomicUsize,
    in_bg_state: AtomicBool,
    applied_mode: AtomicU32,
    last_v8_gc_seq: AtomicU64,
    pending_interrupts: AtomicU32,
}

impl ElectronV8State {
    const fn new() -> Self {
        Self {
            try_get_current: AtomicUsize::new(0),
            request_interrupt: AtomicUsize::new(0),
            in_background: AtomicUsize::new(0),
            in_foreground: AtomicUsize::new(0),
            low_memory: AtomicUsize::new(0),
            mem_pressure: AtomicUsize::new(0),
            handle_scope_ctor: AtomicUsize::new(0),
            handle_scope_dtor: AtomicUsize::new(0),
            get_current_context: AtomicUsize::new(0),
            string_new_utf8: AtomicUsize::new(0),
            script_compile: AtomicUsize::new(0),
            script_run: AtomicUsize::new(0),
            captured_isolate: AtomicUsize::new(0),
            qpc_iat_slot: AtomicUsize::new(0),
            orig_qpc: AtomicUsize::new(0),
            in_bg_state: AtomicBool::new(false),
            applied_mode: AtomicU32::new(MEM_PRESSURE_OFF),
            last_v8_gc_seq: AtomicU64::new(0),
            pending_interrupts: AtomicU32::new(0),
        }
    }
}

static ELECTRON_V8: ElectronV8State = ElectronV8State::new();

// === CEF Engine Controller (Spotify, Steam, Epic, OBS — verified CEF C API ABI) ===
const CEF_TID_UI: i32 = 0;
const CEF_BROWSER_MIN_SIZE: usize = 20 * std::mem::size_of::<usize>();
const CEF_BROWSER_MAX_SIZE: usize = 40 * std::mem::size_of::<usize>();
const CEF_HOST_MAX_SIZE: usize = 128 * std::mem::size_of::<usize>();
const CEF_ACTION_RESTORE: u32 = 0;
const CEF_ACTION_STRIP_VISUALS: u32 = 1;
const CEF_ACTION_CDP_PURGE: u32 = 2;
const CEF_ACTION_CDP_FINALIZE_GC: u32 = 3;
const CEF_ACTION_CDP_FINALIZE_FREEZE: u32 = 4;

const CEF_STAGE_NONE: u32 = 0;
const CEF_STAGE_PURGE: u32 = 1;
const CEF_STAGE_FINALIZE: u32 = 2;
const CEF_STAGE_DELAY_MS: u64 = 500;

#[repr(C)]
struct CefBaseRefCounted {
    size: usize,
    add_ref: unsafe extern "C" fn(*mut CefBaseRefCounted),
    release: unsafe extern "C" fn(*mut CefBaseRefCounted) -> i32,
    has_one_ref: unsafe extern "C" fn(*mut CefBaseRefCounted) -> i32,
    has_at_least_one_ref: unsafe extern "C" fn(*mut CefBaseRefCounted) -> i32,
}

#[repr(C)]
struct CefTask {
    base: CefBaseRefCounted,
    execute: unsafe extern "C" fn(*mut CefTask),
}

#[repr(C)]
struct CefActionTask {
    task: CefTask,
    refs: AtomicI32,
    action: u32,
}

#[repr(C)]
struct CefStringUtf16 {
    str_ptr: *mut u16,
    length: usize,
    dtor: Option<unsafe extern "C" fn(*mut u16)>,
}

type CefPostTaskFn = unsafe extern "C" fn(i32, *mut CefTask) -> i32;
type CefGetBrowserByIdFn = unsafe extern "C" fn(i32) -> *mut c_void;
type CefVersionInfoFn = unsafe extern "C" fn(i32) -> i32;
type CefObjBoolFn = unsafe extern "C" fn(*mut c_void) -> i32;
type CefObjPtrFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type CefFrameExecJsFn =
    unsafe extern "C" fn(*mut c_void, *const CefStringUtf16, *const CefStringUtf16, i32);
type CefSendDevToolsMsgFn = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> i32;

struct CefEngineState {
    post_task: AtomicUsize,
    get_browser_by_id: AtomicUsize,
    cef_major: AtomicI32,
    applied_mode: AtomicU32,
    pending_stage: AtomicU32,
    stage_ready_ms: AtomicU64,
    pending_tasks: AtomicU32,
}

impl CefEngineState {
    const fn new() -> Self {
        Self {
            post_task: AtomicUsize::new(0),
            get_browser_by_id: AtomicUsize::new(0),
            cef_major: AtomicI32::new(0),
            applied_mode: AtomicU32::new(MEM_PRESSURE_OFF),
            pending_stage: AtomicU32::new(CEF_STAGE_NONE),
            stage_ready_ms: AtomicU64::new(0),
            pending_tasks: AtomicU32::new(0),
        }
    }
}

static CEF_ENGINE: CefEngineState = CefEngineState::new();

struct IatPatchSlot {
    slot_addr: AtomicUsize,
    orig_fn: AtomicUsize,
}

impl IatPatchSlot {
    const fn new() -> Self {
        Self {
            slot_addr: AtomicUsize::new(0),
            orig_fn: AtomicUsize::new(0),
        }
    }
}

static IAT_PATCHES: [IatPatchSlot; MAX_IAT_PATCHES] = [const { IatPatchSlot::new() }; MAX_IAT_PATCHES];
static ORIG_GLOBAL_MEM_STATUS_EX: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_PERFORMANCE_INFO: AtomicUsize = AtomicUsize::new(0);
static ORIG_NT_QUERY_SYSTEM_INFO: AtomicUsize = AtomicUsize::new(0);
static ORIG_DWM_GET_WINDOW_ATTRIBUTE: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_WINDOW_RECT: AtomicUsize = AtomicUsize::new(0);
static LAST_MEM_PRESSURE_SEQ: AtomicU64 = AtomicU64::new(0);
static LAST_CLEAN_EVICT_SEQ: AtomicU64 = AtomicU64::new(0);
static MEM_PRESSURE_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
static OCCLUSION_CLOAK_NOTIFIED: AtomicBool = AtomicBool::new(false);

struct DrawHookSlots {
    vtable: AtomicUsize,
    orig_draw_indexed: AtomicUsize,
    orig_draw: AtomicUsize,
    orig_draw_indexed_instanced: AtomicUsize,
    orig_draw_instanced: AtomicUsize,
    orig_draw_auto: AtomicUsize,
}

impl DrawHookSlots {
    const fn new() -> Self {
        Self {
            vtable: AtomicUsize::new(0),
            orig_draw_indexed: AtomicUsize::new(0),
            orig_draw: AtomicUsize::new(0),
            orig_draw_indexed_instanced: AtomicUsize::new(0),
            orig_draw_instanced: AtomicUsize::new(0),
            orig_draw_auto: AtomicUsize::new(0),
        }
    }
}

static DRAW_HOOKS: DrawHookSlots = DrawHookSlots::new();
static LAST_HEAP_COMPACT_GEN: AtomicU32 = AtomicU32::new(0);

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

    let hook_flags = {
        let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
        if !ctrl_ptr.is_null() {
            (*ctrl_ptr).hook_flags.load(Ordering::Acquire)
        } else {
            HOOK_FLAG_DXGI
        }
    };

    let hooked_dxgi = if (hook_flags & HOOK_FLAG_DXGI) != 0 {
        install_dxgi_vtable_hooks()
    } else {
        false
    };
    let hooked_mem = if (hook_flags & HOOK_FLAG_MEM_PRESSURE) != 0 {
        let v8_ready = install_electron_v8_engine_hook();
        let cef_ready = install_cef_engine_hook();
        if v8_ready || cef_ready || has_browser_engine_module() {
            let iat_count = install_mem_pressure_iat_hooks();
            iat_count > 0 || v8_ready || cef_ready
        } else {
            false
        }
    } else {
        false
    };
    let hooked_any = hooked_dxgi || hooked_mem;
    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if !ctrl_ptr.is_null() {
        let ctrl = &*ctrl_ptr;
        ctrl.hook_attached
            .store(if hooked_any { 1 } else { 0 }, Ordering::Release);
    }

    // Watch for instant unload signal (shutdown_requested == 1) or daemon death (> 15s no heartbeat).
    loop {
        let wake = WAKE_EVENT.load(Ordering::Acquire) as HANDLE;
        let signaled = if !wake.is_null() {
            WaitForSingleObject(wake, 200) == WAIT_OBJECT_0
        } else {
            Sleep(200);
            false
        };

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

        // Run zero-pagefile in-process Win32/CRT heap decommit + clean file-backed DLL/image
        // eviction once per gate entry or memory-pressure pulse (0 bytes written to pagefile.sys).
        let req_gen = ctrl.trim_request_gen.load(Ordering::Acquire);
        let last_heap = LAST_HEAP_COMPACT_GEN.load(Ordering::Acquire);
        if req_gen != 0 && req_gen != last_heap {
            LAST_HEAP_COMPACT_GEN.store(req_gen, Ordering::Release);
            compact_process_heaps();
            evict_clean_image_pages();
        }
        let mut mp_mode = ctrl.mem_pressure_active.load(Ordering::Acquire);
        // Zero-race foreground check: if the user clicked into this app's own window, immediately
        // restore CEF UI / V8 foreground state before FocusGate's daemon even ticks!
        if mp_mode != MEM_PRESSURE_OFF && is_self_process_foreground() {
            mp_mode = MEM_PRESSURE_OFF;
        }
        let mp_active = mp_mode != MEM_PRESSURE_OFF;
        let mp_seq = ctrl.mem_pressure_seq.load(Ordering::Acquire);
        let last_evict = LAST_CLEAN_EVICT_SEQ.load(Ordering::Acquire);
        if mp_active && mp_seq != 0 && mp_seq != last_evict {
            LAST_CLEAN_EVICT_SEQ.store(mp_seq, Ordering::Release);
            compact_process_heaps();
            evict_clean_image_pages();
        }
        drive_occlusion_cloak_notification(mp_active);
        drive_electron_v8_gc(ctrl, mp_mode, mp_seq);
        drive_cef_engine(mp_mode);

        // Pace at 150ms only while wake_event stays signaled (Active mode); while unfocused,
        // WaitForSingleObject(wake, 200) at the top of the loop blocks at 0% CPU and wakes in <0.1ms!
        if signaled {
            Sleep(150);
        }
    }

    // Always restore any hibernated CEF or Electron UI before detaching!
    if CEF_ENGINE.applied_mode.load(Ordering::Acquire) != MEM_PRESSURE_OFF {
        drive_cef_engine(MEM_PRESSURE_OFF);
    }
    if ELECTRON_V8.applied_mode.load(Ordering::Acquire) != MEM_PRESSURE_OFF {
        let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
        if !ctrl_ptr.is_null() {
            drive_electron_v8_gc(&*ctrl_ptr, MEM_PRESSURE_OFF, 0);
        }
    }

    // Atomically restore all hooks first, then notify uncloaked so Chromium recalculates real state.
    uninstall_hooks();
    if OCCLUSION_CLOAK_NOTIFIED.swap(false, Ordering::AcqRel) {
        notify_self_windows_occlusion(false);
    }
    // Drain any in-flight hook calls, pending V8 interrupts, and pending CEF UI tasks before unmapping!
    for _ in 0..100 {
        if ACTIVE_HOOK_CALLS.load(Ordering::Acquire) == 0
            && ELECTRON_V8.pending_interrupts.load(Ordering::Acquire) == 0
            && CEF_ENGINE.pending_tasks.load(Ordering::Acquire) == 0
        {
            break;
        }
        Sleep(10);
    }
    close_shared_ipc();

    // Safely self-unload focusgate_gfx_hook.dll from the host process only when zero callbacks are pending!
    let hmod = DLL_HMODULE.load(Ordering::Acquire) as HMODULE;
    if !hmod.is_null()
        && ACTIVE_HOOK_CALLS.load(Ordering::Acquire) == 0
        && ELECTRON_V8.pending_interrupts.load(Ordering::Acquire) == 0
        && CEF_ENGINE.pending_tasks.load(Ordering::Acquire) == 0
    {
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

    if (*ptr).magic.load(Ordering::Acquire) != SHARED_MEM_MAGIC
        || (*ptr).version.load(Ordering::Acquire) != SHARED_MEM_VERSION
    {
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
    let mut immediate_ctx: Option<ID3D11DeviceContext> = None;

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
        Some(&mut immediate_ctx),
    );

    let mut hooked = false;
    if hr.is_ok() {
        if let Some(ctx) = immediate_ctx.take() {
            let vt_ctx = *(ctx.as_raw() as *const *mut usize);
            install_d3d11_draw_hooks(vt_ctx);
        }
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
    uninstall_electron_v8_hook();
    uninstall_mem_pressure_iat_hooks();
    uninstall_d3d11_draw_hooks();
    for slot in &SLOTS {
        restore_vtable_entry(&slot.present_vtable, &slot.orig_present, VTABLE_IDX_PRESENT);
        restore_vtable_entry(
            &slot.present1_vtable,
            &slot.orig_present1,
            VTABLE_IDX_PRESENT1,
        );
    }
}

unsafe fn read_cstr_bounded<'a>(base: *const u8, rva: usize, size_of_image: usize) -> Option<&'a [u8]> {
    if rva >= size_of_image {
        return None;
    }
    let max_len = (size_of_image - rva).min(256);
    let ptr = base.add(rva);
    let mut len = 0usize;
    while len < max_len && *ptr.add(len) != 0 {
        len += 1;
    }
    if len == 0 || len == max_len {
        return None;
    }
    Some(std::slice::from_raw_parts(ptr, len))
}

fn is_kernel_sysinfo_dll(dll_name: &[u8]) -> bool {
    if dll_name.eq_ignore_ascii_case(b"kernel32.dll")
        || dll_name.eq_ignore_ascii_case(b"psapi.dll")
    {
        return true;
    }
    let prefix = b"api-ms-win-core-sysinfo-l1-";
    let ps_prefix = b"api-ms-win-core-psapi-l1-";
    (dll_name.len() >= prefix.len() && dll_name[..prefix.len()].eq_ignore_ascii_case(prefix))
        || (dll_name.len() >= ps_prefix.len()
            && dll_name[..ps_prefix.len()].eq_ignore_ascii_case(ps_prefix))
}

fn is_windows_system_module_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .to_ascii_lowercase();
    lower.starts_with(&sys_root)
}

unsafe fn patch_iat_slot(iat_ptr: *mut usize, hook_addr: usize, next_slot: &mut usize) -> bool {
    if *next_slot >= MAX_IAT_PATCHES || *iat_ptr == hook_addr {
        return false;
    }
    let mut old_prot: u32 = 0;
    if VirtualProtect(
        iat_ptr as *const c_void,
        std::mem::size_of::<usize>(),
        PAGE_READWRITE,
        &mut old_prot,
    ) != 0
    {
        let prev = AtomicUsize::from_ptr(iat_ptr).swap(hook_addr, Ordering::AcqRel);
        let mut _ignored = 0u32;
        VirtualProtect(
            iat_ptr as *const c_void,
            std::mem::size_of::<usize>(),
            old_prot,
            &mut _ignored,
        );
        let slot = &IAT_PATCHES[*next_slot];
        slot.orig_fn.store(prev, Ordering::Release);
        slot.slot_addr.store(iat_ptr as usize, Ordering::Release);
        *next_slot += 1;
        return true;
    }
    false
}

unsafe fn patch_module_browser_iat(
    hmod: HMODULE,
    real_mem_status: usize,
    real_perf_info: usize,
    real_ntqsi: usize,
    real_dwm_attr: usize,
    real_get_window_rect: usize,
    next_slot: &mut usize,
) -> usize {
    if hmod.is_null() || *next_slot >= MAX_IAT_PATCHES {
        return 0;
    }
    let base = hmod as *const u8;
    if *(base as *const u16) != 0x5A4D {
        return 0;
    }
    let e_lfanew = *(base.add(0x3C) as *const u32) as usize;
    if e_lfanew < 0x40 || e_lfanew > 0x10_000 {
        return 0;
    }
    if *(base.add(e_lfanew) as *const u32) != 0x0000_4550 {
        return 0;
    }
    let opt = base.add(e_lfanew + 24);
    if *(opt as *const u16) != 0x020B {
        return 0;
    }
    let size_of_image = *(opt.add(56) as *const u32) as usize;
    let num_rva = *(opt.add(108) as *const u32) as usize;
    if size_of_image < 0x1000 || num_rva < 2 {
        return 0;
    }

    let hook_mem_addr = hooked_global_memory_status_ex as *const () as usize;
    let hook_perf_addr = hooked_get_performance_info as *const () as usize;
    let hook_ntqsi_addr = hooked_nt_query_system_information as *const () as usize;
    let hook_dwm_addr = hooked_dwm_get_window_attribute as *const () as usize;
    let hook_rect_addr = hooked_get_window_rect as *const () as usize;
    let mut patched = 0usize;

    // 1. Standard Import Directory (DataDirectory[1]): GlobalMemoryStatusEx, K32GetPerformanceInfo,
    //    NtQuerySystemInformation, DwmGetWindowAttribute, GetWindowRect.
    let imp_rva = *(opt.add(120) as *const u32) as usize;
    let imp_size = *(opt.add(124) as *const u32) as usize;
    if imp_rva != 0 && imp_size != 0 && imp_rva + 20 <= size_of_image {
        let mut desc_rva = imp_rva;
        while desc_rva + 20 <= size_of_image && *next_slot < MAX_IAT_PATCHES {
            let desc = base.add(desc_rva) as *const u32;
            let orig_first_thunk = *desc as usize;
            let name_rva = *desc.add(3) as usize;
            let first_thunk = *desc.add(4) as usize;
            if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            desc_rva += 20;

            if first_thunk == 0 || first_thunk >= size_of_image {
                continue;
            }
            let Some(dll_name) = read_cstr_bounded(base, name_rva, size_of_image) else {
                continue;
            };
            let is_sysinfo = is_kernel_sysinfo_dll(dll_name);
            let is_ntdll = dll_name.eq_ignore_ascii_case(b"ntdll.dll");
            let is_dwm = dll_name.eq_ignore_ascii_case(b"dwmapi.dll");
            let is_user32 = dll_name.eq_ignore_ascii_case(b"user32.dll");
            if !is_sysinfo && !is_ntdll && !is_dwm && !is_user32 {
                continue;
            }

            let ilt_base_rva = if orig_first_thunk != 0 {
                orig_first_thunk
            } else {
                first_thunk
            };
            let mut idx = 0usize;
            while *next_slot < MAX_IAT_PATCHES {
                let ilt_rva = ilt_base_rva + idx * 8;
                let iat_rva = first_thunk + idx * 8;
                if ilt_rva + 8 > size_of_image || iat_rva + 8 > size_of_image {
                    break;
                }
                let ilt_val = *(base.add(ilt_rva) as *const u64);
                let iat_ptr = base.add(iat_rva) as *mut usize;
                let cur_iat = *iat_ptr;
                if ilt_val == 0 && cur_iat == 0 {
                    break;
                }
                idx += 1;

                let fn_name = if orig_first_thunk != 0 && (ilt_val & (1u64 << 63)) == 0 {
                    let hint_name_rva = (ilt_val as usize).saturating_add(2);
                    read_cstr_bounded(base, hint_name_rva, size_of_image)
                } else {
                    None
                };

                let target_hook = if is_sysinfo
                    && (fn_name == Some(b"GlobalMemoryStatusEx".as_slice())
                        || (orig_first_thunk == 0 && cur_iat == real_mem_status))
                {
                    Some(hook_mem_addr)
                } else if is_sysinfo
                    && real_perf_info != 0
                    && (fn_name == Some(b"K32GetPerformanceInfo".as_slice())
                        || fn_name == Some(b"GetPerformanceInfo".as_slice())
                        || (orig_first_thunk == 0 && cur_iat == real_perf_info))
                {
                    Some(hook_perf_addr)
                } else if is_ntdll
                    && real_ntqsi != 0
                    && (fn_name == Some(b"NtQuerySystemInformation".as_slice())
                        || (orig_first_thunk == 0 && cur_iat == real_ntqsi))
                {
                    Some(hook_ntqsi_addr)
                } else if is_dwm
                    && real_dwm_attr != 0
                    && (fn_name == Some(b"DwmGetWindowAttribute".as_slice())
                        || (orig_first_thunk == 0 && cur_iat == real_dwm_attr))
                {
                    Some(hook_dwm_addr)
                } else if is_user32
                    && real_get_window_rect != 0
                    && (fn_name == Some(b"GetWindowRect".as_slice())
                        || (orig_first_thunk == 0 && cur_iat == real_get_window_rect))
                {
                    Some(hook_rect_addr)
                } else {
                    None
                };

                if let Some(hook_addr) = target_hook {
                    if patch_iat_slot(iat_ptr, hook_addr, next_slot) {
                        patched += 1;
                    }
                }
            }
        }
    }

    // 2. Delay-Load Import Directory (DataDirectory[13]): dwmapi.dll!DwmGetWindowAttribute
    //    and user32.dll!GetWindowRect (for Chromium's background NativeWindowOcclusionTrackerWin).
    if (real_dwm_attr != 0 || real_get_window_rect != 0) && num_rva > 13 {
        let delay_rva = *(opt.add(112 + 13 * 8) as *const u32) as usize;
        let delay_size = *(opt.add(112 + 13 * 8 + 4) as *const u32) as usize;
        if delay_rva != 0 && delay_size != 0 && delay_rva + 32 <= size_of_image {
            let mut d_rva = delay_rva;
            while d_rva + 32 <= size_of_image && *next_slot < MAX_IAT_PATCHES {
                let desc = base.add(d_rva) as *const u32;
                let attrs = *desc;
                let name_rva = *desc.add(1) as usize;
                let iat_rva_base = *desc.add(3) as usize;
                let int_rva_base = *desc.add(4) as usize;
                if name_rva == 0 && int_rva_base == 0 {
                    break;
                }
                d_rva += 32;

                // Only RVA-based delay descriptors (bit 0 == 1, standard on x64 Windows).
                if (attrs & 1) == 0 || iat_rva_base == 0 || int_rva_base == 0 {
                    continue;
                }
                let Some(dll_name) = read_cstr_bounded(base, name_rva, size_of_image) else {
                    continue;
                };
                let is_dwm = dll_name.eq_ignore_ascii_case(b"dwmapi.dll");
                let is_user32 = dll_name.eq_ignore_ascii_case(b"user32.dll");
                if !is_dwm && !is_user32 {
                    continue;
                }

                let mut idx = 0usize;
                while *next_slot < MAX_IAT_PATCHES {
                    let int_rva = int_rva_base + idx * 8;
                    let iat_rva = iat_rva_base + idx * 8;
                    if int_rva + 8 > size_of_image || iat_rva + 8 > size_of_image {
                        break;
                    }
                    let int_val = *(base.add(int_rva) as *const u64);
                    if int_val == 0 {
                        break;
                    }
                    idx += 1;

                    if (int_val & (1u64 << 63)) == 0 {
                        let hint_name_rva = (int_val as usize).saturating_add(2);
                        let fn_name = read_cstr_bounded(base, hint_name_rva, size_of_image);
                        let target_hook = if is_dwm
                            && real_dwm_attr != 0
                            && fn_name == Some(b"DwmGetWindowAttribute".as_slice())
                        {
                            Some(hook_dwm_addr)
                        } else if is_user32
                            && real_get_window_rect != 0
                            && fn_name == Some(b"GetWindowRect".as_slice())
                        {
                            Some(hook_rect_addr)
                        } else {
                            None
                        };
                        if let Some(hook_addr) = target_hook {
                            let iat_ptr = base.add(iat_rva) as *mut usize;
                            if patch_iat_slot(iat_ptr, hook_addr, next_slot) {
                                patched += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    patched
}

unsafe fn has_browser_engine_module() -> bool {
    for dll in [
        "chrome.dll\0",
        "msedge.dll\0",
        "libcef.dll\0",
        "xul.dll\0",
        "qt6webenginecore.dll\0",
        "qt5webenginecore.dll\0",
        "opera_browser.dll\0",
    ] {
        let wide: Vec<u16> = dll.encode_utf16().collect();
        if !GetModuleHandleW(wide.as_ptr()).is_null() {
            return true;
        }
    }
    false
}

unsafe fn install_mem_pressure_iat_hooks() -> usize {
    let k32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    let hk32 = GetModuleHandleW(k32.as_ptr());
    if hk32.is_null() {
        return 0;
    }
    let Some(real_mem_proc) = GetProcAddress(hk32, b"GlobalMemoryStatusEx\0".as_ptr()) else {
        return 0;
    };
    let real_mem = real_mem_proc as usize;
    ORIG_GLOBAL_MEM_STATUS_EX.store(real_mem, Ordering::Release);

    let real_perf = GetProcAddress(hk32, b"K32GetPerformanceInfo\0".as_ptr())
        .map(|f| f as usize)
        .unwrap_or(0);
    ORIG_GET_PERFORMANCE_INFO.store(real_perf, Ordering::Release);

    let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    let hntdll = GetModuleHandleW(ntdll_w.as_ptr());
    let real_ntqsi = if !hntdll.is_null() {
        GetProcAddress(hntdll, b"NtQuerySystemInformation\0".as_ptr())
            .map(|f| f as usize)
            .unwrap_or(0)
    } else {
        0
    };
    ORIG_NT_QUERY_SYSTEM_INFO.store(real_ntqsi, Ordering::Release);

    let dwm_w: Vec<u16> = "dwmapi.dll\0".encode_utf16().collect();
    let hdwm = {
        let existing = GetModuleHandleW(dwm_w.as_ptr());
        if !existing.is_null() {
            existing
        } else {
            LoadLibraryW(dwm_w.as_ptr())
        }
    };
    let real_dwm = if !hdwm.is_null() {
        GetProcAddress(hdwm, b"DwmGetWindowAttribute\0".as_ptr())
            .map(|f| f as usize)
            .unwrap_or(0)
    } else {
        0
    };
    ORIG_DWM_GET_WINDOW_ATTRIBUTE.store(real_dwm, Ordering::Release);

    let u32_w: Vec<u16> = "user32.dll\0".encode_utf16().collect();
    let hu32 = GetModuleHandleW(u32_w.as_ptr());
    let real_rect = if !hu32.is_null() {
        GetProcAddress(hu32, b"GetWindowRect\0".as_ptr())
            .map(|f| f as usize)
            .unwrap_or(0)
    } else {
        0
    };
    ORIG_GET_WINDOW_RECT.store(real_rect, Ordering::Release);

    let self_hmod = DLL_HMODULE.load(Ordering::Acquire) as HMODULE;
    let hproc = GetCurrentProcess();
    let mut modules: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
    let mut needed: u32 = 0;
    if K32EnumProcessModulesEx(
        hproc,
        modules.as_mut_ptr(),
        (modules.len() * std::mem::size_of::<HMODULE>()) as u32,
        &mut needed,
        LIST_MODULES_64BIT,
    ) == 0
    {
        return 0;
    }
    let count = (needed as usize / std::mem::size_of::<HMODULE>()).min(modules.len());
    let mut path_buf = [0u16; 520];
    let mut next_slot = 0usize;
    let mut total_patched = 0usize;

    for &hmod in &modules[..count] {
        if hmod.is_null() || hmod == self_hmod {
            continue;
        }
        let len = K32GetModuleFileNameExW(hproc, hmod, path_buf.as_mut_ptr(), path_buf.len() as u32);
        if len > 0 {
            let path = String::from_utf16_lossy(&path_buf[..len as usize]);
            if is_windows_system_module_path(&path) {
                continue;
            }
        }
        total_patched += patch_module_browser_iat(
            hmod,
            real_mem,
            real_perf,
            real_ntqsi,
            real_dwm,
            real_rect,
            &mut next_slot,
        );
    }
    total_patched
}

/// Evicts ONLY clean file-backed `MEM_IMAGE` and read-only `MEM_MAPPED` pages (e.g. `chrome.dll`,
/// `libcef.dll`, `.pak`, ICU/V8 snapshots) via `VirtualUnlock` — strictly skipping all `MEM_PRIVATE`
/// and writable pages so **0 bytes** ever go to `pagefile.sys` or `MemCompression`.
unsafe fn evict_clean_image_pages() {
    let mut addr: usize = 0;
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let mbi_len = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    while VirtualQuery(addr as *const c_void, &mut mbi, mbi_len) == mbi_len {
        let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if region_end <= addr {
            break;
        }
        if mbi.State == MEM_COMMIT && mbi.RegionSize >= 4096 {
            let base_prot = mbi.Protect & 0xFF;
            let is_clean_ro = base_prot == PAGE_READONLY || base_prot == PAGE_EXECUTE_READ;
            if is_clean_ro && (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED) {
                let _ = VirtualUnlock(mbi.BaseAddress, mbi.RegionSize);
            }
        }
        addr = region_end;
    }
}

unsafe fn should_deliver_pressure_pulse(ctrl: &SharedProcessControl) -> bool {
    if ctrl.shutdown_requested.load(Ordering::Acquire) != 0 {
        return false;
    }
    let now = now_unix_ms();
    let hb = ctrl.daemon_heartbeat_ms.load(Ordering::Acquire);
    if hb != 0 && now.saturating_sub(hb) > HEARTBEAT_FAILOPEN_MS {
        return false;
    }
    if ctrl.mem_pressure_active.load(Ordering::Acquire) == 0 {
        MEM_PRESSURE_UNTIL_MS.store(0, Ordering::Release);
        return false;
    }
    // Zero-race foreground check: if this process owns the foreground window, immediately
    // report real OS memory stats even before FocusGate's worker clears mem_pressure_active.
    let fg = GetForegroundWindow();
    if !fg.is_null() {
        let mut fg_pid: u32 = 0;
        GetWindowThreadProcessId(fg, &mut fg_pid);
        if fg_pid == GetCurrentProcessId() {
            MEM_PRESSURE_UNTIL_MS.store(0, Ordering::Release);
            return false;
        }
    }
    let seq = ctrl.mem_pressure_seq.load(Ordering::Acquire);
    let last_seq = LAST_MEM_PRESSURE_SEQ.load(Ordering::Acquire);
    if seq != 0 && seq != last_seq {
        if LAST_MEM_PRESSURE_SEQ
            .compare_exchange(last_seq, seq, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            MEM_PRESSURE_UNTIL_MS
                .store(now.saturating_add(MEM_PRESSURE_PULSE_DURATION_MS), Ordering::Release);
        }
    }
    now < MEM_PRESSURE_UNTIL_MS.load(Ordering::Acquire)
}

unsafe fn uninstall_mem_pressure_iat_hooks() {
    for slot in &IAT_PATCHES {
        let addr = slot.slot_addr.swap(0, Ordering::AcqRel);
        let orig = slot.orig_fn.swap(0, Ordering::AcqRel);
        if addr == 0 || orig == 0 {
            continue;
        }
        let iat_ptr = addr as *mut usize;
        let mut old_prot: u32 = 0;
        if VirtualProtect(
            iat_ptr as *const c_void,
            std::mem::size_of::<usize>(),
            PAGE_READWRITE,
            &mut old_prot,
        ) != 0
        {
            AtomicUsize::from_ptr(iat_ptr).store(orig, Ordering::Release);
            let mut _ignored = 0u32;
            VirtualProtect(
                iat_ptr as *const c_void,
                std::mem::size_of::<usize>(),
                old_prot,
                &mut _ignored,
            );
        }
    }
    MEM_PRESSURE_UNTIL_MS.store(0, Ordering::Release);
}

unsafe extern "system" fn hooked_global_memory_status_ex(lp_buffer: *mut MemoryStatusEx) -> i32 {
    let _guard = HookCallGuard::enter();
    let orig = ORIG_GLOBAL_MEM_STATUS_EX.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: GlobalMemoryStatusExFn = std::mem::transmute(orig);
    let ok = f(lp_buffer);
    if ok == 0 || lp_buffer.is_null() {
        return ok;
    }

    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() {
        return ok;
    }
    let ctrl = &*ctrl_ptr;
    if should_deliver_pressure_pulse(ctrl) {
        let st = &mut *lp_buffer;
        st.dw_memory_load = st.dw_memory_load.max(98);
        st.ull_avail_phys = st.ull_avail_phys.min(MEM_PRESSURE_FAKE_AVAIL_PHYS);
        st.ull_avail_page_file = st.ull_avail_page_file.min(MEM_PRESSURE_FAKE_AVAIL_PAGEFILE);
        ctrl.mem_pressure_pulses.fetch_add(1, Ordering::Relaxed);
    }

    ok
}

unsafe extern "system" fn hooked_get_performance_info(
    pinfo: *mut PerformanceInformation,
    cb: u32,
) -> i32 {
    let _guard = HookCallGuard::enter();
    let orig = ORIG_GET_PERFORMANCE_INFO.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: GetPerformanceInfoFn = std::mem::transmute(orig);
    let ok = f(pinfo, cb);
    if ok == 0 || pinfo.is_null() || (cb as usize) < std::mem::size_of::<PerformanceInformation>() {
        return ok;
    }

    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() {
        return ok;
    }
    let ctrl = &*ctrl_ptr;
    if should_deliver_pressure_pulse(ctrl) {
        let info = &mut *pinfo;
        let page_sz = info.page_size.max(4096);
        let max_avail_pages = (MEM_PRESSURE_FAKE_AVAIL_PHYS as usize) / page_sz;
        info.physical_available = info.physical_available.min(max_avail_pages);
        if info.commit_limit > 0 {
            let high_commit = info.commit_limit.saturating_mul(98) / 100;
            info.commit_total = info.commit_total.max(high_commit);
        }
        ctrl.mem_pressure_pulses.fetch_add(1, Ordering::Relaxed);
    }

    ok
}

unsafe extern "system" fn hooked_nt_query_system_information(
    info_class: u32,
    info_ptr: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    let _guard = HookCallGuard::enter();
    let orig = ORIG_NT_QUERY_SYSTEM_INFO.load(Ordering::Acquire);
    if orig == 0 {
        return -1;
    }
    let f: NtQuerySystemInformationFn = std::mem::transmute(orig);
    let status = f(info_class, info_ptr, info_len, return_len);
    if status != 0
        || info_class != SYSTEM_PERFORMANCE_INFORMATION_CLASS
        || info_ptr.is_null()
        || (info_len as usize) < std::mem::size_of::<SystemPerformanceInformation>()
    {
        return status;
    }

    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() {
        return status;
    }
    let ctrl = &*ctrl_ptr;
    if should_deliver_pressure_pulse(ctrl) {
        let spi = &mut *(info_ptr as *mut SystemPerformanceInformation);
        let max_avail_pages = (MEM_PRESSURE_FAKE_AVAIL_PHYS / 4096) as u32;
        spi.available_pages = spi.available_pages.min(max_avail_pages);
        if spi.commit_limit > 0 {
            let high_commit = spi.commit_limit.saturating_mul(99) / 100;
            spi.committed_pages = spi.committed_pages.max(high_commit);
        }
        ctrl.mem_pressure_pulses.fetch_add(1, Ordering::Relaxed);
    }

    status
}

/// Background-thread-only `GetWindowRect` hook for Chromium's `NativeWindowOcclusionTrackerWin`.
/// Returns an empty rect ONLY on non-UI worker threads (`GetCurrentThreadId() != win_tid`) while
/// unfocused so Chromium marks the window `OCCLUDED` (releasing GPU compositor surfaces and
/// invoking `WebContents::WasHidden()`) without ever affecting UI-thread layout, clicks, or focus.
unsafe extern "system" fn hooked_get_window_rect(hwnd: HWND, rect: *mut RECT) -> i32 {
    let _guard = HookCallGuard::enter();
    let orig = ORIG_GET_WINDOW_RECT.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    let f: GetWindowRectFn = std::mem::transmute(orig);
    let ok = f(hwnd, rect);
    if ok == 0 || rect.is_null() {
        return ok;
    }

    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() {
        return ok;
    }
    let ctrl = &*ctrl_ptr;
    if ctrl.shutdown_requested.load(Ordering::Acquire) != 0
        || ctrl.mem_pressure_active.load(Ordering::Acquire) == 0
    {
        return ok;
    }
    let hb = ctrl.daemon_heartbeat_ms.load(Ordering::Acquire);
    if hb != 0 && now_unix_ms().saturating_sub(hb) > HEARTBEAT_FAILOPEN_MS {
        return ok;
    }

    let self_pid = GetCurrentProcessId();
    if is_self_process_foreground() {
        return ok;
    }
    let mut win_pid: u32 = 0;
    let win_tid = GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == self_pid && win_tid != 0 && win_tid != GetCurrentThreadId() {
        *rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
    }

    ok
}

unsafe extern "system" fn hooked_dwm_get_window_attribute(
    hwnd: HWND,
    dw_attribute: u32,
    pv_attribute: *mut c_void,
    cb_attribute: u32,
) -> i32 {
    let _guard = HookCallGuard::enter();
    let orig = ORIG_DWM_GET_WINDOW_ATTRIBUTE.load(Ordering::Acquire);
    if orig == 0 {
        return -1;
    }
    let f: DwmGetWindowAttributeFn = std::mem::transmute(orig);
    let hr = f(hwnd, dw_attribute, pv_attribute, cb_attribute);
    if hr != S_OK || dw_attribute != DWMWA_CLOAKED || cb_attribute < 4 || pv_attribute.is_null() {
        return hr;
    }

    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() {
        return hr;
    }
    let ctrl = &*ctrl_ptr;
    if ctrl.shutdown_requested.load(Ordering::Acquire) != 0
        || ctrl.mem_pressure_active.load(Ordering::Acquire) == 0
    {
        return hr;
    }
    let hb = ctrl.daemon_heartbeat_ms.load(Ordering::Acquire);
    if hb != 0 && now_unix_ms().saturating_sub(hb) > HEARTBEAT_FAILOPEN_MS {
        return hr;
    }

    let self_pid = GetCurrentProcessId();
    // Zero-race foreground check: if this process already owns the foreground window,
    // immediately report real uncloaked state even before FocusGate's worker ticks!
    let fg = GetForegroundWindow();
    if !fg.is_null() {
        let mut fg_pid: u32 = 0;
        GetWindowThreadProcessId(fg, &mut fg_pid);
        if fg_pid == self_pid {
            return hr;
        }
    }

    let mut win_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == self_pid {
        *(pv_attribute as *mut u32) = DWM_CLOAKED_APP;
    }

    hr
}

unsafe fn find_exe_iat_slot(hmod: HMODULE, dll_target: &[u8], fn_target: &[u8]) -> Option<*mut usize> {
    if hmod.is_null() {
        return None;
    }
    let base = hmod as *const u8;
    if *(base as *const u16) != 0x5A4D {
        return None;
    }
    let e_lfanew = *(base.add(0x3C) as *const u32) as usize;
    if e_lfanew < 0x40 || e_lfanew > 0x10_000 || *(base.add(e_lfanew) as *const u32) != 0x0000_4550 {
        return None;
    }
    let opt = base.add(e_lfanew + 24);
    if *(opt as *const u16) != 0x020B {
        return None;
    }
    let size_of_image = *(opt.add(56) as *const u32) as usize;
    let imp_rva = *(opt.add(120) as *const u32) as usize;
    let imp_size = *(opt.add(124) as *const u32) as usize;
    if imp_rva == 0 || imp_size == 0 || imp_rva + 20 > size_of_image {
        return None;
    }

    let mut desc_rva = imp_rva;
    while desc_rva + 20 <= size_of_image {
        let desc = base.add(desc_rva) as *const u32;
        let orig_first_thunk = *desc as usize;
        let name_rva = *desc.add(3) as usize;
        let first_thunk = *desc.add(4) as usize;
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        desc_rva += 20;

        let Some(dll_name) = read_cstr_bounded(base, name_rva, size_of_image) else {
            continue;
        };
        if !dll_name.eq_ignore_ascii_case(dll_target) || orig_first_thunk == 0 || first_thunk == 0 {
            continue;
        }

        let mut idx = 0usize;
        loop {
            let ilt_rva = orig_first_thunk + idx * 8;
            let iat_rva = first_thunk + idx * 8;
            if ilt_rva + 8 > size_of_image || iat_rva + 8 > size_of_image {
                break;
            }
            let ilt_val = *(base.add(ilt_rva) as *const u64);
            if ilt_val == 0 {
                break;
            }
            idx += 1;
            if (ilt_val & (1u64 << 63)) == 0 {
                let hint_name_rva = (ilt_val as usize).saturating_add(2);
                if read_cstr_bounded(base, hint_name_rva, size_of_image) == Some(fn_target) {
                    return Some(base.add(iat_rva) as *mut usize);
                }
            }
        }
    }
    None
}

unsafe fn restore_qpc_iat_slot() {
    let slot_addr = ELECTRON_V8.qpc_iat_slot.swap(0, Ordering::AcqRel);
    let orig = ELECTRON_V8.orig_qpc.load(Ordering::Acquire);
    if slot_addr == 0 || orig == 0 {
        return;
    }
    let iat_ptr = slot_addr as *mut usize;
    let mut old_prot: u32 = 0;
    if VirtualProtect(
        iat_ptr as *const c_void,
        std::mem::size_of::<usize>(),
        PAGE_READWRITE,
        &mut old_prot,
    ) != 0
    {
        AtomicUsize::from_ptr(iat_ptr).store(orig, Ordering::Release);
        let mut _ignored = 0u32;
        VirtualProtect(
            iat_ptr as *const c_void,
            std::mem::size_of::<usize>(),
            old_prot,
            &mut _ignored,
        );
    }
}

/// Structurally detects Electron / Node+V8 hosts via exported V8 C++ ABI symbols and installs
/// a one-shot `QueryPerformanceCounter` IAT capture to grab `v8::Isolate*` on V8's own thread
/// (Chromium's `TimeTicks::Now()` calls QPC continuously; self-unpatches immediately on capture).
unsafe fn install_electron_v8_engine_hook() -> bool {
    let exe_mod = GetModuleHandleW(std::ptr::null());
    if exe_mod.is_null() {
        return false;
    }
    let Some(try_cur) = GetProcAddress(exe_mod, b"?TryGetCurrent@Isolate@v8@@SAPEAV12@XZ\0".as_ptr()) else {
        return false;
    };
    let Some(req_int) = GetProcAddress(exe_mod, b"?RequestInterrupt@Isolate@v8@@QEAAXP6AXPEAV12@PEAX@Z1@Z\0".as_ptr()) else {
        return false;
    };
    let Some(in_bg) = GetProcAddress(exe_mod, b"?IsolateInBackgroundNotification@Isolate@v8@@QEAAXXZ\0".as_ptr()) else {
        return false;
    };
    let Some(in_fg) = GetProcAddress(exe_mod, b"?IsolateInForegroundNotification@Isolate@v8@@QEAAXXZ\0".as_ptr()) else {
        return false;
    };
    let Some(low_mem) = GetProcAddress(exe_mod, b"?LowMemoryNotification@Isolate@v8@@QEAAXXZ\0".as_ptr()) else {
        return false;
    };
    let Some(mem_pres) = GetProcAddress(exe_mod, b"?MemoryPressureNotification@Isolate@v8@@QEAAXW4MemoryPressureLevel@2@@Z\0".as_ptr()) else {
        return false;
    };

    ELECTRON_V8.try_get_current.store(try_cur as usize, Ordering::Release);
    ELECTRON_V8.request_interrupt.store(req_int as usize, Ordering::Release);
    ELECTRON_V8.in_background.store(in_bg as usize, Ordering::Release);
    ELECTRON_V8.in_foreground.store(in_fg as usize, Ordering::Release);
    ELECTRON_V8.low_memory.store(low_mem as usize, Ordering::Release);
    ELECTRON_V8.mem_pressure.store(mem_pres as usize, Ordering::Release);

    // Optional JS execution symbols (verified MSVC x64 sret ABI) for active DOM media/canvas stripping.
    if let (Some(hs_c), Some(hs_d), Some(gctx), Some(s_utf8), Some(sc_c), Some(sc_r)) = (
        GetProcAddress(exe_mod, b"??0HandleScope@v8@@QEAA@PEAVIsolate@1@@Z\0".as_ptr()),
        GetProcAddress(exe_mod, b"??1HandleScope@v8@@QEAA@XZ\0".as_ptr()),
        GetProcAddress(exe_mod, b"?GetCurrentContext@Isolate@v8@@QEAA?AV?$Local@VContext@v8@@@2@XZ\0".as_ptr()),
        GetProcAddress(exe_mod, b"?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@2@H@Z\0".as_ptr()),
        GetProcAddress(exe_mod, b"?Compile@Script@v8@@SA?AV?$MaybeLocal@VScript@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VString@v8@@@2@PEAVScriptOrigin@2@@Z\0".as_ptr()),
        GetProcAddress(exe_mod, b"?Run@Script@v8@@QEAA?AV?$MaybeLocal@VValue@v8@@@2@V?$Local@VContext@v8@@@2@@Z\0".as_ptr()),
    ) {
        ELECTRON_V8.handle_scope_ctor.store(hs_c as usize, Ordering::Release);
        ELECTRON_V8.handle_scope_dtor.store(hs_d as usize, Ordering::Release);
        ELECTRON_V8.get_current_context.store(gctx as usize, Ordering::Release);
        ELECTRON_V8.string_new_utf8.store(s_utf8 as usize, Ordering::Release);
        ELECTRON_V8.script_compile.store(sc_c as usize, Ordering::Release);
        ELECTRON_V8.script_run.store(sc_r as usize, Ordering::Release);
    }

    let Some(iat_ptr) = find_exe_iat_slot(exe_mod, b"kernel32.dll", b"QueryPerformanceCounter") else {
        return false;
    };
    let hook_addr = hooked_qpc_capture as *const () as usize;
    let mut old_prot: u32 = 0;
    if VirtualProtect(
        iat_ptr as *const c_void,
        std::mem::size_of::<usize>(),
        PAGE_READWRITE,
        &mut old_prot,
    ) != 0
    {
        let prev = AtomicUsize::from_ptr(iat_ptr).swap(hook_addr, Ordering::AcqRel);
        let mut _ignored = 0u32;
        VirtualProtect(
            iat_ptr as *const c_void,
            std::mem::size_of::<usize>(),
            old_prot,
            &mut _ignored,
        );
        ELECTRON_V8.orig_qpc.store(prev, Ordering::Release);
        ELECTRON_V8.qpc_iat_slot.store(iat_ptr as usize, Ordering::Release);
        return true;
    }
    false
}

unsafe extern "system" fn hooked_qpc_capture(lp_perf_count: *mut i64) -> i32 {
    let _guard = HookCallGuard::enter();
    if ELECTRON_V8.captured_isolate.load(Ordering::Acquire) == 0 {
        let try_fn_addr = ELECTRON_V8.try_get_current.load(Ordering::Acquire);
        if try_fn_addr != 0 {
            let try_fn: V8TryGetCurrentFn = std::mem::transmute(try_fn_addr);
            let iso = try_fn();
            if !iso.is_null() {
                if ELECTRON_V8
                    .captured_isolate
                    .compare_exchange(0, iso as usize, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    restore_qpc_iat_slot();
                }
            }
        }
    }
    let orig = ELECTRON_V8.orig_qpc.load(Ordering::Acquire);
    if orig != 0 {
        let f: QueryPerformanceCounterFn = std::mem::transmute(orig);
        f(lp_perf_count)
    } else {
        0
    }
}

// The app's own background timer setting is never changed. An app that keeps a connection alive
// while hidden (Discord) turns Chromium's background throttling off on purpose: with it on, a
// page hidden for five minutes gets its timers once a minute, the 41 s keep-alive goes out late
// and the server ends the session, which shows as a loading screen on return. Builds up to 0.2.0
// switched throttling on here; an app they touched is still running with it (`__fgWakeBound` is
// their mark), so each of its windows is switched back off once. An app that wanted throttling
// on has it again the next time it starts.
const ELECTRON_STRIP_JS: &str = r#"
(function(){try{
  var getElectron = function(){
    if(typeof process==='undefined'||!process.versions||!process.versions.electron) return null;
    try{ if(process.mainModule&&process.mainModule.require) return process.mainModule.require('electron'); }catch(_){}
    try{ if(typeof process.getBuiltinModule==='function') return process.getBuiltinModule('module')._load('electron',null,false); }catch(_){}
    return null;
  };
  var e = getElectron();
  if(!e) return;
  if(e.session&&e.session.defaultSession){
    try{ e.session.defaultSession.clearCache().catch(function(){}); }catch(_){}
    try{ if(typeof e.session.defaultSession.clearCodeCaches==='function') e.session.defaultSession.clearCodeCaches({}).catch(function(){}); }catch(_){}
  }
  if(!e.BrowserWindow) return;
  var stripDom = "(function(){try{if(window.__fgS)return;window.__fgS=true;document.querySelectorAll('img').forEach(function(x){if(x.src){x.dataset.fgSrc=x.src;x.removeAttribute('src');}if(x.srcset){x.dataset.fgSrcset=x.srcset;x.removeAttribute('srcset');}});document.querySelectorAll('[style*=\"background-image\"]').forEach(function(el){var b=el.style.backgroundImage;if(b&&b!=='none'){el.dataset.fgBg=b;el.style.backgroundImage='none';}});document.querySelectorAll('video').forEach(function(v){if(!v.paused&&v.muted){v.dataset.fgP='1';v.pause();}});try{if(performance&&performance.clearResourceTimings)performance.clearResourceTimings();}catch(_){}}catch(_){}})();";
  var restoreDom = "(function(){try{if(!window.__fgS)return;window.__fgS=false;document.querySelectorAll('img[data-fg-src],img[data-fg-srcset]').forEach(function(x){if(x.dataset.fgSrc){x.src=x.dataset.fgSrc;delete x.dataset.fgSrc;}if(x.dataset.fgSrcset){x.srcset=x.dataset.fgSrcset;delete x.dataset.fgSrcset;}});document.querySelectorAll('[data-fg-bg]').forEach(function(el){el.style.backgroundImage=el.dataset.fgBg;delete el.dataset.fgBg;});document.querySelectorAll('video[data-fg-p]').forEach(function(v){delete v.dataset.fgP;v.play().catch(function(){});});}catch(_){}})();";
  if(globalThis.__fgWakeBound && !globalThis.__fgTimersOwn){
    e.BrowserWindow.getAllWindows().forEach(function(w){ try{ w.webContents.setBackgroundThrottling(false); }catch(_){} });
  }
  globalThis.__fgTimersOwn = true;
  if(!globalThis.__fgFrozenWins) globalThis.__fgFrozenWins = Object.create(null);
  if(!globalThis.__fgWakeBound) globalThis.__fgWakeBound = Object.create(null);
  globalThis.__fgWakeWin = function(w){
    try{
      if(!w||w.isDestroyed()||!w.webContents||w.webContents.isDestroyed()) return;
      delete globalThis.__fgWakeBound[w.id];
      var wasFrozen = !!globalThis.__fgFrozenWins[w.id];
      delete globalThis.__fgFrozenWins[w.id];
      var dbg = w.webContents.debugger;
      if(wasFrozen && dbg && !w.webContents.isDevToolsOpened() && !dbg.isAttached()){
        try{
          dbg.attach('1.3');
          dbg.sendCommand('Page.setWebLifecycleState',{state:'active'}).catch(function(){})
            .finally(function(){
              try{ if(dbg.isAttached()) dbg.detach(); }catch(_){}
              try{ w.webContents.executeJavaScript(restoreDom).catch(function(){}); }catch(_){}
            });
          return;
        }catch(_){}
      }
      w.webContents.executeJavaScript(restoreDom).catch(function(){});
    }catch(_){}
  };
  e.BrowserWindow.getAllWindows().forEach(function(w){
    try{
      if(!w||w.isDestroyed()||w.isFocused()||!w.webContents||w.webContents.isDestroyed()) return;
      if(!globalThis.__fgWakeBound[w.id]){
        globalThis.__fgWakeBound[w.id] = true;
        w.once('focus', function(){ globalThis.__fgWakeWin(w); });
        w.once('show', function(){ globalThis.__fgWakeWin(w); });
      }
      w.webContents.executeJavaScript(stripDom).catch(function(){})
        .then(function(){ return new Promise(function(r){ setTimeout(r, 300); }); })
        .then(function(){
          if(w.isDestroyed()||w.isFocused()||!w.webContents||w.webContents.isDestroyed()) return;
          var dbg = w.webContents.debugger;
          if(!dbg || w.webContents.isDevToolsOpened() || dbg.isAttached()) return;
          dbg.attach('1.3');
          return Promise.resolve()
            .then(function(){ return dbg.sendCommand('Network.clearBrowserCache').catch(function(){}); })
            .then(function(){ return dbg.sendCommand('Memory.setPressureNotificationsSuppressed',{suppressed:false}).catch(function(){}); })
            .then(function(){ return dbg.sendCommand('Memory.simulatePressureNotification',{level:'critical'}).catch(function(){}); })
            .then(function(){ return dbg.sendCommand('HeapProfiler.collectGarbage').catch(function(){}); })
            .then(function(){ return new Promise(function(r){ setTimeout(r, 400); }); })
            .then(function(){ return dbg.sendCommand('HeapProfiler.collectGarbage').catch(function(){}); })
            .finally(function(){ try{ if(dbg.isAttached()) dbg.detach(); }catch(_){} });
        }).catch(function(){});
    }catch(_){}
  });
}catch(_){}})();
"#;

const ELECTRON_RESTORE_JS: &str = r#"
(function(){try{
  var getElectron = function(){
    if(typeof process==='undefined'||!process.versions||!process.versions.electron) return null;
    try{ if(process.mainModule&&process.mainModule.require) return process.mainModule.require('electron'); }catch(_){}
    try{ if(typeof process.getBuiltinModule==='function') return process.getBuiltinModule('module')._load('electron',null,false); }catch(_){}
    return null;
  };
  var e = getElectron();
  if(!e||!e.BrowserWindow) return;
  var restoreDom = "(function(){try{if(!window.__fgS)return;window.__fgS=false;document.querySelectorAll('img[data-fg-src],img[data-fg-srcset]').forEach(function(x){if(x.dataset.fgSrc){x.src=x.dataset.fgSrc;delete x.dataset.fgSrc;}if(x.dataset.fgSrcset){x.srcset=x.dataset.fgSrcset;delete x.dataset.fgSrcset;}});document.querySelectorAll('[data-fg-bg]').forEach(function(el){el.style.backgroundImage=el.dataset.fgBg;delete el.dataset.fgBg;});document.querySelectorAll('video[data-fg-p]').forEach(function(v){delete v.dataset.fgP;v.play().catch(function(){});});}catch(_){}})();";
  e.BrowserWindow.getAllWindows().forEach(function(w){
    try{
      if(!w||w.isDestroyed()||!w.webContents||w.webContents.isDestroyed()) return;
      if(typeof globalThis.__fgWakeWin==='function'){
        globalThis.__fgWakeWin(w);
      } else {
        w.webContents.executeJavaScript(restoreDom).catch(function(){});
      }
    }catch(_){}
  });
}catch(_){}})();
"#;

unsafe fn run_v8_js_if_context_entered(isolate: *mut c_void, js: &str) -> bool {
    let hs_c = ELECTRON_V8.handle_scope_ctor.load(Ordering::Acquire);
    let hs_d = ELECTRON_V8.handle_scope_dtor.load(Ordering::Acquire);
    let gctx = ELECTRON_V8.get_current_context.load(Ordering::Acquire);
    let s_utf8 = ELECTRON_V8.string_new_utf8.load(Ordering::Acquire);
    let sc_c = ELECTRON_V8.script_compile.load(Ordering::Acquire);
    let sc_r = ELECTRON_V8.script_run.load(Ordering::Acquire);
    if hs_c == 0 || hs_d == 0 || gctx == 0 || s_utf8 == 0 || sc_c == 0 || sc_r == 0 {
        return false;
    }
    let ctor: V8HandleScopeCtorFn = std::mem::transmute(hs_c);
    let dtor: V8HandleScopeDtorFn = std::mem::transmute(hs_d);
    let get_ctx: V8GetCurrentContextFn = std::mem::transmute(gctx);
    let new_str: V8StringNewUtf8Fn = std::mem::transmute(s_utf8);
    let compile: V8ScriptCompileFn = std::mem::transmute(sc_c);
    let run: V8ScriptRunFn = std::mem::transmute(sc_r);

    let mut scope = [0usize; 3];
    ctor(&mut scope, isolate);

    let mut ctx_local: usize = 0;
    get_ctx(isolate, &mut ctx_local);
    let mut ran = false;
    if ctx_local != 0 {
        let mut str_local: usize = 0;
        new_str(&mut str_local, isolate, js.as_ptr(), 0, js.len() as i32);
        if str_local != 0 {
            let mut script_local: usize = 0;
            compile(&mut script_local, ctx_local, str_local, std::ptr::null());
            if script_local != 0 {
                let mut res_local: usize = 0;
                run(script_local as *mut c_void, &mut res_local, ctx_local);
                ran = true;
            }
        }
    }

    dtor(&mut scope);
    ran
}

unsafe extern "C" fn v8_unfocus_strip_cb(isolate: *mut c_void, _data: *mut c_void) {
    let _guard = HookCallGuard::enter();
    ELECTRON_V8.pending_interrupts.fetch_sub(1, Ordering::AcqRel);
    if isolate.is_null() {
        return;
    }
    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() || (*ctrl_ptr).shutdown_requested.load(Ordering::Acquire) != 0 {
        return;
    }
    let _ = run_v8_js_if_context_entered(isolate, ELECTRON_STRIP_JS);
    let bg_addr = ELECTRON_V8.in_background.load(Ordering::Acquire);
    let pres_addr = ELECTRON_V8.mem_pressure.load(Ordering::Acquire);
    let low_addr = ELECTRON_V8.low_memory.load(Ordering::Acquire);
    if bg_addr != 0 {
        let f: V8VoidIsolateFn = std::mem::transmute(bg_addr);
        f(isolate);
    }
    if pres_addr != 0 {
        let f: V8MemPressureFn = std::mem::transmute(pres_addr);
        f(isolate, 2); // kCritical
    }
    if low_addr != 0 {
        let f: V8VoidIsolateFn = std::mem::transmute(low_addr);
        f(isolate);
    }
    (*ctrl_ptr).mem_pressure_pulses.fetch_add(1, Ordering::Relaxed);
}

unsafe extern "C" fn v8_focus_restore_cb(isolate: *mut c_void, _data: *mut c_void) {
    let _guard = HookCallGuard::enter();
    ELECTRON_V8.pending_interrupts.fetch_sub(1, Ordering::AcqRel);
    if isolate.is_null() {
        return;
    }
    let fg_addr = ELECTRON_V8.in_foreground.load(Ordering::Acquire);
    let pres_addr = ELECTRON_V8.mem_pressure.load(Ordering::Acquire);
    if pres_addr != 0 {
        let f: V8MemPressureFn = std::mem::transmute(pres_addr);
        f(isolate, 0); // kNone
    }
    if fg_addr != 0 {
        let f: V8VoidIsolateFn = std::mem::transmute(fg_addr);
        f(isolate);
    }
    let _ = run_v8_js_if_context_entered(isolate, ELECTRON_RESTORE_JS);
}

unsafe extern "system" fn wake_self_windows_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
    let self_pid = lparam as u32;
    let mut win_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == self_pid {
        PostMessageW(hwnd, WM_NULL, 0, 0);
    }
    1
}

unsafe fn wake_self_ui_loop() {
    EnumWindows(Some(wake_self_windows_cb), GetCurrentProcessId() as LPARAM);
}

unsafe fn drive_electron_v8_gc(ctrl: &SharedProcessControl, mp_mode: u32, mp_seq: u64) {
    let iso = ELECTRON_V8.captured_isolate.load(Ordering::Acquire) as *mut c_void;
    let req_addr = ELECTRON_V8.request_interrupt.load(Ordering::Acquire);
    if iso.is_null() || req_addr == 0 {
        return;
    }
    let req_int: V8RequestInterruptFn = std::mem::transmute(req_addr);
    let prev_mode = ELECTRON_V8.applied_mode.load(Ordering::Acquire);
    if mp_mode != MEM_PRESSURE_OFF && ctrl.shutdown_requested.load(Ordering::Acquire) == 0 {
        let last_seq = ELECTRON_V8.last_v8_gc_seq.load(Ordering::Acquire);
        let entered_unfocused = prev_mode == MEM_PRESSURE_OFF;
        let new_seq = mp_seq != 0 && mp_seq != last_seq && entered_unfocused;
        if entered_unfocused || new_seq {
            ELECTRON_V8.applied_mode.store(mp_mode, Ordering::Release);
            if mp_seq != 0 {
                ELECTRON_V8.last_v8_gc_seq.store(mp_seq, Ordering::Release);
            }
            ELECTRON_V8.in_bg_state.store(true, Ordering::Release);
            ELECTRON_V8.pending_interrupts.fetch_add(1, Ordering::AcqRel);
            req_int(iso, v8_unfocus_strip_cb, mp_mode as usize as *mut c_void);
            wake_self_ui_loop();
        } else if mp_mode != prev_mode {
            ELECTRON_V8.applied_mode.store(mp_mode, Ordering::Release);
        }
    } else if prev_mode != MEM_PRESSURE_OFF
        || ELECTRON_V8.in_bg_state.swap(false, Ordering::AcqRel)
    {
        ELECTRON_V8.applied_mode.store(MEM_PRESSURE_OFF, Ordering::Release);
        ELECTRON_V8.in_bg_state.store(false, Ordering::Release);
        ELECTRON_V8.pending_interrupts.fetch_add(1, Ordering::AcqRel);
        req_int(iso, v8_focus_restore_cb, std::ptr::null_mut());
        wake_self_ui_loop();
    }
}

unsafe fn uninstall_electron_v8_hook() {
    restore_qpc_iat_slot();
    ELECTRON_V8.captured_isolate.store(0, Ordering::Release);
    ELECTRON_V8.in_bg_state.store(false, Ordering::Release);
    ELECTRON_V8.applied_mode.store(MEM_PRESSURE_OFF, Ordering::Release);
}

unsafe fn is_self_process_foreground() -> bool {
    let fg = GetForegroundWindow();
    if fg.is_null() {
        return false;
    }
    let mut fg_pid: u32 = 0;
    GetWindowThreadProcessId(fg, &mut fg_pid);
    fg_pid == GetCurrentProcessId()
}

struct OcclusionNotifyCtx {
    self_pid: u32,
    event: u32,
}

unsafe extern "system" fn enum_self_windows_occlusion_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &*(lparam as *const OcclusionNotifyCtx);
    let mut win_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == ctx.self_pid && IsWindowVisible(hwnd) != 0 {
        NotifyWinEvent(ctx.event, hwnd, OBJID_WINDOW, CHILDID_SELF);
        NotifyWinEvent(EVENT_OBJECT_LOCATIONCHANGE, hwnd, OBJID_WINDOW, CHILDID_SELF);
    }
    1
}

/// Prompts Chromium's `NativeWindowOcclusionTrackerWin` to immediately recalculate occlusion
/// without moving, hiding, or stealing focus from any window.
unsafe fn notify_self_windows_occlusion(cloaked: bool) {
    let ctx = OcclusionNotifyCtx {
        self_pid: GetCurrentProcessId(),
        event: if cloaked {
            EVENT_OBJECT_CLOAKED
        } else {
            EVENT_OBJECT_UNCLOAKED
        },
    };
    EnumWindows(
        Some(enum_self_windows_occlusion_cb),
        &ctx as *const OcclusionNotifyCtx as LPARAM,
    );
}

unsafe fn drive_occlusion_cloak_notification(mp_active: bool) {
    if ORIG_DWM_GET_WINDOW_ATTRIBUTE.load(Ordering::Acquire) == 0
        && ORIG_GET_WINDOW_RECT.load(Ordering::Acquire) == 0
    {
        return;
    }
    if mp_active {
        if !OCCLUSION_CLOAK_NOTIFIED.swap(true, Ordering::AcqRel) {
            notify_self_windows_occlusion(true);
        }
    } else if OCCLUSION_CLOAK_NOTIFIED.swap(false, Ordering::AcqRel) {
        notify_self_windows_occlusion(false);
    }
}

/// Structurally detects CEF hosts (`libcef.dll` loaded — e.g. Spotify, Steam, Epic, OBS) and
/// resolves official CEF C API entry points (`cef_post_task`, `cef_browser_host_get_browser_by_identifier`,
/// `cef_version_info`) for non-destructive CDP memory purging & page lifecycle freeze on `TID_UI`.
unsafe fn install_cef_engine_hook() -> bool {
    let cef_w: Vec<u16> = "libcef.dll\0".encode_utf16().collect();
    let hcef = GetModuleHandleW(cef_w.as_ptr());
    if hcef.is_null() {
        return false;
    }
    let Some(post_task) = GetProcAddress(hcef, b"cef_post_task\0".as_ptr()) else {
        return false;
    };
    let Some(get_browser) =
        GetProcAddress(hcef, b"cef_browser_host_get_browser_by_identifier\0".as_ptr())
    else {
        return false;
    };
    let cef_major = GetProcAddress(hcef, b"cef_version_info\0".as_ptr())
        .map(|p| {
            let f: CefVersionInfoFn = std::mem::transmute(p);
            f(0)
        })
        .unwrap_or(0);
    CEF_ENGINE.cef_major.store(cef_major, Ordering::Release);
    CEF_ENGINE.post_task.store(post_task as usize, Ordering::Release);
    CEF_ENGINE
        .get_browser_by_id
        .store(get_browser as usize, Ordering::Release);
    true
}

unsafe extern "C" fn cef_task_add_ref(base: *mut CefBaseRefCounted) {
    let task = &*(base as *const CefActionTask);
    task.refs.fetch_add(1, Ordering::Relaxed);
}

unsafe extern "C" fn cef_task_release(base: *mut CefBaseRefCounted) -> i32 {
    let task_ptr = base as *mut CefActionTask;
    if (*task_ptr).refs.fetch_sub(1, Ordering::AcqRel) == 1 {
        drop(Box::from_raw(task_ptr));
        CEF_ENGINE.pending_tasks.fetch_sub(1, Ordering::AcqRel);
        1
    } else {
        0
    }
}

unsafe extern "C" fn cef_task_has_one_ref(base: *mut CefBaseRefCounted) -> i32 {
    let task = &*(base as *const CefActionTask);
    if task.refs.load(Ordering::Acquire) == 1 { 1 } else { 0 }
}

unsafe extern "C" fn cef_task_has_at_least_one_ref(base: *mut CefBaseRefCounted) -> i32 {
    let task = &*(base as *const CefBaseRefCounted);
    let task = &*(task as *const CefBaseRefCounted as *const CefActionTask);
    if task.refs.load(Ordering::Acquire) >= 1 { 1 } else { 0 }
}

const CEF_STRIP_VISUALS_JS: &str = r#"
(function(){try{
  if(window.__fgStripped)return; window.__fgStripped=true;
  document.querySelectorAll('img').forEach(function(el){
    if(el.src){el.dataset.fgSrc=el.src;el.removeAttribute('src');}
    if(el.srcset){el.dataset.fgSrcset=el.srcset;el.removeAttribute('srcset');}
  });
  document.querySelectorAll('[style*="background-image"]').forEach(function(el){
    var b=el.style.backgroundImage;
    if(b&&b!=='none'){el.dataset.fgBg=b;el.style.backgroundImage='none';}
  });
  document.querySelectorAll('video').forEach(function(v){
    if(!v.paused && v.muted){v.dataset.fgPaused='1';v.pause();}
  });
  try{if(performance&&performance.clearResourceTimings)performance.clearResourceTimings();}catch(_){}
}catch(e){}})();
"#;

const CEF_RESTORE_VISUALS_JS: &str = r#"
(function(){try{
  if(!window.__fgStripped)return; window.__fgStripped=false;
  document.querySelectorAll('img[data-fg-src],img[data-fg-srcset]').forEach(function(el){
    if(el.dataset.fgSrc){el.src=el.dataset.fgSrc;delete el.dataset.fgSrc;}
    if(el.dataset.fgSrcset){el.srcset=el.dataset.fgSrcset;delete el.dataset.fgSrcset;}
  });
  document.querySelectorAll('[data-fg-bg]').forEach(function(el){
    el.style.backgroundImage=el.dataset.fgBg; delete el.dataset.fgBg;
  });
  document.querySelectorAll('video[data-fg-paused]').forEach(function(v){
    delete v.dataset.fgPaused; v.play().catch(function(){});
  });
}catch(e){}})();
"#;

unsafe fn cef_release_obj(obj: *mut c_void) {
    if !obj.is_null() {
        let base = &*(obj as *const CefBaseRefCounted);
        (base.release)(obj as *mut CefBaseRefCounted);
    }
}

unsafe fn cef_string_from_slice(buf: &[u16]) -> CefStringUtf16 {
    CefStringUtf16 {
        str_ptr: if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_ptr() as *mut u16
        },
        length: buf.len(),
        dtor: None,
    }
}

fn cef_send_devtools_slot(cef_major: i32) -> Option<usize> {
    if cef_major >= 131 {
        Some(31)
    } else if cef_major == 130 {
        Some(30)
    } else if cef_major >= 105 {
        Some(29)
    } else {
        None
    }
}

fn cef_frame_slots(f_size: usize) -> Option<(usize, usize, usize, usize)> {
    const PTR_SZ: usize = std::mem::size_of::<usize>();
    if f_size == 31 * PTR_SZ {
        // CEF 130+ (includes paste_and_match_style at slot 11)
        Some((18, 19, 20, 25))
    } else if f_size == 30 * PTR_SZ {
        // CEF <= 129
        Some((17, 18, 19, 24))
    } else {
        None
    }
}

/// Sends official Chromium DevTools Protocol commands over `CefBrowserHost::SendDevToolsMessage`
/// directly on `TID_UI` (requires no remote-debugging port, never wipes or reloads the page, and
/// works with CIG-sandboxed renderers).
unsafe fn cef_send_cdp_messages(browser: *mut c_void, b_slots: *const usize, msgs: &[&str]) -> bool {
    let Some(cdp_slot) = cef_send_devtools_slot(CEF_ENGINE.cef_major.load(Ordering::Acquire)) else {
        return false;
    };
    let get_host: CefObjPtrFn = std::mem::transmute(*b_slots.add(6));
    let host = get_host(browser);
    if host.is_null() {
        return false;
    }
    let h_slots = host as *const usize;
    let h_size = *h_slots;
    let min_size = (cdp_slot + 1) * std::mem::size_of::<usize>();
    let mut sent = false;
    if (min_size..=CEF_HOST_MAX_SIZE).contains(&h_size) {
        let fn_addr = *h_slots.add(cdp_slot);
        if fn_addr != 0 {
            let send_cdp: CefSendDevToolsMsgFn = std::mem::transmute(fn_addr);
            for msg in msgs {
                if send_cdp(host, msg.as_ptr() as *const c_void, msg.len()) != 0 {
                    sent = true;
                }
            }
        }
    }
    cef_release_obj(host);
    sent
}

unsafe extern "C" fn cef_task_execute(task_ptr: *mut CefTask) {
    let _guard = HookCallGuard::enter();
    let action_task = &*(task_ptr as *const CefActionTask);
    let action = action_task.action;

    let get_browser_addr = CEF_ENGINE.get_browser_by_id.load(Ordering::Acquire);
    if get_browser_addr == 0 {
        return;
    }
    let get_browser: CefGetBrowserByIdFn = std::mem::transmute(get_browser_addr);

    let strip_js_u16: Vec<u16> = CEF_STRIP_VISUALS_JS.encode_utf16().collect();
    let restore_js_u16: Vec<u16> = CEF_RESTORE_VISUALS_JS.encode_utf16().collect();
    let empty_url_u16: Vec<u16> = Vec::new();
    let mut actions_executed: u64 = 0;

    for id in 1..=16i32 {
        let browser = get_browser(id);
        if browser.is_null() {
            continue;
        }
        let b_slots = browser as *const usize;
        let b_size = *b_slots;
        if !(CEF_BROWSER_MIN_SIZE..=CEF_BROWSER_MAX_SIZE).contains(&b_size) {
            cef_release_obj(browser);
            continue;
        }
        let b_is_valid: CefObjBoolFn = std::mem::transmute(*b_slots.add(5));
        if b_is_valid(browser) == 0 {
            cef_release_obj(browser);
            continue;
        }

        let b_get_main_frame: CefObjPtrFn = std::mem::transmute(*b_slots.add(19));
        let frame = b_get_main_frame(browser);
        if frame.is_null() {
            cef_release_obj(browser);
            continue;
        }
        let f_slots = frame as *const usize;
        let f_size = *f_slots;
        let Some((_, exec_js_idx, is_main_idx, _)) = cef_frame_slots(f_size) else {
            cef_release_obj(frame);
            cef_release_obj(browser);
            continue;
        };
        let f_is_valid: CefObjBoolFn = std::mem::transmute(*f_slots.add(5));
        let f_is_main: CefObjBoolFn = std::mem::transmute(*f_slots.add(is_main_idx));
        if f_is_valid(frame) == 0 || f_is_main(frame) == 0 {
            cef_release_obj(frame);
            cef_release_obj(browser);
            continue;
        }

        let f_exec_js: CefFrameExecJsFn = std::mem::transmute(*f_slots.add(exec_js_idx));

        match action {
            CEF_ACTION_STRIP_VISUALS => {
                let js_s = cef_string_from_slice(&strip_js_u16);
                let url_s = cef_string_from_slice(&empty_url_u16);
                f_exec_js(frame, &js_s, &url_s, 0);
                actions_executed += 1;
            }
            CEF_ACTION_CDP_PURGE => {
                let _ = cef_send_cdp_messages(
                    browser,
                    b_slots,
                    &[
                        r#"{"id":9001,"method":"Network.clearBrowserCache"}"#,
                        r#"{"id":9002,"method":"Memory.setPressureNotificationsSuppressed","params":{"suppressed":false}}"#,
                        r#"{"id":9003,"method":"Memory.simulatePressureNotification","params":{"level":"critical"}}"#,
                        r#"{"id":9004,"method":"HeapProfiler.collectGarbage"}"#,
                    ],
                );
                actions_executed += 1;
            }
            CEF_ACTION_CDP_FINALIZE_GC => {
                let _ = cef_send_cdp_messages(
                    browser,
                    b_slots,
                    &[r#"{"id":9006,"method":"HeapProfiler.collectGarbage"}"#],
                );
                actions_executed += 1;
            }
            CEF_ACTION_CDP_FINALIZE_FREEZE => {
                let _ = cef_send_cdp_messages(
                    browser,
                    b_slots,
                    &[r#"{"id":9007,"method":"HeapProfiler.collectGarbage"}"#],
                );
                actions_executed += 1;
            }
            _ => {
                // CEF_ACTION_RESTORE: wake frozen lifecycle state + restore stripped DOM visuals (0 reload).
                let _ = cef_send_cdp_messages(
                    browser,
                    b_slots,
                    &[r#"{"id":9009,"method":"Page.setWebLifecycleState","params":{"state":"active"}}"#],
                );
                let js_s = cef_string_from_slice(&restore_js_u16);
                let url_s = cef_string_from_slice(&empty_url_u16);
                f_exec_js(frame, &js_s, &url_s, 0);
            }
        }

        cef_release_obj(frame);
        cef_release_obj(browser);
    }

    if actions_executed > 0 {
        let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
        if !ctrl_ptr.is_null() {
            (*ctrl_ptr)
                .mem_pressure_pulses
                .fetch_add(actions_executed, Ordering::Relaxed);
        }
    }
}

unsafe fn post_cef_ui_action(action: u32) {
    let post_addr = CEF_ENGINE.post_task.load(Ordering::Acquire);
    if post_addr == 0 {
        return;
    }
    let boxed = Box::new(CefActionTask {
        task: CefTask {
            base: CefBaseRefCounted {
                size: std::mem::size_of::<CefTask>(),
                add_ref: cef_task_add_ref,
                release: cef_task_release,
                has_one_ref: cef_task_has_one_ref,
                has_at_least_one_ref: cef_task_has_at_least_one_ref,
            },
            execute: cef_task_execute,
        },
        refs: AtomicI32::new(1),
        action,
    });
    let raw = Box::into_raw(boxed);
    CEF_ENGINE.pending_tasks.fetch_add(1, Ordering::AcqRel);
    let post_task: CefPostTaskFn = std::mem::transmute(post_addr);
    // CEF's C API wrapper (`CefTaskCToCpp::Wrap`) unconditionally adopts and releases our 1 ref
    // whether `cef_post_task` succeeds or returns 0.
    let _ = post_task(CEF_TID_UI, &mut (*raw).task as *mut CefTask);
}

fn cef_next_stage_action(
    pending_stage: u32,
    applied_mode: u32,
    now_ms: u64,
    ready_ms: u64,
) -> Option<(u32, u32)> {
    if pending_stage == CEF_STAGE_NONE || now_ms < ready_ms {
        return None;
    }
    match pending_stage {
        CEF_STAGE_PURGE => Some((CEF_ACTION_CDP_PURGE, CEF_STAGE_FINALIZE)),
        CEF_STAGE_FINALIZE => {
            let action = if applied_mode == MEM_PRESSURE_HIBERNATE_UI {
                CEF_ACTION_CDP_FINALIZE_FREEZE
            } else {
                CEF_ACTION_CDP_FINALIZE_GC
            };
            Some((action, CEF_STAGE_NONE))
        }
        _ => None,
    }
}

unsafe fn drive_cef_engine(target_mode: u32) {
    if CEF_ENGINE.post_task.load(Ordering::Acquire) == 0 {
        return;
    }
    let now = now_unix_ms();
    let prev = CEF_ENGINE.applied_mode.load(Ordering::Acquire);
    if target_mode != prev {
        match target_mode {
            MEM_PRESSURE_OFF => {
                CEF_ENGINE.applied_mode.store(MEM_PRESSURE_OFF, Ordering::Release);
                CEF_ENGINE.pending_stage.store(CEF_STAGE_NONE, Ordering::Release);
                CEF_ENGINE.stage_ready_ms.store(0, Ordering::Release);
                post_cef_ui_action(CEF_ACTION_RESTORE);
                return;
            }
            MEM_PRESSURE_ACTIVE_GC => {
                if prev == MEM_PRESSURE_HIBERNATE_UI {
                    return;
                }
                CEF_ENGINE.applied_mode.store(MEM_PRESSURE_ACTIVE_GC, Ordering::Release);
                post_cef_ui_action(CEF_ACTION_STRIP_VISUALS);
                CEF_ENGINE.pending_stage.store(CEF_STAGE_PURGE, Ordering::Release);
                CEF_ENGINE
                    .stage_ready_ms
                    .store(now.saturating_add(CEF_STAGE_DELAY_MS), Ordering::Release);
                return;
            }
            MEM_PRESSURE_HIBERNATE_UI => {
                CEF_ENGINE
                    .applied_mode
                    .store(MEM_PRESSURE_HIBERNATE_UI, Ordering::Release);
                if prev == MEM_PRESSURE_OFF {
                    post_cef_ui_action(CEF_ACTION_STRIP_VISUALS);
                    CEF_ENGINE.pending_stage.store(CEF_STAGE_PURGE, Ordering::Release);
                    CEF_ENGINE
                        .stage_ready_ms
                        .store(now.saturating_add(CEF_STAGE_DELAY_MS), Ordering::Release);
                } else if CEF_ENGINE.pending_stage.load(Ordering::Acquire) == CEF_STAGE_NONE {
                    post_cef_ui_action(CEF_ACTION_CDP_FINALIZE_FREEZE);
                    compact_process_heaps();
                    evict_clean_image_pages();
                }
                return;
            }
            _ => return,
        }
    }

    let stage = CEF_ENGINE.pending_stage.load(Ordering::Acquire);
    let ready_ms = CEF_ENGINE.stage_ready_ms.load(Ordering::Acquire);
    if let Some((action, next_stage)) = cef_next_stage_action(stage, prev, now, ready_ms) {
        CEF_ENGINE.pending_stage.store(next_stage, Ordering::Release);
        CEF_ENGINE.stage_ready_ms.store(
            if next_stage == CEF_STAGE_NONE {
                0
            } else {
                now.saturating_add(CEF_STAGE_DELAY_MS)
            },
            Ordering::Release,
        );
        post_cef_ui_action(action);
        if next_stage == CEF_STAGE_NONE {
            compact_process_heaps();
            evict_clean_image_pages();
        }
    }
}

unsafe fn install_d3d11_draw_hooks(vt: *mut usize) {
    if vt.is_null() || DRAW_HOOKS.vtable.load(Ordering::Acquire) != 0 {
        return;
    }
    let dummy_vt = AtomicUsize::new(0);
    let mut any = false;
    any |= patch_vtable_entry(
        &dummy_vt,
        &DRAW_HOOKS.orig_draw_indexed,
        vt,
        VTABLE_IDX_DRAW_INDEXED,
        hooked_draw_indexed as *const () as usize,
    );
    any |= patch_vtable_entry(
        &dummy_vt,
        &DRAW_HOOKS.orig_draw,
        vt,
        VTABLE_IDX_DRAW,
        hooked_draw as *const () as usize,
    );
    any |= patch_vtable_entry(
        &dummy_vt,
        &DRAW_HOOKS.orig_draw_indexed_instanced,
        vt,
        VTABLE_IDX_DRAW_INDEXED_INSTANCED,
        hooked_draw_indexed_instanced as *const () as usize,
    );
    any |= patch_vtable_entry(
        &dummy_vt,
        &DRAW_HOOKS.orig_draw_instanced,
        vt,
        VTABLE_IDX_DRAW_INSTANCED,
        hooked_draw_instanced as *const () as usize,
    );
    any |= patch_vtable_entry(
        &dummy_vt,
        &DRAW_HOOKS.orig_draw_auto,
        vt,
        VTABLE_IDX_DRAW_AUTO,
        hooked_draw_auto as *const () as usize,
    );
    if any {
        DRAW_HOOKS.vtable.store(vt as usize, Ordering::Release);
    }
}

unsafe fn uninstall_d3d11_draw_hooks() {
    let vt_raw = DRAW_HOOKS.vtable.swap(0, Ordering::AcqRel);
    if vt_raw == 0 {
        return;
    }
    for (orig, idx) in [
        (&DRAW_HOOKS.orig_draw_indexed, VTABLE_IDX_DRAW_INDEXED),
        (&DRAW_HOOKS.orig_draw, VTABLE_IDX_DRAW),
        (
            &DRAW_HOOKS.orig_draw_indexed_instanced,
            VTABLE_IDX_DRAW_INDEXED_INSTANCED,
        ),
        (&DRAW_HOOKS.orig_draw_instanced, VTABLE_IDX_DRAW_INSTANCED),
        (&DRAW_HOOKS.orig_draw_auto, VTABLE_IDX_DRAW_AUTO),
    ] {
        let slot = AtomicUsize::new(vt_raw);
        restore_vtable_entry(&slot, orig, idx);
    }
}

/// Fast lock-free check for nullifying hidden D3D11 rasterization draw calls while unfocused.
#[inline]
unsafe fn should_nullify_draws() -> bool {
    let ctrl_ptr = SHARED_CTRL.load(Ordering::Acquire);
    if ctrl_ptr.is_null() {
        return false;
    }
    let ctrl = &*ctrl_ptr;
    if ctrl.shutdown_requested.load(Ordering::Acquire) != 0 {
        return false;
    }
    let mode = GfxGateMode::from_u32(ctrl.gfx_mode.load(Ordering::Acquire));
    if mode == GfxGateMode::Passthrough {
        return false;
    }
    let hb = ctrl.daemon_heartbeat_ms.load(Ordering::Acquire);
    hb == 0 || now_unix_ms().saturating_sub(hb) <= HEARTBEAT_FAILOPEN_MS
}

#[repr(C)]
struct HeapOptimizeResourcesInfo {
    version: u32,
    flags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn HeapSetInformation(
        heap_handle: HANDLE,
        heap_info_class: u32,
        heap_info: *const c_void,
        heap_info_len: usize,
    ) -> i32;
}

/// Zero-pagefile in-process heap decommit: runs Windows `HeapOptimizeResources` (LFH + Segment
/// Heap decommit) plus `HeapCompact` and UCRT/MSVCRT `_heapmin` back to the OS (`MEM_DECOMMIT`)
/// without writing anything to `pagefile.sys`.
unsafe fn compact_process_heaps() {
    const HEAP_OPTIMIZE_RESOURCES: u32 = 3;
    let opt_info = HeapOptimizeResourcesInfo {
        version: 1,
        flags: 0,
    };
    let _ = HeapSetInformation(
        std::ptr::null_mut(),
        HEAP_OPTIMIZE_RESOURCES,
        &opt_info as *const _ as *const c_void,
        std::mem::size_of::<HeapOptimizeResourcesInfo>(),
    );
    let count = GetProcessHeaps(0, std::ptr::null_mut());
    if count > 0 && count <= 512 {
        let mut heaps: Vec<HANDLE> = vec![std::ptr::null_mut(); count as usize];
        let got = GetProcessHeaps(count, heaps.as_mut_ptr()) as usize;
        for &h in heaps.iter().take(got.min(heaps.len())) {
            if !h.is_null() {
                let _ = HeapSetInformation(
                    h,
                    HEAP_OPTIMIZE_RESOURCES,
                    &opt_info as *const _ as *const c_void,
                    std::mem::size_of::<HeapOptimizeResourcesInfo>(),
                );
                let _ = HeapCompact(h, 0);
            }
        }
    }
    for dll in ["ucrtbase.dll\0", "msvcrt.dll\0"] {
        let wide: Vec<u16> = dll.encode_utf16().collect();
        let hmod = GetModuleHandleW(wide.as_ptr());
        if !hmod.is_null() {
            if let Some(p) = GetProcAddress(hmod, b"_heapmin\0".as_ptr()) {
                let heapmin: HeapMinFn = std::mem::transmute(p);
                let _ = heapmin();
            }
        }
    }
}

unsafe extern "system" fn hooked_draw_indexed(
    this: *mut c_void,
    index_count: u32,
    start_index: u32,
    base_vertex: i32,
) {
    let _guard = HookCallGuard::enter();
    if should_nullify_draws() {
        return;
    }
    let orig = DRAW_HOOKS.orig_draw_indexed.load(Ordering::Acquire);
    if orig != 0 {
        let f: DrawIndexedFn = std::mem::transmute(orig);
        f(this, index_count, start_index, base_vertex);
    }
}

unsafe extern "system" fn hooked_draw(
    this: *mut c_void,
    vertex_count: u32,
    start_vertex: u32,
) {
    let _guard = HookCallGuard::enter();
    if should_nullify_draws() {
        return;
    }
    let orig = DRAW_HOOKS.orig_draw.load(Ordering::Acquire);
    if orig != 0 {
        let f: DrawFn = std::mem::transmute(orig);
        f(this, vertex_count, start_vertex);
    }
}

unsafe extern "system" fn hooked_draw_indexed_instanced(
    this: *mut c_void,
    index_count_per_inst: u32,
    instance_count: u32,
    start_index: u32,
    base_vertex: i32,
    start_instance: u32,
) {
    let _guard = HookCallGuard::enter();
    if should_nullify_draws() {
        return;
    }
    let orig = DRAW_HOOKS
        .orig_draw_indexed_instanced
        .load(Ordering::Acquire);
    if orig != 0 {
        let f: DrawIndexedInstancedFn = std::mem::transmute(orig);
        f(
            this,
            index_count_per_inst,
            instance_count,
            start_index,
            base_vertex,
            start_instance,
        );
    }
}

unsafe extern "system" fn hooked_draw_instanced(
    this: *mut c_void,
    vertex_count_per_inst: u32,
    instance_count: u32,
    start_vertex: u32,
    start_instance: u32,
) {
    let _guard = HookCallGuard::enter();
    if should_nullify_draws() {
        return;
    }
    let orig = DRAW_HOOKS.orig_draw_instanced.load(Ordering::Acquire);
    if orig != 0 {
        let f: DrawInstancedFn = std::mem::transmute(orig);
        f(
            this,
            vertex_count_per_inst,
            instance_count,
            start_vertex,
            start_instance,
        );
    }
}

unsafe extern "system" fn hooked_draw_auto(this: *mut c_void) {
    let _guard = HookCallGuard::enter();
    if should_nullify_draws() {
        return;
    }
    let orig = DRAW_HOOKS.orig_draw_auto.load(Ordering::Acquire);
    if orig != 0 {
        let f: DrawAutoFn = std::mem::transmute(orig);
        f(this);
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
    if let Ok(d3d_dev) = borrowed.GetDevice::<ID3D11Device>() {
        if let Ok(ctx) = d3d_dev.GetImmediateContext() {
            ctx.Flush();
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cef_abi_slots_match_version_and_struct_size() {
        assert_eq!(cef_send_devtools_slot(156), Some(31));
        assert_eq!(cef_send_devtools_slot(131), Some(31));
        assert_eq!(cef_send_devtools_slot(130), Some(30));
        assert_eq!(cef_send_devtools_slot(129), Some(29));
        assert_eq!(cef_send_devtools_slot(105), Some(29));
        assert_eq!(cef_send_devtools_slot(104), None);

        let ptr = std::mem::size_of::<usize>();
        assert_eq!(cef_frame_slots(31 * ptr), Some((18, 19, 20, 25)));
        assert_eq!(cef_frame_slots(30 * ptr), Some((17, 18, 19, 24)));
        assert_eq!(cef_frame_slots(29 * ptr), None);
        assert_eq!(cef_frame_slots(32 * ptr), None);
    }

    #[test]
    fn cef_stage_sequence_advances_purge_then_finalize() {
        assert_eq!(
            cef_next_stage_action(CEF_STAGE_NONE, MEM_PRESSURE_ACTIVE_GC, 1000, 0),
            None
        );
        assert_eq!(
            cef_next_stage_action(CEF_STAGE_PURGE, MEM_PRESSURE_ACTIVE_GC, 999, 1000),
            None
        );
        assert_eq!(
            cef_next_stage_action(CEF_STAGE_PURGE, MEM_PRESSURE_ACTIVE_GC, 1000, 1000),
            Some((CEF_ACTION_CDP_PURGE, CEF_STAGE_FINALIZE))
        );
        assert_eq!(
            cef_next_stage_action(CEF_STAGE_FINALIZE, MEM_PRESSURE_ACTIVE_GC, 1500, 1500),
            Some((CEF_ACTION_CDP_FINALIZE_GC, CEF_STAGE_NONE))
        );
        assert_eq!(
            cef_next_stage_action(CEF_STAGE_FINALIZE, MEM_PRESSURE_HIBERNATE_UI, 1500, 1500),
            Some((CEF_ACTION_CDP_FINALIZE_FREEZE, CEF_STAGE_NONE))
        );
    }
}
