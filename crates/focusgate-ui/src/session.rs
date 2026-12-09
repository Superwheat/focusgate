//! Windows logoff / restart / shutdown handling.
//!
//! When the session ends Windows asks every app to close and then terminates FocusGate without
//! running any destructor. Apps FocusGate had frozen could not answer that request themselves,
//! so they would be force-killed instead of closing cleanly. The main window is therefore
//! subclassed: on `WM_QUERYENDSESSION` the governor restores every app and stays paused, and it
//! picks up again only if the shutdown is cancelled.

use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, DefWindowProcW, FindWindowW, GetWindowThreadProcessId, SetWindowLongPtrW,
    GWLP_WNDPROC, WM_ENDSESSION, WM_QUERYENDSESSION, WNDPROC,
};

/// Windows gives an app 5 s to answer `WM_QUERYENDSESSION`; stay well inside that.
const RESTORE_WAIT: Duration = Duration::from_millis(3500);

static PAUSE_REQUESTED: AtomicBool = AtomicBool::new(false);
static PAUSE_APPLIED: AtomicBool = AtomicBool::new(false);
static ORIG_WNDPROC: AtomicIsize = AtomicIsize::new(0);

/// True while the session is ending: the governor must restore everything and manage nothing.
pub fn pause_requested() -> bool {
    PAUSE_REQUESTED.load(Ordering::Acquire)
}

/// Called by the governor once every app is restored (`true`) or when it resumes managing.
pub fn set_pause_applied(applied: bool) {
    PAUSE_APPLIED.store(applied, Ordering::Release);
}

unsafe extern "system" fn session_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_QUERYENDSESSION => {
            PAUSE_REQUESTED.store(true, Ordering::Release);
            let deadline = Instant::now() + RESTORE_WAIT;
            while !PAUSE_APPLIED.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        // wParam == FALSE: the shutdown was cancelled, go back to normal operation.
        WM_ENDSESSION if wparam == 0 => PAUSE_REQUESTED.store(false, Ordering::Release),
        _ => {}
    }
    let orig: WNDPROC = std::mem::transmute(ORIG_WNDPROC.load(Ordering::Acquire));
    match orig {
        Some(_) => CallWindowProcW(orig, hwnd, msg, wparam, lparam),
        None => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Subclasses this process's main window (found by `title`). Safe to call more than once.
pub fn install(title: &str) {
    if ORIG_WNDPROC.load(Ordering::Acquire) != 0 {
        return;
    }
    let title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if hwnd.is_null() {
            return;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != GetCurrentProcessId() {
            return;
        }
        // This runs on the window's own thread (from the UI update), so no message is dispatched
        // between swapping the procedure and recording the original one.
        let new_proc = session_wndproc as *const () as isize;
        let prev = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, new_proc);
        if prev != 0 && prev != new_proc {
            ORIG_WNDPROC.store(prev, Ordering::Release);
        }
    }
}
