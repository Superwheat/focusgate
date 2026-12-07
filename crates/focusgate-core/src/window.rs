use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows_sys::Win32::System::DataExchange::GetClipboardOwner;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetAncestor, GetCursorPos, GetForegroundWindow, GetMessageW, GetWindowLongW,
    GetWindowRect, GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostThreadMessageW,
    WindowFromPoint, EVENT_OBJECT_CLOAKED, EVENT_OBJECT_UNCLOAKED, EVENT_SYSTEM_FOREGROUND,
    EVENT_SYSTEM_MINIMIZEEND, EVENT_SYSTEM_MINIMIZESTART, GA_ROOT, GWL_EXSTYLE, GWL_STYLE, MSG,
    WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS, WM_QUIT, WS_CAPTION, WS_EX_TOOLWINDOW,
};

/// Snapshot of window focus, hover, visibility, occlusion, and clipboard ownership.
#[derive(Debug, Clone, Default)]
pub struct WindowSnapshot {
    pub foreground_pid: Option<u32>,
    pub foreground_hwnd: isize,
    /// PID of the top-level window currently directly underneath the mouse cursor.
    pub hovered_pid: Option<u32>,
    /// PIDs that own at least one non-minimized, non-cloaked, non-fully-occluded top-level window.
    pub visible_pids: HashSet<u32>,
    /// PIDs that own any visible/minimized top-level application window.
    pub windowed_pids: HashSet<u32>,
    /// PIDs that own a hidden top-level desktop window (e.g. ShareX / Steam hidden in system tray).
    pub tray_windowed_pids: HashSet<u32>,
    /// PID currently owning the Windows clipboard (suspending it can stall Ctrl+V system-wide).
    pub clipboard_owner_pid: Option<u32>,
    /// Monotonic focus change counter bumped instantaneously by `SetWinEventHook`.
    pub event_seq: u64,
}

#[derive(Clone, Copy)]
struct TopWindow {
    pid: u32,
    rect: RECT,
    visible: bool,
    minimized: bool,
    cloaked: bool,
}

struct SharedHookState {
    foreground_pid: AtomicU32,
    event_seq: AtomicU64,
    wake_callback_fired: AtomicBool,
    wake_lock: Mutex<u64>,
    wake_cv: Condvar,
}

static HOOK_STATE: std::sync::OnceLock<Arc<SharedHookState>> = std::sync::OnceLock::new();

unsafe extern "system" fn win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    if let Some(state) = HOOK_STATE.get() {
        if event == EVENT_SYSTEM_FOREGROUND && !hwnd.is_null() {
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                state.foreground_pid.store(pid, Ordering::Release);
            }
        }
        let seq = state.event_seq.fetch_add(1, Ordering::AcqRel) + 1;
        state.wake_callback_fired.store(true, Ordering::Release);
        if let Ok(mut g) = state.wake_lock.try_lock() {
            *g = seq;
            state.wake_cv.notify_all();
        }
    }
}

/// Real-time Win32 focus/window event monitor using `SetWinEventHook` on a dedicated pump thread.
pub struct WindowTracker {
    state: Arc<SharedHookState>,
    pump_thread_id: Arc<AtomicU32>,
    handle: Option<JoinHandle<()>>,
}

impl WindowTracker {
    pub fn start() -> Self {
        let state = HOOK_STATE
            .get_or_init(|| {
                Arc::new(SharedHookState {
                    foreground_pid: AtomicU32::new(0),
                    event_seq: AtomicU64::new(0),
                    wake_callback_fired: AtomicBool::new(false),
                    wake_lock: Mutex::new(0),
                    wake_cv: Condvar::new(),
                })
            })
            .clone();

        let pump_thread_id = Arc::new(AtomicU32::new(0));
        let tid_clone = pump_thread_id.clone();

        let handle = thread::Builder::new()
            .name("focusgate-winevent".into())
            .spawn(move || unsafe {
                let tid = GetCurrentThreadId();
                tid_clone.store(tid, Ordering::Release);

                let flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
                let h1 = SetWinEventHook(
                    EVENT_SYSTEM_FOREGROUND,
                    EVENT_SYSTEM_FOREGROUND,
                    std::ptr::null_mut(),
                    Some(win_event_proc),
                    0,
                    0,
                    flags,
                );
                let h2 = SetWinEventHook(
                    EVENT_SYSTEM_MINIMIZESTART,
                    EVENT_SYSTEM_MINIMIZEEND,
                    std::ptr::null_mut(),
                    Some(win_event_proc),
                    0,
                    0,
                    flags,
                );
                let h3 = SetWinEventHook(
                    EVENT_OBJECT_CLOAKED,
                    EVENT_OBJECT_UNCLOAKED,
                    std::ptr::null_mut(),
                    Some(win_event_proc),
                    0,
                    0,
                    flags,
                );

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {}

                if !h1.is_null() {
                    UnhookWinEvent(h1);
                }
                if !h2.is_null() {
                    UnhookWinEvent(h2);
                }
                if !h3.is_null() {
                    UnhookWinEvent(h3);
                }
            })
            .ok();

        Self {
            state,
            pump_thread_id,
            handle,
        }
    }

    pub fn take_event_fired(&self) -> bool {
        self.state
            .wake_callback_fired
            .swap(false, Ordering::AcqRel)
    }

    /// Lightweight ~5µs query returning the PID of the top-level window currently under the cursor.
    pub fn query_hovered_pid() -> Option<u32> {
        unsafe {
            let mut pt = POINT { x: 0, y: 0 };
            if GetCursorPos(&mut pt) == 0 {
                return None;
            }
            let hwnd = WindowFromPoint(pt);
            if hwnd.is_null() {
                return None;
            }
            let root = GetAncestor(hwnd, GA_ROOT);
            let target = if !root.is_null() { root } else { hwnd };
            let mut pid = 0u32;
            GetWindowThreadProcessId(target, &mut pid);
            if pid != 0 {
                Some(pid)
            } else {
                None
            }
        }
    }

    /// Blocks until a WinEvent (focus/unminimize/uncloak) arrives OR `timeout` elapses,
    /// enabling sub-millisecond thaw latency when clicking back into an app.
    pub fn wait_for_event_or_timeout(&self, timeout: Duration) -> bool {
        if self.take_event_fired() {
            return true;
        }
        if let Ok(guard) = self.state.wake_lock.lock() {
            let start_seq = *guard;
            let _ = self
                .state
                .wake_cv
                .wait_timeout_while(guard, timeout, |seq| *seq == start_seq);
        }
        self.take_event_fired()
    }

    pub fn snapshot(&self) -> WindowSnapshot {
        let mut snap = WindowSnapshot {
            event_seq: self.state.event_seq.load(Ordering::Acquire),
            ..Default::default()
        };

        unsafe {
            let fg_hwnd = GetForegroundWindow();
            snap.foreground_hwnd = fg_hwnd as isize;
            if !fg_hwnd.is_null() {
                let mut pid = 0u32;
                GetWindowThreadProcessId(fg_hwnd, &mut pid);
                if pid != 0 {
                    snap.foreground_pid = Some(pid);
                    self.state.foreground_pid.store(pid, Ordering::Release);
                }
            }
            if snap.foreground_pid.is_none() {
                let cached = self.state.foreground_pid.load(Ordering::Acquire);
                if cached != 0 {
                    snap.foreground_pid = Some(cached);
                }
            }

            snap.hovered_pid = Self::query_hovered_pid();

            let clip_hwnd = GetClipboardOwner();
            if !clip_hwnd.is_null() {
                let mut clip_pid = 0u32;
                GetWindowThreadProcessId(clip_hwnd, &mut clip_pid);
                if clip_pid != 0 {
                    snap.clipboard_owner_pid = Some(clip_pid);
                }
            }

            // EnumWindows visits windows in strict top-to-bottom Z-order.
            let mut windows: Vec<TopWindow> = Vec::with_capacity(64);
            let ctx = &mut windows as *mut Vec<TopWindow> as LPARAM;
            EnumWindows(Some(enum_windows_cb), ctx);

            let mut occluders: Vec<RECT> = Vec::new();
            let mut pid_rects: HashMap<u32, Vec<RECT>> = HashMap::new();

            for w in windows {
                if !w.visible {
                    snap.tray_windowed_pids.insert(w.pid);
                    continue;
                }
                snap.windowed_pids.insert(w.pid);
                if w.minimized || w.cloaked {
                    continue;
                }
                let width = w.rect.right - w.rect.left;
                let height = w.rect.bottom - w.rect.top;
                if width <= 1 || height <= 1 {
                    continue;
                }

                let fully_occluded = is_rect_fully_covered(&w.rect, &occluders);
                if !fully_occluded {
                    snap.visible_pids.insert(w.pid);
                    pid_rects.entry(w.pid).or_default().push(w.rect);
                }
                // Only large opaque-like app windows count as occluders for lower Z-order windows.
                if width >= 120 && height >= 80 {
                    occluders.push(w.rect);
                }
            }

            if let Some(fg) = snap.foreground_pid {
                snap.visible_pids.insert(fg);
                snap.windowed_pids.insert(fg);
            }
        }

        snap
    }
}

impl Drop for WindowTracker {
    fn drop(&mut self) {
        let tid = self.pump_thread_id.load(Ordering::Acquire);
        if tid != 0 {
            unsafe {
                PostThreadMessageW(tid, WM_QUIT, 0, 0);
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

unsafe extern "system" fn enum_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let visible = IsWindowVisible(hwnd) != 0;
    let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
    if (ex_style & WS_EX_TOOLWINDOW) != 0 {
        return 1;
    }
    if !visible {
        // Only capture real hidden desktop application windows (e.g. ShareX / Steam in tray)
        // that have a standard caption style, ignoring invisible helper message windows.
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_CAPTION) == 0 {
            return 1;
        }
    }

    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == 0 {
        return 1;
    }

    let minimized = IsIconic(hwnd) != 0;
    let mut cloaked_val: u32 = 0;
    let cloaked = DwmGetWindowAttribute(
        hwnd,
        DWMWA_CLOAKED as u32,
        &mut cloaked_val as *mut u32 as *mut _,
        std::mem::size_of::<u32>() as u32,
    ) == 0
        && cloaked_val != 0;

    let mut rect: RECT = std::mem::zeroed();
    if GetWindowRect(hwnd, &mut rect) == 0 {
        return 1;
    }

    let list = &mut *(lparam as *mut Vec<TopWindow>);
    list.push(TopWindow {
        pid,
        rect,
        visible,
        minimized,
        cloaked,
    });
    1
}

/// Checks whether `target` is completely covered by any single higher Z-order rectangle
/// (or a simple vertical/horizontal split of occluders).
pub fn is_rect_fully_covered(target: &RECT, occluders: &[RECT]) -> bool {
    let mut remaining = vec![*target];
    for occ in occluders {
        if remaining.is_empty() {
            return true;
        }
        let mut next = Vec::with_capacity(remaining.len());
        for r in remaining {
            // Fast containment check.
            if occ.left <= r.left
                && occ.top <= r.top
                && occ.right >= r.right
                && occ.bottom >= r.bottom
            {
                continue;
            }
            // No overlap.
            if occ.right <= r.left
                || occ.left >= r.right
                || occ.bottom <= r.top
                || occ.top >= r.bottom
            {
                next.push(r);
                continue;
            }
            // Subtract `occ` from `r` into up to 4 non-overlapping strips.
            if occ.top > r.top {
                next.push(RECT {
                    left: r.left,
                    top: r.top,
                    right: r.right,
                    bottom: occ.top,
                });
            }
            if occ.bottom < r.bottom {
                next.push(RECT {
                    left: r.left,
                    top: occ.bottom,
                    right: r.right,
                    bottom: r.bottom,
                });
            }
            let mid_top = r.top.max(occ.top);
            let mid_bottom = r.bottom.min(occ.bottom);
            if occ.left > r.left {
                next.push(RECT {
                    left: r.left,
                    top: mid_top,
                    right: occ.left,
                    bottom: mid_bottom,
                });
            }
            if occ.right < r.right {
                next.push(RECT {
                    left: occ.right,
                    top: mid_top,
                    right: r.right,
                    bottom: mid_bottom,
                });
            }
        }
        // Cap fragmentation in pathological multi-window cases.
        if next.len() > 64 {
            return false;
        }
        remaining = next;
    }
    remaining.is_empty()
}
