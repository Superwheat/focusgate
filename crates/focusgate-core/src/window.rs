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
    EnumWindows, GetAncestor, GetClassNameW, GetCursorPos, GetForegroundWindow, GetMessageW,
    GetWindowLongW,
    GetWindowRect, GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostThreadMessageW,
    WindowFromPoint, EVENT_OBJECT_CLOAKED, EVENT_OBJECT_HIDE, EVENT_OBJECT_SHOW,
    EVENT_OBJECT_UNCLOAKED, EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MINIMIZEEND,
    EVENT_SYSTEM_MOVESIZEEND, EVENT_SYSTEM_MOVESIZESTART, EVENT_SYSTEM_SWITCHEND, GA_ROOT,
    GWL_EXSTYLE, GWL_STYLE, MSG, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS, WM_QUIT,
    WS_CAPTION, WS_EX_TOOLWINDOW,
};

const OBJID_WINDOW: i32 = 0;
const CHILDID_SELF: i32 = 0;

/// Snapshot of window focus, hover, visibility, occlusion, and clipboard ownership.
#[derive(Debug, Clone, Default)]
pub struct WindowSnapshot {
    pub foreground_pid: Option<u32>,
    pub foreground_hwnd: isize,
    /// The foreground window covers its whole monitor, taskbar included (a game, a full-screen
    /// video, a presentation). Never true for the desktop itself.
    pub foreground_fullscreen: bool,
    /// PID of the top-level window currently directly underneath the mouse cursor.
    pub hovered_pid: Option<u32>,
    /// The cursor is on the taskbar's notification area or on its overflow flyout. The user
    /// is about to click a tray icon, and the app behind that icon has to show its own window:
    /// nothing in the system does it on its behalf, so a held-down app would answer late.
    pub tray_hovered: bool,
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
    /// Milliseconds since the last keyboard or mouse input anywhere in the session. Operations
    /// that can stall a background app for a moment (a forced GC, for instance) wait for this
    /// to be large, so they never land while the user is about to press that app's hotkey.
    pub user_idle_ms: u64,
    /// Current desktop mouse cursor position `(x, y)` in screen pixels.
    pub cursor_pos: (i32, i32),
    /// Raw `LASTINPUTINFO.dwTime` tick of the most recent keyboard or mouse event in the session
    /// (0 if unavailable or in synthetic tests).
    pub last_input_tick: u32,
}

#[derive(Clone, Copy)]
struct TopWindow {
    pid: u32,
    rect: RECT,
    visible: bool,
    minimized: bool,
    cloaked: bool,
    tool_window: bool,
}

struct SharedHookState {
    foreground_pid: AtomicU32,
    event_seq: AtomicU64,
    wake_callback_fired: AtomicBool,
    wake_lock: Mutex<u64>,
    wake_cv: Condvar,
    urgent_wake_pids: Mutex<Vec<u32>>,
}

static HOOK_STATE: std::sync::OnceLock<Arc<SharedHookState>> = std::sync::OnceLock::new();

unsafe extern "system" fn win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    if let Some(state) = HOOK_STATE.get() {
        if matches!(
            event,
            EVENT_OBJECT_SHOW | EVENT_OBJECT_HIDE | EVENT_OBJECT_CLOAKED | EVENT_OBJECT_UNCLOAKED
        ) {
            if id_object != OBJID_WINDOW || id_child != CHILDID_SELF || hwnd.is_null() {
                return;
            }
            if matches!(event, EVENT_OBJECT_SHOW | EVENT_OBJECT_HIDE)
                && GetAncestor(hwnd, GA_ROOT) != hwnd
            {
                return;
            }
        }
        if matches!(
            event,
            EVENT_SYSTEM_FOREGROUND
                | EVENT_SYSTEM_MINIMIZEEND
                | EVENT_OBJECT_UNCLOAKED
                | EVENT_OBJECT_SHOW
        ) && !hwnd.is_null()
        {
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                if event == EVENT_SYSTEM_FOREGROUND {
                    state.foreground_pid.store(pid, Ordering::Release);
                }
                if let Ok(mut pending) = state.urgent_wake_pids.lock() {
                    if !pending.contains(&pid) && pending.len() < 64 {
                        pending.push(pid);
                    }
                }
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
                    urgent_wake_pids: Mutex::new(Vec::new()),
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
                let hooks = [
                    SetWinEventHook(
                        EVENT_SYSTEM_FOREGROUND,
                        EVENT_SYSTEM_FOREGROUND,
                        std::ptr::null_mut(),
                        Some(win_event_proc),
                        0,
                        0,
                        flags,
                    ),
                    SetWinEventHook(
                        EVENT_SYSTEM_MOVESIZESTART,
                        EVENT_SYSTEM_MOVESIZEEND,
                        std::ptr::null_mut(),
                        Some(win_event_proc),
                        0,
                        0,
                        flags,
                    ),
                    SetWinEventHook(
                        EVENT_SYSTEM_SWITCHEND,
                        EVENT_SYSTEM_MINIMIZEEND,
                        std::ptr::null_mut(),
                        Some(win_event_proc),
                        0,
                        0,
                        flags,
                    ),
                    SetWinEventHook(
                        EVENT_OBJECT_SHOW,
                        EVENT_OBJECT_HIDE,
                        std::ptr::null_mut(),
                        Some(win_event_proc),
                        0,
                        0,
                        flags,
                    ),
                    SetWinEventHook(
                        EVENT_OBJECT_CLOAKED,
                        EVENT_OBJECT_UNCLOAKED,
                        std::ptr::null_mut(),
                        Some(win_event_proc),
                        0,
                        0,
                        flags,
                    ),
                ];

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {}

                for h in hooks {
                    if !h.is_null() {
                        UnhookWinEvent(h);
                    }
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

    pub fn take_urgent_wake_pids(&self) -> Vec<u32> {
        self.state
            .urgent_wake_pids
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    /// Lightweight ~5µs query returning `(hovered_pid, (cursor_x, cursor_y))`.
    pub fn query_cursor_and_hover() -> (Option<u32>, (i32, i32)) {
        unsafe {
            let mut pt = POINT { x: 0, y: 0 };
            if GetCursorPos(&mut pt) == 0 {
                return (None, (0, 0));
            }
            let pos = (pt.x, pt.y);
            let hwnd = WindowFromPoint(pt);
            if hwnd.is_null() {
                return (None, pos);
            }
            let root = GetAncestor(hwnd, GA_ROOT);
            let target = if !root.is_null() { root } else { hwnd };
            let mut pid = 0u32;
            GetWindowThreadProcessId(target, &mut pid);
            if pid != 0 {
                (Some(pid), pos)
            } else {
                (None, pos)
            }
        }
    }

    /// Lightweight ~5µs query returning the PID of the top-level window currently under the cursor.
    pub fn query_hovered_pid() -> Option<u32> {
        Self::query_cursor_and_hover().0
    }

    /// True while the cursor is on the notification area (the end of a taskbar that holds the
    /// tray icons and the overflow arrow) or on the tray overflow flyout.
    pub fn query_tray_hovered() -> bool {
        unsafe {
            let mut pt = POINT { x: 0, y: 0 };
            if GetCursorPos(&mut pt) == 0 {
                return false;
            }
            let hwnd = WindowFromPoint(pt);
            if hwnd.is_null() {
                return false;
            }
            let root = GetAncestor(hwnd, GA_ROOT);
            let target = if !root.is_null() { root } else { hwnd };
            let mut buf = [0u16; 64];
            let n = GetClassNameW(target, buf.as_mut_ptr(), buf.len() as i32);
            if n <= 0 {
                return false;
            }
            let class = String::from_utf16_lossy(&buf[..n as usize]);
            match class.as_str() {
                "TopLevelWindowForOverflowXamlIsland" | "NotifyIconOverflowWindow" => true,
                "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" => {
                    let mut r = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    if GetWindowRect(target, &mut r) == 0 {
                        return false;
                    }
                    let (w, h) = (r.right - r.left, r.bottom - r.top);
                    if w >= h {
                        // Horizontal taskbar: the icons sit at its trailing end.
                        pt.x >= r.right - (w / 4).max(460).min(w)
                    } else {
                        pt.y >= r.bottom - (h / 4).max(300).min(h)
                    }
                }
                _ => false,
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

    /// Returns `(user_idle_ms, last_input_tick)` via `GetLastInputInfo` (~0.5µs, no hooks).
    pub fn query_last_input() -> (u64, u32) {
        use windows_sys::Win32::System::SystemInformation::GetTickCount;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
        unsafe {
            let mut info = LASTINPUTINFO {
                cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if GetLastInputInfo(&mut info) == 0 {
                return (0, 0);
            }
            let idle = GetTickCount().wrapping_sub(info.dwTime) as u64;
            (idle, info.dwTime)
        }
    }

    /// Time since the last user input in this session (0 if it cannot be determined, which
    /// callers must read as "the user is active").
    pub fn query_user_idle_ms() -> u64 {
        Self::query_last_input().0
    }

    /// Raw `LASTINPUTINFO.dwTime` tick for detecting any key press, wheel turn, click, or
    /// 1-pixel cursor move in the 15 ms wake loop without installing a system-wide hook.
    pub fn query_last_input_tick() -> u32 {
        Self::query_last_input().1
    }

    pub fn snapshot(&self) -> WindowSnapshot {
        let mut snap = WindowSnapshot {
            event_seq: self.state.event_seq.load(Ordering::Acquire),
            ..Default::default()
        };

        unsafe {
            let fg_hwnd = GetForegroundWindow();
            snap.foreground_hwnd = fg_hwnd as isize;
            snap.foreground_fullscreen = covers_its_monitor(fg_hwnd);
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

            let (hov_pid, cursor_pos) = Self::query_cursor_and_hover();
            snap.hovered_pid = hov_pid;
            snap.cursor_pos = cursor_pos;
            snap.tray_hovered = Self::query_tray_hovered();
            let (idle_ms, input_tick) = Self::query_last_input();
            snap.user_idle_ms = idle_ms;
            snap.last_input_tick = input_tick;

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
                if !w.tool_window {
                    snap.windowed_pids.insert(w.pid);
                }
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
                if !w.tool_window && width >= 120 && height >= 80 {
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

/// True when `hwnd` covers the whole monitor it is on. The desktop and the taskbar are the
/// shell's own full-size windows and do not count.
unsafe fn covers_its_monitor(hwnd: HWND) -> bool {
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONULL,
    };
    if hwnd.is_null() || IsIconic(hwnd) != 0 {
        return false;
    }
    let mut buf = [0u16; 64];
    let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if n > 0 {
        let class = String::from_utf16_lossy(&buf[..n as usize]);
        if matches!(
            class.as_str(),
            "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd"
        ) {
            return false;
        }
    }
    let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONULL);
    if monitor.is_null() {
        return false;
    }
    let mut info: MONITORINFO = std::mem::zeroed();
    info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
    let mut rect: RECT = std::mem::zeroed();
    if GetMonitorInfoW(monitor, &mut info) == 0 || GetWindowRect(hwnd, &mut rect) == 0 {
        return false;
    }
    let m = info.rcMonitor;
    rect.left <= m.left && rect.top <= m.top && rect.right >= m.right && rect.bottom >= m.bottom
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
    let tool_window = (ex_style & WS_EX_TOOLWINDOW) != 0;
    if !visible {
        // Only capture real hidden desktop application windows (e.g. ShareX / Steam in tray)
        // that have a standard caption style, ignoring invisible helper/tool windows.
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if tool_window || (style & WS_CAPTION) == 0 {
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
        tool_window,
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
