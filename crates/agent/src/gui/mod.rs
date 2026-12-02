//! Windows GUI in the web panel's style: a logo + wordmark header with the
//! PIN, one card with the active screen (PIN entry, scan progress with stage,
//! percent, a thick bar and an ETA box, or a result / problem screen with a
//! round status icon), server notices at the bottom of the card ("!" icon,
//! e.g. no game running), and web-like buttons. Text uses the
//! embedded Montserrat and Benzin fonts. The window is always created first
//! and the process only exits when the player closes it (or after a short
//! delay with `--no-wait`, for tests).
//!
//! The scan runs on a worker thread that only updates shared state; the UI
//! thread repaints on a timer. Panics anywhere are caught, logged to
//! `%TEMP%\quirk-agent.log` and shown in the window. Scan results are never
//! shown.

mod draw;

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitCode;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, AtomicU32, AtomicU8, Ordering};
use std::sync::Mutex;

use quirk_proto::pin;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi as gdi;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, DRAWITEMSTRUCT, EM_LIMITTEXT, EM_SETSEL, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, ODS_FOCUS,
    ODS_NOFOCUSRECT, ODS_SELECTED,
};
use windows_sys::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, SetFocus, VK_RETURN};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging as wm;

use self::draw::*;
use crate::config::{self, Config, ConfigError};
use crate::progress::{self, USER_ABORT};
use crate::win::{privilege, wide};
use crate::{ScanEnd, ScanError};

const CLIENT_W: i32 = 560;
const CLIENT_H: i32 = 340;

/// Sent by `IsDialogMessageW` for Enter (when no button has focus) and Esc.
const ID_OK: usize = 1;
const ID_CANCEL: usize = 2;
const ID_EDIT: usize = 100;
const ID_START: usize = 101;
const ID_RESTART: usize = 102;
const ID_CLOSE: usize = 103;
const ID_RETRY: usize = 104;
const ID_ENTER_PIN: usize = 105;

const TIMER_REFRESH: usize = 1;
const TIMER_AUTOCLOSE: usize = 2;
const TIMER_STOP_DEADLINE: usize = 3;

/// Posted by the worker when the scan ended.
const WM_APP_STATE: u32 = wm::WM_APP + 1;

/// Resource id of the icon group compiled in by `build.rs`.
const ICON_ID: u16 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    PinEntry,
    Connecting,
    Scanning,
    Stopping,
    /// Finished, an error, a refusal or a missing requirement: see `Problem`.
    Message,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    None,
    Retry,
    RestartAdmin,
    /// Back to PIN entry (the server refused a PIN typed in the window).
    EnterPin,
}

/// What the message screen shows: icon, title, explanation, extra button.
#[derive(Clone, Debug)]
struct Problem {
    icon: IconKind,
    glyph: Glyph,
    title: String,
    text: String,
    action: Action,
}

impl Problem {
    fn new(icon: IconKind, title: &str, text: impl Into<String>, action: Action) -> Self {
        Self { icon, glyph: icon.default_glyph(), title: title.into(), text: text.into(), action }
    }

    fn glyph(mut self, glyph: Glyph) -> Self {
        self.glyph = glyph;
        self
    }
}

/// Written by the worker thread (through the `ui` facade), read by the UI.
struct Shared {
    phase: Phase,
    problem: Option<Problem>,
    pin: String,
    host: String,
    task_label: String,
    task_pct: u8,
    step: u32,
    total: u32,
    /// When the first task started (for the ETA).
    started_at: Option<std::time::Instant>,
    /// Weighted progress and ETA model (times relative to `started_at`).
    eta: progress::ScanEta,
    status: String,
    /// Inline PIN-entry error.
    error: String,
    /// Server notices shown at the bottom of the card.
    notices: Vec<String>,
    pin_from_entry: bool,
    worker_done: bool,
    close_requested: bool,
    no_wait: bool,
    version: u64,
}

static SHARED: Mutex<Shared> = Mutex::new(Shared {
    phase: Phase::Connecting,
    problem: None,
    pin: String::new(),
    host: String::new(),
    task_label: String::new(),
    task_pct: 0,
    step: 0,
    total: 0,
    started_at: None,
    eta: progress::ScanEta::new(),
    status: String::new(),
    error: String::new(),
    notices: Vec::new(),
    pin_from_entry: false,
    worker_done: false,
    close_requested: false,
    no_wait: false,
    version: 1,
});
/// Arguments kept for re-resolving the configuration after PIN entry.
static ARGS: Mutex<Option<config::Args>> = Mutex::new(None);
/// Last configuration a scan was started with (for "Retry").
static LAST_START: Mutex<Option<(Config, bool)>> = Mutex::new(None);
static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
static EXIT_CODE: AtomicU8 = AtomicU8::new(1);
/// Panics caught in the window procedure (to stop a repaint loop).
static UI_PANICS: AtomicU32 = AtomicU32::new(0);

fn shared() -> std::sync::MutexGuard<'static, Shared> {
    SHARED.lock().unwrap_or_else(|e| e.into_inner())
}

fn update(f: impl FnOnce(&mut Shared)) {
    let mut s = shared();
    f(&mut s);
    s.version += 1;
}

fn post_state() {
    let hwnd = MAIN_HWND.load(Ordering::Relaxed) as HWND;
    if !hwnd.is_null() {
        unsafe { wm::PostMessageW(hwnd, WM_APP_STATE, 0, 0) };
    }
}

fn show_problem(p: Problem) {
    update(|s| {
        s.phase = Phase::Message;
        s.problem = Some(p);
    });
}

// ---------------------------------------------------------------------------
// ui facade (called from the worker thread)
// ---------------------------------------------------------------------------

pub fn status(msg: &str) {
    update(|s| s.status = msg.to_string());
}

pub fn task_started(_id: u32, label: &str, step: u32, total: u32) {
    update(|s| {
        if s.phase == Phase::Connecting {
            s.phase = Phase::Scanning;
        }
        let now = s.started_at.get_or_insert_with(std::time::Instant::now).elapsed().as_secs_f64();
        s.step = if step > 0 { step } else { s.step + 1 };
        s.total = total;
        let step = s.step;
        s.eta.start_step(step, total, now);
        s.task_label = label.to_string();
        s.task_pct = 0;
        s.status.clear();
    });
}

pub fn progress(_id: u32, label: &str, pct: u8, _message: &str) {
    update(|s| {
        s.task_label = label.to_string();
        s.task_pct = pct.min(100);
        s.eta.progress(pct as f64 / 100.0);
    });
}

pub fn task_finished(_id: u32, _label: &str) {
    update(|s| {
        s.task_pct = 100;
        s.eta.finish_step();
    });
}

pub fn plan_weights(weights: &[f32]) {
    update(|s| s.eta.set_weights(weights));
}

pub fn task_fraction(fraction: f32) {
    update(|s| s.eta.progress(fraction as f64));
}

pub fn notices(list: &[quirk_proto::msg::Notice]) {
    let texts: Vec<String> = list.iter().filter(|n| !n.text.is_empty()).map(|n| n.text.clone()).collect();
    update(|s| s.notices = texts);
}

pub fn retrying(attempt: u32, _err: &str) {
    update(|s| s.status = format!("Connection problem, retrying ({attempt}/8)…"));
}

/// Message box without a window (only for `--help` / `--version`).
pub fn message_box(text: &str, error: bool) {
    let style = wm::MB_OK | if error { wm::MB_ICONERROR } else { wm::MB_ICONINFORMATION };
    unsafe { wm::MessageBoxW(null_mut(), wide(text).as_ptr(), wide("quirk").as_ptr(), style) };
}

// ---------------------------------------------------------------------------
// crash logging
// ---------------------------------------------------------------------------

fn log_path() -> std::path::PathBuf {
    std::env::temp_dir().join("quirk-agent.log")
}

fn log_line(msg: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(log_path()) {
        let _ = writeln!(f, "[{}] quirk {}: {msg}", crate::util::now_unix(), env!("CARGO_PKG_VERSION"));
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        log_line(&format!("panic: {info}"));
    }));
}

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown error".into())
}

fn internal_error() -> Problem {
    Problem::new(
        IconKind::Error,
        "Something went wrong",
        format!("quirk hit an internal error. Details were saved to {}. Tell your moderator.", log_path().display()),
        Action::None,
    )
}

// ---------------------------------------------------------------------------
// start-up and worker
// ---------------------------------------------------------------------------

/// Runs the window. `args` is the parsed command line, or the reason it
/// could not be parsed (shown inside the window).
pub fn run(args: Result<config::Args, String>) -> ExitCode {
    install_panic_hook();
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let icc = INITCOMMONCONTROLSEX { dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32, dwICC: ICC_STANDARD_CLASSES };
        InitCommonControlsEx(&icc);
    }
    let bad_args = match args {
        Ok(a) => {
            update(|s| s.no_wait = a.no_wait);
            *ARGS.lock().unwrap_or_else(|e| e.into_inner()) = Some(a);
            None
        }
        Err(e) => Some(e),
    };

    let Some(hwnd) = create_window() else {
        log_line("could not create the window");
        message_box("quirk could not open its window.", true);
        return ExitCode::FAILURE;
    };
    MAIN_HWND.store(hwnd as isize, Ordering::Relaxed);

    if let Some(e) = bad_args {
        show_problem(Problem::new(
            IconKind::Error,
            "Unknown start options",
            format!("{}. Start quirk without extra options.", capitalize(&e)),
            Action::None,
        ));
    } else if !privilege::is_elevated() {
        show_problem(not_elevated(""));
    } else {
        begin(None);
    }
    sync_controls(hwnd, true);
    unsafe {
        wm::ShowWindow(hwnd, wm::SW_SHOW);
        gdi::UpdateWindow(hwnd);
        wm::SetTimer(hwnd, TIMER_REFRESH, 100, None);
    }
    message_loop(hwnd);
    ExitCode::from(EXIT_CODE.load(Ordering::Relaxed))
}

fn not_elevated(extra: &str) -> Problem {
    let mut text = "quirk needs administrator rights to check your PC. Restart it as administrator, or \
                    right-click the file and choose Run as administrator."
        .to_string();
    if !extra.is_empty() {
        text = format!("{extra} {text}");
    }
    Problem::new(IconKind::Warning, "Administrator rights required", text, Action::RestartAdmin).glyph(Glyph::Shield)
}

/// Resolves the configuration (optionally with a PIN typed by the player)
/// and starts the scan, or switches to PIN entry / a problem screen.
fn begin(entered_pin: Option<String>) {
    let args = ARGS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(base) = args.as_ref() else { return };
    let from_entry = entered_pin.is_some();
    let a = config::Args {
        server: base.server.clone(),
        pubkey: base.pubkey.clone(),
        pin: entered_pin.or_else(|| base.pin.clone()),
        no_wait: base.no_wait,
        help: false,
        version: false,
    };
    drop(args);
    match config::resolve(&a, &crate::exe_name(), || None) {
        Ok(cfg) => start_worker(cfg, from_entry),
        Err(ConfigError::NoPin) => update(|s| {
            s.phase = Phase::PinEntry;
            s.error.clear();
        }),
        Err(ConfigError::InvalidPin) => update(|s| {
            s.phase = Phase::PinEntry;
            s.error = "The PIN is 6 characters: digits and capital letters.".into();
        }),
        Err(ConfigError::NoServer) => show_problem(Problem::new(
            IconKind::Error,
            "Invalid server address",
            "The server given with --server must start with https://. Start quirk without extra options, \
             or download it from your moderator's website with your code.",
            Action::None,
        )),
        Err(ConfigError::NoServerKey) => show_problem(Problem::new(
            IconKind::Error,
            "Can't verify the server",
            "The server key is invalid, or the server uses plain http:// and its key can't be fetched safely. \
             Use an https:// server, or download the scanner from your moderator's website with your code.",
            Action::None,
        )),
        Err(ConfigError::Corrupt) => show_problem(Problem::new(
            IconKind::Error,
            "This copy of quirk is damaged",
            "Download the scanner again from your moderator's website with your code.",
            Action::None,
        )
        .glyph(Glyph::Download)),
        Err(ConfigError::WrongPin) => show_problem(Problem::new(
            IconKind::Error,
            "This copy belongs to another code",
            "Download the scanner again from your moderator's website with your code.",
            Action::None,
        )
        .glyph(Glyph::Download)),
    }
}

fn start_worker(cfg: Config, from_entry: bool) {
    *LAST_START.lock().unwrap_or_else(|e| e.into_inner()) = Some((cfg.clone(), from_entry));
    update(|s| {
        s.phase = Phase::Connecting;
        s.problem = None;
        s.pin = cfg.pin.clone();
        s.host = crate::ui::host_of(&cfg.server_url).to_string();
        s.task_label.clear();
        s.task_pct = 0;
        s.step = 0;
        s.total = 0;
        s.started_at = None;
        s.eta = progress::ScanEta::new();
        s.status = "Connecting…".into();
        s.error.clear();
        s.pin_from_entry = from_entry;
        s.worker_done = false;
    });
    std::thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(|| crate::scan(&cfg)))
            .unwrap_or_else(|p| Err(ScanError::Failed(format!("internal error: {}", panic_text(&*p)))));
        finish(result);
    });
}

fn finish(result: Result<ScanEnd, ScanError>) {
    if let Err(e) = &result {
        log_line(&format!("check ended: {e}"));
    }
    update(|s| {
        let user_abort = USER_ABORT.load(Ordering::Relaxed);
        let host = s.host.clone();
        let problem = match result {
            Ok(ScanEnd::Done) => {
                EXIT_CODE.store(0, Ordering::Relaxed);
                Some(Problem::new(
                    IconKind::Success,
                    "Check complete",
                    "Results were sent to your moderator. You can close this window.",
                    Action::None,
                ))
            }
            Ok(ScanEnd::Stopped(_)) if user_abort => {
                EXIT_CODE.store(3, Ordering::Relaxed);
                Some(Problem::new(IconKind::Info, "The check was cancelled", "Your moderator can see that it was interrupted.", Action::None))
            }
            Ok(ScanEnd::Stopped(reason)) => {
                EXIT_CODE.store(3, Ordering::Relaxed);
                Some(Problem::new(IconKind::Warning, "The check was stopped", reason, Action::None))
            }
            Err(ScanError::Rejected(reason)) => {
                // A PIN typed in the window may simply be mistyped: offer to
                // enter it again. The server's reason is shown either way
                // (bad / used / expired PIN, or a copy not downloaded with a
                // code).
                let action = if s.pin_from_entry && !s.close_requested { Action::EnterPin } else { Action::None };
                Some(Problem::new(IconKind::Error, "The server refused this scan", reason, action).glyph(Glyph::Cross))
            }
            Err(ScanError::Unreachable(_)) => Some(Problem::new(
                IconKind::Warning,
                "Can't reach the check server",
                format!("{host} is not responding. Check your internet connection or try again later."),
                Action::Retry,
            )
            .glyph(Glyph::Offline)),
            Err(ScanError::ConnectionLost(_)) => Some(Problem::new(
                IconKind::Error,
                "Connection lost",
                "The check could not be finished. Your moderator can see what was sent so far. Tell them what happened.",
                Action::None,
            )
            .glyph(Glyph::Offline)),
            Err(ScanError::Identity) => Some(Problem::new(
                IconKind::Error,
                "This copy doesn't match the server",
                "Download the scanner again from your moderator's website with your code.",
                Action::None,
            )
            .glyph(Glyph::Download)),
            Err(ScanError::Server(e)) => Some(Problem::new(
                IconKind::Error,
                "The server reported a problem",
                format!("{}. Try again later or tell your moderator.", capitalize(&e)),
                Action::None,
            )),
            Err(ScanError::Failed(e)) => Some(Problem::new(
                IconKind::Error,
                "Something went wrong",
                format!("{}. Tell your moderator.", capitalize(&e)),
                Action::None,
            )),
        };
        if let Some(p) = problem {
            s.phase = Phase::Message;
            s.problem = Some(p);
        }
        s.worker_done = true;
    });
    post_state();
}

fn capitalize(s: &str) -> String {
    let s = s.trim().trim_end_matches('.');
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn restart_elevated(hwnd: HWND) -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    let params: Vec<String> = std::env::args()
        .skip(1)
        .map(|a| if a.contains(' ') || a.is_empty() { format!("\"{a}\"") } else { a })
        .collect();
    let exe_w = wide(&exe.to_string_lossy());
    let params_w = wide(&params.join(" "));
    let r = unsafe {
        ShellExecuteW(hwnd, wide("runas").as_ptr(), exe_w.as_ptr(), params_w.as_ptr(), null(), wm::SW_SHOWNORMAL)
    };
    r as isize > 32
}

// ---------------------------------------------------------------------------
// window
// ---------------------------------------------------------------------------

/// GDI resources and child windows; only touched on the UI thread.
#[derive(Clone, Copy)]
struct Res {
    dpi: u32,
    fonts: Option<Fonts>,
    logo: wm::HICON,
    field_brush: gdi::HBRUSH,
    edit: HWND,
    start: HWND,
    restart: HWND,
    retry: HWND,
    enter_pin: HWND,
    close: HWND,
    painted_version: u64,
    /// Elapsed scan second last painted (the ETA box updates every second).
    painted_tick: Option<u64>,
    last_phase: Option<(Phase, Action)>,
}

thread_local! {
    static RES: RefCell<Res> = const { RefCell::new(Res {
        dpi: 96,
        fonts: None,
        logo: null_mut(),
        field_brush: null_mut(),
        edit: null_mut(),
        start: null_mut(),
        restart: null_mut(),
        retry: null_mut(),
        enter_pin: null_mut(),
        close: null_mut(),
        painted_version: 0,
        painted_tick: None,
        last_phase: None,
    }) };
}

fn res() -> Res {
    RES.with(|r| *r.borrow())
}

fn set_res(f: impl FnOnce(&mut Res)) {
    RES.with(|r| f(&mut r.borrow_mut()));
}

const STYLE: u32 = wm::WS_OVERLAPPED | wm::WS_CAPTION | wm::WS_SYSMENU | wm::WS_MINIMIZEBOX | wm::WS_CLIPCHILDREN;

fn window_rect_for(dpi: u32) -> (i32, i32) {
    let mut r = RECT { left: 0, top: 0, right: sc(CLIENT_W, dpi), bottom: sc(CLIENT_H, dpi) };
    unsafe { AdjustWindowRectExForDpi(&mut r, STYLE, 0, 0, dpi) };
    (r.right - r.left, r.bottom - r.top)
}

/// Loads the application icon at `size` px (best match from the icon group).
fn load_icon(size: i32) -> wm::HICON {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let h = wm::LoadImageW(hinst, ICON_ID as usize as *const u16, wm::IMAGE_ICON, size, size, wm::LR_DEFAULTCOLOR);
        if h.is_null() {
            wm::LoadIconW(null_mut(), wm::IDI_APPLICATION)
        } else {
            h as wm::HICON
        }
    }
}

fn create_window() -> Option<HWND> {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let class = wide("QuirkAgentWindow");
        let sys_dpi = GetDpiForSystem().max(96);
        let wc = wm::WNDCLASSEXW {
            cbSize: std::mem::size_of::<wm::WNDCLASSEXW>() as u32,
            style: wm::CS_HREDRAW | wm::CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: load_icon(GetSystemMetricsForDpi(wm::SM_CXICON, sys_dpi)),
            hCursor: wm::LoadCursorW(null_mut(), wm::IDC_ARROW),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class.as_ptr(),
            hIconSm: load_icon(GetSystemMetricsForDpi(wm::SM_CXSMICON, sys_dpi)),
        };
        if wm::RegisterClassExW(&wc) == 0 {
            return None;
        }
        let (w, h) = window_rect_for(sys_dpi);
        let mut work = RECT { left: 0, top: 0, right: 1280, bottom: 720 };
        wm::SystemParametersInfoW(wm::SPI_GETWORKAREA, 0, &mut work as *mut _ as *mut _, 0);
        let x = work.left + ((work.right - work.left) - w) / 2;
        let y = work.top + ((work.bottom - work.top) - h) / 2;
        let hwnd = wm::CreateWindowExW(
            0,
            class.as_ptr(),
            wide("quirk").as_ptr(),
            STYLE,
            x,
            y,
            w,
            h,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            return None;
        }
        let dark: i32 = 1;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE as u32, &dark as *const i32 as *const _, 4);
        // The window may have opened on a monitor with another DPI.
        let real = GetDpiForWindow(hwnd).max(96);
        if real != sys_dpi {
            let (w, h) = window_rect_for(real);
            wm::SetWindowPos(hwnd, null_mut(), x, y, w, h, wm::SWP_NOZORDER | wm::SWP_NOACTIVATE);
        }
        apply_dpi(hwnd, real);
        Some(hwnd)
    }
}

fn create_controls(hwnd: HWND) {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let child = |class: &str, style: u32, id: usize| {
            wm::CreateWindowExW(
                0,
                wide(class).as_ptr(),
                wide("").as_ptr(),
                wm::WS_CHILD | style,
                0,
                0,
                10,
                10,
                hwnd,
                id as wm::HMENU,
                hinst,
                null(),
            )
        };
        let edit = child(
            "EDIT",
            wm::WS_TABSTOP | (wm::ES_CENTER | wm::ES_UPPERCASE | wm::ES_AUTOHSCROLL) as u32,
            ID_EDIT,
        );
        wm::SendMessageW(edit, EM_LIMITTEXT, 6, 0);
        let button = wm::WS_TABSTOP | wm::BS_OWNERDRAW as u32;
        let start = child("BUTTON", button, ID_START);
        let restart = child("BUTTON", button, ID_RESTART);
        let retry = child("BUTTON", button, ID_RETRY);
        let enter_pin = child("BUTTON", button, ID_ENTER_PIN);
        let close = child("BUTTON", button, ID_CLOSE);
        for (h, label) in [
            (start, "Start"),
            (restart, "Restart as administrator"),
            (retry, "Retry"),
            (enter_pin, "Enter another PIN"),
            (close, "Close"),
        ] {
            wm::SetWindowTextW(h, wide(label).as_ptr());
        }
        let brush = gdi::CreateSolidBrush(FIELD);
        set_res(|r| {
            r.edit = edit;
            r.start = start;
            r.restart = restart;
            r.retry = retry;
            r.enter_pin = enter_pin;
            r.close = close;
            r.field_brush = brush;
        });
    }
}

fn apply_dpi(hwnd: HWND, dpi: u32) {
    let fonts = Fonts::new(dpi);
    let logo = load_icon(sc(36, dpi));
    let old = res();
    set_res(|r| {
        r.dpi = dpi;
        r.fonts = Some(fonts);
        r.logo = logo;
    });
    if let Some(f) = old.fonts {
        f.delete();
    }
    if !old.logo.is_null() {
        unsafe { wm::DestroyIcon(old.logo) };
    }
    let edit = res().edit;
    if !edit.is_null() {
        unsafe { wm::SendMessageW(edit, wm::WM_SETFONT, fonts.pin as WPARAM, 1) };
    }
    sync_controls(hwnd, true);
}

/// Shows, hides and positions the child controls for the current screen.
fn sync_controls(hwnd: HWND, force: bool) {
    let r = res();
    if r.edit.is_null() {
        return;
    }
    let (phase, action) = {
        let s = shared();
        (s.phase, s.problem.as_ref().map(|p| p.action).unwrap_or(Action::None))
    };
    let key = (phase, action);
    if !force && r.last_phase == Some(key) {
        return;
    }
    let dpi = r.dpi;
    let show = |h: HWND, visible: bool, rc: Option<RECT>| unsafe {
        if let Some(rc) = rc {
            wm::MoveWindow(h, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, 1);
        }
        wm::ShowWindow(h, if visible { wm::SW_SHOW } else { wm::SW_HIDE });
    };
    let entering = r.last_phase != Some(key);
    set_res(|x| x.last_phase = Some(key));
    let buttons = [r.start, r.restart, r.retry, r.enter_pin, r.close];
    match phase {
        Phase::PinEntry => {
            let lh = r.fonts.map(|f| line_height(f.pin)).unwrap_or(sc(26, dpi));
            let bx = PIN_FIELD.at(dpi);
            let top = bx.top + ((bx.bottom - bx.top) - lh) / 2;
            let edit_rc = RECT { left: bx.left + sc(14, dpi), top, right: bx.right - sc(14, dpi), bottom: top + lh };
            show(r.edit, true, Some(edit_rc));
            for h in buttons {
                show(h, h == r.start, (h == r.start).then(|| PIN_START.at(dpi)));
            }
            if entering {
                unsafe {
                    SetFocus(r.edit);
                    wm::SendMessageW(r.edit, EM_SETSEL, 0, -1);
                }
            }
        }
        Phase::Message => {
            show(r.edit, false, None);
            show(r.start, false, None);
            show(r.close, true, Some(BTN_CLOSE.at(dpi)));
            show(r.retry, action == Action::Retry, Some(BTN_RETRY.at(dpi)));
            show(r.restart, action == Action::RestartAdmin, Some(BTN_RESTART.at(dpi)));
            show(r.enter_pin, action == Action::EnterPin, Some(BTN_ENTER_PIN.at(dpi)));
            // Close is the primary button only when it is alone.
            unsafe { gdi::InvalidateRect(r.close, null(), 1) };
            if entering {
                unsafe { SetFocus(default_button(action)) };
            }
        }
        Phase::Connecting | Phase::Scanning | Phase::Stopping => {
            show(r.edit, false, None);
            for h in buttons {
                show(h, false, None);
            }
        }
    }
    unsafe { gdi::InvalidateRect(hwnd, null(), 0) };
}

/// The button Enter presses on the message screen (and that gets focus).
fn default_button(action: Action) -> HWND {
    let r = res();
    match action {
        Action::Retry => r.retry,
        Action::RestartAdmin => r.restart,
        Action::EnterPin => r.enter_pin,
        Action::None => r.close,
    }
}

fn message_loop(hwnd: HWND) {
    unsafe {
        let mut msg: wm::MSG = std::mem::zeroed();
        while wm::GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if msg.message == wm::WM_KEYDOWN && msg.wParam == VK_RETURN as usize && msg.hwnd == res().edit {
                wm::PostMessageW(hwnd, wm::WM_COMMAND, ID_START, 0);
                continue;
            }
            if wm::IsDialogMessageW(hwnd, &msg) != 0 {
                continue;
            }
            wm::TranslateMessage(&msg);
            wm::DispatchMessageW(&msg);
        }
    }
}

fn edit_text(edit: HWND) -> String {
    let mut buf = [0u16; 32];
    let n = unsafe { wm::GetWindowTextW(edit, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

/// Keeps only `0-9A-Z`, at most 6 characters.
fn sanitize(edit: HWND) {
    let text = edit_text(edit);
    let clean: String = text.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).take(6).collect();
    if clean != text {
        unsafe {
            wm::SetWindowTextW(edit, wide(&clean).as_ptr());
            wm::SendMessageW(edit, EM_SETSEL, clean.len(), clean.len() as isize);
        }
    }
}

fn on_command(hwnd: HWND, id: usize, code: u32) {
    let r = res();
    match id {
        ID_OK => {
            // Enter: press the focused button, else the screen's main one.
            let focus = unsafe { GetFocus() };
            let ids = [(r.start, ID_START), (r.restart, ID_RESTART), (r.retry, ID_RETRY), (r.enter_pin, ID_ENTER_PIN), (r.close, ID_CLOSE)];
            let focused = ids.iter().find(|(h, _)| *h == focus && unsafe { wm::IsWindowVisible(*h) } != 0).map(|(_, id)| *id);
            let (phase, action) = {
                let s = shared();
                (s.phase, s.problem.as_ref().map(|p| p.action).unwrap_or(Action::None))
            };
            let target = focused.or(match phase {
                Phase::PinEntry => Some(ID_START),
                Phase::Message => ids.iter().find(|(h, _)| *h == default_button(action)).map(|(_, id)| *id),
                _ => None,
            });
            if let Some(t) = target {
                on_command(hwnd, t, 0);
            }
        }
        ID_CANCEL => {
            // Esc closes result and PIN screens; a running check is only
            // stopped through the window's close button (with a prompt).
            if matches!(shared().phase, Phase::PinEntry | Phase::Message) {
                unsafe { wm::PostMessageW(hwnd, wm::WM_CLOSE, 0, 0) };
            }
        }
        ID_EDIT if code == wm::EN_CHANGE => {
            sanitize(r.edit);
            let had_error = !shared().error.is_empty();
            if had_error {
                update(|s| s.error.clear());
            }
        }
        ID_START => {
            if shared().phase != Phase::PinEntry {
                return;
            }
            match pin::normalize(&edit_text(r.edit)) {
                Some(p) => begin(Some(p)),
                None => update(|s| s.error = "The PIN is 6 characters: digits and capital letters.".into()),
            }
            sync_controls(hwnd, false);
        }
        ID_ENTER_PIN => {
            update(|s| {
                s.phase = Phase::PinEntry;
                s.problem = None;
                s.error.clear();
            });
            sync_controls(hwnd, false);
        }
        ID_RETRY => {
            let last = LAST_START.lock().unwrap_or_else(|e| e.into_inner()).clone();
            match last {
                Some((cfg, from_entry)) => start_worker(cfg, from_entry),
                None => begin(None),
            }
            sync_controls(hwnd, false);
        }
        ID_RESTART => {
            if restart_elevated(hwnd) {
                unsafe { wm::DestroyWindow(hwnd) };
            } else {
                show_problem(not_elevated("Administrator rights were not granted."));
                sync_controls(hwnd, true);
            }
        }
        ID_CLOSE => unsafe {
            wm::PostMessageW(hwnd, wm::WM_CLOSE, 0, 0);
        },
        _ => {}
    }
}

fn on_close(hwnd: HWND) {
    let phase = shared().phase;
    match phase {
        Phase::Connecting | Phase::Scanning => {
            let answer = unsafe {
                wm::MessageBoxW(
                    hwnd,
                    wide("Stop the check? Your moderator will see that it was interrupted.").as_ptr(),
                    wide("quirk").as_ptr(),
                    wm::MB_YESNO | wm::MB_ICONWARNING | wm::MB_DEFBUTTON2,
                )
            };
            if answer != wm::IDYES {
                return;
            }
            USER_ABORT.store(true, Ordering::Relaxed);
            let done = {
                let mut s = shared();
                s.close_requested = true;
                if !s.worker_done {
                    s.phase = Phase::Stopping;
                    s.status = "Stopping the check…".into();
                }
                s.version += 1;
                s.worker_done
            };
            if done {
                unsafe { wm::DestroyWindow(hwnd) };
            } else {
                sync_controls(hwnd, false);
                unsafe { wm::SetTimer(hwnd, TIMER_STOP_DEADLINE, 8000, None) };
            }
        }
        _ => unsafe {
            wm::DestroyWindow(hwnd);
        },
    }
}

fn on_state(hwnd: HWND) {
    let (close_requested, worker_done, phase, no_wait) = {
        let s = shared();
        (s.close_requested, s.worker_done, s.phase, s.no_wait)
    };
    if close_requested && worker_done {
        unsafe { wm::DestroyWindow(hwnd) };
        return;
    }
    sync_controls(hwnd, false);
    if no_wait && phase == Phase::Message {
        unsafe { wm::SetTimer(hwnd, TIMER_AUTOCLOSE, 1500, None) };
    }
}

/// Window procedure entry: a panic must never unwind into Windows (that
/// would abort the process and the window would just vanish). It is logged
/// and turned into the "Something went wrong" screen instead.
unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match catch_unwind(AssertUnwindSafe(|| wnd_proc_inner(hwnd, msg, wparam, lparam))) {
        Ok(r) => r,
        Err(p) => {
            log_line(&format!("window error (message {msg:#x}): {}", panic_text(&*p)));
            let n = UI_PANICS.fetch_add(1, Ordering::Relaxed) + 1;
            if msg == wm::WM_PAINT {
                gdi::ValidateRect(hwnd, null());
            }
            if n > 5 {
                // Painting keeps failing: fall back to a plain message box.
                message_box(&internal_error().text, true);
                wm::PostQuitMessage(1);
            } else {
                show_problem(internal_error());
                wm::PostMessageW(hwnd, WM_APP_STATE, 0, 0);
            }
            0
        }
    }
}

unsafe fn wnd_proc_inner(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        wm::WM_CREATE => {
            create_controls(hwnd);
            0
        }
        wm::WM_ERASEBKGND => 1,
        wm::WM_PAINT => {
            paint(hwnd);
            0
        }
        wm::WM_TIMER => {
            match wparam {
                TIMER_REFRESH => {
                    let (v, tick) = {
                        let s = shared();
                        (s.version, scan_tick(&s))
                    };
                    let r = res();
                    if v != r.painted_version || tick != r.painted_tick {
                        sync_controls(hwnd, false);
                        gdi::InvalidateRect(hwnd, null(), 0);
                    }
                }
                TIMER_AUTOCLOSE | TIMER_STOP_DEADLINE => {
                    wm::DestroyWindow(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_APP_STATE => {
            on_state(hwnd);
            0
        }
        wm::WM_COMMAND => {
            on_command(hwnd, wparam & 0xffff, ((wparam >> 16) & 0xffff) as u32);
            0
        }
        wm::WM_CTLCOLOREDIT => {
            let hdc = wparam as gdi::HDC;
            gdi::SetTextColor(hdc, TEXT);
            gdi::SetBkColor(hdc, FIELD);
            res().field_brush as LRESULT
        }
        wm::WM_DRAWITEM => {
            draw_button(&*(lparam as *const DRAWITEMSTRUCT));
            1
        }
        wm::WM_DPICHANGED => {
            let dpi = (wparam & 0xffff) as u32;
            let r = &*(lparam as *const RECT);
            wm::SetWindowPos(hwnd, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, wm::SWP_NOZORDER | wm::SWP_NOACTIVATE);
            apply_dpi(hwnd, dpi.max(96));
            0
        }
        wm::WM_CLOSE => {
            on_close(hwnd);
            0
        }
        wm::WM_DESTROY => {
            let r = res();
            if let Some(f) = r.fonts {
                f.delete();
            }
            if !r.logo.is_null() {
                wm::DestroyIcon(r.logo);
            }
            if !r.field_brush.is_null() {
                gdi::DeleteObject(r.field_brush as gdi::HGDIOBJ);
            }
            wm::PostQuitMessage(0);
            0
        }
        _ => wm::DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ---------------------------------------------------------------------------
// painting
// ---------------------------------------------------------------------------

/// A rectangle in 96-DPI design units.
#[derive(Clone, Copy)]
struct Area(i32, i32, i32, i32);

impl Area {
    fn at(self, dpi: u32) -> RECT {
        rect(self.0, self.1, self.2, self.3, dpi)
    }
}

// Layout (client area CLIENT_W x CLIENT_H at 96 DPI). Content inside the
// card spans x 44..516.
const CARD_AREA: Area = Area(20, 76, 540, 320);
const PIN_FIELD: Area = Area(44, 178, 330, 230);
const PIN_START: Area = Area(342, 178, 516, 230);
const BTN_CLOSE: Area = Area(416, 256, 516, 300);
const BTN_RETRY: Area = Area(304, 256, 404, 300);
const BTN_RESTART: Area = Area(166, 256, 404, 300);
const BTN_ENTER_PIN: Area = Area(212, 256, 404, 300);
const ETA_BOX: Area = Area(376, 210, 516, 300);

/// Elapsed whole seconds of a running scan (drives the once-per-second
/// repaint of the ETA box).
fn scan_tick(s: &Shared) -> Option<u64> {
    (s.phase == Phase::Scanning).then_some(s.started_at?.elapsed().as_secs())
}

/// Copy of the shared state used for one paint.
struct View {
    phase: Phase,
    problem: Option<Problem>,
    pin: String,
    label: String,
    pct: u8,
    step: u32,
    total: u32,
    /// Weighted overall progress (0..1) and smoothed ETA in seconds.
    overall: Option<f64>,
    eta: Option<u64>,
    tick: Option<u64>,
    status: String,
    error: String,
    notices: Vec<String>,
    version: u64,
}

fn snapshot() -> View {
    let mut s = shared();
    let now = s.started_at.map(|t| t.elapsed().as_secs_f64());
    let overall = s.eta.overall();
    let eta = match (s.phase, now) {
        (Phase::Scanning, Some(now)) => s.eta.display(now),
        _ => None,
    };
    View {
        phase: s.phase,
        problem: s.problem.clone(),
        pin: s.pin.clone(),
        label: s.task_label.clone(),
        pct: s.task_pct,
        step: s.step,
        total: s.total,
        overall,
        eta,
        tick: scan_tick(&s),
        status: s.status.clone(),
        error: s.error.clone(),
        notices: s.notices.clone(),
        version: s.version,
    }
}

unsafe fn paint(hwnd: HWND) {
    let mut ps: gdi::PAINTSTRUCT = std::mem::zeroed();
    let hdc = gdi::BeginPaint(hwnd, &mut ps);
    let mut client = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    wm::GetClientRect(hwnd, &mut client);
    let (w, h) = (client.right, client.bottom);
    let mem = gdi::CreateCompatibleDC(hdc);
    let bmp = gdi::CreateCompatibleBitmap(hdc, w.max(1), h.max(1));
    let old = gdi::SelectObject(mem, bmp as gdi::HGDIOBJ);

    let r = res();
    // Always end the paint, even if drawing panics.
    let drawn = catch_unwind(AssertUnwindSafe(|| {
        if let Some(f) = r.fonts {
            let v = snapshot();
            draw_frame(mem, &client, r.dpi, &f, r.logo, &v);
            set_res(|x| {
                x.painted_version = v.version;
                x.painted_tick = v.tick;
            });
        } else {
            fill(mem, &client, BG);
        }
    }));

    gdi::BitBlt(hdc, 0, 0, w, h, mem, 0, 0, gdi::SRCCOPY);
    gdi::SelectObject(mem, old);
    gdi::DeleteObject(bmp as gdi::HGDIOBJ);
    gdi::DeleteDC(mem);
    gdi::EndPaint(hwnd, &ps);
    if let Err(p) = drawn {
        std::panic::resume_unwind(p);
    }
}

unsafe fn draw_frame(hdc: gdi::HDC, client: &RECT, dpi: u32, f: &Fonts, logo: wm::HICON, v: &View) {
    fill(hdc, client, BG);
    // Header: logo, wordmark, and the PIN once a check started.
    if !logo.is_null() {
        let s = sc(36, dpi);
        wm::DrawIconEx(hdc, sc(24, dpi), sc(20, dpi), logo, s, s, 0, null_mut(), wm::DI_NORMAL);
    }
    text(hdc, "quirk", &rect(70, 18, 250, 58, dpi), f.brand, TEXT, LINE);
    if !v.pin.is_empty() && v.phase != Phase::PinEntry {
        draw_ident(hdc, dpi, f, &v.pin);
    }
    round_rect(hdc, &CARD_AREA.at(dpi), sc(16, dpi), CARD, Some(BORDER));

    match v.phase {
        Phase::PinEntry => {
            text(hdc, "Enter your PIN", &rect(44, 100, 516, 132, dpi), f.title, TEXT, LINE);
            text(hdc, "Type the 6 character code from your moderator.", &rect(44, 136, 516, 162, dpi), f.body, TEXT2, LINE);
            round_rect(hdc, &PIN_FIELD.at(dpi), sc(10, dpi), FIELD, Some(BORDER2));
            if !v.error.is_empty() {
                text(hdc, &v.error, &rect(44, 244, 516, 304, dpi), f.body, RED_TEXT, WRAP);
            }
        }
        Phase::Message => {
            if let Some(p) = &v.problem {
                draw_message(hdc, dpi, f, p);
                // only the Close button sits on the right of this row
                if p.action == Action::None {
                    draw_notices(hdc, dpi, f, &v.notices);
                }
            }
        }
        Phase::Connecting | Phase::Scanning | Phase::Stopping => {
            draw_progress(hdc, dpi, f, v);
            draw_notices(hdc, dpi, f, &v.notices);
        }
    }
}

/// Bottom-left of the card: amber "!" icon and the notice text (the first
/// one; the server sends at most a couple).
unsafe fn draw_notices(hdc: gdi::HDC, dpi: u32, f: &Fonts, notices: &[String]) {
    let Some(first) = notices.first() else { return };
    let (cx, cy, d) = (sc(56, dpi), sc(281, dpi), sc(24, dpi));
    status_icon(hdc, cx, cy, d, IconKind::Warning, Glyph::Exclaim);
    text(hdc, first, &rect(76, 266, 362, 296, dpi), f.body_bold, AMBER_TEXT, LINE);
}

/// Compact header row, right-aligned `PIN A8SJ3X` chip.
unsafe fn draw_ident(hdc: gdi::HDC, dpi: u32, f: &Fonts, pin: &str) {
    let (pad, gap) = (sc(14, dpi), sc(10, dpi));
    let label_w = text_width(hdc, "PIN", f.body_bold);
    let pin_w = text_width(hdc, pin, f.pin);
    let right = sc(CLIENT_W - 24, dpi);
    let left = right - (pad + label_w + gap + pin_w + pad);
    let chip = RECT { left, top: sc(20, dpi), right, bottom: sc(56, dpi) };
    round_rect(hdc, &chip, sc(10, dpi), CARD, Some(BORDER2));
    text(hdc, "PIN", &RECT { left: left + pad, right: left + pad + label_w + sc(2, dpi), ..chip }, f.body_bold, TEXT2, LINE);
    text(hdc, pin, &RECT { left: left + pad + label_w + gap, ..chip }, f.pin, TEXT, LINE);
}

/// Result / problem screen: round icon, title, explanation.
unsafe fn draw_message(hdc: gdi::HDC, dpi: u32, f: &Fonts, p: &Problem) {
    status_icon(hdc, sc(76, dpi), sc(132, dpi), sc(56, dpi), p.icon, p.glyph);
    let (left, right) = (sc(124, dpi), sc(516, dpi));
    let top = sc(102, dpi);
    let title_h = text_height(hdc, &p.title, right - left, f.title).max(sc(26, dpi));
    let title = RECT { left, top, right, bottom: top + title_h };
    text(hdc, &p.title, &title, f.title, TEXT, WRAP);
    let body = RECT { left, top: title.bottom + sc(8, dpi), right, bottom: sc(248, dpi) };
    text(hdc, &p.text, &body, f.body, TEXT2, WRAP);
}

/// Scan progress like the web panel's progress card: big stage name and
/// percent, a thick bar, and a separate ETA box.
unsafe fn draw_progress(hdc: gdi::HDC, dpi: u32, f: &Fonts, v: &View) {
    let rr = |l, t, r, b| rect(l, t, r, b, dpi);
    // Overall progress (steps weighted by expected duration) when the server
    // sent the plan size, else the task's.
    let pct = v.overall.map_or(v.pct, |p| (p * 100.0).floor() as u8);
    let stage = match v.phase {
        Phase::Connecting => "Connecting",
        Phase::Scanning if v.label.is_empty() => "Checking your PC",
        Phase::Scanning => v.label.as_str(),
        _ => "Stopping",
    };
    text(hdc, stage, &rr(44, 96, 404, 140), f.stage, TEXT, LINE);
    if v.phase == Phase::Scanning {
        text(hdc, &format!("{pct}%"), &rr(404, 94, 516, 142), f.big, ACCENT, LINE_RIGHT);
        let step = match (v.step, v.total) {
            (s, t) if t > 0 => format!("Step {} of {t}", s.clamp(1, t)),
            (s, _) if s > 0 => format!("Step {s}"),
            _ => String::new(),
        };
        text(hdc, &step, &rr(44, 140, 404, 166), f.body, TEXT2, LINE);
    }
    let bar_pct = if v.phase == Phase::Connecting { 0 } else { pct };
    progress_bar(hdc, &rr(44, 176, 516, 194), bar_pct, v.phase == Phase::Stopping);

    let status = v.status.as_str();
    let (line, color) = if status.contains("retrying") {
        (status, AMBER_TEXT)
    } else if v.phase == Phase::Stopping {
        ("Stopping the check…", TEXT2)
    } else {
        ("Keep this window open until the check is finished.", TEXT2)
    };
    let line_bottom = if v.notices.is_empty() { 302 } else { 262 };
    text(hdc, line, &rr(44, 212, 360, line_bottom), f.body, color, WRAP);

    let eta_box = ETA_BOX.at(dpi);
    round_rect(hdc, &eta_box, sc(12, dpi), CARD2, Some(BORDER));
    text(hdc, "ETA", &RECT { top: sc(218, dpi), bottom: sc(242, dpi), ..eta_box }, f.body_bold, TEXT2, LINE_CENTER);
    let eta = if v.phase == Phase::Scanning { v.eta } else { None };
    let digits = RECT { top: sc(242, dpi), bottom: sc(292, dpi), ..eta_box };
    text(hdc, &progress::format_eta(eta), &digits, f.eta, TEXT, LINE_CENTER);
}

/// Web-style buttons: solid accent with dark text for the main action,
/// dark with a border for the secondary one; white ring for keyboard focus.
unsafe fn draw_button(d: &DRAWITEMSTRUCT) {
    let r = res();
    let Some(f) = r.fonts else { return };
    let id = d.CtlID as usize;
    let primary = id != ID_CLOSE || shared().problem.as_ref().is_none_or(|p| p.action == Action::None);
    let pressed = d.itemState & ODS_SELECTED != 0;
    let focused = d.itemState & ODS_FOCUS != 0 && d.itemState & ODS_NOFOCUSRECT == 0;
    let rc = d.rcItem;
    let radius = sc(10, r.dpi);
    fill(d.hDC, &rc, CARD);
    let inner = if focused {
        let ring = sc(2, r.dpi).max(2);
        round_rect(d.hDC, &rc, radius, if primary { TEXT } else { ACCENT }, None);
        RECT { left: rc.left + ring, top: rc.top + ring, right: rc.right - ring, bottom: rc.bottom - ring }
    } else {
        rc
    };
    let inner_radius = radius - (inner.left - rc.left);
    let fg = if primary {
        round_rect(d.hDC, &inner, inner_radius, if pressed { ACCENT2 } else { ACCENT }, None);
        ON_ACCENT
    } else {
        round_rect(d.hDC, &inner, inner_radius, if pressed { BORDER } else { CARD2 }, Some(BORDER2));
        TEXT
    };
    let mut buf = [0u16; 64];
    let n = wm::GetWindowTextW(d.hwndItem, buf.as_mut_ptr(), buf.len() as i32);
    let label = String::from_utf16_lossy(&buf[..n.max(0) as usize]);
    text(d.hDC, &label, &rc, f.button, fg, LINE_CENTER);
}
