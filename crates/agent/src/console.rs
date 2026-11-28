//! Console UI used by non-Windows (development / test) builds. Windows builds
//! use the GUI window in `gui`. Never shows scan results.

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static LINE_OPEN: AtomicBool = AtomicBool::new(false);
static OUT: Mutex<()> = Mutex::new(());
const WIDTH: usize = 78;

fn end_line(out: &mut impl Write) {
    if LINE_OPEN.swap(false, Ordering::Relaxed) {
        let _ = writeln!(out);
    }
}

pub fn println(msg: &str) {
    let _g = OUT.lock();
    let mut out = std::io::stdout().lock();
    end_line(&mut out);
    let _ = writeln!(out, "{msg}");
    let _ = out.flush();
}

pub fn header(pin: &str, server: &str) {
    println("");
    println("  quirk: Minecraft screenshare check");
    println(&format!("  PIN {pin}, server {}", crate::ui::host_of(server)));
    println("  Keep this window open until the check is finished.");
    println("");
}

fn bar(pct: u8) -> String {
    let filled = (pct as usize * 20) / 100;
    format!("[{}{}]", "#".repeat(filled), ".".repeat(20 - filled))
}

// -- ui facade ----------------------------------------------------------------

pub fn status(msg: &str) {
    println(&format!("  {msg}"));
}

pub fn task_started(id: u32, label: &str, _step: u32, _total: u32) {
    progress(id, label, 0, "");
}

pub fn progress(_id: u32, label: &str, pct: u8, _message: &str) {
    let _g = OUT.lock();
    let mut out = std::io::stdout().lock();
    let mut line = format!("  {} {:>3}%  {}", bar(pct), pct, label);
    if line.chars().count() > WIDTH {
        line = line.chars().take(WIDTH - 1).collect::<String>() + "…";
    }
    let pad = WIDTH.saturating_sub(line.chars().count());
    let _ = write!(out, "\r{line}{}", " ".repeat(pad));
    let _ = out.flush();
    LINE_OPEN.store(true, Ordering::Relaxed);
}

pub fn task_finished(id: u32, label: &str) {
    progress(id, label, 100, "");
    let _g = OUT.lock();
    let mut out = std::io::stdout().lock();
    end_line(&mut out);
}

pub fn notices(list: &[quirk_proto::msg::Notice]) {
    static SHOWN: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let mut shown = SHOWN.lock().unwrap_or_else(|e| e.into_inner());
    for n in list {
        if !n.text.is_empty() && !shown.contains(&n.code) {
            shown.push(n.code.clone());
            println(&format!("  ! {}", n.text));
        }
    }
}

pub fn plan_weights(_weights: &[f32]) {}

pub fn task_fraction(_fraction: f32) {}

pub fn retrying(attempt: u32, _err: &str) {
    println(&format!("  Connection problem, retrying ({attempt}/8)..."));
}

// -- console-only flow helpers ---------------------------------------------------

pub fn finished() {
    println("");
    println("  Scan finished. Results were sent to your moderator, you can close this window.");
}

pub fn error(msg: &str) {
    println("");
    println(&format!("  Error: {msg}"));
}

pub fn wait_enter(no_wait: bool) {
    if no_wait {
        return;
    }
    println("");
    let _ = write!(std::io::stdout(), "  Press Enter to close.");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
}

pub fn prompt_pin() -> Option<String> {
    let _ = write!(std::io::stdout(), "  Enter the PIN from your moderator: ");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s).ok()?;
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}
