//! Shared state between a running collector, the heartbeat thread and the UI.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

/// Set by the console Ctrl+C / close handler.
pub static USER_ABORT: AtomicBool = AtomicBool::new(false);

pub struct TaskCtx {
    state: Mutex<(u8, String)>,
    version: AtomicU64,
    cancel: AtomicBool,
}

impl Default for TaskCtx {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskCtx {
    pub fn new() -> Self {
        Self { state: Mutex::new((0, String::new())), version: AtomicU64::new(0), cancel: AtomicBool::new(false) }
    }

    /// Updates percent (clamped to 0..=99 while running) and message.
    pub fn set(&self, percent: u32, message: impl Into<String>) {
        let pct = percent.min(99) as u8;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *st = (pct, message.into());
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    /// Updates percent only when it changed (cheap to call in hot loops).
    pub fn set_fraction(&self, done: u64, total: u64, message: impl FnOnce() -> String) {
        let pct = (done.min(total) * 100).checked_div(total).unwrap_or(0) as u32;
        let cur = self.state.lock().map(|s| s.0).unwrap_or(0) as u32;
        if pct.min(99) != cur {
            self.set(pct, message());
        }
    }

    pub fn snapshot(&self) -> (u8, String, u64) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.0, st.1.clone(), self.version.load(Ordering::Relaxed))
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || USER_ABORT.load(Ordering::Relaxed)
    }
}

/// Overall scan progress in percent from the position in the server's plan
/// (`step` is 1-based) and the current task's percent. `None` while the plan
/// size is unknown.
pub fn overall_percent(step: u32, total: u32, task_pct: u8) -> Option<f64> {
    if total == 0 || step == 0 {
        return None;
    }
    let done = (step.min(total) - 1) as f64 + task_pct.min(100) as f64 / 100.0;
    Some((done * 100.0 / total as f64).clamp(0.0, 100.0))
}

/// Remaining scan time, linear in overall progress. `None` until at least
/// 3 % and 5 s, so the first noisy guesses are not shown.
pub fn eta_secs(elapsed_secs: f64, overall_pct: f64) -> Option<u64> {
    if overall_pct < 3.0 || elapsed_secs < 5.0 {
        return None;
    }
    if overall_pct >= 100.0 {
        return Some(0);
    }
    Some((elapsed_secs * (100.0 - overall_pct) / overall_pct).round() as u64)
}

/// `m:ss`, or `...` while there is no estimate. (Three dots: the heading
/// font's single-glyph ellipsis renders as one dot.)
pub fn format_eta(secs: Option<u64>) -> String {
    match secs {
        None => "...".into(),
        Some(s) => {
            let s = s.min(99 * 60 + 59);
            format!("{}:{:02}", s / 60, s % 60)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overall_progress() {
        assert_eq!(overall_percent(0, 10, 50), None);
        assert_eq!(overall_percent(3, 0, 50), None);
        assert_eq!(overall_percent(1, 4, 0), Some(0.0));
        assert_eq!(overall_percent(2, 4, 50), Some(37.5));
        assert_eq!(overall_percent(4, 4, 100), Some(100.0));
        assert_eq!(overall_percent(9, 4, 100), Some(100.0));
    }

    #[test]
    fn eta_estimate() {
        assert_eq!(eta_secs(60.0, 2.9), None, "below 3 %");
        assert_eq!(eta_secs(4.0, 50.0), None, "before 5 s");
        assert_eq!(eta_secs(60.0, 25.0), Some(180));
        assert_eq!(eta_secs(60.0, 100.0), Some(0));
        assert_eq!(format_eta(None), "...");
        assert_eq!(format_eta(Some(185)), "3:05");
        assert_eq!(format_eta(Some(9)), "0:09");
        assert_eq!(format_eta(Some(10_000_000)), "99:59");
    }
}
