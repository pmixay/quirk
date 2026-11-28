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
