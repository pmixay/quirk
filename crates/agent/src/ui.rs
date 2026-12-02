//! Player-facing progress reporting. `runner`, `session` and `main` report
//! through these functions; Windows builds forward them to the GUI window,
//! other builds to the console. Scan results are never shown to the player.

#[cfg(not(windows))]
use crate::console as imp;
#[cfg(windows)]
use crate::gui as imp;

/// A one-line status ("Connecting…", "Connected").
pub fn status(msg: &str) {
    imp::status(msg)
}

/// `step`/`total`: position in the server's scan plan (0 when unknown).
pub fn task_started(id: u32, label: &str, step: u32, total: u32) {
    imp::task_started(id, label, step, total)
}

pub fn progress(id: u32, label: &str, pct: u8, message: &str) {
    imp::progress(id, label, pct, message)
}

pub fn task_finished(id: u32, label: &str) {
    imp::task_finished(id, label)
}

/// Notices from the server (e.g. "No game instance detected"); replaces the
/// previous set. Shown at the bottom of the window with a "!" icon.
pub fn notices(list: &[quirk_proto::msg::Notice]) {
    imp::notices(list)
}

/// Expected seconds per plan step from the server (for the ETA); sent with
/// every task, may be empty.
pub fn plan_weights(weights: &[f32]) {
    imp::plan_weights(weights)
}

/// Precise progress (0..1) of the running task, next to `progress`.
pub fn task_fraction(fraction: f32) {
    imp::task_fraction(fraction)
}

/// Called by the transport before a retry after a network failure.
pub fn retrying(attempt: u32, err: &str) {
    imp::retrying(attempt, err)
}

/// `https://quirk.example.com/x` -> `quirk.example.com`.
pub fn host_of(url: &str) -> &str {
    url.split("://").nth(1).unwrap_or(url).split('/').next().unwrap_or(url)
}

#[cfg(test)]
mod tests {
    #[test]
    fn host() {
        assert_eq!(super::host_of("https://quirk.example.com/path"), "quirk.example.com");
        assert_eq!(super::host_of("127.0.0.1:8080"), "127.0.0.1:8080");
    }
}
