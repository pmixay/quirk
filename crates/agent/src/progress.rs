//! Shared state between a running collector, the heartbeat thread and the UI,
//! and the scan ETA model shown to the player.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

/// Set by the console Ctrl+C / close handler.
pub static USER_ABORT: AtomicBool = AtomicBool::new(false);

pub struct TaskCtx {
    state: Mutex<(u8, String)>,
    /// Task progress in 1/1000, finer than the percent in `state`.
    permille: AtomicU32,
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
        Self {
            state: Mutex::new((0, String::new())),
            permille: AtomicU32::new(0),
            version: AtomicU64::new(0),
            cancel: AtomicBool::new(false),
        }
    }

    /// Updates percent (clamped to 0..=99 while running) and message.
    pub fn set(&self, percent: u32, message: impl Into<String>) {
        let pm = percent.min(99) * 10;
        self.permille.store(pm, Ordering::Relaxed);
        self.store(pm, message.into());
    }

    fn store(&self, permille: u32, message: String) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *st = ((permille.min(999) / 10) as u8, message);
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    /// Progress from work units (files, bytes, records). Only updates when
    /// the value moved by at least 0.1 %, so it is cheap in hot loops.
    pub fn set_fraction(&self, done: u64, total: u64, message: impl FnOnce() -> String) {
        let pm = (done.min(total).saturating_mul(1000)).checked_div(total).unwrap_or(0);
        self.raise(pm.min(999) as u32, message);
    }

    /// Like [`set_fraction`](Self::set_fraction) with a ready fraction
    /// (0..1). Never moves backwards; safe to call from worker threads.
    pub fn set_progress(&self, fraction: f64, message: impl FnOnce() -> String) {
        let pm = if fraction.is_finite() { (fraction.clamp(0.0, 1.0) * 1000.0) as u32 } else { 0 };
        self.raise(pm.min(999), message);
    }

    fn raise(&self, pm: u32, message: impl FnOnce() -> String) {
        if self.permille.fetch_max(pm, Ordering::Relaxed) < pm {
            self.store(pm, message());
        }
    }

    pub fn snapshot(&self) -> (u8, String, u64) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.0, st.1.clone(), self.version.load(Ordering::Relaxed))
    }

    /// Current progress as a fraction (0..1).
    pub fn fraction(&self) -> f32 {
        self.permille.load(Ordering::Relaxed) as f32 / 1000.0
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || USER_ABORT.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// ETA model
// ---------------------------------------------------------------------------
//
// The server sends the expected duration of every plan step ("weights", in
// seconds on a typical PC). Progress is the share of expected work done; the
// remaining time is the expected work left, scaled by how fast this PC ran
// the finished steps, with the current step blended towards its own pace.
// `server/quirk_server/eta.py` implements the same `estimate` (the panel's
// ETA) and both are checked against `server/tests/eta_vectors.json`.

/// Strength of the prior "this PC runs at the speed the weights assume",
/// in seconds of expected work.
pub const SPEED_PRIOR_SECS: f64 = 5.0;
/// Strength of the prior on the current step's duration, as a share of the
/// step: once this much of the step is done, the observed pace counts as
/// much as the expected duration.
pub const STEP_PRIOR_SHARE: f64 = 0.1;
/// No estimate before the scan has run this long.
pub const MIN_ELAPSED_SECS: f64 = 2.0;
/// Bounds of the speed factor when the weights are known.
pub const SPEED_MIN: f64 = 0.2;
pub const SPEED_MAX: f64 = 5.0;

/// Remaining seconds and overall progress (0..1).
///
/// * `weights`: expected seconds per step; `known = false` means they are a
///   placeholder (all equal) and only observed speed counts;
/// * `step`: current step, 1-based; `skipped`: earlier steps (1-based) the
///   server did not send, which count as done but not as work done;
/// * `fraction`: progress of the current step, `step_elapsed` / `total_elapsed`
///   seconds in the current step / since the scan started.
pub fn estimate(
    weights: &[f64],
    known: bool,
    step: usize,
    skipped: &[usize],
    fraction: f64,
    step_elapsed: f64,
    total_elapsed: f64,
) -> (Option<f64>, f64) {
    let n = weights.len();
    if n == 0 || step == 0 || step > n {
        return (None, 0.0);
    }
    let w = |i: usize| if weights[i].is_finite() { weights[i].max(0.0) } else { 0.0 };
    let total: f64 = (0..n).map(w).sum();
    if total <= 0.0 {
        return (None, 0.0);
    }
    let k = step - 1;
    let (mut done_w, mut skip_w) = (0.0, 0.0);
    for i in 0..k {
        if skipped.contains(&(i + 1)) {
            skip_w += w(i);
        } else {
            done_w += w(i);
        }
    }
    let wk = w(k);
    let rest: f64 = (k + 1..n).map(w).sum();
    let f = if fraction.is_finite() { fraction.clamp(0.0, 1.0) } else { 0.0 };
    let overall = ((done_w + skip_w + f * wk) / total).clamp(0.0, 1.0);
    let (e, t) = (step_elapsed.max(0.0), total_elapsed.max(0.0));
    if t < MIN_ELAPSED_SECS {
        return (None, overall);
    }
    // How much slower (> 1) or faster than the weights this PC runs, shrunk
    // towards 1: the finished steps, plus the running step in proportion to
    // the progress it reported (`g`), so a step that reports nothing (or
    // only a little, late) does not inflate every step after it.
    let prior = if known { SPEED_PRIOR_SECS } else { 0.0 };
    let g = if f > 0.0 { f / (f + STEP_PRIOR_SHARE) } else { 0.0 };
    let work = done_w + g * f * wk;
    if work + prior <= 0.0 {
        return (None, overall);
    }
    let mut speed = ((t - e).max(0.0) + g * e + prior) / (work + prior);
    if known {
        speed = speed.clamp(SPEED_MIN, SPEED_MAX);
    }
    if !speed.is_finite() || speed <= 0.0 {
        return (None, overall);
    }
    // Current step: its total duration blends the expected one with the
    // observed pace (`e / f`), trusting the observation in proportion to the
    // progress seen: (c * expected + f * e / f) / (c + f). A step that
    // reported nothing yet gets a time-based progress (approaching, never
    // reaching, 1), so its estimate settles near one more expected duration
    // instead of growing without bound; a step that reports and then stalls
    // still pushes the estimate up.
    let expected = wk * speed;
    let fm = if f > 0.0 || expected <= 0.0 { f } else { e / (e + expected) };
    let duration = (STEP_PRIOR_SHARE * expected + e) / (STEP_PRIOR_SHARE + fm);
    let current = if wk > 0.0 { (1.0 - fm) * duration } else { 0.0 };
    (Some(current + rest * speed), overall)
}

/// Display filter: the shown ETA counts down like a clock and is pulled
/// towards the model only when they disagree by more than 5 % (or 2 s),
/// rising slower than falling, and never shows 0 while the scan runs.
/// `server/quirk_server/web/static/panel.js` uses the same filter.
#[derive(Debug, Clone, Copy)]
pub struct EtaDisplay {
    shown: f64,
    last: f64,
    has: bool,
}

pub const ETA_RISE_TAU: f64 = 10.0;
pub const ETA_FALL_TAU: f64 = 4.0;
pub const ETA_FLOOR_SECS: f64 = 1.0;

impl Default for EtaDisplay {
    fn default() -> Self {
        Self::new()
    }
}

impl EtaDisplay {
    pub const fn new() -> Self {
        Self { shown: 0.0, last: 0.0, has: false }
    }

    /// Feeds the model estimate at time `now` (seconds, any origin) and
    /// returns the value to show.
    pub fn update(&mut self, model: Option<f64>, now: f64) -> Option<f64> {
        let model = model.filter(|m| m.is_finite() && *m >= 0.0);
        if !self.has {
            let m = model?;
            self.shown = m.max(ETA_FLOOR_SECS);
            self.last = now;
            self.has = true;
            return Some(self.shown);
        }
        let dt = (now - self.last).clamp(0.0, 30.0);
        self.last = now;
        let pred = self.shown - dt;
        let next = match model {
            Some(m) => {
                let diff = m - pred;
                if diff.abs() > (0.05 * pred.abs()).max(2.0) {
                    let tau = if diff > 0.0 { ETA_RISE_TAU } else { ETA_FALL_TAU };
                    pred + diff * (1.0 - (-dt / tau).exp())
                } else {
                    pred
                }
            }
            None => pred,
        };
        self.shown = next.max(ETA_FLOOR_SECS);
        Some(self.shown)
    }
}

/// Tracks the plan position for the ETA: weights from the server, which
/// steps ran or were skipped, and the current step's progress. Times are
/// seconds since the scan started.
#[derive(Debug)]
pub struct ScanEta {
    weights: Vec<f64>,
    total: u32,
    step: u32,
    skipped: Vec<usize>,
    fraction: f64,
    step_start: f64,
    display: EtaDisplay,
}

impl Default for ScanEta {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanEta {
    pub const fn new() -> Self {
        Self { weights: Vec::new(), total: 0, step: 0, skipped: Vec::new(), fraction: 0.0, step_start: 0.0, display: EtaDisplay::new() }
    }

    /// Weights sent with a task (ignored when empty).
    pub fn set_weights(&mut self, weights: &[f32]) {
        if !weights.is_empty() {
            self.weights = weights.iter().map(|&w| w as f64).collect();
        }
    }

    pub fn start_step(&mut self, step: u32, total: u32, now: f64) {
        let step = if step > 0 { step } else { self.step + 1 };
        for s in self.step + 1..step {
            self.skipped.push(s as usize);
        }
        self.step = step;
        self.total = total;
        self.fraction = 0.0;
        self.step_start = now;
    }

    /// Progress of the current step (0..1); never moves backwards.
    pub fn progress(&mut self, fraction: f64) {
        if fraction.is_finite() {
            self.fraction = self.fraction.max(fraction.clamp(0.0, 1.0));
        }
    }

    pub fn finish_step(&mut self) {
        self.fraction = 1.0;
    }

    fn model(&self, now: f64) -> (Option<f64>, f64) {
        if self.total == 0 || self.step == 0 {
            return (None, 0.0);
        }
        let n = self.total as usize;
        let valid = self.weights.len() == n && self.weights.iter().all(|w| w.is_finite() && *w >= 0.0) && self.weights.iter().sum::<f64>() > 0.0;
        let fallback;
        let weights: &[f64] = if valid {
            &self.weights
        } else {
            fallback = vec![1.0; n];
            &fallback
        };
        estimate(weights, valid, self.step as usize, &self.skipped, self.fraction, now - self.step_start, now)
    }

    /// Overall progress (0..1) when the plan size is known.
    pub fn overall(&self) -> Option<f64> {
        (self.total > 0 && self.step > 0).then(|| self.model(0.0).1)
    }

    /// Smoothed remaining time in whole seconds, for display.
    pub fn display(&mut self, now: f64) -> Option<u64> {
        let (model, _) = self.model(now);
        self.display.update(model, now).map(|s| s.ceil() as u64)
    }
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
    fn task_ctx_fraction() {
        let ctx = TaskCtx::new();
        ctx.set_fraction(1, 3, || "a".into());
        assert_eq!(ctx.snapshot().0, 33);
        assert!((ctx.fraction() - 0.333).abs() < 1e-6);
        let v = ctx.snapshot().2;
        ctx.set_fraction(1, 3, || panic!("unchanged value must not format a message"));
        ctx.set_progress(0.2, || panic!("never moves backwards"));
        assert_eq!(ctx.snapshot().2, v);
        ctx.set_progress(1.0, || "done".into());
        assert_eq!(ctx.snapshot().0, 99, "capped while running");
        ctx.set(5, "restart");
        assert_eq!((ctx.snapshot().0, ctx.fraction()), (5, 0.05));
    }

    #[test]
    fn format() {
        assert_eq!(format_eta(None), "...");
        assert_eq!(format_eta(Some(185)), "3:05");
        assert_eq!(format_eta(Some(9)), "0:09");
        assert_eq!(format_eta(Some(10_000_000)), "99:59");
    }

    /// Shared with `server/tests/test_eta.py`: the panel's ETA must be the
    /// agent's ETA.
    #[test]
    fn matches_server_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../server/tests/eta_vectors.json")).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for c in cases {
            let weights: Vec<f64> = c["weights"].as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect();
            let skipped: Vec<usize> = c["skipped"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect();
            let (rem, overall) = estimate(
                &weights,
                c["known"].as_bool().unwrap(),
                c["step"].as_u64().unwrap() as usize,
                &skipped,
                c["fraction"].as_f64().unwrap(),
                c["step_elapsed"].as_f64().unwrap(),
                c["total_elapsed"].as_f64().unwrap(),
            );
            let name = c["name"].as_str().unwrap();
            match c["remaining"].as_f64() {
                Some(want) => assert!((rem.unwrap() - want).abs() < 1e-6, "{name}: {rem:?} != {want}"),
                None => assert!(rem.is_none(), "{name}: expected no estimate, got {rem:?}"),
            }
            assert!((overall - c["overall"].as_f64().unwrap()).abs() < 1e-9, "{name}: overall {overall}");
        }
    }

    /// One simulated step: expected weight, real duration, and how its
    /// progress relates to time (`stall` = seconds of no progress at 50 %).
    #[derive(Clone, Copy)]
    struct SimStep {
        weight: f64,
        real: f64,
        stall: f64,
        reports: bool,
    }

    fn step(weight: f64, real: f64) -> SimStep {
        SimStep { weight, real, stall: 0.0, reports: true }
    }

    /// (time, true remaining, shown ETA, old linear ETA, model estimate)
    type Point = (f64, f64, Option<u64>, Option<f64>, Option<f64>);

    struct Trace {
        points: Vec<Point>,
    }

    /// The old model: linear in the overall percent of equal step slices.
    fn old_eta(elapsed: f64, step: usize, n: usize, frac: f64) -> Option<f64> {
        let pct = ((step - 1) as f64 + frac) * 100.0 / n as f64;
        if pct < 3.0 || elapsed < 5.0 {
            return None;
        }
        Some(elapsed * (100.0 - pct) / pct)
    }

    fn simulate(steps: &[SimStep], weights_known: bool) -> Trace {
        let n = steps.len();
        let total_real: f64 = steps.iter().map(|s| s.real + s.stall).sum();
        let weights: Vec<f32> = steps.iter().map(|s| s.weight as f32).collect();
        let mut eta = ScanEta::new();
        let mut points = Vec::new();
        let dt = 0.25;
        let mut t = 0.0;
        for (i, s) in steps.iter().enumerate() {
            if weights_known {
                eta.set_weights(&weights);
            }
            eta.start_step(i as u32 + 1, n as u32, t);
            let start = t;
            let dur = s.real + s.stall;
            while t < start + dur {
                let e = t - start;
                // Linear progress, frozen at 50 % during the stall.
                let work = if e < s.real / 2.0 { e } else if e < s.real / 2.0 + s.stall { s.real / 2.0 } else { e - s.stall };
                let frac = if s.real > 0.0 { work / s.real } else { 1.0 };
                if s.reports {
                    // Collectors report whole permille.
                    eta.progress((frac * 1000.0).floor() / 1000.0);
                }
                let model = eta.model(t).0;
                let shown = eta.display(t);
                let reported = if s.reports { (frac * 100.0).floor() / 100.0 } else { 0.0 };
                points.push((t, total_real - t, shown, old_eta(t, i + 1, n, reported), model));
                t += dt;
            }
            eta.finish_step();
        }
        Trace { points }
    }

    fn mean_abs_error(tr: &Trace, from: f64, old: bool) -> f64 {
        window_error(tr, from, f64::MAX, old)
    }

    fn window_error(tr: &Trace, from: f64, to: f64, old: bool) -> f64 {
        let errs: Vec<f64> = tr
            .points
            .iter()
            .filter(|p| p.0 >= from && p.0 < to)
            .filter_map(|p| if old { p.3.map(|o| (o - p.1).abs()) } else { p.2.map(|s| (s as f64 - p.1).abs()) })
            .collect();
        errs.iter().sum::<f64>() / errs.len().max(1) as f64
    }

    fn check_invariants(tr: &Trace) {
        let mut prev: Option<u64> = None;
        for &(t, truth, shown, _, _) in &tr.points {
            if t >= MIN_ELAPSED_SECS {
                let s = shown.unwrap_or_else(|| panic!("no ETA at t={t}"));
                assert!(s >= 1, "0:00 shown while work remains (t={t}, truth={truth})");
                if let Some(p) = prev {
                    // A quarter second later the display moves by at most a
                    // couple of seconds: no jumps.
                    assert!((s as f64 - p as f64).abs() <= 3.0, "jump {p} -> {s} at t={t}");
                }
                prev = Some(s);
            }
        }
    }

    fn typical_plan(file_check_real: f64) -> Vec<SimStep> {
        let mut v = vec![
            step(1.0, 0.8),
            step(2.0, 1.5),
            step(30.0, 25.0),
            step(10.0, 12.0),
            step(3.0, 2.0),
            step(8.0, 9.0),
            step(0.5, 0.3),
            step(1.0, 0.8),
            step(0.5, 0.4),
            step(3.0, 3.5),
            step(1.0, 0.7),
            step(0.5, 0.3),
            step(1.0, 1.2),
            step(25.0, 20.0),
            step(15.0, file_check_real),
            step(2.0, 1.5),
        ];
        for s in v.iter_mut().filter(|s| s.weight <= 1.0) {
            s.reports = false;
        }
        v
    }

    #[test]
    fn accurate_when_weights_match() {
        let tr = simulate(&typical_plan(15.0), true);
        check_invariants(&tr);
        let new = mean_abs_error(&tr, 5.0, false);
        let old = mean_abs_error(&tr, 5.0, true);
        assert!(new < 6.0, "mean error {new:.1} s");
        assert!(new < old / 2.0, "new {new:.1} s vs old {old:.1} s");
    }

    #[test]
    fn slow_step_at_the_end() {
        // The file check takes 4x longer than expected on this PC.
        let tr = simulate(&typical_plan(120.0), true);
        check_invariants(&tr);
        // Before the step starts no model can know it will be slow; while it
        // runs, the new estimate must catch up, the old one never does.
        let start: f64 = typical_plan(120.0)[..14].iter().map(|s| s.real).sum();
        let new = window_error(&tr, start + 10.0, f64::MAX, false);
        let old = window_error(&tr, start + 10.0, f64::MAX, true);
        for p in tr.points.iter().filter(|p| p.0 >= start && ((p.0 - start) % 15.0) < 0.25) {
            eprintln!("t={:6.1} truth={:6.1} shown={:?} old={:?}", p.0, p.1, p.2, p.3.map(|x| x.round()));
        }
        assert!(new < old / 2.0, "new {new:.1} s vs old {old:.1} s");
        // Halfway through the slow step the model is within 20 % and the
        // (deliberately slow-rising) display within 30 %.
        let p = tr.points.iter().find(|p| p.0 >= start + 60.0).unwrap();
        let (shown, model) = (p.2.unwrap() as f64, p.4.unwrap());
        assert!((model - p.1).abs() <= 0.2 * p.1, "model {model:.1} vs truth {}", p.1);
        assert!((shown - p.1).abs() <= 0.3 * p.1, "shown {shown} vs truth {}", p.1);
    }

    #[test]
    fn fast_steps() {
        // Everything runs 4x faster than the weights say.
        let plan: Vec<SimStep> = typical_plan(15.0).into_iter().map(|s| SimStep { real: s.real / 4.0, ..s }).collect();
        let tr = simulate(&plan, true);
        check_invariants(&tr);
        let last = tr.points.last().unwrap();
        assert!(last.2.unwrap() <= 3, "ETA near the end: {:?}", last.2);
    }

    #[test]
    fn stall_raises_eta_without_hitting_zero() {
        let mut plan = typical_plan(30.0);
        plan[14].stall = 60.0;
        let tr = simulate(&plan, true);
        check_invariants(&tr);
        let start: f64 = plan[..14].iter().map(|s| s.real).sum::<f64>() + 15.0;
        // During the stall the display keeps a sane positive value and,
        // once the stall is long, rises again instead of draining to 0:01.
        let during: Vec<u64> = tr.points.iter().filter(|p| p.0 > start + 10.0 && p.0 < start + 60.0).map(|p| p.2.unwrap()).collect();
        assert!(during.iter().all(|&s| s >= 5), "{during:?}");
        assert!(during.last().unwrap() > during.iter().min().unwrap(), "ETA should recover during a stall");
    }

    /// Error table of docs/performance.md:
    /// `cargo test -p quirk-agent eta_metrics -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn eta_metrics() {
        let mut stall = typical_plan(30.0);
        stall[14].stall = 60.0;
        let fast: Vec<SimStep> = typical_plan(15.0).into_iter().map(|s| SimStep { real: s.real / 4.0, ..s }).collect();
        for (name, plan) in [("weights match", typical_plan(15.0)), ("file check 8x slower", typical_plan(120.0)), ("60 s stall", stall), ("PC 4x faster", fast)] {
            let tr = simulate(&plan, true);
            let start: f64 = plan[..14].iter().map(|s| s.real + s.stall).sum();
            eprintln!(
                "{name}: mean |error| whole scan new {:.1} s old {:.1} s; during step 15 new {:.1} s old {:.1} s",
                mean_abs_error(&tr, 5.0, false),
                mean_abs_error(&tr, 5.0, true),
                window_error(&tr, start, f64::MAX, false),
                window_error(&tr, start, f64::MAX, true)
            );
        }
    }

    #[test]
    fn unknown_weights_fall_back_to_observed_speed() {
        let tr = simulate(&typical_plan(15.0), false);
        let last = tr.points.iter().rev().find(|p| p.2.is_some()).unwrap();
        assert!(last.2.unwrap() <= 5);
        assert!(tr.points.iter().filter(|p| p.0 >= MIN_ELAPSED_SECS).all(|p| p.2.is_none_or(|s| s >= 1)));
    }

    #[test]
    fn skipped_steps_count_as_done() {
        let mut eta = ScanEta::new();
        eta.set_weights(&[10.0, 10.0, 10.0, 10.0]);
        eta.start_step(1, 4, 0.0);
        eta.finish_step();
        eta.start_step(3, 4, 10.0); // step 2 skipped by the server
        assert!((eta.overall().unwrap() - 0.5).abs() < 1e-9);
        // 10 s for 10 s of work: speed 1, two steps (20 s) left.
        let rem = eta.model(10.0).0.unwrap();
        assert!((rem - 20.0).abs() < 1e-6, "{rem}");
    }

    #[test]
    fn display_filter() {
        let mut d = EtaDisplay::new();
        assert_eq!(d.update(None, 0.0), None);
        assert_eq!(d.update(Some(100.0), 0.0), Some(100.0));
        // Model agrees with the countdown: pure clock.
        assert_eq!(d.update(Some(99.5), 1.0), Some(99.0));
        // Model jumps up a lot: rises slowly.
        let s = d.update(Some(200.0), 2.0).unwrap();
        assert!(s > 100.0 && s < 110.0, "{s}");
        // Never 0 while running.
        let mut d = EtaDisplay::new();
        d.update(Some(3.0), 0.0);
        assert_eq!(d.update(Some(0.0), 10.0), Some(ETA_FLOOR_SECS));
    }
}
