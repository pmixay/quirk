"""Scan progress and ETA: plan step weights and the remaining-time model.

Every plan step has a *weight*: its expected duration in seconds on a typical
PC. The server sends the weights with each task, so the agent's progress bar
and ETA treat steps by their real cost instead of as equal slices, and the
weights can be tuned here (or learned from finished scans) without rebuilding
the agent.

:func:`estimate` is the same function as ``estimate`` in
``crates/agent/src/progress.rs``; both are checked against
``tests/eta_vectors.json``. The panel shows the server's estimate through the
same display filter the agent uses (``panel.js``), so moderator and player
see the same ETA.
"""

from __future__ import annotations

import json
import math
import statistics
from collections.abc import Iterable, Sequence
from typing import Any

#: Expected seconds per step on a typical PC (SSD, a few tens of thousands of
#: files in the user folders, one Minecraft instance). Steps not listed get
#: ``DEFAULT_WEIGHT``.
DEFAULT_WEIGHTS: dict[str, float] = {
    "system_info": 1.0,
    "processes": 2.0,
    "memory_scan": 30.0,
    "mod_scan": 10.0,
    "prefetch": 3.0,
    "usn_journal": 8.0,
    "bam": 0.5,
    "recycle_bin": 1.0,
    "services": 0.5,
    "event_logs": 3.0,
    "registry_read": 1.0,
    "user_assist": 0.5,
    "read_files": 1.5,
    "dll_scan": 25.0,
    "file_check": 15.0,
    "stat_paths": 2.0,
    # usually nothing or a few small jars; large unknown jars take longer
    "upload_files": 8.0,
}
DEFAULT_WEIGHT = 3.0

#: Learned weights: median server-measured duration of the last
#: ``HISTORY_SAMPLES`` runs of a step, once at least ``HISTORY_MIN`` exist.
HISTORY_SAMPLES = 40
HISTORY_MIN = 5
WEIGHT_MIN, WEIGHT_MAX = 0.5, 900.0

# Model constants (keep in sync with progress.rs).
SPEED_PRIOR_SECS = 5.0
STEP_PRIOR_SHARE = 0.1
MIN_ELAPSED_SECS = 2.0
SPEED_MIN, SPEED_MAX = 0.2, 5.0


def default_weight(kind: str) -> float:
    return DEFAULT_WEIGHTS.get(kind, DEFAULT_WEIGHT)


def history_weights(db: Any, kinds: Iterable[str]) -> dict[str, float]:
    """Median duration (seconds) of recent successful runs per step kind."""
    wanted = set(kinds)
    samples: dict[str, list[float]] = {}
    # One bounded scan from the newest results (runs inside the agent's message transaction).
    rows = db.query(
        "SELECT kind, server_ms FROM results WHERE task_id > 0 AND error IS NULL AND server_ms IS NOT NULL "
        "ORDER BY id DESC LIMIT ?",
        (HISTORY_SAMPLES * max(len(wanted), 1) * 2,),
    )
    for r in rows:
        ms, got = r["server_ms"], samples.setdefault(r["kind"], [])
        if r["kind"] in wanted and isinstance(ms, (int, float)) and ms >= 0 and len(got) < HISTORY_SAMPLES:
            got.append(ms / 1000)
    return {k: min(WEIGHT_MAX, max(WEIGHT_MIN, statistics.median(v)))
            for k, v in samples.items() if k in wanted and len(v) >= HISTORY_MIN}


def plan_weights(kinds: Sequence[str], db: Any | None = None) -> list[float]:
    """Weights for the given plan (in plan order), learned where possible."""
    learned = history_weights(db, kinds) if db is not None else {}
    return [round(learned.get(k, default_weight(k)), 2) for k in kinds]


def estimate(
    weights: Sequence[float],
    known: bool,
    step: int,
    skipped: Iterable[int],
    fraction: float,
    step_elapsed: float,
    total_elapsed: float,
) -> tuple[float | None, float]:
    """Remaining seconds (``None`` = no estimate yet) and overall progress 0..1.

    ``step`` is 1-based; ``skipped`` are earlier steps (1-based) that were not
    sent to the agent: they count as done, but not as work done.
    """
    n = len(weights)
    if n == 0 or step < 1 or step > n:
        return None, 0.0
    w = [max(0.0, float(x)) if math.isfinite(x) else 0.0 for x in weights]
    total = 0.0
    for x in w:
        total += x
    if total <= 0:
        return None, 0.0
    k = step - 1
    skip = set(skipped)
    done_w = skip_w = 0.0
    for i in range(k):
        if i + 1 in skip:
            skip_w += w[i]
        else:
            done_w += w[i]
    wk = w[k]
    rest = 0.0
    for x in w[k + 1:]:
        rest += x
    f = min(1.0, max(0.0, fraction)) if math.isfinite(fraction) else 0.0
    overall = min(1.0, max(0.0, (done_w + skip_w + f * wk) / total))
    e, t = max(0.0, step_elapsed), max(0.0, total_elapsed)
    if t < MIN_ELAPSED_SECS:
        return None, overall
    # Speed relative to the weights, shrunk towards 1: finished steps plus the
    # running step in proportion to the progress it reported.
    prior = SPEED_PRIOR_SECS if known else 0.0
    g = f / (f + STEP_PRIOR_SHARE) if f > 0 else 0.0
    work = done_w + g * f * wk
    if work + prior <= 0:
        return None, overall
    speed = (max(0.0, t - e) + g * e + prior) / (work + prior)
    if known:
        speed = min(SPEED_MAX, max(SPEED_MIN, speed))
    if not math.isfinite(speed) or speed <= 0:
        return None, overall
    # Current step: expected duration blended with the observed pace, trusted
    # in proportion to the progress seen. A step that reported no progress
    # yet gets a time-based progress, so its estimate settles near one more
    # expected duration.
    expected = wk * speed
    fm = f if f > 0 or expected <= 0 else e / (e + expected)
    duration = (STEP_PRIOR_SHARE * expected + e) / (STEP_PRIOR_SHARE + fm)
    current = (1.0 - fm) * duration if wk > 0 else 0.0
    return current + rest * speed, overall


def _weights_of(raw: str | None, n: int) -> tuple[list[float], bool]:
    try:
        w = json.loads(raw) if raw else None
    except ValueError:
        w = None
    if isinstance(w, list) and len(w) == n and all(isinstance(x, (int, float)) for x in w) and sum(w) > 0:
        return [float(x) for x in w], True
    return [1.0] * n, False


def skipped_steps(db: Any, pin_id: int, kinds: Sequence[str]) -> list[int]:
    """1-based plan steps the server skipped for this scan (no spec)."""
    rows = db.query("SELECT kind FROM results WHERE pin_id = ? AND task_id = 0", (pin_id,))
    skipped = {r["kind"] for r in rows}
    return [i + 1 for i, k in enumerate(kinds) if k in skipped]


def task_fraction(raw: Any, percent: int, previous: float | None) -> float:
    """Progress of the running task from a progress message: the precise
    ``fraction`` when the agent sends one, else the percent; never backwards."""
    if isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(raw):
        f = float(raw)
    else:
        f = percent / 100
    return max(min(1.0, max(0.0, f)), previous or 0.0)


def overall_pct(weights_json: str | None, n: int, skipped: Iterable[int], step: int, fraction: float) -> int:
    """Overall progress in percent, steps weighted by expected duration."""
    weights, _ = _weights_of(weights_json, n)
    _, overall = estimate(weights, True, step, skipped, fraction, 0.0, 0.0)
    return int(overall * 100)


def scan_eta(db: Any, pin: Any, sess: Any, kinds: Sequence[str], now: float) -> dict[str, Any] | None:
    """ETA of a running scan for the panel: ``{"remaining": s | None, "overall": 0..1}``."""
    if sess is None or not sess["task_kind"] or not pin["activated_at"]:
        return None
    step = int(sess["plan_index"] or 0)
    if step < 1 or step > len(kinds):
        return None
    weights, known = _weights_of(sess["plan_weights"], len(kinds))
    fraction = sess["task_fraction"] or 0.0
    issued = sess["task_issued_at"] or now
    remaining, overall = estimate(weights, known, step, skipped_steps(db, pin["id"], kinds), fraction,
                                  now - issued, now - pin["activated_at"])
    return {"remaining": None if remaining is None else round(remaining, 1), "overall": round(overall, 4)}
