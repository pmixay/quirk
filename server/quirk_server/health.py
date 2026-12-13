"""Scan completeness: which critical parts of a scan did not fully run, and why.

A scan that went through its whole plan ends as ``finished`` only when every
critical check really ran. Otherwise it ends as ``error``, and each check that
did not fully run says why, as one of four justifications:

``failed``
    The check broke: its collector failed or crashed on the agent, the server
    could not prepare it, or the server could not analyse its result (an
    exception in the analyzer, a mod scan the checker could not work with).
    Also a memory scan or JVM probe that could not read any game process.
``partial``
    The check ran but covered only part of what it was sent to do: the memory
    scanner or the JVM probe read some of the game processes, not all of them.
``unsupported``
    The agent cannot do the check on this PC (the collector or the JVM probe
    says it does not support it, e.g. a 32-bit Java).
``skipped``
    The server skipped the check on purpose: memory scan and JVM probe when no
    Minecraft was running, so the game itself was never inspected.

The scan's justification is the most serious one among its checks, in that
order. Things the player's Windows setup decides (a disabled USN journal or
event log channel, no prefetch folder, an unreachable DNS cache) are reported
by the collectors inside a successful result: they stay findings of their
stage and never make the scan an error. Steps with nothing to inspect (no DLLs
to scan, no traced files) and uploads of unknown mods are not counted either.
"""

from __future__ import annotations

import json

from .analysis.context import unpack_raw
from .db import Database
from .plan import PLAN_KINDS

#: Stages whose failure leaves the scan incomplete.
CRITICAL = tuple(k for k in PLAN_KINDS if k != "upload_files")

FAILED = "failed"
PARTIAL = "partial"
UNSUPPORTED = "unsupported"
SKIPPED = "skipped"

#: Most serious first: the scan's justification is the first one present.
ORDER = (FAILED, PARTIAL, UNSUPPORTED, SKIPPED)
LABELS = {
    FAILED: "Failed",
    PARTIAL: "Partially completed",
    UNSUPPORTED: "Unsupported",
    SKIPPED: "Skipped intentionally",
}

#: Steps the server skips on purpose when no game runs: the game itself goes uninspected.
_GAME_STEPS = ("memory_scan", "jvm_probe")
_ANALYSIS_FAILED = ("analysis failed", "no analyzer")
_UNSUPPORTED = ("unsupported platform", "not supported", "not available on this windows version")


def failures(db: Database, pin_id: int) -> list[dict]:
    """Critical stages that did not fully run, as ``{"kind", "title", "type",
    "reason"}`` in plan order (``type`` is one of :data:`ORDER`)."""
    from .analysis import STAGE_TITLES

    rows = {r["kind"]: r for r in db.query(
        "SELECT kind, task_id, raw, error, analysis FROM results WHERE pin_id = ?", (pin_id,))}
    out = []
    for kind in CRITICAL:
        row = rows.get(kind)
        if row is None:
            continue
        found = _issue(kind, row)
        if found:
            typ, reason = found
            out.append({"kind": kind, "title": STAGE_TITLES.get(kind, kind), "type": typ, "reason": reason[:500]})
    return out


def justification(failed: list[dict]) -> str | None:
    """The scan's justification: the most serious type among its failures."""
    types = {f["type"] for f in failed}
    return next((t for t in ORDER if t in types), None)


def _unsupported(text: str | None) -> bool:
    return bool(text) and any(u in text.lower() for u in _UNSUPPORTED)


def _issue(kind: str, row) -> tuple[str, str] | None:
    if row["error"]:
        if not row["task_id"]:
            return FAILED, f"Failed on the server, while preparing it: {row['error']}"
        if _unsupported(row["error"]):
            return UNSUPPORTED, f"Not supported by the scanner on this PC: {row['error']}"
        return FAILED, f"Failed on the agent: {row['error']}"
    report = {}
    if row["analysis"]:
        try:
            report = json.loads(row["analysis"]) or {}
        except ValueError:
            report = {"error": "unreadable analysis"}
    rep_error = report.get("error")
    if rep_error and (kind == "mod_scan" or str(rep_error).startswith(_ANALYSIS_FAILED)):
        return FAILED, f"Server analysis failed: {rep_error}"
    if kind in _GAME_STEPS and not row["task_id"]:
        if any(f.get("category") == "no_game" for f in report.get("findings") or []):
            return SKIPPED, "Skipped: no Minecraft was running, so the game itself was not inspected."
        return None
    if kind in _GAME_STEPS and row["raw"] is not None:
        return _processes(kind, unpack_raw(row["raw"]) or {})
    return None


def _processes(kind: str, raw: dict) -> tuple[str, str] | None:
    """Memory scan and JVM probe: one entry per game process they were sent to."""
    procs = [p for p in raw.get("processes") or [] if isinstance(p, dict)]
    if kind == "memory_scan":
        bad = [p for p in procs if not p.get("opened")]
        what = "the memory scanner could not open"
    else:
        bad = [p for p in procs if not (p.get("injected") and isinstance(p.get("report"), dict) and p["report"].get("ok"))]
        what = "the JVM probe could not inspect"
    if not bad:
        return None
    errors = [p.get("error") or (p.get("report") or {}).get("error") for p in bad]
    why = next((e for e in errors if e), None)
    detail = f" ({why})" if why else ""
    if all(_unsupported(e) for e in errors):
        return UNSUPPORTED, f"Not supported: {what} {_count(bad)}{detail}."
    if len(bad) == len(procs):
        return FAILED, f"{what[0].upper()}{what[1:]} any game process{detail}."
    return PARTIAL, f"Only partly done: {what} {len(bad)} of {len(procs)} game processes{detail}."


def _count(procs: list) -> str:
    return "the game process" if len(procs) == 1 else f"{len(procs)} game processes"
