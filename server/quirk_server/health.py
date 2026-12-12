"""Scan completeness: which critical parts of a scan failed.

A scan that went through its whole plan ends as ``finished`` only when every
check really ran. It ends as ``error`` when one of them broke:

- the agent's collector failed (``task_failed``: an exception or a panic in
  the collector, not a Windows setting);
- the server could not prepare the task;
- the server could not analyse the result (an exception in the analyzer, or a
  mod scan the checker could not work with);
- the memory scanner could not open any of the game processes it was sent to.

Things the player's Windows setup decides (a disabled USN journal or event log
channel, no prefetch folder, an unreachable DNS cache) are reported by the
collectors inside a successful result: they stay findings and notes of their
stage and never make the scan an error. Uploads of unknown mods are best
effort and not counted either.
"""

from __future__ import annotations

import json

from .db import Database
from .plan import PLAN_KINDS
from .analysis.context import unpack_raw

#: Stages whose failure leaves the scan incomplete.
CRITICAL = tuple(k for k in PLAN_KINDS if k != "upload_files")

_ANALYSIS_FAILED = ("analysis failed", "no analyzer")


def failures(db: Database, pin_id: int) -> list[dict]:
    """Critical stages that failed, as ``{"kind", "title", "reason"}``, in plan order."""
    from .analysis import STAGE_TITLES

    rows = {r["kind"]: r for r in db.query(
        "SELECT kind, task_id, raw, error, analysis FROM results WHERE pin_id = ?", (pin_id,))}
    out = []
    for kind in CRITICAL:
        row = rows.get(kind)
        if row is None:
            continue
        reason = _reason(kind, row)
        if reason:
            out.append({"kind": kind, "title": STAGE_TITLES.get(kind, kind), "reason": reason})
    return out


def _reason(kind: str, row) -> str | None:
    if row["error"]:
        where = "the agent" if row["task_id"] else "the server, while preparing it"
        return f"Failed on {where}: {row['error']}"[:500]
    rep_error = None
    if row["analysis"]:
        try:
            rep_error = (json.loads(row["analysis"]) or {}).get("error")
        except ValueError:
            rep_error = "unreadable analysis"
    if rep_error and (kind == "mod_scan" or str(rep_error).startswith(_ANALYSIS_FAILED)):
        return f"Server analysis failed: {rep_error}"[:500]
    if kind == "memory_scan" and row["raw"] is not None:
        procs = [p for p in ((unpack_raw(row["raw"]) or {}).get("processes") or []) if isinstance(p, dict)]
        if procs and not any(p.get("opened") for p in procs):
            why = next((p.get("error") for p in procs if p.get("error")), None)
            return "The memory scanner could not open any game process" + (f" ({why})" if why else "") + "."
    return None
