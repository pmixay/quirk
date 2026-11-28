"""Small persistence helpers shared by the agent API, the analysis runner and
the panel: timeline events, integrity flags and verdicts."""

from __future__ import annotations

import json
import re
import time

from .db import Database
from .report import max_severity, score, verdict_for

VERDICTS = ("clean", "suspicious", "cheater")
VERDICT_LABELS = {
    "cheater": "Cheater",
    "suspicious": "Suspicious",
    "clean": "Clean",
    None: "—",
}


def now() -> int:
    return int(time.time())


def add_event(db: Database, pin_id: int, level: str, message: str, *, code: str = "", severity: str | None = None) -> None:
    db.execute(
        "INSERT INTO events (pin_id, ts, level, code, severity, message) VALUES (?, ?, ?, ?, ?, ?)",
        (pin_id, now(), level, code, severity, message[:2000]),
    )


def integrity(db: Database, pin_id: int, severity: str, code: str, message: str, *, once: bool = True) -> None:
    """Records a tamper/integrity finding; it counts towards the verdict."""
    if once and db.query_one("SELECT 1 FROM events WHERE pin_id = ? AND level = 'integrity' AND code = ?", (pin_id, code)):
        return
    add_event(db, pin_id, "integrity", message, code=code, severity=severity)


def collect_findings(db: Database, pin_id: int) -> list[tuple[str, str, str]]:
    """``(severity, category, stage)`` for every finding of a scan, including
    integrity flags."""
    out: list[tuple[str, str, str]] = []
    for row in db.query("SELECT kind, analysis FROM results WHERE pin_id = ? AND analysis IS NOT NULL", (pin_id,)):
        try:
            rep = json.loads(row["analysis"])
        except ValueError:
            continue
        for f in rep.get("findings") or []:
            out.append((f.get("severity"), f"{row['kind']}:{f.get('category') or ''}", row["kind"]))
    for row in db.query("SELECT code, severity FROM events WHERE pin_id = ? AND level = 'integrity'", (pin_id,)):
        out.append((row["severity"], "integrity:" + (row["code"] or "").split(":")[0], "integrity"))
    return out


def recompute_verdict(db: Database, pin_id: int) -> str | None:
    """Automatic verdict from the score. A moderator override (``mod_verdict``)
    is stored separately and always wins in the panel."""
    findings = collect_findings(db, pin_id)
    total = score([(s, c) for s, c, _ in findings])
    top = max_severity([s for s, _, _ in findings])
    status = db.scalar("SELECT status FROM pins WHERE id = ?", (pin_id,))
    verdict = verdict_for(total)
    if verdict == "clean" and status != "finished":
        verdict = None  # not enough data yet to call it clean
    db.execute("UPDATE pins SET verdict = ?, max_severity = ?, score = ? WHERE id = ?", (verdict, top, total, pin_id))
    return verdict


_SECRET_ARGS = re.compile(r"(--(?:accessToken|session|uuid|xuid|clientId)\s+)(\"[^\"]*\"|\S+)", re.IGNORECASE)


def redact_cmdline(cmdline: str | None) -> str | None:
    """Defence in depth: the agent already redacts launcher secrets."""
    if not cmdline:
        return cmdline
    return _SECRET_ARGS.sub(r"\1***", cmdline)
