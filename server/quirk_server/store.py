"""Small persistence helpers shared by the agent API, the analysis runner and
the panel: timeline events, integrity flags and verdicts."""

from __future__ import annotations

import json
import re
import time

from .db import Database
from .report import max_severity, normalize_severity, score, verdict_for

VERDICTS = ("clean", "suspicious", "cheater")
VERDICT_LABELS = {
    "cheater": "Cheater",
    "suspicious": "Suspicious",
    "clean": "Clean",
    None: "",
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


def collect_findings(db: Database, pin_id: int) -> list[tuple[str, str, str, str]]:
    """``(scored severity, category, stage, listed severity)`` for every
    finding of a scan, including integrity flags. An inactive detect is listed
    with the detects but scored like a warning."""
    from . import clients

    out: list[tuple[str, str, str, str]] = []
    stored: dict[str, tuple[str, dict]] = {}
    for row in db.query("SELECT kind, analysis FROM results WHERE pin_id = ? AND analysis IS NOT NULL", (pin_id,)):
        try:
            rep = json.loads(row["analysis"])
        except ValueError:
            continue
        stored[row["kind"]] = (row["kind"], rep)
        for f in rep.get("findings") or []:
            sev = f.get("severity")
            scored = "warning" if f.get("inactive") and normalize_severity(sev) == "detect" else sev
            out.append((scored, f"{row['kind']}:{f.get('category') or ''}", row["kind"], sev))
    # one "<Client> client" finding per client the private evidence points to
    built = clients.build(stored)
    for f in built.findings if built else []:
        scored = "warning" if f.inactive and f.severity == "detect" else f.severity
        out.append((scored, f"{clients.KIND}:{f.title}", clients.KIND, f.severity))
    for row in db.query("SELECT code, severity FROM events WHERE pin_id = ? AND level = 'integrity'", (pin_id,)):
        out.append((row["severity"], "integrity:" + (row["code"] or "").split(":")[0], "integrity", row["severity"]))
    return out


def settle_status(db: Database, pin_id: int) -> str | None:
    """A completed scan is ``error`` while a critical check did not fully run,
    else ``finished``; ``pins.error_kind`` holds the justification.

    Called after every analysis, so a server-side failure fixed by re-analysis
    turns the scan back into ``finished`` (and a late analysis failure turns it
    into ``error``). Other statuses are returned unchanged.
    """
    from . import health
    from . import pins as P

    row = db.query_one("SELECT status, error_kind FROM pins WHERE id = ?", (pin_id,))
    status = row["status"] if row else None
    if status in P.COMPLETED:
        failed = health.failures(db, pin_id)
        kind = health.justification(failed)
        want = P.ERROR if failed else P.FINISHED
        if (want, kind) != (status, row["error_kind"]):
            db.execute("UPDATE pins SET status = ?, error_kind = ? WHERE id = ?", (want, kind, pin_id))
            if want == P.ERROR:
                add_event(db, pin_id, "error", f"Scan marked as error ({health.LABELS[kind].lower()}): "
                          + ", ".join(f"{f['title']} ({health.LABELS[f['type']].lower()})" for f in failed))
            elif status != want:
                add_event(db, pin_id, "info", "All critical checks are complete now: scan marked as finished.")
            status = want
    return status


def recompute_verdict(db: Database, pin_id: int) -> str | None:
    """Verdict (clean / suspicious / cheater) from the score."""
    findings = collect_findings(db, pin_id)
    total = score([(s, c) for s, c, _, _ in findings])
    top = max_severity([s for s, _, _, _ in findings])
    status = settle_status(db, pin_id)
    verdict = verdict_for(total)
    if verdict == "clean" and status != "finished":
        verdict = None  # not enough data yet to call it clean
    counts = {"info": 0, "warning": 0, "detect": 0}
    for _, _, _, s in findings:
        n = normalize_severity(s)
        if n:
            counts[n] += 1
    db.execute(
        "UPDATE pins SET verdict = ?, max_severity = ?, score = ?, n_detect = ?, n_warning = ?, n_info = ? WHERE id = ?",
        (verdict, top, total, counts["detect"], counts["warning"], counts["info"], pin_id),
    )
    return verdict


_NICK = re.compile(r"^[A-Za-z0-9_]{2,16}$")


def set_player_name(db: Database, pin_id: int, name: str | None) -> None:
    """Stores the in-game nickname (first valid one wins)."""
    if name and _NICK.match(name):
        db.execute("UPDATE pins SET player_name = COALESCE(player_name, ?) WHERE id = ?", (name, pin_id))


_SECRET_ARGS = re.compile(r"(--(?:accessToken|session|uuid|xuid|clientId)\s+)(\"[^\"]*\"|\S+)", re.IGNORECASE)


def redact_cmdline(cmdline: str | None) -> str | None:
    """Defence in depth: the agent already redacts launcher secrets."""
    if not cmdline:
        return cmdline
    return _SECRET_ARGS.sub(r"\1***", cmdline)
