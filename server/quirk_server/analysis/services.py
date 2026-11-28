from __future__ import annotations

from .. import signatures as sig
from ..report import StageReport
from .common import RECENT, Anchors, fmt_ts
from .context import AnalysisContext

#: A service host started this long after boot was restarted manually.
RESTART_GRACE_SECS = 15 * 60


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("services", "Services")
    a = Anchors(ctx)
    if raw.get("error"):
        rep.add("info", "Service manager not fully readable", raw["error"], "error")
    rows = []
    for s in raw.get("services") or []:
        name = s.get("name") or ""
        level = sig.FORENSIC_SERVICES.get(name, "info")
        state, start = s.get("state") or "?", s.get("start_type") or "?"
        started = s.get("process_start_unix")
        rows.append([name, "yes" if s.get("exists") else "no", state, start, s.get("pid") or "", fmt_ts(started)])
        if not s.get("exists"):
            if name in ("EventLog", "bam", "PcaSvc", "DPS"):
                rep.add("warning", f"Service {name} is missing", "The service was removed from the system.", "tamper")
            continue
        if start == "disabled":
            rep.add("warning" if level != "info" else "info", f"Service {name} is disabled",
                    f"Start type disabled, state {state}. Disabling it stops Windows from recording traces.", "disabled")
        elif state != "running" and name in ("EventLog", "PcaSvc", "DPS", "bam", "SysMain"):
            sev = "warning" if level != "info" else "info"
            rep.add(sev, f"Service {name} is not running", f"State {state}, start type {start}.", "stopped")
        if started and a.boot and state == "running" and name in sig.FORENSIC_SERVICES:
            if started >= a.since and not (a.boot and started - a.boot <= RESTART_GRACE_SECS):
                rep.add("detect" if name in ("EventLog", "PcaSvc", "DPS", "bam") else "warning",
                        f"Service {name} was restarted {RECENT}",
                        f"Its process started {fmt_ts(started)} UTC, restarting it drops in-memory traces. {a.window_note()}",
                        "restart")
            elif started - a.boot > RESTART_GRACE_SECS and name in ("EventLog", "PcaSvc", "DPS"):
                rep.add("warning", f"Service {name} was restarted after boot",
                        f"Process started {fmt_ts(started)} UTC, boot at {fmt_ts(a.boot)} UTC.", "restart")
    rep.table("Services", ["Name", "Exists", "State", "Start type", "PID", "Process started (UTC)"], rows, open=True)
    return rep
