from __future__ import annotations

import re

from .. import signatures as sig
from ..report import StageReport
from .common import RECENT, Anchors, fmt_ts
from .context import AnalysisContext
from .names import match_exec_name
from .registry import DEV_TOOL_DIRS, risky_exclusion

#: An exclusion in a 5007 "Old Value" / "New Value":
#: ``HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0``
#: (also under ``Policies``).
_EXCLUSION = re.compile(r"\\Exclusions\\(Paths|Extensions|Processes|IpAddresses|TemporaryPaths)\\(.+?)(?:\s*=\s*0x[0-9a-f]+)?\s*$",
                        re.IGNORECASE)
DAY = 86_400


def _exclusion(value: str | None) -> tuple[str, str] | None:
    m = _EXCLUSION.search(value or "")
    return (m.group(1).lower(), m.group(2).strip()) if m else None

_SCM_SERVICES = {"windows event log": "EventLog", "eventlog": "EventLog", "program compatibility assistant service": "PcaSvc",
                 "pcasvc": "PcaSvc", "diagnostic policy service": "DPS", "dps": "DPS", "sysmain": "SysMain",
                 "superfetch": "SysMain", "background activity moderator driver": "bam", "bam": "bam"}


def _data(e: dict) -> dict[str, str]:
    out = {}
    for i, pair in enumerate(e.get("data") or []):
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            out[str(pair[0] or f"param{i + 1}")] = str(pair[1])
    return out


def _manual_time_change(d: dict[str, str]) -> bool:
    """Kernel-General 1: reason 2 is the clock read back from the hardware
    after sleep or boot, reason 3 a time-zone change, reason 1 by the Windows
    Time service (svchost) with a small step is synchronisation. Anything else
    (Settings, a tool, a big jump) is someone changing the time."""
    reason = d.get("Reason")
    if reason is None:
        return True  # older event layout: keep the old behaviour
    if reason != "1":
        return False
    try:
        step = abs(int(d.get("TimeDeltaInMs") or 0)) / 1000
    except ValueError:
        step = 0
    proc = (d.get("ProcessName") or "").rsplit("\\", 1)[-1].lower()
    return proc != "svchost.exe" or step >= 600


def _exclusion_change(rep: StageReport, a: Anchors, d: dict[str, str], ts: int, rows: list[list]) -> None:
    """Defender 5007 (configuration changed) that adds or removes an
    exclusion. The registry check shows the exclusions as they are now; this
    shows when they were made, and exclusions removed again before the check."""
    new, old = _exclusion(d.get("New Value")), _exclusion(d.get("Old Value"))
    if bool(new) == bool(old):
        return  # another setting, or an exclusion value rewritten
    kind, item = new or old  # type: ignore[misc]
    rows.append([fmt_ts(ts), "added" if new else "removed", kind, item])
    low = item.lower()
    risky = risky_exclusion(kind, low)
    hits = [h for h in match_exec_name(item) if h.severity == "detect"]
    if new:
        if hits:
            rep.add("detect", f"Defender exclusion added for a {hits[0].label} file", f"{kind}: {item} at {fmt_ts(ts)} UTC",
                    "defender", a.inactive(ts))
        elif ts >= a.t0 - DAY:
            if any(x in low for x in DEV_TOOL_DIRS) and not risky:
                rep.add("info", "Defender exclusion added for a developer tool", f"{kind}: {item} at {fmt_ts(ts)} UTC", "defender")
            else:
                what = "a game or download folder" if risky else "a file or folder"
                rep.add("warning", f"Defender exclusion added for {what} within 24 hours of the check",
                        f"{kind}: {item} at {fmt_ts(ts)} UTC. Cheats ask for exclusions so Defender leaves them alone.", "defender")
    elif ts >= a.since and (risky or hits):
        rep.add("warning", f"Defender exclusion removed {RECENT}",
                f"{kind}: {item} at {fmt_ts(ts)} UTC: removed before the check, so the registry no longer shows it.", "defender")


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("event_logs", "Event logs")
    a = Anchors(ctx)
    events = sorted((e for e in raw.get("events") or [] if isinstance(e, dict)), key=lambda e: e.get("time_unix") or 0, reverse=True)
    for err in raw.get("errors") or []:
        rep.add("info", "Event log query failed", err, "error")
    rep.stat("Events", len(events))

    defender = []
    exclusion_rows = []
    svc_rows = []
    for e in events:
        eid, ch, ts = e.get("event_id"), e.get("channel") or "", e.get("time_unix") or 0
        d = _data(e)
        values = " ".join(d.values()).lower()
        if (ch == "Security" and eid == 1102) or (ch == "System" and eid == 104):
            which = "Security" if eid == 1102 else (d.get("Channel") or d.get("param1") or "System")
            if ts >= a.since:
                rep.add("detect", f"{which} event log cleared {RECENT}", f"Event {eid} at {fmt_ts(ts)} UTC.", "cleared")
            else:
                # history before the recency window is context only
                rep.add("info", f"{which} event log was cleared earlier", f"Event {eid} at {fmt_ts(ts)} UTC", "cleared")
        elif ch == "System" and eid in (7036, 7040):
            svc = next((v for k, v in _SCM_SERVICES.items() if k in values), None)
            if not svc:
                continue
            svc_rows.append([fmt_ts(ts), eid, svc, "; ".join(f"{k}={v}" for k, v in d.items())[:300]])
            stopped = eid == 7036 and ("stopped" in values or "остановлен" in values)
            disabled = eid == 7040 and "disabled" in values
            if stopped or disabled:
                what = "stopped" if stopped else "set to disabled"
                if ts >= a.since:
                    sev = "detect" if svc in ("EventLog", "PcaSvc", "DPS", "bam") else "warning"
                    rep.add(sev, f"Service {svc} {what} {RECENT}", f"Event {eid} at {fmt_ts(ts)} UTC.", "service")
                elif a.boot and ts >= a.boot and sig.FORENSIC_SERVICES.get(svc, "info") != "info":
                    rep.add("warning", f"Service {svc} {what} after boot", f"Event {eid} at {fmt_ts(ts)} UTC", "service")
        elif ch == "System" and eid == 6006 and a.boot and ts > a.boot + 300:
            rep.add("detect" if ts >= a.since else "warning", "Event log service was stopped without a reboot",
                    f"Event 6006 at {fmt_ts(ts)} UTC (boot at {fmt_ts(a.boot)} UTC).", "service")
        elif ch == "System" and eid == 1:
            if ts >= a.since and _manual_time_change(d):
                proc = (d.get("ProcessName") or "").rsplit("\\", 1)[-1] or "unknown process"
                rep.add("warning", f"System time was changed {RECENT}",
                        f"{fmt_ts(ts)} UTC: from {d.get('OldTime') or '?'} to {d.get('NewTime') or '?'} by {proc}" if "Reason" in d
                        else f"{fmt_ts(ts)} UTC: {values[:200]}", "time")
        elif "Defender" in ch and eid == 5007:
            _exclusion_change(rep, a, d, ts, exclusion_rows)
        elif "Defender" in ch:
            path = d.get("Path") or d.get("path") or ""
            threat = d.get("Threat Name") or d.get("ThreatName") or ""
            defender.append([fmt_ts(ts), eid, threat, path])
            hits = [h for h in match_exec_name(path.split(";")[0].replace("file:_", "")) if h.severity == "detect"]
            if hits:
                rep.add("detect", f"Defender detected a {hits[0].label} file", f"{path} ({threat}) at {fmt_ts(ts)} UTC", "defender",
                        a.inactive(ts))
            elif threat:
                rep.add("info", "Defender detection", f"{threat}: {path} at {fmt_ts(ts)} UTC", "defender")

    for c in raw.get("channels") or []:
        if c.get("enabled") is False:
            rep.add("warning", f"Event log channel {c.get('channel')} is disabled", "", "disabled")
        oldest = c.get("oldest_record_unix")
        if c.get("channel") in ("Security", "System") and oldest and oldest >= a.since:
            rep.add("detect", f"{c.get('channel')} log starts {RECENT}",
                    f"Oldest record {fmt_ts(oldest)} UTC, so the log was cleared then.", "cleared")
    rep.table("Service state changes", ["Time (UTC)", "Event", "Service", "Data"], svc_rows)
    rep.table("Defender detections", ["Time (UTC)", "Event", "Threat", "Path"], defender)
    rep.table("Defender exclusion changes", ["Time (UTC)", "Change", "Kind", "Item"], exclusion_rows, open=bool(exclusion_rows))
    rep.table("Log channels", ["Channel", "Enabled", "Records", "Oldest record (UTC)"],
              [[c.get("channel"), c.get("enabled"), c.get("record_count"), fmt_ts(c.get("oldest_record_unix"))]
               for c in raw.get("channels") or []])
    rep.table("All collected events", ["Time (UTC)", "Channel", "Event", "Provider", "Data"],
              [[fmt_ts(e.get("time_unix")), e.get("channel"), e.get("event_id"), e.get("provider"),
                "; ".join(f"{k}={v}" for k, v in _data(e).items())[:400]] for e in events], cap=300)
    return rep
