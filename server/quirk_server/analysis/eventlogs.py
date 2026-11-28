from __future__ import annotations

from .. import signatures as sig
from ..report import StageReport
from .common import DAY, Anchors, fmt_ts
from .context import AnalysisContext
from .names import match_exec_name

_SCM_SERVICES = {"windows event log": "EventLog", "eventlog": "EventLog", "program compatibility assistant service": "PcaSvc",
                 "pcasvc": "PcaSvc", "diagnostic policy service": "DPS", "dps": "DPS", "sysmain": "SysMain",
                 "superfetch": "SysMain", "background activity moderator driver": "bam", "bam": "bam"}


def _data(e: dict) -> dict[str, str]:
    out = {}
    for i, pair in enumerate(e.get("data") or []):
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            out[str(pair[0] or f"param{i + 1}")] = str(pair[1])
    return out


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("event_logs", "Event logs")
    a = Anchors(ctx)
    events = sorted((e for e in raw.get("events") or [] if isinstance(e, dict)), key=lambda e: e.get("time_unix") or 0, reverse=True)
    for err in raw.get("errors") or []:
        rep.add("info", "Event log query failed", err, "error")
    rep.stat("Events", len(events))

    defender = []
    svc_rows = []
    for e in events:
        eid, ch, ts = e.get("event_id"), e.get("channel") or "", e.get("time_unix") or 0
        d = _data(e)
        values = " ".join(d.values()).lower()
        if (ch == "Security" and eid == 1102) or (ch == "System" and eid == 104):
            which = "Security" if eid == 1102 else (d.get("Channel") or d.get("param1") or "System")
            if ts >= a.t0:
                rep.add("detect", f"{which} event log cleared during the check", f"Event {eid} at {fmt_ts(ts)} UTC", "cleared")
            elif ts >= a.t0 - 14 * DAY:
                rep.add("warning", f"{which} event log was cleared", f"Event {eid} at {fmt_ts(ts)} UTC", "cleared")
            else:
                rep.add("info", f"{which} event log was cleared (older than 14 days)", f"{fmt_ts(ts)} UTC", "cleared")
        elif ch == "System" and eid in (7036, 7040):
            svc = next((v for k, v in _SCM_SERVICES.items() if k in values), None)
            if not svc:
                continue
            svc_rows.append([fmt_ts(ts), eid, svc, "; ".join(f"{k}={v}" for k, v in d.items())[:300]])
            stopped = eid == 7036 and ("stopped" in values or "остановлен" in values)
            disabled = eid == 7040 and "disabled" in values
            if stopped or disabled:
                what = "stopped" if stopped else "set to disabled"
                if ts >= a.t0:
                    sev = "detect" if svc in ("EventLog", "PcaSvc", "DPS", "bam") else "warning"
                    rep.add(sev, f"Service {svc} {what} during the check", f"Event {eid} at {fmt_ts(ts)} UTC", "service")
                elif a.boot and ts >= a.boot and sig.FORENSIC_SERVICES.get(svc, "info") != "info":
                    rep.add("warning", f"Service {svc} {what} after boot", f"Event {eid} at {fmt_ts(ts)} UTC", "service")
        elif ch == "System" and eid == 6006 and a.boot and ts > a.boot + 300:
            rep.add("detect" if ts >= a.t0 else "warning", "Event log service was stopped without a reboot",
                    f"Event 6006 at {fmt_ts(ts)} UTC (boot at {fmt_ts(a.boot)} UTC).", "service")
        elif ch == "System" and eid == 1:
            if ts >= a.t0:
                rep.add("warning", "System time was changed during the check", f"{fmt_ts(ts)} UTC: {values[:200]}", "time")
        elif "Defender" in ch:
            path = d.get("Path") or d.get("path") or ""
            threat = d.get("Threat Name") or d.get("ThreatName") or ""
            defender.append([fmt_ts(ts), eid, threat, path])
            hits = [h for h in match_exec_name(path.split(";")[0].replace("file:_", "")) if h.severity == "detect"]
            if hits:
                rep.add("detect", f"Defender detected a {hits[0].label} file", f"{path} ({threat}) at {fmt_ts(ts)} UTC", "defender")
            elif threat:
                rep.add("info", "Defender detection", f"{threat}: {path} at {fmt_ts(ts)} UTC", "defender")

    for c in raw.get("channels") or []:
        if c.get("enabled") is False:
            rep.add("warning", f"Event log channel {c.get('channel')} is disabled", "", "disabled")
        oldest = c.get("oldest_record_unix")
        if c.get("channel") in ("Security", "System") and oldest and oldest >= a.t0:
            rep.add("detect", f"{c.get('channel')} log starts after the check began",
                    f"Oldest record {fmt_ts(oldest)} UTC — the log was cleared during the check.", "cleared")
    rep.table("Service state changes", ["Time (UTC)", "Event", "Service", "Data"], svc_rows)
    rep.table("Defender detections", ["Time (UTC)", "Event", "Threat", "Path"], defender)
    rep.table("Log channels", ["Channel", "Enabled", "Records", "Oldest record (UTC)"],
              [[c.get("channel"), c.get("enabled"), c.get("record_count"), fmt_ts(c.get("oldest_record_unix"))]
               for c in raw.get("channels") or []])
    rep.table("All collected events", ["Time (UTC)", "Channel", "Event", "Provider", "Data"],
              [[fmt_ts(e.get("time_unix")), e.get("channel"), e.get("event_id"), e.get("provider"),
                "; ".join(f"{k}={v}" for k, v in _data(e).items())[:400]] for e in events], cap=300)
    return rep
