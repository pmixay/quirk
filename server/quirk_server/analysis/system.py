from __future__ import annotations

from ..report import StageReport
from .common import Anchors, ago, fmt_ts
from .context import AnalysisContext


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("system_info", "System")
    a = Anchors(ctx)
    os_name = " ".join(x for x in (raw.get("os_product"), raw.get("os_display_version")) if x)
    rep.stat("OS", f"{os_name} (build {raw.get('os_build', '?')})")
    rep.stat("PC", f"{raw.get('username', '?')}@{raw.get('hostname', '?')}")
    rep.stat("Admin", "yes" if raw.get("elevated") else "no")
    uptime = int(raw.get("uptime_secs") or 0)
    rep.stat("Uptime", f"{uptime // 3600}h {uptime % 3600 // 60}m")
    rep.stat("RAM", f"{int(raw.get('ram_mb') or 0) // 1024} GB")
    rep.stat("CPU", raw.get("cpu") or "?")

    if not raw.get("se_debug"):
        rep.add("info", "SeDebugPrivilege unavailable", "Some protected processes could not be inspected.")
    if a.boot and a.boot > a.t0:
        rep.add("warning", "PC was restarted during the check",
                f"Boot at {fmt_ts(a.boot)} UTC, after the PIN was created ({fmt_ts(a.t0)} UTC). "
                "A restart wipes memory-only evidence.", "tamper")
    elif uptime and uptime < 600:
        rep.add("info", "PC was restarted shortly before the scan", f"Uptime {uptime // 60} min.")
    parent = (raw.get("parent_name") or "").lower()
    if parent and parent not in ("explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe",
                                 "openconsole.exe", "conhost.exe", "svchost.exe", "consent.exe", "anydesk.exe"):
        rep.add("info", "Agent was started by an unusual parent process", f"Parent: {raw.get('parent_name')}")

    rows = [
        ["Interactive user SID", raw.get("interactive_user_sid") or ""],
        ["Machine GUID", raw.get("machine_guid") or ""],
        ["Agent path", raw.get("agent_path") or ""],
        ["Parent process", f"{raw.get('parent_name', '')} ({raw.get('parent_pid', '')})"],
        ["Boot time (UTC)", f"{fmt_ts(a.boot)} ({ago(a.boot)})" if a.boot else ""],
        ["Windows installed (UTC)", fmt_ts(a.install)],
        ["Player clock (UTC)", fmt_ts(raw.get("local_time_unix"))],
        ["Time zone offset", f"{raw.get('tz_offset_minutes', 0)} min"],
        ["System drive / profile", f"{raw.get('system_drive', '')} {raw.get('user_profile', '')}"],
    ]
    rep.table("Details", ["Field", "Value"], rows, open=True)
    rep.table(
        "Volumes",
        ["Drive", "Device", "Serial", "FS", "Type"],
        [[v.get("drive"), v.get("device"), f"{int(v.get('serial') or 0):08X}", v.get("file_system"), v.get("drive_type")]
         for v in raw.get("volumes") or []],
    )
    return rep
