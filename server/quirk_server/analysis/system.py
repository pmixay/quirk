from __future__ import annotations

from .. import signatures as sig
from ..report import StageReport
from .common import RECENT, Anchors, ago, fmt_ts
from .context import AnalysisContext

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             64: "SVCB", 65: "HTTPS", 255: "ANY"}


def _dns_cache(rep: StageReport, raw: dict) -> None:
    """Cheat client hosts among the names the DNS Client service has cached
    (Windows keeps an answer for its TTL, at most a day by default)."""
    if "dns_cache" not in raw and "dns_cache_error" not in raw:
        return  # agent from before the DNS cache was collected
    entries = [e for e in raw.get("dns_cache") or [] if isinstance(e, dict) and isinstance(e.get("name"), str) and e["name"]]
    error = raw.get("dns_cache_error")
    rep.stat("DNS cache", f"{len(entries)} names" if not error else "unavailable")
    hits: dict[str, set[str]] = {}
    rows: dict[tuple[str, str], list] = {}
    for e in entries:
        name = e["name"].strip().rstrip(".")
        rtype = int(e.get("rtype") or 0)
        domain = sig.cheat_domain(name)
        if domain:
            hits.setdefault(domain, set()).add(name.lower())
        key = (name.lower(), DNS_TYPES.get(rtype, str(rtype)))
        rows.setdefault(key, [name, key[1], f"{sig.CHEAT_DOMAINS[domain]} server" if domain else ""])
    for domain, names in sorted(hits.items()):
        # the site itself (bare or www.) is also what a browser visit resolves;
        # other subdomains (api., auth., cdn. of a client) are the client talking
        site_only = all(n.rstrip(".") in (domain, "www." + domain) for n in names)
        if site_only:
            rep.add("warning", "Cheat client website in the DNS cache",
                    f"{domain} was resolved on this PC recently (Windows keeps DNS answers for up to a day). "
                    "A browser visit resolves it too.", "dns")
        else:
            rep.add("detect", "Cheat client server in the DNS cache",
                    f"{', '.join(sorted(names))} resolved on this PC recently (Windows keeps DNS answers for up to a day).", "dns")
        rep.evidence_for(sig.CHEAT_DOMAINS[domain], f"DNS cache: {', '.join(sorted(names))}", "warning" if site_only else "detect")
    ordered = sorted(rows.values(), key=lambda r: (r[2] == "", r[0].lower(), r[1]))
    rep.table("DNS cache", ["Name", "Type", "Note"], ordered, cap=4096, open=bool(hits))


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
    if a.boot and a.boot > a.since:
        rep.add("warning", f"PC was restarted {RECENT}",
                f"Boot at {fmt_ts(a.boot)} UTC. A restart wipes memory-only evidence.", "tamper")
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
    if raw.get("dns_cache_error"):
        rows.append(["DNS cache", f"not read: {raw['dns_cache_error']}"])
    rep.table("Details", ["Field", "Value"], rows, open=True)
    _dns_cache(rep, raw)
    rep.table(
        "Volumes",
        ["Drive", "Device", "Serial", "FS", "Type"],
        [[v.get("drive"), v.get("device"), f"{int(v.get('serial') or 0):08X}", v.get("file_system"), v.get("drive_type")]
         for v in raw.get("volumes") or []],
    )
    return rep
