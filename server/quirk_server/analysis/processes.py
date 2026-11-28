from __future__ import annotations

import re

from .. import signatures as sig
from ..plan import _arg_value, java_processes, looks_like_minecraft
from ..report import StageReport
from .common import fmt_ts, in_user_dir, in_windows_dir
from .context import AnalysisContext
from .names import basename, extension, extension_class, has_invisible_chars, match_exec_name

#: Client names that never appear in vanilla/loader version ids.
CLIENT_VERSION_TOKENS = {
    "impact", "wurst", "meteor", "aristois", "liquidbounce", "future", "sigma", "rise", "inertia", "novoline",
    "nursultan", "celestial", "akrien", "wexside", "expensive", "neverhook", "deadcode", "doomsday", "rusherhack",
    "thunderhack", "konas", "salhack", "kami", "jigsaw", "huzuni", "wolfram", "bleachhack", "vape", "astolfo",
}
_PSEUDO = {"system", "registry", "secure system", "memory compression", "idle", "memcompression", "[system process]"}
_LAUNCHER_JARS = ("tlauncher", "legacylauncher", "sklauncher", "multimc", "prism", "atlauncher", "technic",
                  "minecraft-launcher", "launcher.jar", "hmcl", "polymc", "fjord", "gdlauncher", "bootstrap")


def _version_tokens(text: str) -> set[str]:
    return set(re.split(r"[^a-z0-9]+", text.lower())) & CLIENT_VERSION_TOKENS


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("processes", "Processes")
    procs = [p for p in raw.get("processes") or [] if isinstance(p, dict)]
    javas = java_processes(raw)
    java_pids = {str(p["pid"]) for p in javas}
    rep.stat("Processes", len(procs))
    rep.stat("Java processes", len(javas))
    rep.stat("Minecraft instances", sum(1 for p in javas if looks_like_minecraft(p.get("cmdline"))))
    if raw.get("truncated"):
        rep.add("info", "Process list truncated")

    suspicious: list[list] = []

    # -- Java / Minecraft ----------------------------------------------------
    for p in javas:
        cmd = p.get("cmdline") or ""
        low = cmd.lower()
        version = _arg_value(cmd, "--version") or ""
        toks = _version_tokens(version) | _version_tokens(_arg_value(cmd, "--gameDir") or "")
        if toks:
            rep.add("detect", "Cheat client name in the Minecraft launch arguments",
                    f"PID {p['pid']}: version {version!r} contains {', '.join(sorted(toks))}.", "java")
        for term in sig.JAVA_AGENT_TERMS:
            for m in re.finditer(re.escape(term) + r"[:=]?(\"[^\"]+\"|\S+)", cmd, re.IGNORECASE):
                value = m.group(1).strip('"')
                if term == "-xbootclasspath":
                    sev = "warning"
                elif any(a in value.lower() for a in sig.JAVA_AGENT_ALLOW):
                    continue
                else:
                    sev = "warning"
                hit = match_exec_name(value.split("=")[0])
                if any(h.severity == "detect" for h in hit):
                    sev = "detect"
                rep.add(sev, f"Java agent / boot class path in PID {p['pid']}", f"{term}{value}", "java")
        if "-jar" in low.split() or " -jar " in low:
            jar = (_arg_value(cmd, "-jar") or "").strip('"')
            if jar and not any(l in jar.lower() for l in _LAUNCHER_JARS) and not looks_like_minecraft(cmd):
                hit = match_exec_name(jar)
                sev = "detect" if any(h.severity == "detect" for h in hit) else "info"
                rep.add(sev, "Java process runs a standalone jar", f"PID {p['pid']}: {jar}", "java")

    # -- every process ---------------------------------------------------------
    for p in procs:
        name = p.get("name") or ""
        path = p.get("path") or ""
        lname = name.lower()
        if lname in _PSEUDO:
            continue
        shown = path or name
        reasons: list[tuple[str, str]] = []
        ext_cls = extension_class(path or name)
        if ext_cls == "data":
            reasons.append(("detect", f"program disguised as a {extension(path or name)} file"))
        elif ext_cls == "unusual" and path:
            reasons.append(("warning", f"program with an unusual extension ({extension(path)})"))
        if lname in sig.SYSTEM_BINARY_NAMES and path and not in_windows_dir(path):
            reasons.append(("detect", "Windows system binary name running outside the Windows folder"))
        if has_invisible_chars(shown):
            reasons.append(("detect", "invisible/bidirectional characters in the file name"))
        for h in match_exec_name(shown):
            reasons.append((h.severity, f"name matches {h.label}"))
        if any(t in lname for t in sig.TAMPER_TOOLS_WARNING):
            reasons.append(("warning", "debugger / memory editor running during the check"))
        elif lname in sig.TAMPER_TOOLS_INFO:
            reasons.append(("info", "process inspection tool running"))
        cmd = p.get("cmdline") or ""
        if java_pids and cmd and lname not in sig.JAVA_IMAGE_NAMES and not any(t in lname for t in sig.SCREENSHARE_TOOLS):
            args = set(re.split(r"[\s\"',=]+", cmd)[1:])
            hit_pids = sorted(java_pids & args)
            if hit_pids:
                reasons.append(("detect", f"command line targets the Java process PID {', '.join(hit_pids)}"))
        for sev, why in reasons:
            rep.add(sev, f"{name} (PID {p.get('pid')}): {why}", shown, "process")
        if reasons or (path and in_user_dir(path)):
            suspicious.append([p.get("pid"), name, path, fmt_ts(p.get("start_time_unix")), "; ".join(r[1] for r in reasons)])

    rep.table(
        "Java processes",
        ["PID", "Name", "Started (UTC)", "Minecraft", "Command line"],
        [[p["pid"], p.get("name"), fmt_ts(p.get("start_time_unix")), "yes" if looks_like_minecraft(p.get("cmdline")) else "",
          (p.get("cmdline") or "")[:1500]] for p in javas],
        open=True,
    )
    rep.table("Notable processes (flagged or running from user folders)", ["PID", "Name", "Path", "Started (UTC)", "Reasons"], suspicious)
    rep.table(
        "All processes",
        ["PID", "PPID", "Name", "Path", "Started (UTC)"],
        [[p.get("pid"), p.get("ppid"), p.get("name"), p.get("path") or "", fmt_ts(p.get("start_time_unix"))]
         for p in sorted(procs, key=lambda x: x.get("start_time_unix") or 0, reverse=True)],
        cap=600,
    )
    return rep


def process_names(raw: dict | None) -> set[str]:
    return {basename(p.get("name") or "").lower() for p in (raw or {}).get("processes", [])}
