from __future__ import annotations

from .. import signatures as sig
from ..report import StageReport
from .common import Anchors, fmt_ts, in_windows_dir
from .context import AnalysisContext
from .names import basename, match_exec_name

#: Exact file sizes of cheat DLLs published in the 6.0 guide.
GUIDE_DLL_SIZES = {7_204_864: "AutoBuy", 9_332_326: "AutoBuy (old)", 1_613_824: "hitboxes", 1_499_136: "hitboxes",
                   1_488_896: "hitboxes", 14_720: "vec.dll"}


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("dll_scan", "DLL files")
    a = Anchors(ctx)
    rows = []
    flagged = []
    reported = [d for d in raw.get("reported") or [] if isinstance(d, dict)]
    rep.stat("DLLs found", raw.get("total_dlls", 0))
    rep.stat("Allowlisted", raw.get("allowlisted", 0))
    rep.stat("Inspected", len(reported))
    if raw.get("truncated"):
        rep.add("info", "DLL scan hit its file limit", "Some folders were not fully walked.")

    for d in reported:
        path = d.get("path") or ""
        name = basename(path).lower()
        low = path.lower()
        groups: dict[str, list[str]] = {}
        for sid in d.get("sig_ids") or []:
            if 1 <= sid <= len(sig.DLL_SIGNATURES):
                pattern, group, label = sig.DLL_SIGNATURES[sid - 1]
                groups.setdefault(group, []).append(label)
        reasons: list[tuple[str, str]] = []
        if name in sig.CHEAT_DLL_NAMES:
            reasons.append(("detect", "known cheat DLL file name"))
        for h in match_exec_name(name):
            if h.severity == "detect":
                reasons.append(("detect", f"name matches {h.label}"))
        if "client" in groups:
            reasons.append(("detect", f"contains cheat client strings ({', '.join(sorted(set(groups['client'])))})"))
        mc = "mc_jni" in groups and not any(h in low for h in sig.MC_JNI_ALLOW_PATH_HINTS)
        if mc and ("imgui" in groups or "jvm" in groups):
            reasons.append(("detect", "native DLL that attaches to the JVM and references Minecraft classes"))
        elif mc:
            reasons.append(("detect", "native DLL references Minecraft classes (injection cheat)"))
        elif "jvm" in groups and "weak" in groups:
            reasons.append(("warning", "native DLL attaches to the JVM and contains cheat feature names"))
        elif "jvm" in groups:
            reasons.append(("info", "native DLL can attach to a running JVM"))
        elif "weak" in groups:
            reasons.append(("info", f"contains generic cheat words ({', '.join(sorted(set(groups['weak'])))})"))
        size = int(d.get("size") or 0)
        if size in GUIDE_DLL_SIZES and not in_windows_dir(path) and d.get("mz"):
            reasons.append(("warning" if size >= 1_000_000 else "info", f"exact size of a known {GUIDE_DLL_SIZES[size]} DLL"))
        if d.get("modified_unix") and d["modified_unix"] >= a.since:
            reasons.append(("info", "modified shortly before or during the check"))
        for sev, why in reasons:
            rep.add(sev, f"Suspicious DLL: {basename(path)}", f"{why}, {path}", "dll")
        if reasons:
            flagged.append([path, size, fmt_ts(d.get("modified_unix")), "; ".join(r[1] for r in reasons)])
        rows.append([path, size, "yes" if d.get("mz") else "no", fmt_ts(d.get("modified_unix"))])

    rep.table("Flagged DLLs", ["Path", "Size", "Modified (UTC)", "Reasons"], flagged, open=True)
    rep.table("Non-allowlisted DLLs in user locations", ["Path", "Size", "PE header", "Modified (UTC)"], rows, cap=600)
    return rep
