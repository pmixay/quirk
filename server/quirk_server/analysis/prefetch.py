from __future__ import annotations

import re

from ..report import StageReport
from .common import RECENT, DAY, Anchors, Volumes, ago, fmt_ts, in_user_dir
from .context import AnalysisContext
from .libraries import judge_library_image, resolve_image_path, verdict_title, VENDOR_LIBRARY_IMAGES
from .names import basename, extension, extension_class, has_invisible_chars, match_exec_name

_JAVA_PF = re.compile(r"^javaw?\.exe-", re.IGNORECASE)
_KNOWN_JAR_DIRS = ("\\.minecraft\\", "\\versions\\", "\\libraries\\", "\\mods\\", "\\tlauncher", "\\.tlauncher\\",
                   "\\prismlauncher\\", "\\multimc\\", "\\curseforge\\", "\\modrinth", "\\.lunarclient\\",
                   "\\atlauncher\\", "\\polymc\\", "\\gdlauncher", "\\feather", "\\badlion", "\\labymod",
                   "\\sklauncher", "\\.technic\\", "\\hmcl", "\\program files")
_TEMP_NATIVES = ("lwjgl", "jna", "jnidispatch", "glfw", "openal", "jemalloc", "sqlite", "netty", "jinput", "zstd", "lz4",
                 "flatlaf")  # FlatLaf: the Swing look of launchers and IDEs extracts its DLL to Temp
#: Folders of launchers, runtimes and libraries: a file Java loaded there and
#: that is gone now was updated or uninstalled, not hidden.
LAUNCHER_TREES = _KNOWN_JAR_DIRS + ("\\jre\\", "\\runtime\\", "\\jdk", "\\java\\", "\\natives", "\\launcher\\",
                                    "\\patch-update\\")  # JetBrains IDE updates
#: Doomsday's site hands out its loader under a random name (A08OMF.jar,
#: Y0M6VW2Q6K.jar, 1UB37IN.jar): letters and digits only, no words.
#: (A digit inside the name, not only a version at the end: "mod123.jar" is not.)
_RANDOM_JAR = re.compile(r"^(?=[a-z0-9]*\d[a-z])(?=(?:[a-z0-9]*[a-z]){2})[a-z0-9]{5,12}\.jar$", re.IGNORECASE)
_DOWNLOAD_DIRS = ("\\downloads\\", "\\desktop\\", "\\temp\\", "\\documents\\")


#: Prefetch keeps at most 29 characters of the image name (header and file name).
PF_NAME_MAX = 29


def pf_exe_part(file_name: str) -> str:
    """``NURSULTAN.EXE-C453E2C6.pf`` -> ``NURSULTAN.EXE``."""
    return re.sub(r"-[0-9A-Fa-f]{8}\.pf$", "", file_name)


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("prefetch", "Prefetch")
    a = Anchors(ctx)
    vols = Volumes(ctx)
    files = [f for f in raw.get("files") or [] if isinstance(f, dict)]
    rep.stat("Prefetch files", len(files))
    if raw.get("error"):
        rep.error = raw["error"]

    # -- folder-level tampering signals ---------------------------------------
    if raw.get("enable_prefetcher") == 0:
        rep.add("warning", "Prefetch is disabled (EnablePrefetcher = 0)",
                "Windows does not record program launches; often done to hide traces.", "tamper")
    if not raw.get("directory_exists", True):
        rep.add("warning", "Prefetch folder is missing", "", "tamper")
    created = [f.get("created_unix") for f in files if f.get("created_unix")]
    old_install = a.install and a.install < a.t0 - 14 * DAY
    if files and len(files) < 30 and old_install:
        rep.add("warning", "Prefetch folder looks cleared",
                f"Only {len(files)} prefetch files on a Windows installed {ago(a.install, a.t0)}.", "tamper")
    if created and a.boot and min(created) > a.boot and len(files) >= 5 and old_install:
        rep.add("warning", "Every prefetch file was created after the last boot",
                f"Oldest prefetch file created {fmt_ts(min(created))} UTC, boot at {fmt_ts(a.boot)} UTC.", "tamper")
    if created and max(created) and min(created) > a.since and len(files) >= 5:
        rep.add("detect", f"Prefetch folder was recreated {RECENT}",
                f"Oldest prefetch file created {fmt_ts(min(created))} UTC.", "tamper")

    flagged: list[list] = []
    java_refs: list[list] = []
    for f in files:
        fname = f.get("file_name") or ""
        exe_part = pf_exe_part(fname)
        header = (f.get("exe_name") or "").strip()
        last = max(f.get("last_runs_unix") or [0]) or f.get("modified_unix")
        old = a.inactive(last)  # named cheat not run in the 7 days before the PIN: an inactive threat
        stale = a.stale(last)  # generic evidence: inactive only when known to be old
        reasons: list[tuple[str, str, str, bool]] = []
        if header and exe_part:
            h, n = header.upper(), exe_part.upper()
            if not (h == n or (len(h) >= 29 and n.startswith(h)) or (len(n) >= 29 and h.startswith(n))):
                reasons.append(("detect", "Renamed prefetch file", f"header says {header!r} but the file is named {fname}, Windows never renames prefetch files", False))
        exe_name = header or exe_part
        cls = extension_class(exe_name)
        if cls == "library":
            # The .pf names the image; its own references hold the full path.
            image = resolve_image_path(exe_name, f.get("references") or [], vols.normalize)
            if image:
                v = judge_library_image(image, process_image=True)
                if v.severity:
                    title, _ = verdict_title(v, image)
                    reasons.append((v.severity, title, f"{image}, {fname}", False))
            elif exe_name.lower() in VENDOR_LIBRARY_IMAGES:
                reasons.append(("warning", f"Known vendor program with a {extension(exe_name)} name ran, location unknown",
                                f"{exe_name}, {fname}", False))
            else:  # location unknown: judged as before, like a user-folder image
                v = judge_library_image(exe_name, process_image=True)
                title, _ = verdict_title(v, exe_name)
                reasons.append((v.severity, title, f"{exe_name}, {fname}", False))
        elif cls == "data":
            reasons.append(("detect", f"Program disguised as a {extension(exe_name)} file was run", f"{exe_name}, {fname}", False))
        elif cls == "unusual" and len(exe_name) < PF_NAME_MAX:
            # a 29-character name was cut by Windows: "AM_DELTA_PATCH_1.463.461.0.EX"
            # is Defender's AM_DELTA_PATCH_....EXE, its extension is unknown
            reasons.append(("warning", f"Program with an unusual extension was run ({extension(exe_name)})", f"{exe_name}, {fname}", False))
        if has_invisible_chars(fname):
            reasons.append(("detect", "Invisible characters in a program name", fname, False))
        for hit in match_exec_name(exe_name):
            if hit.severity == "detect":
                during = last and last >= a.since
                when = f"last run {fmt_ts(last)} UTC" if last else "run time unknown"
                title = f"{hit.label} was run" + (f" {RECENT}" if during else "")
                reasons.append(("detect", title, f"{exe_name}, {when}, {fname}", True))
            else:
                reasons.append(("info", f"Program with a generic cheat name ({hit.token})", f"{exe_name}, {fname}", False))

        if _JAVA_PF.match(fname):
            random_jars = sorted({basename(vols.normalize(r)) for r in f.get("references") or []
                                  if _RANDOM_JAR.match(basename(vols.normalize(r)))
                                  and any(d in vols.normalize(r).lower() for d in _DOWNLOAD_DIRS)})
            if random_jars:
                many = len(random_jars) >= 2
                rep.add("detect" if many else "warning",
                        "Random-named jars run with Java from a download folder" if many else "Random-named jar run with Java from a download folder",
                        f"{', '.join(random_jars[:8])} (via {fname}, last run {fmt_ts(last)} UTC). Doomsday's loader is downloaded "
                        "under a random name like these, run with Java, then deleted.", "java", many and old)
            for ref in f.get("references") or []:
                path = vols.normalize(ref)
                low = path.lower()
                if not low.endswith((".jar", ".dll")):
                    continue
                note = ""
                sev = None
                hits = [h for h in match_exec_name(path) if h.severity == "detect"]
                if hits:
                    sev, note = "detect", f"{hits[0].label} file loaded by Java"
                elif low.endswith(".dll") and in_user_dir(path) and not any(t in low for t in _TEMP_NATIVES):
                    sev, note = "warning", "DLL from a user folder loaded by Java"
                elif low.endswith(".jar") and not any(d in low for d in _KNOWN_JAR_DIRS):
                    note = "jar outside launcher/mod folders"
                if sev:
                    rep.add(sev, f"Java loaded {basename(path)}", f"{note}: {path} (via {fname}, last run {fmt_ts(last)} UTC)",
                            "java", old and sev == "detect")
                if note:
                    java_refs.append([fname, path, note])

        for sev, title, why, named in reasons:
            if sev != "info" or title.startswith("Library-named"):
                # A renamed .pf is tampering with the evidence, never inactive.
                inactive = sev == "detect" and title != "Renamed prefetch file" and (old if named else stale)
                rep.add(sev, title, why, "execution", inactive)
        if reasons:
            flagged.append([fname, header, fmt_ts(last), f.get("run_count"), "; ".join(r[1] for r in reasons)])

    rep.table("Flagged prefetch entries", ["File", "Header name", "Last run (UTC)", "Runs", "Reasons"], flagged, open=True)
    rep.table("Java references of interest", ["Prefetch file", "Referenced file", "Note"], java_refs)
    recent = sorted(files, key=lambda f: max(f.get("last_runs_unix") or [0]), reverse=True)
    rep.table(
        "All prefetch entries (most recent first)",
        ["File", "Header name", "Last run (UTC)", "Ago", "Runs", "Created (UTC)"],
        [[f.get("file_name"), f.get("exe_name"), fmt_ts(max(f.get("last_runs_unix") or [0])),
          ago(max(f.get("last_runs_unix") or [0]) or None, a.t0), f.get("run_count"), fmt_ts(f.get("created_unix"))]
         for f in recent],
        cap=400,
    )
    return rep


def java_references(raw: dict | None, vols: Volumes) -> list[str]:
    out = []
    for f in (raw or {}).get("files") or []:
        if _JAVA_PF.match(f.get("file_name") or ""):
            for ref in f.get("references") or []:
                path = vols.normalize(ref)
                if path.lower().endswith((".jar", ".dll")) and re.match(r"^[a-zA-Z]:\\", path):
                    out.append(path)
    return out
