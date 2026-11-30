"""Registry execution / file-dialog traces: MuiCache, Compatibility Assistant,
OpenSavePidlMRU, RecentDocs, RunMRU, WinRAR history, Defender exclusions."""

from __future__ import annotations

import base64
import re
import struct

from ..report import StageReport
from .bam import judge_executed
from .common import RECENT, Anchors, filetime_to_unix, fmt_ts, in_user_dir
from .context import AnalysisContext
from .libraries import is_resource_reference
from .names import basename, match_exec_name

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ = 1, 2, 3, 4, 7
_FILE_RE = re.compile(r"[\w\-. ()\[\]{}@$#&+,;=!~']{1,200}\.(?:dll|jar|exe|rar|zip|7z|bat)", re.IGNORECASE)


def _bytes(v: dict) -> bytes:
    try:
        return base64.b64decode(v.get("data") or "")
    except ValueError:
        return b""


def value_text(v: dict) -> str:
    data = _bytes(v)
    kind = v.get("kind")
    if kind in (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ):
        return data.decode("utf-16-le", "ignore").replace("\x00", " ").strip()
    if kind == REG_DWORD and len(data) >= 4:
        return str(struct.unpack("<I", data[:4])[0])
    return data.hex()[:64]


def file_names_in_binary(data: bytes) -> list[str]:
    """Pulls file names out of shell item / PIDL blobs (UTF-16 and ANSI)."""
    found: list[str] = []
    for text in (data.decode("utf-16-le", "ignore"), data[1:].decode("utf-16-le", "ignore"), data.decode("latin-1")):
        for m in _FILE_RE.finditer(text):
            name = m.group(0).strip()
            if name.lower() not in {f.lower() for f in found}:
                found.append(name)
    return found


_GAME_DIRS = (".minecraft", ".lunarclient", ".tlauncher", "\\badlion", ".feather", "\\labymod", "modrinthapp", "\\curseforge\\minecraft",
              "\\prismlauncher", "\\multimc", "\\versions\\", "\\mods")
_DROP_DIRS = ("\\downloads", "\\desktop", "\\temp", "\\tmp")
#: Whole roots: a drive, the user profile, AppData or one of its parts.
_BROAD_ROOT = re.compile(r"^(?:[a-z]:|[a-z]:\\users(?:\\[^\\]+(?:\\appdata(?:\\(?:roaming|local|locallow))?)?)?)\\?$")


#: Folders developer tools ask to exclude for build speed (JetBrains and Android
#: Studio offer it on first start). Exact tool folders only.
_DEV_TOOL_DIRS = ("\\appdata\\local\\jetbrains\\", "\\appdata\\roaming\\jetbrains\\", "\\appdata\\local\\android\\sdk",
                  "\\appdata\\local\\google\\androidstudio", "\\.gradle", "\\.m2\\", "\\.m2", "\\.android")


def _risky_exclusion(kind: str, low: str) -> bool:
    """An exclusion that hides cheats: the game or Java, a download or temp
    folder, a whole drive or profile root, the jar/dll/exe extensions, or any
    other folder in AppData (where loaders unpack). Developer tools' own
    folders are not."""
    if kind == "processes":
        return any(x in low for x in ("javaw", "java.exe"))
    if kind == "extensions":
        return low.strip(" .*") in ("jar", "dll", "exe")
    if any(x in low for x in _GAME_DIRS + _DROP_DIRS) or _BROAD_ROOT.match(low.rstrip("\\")):
        return True
    return "\\appdata" in low and not any(d in low for d in _DEV_TOOL_DIRS)


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("registry_read", "Registry traces")
    a = Anchors(ctx)
    for err in raw.get("errors") or []:
        rep.add("info", "Registry read error", err, "error")
    executed: list[list] = []
    dialog_rows: list[list] = []
    other_rows: list[list] = []
    seen_exec: set[tuple[str, str]] = set()  # one entry per program, however many values/hives record it

    for key in raw.get("keys") or []:
        path = key.get("path") or ""
        low = path.lower()
        written = filetime_to_unix(key.get("last_write_filetime"))
        values = key.get("values") or []
        if key.get("error"):
            if "exclusions" in low and key["error"] == "access_denied":
                rep.add("info", "Defender exclusions are not readable", path, "defender")
            continue

        if "muicache" in low or "compatibility assistant\\store" in low:
            source = "MuiCache" if "muicache" in low else "Compatibility Assistant"
            for v in values:
                name = v.get("name") or ""
                exe = re.sub(r"\.(FriendlyAppName|ApplicationCompany)$", "", name, flags=re.IGNORECASE)
                if is_resource_reference(name) or not re.match(r"^[a-zA-Z]:\\", exe):
                    continue  # "@shell32.dll,-21787" is a label read from a DLL, not a run
                if (source, exe.lower()) in seen_exec:
                    continue  # .FriendlyAppName and .ApplicationCompany describe the same run
                seen_exec.add((source, exe.lower()))
                for sev, title, cat, old in judge_executed(exe, None, a.since, a.active_from):
                    rep.add(sev, f"{title} ({source})", f"{exe}, {source} keeps no run time" if old else exe, cat, old)
                if in_user_dir(exe) or match_exec_name(exe):
                    executed.append([source, exe])

        elif "opensavepidlmru" in low or "recentdocs" in low:
            ext = low.rsplit("\\", 1)[-1]
            source = "File dialog" if "opensavepidlmru" in low else "Recent documents"
            names: list[str] = []
            for v in values:
                if v.get("name") == "MRUListEx":
                    continue
                names += file_names_in_binary(_bytes(v))
            for n in dict.fromkeys(names):
                dialog_rows.append([source, ext, n, fmt_ts(written)])
                for h in match_exec_name(n):
                    if h.severity == "detect":
                        rep.add("detect", f"{h.label} file was opened ({source})", f"{n}, key last written {fmt_ts(written)} UTC",
                                "cheat_name", a.inactive(written))
            if ext in ("dll", ".dll") and names and written:
                if written >= a.since:
                    rep.add("detect", f"A DLL was picked in a file dialog {RECENT}",
                            f"Last selected {fmt_ts(written)} UTC: {names[0]}, injectors select DLLs this way.", "dll_dialog")
                else:
                    rep.add("info", "A DLL was picked in a file dialog",
                            f"Last at {fmt_ts(written)} UTC ({names[0]}).", "dll_dialog")

        elif low.endswith("\\runmru") or "winrar\\archistory" in low:
            source = "Run dialog" if low.endswith("runmru") else "WinRAR history"
            for v in values:
                if v.get("name") == "MRUList":
                    continue
                text = value_text(v).rstrip("\\1").strip()
                other_rows.append([source, text])
                for h in match_exec_name(basename(text.split(" ")[0]) if source == "Run dialog" else text):
                    if h.severity == "detect":
                        rep.add("detect", f"{h.label} in {source}", f"{text}, key last written {fmt_ts(written)} UTC" if written else text,
                                "cheat_name", a.inactive(written))

        elif "windows defender\\exclusions" in low:
            kind = low.rsplit("\\", 1)[-1]
            for v in values:
                item = v.get("name") or ""
                other_rows.append([f"Defender exclusion ({kind})", item])
                il = item.lower()
                hits = [h for h in match_exec_name(item) if h.severity == "detect"]
                if hits:
                    rep.add("detect", f"Defender exclusion for a {hits[0].label} file", item, "defender")
                elif _risky_exclusion(kind, il):
                    rep.add("warning", "Defender exclusion covers a game or download folder", f"{kind}: {item}", "defender")
                elif kind in ("paths", "processes", "extensions"):
                    rep.add("info", "Defender exclusion present", f"{kind}: {item}", "defender")

        elif "prefetchparameters" in low:
            for v in values:
                if (v.get("name") or "").lower() == "enableprefetcher" and value_text(v) == "0":
                    rep.add("warning", "Prefetch is disabled in the registry", "EnablePrefetcher = 0", "tamper")

    rep.table("Executed programs (MuiCache / Compatibility Assistant)", ["Source", "Path"], executed, open=bool(executed))
    rep.table("Files picked in dialogs / recent documents", ["Source", "Type", "Name", "Key written (UTC)"], dialog_rows)
    rep.table("Other entries", ["Source", "Value"], other_rows)
    return rep


def executed_paths(raw: dict | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for key in (raw or {}).get("keys") or []:
        low = (key.get("path") or "").lower()
        if "muicache" in low or "compatibility assistant\\store" in low:
            for v in key.get("values") or []:
                exe = re.sub(r"\.(FriendlyAppName|ApplicationCompany)$", "", v.get("name") or "", flags=re.IGNORECASE)
                if re.match(r"^[a-zA-Z]:\\", exe) and exe.lower() not in seen:
                    seen.add(exe.lower())
                    out.append(exe)
    return out
