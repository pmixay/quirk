"""Game and system files read verbatim by the agent: hosts file, Windows 11
PCA launch logs, Minecraft logs / crash reports, launcher profiles and version
JSONs."""

from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlparse

from .. import signatures as sig
from ..report import StageReport
from .bam import judge_executed
from .common import Anchors, fmt_ts
from .context import AnalysisContext
from .processes import CLIENT_VERSION_TOKENS

#: Package/class markers that only appear when a cheat client is loaded.
CHEAT_CODE_MARKERS = tuple(s.pattern for s in sig.MEMORY_SIGNATURES if s.exact and ("/" in s.pattern or "." in s.pattern))
_LOCAL_CONNECT = re.compile(r"Connecting to (127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0)[, ]", re.IGNORECASE)
_SETTING_USER = re.compile(r"Setting user: (\S+)")
_PCA_PATH = re.compile(r"[A-Za-z]:\\[^|\r\n\"]+")


def _text(blob: dict) -> str:
    try:
        data = base64.b64decode(blob.get("data") or "")
    except ValueError:
        return ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or data[1:200:2].count(0) > 50:
        return data.decode("utf-16", "ignore")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "ignore")


def _agent_args(text: str) -> list[str]:
    return re.findall(r"-javaagent:(\"[^\"]+\"|[^\s\"]+)", text, re.IGNORECASE)


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("read_files", "Game & system files")
    a = Anchors(ctx)
    files = [f for f in raw.get("files") or [] if isinstance(f, dict)]
    own_host = (urlparse(ctx.settings.public_url).hostname or "").lower()
    pca_rows: list[list] = []
    accounts: set[str] = set()

    for f in files:
        path = f.get("path") or ""
        low = path.lower()
        text = _text(f)
        name = low.rsplit("\\", 1)[-1]

        if name == "hosts":
            entries = []
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                for host in parts[1:]:
                    entries.append([parts[0], host])
                    h = host.lower()
                    if (own_host and h == own_host) or any(h == d or h.endswith("." + d) for d in sig.HOSTS_PROTECTED_DOMAINS):
                        rep.add("detect", "Hosts file redirects a checker/authentication domain", f"{host} → {parts[0]}", "hosts")
            if entries:
                rep.add("info", "Custom hosts file entries", f"{len(entries)} entr{'y' if len(entries) == 1 else 'ies'}", "hosts")
            rep.table("Hosts file entries", ["Address", "Host"], entries)

        elif "\\appcompat\\pca\\" in low:
            for line in text.splitlines():
                m = _PCA_PATH.search(line)
                if not m:
                    continue
                exe = m.group(0).strip()
                ts_m = re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", line)
                pca_rows.append([exe, ts_m.group(0) if ts_m else "", name])
                for sev, title, cat in judge_executed(exe, None, a.since):
                    rep.add(sev, f"{title} (PCA launch log)", f"{exe} {ts_m.group(0) if ts_m else ''}".strip(), cat)

        elif name.endswith(".log") or "\\crash-reports\\" in low:
            for marker in CHEAT_CODE_MARKERS:
                if marker in text:
                    rep.add("detect", "Cheat client code in a Minecraft log", f"'{marker}' in {path}", "logs")
                    break
            m = _LOCAL_CONNECT.search(text)
            if m:
                rep.add("warning", "Game connected through a local proxy",
                        f"'{m.group(0).strip()}' in {path}, local proxies are used by packet cheats (e.g. Takker).", "logs")
            accounts.update(_SETTING_USER.findall(text))

        elif name in ("launcher_profiles.json", "tlauncherprofiles.json", "tlauncher-2.0.properties"):
            for agent in _agent_args(text):
                value = agent.strip('"')
                if any(x in value.lower() for x in sig.JAVA_AGENT_ALLOW):
                    continue
                rep.add("warning", "Launcher profile adds a Java agent", f"-javaagent:{value} in {path}", "launcher")
            for vid in re.findall(r'"lastVersionId"\s*:\s*"([^"]+)"', text):
                toks = set(re.split(r"[^a-z0-9]+", vid.lower())) & CLIENT_VERSION_TOKENS
                if toks:
                    rep.add("detect", "Launcher profile uses a cheat client version", f"{vid} in {path}", "launcher")

        elif name.endswith(".json") and "\\versions\\" in low:
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            if not isinstance(doc, dict):
                continue
            vid = str(doc.get("id") or "")
            toks = set(re.split(r"[^a-z0-9]+", vid.lower())) & CLIENT_VERSION_TOKENS
            if toks:
                rep.add("detect", "Installed Minecraft version belongs to a cheat client", f"id {vid!r} in {path}", "versions")
            main = doc.get("mainClass")
            if main and main not in sig.KNOWN_MAIN_CLASSES and not doc.get("inheritsFrom"):
                rep.add("warning", "Minecraft version with an unknown main class", f"{main} ({path})", "versions")
            elif main and main not in sig.KNOWN_MAIN_CLASSES:
                rep.add("info", "Modded version with a custom main class", f"{main} ({path})", "versions")
            for agent in _agent_args(json.dumps(doc.get("arguments") or {})):
                if not any(x in agent.lower() for x in sig.JAVA_AGENT_ALLOW):
                    rep.add("warning", "Version profile adds a Java agent", f"-javaagent:{agent} in {path}", "versions")

    if accounts:
        rep.add("info", "Minecraft accounts seen in logs", ", ".join(sorted(accounts)[:20]), "accounts")
        from ..store import set_player_name

        set_player_name(ctx.db, ctx.pin_id, sorted(accounts)[0] if len(accounts) == 1 else None)
    rep.stat("Files read", len(files))
    rep.table("PCA launch records", ["Program", "Time", "File"], pca_rows, cap=400)
    rep.table("Files", ["Path", "Size", "Modified (UTC)", "Truncated"],
              [[f.get("path"), f.get("size"), fmt_ts(f.get("modified_unix")), "yes" if f.get("truncated") else ""] for f in files])
    return rep
