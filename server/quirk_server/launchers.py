"""What the checker knows about Minecraft launchers and clients on Windows.

One place for: recognising the game JVM of each launcher (main class, JRE
location), telling a launcher's own JVM (TLauncher, Legacy Launcher, ...) apart
from the game, the exact Java agents legitimate launchers add, and where each
launcher keeps game directories, logs, crash reports and instance configs.

Sources and the confirmed / unconfirmed status of every entry are in
``docs/launchers.md``. Rules of thumb used here:

* identification (``identify``) is informational only; nothing is allowed or
  flagged because of the launcher name alone;
* a Java agent is only accepted by exact name plus location or context
  (``agent_allowed``), never because its path contains a brand word;
* file locations are glob patterns for the agent's ``read_files`` task, each
  with a "newest N" limit so old files cannot eat the read budget.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Command line helpers (Windows quoting: double quotes group, no escapes)
# ---------------------------------------------------------------------------

#: JVM options that take the next token as their value.
_JVM_OPTS_WITH_VALUE = frozenset({
    "-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path", "--add-modules",
    "--add-reads", "--add-exports", "--add-opens", "--limit-modules", "--patch-module", "--enable-native-access",
    "--source",
})


def split_cmdline(cmdline: str | None) -> list[str]:
    """Splits a Windows command line into tokens, honouring double quotes
    (``"-javaagent:C:\\Users\\John Doe\\a.jar"`` stays one token)."""
    out: list[str] = []
    cur: list[str] = []
    in_quotes = False
    have = False
    for ch in cmdline or "":
        if ch == '"':
            in_quotes = not in_quotes
            have = True
        elif ch.isspace() and not in_quotes:
            if have:
                out.append("".join(cur))
                cur, have = [], False
        else:
            cur.append(ch)
            have = True
    if have:
        out.append("".join(cur))
    return out


def arg_value(cmdline: str | None, name: str) -> str | None:
    """Value of a ``--name value`` or ``--name=value`` program argument."""
    toks = split_cmdline(cmdline)
    low = name.lower()
    for i, t in enumerate(toks):
        tl = t.lower()
        if tl == low and i + 1 < len(toks):
            return toks[i + 1]
        if tl.startswith(low + "="):
            return t[len(name) + 1:]
    return None


def main_class(cmdline: str | None) -> str | None:
    """The JVM's main class (first non-option token after the executable);
    ``None`` for ``-jar`` launches or when there is none."""
    toks = split_cmdline(cmdline)
    i = 1
    while i < len(toks):
        t = toks[i]
        tl = t.lower()
        if tl in _JVM_OPTS_WITH_VALUE:
            i += 2
            continue
        if tl == "-jar":
            return None
        if t.startswith(("-", "@")):
            i += 1
            continue
        return t
    return None


def jar_target(cmdline: str | None) -> str | None:
    """The jar of a ``java -jar <jar>`` launch."""
    toks = split_cmdline(cmdline)
    for i, t in enumerate(toks[1:], start=1):
        if t.lower() == "-jar":
            return toks[i + 1] if i + 1 < len(toks) else None
    return None


def _norm(path: str | None) -> str:
    return (path or "").replace("/", "\\").replace("\\\\", "\\").lower()


# ---------------------------------------------------------------------------
# Launchers
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class Launcher:
    key: str
    name: str
    #: Main classes of the *game* JVM that only this launcher/client uses.
    main_classes: tuple[str, ...] = ()
    #: Lower-case fragments of the java image path, command line or working
    #: directory (``\`` separators) that point to this launcher.
    hints: tuple[str, ...] = ()


#: Order matters: the first match wins (specific before generic).
LAUNCHERS: tuple[Launcher, ...] = (
    Launcher("lunar", "Lunar Client", ("com.moonsworth.lunar.genesis.Genesis", "com.moonsworth.lunar.patcher.LunarMain"),
             ("\\.lunarclient\\",)),
    Launcher("badlion", "Badlion Client", (), ("\\badlion client\\", "\\native-modules\\badlion_js.dll")),
    Launcher("feather", "Feather Client", ("net.digitalingot.rustextension.ProxiedStart",),
             ("\\.feather\\", "feather\\java_error.log")),
    Launcher("labymod", "LabyMod", (), ("net.labymod.", "\\labymod-neo\\", "\\labymod\\")),
    Launcher("modrinth", "Modrinth App", ("com.modrinth.theseus.MinecraftLaunch",),
             ("\\modrinthapp\\", "\\com.modrinth.theseus\\")),
    Launcher("prism", "Prism Launcher", ("org.prismlauncher.EntryPoint",), ("\\prismlauncher\\",)),
    Launcher("polymc", "PolyMC", ("org.polymc.EntryPoint",), ("\\polymc\\",)),
    Launcher("multimc", "MultiMC", ("org.multimc.EntryPoint",), ("\\multimc\\",)),
    Launcher("curseforge", "CurseForge", (), ("\\curseforge\\minecraft\\",)),
    Launcher("atlauncher", "ATLauncher", (), ("\\atlauncher\\",)),
    Launcher("gdlauncher", "GDLauncher", (), ("\\gdlauncher_carbon\\", "\\gdlauncher_next\\", "\\gdlauncher\\")),
    Launcher("ftb", "FTB App", (), ("\\.ftba\\",)),
    Launcher("technic", "Technic Launcher", (), ("\\.technic\\",)),
    Launcher("legacy", "Legacy Launcher", (), ("\\.tlauncher\\legacy\\", "\\legacylauncher")),
    Launcher("tlauncher", "TLauncher", (), ("\\.tlauncher\\", "tlauncher")),
    Launcher("sklauncher", "SKLauncher", (), ("sklauncher",)),
    Launcher("hmcl", "HMCL", (), ("\\.hmcl\\", "minecraft.launcher.brand=hmcl")),
    Launcher("gravit", "GravitLauncher (server project launcher)", ("pro.gravit.launcher.client.ClientLauncherEntryPoint",),
             ()),
    Launcher("official", "Minecraft Launcher", (),
             ("\\minecraft launcher\\runtime\\", "\\.minecraft\\runtime\\", "microsoft.4297127d64ec6_8wekyb3d8bbwe",
              "minecraft.launcher.brand=minecraft-launcher")),
)

#: Main classes of the game JVM that wrap the real one (launcher entry points).
GAME_WRAPPER_MAIN_CLASSES: tuple[str, ...] = tuple(m for l in LAUNCHERS for m in l.main_classes)

#: Package prefixes of client-specific main classes. A version JSON of one of
#: these clients is "known" even when its main class is not a vanilla/loader one.
CLIENT_MAIN_CLASS_PREFIXES: tuple[str, ...] = (
    "com.moonsworth.lunar.", "net.badlion.", "com.badlion.", "net.labymod.", "net.digitalingot.",
)

#: The launcher's *own* JVM (UI / bootstrap), not the game.
LAUNCHER_UI_MAIN_CLASSES: tuple[str, ...] = (
    "org.tlauncher.tlauncher.rmo.TLauncher", "org.tlauncher.tlauncher.rmo.Bootstrapper",
    "net.legacylauncher.bootstrap.BootstrapStarter", "net.legacylauncher.bootstrap.Bootstrap",
    "net.legacylauncher.bootstrap.BootstrapStarterDebug", "net.legacylauncher.LegacyLauncherBridged",
    "ru.turikhay.tlauncher.bootstrap.Bootstrap", "net.technicpack.launcher.LauncherMain", "com.atlauncher.App",
    "org.jackhuang.hmcl.Main",
)
#: Lower-case fragments of a ``java -jar <jar>`` target that is a launcher.
LAUNCHER_UI_JAR_HINTS: tuple[str, ...] = (
    "tlauncher", "legacylauncher", "sklauncher", "multimc", "prism", "atlauncher", "technic", "minecraft-launcher",
    "launcher.jar", "hmcl", "polymc", "fjord", "gdlauncher", "bootstrap", "\\.ftba\\", "\\.tlauncher\\",
)


def _proc_text(proc: dict) -> str:
    return " ".join(_norm(proc.get(k)) for k in ("path", "cwd", "cmdline"))


def identify(proc: dict) -> Launcher | None:
    """Best guess of the launcher/client that started a Java process."""
    main = main_class(proc.get("cmdline"))
    if main:
        for l in LAUNCHERS:
            if main in l.main_classes:
                return l
    text = _proc_text(proc)
    for l in LAUNCHERS:
        if any(h in text for h in l.hints):
            return l
    return None


def is_launcher_ui(proc_or_cmdline: dict | str | None) -> bool:
    """True for a launcher's own JVM (e.g. TLauncher's UI), which mentions
    ``.minecraft`` but is not the game."""
    cmd = proc_or_cmdline.get("cmdline") if isinstance(proc_or_cmdline, dict) else proc_or_cmdline
    main = main_class(cmd)
    if main and main in LAUNCHER_UI_MAIN_CLASSES:
        return True
    jar = jar_target(cmd)
    if jar and not main:
        low = _norm(jar)
        return any(h in low for h in LAUNCHER_UI_JAR_HINTS)
    return False


def is_known_client_main_class(main: str | None) -> bool:
    return bool(main) and (main in GAME_WRAPPER_MAIN_CLASSES or main.startswith(CLIENT_MAIN_CLASS_PREFIXES))


# ---------------------------------------------------------------------------
# Java agents added by legitimate launchers
# ---------------------------------------------------------------------------

MODRINTH_MAIN_CLASS = "com.modrinth.theseus.MinecraftLaunch"
#: authlib-injector (HMCL, PCL, Prism/ElyPrism authlib-injector accounts, ...).
_AUTHLIB_INJECTOR = re.compile(r"^authlib[-_]injector(?:[-_.][0-9][0-9a-z.\-_]*)?\.jar$", re.IGNORECASE)
#: CreeperHost's Log4Shell patch agent as published (``Log4jPatcher-1.0.1.jar``);
#: the FTB App ships the same jar renamed ``log4jfixer.jar`` (FTB rule below).
_LOG4J_PATCHER = re.compile(r"^log4jpatcher-\d+(?:\.\d+)*\.jar$", re.IGNORECASE)
#: Agents the FTB App adds as bare file names relative to the instance folder
#: (from https://api.feed-the-beast.com/v1/modpacks/public/helpers/meta).
FTB_AGENT_NAMES = frozenset({"log4jfixer.jar", "serialization.jar", "cfmalwarescanner.jar"})
#: Developer tooling (IDE debugger / profiler agents), kept from the old list.
_DEV_AGENT_NAMES = frozenset({"idea_rt.jar", "debugger-agent.jar", "yjpagent.dll", "libyjpagent.so"})


def agent_path(value: str) -> str:
    """Agent file of a ``-javaagent:`` / ``-agentpath:`` value (options after
    the first ``=`` and surrounding quotes removed)."""
    v = value.strip().strip('"')
    low = v.lower()
    for ext in (".jar", ".dll", ".so"):
        idx = low.find(ext + "=")
        if idx >= 0:
            return v[: idx + len(ext)].strip('"')
    return v.split("=", 1)[0].strip('"')


def agent_allowed(term: str, value: str, proc: dict | None = None, source: str = "") -> str | None:
    """Name of the legitimate launcher component when this agent is one
    (exact file name + location / launch context), else ``None``.

    ``proc`` is the Java process for a live command line; ``source`` the path
    of the profile file for agents found in launcher configs."""
    term = term.lower()
    path = agent_path(value)
    norm = _norm(path)
    base = norm.rsplit("\\", 1)[-1]
    context = _proc_text(proc) if proc else _norm(source)
    if term == "-javaagent":
        if _AUTHLIB_INJECTOR.match(base):
            return "authlib-injector"
        if _LOG4J_PATCHER.match(base):
            return "Log4j patch agent"
        if base == "theseus.jar" and proc and main_class(proc.get("cmdline")) == MODRINTH_MAIN_CLASS:
            return "Modrinth App"
        if "\\" not in norm and ":" not in norm and base in FTB_AGENT_NAMES and "\\.ftba\\" in context:
            return "FTB App"
        if base in _DEV_AGENT_NAMES or "\\jetbrains\\" in norm:
            return "IDE debugger"
    elif term == "-agentpath":
        if norm.endswith("\\native-modules\\badlion_js.dll"):
            return "Badlion Client"
        if base in _DEV_AGENT_NAMES:
            return "profiler"
    elif term == "-agentlib":
        if base.split(",", 1)[0] == "jdwp":
            return "Java debugger"
    return None


#: Files a launcher creates for one launch and deletes afterwards. Java loads
#: them (so they appear in java's prefetch references), and their absence
#: later is expected, not a sign of cleaning.
_MODRINTH_TEMP_AGENT = re.compile(r"\\temp\\\.tmp[0-9a-z]{6}\\theseus\.jar$")
_NATIVE_DIRS = (
    re.compile(r"\\\.minecraft\\bin\\[0-9a-f]{6,}\\"),  # official launcher (1.19+ natives)
    re.compile(r"-natives(?:-\d+)?\\"),  # versions\<id>\<id>-natives-<nanotime>\ (legacy layout, TLauncher, SKLauncher)
    re.compile(r"\\natives\\"),  # instance launchers, Lunar offline\multiver\natives
)
_NATIVE_PREFIXES = ("lwjgl", "glfw", "openal", "jemalloc", "jinput", "jawt")


#: Lunar Client's per-launch "ichor" jar (its launcher extracts and removes it).
_LUNAR_ICHOR = re.compile(r"^ichor(-[0-9a-z.+_-]+)?\.jar$")


#: Lunar's launcher rewrites its own game files in .lunarclient\offline\<branch>\
#: at every launch (deleted and written again within seconds): its jars, the
#: native zips and the extracted natives.
_LUNAR_MANAGED = re.compile(r"\\\.lunarclient\\offline\\[^\\]+\\(?:natives\\[^\\]+\.dll"
                            r"|(?:lunar|genesis|common|modern)[^\\]*\.jar|[^\\]*natives[^\\]*\.zip|ul-[^\\]*\.zip)$")


#: Lunar's Fabric shim: a fresh %TEMP%\lunar-fabric-shim-<random>\ per launch.
_LUNAR_SHIM = re.compile(r"\\temp\\lunar-fabric-shim-[0-9a-z]{4,12}\\[^\\]+\.jar$")


def is_transient_launcher_file(path: str | None) -> bool:
    low = _norm(path)
    if _MODRINTH_TEMP_AGENT.search(low) or _LUNAR_MANAGED.search(low) or _LUNAR_SHIM.search(low):
        return True
    if _LUNAR_ICHOR.match(low.rsplit("\\", 1)[-1]) and ("\\.lunarclient\\" in low or "\\temp\\" in low):
        return True
    base = low.rsplit("\\", 1)[-1]
    return base.endswith(".dll") and base.startswith(_NATIVE_PREFIXES) and any(d.search(low) for d in _NATIVE_DIRS)


def is_transient_launcher_record(name: str | None, parent: str | None) -> bool:
    """USN journal variant: the parent folder of a per-launch file is usually
    deleted with it and cannot be resolved, so without a parent the exact
    file names are used (``theseus.jar``, LWJGL/GLFW/OpenAL natives)."""
    if parent:
        return is_transient_launcher_file(f"{parent}\\{name or ''}")
    base = (name or "").lower()
    return base == "theseus.jar" or bool(_LUNAR_ICHOR.match(base)) or (base.endswith(".dll") and base.startswith(_NATIVE_PREFIXES))


# ---------------------------------------------------------------------------
# Game / instance directories
# ---------------------------------------------------------------------------

#: Folders whose direct child is a user- or modpack-named instance. Text in
#: that one segment is chosen by the player or the pack author, not by a cheat
#: installer, so only distinctive cheat names count there.
INSTANCE_ROOTS: tuple[str, ...] = (
    "\\.lunarclient\\profiles\\", "\\modrinthapp\\profiles\\", "\\com.modrinth.theseus\\profiles\\",
    "\\curseforge\\minecraft\\instances\\", "\\.technic\\modpacks\\", "\\.feather\\profiles\\",
    "\\.tlauncher\\legacy\\minecraft\\game\\home\\", "\\instances\\",
)


def instance_segment(path: str | None) -> tuple[str, str, str] | None:
    """``(prefix, instance name, rest)`` when ``path`` lies in a launcher's
    instance folder, e.g. ``...\\ModrinthApp\\profiles\\My Pack\\x`` ->
    (``...\\ModrinthApp\\profiles\\``, ``My Pack``, ``\\x``)."""
    if not path:
        return None
    p = path.replace("/", "\\")
    low = p.lower()
    for root in INSTANCE_ROOTS:
        idx = low.find(root)
        if idx < 0:
            continue
        start = idx + len(root)
        end = p.find("\\", start)
        end = len(p) if end < 0 else end
        if end > start:
            return p[:start], p[start:end], p[end:]
    return None


#: Game directories that exist without a running game (logs, profiles,
#: versions, library markers are read from each).
DEFAULT_GAME_DIRS: tuple[str, ...] = (
    "%APPDATA%\\.minecraft",
    "%APPDATA%\\.tlauncher\\legacy\\Minecraft\\game",
    "%USERPROFILE%\\curseforge\\minecraft\\Install",
)

#: (pattern, newest N) game logs of launchers that keep them outside the
#: default game directories. 0 = all matches.
GAME_LOG_PATTERNS: tuple[tuple[str, int], ...] = (
    # Lunar Client: per-profile game dirs (2023+), launcher-side game logs, old multiver layout.
    ("%USERPROFILE%\\.lunarclient\\profiles\\*\\logs\\latest.log", 3),
    ("%USERPROFILE%\\.lunarclient\\profiles\\*\\*\\logs\\latest.log", 3),
    ("%USERPROFILE%\\.lunarclient\\logs\\game\\*.log", 3),
    ("%USERPROFILE%\\.lunarclient\\offline\\multiver\\logs\\latest.log", 1),
    # Badlion Client and Feather Client write into their own folder under .minecraft.
    ("%APPDATA%\\.minecraft\\logs\\blclient\\minecraft\\latest.log", 1),
    ("%APPDATA%\\.minecraft\\feather\\logs\\latest.log", 1),
    ("%APPDATA%\\.feather\\profiles\\*\\logs\\latest.log", 2),
    # Version-isolated game dirs (HMCL / PCL "version isolation").
    ("%APPDATA%\\.minecraft\\versions\\*\\logs\\latest.log", 3),
    # Instance launchers.
    ("%APPDATA%\\PrismLauncher\\instances\\*\\.minecraft\\logs\\latest.log", 3),
    ("%APPDATA%\\PrismLauncher\\instances\\*\\minecraft\\logs\\latest.log", 3),
    ("%APPDATA%\\PolyMC\\instances\\*\\.minecraft\\logs\\latest.log", 2),
    ("%APPDATA%\\MultiMC\\instances\\*\\.minecraft\\logs\\latest.log", 2),
    ("%USERPROFILE%\\curseforge\\minecraft\\Instances\\*\\logs\\latest.log", 3),
    ("%USERPROFILE%\\Documents\\curseforge\\minecraft\\Instances\\*\\logs\\latest.log", 2),
    ("%APPDATA%\\ModrinthApp\\profiles\\*\\logs\\latest.log", 3),
    ("%APPDATA%\\com.modrinth.theseus\\profiles\\*\\logs\\latest.log", 2),
    ("%APPDATA%\\ATLauncher\\instances\\*\\logs\\latest.log", 3),
    ("%APPDATA%\\gdlauncher_carbon\\data\\instances\\*\\instance\\logs\\latest.log", 3),
    ("%APPDATA%\\gdlauncher_next\\instances\\*\\logs\\latest.log", 2),
    ("%LOCALAPPDATA%\\.ftba\\instances\\*\\logs\\latest.log", 3),
    ("%APPDATA%\\.ftba\\instances\\*\\logs\\latest.log", 2),
    ("%APPDATA%\\.technic\\modpacks\\*\\logs\\latest.log", 3),
    ("%APPDATA%\\.tlauncher\\legacy\\Minecraft\\game\\home\\*\\logs\\latest.log", 3),
)

#: Crash reports outside the default game dirs.
CRASH_REPORT_PATTERNS: tuple[tuple[str, int], ...] = (
    ("%USERPROFILE%\\.lunarclient\\profiles\\*\\crash-reports\\*.txt", 3),
    ("%USERPROFILE%\\.lunarclient\\profiles\\*\\*\\crash-reports\\*.txt", 3),
)

#: Launcher profiles / instance configs (JVM arguments, version ids).
CONFIG_PATTERNS: tuple[tuple[str, int], ...] = (
    ("%APPDATA%\\.tlauncher\\tlauncher-2.0.properties", 1),
    ("%USERPROFILE%\\.lunarclient\\settings\\launcher.json", 1),
    ("%APPDATA%\\PrismLauncher\\instances\\*\\instance.cfg", 12),
    ("%APPDATA%\\PolyMC\\instances\\*\\instance.cfg", 6),
    ("%APPDATA%\\MultiMC\\instances\\*\\instance.cfg", 6),
    ("%USERPROFILE%\\curseforge\\minecraft\\Instances\\*\\minecraftinstance.json", 6),
    ("%APPDATA%\\ATLauncher\\instances\\*\\instance.json", 6),
    ("%APPDATA%\\gdlauncher_carbon\\data\\instances\\*\\instance.json", 6),
    ("%APPDATA%\\gdlauncher_next\\instances\\*\\config.json", 6),
    ("%LOCALAPPDATA%\\.ftba\\instances\\*\\instance.json", 6),
    ("%APPDATA%\\.ftba\\instances\\*\\instance.json", 3),
)

#: Launcher profile files looked for in every game directory.
GAME_DIR_PROFILE_FILES: tuple[str, ...] = (
    "launcher_profiles.json", "launcher_profiles_microsoft_store.json", "TlauncherProfiles.json",
    "tlauncher-2.0.properties",
)

#: File names (lower case) the files analyzer treats as launcher configs.
CONFIG_FILE_NAMES = frozenset({
    "launcher_profiles.json", "launcher_profiles_microsoft_store.json", "tlauncherprofiles.json",
    "tlauncher-2.0.properties", "instance.cfg", "minecraftinstance.json",
})
#: Generic names that are only configs inside the given launcher folders.
CONFIG_FILE_NAMES_IN = {
    "instance.json": ("\\atlauncher\\", "\\gdlauncher_carbon\\", "\\.ftba\\"),
    "config.json": ("\\gdlauncher_next\\",),
    "launcher.json": ("\\.lunarclient\\settings\\",),
}


def is_config_file(path: str) -> bool:
    low = _norm(path)
    name = low.rsplit("\\", 1)[-1]
    if name in CONFIG_FILE_NAMES:
        return True
    return any(h in low for h in CONFIG_FILE_NAMES_IN.get(name, ()))


# ---------------------------------------------------------------------------
# Nicknames
# ---------------------------------------------------------------------------

#: Vanilla's fallback name when no ``--username`` is passed ("Player" + 0-999).
#: Lunar Client logs it before the real "[LC] Setting user: <name>" line.
PLACEHOLDER_NICK = re.compile(r"^Player\d{1,3}$")


def drop_placeholder_nicks(names: list[str]) -> list[str]:
    """Removes the vanilla placeholder when a real name is also present."""
    real = [n for n in names if not PLACEHOLDER_NICK.match(n)]
    return real if real else names
