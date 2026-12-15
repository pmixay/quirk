"""Server-side signature data. None of this ships inside the agent binary:
the agent receives only what a task needs, over the encrypted channel, for
the duration of one scan.

Sources: the old checker (``core/memory_scan.py``, ``core/scanner.py``) and the
two screenshare manuals reviewed for this project ("Oreon SS",
"Гайд по проверкам 6.0"). Every entry carries the severity it may produce on
its own (``info`` / ``warning`` / ``detect``); FP-prone words only produce
``info``/``warning`` unless the hit context shows code (package path, class
name) — see ``analysis.memory``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class MemSig:
    pattern: str
    #: Display name of the client/cheat this indicates.
    client: str
    #: Severity for a plain hit; ``code_severity`` when the context looks like
    #: a Java package/class path.
    severity: str
    code_severity: str | None = None
    #: Matched case-sensitively as given (no first-letter case flip); used for
    #: obfuscated garbage strings and exact class names.
    exact: bool = False
    #: Minimum hit count before the finding is raised.
    min_count: int = 1
    #: Family of signatures that back each other up (see :data:`SIGNATURE_GROUPS`):
    #: once enough distinct members hit in one process, each counts as ``detect``.
    group: str | None = None


#: Doomsday's strings as they sit in the game's heap.
DOOMSDAY_STRINGS = "doomsday-strings"
#: Troxill's and Blessed's strings from the 6.0 guide (their obfuscated strings
#: and the IP addresses of their servers).
TROXILL_STRINGS = "troxill-strings"
BLESSED_STRINGS = "blessed-strings"
#: Distinct members of a group that must hit in one process (or one class
#: space) before every member of it counts as ``detect``.
SIGNATURE_GROUPS: dict[str, int] = {DOOMSDAY_STRINGS: 2, TROXILL_STRINGS: 2, BLESSED_STRINGS: 2}


# ---------------------------------------------------------------------------
# javaw memory
# ---------------------------------------------------------------------------

MEMORY_SIGNATURES: tuple[MemSig, ...] = (
    # Package / class / domain identifiers: practically never present in a
    # clean game.
    MemSig("net/ccbluex/liquidbounce", "LiquidBounce", "detect", exact=True),
    MemSig("net.ccbluex.liquidbounce", "LiquidBounce", "detect", exact=True),
    MemSig("meteordevelopment/meteorclient", "Meteor Client", "detect", exact=True),
    MemSig("meteordevelopment.meteorclient", "Meteor Client", "detect", exact=True),
    MemSig("net/wurstclient", "Wurst", "detect", exact=True),
    MemSig("net.wurstclient", "Wurst", "detect", exact=True),
    MemSig("vapeclient", "Vape", "detect"),
    MemSig("blc.client", "Vape (BLC)", "detect"),
    MemSig("me.bushroot.hb.Modules.Hitbox", "Bushroot hitboxes", "detect", exact=True),
    MemSig("de.xyndra.entity_xray", "Entity X-Ray", "detect", exact=True),
    MemSig("net.doctorfyro.elytraswapperforge", "ElytraSwapper", "detect", exact=True),
    MemSig("stubborn.website", "MP3/PNG hitboxes", "detect", exact=True),
    MemSig("doomsdayclient.com", "Doomsday", "detect", exact=True),
    MemSig("cortexclient.com", "Cortex", "detect", exact=True),
    MemSig("radioegor146", "jar-to-dll converter", "detect", exact=True),
    MemSig("ZDCoder", "Lunar cheat (ZDCoder)", "detect", exact=True),
    MemSig("sjuuOiqotmus", "paste cheat", "detect", exact=True),
    MemSig("ALLATORIxDEMO", "Allatori demo obfuscation", "warning", exact=True),
    MemSig("bushroot", "Bushroot", "warning", "detect"),
    MemSig("chs/Main", "inject hitboxes", "detect", exact=True),
    MemSig("chs/MM", "inject hitboxes", "detect", exact=True),
    MemSig("chs/EH", "inject hitboxes", "detect", exact=True),
    MemSig("chs/90", "AutoBuy v2", "detect", exact=True),
    # how the inject hitboxes show up in the game's thread dump (6.0 guide)
    MemSig("net.minecraftforge.ASMEventHandler.31.wait(long, int)", "inject hitboxes", "detect", exact=True),
    # package of the "zero hits" hitbox and griefing mods (6.0 guide); with the
    # separator after it, so the Turkish word "kaynak" never matches
    MemSig("by.kayn.", "by.kayn hitboxes", "detect", exact=True),
    MemSig("by/kayn/", "by.kayn hitboxes", "detect", exact=True),
    MemSig("BaoBab:", "LabyMod hitboxes", "detect", exact=True),
    MemSig("dreampool", "DreamPool", "warning", "detect"),
    # DreamPool premium's package (6.0 guide); no mod or library uses it
    MemSig("forge.commons.", "DreamPool", "detect", exact=True),
    MemSig("forge/commons/", "DreamPool", "detect", exact=True),
    # the injected vec.dll, as a path: a bare name would also match
    # word2vec.dll. A path the game merely holds is possible, so a warning
    # (the module list detects the DLL when it is loaded).
    MemSig("\\vec.dll", "vec.dll", "warning", exact=True),
    # Distinct obfuscated strings published in the 6.0 guide (dated builds).
    MemSig("sMS`EqNZ_U", "Doomsday", "detect", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("DniuE^qJNEV", "Doomsday", "detect", exact=True, group=DOOMSDAY_STRINGS),
    # The strings a public Doomsday memory checker searches the game's heap for
    # (docs/doomsday.md). Ten characters or more of random text: enough on their
    # own. The short or repetitive ones could turn up by chance in a large heap,
    # so alone they are context, and they count once another Doomsday string
    # hits in the same process.
    MemSig("iTxHWpLAud", "Doomsday", "detect", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("&ARw`aXPUMQ8p", "Doomsday", "detect", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("SEkQGOMFk]gRcHy`LH^", "Doomsday", "detect", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("!>BGY#%/no", "Doomsday", "detect", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("!e31[Mn.d'!", "Doomsday", "detect", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("pHaPUMq", "Doomsday", "info", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("mz42dq", "Doomsday", "info", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("JJJJnnnn", "Doomsday", "info", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("VURwU", "Doomsday", "info", exact=True, group=DOOMSDAY_STRINGS),
    MemSig("{qZ<Dq", "Blessed", "detect", exact=True, group=BLESSED_STRINGS),
    # Blessed's server: an address can also be a server the player joined, so
    # alone it is a warning, and a detect next to another Blessed string.
    MemSig("212.113.106.115", "Blessed", "warning", exact=True, group=BLESSED_STRINGS),
    MemSig("YXA[X^]A[X]Y[YYZ", "Troxill Free", "detect", exact=True, group=TROXILL_STRINGS),
    MemSig("q^l;gd@Q", "Troxill Free", "detect", exact=True, group=TROXILL_STRINGS),
    # six characters: context alone, a detect next to another Troxill string
    MemSig("3YT,<2", "Troxill Free", "info", exact=True, group=TROXILL_STRINGS),
    MemSig("YA[AXAXAX[", "Troxill Legit", "detect", exact=True, group=TROXILL_STRINGS),
    MemSig("ruwxvuvyzyz}||}~", "Troxill Legit", "detect", exact=True, group=TROXILL_STRINGS),
    MemSig("51.38.144.18", "Troxill Legit", "warning", exact=True, group=TROXILL_STRINGS),
    MemSig("troxil", "Troxill", "warning", "detect"),
    # Client names (from the old checker's profiles). Plain-word hits can be
    # chat, player names or server MOTDs, so they need a code context to
    # become critical.
    MemSig("liquidbounce", "LiquidBounce", "warning", "detect"),
    MemSig("meteorclient", "Meteor Client", "detect"),
    MemSig("wurstclient", "Wurst", "detect"),
    MemSig("vape lite", "Vape Lite", "warning"),
    MemSig("novoline", "Novoline", "warning", "detect"),
    MemSig("nightx", "NightX", "warning", "detect"),
    MemSig("akrien", "Akrien", "warning", "detect"),
    MemSig("neverhook", "NeverHook", "warning", "detect"),
    MemSig("nursultan", "Nursultan", "warning", "detect"),
    MemSig("wexside", "Wexside", "warning", "detect"),
    MemSig("thunderhack", "ThunderHack", "warning", "detect"),
    MemSig("rusherhack", "RusherHack", "warning", "detect"),
    MemSig("aristois", "Aristois", "warning", "detect"),
    MemSig("artibal2", "Artibal2", "warning", "detect"),
    MemSig("whiterussian", "WhiteRussian", "warning", "detect"),
    MemSig("zeroday", "ZeroDay", "info", "warning"),
    MemSig("impact client", "Impact", "warning"),
    MemSig("future client", "Future", "warning"),
    MemSig("rise client", "Rise", "warning"),
    MemSig("inertia client", "Inertia", "warning"),
    MemSig("flux client", "Flux", "warning"),
    MemSig("entropy client", "Entropy", "warning"),
    MemSig("sapphire client", "Sapphire", "warning"),
    MemSig("moon client", "Moon", "warning"),
    MemSig("wurst", "Wurst", "info", "detect"),
    MemSig("tenacity", "Tenacity", "info", "detect"),
    MemSig("astolfo", "Astolfo", "info", "detect"),
    MemSig("doomsday", "Doomsday", "info", "detect"),
    MemSig("raven b+", "Raven B+", "warning"),
    MemSig("TriggerBOT", "DreamPool (free)", "warning", exact=True),
    MemSig("allatori", "Allatori obfuscation", "info", "warning", min_count=5),
    MemSig("magictheinjecting", "injector", "warning", "detect", exact=True, min_count=3),
    # Generic feature words: context for the moderator only.
    MemSig("killaura", "generic cheat feature", "info", "warning"),
    MemSig("aimassist", "generic cheat feature", "info", "warning"),
    MemSig("autoclicker", "generic cheat feature", "info"),
    MemSig("triggerbot", "generic cheat feature", "info", "warning"),
    MemSig("reachhack", "generic cheat feature", "info", "warning"),
    MemSig("clickgui", "generic cheat feature", "info", "warning"),
    MemSig("scaffold", "generic cheat feature", "info"),
    MemSig("Self Destruct", "Francium-style self destruct", "info", exact=True),
)



# the first segment starts with a letter: an IP address (``51.38.144.18``) is no path
_CODE_PATH_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:[/.][A-Za-z0-9_$]+)+")


_FILE_EXTENSIONS = (".dll", ".exe", ".jar", ".sys")


def is_code_path(pattern: str) -> bool:
    """A package, class or host path (``net/wurstclient``, ``chs/Main``,
    ``doomsdayclient.com``), not random text that happens to hold a ``/`` or
    ``.`` (``!>BGY#%/no``) and not a file name (``vec.dll``)."""
    return bool(_CODE_PATH_RE.fullmatch(pattern)) and not pattern.lower().endswith(_FILE_EXTENSIONS)


def needs_corroboration(s: MemSig) -> bool:
    """A group member too weak to count alone: it never stands on its own
    where there is no group to back it (jar constant pools)."""
    return s.group is not None and s.severity != "detect"


def corroborated(indices: Iterable[int]) -> set[int]:
    """The indices into :data:`MEMORY_SIGNATURES`, out of ``indices`` (the
    signatures that hit in one place), whose group has enough distinct members
    among them to count as ``detect``."""
    by_group: dict[str, set[int]] = {}
    for idx in set(indices):
        g = MEMORY_SIGNATURES[idx].group
        if g is not None:
            by_group.setdefault(g, set()).add(idx)
    return {i for g, members in by_group.items() if len(members) >= SIGNATURE_GROUPS.get(g, 2) for i in members}


#: Top-level domains of the cheat sites named in the sources; a memory
#: signature ending in one of them (``doomsdayclient.com``) is a host name,
#: not a Java package (``net.wurstclient``, ``blc.client``).
_SITE_TLDS = frozenset({"com", "net", "org", "gg", "wtf", "fun", "info", "website", "ru", "su", "cc", "xyz", "club", "pro"})
_HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,})")


def _host_like(pattern: str) -> bool:
    m = _HOST_RE.fullmatch(pattern.lower())
    return bool(m) and m.group(1) in _SITE_TLDS


#: Cheat client websites, auth and licensing hosts, matched as a host (exact
#: or a subdomain), e.g. in the DNS cache (``analysis.system``). Only hosts
#: that belong to a cheat client and nothing else. Built from the domain-like
#: memory signatures above (guide 6.0: doomsdayclient.com, cortexclient.com,
#: stubborn.website) and the cheat-site hosts the jar deep analysis matches
#: (``modcheck.deeprules.CHEAT_DOMAINS``, docs/mod-upload.md). That table is
#: kept as it is (it is part of the deep-analysis version); a test keeps both
#: lists in step.
CHEAT_DOMAINS: dict[str, str] = {
    "liquidbounce.net": "LiquidBounce",
    "ccbluex.net": "LiquidBounce",
    "meteorclient.com": "Meteor Client",
    "wurstclient.net": "Wurst",
    "vape.gg": "Vape",
    "rusherhack.org": "RusherHack",
    "futureclient.net": "Future",
    "impactclient.net": "Impact",
    "aristois.net": "Aristois",
    "novoline.wtf": "Novoline",
    "riseclient.com": "Rise",
    "nursultan.fun": "Nursultan",
    "inertiaclient.com": "Inertia",
    "sigmaclient.info": "Sigma",
    "kamiblue.org": "KAMI Blue",
    "konasclient.com": "Konas",
    **{s.pattern.lower(): s.client for s in MEMORY_SIGNATURES if _host_like(s.pattern)},
}


def cheat_domain(host: str) -> str | None:
    """The :data:`CHEAT_DOMAINS` entry ``host`` equals or is a subdomain of."""
    h = host.strip().rstrip(".").lower()
    for d in CHEAT_DOMAINS:
        if h == d or h.endswith("." + d):
            return d
    return None


#: Injection-related API names, searched only in private executable regions.
INJECTION_API_GROUPS: dict[str, tuple[str, ...]] = {
    "process_mem": ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx"),
    "inject": ("LoadLibraryA", "LoadLibraryW", "LdrLoadDll", "GetProcAddress", "ManualMap"),
    "hook": ("SetWindowsHookExA", "SetWindowsHookExW", "MH_CreateHook", "MH_EnableHook"),
    "input": ("SendInput", "mouse_event", "keybd_event", "GetAsyncKeyState"),
    "jni": ("JNI_GetCreatedJavaVMs", "AttachCurrentThread", "JVMTI", "GetLoadedClasses", "RetransformClasses"),
}
INJECTION_RISK = {"process_mem": "detect", "inject": "warning", "jni": "detect", "hook": "warning", "input": "info"}

# ---------------------------------------------------------------------------
# Processes
# ---------------------------------------------------------------------------

JAVA_IMAGE_NAMES = ("java.exe", "javaw.exe")

MINECRAFT_CMDLINE_MARKERS = (
    "minecraft", "net.fabricmc", "knotclient", "org.quiltmc", "cpw.mods", "fmlloader", "forge",
    "launchwrapper", "optifine", "--assetindex", "--assetsdir", "--gamedir", "--versiontype", "lwjgl",
)

JAVA_AGENT_TERMS = ("-javaagent", "-agentpath", "-agentlib", "-xbootclasspath")
#: Legacy substring list, no longer used by the analyzers: launcher agents are
#: accepted only by exact name + location/context in
#: ``launchers.agent_allowed`` (see docs/launchers.md). Brand words such as
#: "lunar" or "feather" were removed because any cheat agent dropped into
#: ``.lunarclient\`` matched them.
JAVA_AGENT_ALLOW = (
    "authlib-injector", "authlib_injector", "jdwp", "idea_rt", "jetbrains", "yourkit",
)

#: Debuggers / memory editors that can tamper with the agent if running.
TAMPER_TOOLS_WARNING = (
    "cheatengine", "x64dbg.exe", "x32dbg.exe", "ollydbg.exe", "ida64.exe", "ida.exe", "dnspy.exe",
    "httpdebuggerui.exe", "httpdebuggersvc.exe", "fiddler.exe", "charles.exe", "reclass", "scylla",
    "extremeinjector", "xenos", "processinjector",
)
#: Forensic tools moderators themselves use during a screenshare; context only.
TAMPER_TOOLS_INFO = (
    "processhacker.exe", "systeminformer.exe", "wireshark.exe", "procexp64.exe", "procexp.exe",
    "procmon.exe", "procmon64.exe",
)
#: Screenshare tooling that must never be flagged.
SCREENSHARE_TOOLS = (
    "echo-journal", "echo-usb", "journaltrace", "bamparser", "winprefetchview", "everything",
    "lastactivityview", "recentfilesview", "executedprogramslist", "browsingdownloadsview",
    "browserdownloadsview", "usbdeview", "pathsparser", "procdump", "strings", "systeminformer",
    "processhacker", "quirk",
)
#: Windows binaries that should only ever run from the Windows directory.
SYSTEM_BINARY_NAMES = (
    "explorer.exe", "svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe",
    "smss.exe", "wininit.exe", "dwm.exe", "conhost.exe", "rundll32.exe", "taskhostw.exe", "spoolsv.exe",
)
#: Image extensions that are normal for executed programs.
EXECUTABLE_EXTENSIONS = (".exe", ".com", ".scr", ".tmp", ".bin", ".cpl", ".msi", ".bat", ".cmd", ".msc")  # .msc: MMC consoles
#: Data-file extensions: a *program* with one of these was renamed to hide it
#: (the "mp3/png hitboxes" trick from the 6.0 guide). Other odd extensions are
#: only a warning; purely numeric ones (``python3.13``) are version suffixes.
#: DLL-family extensions are judged by location instead (``analysis/libraries``)
#: and are therefore not in this tuple. Value = level of a program image with
#: that extension outside trusted locations: ``.dll``/``.sys``/``.mui`` were
#: always "disguised program" (detect); the rest were "unusual extension".
LIBRARY_EXTENSIONS: dict[str, str] = {
    ".dll": "detect",  # dynamic library
    ".sys": "detect",  # kernel driver
    ".mui": "detect",  # language resource DLL
    ".ocx": "warning",  # ActiveX control
    ".drv": "warning",  # legacy driver library
    ".ax": "warning",  # DirectShow filter
    ".efi": "warning",  # firmware image
}
DATA_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".avi",
    ".mkv", ".mov", ".txt", ".log", ".ini", ".cfg", ".json", ".xml", ".dat", ".osz", ".pdf", ".doc", ".docx",
    ".xls", ".xlsx", ".zip", ".rar", ".7z", ".jar", ".ttf", ".nls",
)

# ---------------------------------------------------------------------------
# Executable / file name tokens used on BAM, Prefetch, USN, Recycle Bin,
# UserAssist, MuiCache, PCA. Matched as whole tokens of the file name.
# ---------------------------------------------------------------------------

#: Distinctive cheat / loader / cleaner names (high on their own).
EXEC_STRONG_TOKENS: dict[str, str] = {
    "nursultan": "Nursultan", "akrien": "Akrien", "akrienantileak": "Akrien", "wexside": "Wexside",
    "liquidbounce": "LiquidBounce", "wurstclient": "Wurst", "meteorclient": "Meteor", "doomsday": "Doomsday",
    "doomsdayclient": "Doomsday", "neverhook": "NeverHook", "nightware": "NightWare", "thunderhack": "ThunderHack",
    "rusherhack": "RusherHack", "deadcode": "DeadCode", "dauntiblyat": "DauntiBlyat", "zamorozka": "Zamorozka",
    "celestialcrack": "Celestial", "calestialcrack": "Celestial", "calestial": "Celestial", "troxill": "Troxill",
    "troxil": "Troxill", "dreampool": "DreamPool", "extazyy": "Extazyy", "fuzeclient": "FuzeClient",
    "richclient": "RichClient", "richpremium": "RichClient", "zeusclient": "ZeusClient", "wildclient": "WildClient",
    "moonhack": "MoonHack", "bleachhack": "BleachHack", "aristois": "Aristois", "huzuni": "Huzuni",
    "skillclient": "SkillClient", "norules": "NoRules", "wintware": "WintWare", "archware": "ArchWare",
    "boberware": "BoberWare", "exloader": "ExLoader", "flauncher": "FLauncher", "cortexclient": "Cortex",
    "avalone": "Avalone", "gishcode": "GishCode", "konas": "Konas", "minced": "Minced", "expensive": "Expensive",
    "rename_me_please": "injector", "editme": "injector", "mc100": "injector", "topkaautobuy": "TopkaAutoBuy",
    "topkautobuy": "TopkaAutoBuy", "autobuy": "AutoBuy", "speedautoclicker": "autoclicker",
    "shellbag_analyzer_cleaner": "ShellBag cleaner", "usboblivion": "USBOblivion", "wisefolderhider": "WiseFolderHider",
    "privazer": "PrivaZer cleaner",
}

#: Ordinary words that only count when the *whole* base name equals them
#: (e.g. ``impact.exe``) — info/warning, never an accusation on their own.
EXEC_WEAK_EXACT: dict[str, str] = {
    "impact": "Impact", "future": "Future", "sigma": "Sigma", "vape": "Vape", "celestial": "Celestial",
    "celka": "Celestial", "inertia": "Inertia", "meteor": "Meteor", "wurst": "Wurst", "jigsaw": "Jigsaw",
    "rise": "Rise", "astolfo": "Astolfo", "tenacity": "Tenacity", "novoline": "Novoline", "drip": "Drip",
    "cortex": "Cortex", "blessed": "Blessed", "nurik": "Nursultan", "exire": "Exire", "venus": "Venus",
    "infinity": "Infinity", "takker": "Takker", "inject": "injector", "injector": "injector", "loader": "loader",
    "hitbox": "hitboxes", "hitboxes": "hitboxes", "clicker": "autoclicker", "autoclicker": "autoclicker",
}

#: Config-file extensions of specific clients (guide p63).
CHEAT_CONFIG_EXTENSIONS = {".celka": "Celestial", ".wex": "Wexside", ".akr": "Akrien"}

# ---------------------------------------------------------------------------
# DLLs
# ---------------------------------------------------------------------------

CHEAT_DLL_NAMES: dict[str, str] = {
    name: "known cheat DLL"
    for name in (
        "vape.dll", "vapeclient.dll", "vape-lite.dll", "liquidbounce.dll", "wurst.dll", "wurstclient.dll",
        "meteorclient.dll", "impactclient.dll", "futureclient.dll", "riseclient.dll", "aristois.dll",
        "novoline.dll", "tenacity.dll", "astolfo.dll", "fluxclient.dll", "inertiaclient.dll", "entropyclient.dll",
        "sapphireclient.dll", "doomsday.dll", "moonclient.dll", "luneclient.dll", "sigmaclient.dll", "akrien.dll",
        "akrienclient.dll", "artibal2.dll", "artibal.dll", "rename_me_please.dll", "editme.dll", "mc100.dll",
        "dauntiblyat.dll", "vec.dll", "wildclient.dll", "auto_buy.dll", "autobuy.dll", "nursultan.dll",
        "celestial.dll", "wexside.dll", "topkavisualscrack.dll",
    )
}

#: Byte strings searched in the first 512 KiB of non-allowlisted DLLs.
#: ``group`` drives the verdict in ``analysis.dlls``.
DLL_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    # (pattern, group, label)
    ("vapeclient", "client", "Vape"),
    ("vape lite", "client", "Vape Lite"),
    ("liquidbounce", "client", "LiquidBounce"),
    ("meteorclient", "client", "Meteor"),
    ("wurstclient", "client", "Wurst"),
    ("impact client", "client", "Impact"),
    ("future client", "client", "Future"),
    ("rise client", "client", "Rise"),
    ("novoline", "client", "Novoline"),
    ("akrien", "client", "Akrien"),
    ("nursultan", "client", "Nursultan"),
    ("doomsday", "weak", "Doomsday"),
    ("killaura", "weak", "KillAura"),
    ("aimassist", "weak", "AimAssist"),
    ("triggerbot", "weak", "TriggerBot"),
    ("reachhack", "weak", "Reach"),
    ("autoclicker", "weak", "AutoClicker"),
    ("clickgui", "weak", "ClickGUI"),
    # A native DLL that names Minecraft classes is a JNI/injection cheat.
    ("net/minecraft/client/", "mc_jni", "Minecraft classes"),
    ("net/minecraft/util/math/AxisAlignedBB", "mc_jni", "Minecraft classes"),
    ("net/minecraftforge/fml/", "mc_jni", "Forge classes"),
    ("net/fabricmc/", "mc_jni", "Fabric classes"),
    ("JNI_GetCreatedJavaVMs", "jvm", "attaches to the running JVM"),
    ("#SCROLLY", "imgui", "Dear ImGui overlay"),
)

#: Native DLLs referencing Minecraft classes are expected under these paths.
MC_JNI_ALLOW_PATH_HINTS = (".lunarclient", "lunar client", "badlion", "feather", "labymod", "\\essential\\")

DLL_ALLOW_NAMES = (
    "jemalloc.dll", "management_ext.dll", "lwjgl_tinyfd.dll", "vcruntime140.dll", "lwjgl_glfw.dll", "mlib_image.dll",
    "instrument.dll", "lwjgl_openal.dll", "steam_api.dll", "steam_api64.dll", "lwjgl64.dll", "jimage.dll",
    "openal32.dll", "tlauncher.dll", "syslookup.dll", "management_agent.dll", "jdwp.dll", "glfw.dll", "jawt.dll",
    "jvm.dll", "net.dll", "lwjgl_opengl.dll", "splashscreen.dll", "lwjgl.dll", "sunmscapi.dll", "openal.dll",
    "opengl32.dll", "jli.dll", "nio.dll", "jfr.dll", "awt.dll", "lcms.dll", "glfw3.dll", "management.dll",
    "extnet.dll", "attach.dll", "fontmanager.dll", "lwjgl_stb.dll", "jsound.dll", "java.dll", "prefs.dll",
    "verify.dll", "zip.dll", "freetype.dll", "discord-rpc.dll", "discord_game_sdk.dll", "d3dcompiler_47.dll",
    "libegl.dll", "libglesv2.dll", "ffmpeg.dll", "chrome_elf.dll", "vk_swiftshader.dll", "vulkan-1.dll",
)
DLL_ALLOW_PREFIXES = (
    "api-ms-win-", "ext-ms-win-", "vcruntime", "msvcp", "ucrtbase", "lwjgl", "jinput-", "concrt", "vccorlib",
    "qt5", "qt6", "icu", "libcrypto", "libssl", "libcurl", "zlib", "sdl2", "avcodec", "avformat", "avutil",
    "swresample", "swscale", "d3d", "dxgi", "xinput", "openal", "mfc", "atl",
)
DLL_ALLOW_PATH_HINTS = (
    "\\windows\\", "\\program files\\", "\\program files (x86)\\", "\\programdata\\microsoft\\",
    "\\appdata\\local\\microsoft\\", "\\appdata\\local\\google\\", "\\appdata\\local\\discord\\",
    "\\appdata\\local\\programs\\", "\\appdata\\roaming\\microsoft\\", "\\appdata\\roaming\\spotify\\",
    "\\appdata\\local\\packages\\", "\\natives\\", "\\runtime\\", "\\jre", "\\jdk", "\\.minecraft\\runtime",
    "\\.minecraft\\libraries", "\\.minecraft\\versions", "\\steamapps\\", "\\nvidia", "\\amd\\", "\\intel\\",
    "\\appdata\\local\\temp\\.net\\", "\\node_modules\\", "\\site-packages\\",
)

# ---------------------------------------------------------------------------
# Files (extension vs. magic bytes)
# ---------------------------------------------------------------------------

#: extension → header prefixes (hex) that are normal for it.
FILE_EXPECTED_MAGIC: dict[str, tuple[str, ...]] = {
    ".exe": ("4d5a",),
    ".dll": ("4d5a",),
    ".jar": ("504b0304", "504b0506", "504b0708"),
    ".zip": ("504b0304", "504b0506", "504b0708"),
    ".class": ("cafebabe",),
    ".png": ("89504e47",),
    ".jpg": ("ffd8ff",),
    ".jpeg": ("ffd8ff",),
    ".gif": ("47494638",),
    ".pdf": ("25504446",),
    ".mp3": ("494433", "fffb", "fff3", "fff2", "fffa"),
    ".txt": (),  # anything except executables/archives (handled in analysis)
}
#: header prefix → real type label.
MAGIC_TYPES: tuple[tuple[str, str], ...] = (
    ("4d5a", "Windows executable (MZ)"),
    ("7f454c46", "ELF executable"),
    ("cafebabe", "Java class"),
    ("504b0304", "ZIP/JAR archive"),
    ("526172211a07", "RAR archive"),
    ("377abcaf271c", "7-Zip archive"),
    ("89504e47", "PNG image"),
    ("ffd8ff", "JPEG image"),
    ("25504446", "PDF document"),
    ("47494638", "GIF image"),
    ("494433", "MP3 audio"),
)

# ---------------------------------------------------------------------------
# Services, hosts, event logs
# ---------------------------------------------------------------------------

#: Services whose state matters for forensics. value = severity when the
#: service is stopped/disabled (policy warning vs. context).
FORENSIC_SERVICES: dict[str, str] = {
    "EventLog": "detect",
    "PcaSvc": "warning",
    "DPS": "warning",
    "bam": "warning",
    "SysMain": "info",
    "DiagTrack": "info",
    "Schedule": "info",
    "DcomLaunch": "info",
}

#: Domains whose redirection in the hosts file indicates tampering.
HOSTS_PROTECTED_DOMAINS = (
    "anticheat.ac", "sessionserver.mojang.com", "authserver.mojang.com", "api.minecraftservices.com",
    "api.mojang.com", "modrinth.com", "api.modrinth.com",
)

#: Main classes of legitimate Minecraft launches/version JSONs.
KNOWN_MAIN_CLASSES = (
    "net.minecraft.client.main.Main", "net.minecraft.launchwrapper.Launch", "net.fabricmc.loader.impl.launch.knot.KnotClient",
    "net.fabricmc.loader.launch.knot.KnotClient", "org.quiltmc.loader.impl.launch.knot.KnotClient",
    "cpw.mods.modlauncher.Launcher", "cpw.mods.bootstraplauncher.BootstrapLauncher", "net.minecraftforge.bootstrap.ForgeBootstrap",
    "net.neoforged.fml.startup.Client", "io.github.zekerzhayard.forgewrapper.installer.Main", "com.mojang.rubydung.RubyDung",
    "net.minecraft.client.Minecraft", "net.minecraft.client.MinecraftApplet", "com.mojang.minecraft.MinecraftApplet",
    "optifine.InstallerFrame",
)

#: Library folders inside a game directory that belong to cheats/banned tools.
GAME_LIBRARY_MARKERS: dict[str, tuple[str, str]] = {
    "libraries/com/github/ImpactDevelopment": ("Impact client libraries", "detect"),
    "libraries/cabaletta": ("Baritone libraries", "detect"),
    "libraries/net/minecraftxray": ("X-Ray libraries", "warning"),
}

#: Folders a client creates under its working directory (the game folder, or
#: the folder its jar was started from): exact evidence of that client.
#: Doomsday's loader caches its downloads in "doomsday".
CLIENT_FOLDERS: dict[str, str] = {"doomsday": "Doomsday"}
