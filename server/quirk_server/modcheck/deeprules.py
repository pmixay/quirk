"""Data for the deep (bytes-level) jar analysis in :mod:`.deep`, kept apart
so it can be tuned after a false-positive review without touching code.

Every table here is part of :data:`DEEP_VERSION`: a change invalidates the
cached deep results (they are recomputed from the stored bytes).

Levels follow :mod:`quirk_server.report` and the project rule that every
finding stands on its own: ``detect`` only for evidence a legit mod never
carries (a cheat client's own domain or package, cheat strings in native
code), ``warning`` for strong but explainable signals, ``info`` for context.
False-positive measurements: docs/mod-upload.md.
"""

from __future__ import annotations

import hashlib

from . import rules

#: Bump for behaviour changes in :mod:`.deep` the tables do not capture.
DEEP_REVISION = 3

INFO, WARNING, DETECT = rules.INFO, rules.WARNING, rules.DETECT

# ---------------------------------------------------------------------------
# Cheat-client websites, auth and licensing hosts. Matched as a host (exact
# or a subdomain) in string literals. Only hosts that belong to a cheat
# client and nothing else.
# ---------------------------------------------------------------------------

CHEAT_DOMAINS: dict[str, str] = {
    "liquidbounce.net": "LiquidBounce",
    "ccbluex.net": "LiquidBounce",
    "meteorclient.com": "Meteor Client",
    "wurstclient.net": "Wurst",
    "vape.gg": "Vape",
    "doomsdayclient.com": "Doomsday",
    "cortexclient.com": "Cortex",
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
    "stubborn.website": "MP3/PNG hitboxes",
}

#: Hardcoded Discord webhooks: how session stealers send tokens out.
WEBHOOK_RE = r"discord(?:app)?\.com/api/webhooks/\d{5,}/[\w-]{20,}"

# ---------------------------------------------------------------------------
# Cheat-module names as whole string literals ("KillAura", "Kill Aura",
# "auto_crystal"): a cheat client registers its modules by display name, so
# its strings carry the list even when class names are obfuscated.
# Normalised: lower case, spaces / dashes / underscores removed. Generic
# words that legit mods use as settings (speed, timer, step, reach,
# velocity, fly, sprint) are deliberately absent.
# ---------------------------------------------------------------------------

MODULE_LITERALS: frozenset[str] = frozenset(rules.MODULE_NAMES) | frozenset({
    "hitboxes", "scaffold", "criticals", "autoarmor", "chestesp", "nuker", "antibot", "wtap", "superknockback",
    "autopot", "fastbow", "aimbot", "killaura", "crystalaura", "autoanchor", "bowaimbot", "silentaim", "antiaim",
    "autoclicker", "triggerbot", "reachhack", "nametags", "storageesp", "playeresp", "autosoup", "legitaura",
})
#: Distinct module names before the check reports.
MODULE_LITERAL_MIN = 4

# ---------------------------------------------------------------------------
# Runtime code loading, native loading, instrumentation (method references).
# ---------------------------------------------------------------------------

#: Method names that define a class from bytes; matched with a ``[B`` or
#: ``ByteBuffer`` parameter, whatever the owner (a ClassLoader subclass calls
#: its inherited ``defineClass``).
DEFINE_CLASS_METHODS: frozenset[str] = frozenset({
    "defineClass", "defineClass0", "defineClass1", "defineClass2", "defineAnonymousClass", "defineHiddenClass",
    "defineHiddenClassWithClassData",
})
#: ``(owner, method)`` that fetch data over the network.
URL_FETCH: frozenset[tuple[str, str]] = frozenset({
    ("java/net/URL", "openStream"), ("java/net/URL", "openConnection"), ("java/net/URLConnection", "getInputStream"),
    ("java/net/HttpURLConnection", "getInputStream"), ("javax/net/ssl/HttpsURLConnection", "getInputStream"),
    ("java/net/http/HttpClient", "send"), ("java/net/http/HttpClient", "sendAsync"), ("okhttp3/Call", "execute"),
    ("org/apache/http/client/HttpClient", "execute"), ("java/net/Socket", "getInputStream"),
})
JNI_LOAD: frozenset[tuple[str, str]] = frozenset({
    ("java/lang/System", "load"), ("java/lang/System", "loadLibrary"), ("java/lang/Runtime", "load"),
    ("java/lang/Runtime", "loadLibrary"),
})
INSTRUMENTATION: frozenset[str] = frozenset({"addTransformer", "retransformClasses", "redefineClasses"})
#: Encrypted class payloads: extensionless entries this big that look random
#: (bits per byte) in a jar whose own code defines classes from bytes.
PAYLOAD_MIN_BYTES = 64 * 1024
PAYLOAD_MIN_ENTROPY = 7.6
#: Entry points of this many different loaders at once (Fabric, Forge, old
#: Forge, ModLoader, LabyMod addon, Java agent, java -jar) make it a detect.
PAYLOAD_MIN_ENTRY_KINDS = 4

AGENT_ATTRIBUTES: tuple[str, ...] = ("Premain-Class", "Agent-Class", "Launcher-Agent-Class")

#: Packages of Minecraft itself (references to them = code that runs against the game).
MC_PREFIXES: tuple[str, ...] = ("net/minecraft/", "com/mojang/blaze3d/")
#: SRG / intermediary member names used with reflection.
MC_MEMBER_RE = r"^(?:field|func|method|comp)_\d+(?:_[a-zA-Z]+_?)?$"

# ---------------------------------------------------------------------------
# Mixin targets. Supporting evidence only: plenty of legit mods mix into
# these classes too. Official (Mojang), Yarn, MCP and intermediary names.
# ---------------------------------------------------------------------------

#: Attacks, block breaking and interactions.
COMBAT_TARGETS: frozenset[str] = frozenset({
    "net/minecraft/client/multiplayer/MultiPlayerGameMode", "net/minecraft/client/network/ClientPlayerInteractionManager",
    "net/minecraft/client/multiplayer/PlayerControllerMP", "net/minecraft/class_636",
    "net/minecraft/network/protocol/game/ServerboundInteractPacket", "net/minecraft/network/packet/c2s/play/PlayerInteractEntityC2SPacket",
    "net/minecraft/network/play/client/CPacketUseEntity", "net/minecraft/network/play/client/C02PacketUseEntity", "net/minecraft/class_2824",
})
#: Knockback packets: the classic anti-knockback ("velocity") hook.
KNOCKBACK_TARGETS: frozenset[str] = frozenset({
    "net/minecraft/network/protocol/game/ClientboundSetEntityMotionPacket", "net/minecraft/network/packet/s2c/play/EntityVelocityUpdateS2CPacket",
    "net/minecraft/network/play/server/SPacketEntityVelocity", "net/minecraft/network/play/server/S12PacketEntityVelocity",
    "net/minecraft/class_2743",
    "net/minecraft/network/protocol/game/ClientboundExplodePacket", "net/minecraft/network/packet/s2c/play/ExplosionS2CPacket",
    "net/minecraft/network/play/server/SPacketExplosion", "net/minecraft/network/play/server/S27PacketExplosion",
    "net/minecraft/class_2664",
})

# ---------------------------------------------------------------------------
# Obfuscation. Warning or info only: paid legit mods obfuscate too.
# (needle, display, level, where): where = "manifest" (only MANIFEST.MF) or
# "any" (manifest and constant pools); needles are matched case-insensitively.
# ---------------------------------------------------------------------------

OBFUSCATORS: tuple[tuple[str, str, str, str], ...] = (
    # commercial obfuscators also used by legit paid mods
    ("allatori obfuscator", "Allatori", INFO, "any"),
    ("allatori.com", "Allatori", INFO, "any"),
    ("zelix klassmaster", "Zelix KlassMaster", INFO, "any"),
    ("licel stringer", "Stringer", INFO, "any"),
    ("dasho", "DashO", INFO, "manifest"),
    ("yguard", "yGuard", INFO, "manifest"),
    # free / cracked obfuscators favoured by cheat clients
    ("allatorixdemo", "Allatori (demo build)", WARNING, "any"),
    ("skidfuscator", "Skidfuscator", WARNING, "any"),
    ("paramorphism", "Paramorphism", WARNING, "any"),
    ("branchlock", "Branchlock", WARNING, "any"),
    ("qprotect", "qProtect", WARNING, "any"),
    ("binscure", "Binscure", WARNING, "any"),
    ("radioegor146", "native-obfuscator (Java code compiled to a DLL)", WARNING, "any"),
    ("itzsomebody", "Radon", WARNING, "any"),
    ("radon", "Radon", WARNING, "manifest"),
    ("bozar", "Bozar", WARNING, "manifest"),
    ("caesium", "Caesium", WARNING, "manifest"),
)
#: Memory signatures handled as obfuscation markers here (their memory level
#: is higher, but obfuscation alone stays a warning in jars).
OBFUSCATION_SIGNATURE_CLIENTS: frozenset[str] = frozenset({
    "Allatori demo obfuscation", "Allatori obfuscation", "jar-to-dll converter",
})
JAVA_KEYWORDS: frozenset[str] = frozenset(
    "abstract assert boolean break byte case catch char class const continue default do double else enum extends final "
    "finally float for goto if implements import instanceof int interface long native new package private protected "
    "public return short static strictfp super switch synchronized this throw throws transient try void volatile "
    "while true false null var record yield".split()
)
#: Share of classes with confusing names (IlIlIl, keywords, non-ASCII) for
#: "heavily obfuscated" (and the minimum count).
CONFUSING_SHARE, CONFUSING_MIN = 0.25, 10
#: Share of classes with one- or two-letter names (ProGuard style).
SHORT_SHARE, SHORT_MIN = 0.5, 20
#: Entries named ``.class`` that are not class files (encrypted code).
BAD_CLASS_MIN = 3

#: Metadata files that make a jar a mod / plugin / launcher addon.
METADATA_FILES: tuple[str, ...] = (
    "fabric.mod.json", "quilt.mod.json", "meta-inf/mods.toml", "meta-inf/neoforge.mods.toml", "mcmod.info",
    "plugin.yml", "paper-plugin.yml", "bungee.yml", "velocity-plugin.json", "litemod.json", "riftmod.json",
    "addon.json",
)


def _version() -> str:
    h = hashlib.sha256()
    h.update(repr((
        DEEP_REVISION, sorted(CHEAT_DOMAINS.items()), WEBHOOK_RE, sorted(MODULE_LITERALS), MODULE_LITERAL_MIN,
        sorted(DEFINE_CLASS_METHODS), sorted(URL_FETCH), sorted(JNI_LOAD), sorted(INSTRUMENTATION), AGENT_ATTRIBUTES,
        MC_PREFIXES, MC_MEMBER_RE, sorted(COMBAT_TARGETS), sorted(KNOCKBACK_TARGETS), OBFUSCATORS,
        sorted(OBFUSCATION_SIGNATURE_CLIENTS), CONFUSING_SHARE, CONFUSING_MIN, SHORT_SHARE, SHORT_MIN, BAD_CLASS_MIN,
        METADATA_FILES, PAYLOAD_MIN_BYTES, PAYLOAD_MIN_ENTROPY, PAYLOAD_MIN_ENTRY_KINDS,
    )).encode())
    return f"{DEEP_REVISION}-{h.hexdigest()[:10]}"


def deep_version() -> str:
    """Identifies the rules behind a cached deep result: these tables, the
    mod-check ruleset (package signatures, brands, module names) and the
    memory signatures."""
    from .. import signatures as sig

    s = hashlib.sha256(repr([(m.pattern, m.client, m.severity, m.code_severity, m.exact, m.min_count, m.group)
                             for m in sig.MEMORY_SIGNATURES] + [list(sig.DLL_SIGNATURES)]).encode()).hexdigest()[:8]
    return f"{_version()}-{rules.RULESET_VERSION}-{s}"


DEEP_VERSION: str = deep_version()
