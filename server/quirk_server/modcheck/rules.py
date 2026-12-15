"""Detection rules for the mod check, kept as data so they can be tuned
(e.g. after a false-positive review) without touching the checker.

Levels follow :mod:`quirk_server.report`: ``detect`` (confirmed / no-FP:
flags the scan on its own), ``warning`` (suspicious, needs a human look),
``info`` (context). Only hash-DB hacks, moderator overrides, exact cheat
package paths and strong cheat-client names in a jar's *own metadata* reach
``detect``.

Any change to the tables below changes :data:`RULESET_VERSION`, which
invalidates cached rule results (see :mod:`.cache`).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import astuple, dataclass
from functools import lru_cache
from pathlib import Path

from ..report import severity_rank
from .names import (
    ALLOW_MODIDS,
    BANNED_UTILITY,
    CHEAT_CLIENT,
    CORROBORATING,
    NAME_RULES,
    NEGATIVE,
    STRONG,
    WEAK,
    brand_tokens,
    parse_name,
)

#: Bump for behaviour changes in the checker code that the tables below do
#: not capture.
ANALYZER_REVISION = 3

INFO, WARNING, DETECT = "info", "warning", "detect"
LEVELS = (INFO, WARNING, DETECT)
_LEVEL_RANK = {lv: i for i, lv in enumerate(LEVELS)}


def level_rank(level: str | None) -> int:
    return _LEVEL_RANK.get(level or "", -1)


def max_level(levels) -> str | None:
    best = None
    for lv in levels:
        if level_rank(lv) > level_rank(best):
            best = lv
    return best


def downgrade(level: str) -> str:
    return LEVELS[max(0, _LEVEL_RANK[level] - 1)]


def report_severity(level: str) -> str:
    """Maps a rule level to a severity accepted by the installed report model
    (``detect`` falls back to ``critical`` on the older four-level model)."""
    if severity_rank(level) >= 0:
        return level
    return {"detect": "critical"}.get(level, level)


# ---------------------------------------------------------------------------
# Code package signatures (matched against zip entry names returned by the
# agent for the spec's ``entry_hints``)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PackageSig:
    #: Lower-case, ``/``-separated path prefix.
    prefix: str
    display: str
    category: str
    #: ``True``: the entry must *start* with the prefix (jar root).
    #: ``False``: may also appear relocated/shaded deeper in the tree.
    anchored: bool
    level: str


C, U = CHEAT_CLIENT, BANNED_UTILITY

PACKAGE_SIGNATURES: tuple[PackageSig, ...] = (
    # Cheat clients. Brand-specific paths: a legitimate mod never ships them,
    # so even a path that a client no longer uses can only be a dead rule,
    # never a false positive.
    PackageSig("net/ccbluex/liquidbounce/", "LiquidBounce", C, False, DETECT),
    PackageSig("meteordevelopment/meteorclient/", "Meteor Client", C, False, DETECT),
    PackageSig("net/wurstclient/", "Wurst", C, False, DETECT),
    PackageSig("org/bleachhack/", "BleachHack", C, False, DETECT),
    PackageSig("bleach/hack/", "BleachHack", C, True, DETECT),
    PackageSig("me/zeroeightsix/kami/", "KAMI", C, False, DETECT),
    PackageSig("org/kamiblue/client/", "KAMI Blue", C, False, DETECT),
    PackageSig("com/lambda/client/", "Lambda", C, True, DETECT),
    PackageSig("me/rigamortis/seppuku/", "Seppuku", C, False, DETECT),
    PackageSig("me/ionar/salhack/", "SalHack", C, False, DETECT),
    PackageSig("me/earth/earthhack/", "3arthh4ck", C, False, DETECT),
    PackageSig("org/rusherhack/", "RusherHack", C, False, DETECT),
    PackageSig("thunder/hack/", "ThunderHack", C, True, DETECT),
    PackageSig("me/deftware/aristois/", "Aristois", C, False, DETECT),
    PackageSig("me/deftware/client/framework/", "Aristois (EMC framework)", C, True, WARNING),
    PackageSig("net/futureclient/", "Future", C, False, DETECT),
    PackageSig("net/impactclient/", "Impact", C, False, DETECT),
    PackageSig("cc/novoline/", "Novoline", C, False, DETECT),
    # Mods that count as cheats (see CHEAT_MODS). Anchored at the jar root.
    PackageSig("baritone/", "Baritone", C, True, DETECT),
    PackageSig("net/xolt/freecam/", "Freecam", C, True, DETECT),
    # Utilities many servers ban. Anchored at the jar root: legitimate mods
    # shade parts of them (XaeroPlus ships xaeroplus/shadow/kaptainwutax/...).
    # Verified against the published jars where they are on Modrinth.
    PackageSig("fi/dy/masa/tweakeroo/", "Tweakeroo", U, True, WARNING),
    PackageSig("kaptainwutax/seedcracker", "SeedCrackerX", U, True, WARNING),
    PackageSig("net/earthcomputer/clientcommands/", "clientcommands", U, True, WARNING),
    PackageSig("io/github/itzispyder/clickcrystals/", "ClickCrystals", U, True, WARNING),
)

#: Mods that are not cheat clients but count as cheats: their purpose is an
#: unfair advantage (seeing through walls / remote viewing, automated play).
#: A genuine release (hash DB ``normal``, published on Modrinth) is still a
#: cheat: verification never lowers these.
CHEAT_MODS: frozenset[str] = frozenset({"Freecam", "Baritone"})

#: ``(compact, mode)`` of distinctive cheat-client brands, searched inside
#: entry paths. In a *directory* segment (``ru/nursultan/...``,
#: ``assets/wexside/...``) the hit is treated like a package path; in a file
#: name only, as a warning. ``csub`` brands match inside a segment, ``token``
#: brands only as whole tokens of it.
BRAND_TOKENS: tuple[tuple[str, str], ...] = brand_tokens(6)

# ---------------------------------------------------------------------------
# Cheat-module class names (KillAura.class, TriggerBot.class, ...)
# ---------------------------------------------------------------------------

MODULE_NAMES: tuple[str, ...] = (
    "killaura", "aimassist", "aimbot", "triggerbot", "crystalaura", "autocrystal", "anchoraura", "bedaura",
    "antiknockback", "autoclicker", "clickgui", "nofall", "fastplace", "noslow", "speedmine", "autototem",
    "elytrafly",
)
#: ``KillAuraModule.class`` counts as ``killaura``.
MODULE_SUFFIXES: tuple[str, ...] = ("", "module", "mod", "hack", "feature", "impl")
#: Distinct module names needed before the heuristic raises a warning.
MODULE_MIN_DISTINCT = 3
#: Zip entries that mark a server plugin (anti-cheat plugins name their
#: checks after cheat modules).
#: Package folders whose *direct* entries are a cheat although real libraries
#: use their subfolders: Doomsday's loader keeps single-letter classes and its
#: encrypted payload directly in ``net/java/`` (JInput is ``net/java/games/``).
ROOT_PACKAGE_TRAPS: tuple[tuple[str, str], ...] = (("net/java/", "Doomsday"),)

PLUGIN_MARKERS: tuple[str, ...] = ("plugin.yml", "paper-plugin.yml", "bungee.yml", "velocity-plugin.json")

# ---------------------------------------------------------------------------
# Popular mods: a jar that claims to be one of these but whose exact file is
# unknown to both the hash DB and Modrinth may be a disguised cheat.
# Only mods that publish every release on Modrinth (so a genuine file is
# always found there) belong here.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PopularMod:
    display: str
    mod_ids: tuple[str, ...]
    #: Compact display names that count as a claim.
    names: tuple[str, ...]
    #: Code package prefixes every genuine build has (empty: not checked).
    packages: tuple[str, ...] = ()


POPULAR_MODS: tuple[PopularMod, ...] = (
    PopularMod("Sodium", ("sodium",), ("sodium",), ("net/caffeinemc/mods/sodium/", "me/jellysquid/mods/sodium/")),
    PopularMod("Lithium", ("lithium",), ("lithium",), ("net/caffeinemc/mods/lithium/", "me/jellysquid/mods/lithium/")),
    PopularMod("Iris", ("iris",), ("iris", "irisshaders"), ("net/irisshaders/iris/", "net/coderbot/iris/")),
    PopularMod("Mod Menu", ("modmenu",), ("modmenu",), ("com/terraformersmc/modmenu/", "io/github/prospector/modmenu/")),
    PopularMod("Fabric API", ("fabric-api", "fabric"), ("fabricapi",)),
    PopularMod("Xaero's Minimap", ("xaerominimap",), ("xaerosminimap",), ("xaero/",)),
    PopularMod("Xaero's World Map", ("xaeroworldmap",), ("xaerosworldmap",), ("xaero/",)),
    PopularMod("Indium", ("indium",), ("indium",)),
    PopularMod("ImmediatelyFast", ("immediatelyfast",), ("immediatelyfast",)),
    PopularMod("FerriteCore", ("ferritecore",), ("ferritecore",)),
    PopularMod("Entity Culling", ("entityculling",), ("entityculling",)),
    PopularMod("Krypton", ("krypton",), ("krypton",)),
    PopularMod("Sodium Extra", ("sodium-extra", "sodium_extra"), ("sodiumextra",)),
    PopularMod("Reese's Sodium Options", ("reeses-sodium-options", "reeses_sodium_options"), ("reesessodiumoptions",)),
    PopularMod("Zoomify", ("zoomify",), ("zoomify",)),
    PopularMod("Dynamic FPS", ("dynamic_fps", "dynamicfps"), ("dynamicfps",)),
    PopularMod("BetterF3", ("betterf3",), ("betterf3",)),
    PopularMod("Continuity", ("continuity",), ("continuity",)),
    PopularMod("LambDynamicLights", ("lambdynlights",), ("lambdynamiclights",)),
    PopularMod("More Culling", ("moreculling",), ("moreculling",)),
)

# ---------------------------------------------------------------------------
# Jar-in-jar: nested jars in these folders are normal (Fabric/Quilt
# META-INF/jars, (Neo)Forge JarJar META-INF/jarjar, ...).
# ---------------------------------------------------------------------------

JIJ_PREFIXES: tuple[str, ...] = (
    "meta-inf/jars/", "meta-inf/jarjar/", "meta-inf/jar-jar/", "meta-inf/embeddedjars/", "meta-inf/libraries/",
    "meta-inf/versions/",
)

# ---------------------------------------------------------------------------
# Policy rules
# ---------------------------------------------------------------------------

#: Xaero's Minimap at or above this version (25.3.0, Dec 2025: server-enforced
#: config profiles) is reported as an info fact: radar and cave mode depend on
#: the server profile. Identified by mod id only.
XAERO_MIN_VERSION: tuple[int, int, int] = (25, 3, 0)
XAERO_MOD_IDS: tuple[str, ...] = ("xaerominimap",)

# ---------------------------------------------------------------------------
# Levels
# ---------------------------------------------------------------------------

#: (category, strength) -> where the text came from -> level (``None`` = ignore).
#: ``mod_id``/``name``/``main_class``: the jar's own metadata; ``file``: its
#: file name or parent folder; ``nested``: names of embedded jars;
#: ``archive``: names of archives/jars inside archives; ``package_dir`` /
#: ``class_name``: zip entry paths; ``modrinth``: the Modrinth project the
#: exact file belongs to; ``authors``: metadata authors.
NAME_LEVELS: dict[tuple[str, str], dict[str, str | None]] = {
    (CHEAT_CLIENT, STRONG): {
        "mod_id": DETECT, "name": DETECT, "main_class": DETECT, "package_dir": DETECT,
        "class_name": WARNING, "authors": WARNING, "file": WARNING, "nested": WARNING, "archive": WARNING,
        "modrinth": INFO,
    },
    (CHEAT_CLIENT, WEAK): {
        "mod_id": WARNING, "name": WARNING, "main_class": WARNING, "package_dir": WARNING,
        "class_name": INFO, "authors": None, "file": INFO, "nested": INFO, "archive": INFO,
        "modrinth": INFO,
    },
    (BANNED_UTILITY, STRONG): {
        "mod_id": WARNING, "name": WARNING, "main_class": WARNING, "package_dir": WARNING,
        "class_name": None, "authors": None, "file": WARNING, "nested": INFO, "archive": INFO,
        "modrinth": WARNING,
    },
    (BANNED_UTILITY, WEAK): {
        "mod_id": INFO, "name": INFO, "main_class": INFO, "package_dir": INFO,
        "class_name": None, "authors": None, "file": INFO, "nested": None, "archive": None,
        "modrinth": INFO,
    },
}

#: Heuristics outside the name table.
HEURISTIC_LEVELS: dict[str, str] = {
    "zip_broken": WARNING,  # not a readable zip: renamed binary or damaged download
    "spoof": WARNING,  # claims a popular mod, exact file unknown, code packages absent / not checkable
    "spoof_fork": INFO,  # claims a popular mod, exact file unknown, but its code packages are present
    "impersonation": WARNING,  # file named exactly like a popular mod, metadata of an unrelated one
    "rename_mismatch": INFO,  # file name unrelated to the mod's metadata ("name mismatch")
    "double_extension": INFO,  # x.jar.jar (table note: only escalates other signals)
    "invisible_name": WARNING,  # zero-width / filler characters in the file name (names.invisible_chars)
    "nested_nonstandard": INFO,  # embedded jar outside the jar-in-jar folders (table note)
    "module_names": WARNING,  # >= MODULE_MIN_DISTINCT cheat-module class names
    "module_names_plugin": INFO,  # same inside a server plugin (anti-cheat)
    "no_metadata": INFO,  # classes but no mod metadata (table note only)
    "xaero": INFO,  # policy fact, never a flag
    "truncated": WARNING,  # jar cap reached: could hide jars
}


def name_level(category: str, strength: str, field: str) -> str | None:
    return NAME_LEVELS.get((category, strength), {}).get(field)


# ---------------------------------------------------------------------------
# Zip structure evidence from the agent's jar-in-jar walk
# (crates/agent/src/tasks/ziptree.rs, docs/nested-jars.md). Evaluated per scan
# (the level depends on where the jar lies), never cached.
# ---------------------------------------------------------------------------

#: Deliberate zip-bomb structures: no build tool produces them, a jar only has
#: them when someone crafted it to stall or crash archive scanners.
BOMB_DELIBERATE: frozenset[str] = frozenset({"overlapping_entries", "recursive_archive", "duplicate_fanout"})
#: Bomb-like or anti-analysis structures that a damaged or very unusual file
#: could also show.
BOMB_SUSPICIOUS: frozenset[str] = frozenset(
    {"hidden_local_entries", "header_mismatch", "inflate_ratio", "declared_entry", "declared_total", "deep_nesting",
     "too_many_entries"}
)
#: Table notes only (legit tools produce them, or another rule already covers it).
BOMB_NOTES: frozenset[str] = frozenset(
    {"header_size_mismatch", "crc_mismatch", "declared_impossible", "entry_count_mismatch", "duplicate_names"}
)
#: The agent stopped descending (a budget was reached): a coverage fact.
NESTED_BUDGET_STOPS: frozenset[str] = frozenset(
    {"budget_bytes", "budget_entries", "budget_archives", "budget_time", "budget_nodes", "entry_too_large"}
)
#: (level when the jar lies in a game folder, level elsewhere). Inside a game
#: folder the game loads the jar, so a bomb there is anti-forensics against
#: the screenshare; in Downloads it may be a curiosity or a test file.
BOMB_LEVELS: dict[str, tuple[str, str]] = {"deliberate": (DETECT, WARNING), "suspicious": (WARNING, INFO)}
#: Path segments (lower-case) that mark a game / launcher folder.
GAME_DIR_MARKERS: frozenset[str] = frozenset(
    {"mods", "coremods", "versions", ".minecraft", "minecraft", "instances", "modpacks", "profiles", "user-mods",
     ".tlauncher", ".technic", ".feather", ".lunarclient", "modrinthapp", "com.modrinth.theseus", "prismlauncher",
     "polymc", "multimc", "curseforge", "atlauncher", "gdlauncher", "gdlauncher_carbon", "hmcl", ".hmcl", ".legacyfabric"}
)


# ---------------------------------------------------------------------------
# Popular mods for the impersonation signal: top-2000 Modrinth mods by
# downloads (slug, title) plus real mod ids (data/popular_mods.json).
# ---------------------------------------------------------------------------

POPULAR_DATA_FILE = Path(__file__).with_name("data") / "popular_mods.json"
#: Identities shorter than this are not used (too generic).
POPULAR_MIN_IDENTITY = 3


@lru_cache(maxsize=1)
def popular_identities() -> dict[str, str]:
    """``identity -> display name`` of popular mods (slug, title and mod ids)."""
    out: dict[str, str] = {}
    try:
        rows = json.loads(POPULAR_DATA_FILE.read_text(encoding="utf-8")).get("mods", [])
    except (OSError, ValueError):
        rows = []
    for slug, title, mod_ids in rows:
        display = title or slug
        for name in (slug, title, *mod_ids):
            if not name:
                continue
            for ident in parse_name(name).identities:
                if len(ident) >= POPULAR_MIN_IDENTITY:
                    out.setdefault(ident, display)
    # OptiFine release names: "OptiFine_1.16.5_HD_U_G8"
    for ident in ("optifinehd", "optifinehdu"):
        out.setdefault(ident, "OptiFine")
    return out


# ---------------------------------------------------------------------------
# Ruleset version
# ---------------------------------------------------------------------------


def _ruleset_version() -> str:
    h = hashlib.sha256()
    parts = (
        ANALYZER_REVISION,
        [astuple(r) for r in NAME_RULES],
        [astuple(p) for p in PACKAGE_SIGNATURES],
        ROOT_PACKAGE_TRAPS,
        sorted(CHEAT_MODS),
        BRAND_TOKENS,
        MODULE_NAMES,
        MODULE_SUFFIXES,
        MODULE_MIN_DISTINCT,
        PLUGIN_MARKERS,
        [astuple(p) for p in POPULAR_MODS],
        JIJ_PREFIXES,
        XAERO_MIN_VERSION,
        XAERO_MOD_IDS,
        sorted(NEGATIVE),
        sorted(CORROBORATING),
        sorted(ALLOW_MODIDS),
        sorted((k, sorted(v.items(), key=lambda kv: kv[0])) for k, v in NAME_LEVELS.items()),
        sorted(HEURISTIC_LEVELS.items()),
    )
    h.update(repr(parts).encode())
    return f"{ANALYZER_REVISION}-{h.hexdigest()[:12]}"


#: Identifies the rules that produced a cached result.
RULESET_VERSION: str = _ruleset_version()
