"""Red-name matcher: cheat-client / banned-utility names in jar, mod and file names.

Implements the matching recommended by ``docs/modcheck-fp-analysis.md`` (§3)
and is regression-tested against ``server/tests/fp_corpus``.

Two entry points:

* :func:`match_jar` -- a jar's file name, metadata name and mod id together.
  Corroborating words, anti-cheat words and the mod-id allowlist look at all
  three names.
* :func:`match_names` -- a single text (an executable name from BAM /
  Prefetch / USN, a nested jar name, ...), for reuse by other analyzers.

Every entry of :data:`quirk_server.rednames.RED_NAMES` is classified below
(category, match mode, severity), plus a few additions. The table is data:
tune it without touching the matcher.

Normalisation: URL-decode file names; strip ``.jar`` (repeated), `` (1)``,
``- Copy``; drop apostrophes; split on punctuation, camelCase and
letter/digit boundaries; lower-case. ``compact`` joins all tokens.
``identity`` drops numbers, single letters glued to numbers (``v1``,
``1.20.x``), release words, loader words (unless first: ``fabric-api``,
``ForgeHax``) and ``client``/``mod``/``edition``/``the``.

Match modes:

``csub``    ``compact(entry) in compact(name)``: long, collision-free brand names.
``token``   a run of adjacent name tokens concatenates to ``compact(entry)``.
``exact``   ``identity(name) == identity(entry)``, or the mod id equals the
            entry (optionally + ``client``/``mod``).
``strict``  ``exact``, or the entry right next to a corroborating word
            (client, hack, recode, nextgen, ...). Ordinary words used as client
            names: the verdict is the category only when a corroborating word
            (or a cheat package signature) is present, otherwise ``review``.
``review``  ordinary words that no specific cheat could be tied to: matched
            like ``strict`` but only ever give a ``review`` hint.

Any anti-cheat word in the names (anti, detect, snitch, fake, no, ...) or an
allowlisted mod id downgrades a hit to ``review``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

from ..rednames import RED_NAMES

CHEAT_CLIENT = "cheat_client"
BANNED_UTILITY = "banned_utility"
REVIEW = "review"
CATEGORIES = (CHEAT_CLIENT, BANNED_UTILITY)
VERDICT_RANK = {REVIEW: 0, BANNED_UTILITY: 1, CHEAT_CLIENT: 2}

STRONG = "strong"
WEAK = "weak"

CSUB = "csub"
TOKEN = "token"
EXACT = "exact"
STRICT = "strict"
REVIEW_ONLY = "review"
OFF = "off"
MODES = (CSUB, TOKEN, EXACT, STRICT, REVIEW_ONLY, OFF)
# Backwards-compatible alias (the first version called csub "substring").
SUBSTRING = CSUB

SEVERITIES = ("high", "medium", "low", "info")

#: Words that turn an ordinary-word client name into a client.
CORROBORATING = frozenset({"client", "hack", "hacks", "cheat", "cheats", "recode", "nextgen", "crack", "cracked", "ghost"})
#: Anti-cheat context: "AntiXray", "Xray Snitch", "MeteorDetect", "Fake VapeV4".
NEGATIVE = frozenset(
    {
        "anti", "detect", "detector", "detection", "snitch", "blocker", "kick", "ban", "fake", "not", "no",
        "disable", "disabler", "shield", "guard", "protect", "protection", "checker", "remover", "removed",
    }
)
#: Legit mods whose name is identical to an entry (review hint instead of a verdict).
ALLOW_MODIDS = frozenset(
    {
        "boatstepup", "boat_step_up",  # Boat Step Up
        "mr_x_rayworld",  # X-Ray World Generation datapack
        "rexray",  # Re:X-ray And Super Tools (item mod)
        "meteordetect", "inertiaanticheat", "antixray", "anti_xray", "antifreecam",  # anti-cheat mods
        "nicewurst",  # Wurst fork without the cheat modules
        "freecam_spectator",  # server-side spectator toggle
    }
)
# "elytraswap" is deliberately absent: the banned Elytra Swap mod and the
# End-ship loot mod share that id.

RELEASE_WORDS = frozenset(
    {"alpha", "beta", "pre", "rc", "release", "snapshot", "build", "mc", "minecraft", "universal", "dev", "final",
     "stable", "nightly", "hotfix"}
)
LOADER_WORDS = frozenset({"fabric", "forge", "neoforge", "neoforged", "quilt", "liteloader", "rift", "babric", "ornithe", "legacyfabric"})
IDENTITY_DROP = frozenset({"client", "mod", "edition", "the"})

_PLACEHOLDER = re.compile(r"^\$\{.*\}$")
_PLACEHOLDER_VALUES = frozenset({"examplemod", "modid", "template", "examplemodid", "mymod"})


def is_placeholder(value: str | None) -> bool:
    """Unreplaced template metadata (``${name}``, ``Example Mod``, ``modid``)."""
    if not value:
        return False
    v = value.strip()
    return bool(_PLACEHOLDER.match(v)) or re.sub(r"[^a-z]", "", v.lower()) in _PLACEHOLDER_VALUES


@dataclass(frozen=True, slots=True)
class NameRule:
    entry: str
    category: str
    mode: str
    #: high / medium / low / info (docs/modcheck-fp-analysis.md §3.3).
    severity: str
    #: Report name; aliases share one (``nurik`` -> Nursultan).
    display: str
    #: Distinctive client brand, also searched inside zip entry paths.
    brand: bool = False
    #: ``rednames`` for entries of the original list, ``quirk`` for additions.
    source: str = "rednames"

    @property
    def compact(self) -> str:
        return _compact(self.entry)

    @property
    def strength(self) -> str:
        if self.category == CHEAT_CLIENT:
            return STRONG if self.severity == "high" else WEAK
        return STRONG if self.severity in ("high", "medium") else WEAK


@dataclass(frozen=True, slots=True)
class NameHit:
    entry: str
    display: str
    category: str
    strength: str
    mode: str
    severity: str = "high"
    #: ``cheat_client`` / ``banned_utility``, or ``review`` (a human should look; never a flag).
    verdict: str = ""
    #: Why a hit was downgraded to ``review``.
    note: str = ""

    @property
    def is_cheat_client(self) -> bool:
        return self.verdict == CHEAT_CLIENT


@dataclass(frozen=True, slots=True)
class JarNameHit:
    hit: NameHit
    #: ``file``, ``name`` (metadata name) or ``mod_id``.
    field: str
    #: The text that matched (cleaned file name, metadata name or mod id).
    text: str


C, U = CHEAT_CLIENT, BANNED_UTILITY

# entry (lower-case, as in RED_NAMES) -> (category, mode, severity, display[, brand])
_RED_CLASSIFICATION: dict[str, tuple] = {
    "catlean": (C, TOKEN, "high", "Catlean", True),
    "plintus": (C, TOKEN, "high", "Plintus", True),
    "feather": (U, REVIEW_ONLY, "info", "Feather Client"),  # legit PvP client; Feathers, Feather Falling...
    "autototem": (U, CSUB, "high", "AutoTotem"),
    "akrien": (C, TOKEN, "high", "Akrien", True),
    "ares": (C, STRICT, "medium", "Ares"),  # Bountiful Fares, A.R.E.S lore mod
    "aristois": (C, CSUB, "high", "Aristois", True),
    "armor hotswap": (U, CSUB, "low", "Armor Hotswap"),
    "arbuz": (C, TOKEN, "high", "Arbuz"),
    "atomic": (C, REVIEW_ONLY, "low", "Atomic"),
    "autoattack": (U, CSUB, "high", "AutoAttack"),
    "aimbot": (C, TOKEN, "high", "Aimbot"),
    "autoclicky": (C, CSUB, "high", "AutoClicky"),
    "bedrock breaker mode": (U, CSUB, "low", "Bedrock Breaker Mode"),
    "bleachhack": (C, CSUB, "high", "BleachHack", True),
    "betterhitreg": (U, CSUB, "high", "BetterHitReg"),
    "calestial": (C, CSUB, "high", "Celestial", True),
    "celestial": (C, STRICT, "high", "Celestial"),  # Enhanced Celestials, Celestial sky mod
    "celka": (C, TOKEN, "high", "Celka"),
    "chunk copy": (U, CSUB, "medium", "Chunk Copy"),
    "clean cut": (U, CSUB, "low", "Clean Cut"),
    "clientcommands": (U, CSUB, "medium", "clientcommands"),
    "clickcrystals": (U, CSUB, "high", "ClickCrystals"),
    "crystal optimizer": (U, CSUB, "medium", "Crystal Optimizer"),
    "camerautils": (U, CSUB, "low", "Camera Utils"),
    "chest": (U, REVIEW_ONLY, "info", "chest"),  # Iron Chests, Nether Chested; see cheststealer / chest esp
    "cutthrough": (U, CSUB, "low", "Cut Through"),
    "dauntiblyat": (C, CSUB, "high", "DauntiBlyat", True),
    "deadcode": (C, CSUB, "high", "DeadCode"),
    "delta": (C, REVIEW_ONLY, "low", "Delta"),
    "diamond sim": (U, CSUB, "high", "Diamond Sim"),
    "doomsday": (C, STRICT, "medium", "Doomsday"),
    "double hotbar": (U, CSUB, "low", "Double Hotbar"),
    "dreampool": (C, CSUB, "high", "DreamPool", True),
    "elytra swap": (U, CSUB, "low", "Elytra Swap"),
    "elytra hack": (C, CSUB, "high", "Elytra Hack"),
    "entity outliner": (U, CSUB, "high", "Entity Outliner"),
    "entity xray": (C, CSUB, "high", "Entity X-Ray"),
    "expensive": (C, STRICT, "high", "Expensive"),  # "Too Expensive" anvil mods
    "exire": (C, TOKEN, "high", "Exire"),
    "extazyy": (C, TOKEN, "high", "Extazyy", True),
    "feather client": (U, REVIEW_ONLY, "info", "Feather Client"),
    "forge hax": (C, CSUB, "high", "ForgeHax", True),
    "freecam": (U, TOKEN, "medium", "Freecam"),
    "future": (C, STRICT, "high", "Future"),  # Future MC
    "fuzeclient": (C, CSUB, "high", "FuzeClient", True),
    "hakari": (C, TOKEN, "high", "Hakari"),  # also a JJK character: not a brand token
    "hush": (C, REVIEW_ONLY, "low", "Hush"),
    "huzuni": (C, TOKEN, "high", "Huzuni", True),
    "hach": (C, REVIEW_ONLY, "low", "Hach"),
    "impact": (C, STRICT, "high", "Impact"),  # Impactful, Impact Frames
    "infinity": (C, REVIEW_ONLY, "low", "Infinity"),
    "inertia": (C, STRICT, "medium", "Inertia"),  # Inertia! camera mod, Inertia Anti Cheat
    "invmove": (U, TOKEN, "medium", "InvMove"),
    "inventory walk": (U, CSUB, "medium", "Inventory Walk"),
    "inventory profiles next": (U, CSUB, "low", "Inventory Profiles Next"),
    "invtweaks": (U, CSUB, "low", "Inventory Tweaks"),
    "inventorysorter": (U, CSUB, "low", "Inventory Sorter"),
    "jex": (C, EXACT, "high", "Jex"),
    "konas": (C, TOKEN, "high", "Konas"),
    "librarian trade finder": (U, CSUB, "low", "Librarian Trade Finder"),
    "liquidbounce": (C, CSUB, "high", "LiquidBounce", True),
    "lowdurabilityswitcher": (U, CSUB, "low", "Low Durability Switcher"),
    "meteor": (C, STRICT, "high", "Meteor Client"),  # meteorite mods, MeteorDetect
    "minced": (C, TOKEN, "high", "Minced"),  # food word: not a brand token
    "mobhitbox": (U, CSUB, "low", "MobHitbox"),
    "moonhack": (C, CSUB, "high", "MoonHack", True),
    "neverhook": (C, CSUB, "high", "NeverHook", True),
    "nightware": (C, CSUB, "high", "NightWare", True),
    "nodus": (C, TOKEN, "high", "Nodus"),
    "nova": (C, REVIEW_ONLY, "low", "Nova"),
    "nurik": (C, TOKEN, "high", "Nursultan"),
    "nursultan": (C, CSUB, "high", "Nursultan", True),
    "nemo's inventory": (U, CSUB, "low", "Nemo's Inventory Sorting"),
    "ricardo": (C, REVIEW_ONLY, "low", "Ricardo"),
    "richclient": (C, CSUB, "high", "RichClient", True),
    "rogalik": (C, TOKEN, "high", "Rogalik"),
    "rusherhack": (C, CSUB, "high", "RusherHack", True),
    "sacurachorusfind": (C, CSUB, "high", "SacuraChorusFind"),
    "save searcher": (U, CSUB, "low", "Save Searcher"),
    "seed cracker": (U, CSUB, "high", "SeedcrackerX"),
    "sigma": (C, STRICT, "high", "Sigma"),  # meme "sigma" mods
    "skill client": (C, CSUB, "high", "Skill Client"),
    "smart moving": (U, CSUB, "low", "Smart Moving"),
    "squad": (C, REVIEW_ONLY, "low", "Squad"),
    "step up": (U, TOKEN, "medium", "StepUp"),
    "swingthroughgrass": (U, CSUB, "low", "Swing Through Grass"),
    "takker": (C, TOKEN, "high", "Takker"),
    "thunderhack": (C, CSUB, "high", "ThunderHack", True),
    "topkaautobuy": (C, CSUB, "high", "TopkaAutoBuy"),
    "troxill": (C, TOKEN, "high", "Troxill", True),
    "tweakeroo": (U, CSUB, "medium", "Tweakeroo"),
    "topkaautodrop": (C, CSUB, "high", "TopkaAutoDrop"),
    "tool swap": (U, CSUB, "low", "Tool Swap"),
    "vape": (C, STRICT, "medium", "Vape"),
    "venus": (C, REVIEW_ONLY, "low", "Venus"),
    "viaforge": (U, EXACT, "info", "ViaForge"),
    "viabackwards": (U, EXACT, "info", "ViaBackwards"),
    "viaproxy": (U, EXACT, "info", "ViaProxy"),
    "worlddownloader": (U, CSUB, "medium", "World Downloader"),
    "xray": (U, TOKEN, "high", "X-Ray"),
    "zamorozka": (C, CSUB, "high", "Zamorozka", True),
    "mytheria": (C, CSUB, "high", "Mytheria", True),
    "baritone": (U, CSUB, "high", "Baritone"),
    "rivalvisuals": (U, CSUB, "medium", "RivalVisuals"),
    "happyvisuals": (U, CSUB, "medium", "HappyVisuals"),
    "seedcracker": (U, CSUB, "high", "SeedcrackerX"),
    "seedcrackerx": (U, CSUB, "high", "SeedcrackerX"),
    # Unverified intent and a name-identical immersion mod on Modrinth: low.
    "simplevisual": (U, EXACT, "low", "SimpleVisuals"),
    "simplevisuals": (U, EXACT, "low", "SimpleVisuals"),
    "bariton": (U, TOKEN, "high", "Baritone"),
    "wexside": (C, TOKEN, "high", "Wexside", True),
    "invsorter": (U, CSUB, "low", "Inventory Sorter"),
    "inventorytweaks": (U, CSUB, "low", "Inventory Tweaks"),
    "wurst": (C, STRICT, "high", "Wurst"),  # Bratwurst, NiceWurst
    "spacetnttracker": (U, CSUB, "low", "SpaceTNTTracker"),
}

# Additions: the doc's replacements for "chest" and well-known clients from
# the old memory profiles / signatures.py, all collision-free on the corpus.
_EXTRA: dict[str, tuple] = {
    "cheststealer": (U, CSUB, "high", "ChestStealer"),
    "chest esp": (U, CSUB, "high", "Chest ESP"),
    "novoline": (C, CSUB, "high", "Novoline", True),
    "artibal": (C, CSUB, "high", "Artibal", True),
    "nightx": (C, TOKEN, "high", "NightX"),
    "kami blue": (C, CSUB, "high", "KAMI Blue"),
    "salhack": (C, CSUB, "high", "SalHack", True),
    "earthhack": (C, CSUB, "high", "3arthh4ck", True),
    "3arthh4ck": (C, CSUB, "high", "3arthh4ck", True),
    "fdpclient": (C, CSUB, "high", "FDP Client", True),
    "zeusclient": (C, CSUB, "high", "ZeusClient", True),
    "wildclient": (C, CSUB, "high", "WildClient", True),
    "wintware": (C, CSUB, "high", "WintWare", True),
    "archware": (C, CSUB, "high", "ArchWare", True),
    "boberware": (C, CSUB, "high", "BoberWare", True),
    "killaura": (C, TOKEN, "high", "KillAura"),
    "triggerbot": (C, TOKEN, "high", "TriggerBot"),
    "aimassist": (C, TOKEN, "high", "AimAssist"),
}


def _build_rules() -> tuple[NameRule, ...]:
    rules: list[NameRule] = []
    seen: set[str] = set()
    for raw in RED_NAMES:
        entry = raw.strip().lower()
        if not entry or entry in seen:
            continue
        seen.add(entry)
        # Entries added to rednames.py without a review get the safest
        # classification: a review hint only.
        spec = _RED_CLASSIFICATION.get(entry, (C, REVIEW_ONLY, "low", raw.strip()))
        rules.append(NameRule(entry, spec[0], spec[1], spec[2], spec[3], bool(spec[4]) if len(spec) > 4 else False))
    for entry, spec in _EXTRA.items():
        if entry not in seen:
            seen.add(entry)
            rules.append(NameRule(entry, spec[0], spec[1], spec[2], spec[3], bool(spec[4]) if len(spec) > 4 else False, "quirk"))
    for r in rules:
        assert r.category in CATEGORIES and r.mode in MODES and r.severity in SEVERITIES, r
    return tuple(rules)


#: The complete, classified name table.
NAME_RULES: tuple[NameRule, ...] = _build_rules()

#: Entries of RED_NAMES without an explicit classification (a test keeps it empty).
UNCLASSIFIED: tuple[str, ...] = tuple(sorted({n.strip().lower() for n in RED_NAMES} - set(_RED_CLASSIFICATION) - {""}))

# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

_MAX_RUN = 5
_NON_ALNUM = re.compile(r"[^0-9a-zA-Z]+")
_FINE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_COARSE = re.compile(r"[a-z]+|\d+")
_KEEP_WHOLE = re.compile(r"(?i)neoforged|neoforge|liteloader|legacyfabric")
_FILE_EXT = re.compile(r"(?i)(\.(jar|zip|disabled|litemod|rar|7z|exe|dll|pf|bat|cmd|msi|tmp))+$")
_DUP_SUFFIX = re.compile(r"(?i)(\s*-\s*copy)?(\s*\(\d+\))?$")


def _compact(text: str) -> str:
    return _NON_ALNUM.sub("", text).lower()


def clean_file_name(name: str) -> str:
    """``sodium%2Bmc1.20.1 (1).jar.jar`` -> ``sodium+mc1.20.1``."""
    s = unquote(name or "").strip()
    for _ in range(3):
        before = s
        s = _FILE_EXT.sub("", s)
        s = _DUP_SUFFIX.sub("", s).strip()
        if s == before:
            break
    return s


def coarse_tokens(text: str) -> list[str]:
    """Tokens split on punctuation and letter/digit boundaries."""
    return _COARSE.findall((text or "").lower())


def fine_tokens(text: str) -> list[str]:
    """Like :func:`coarse_tokens`, additionally split on camelCase."""
    s = _KEEP_WHOLE.sub(lambda m: m.group(0).lower(), (text or "").replace("'", "").replace("’", ""))
    out: list[str] = []
    for chunk in _NON_ALNUM.split(s):
        if chunk:
            out.extend(t.lower() for t in _FINE.findall(chunk))
    return out


def identity_tokens(tokens: list[str] | tuple[str, ...], keep_loaders: bool = False) -> list[str]:
    first_alpha = next((i for i, t in enumerate(tokens) if not t.isdigit()), -1)
    out: list[str] = []
    n = len(tokens)
    for i, t in enumerate(tokens):
        if t.isdigit() or t in RELEASE_WORDS or t in IDENTITY_DROP:
            continue
        if len(t) == 1 and ((i > 0 and tokens[i - 1].isdigit()) or (i + 1 < n and tokens[i + 1].isdigit())):
            continue
        if not keep_loaders and t in LOADER_WORDS and i != first_alpha:
            continue
        out.append(t)
    return out


@dataclass(frozen=True, slots=True)
class ParsedName:
    tokens: tuple[str, ...]
    compact: str
    joins: frozenset[str]
    #: Identity with loader words dropped / kept, joined.
    identities: frozenset[str]

    @property
    def identity(self) -> str:
        return "".join(identity_tokens(self.tokens))


def _joins(tokens: tuple[str, ...]) -> frozenset[str]:
    out: set[str] = set()
    for i in range(len(tokens)):
        acc = ""
        for j in range(i, min(len(tokens), i + _MAX_RUN)):
            acc += tokens[j]
            out.add(acc)
    return frozenset(out)


@lru_cache(maxsize=16384)
def parse_name(text: str, file: bool = False) -> ParsedName:
    s = clean_file_name(text) if file else (text or "")
    tokens = tuple(fine_tokens(s))
    ids = {"".join(identity_tokens(tokens)), "".join(identity_tokens(tokens, keep_loaders=True))} - {""}
    return ParsedName(tokens, "".join(tokens), _joins(tokens), frozenset(ids))


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _compiled() -> tuple[tuple[NameRule, str, frozenset[str]], ...]:
    out = []
    for r in NAME_RULES:
        if r.mode == OFF or not r.compact:
            continue
        p = parse_name(r.entry)
        out.append((r, r.compact, p.identities | {r.compact}))
    return tuple(out)


def _adjacent_to_corroboration(tokens: tuple[str, ...], key: str) -> bool:
    n = len(tokens)
    for i in range(n):
        acc = ""
        for j in range(i, min(n, i + _MAX_RUN)):
            acc += tokens[j]
            if acc == key:
                if (i > 0 and tokens[i - 1] in CORROBORATING) or (j + 1 < n and tokens[j + 1] in CORROBORATING):
                    return True
            if len(acc) >= len(key):
                break
    return False


def _field_match(rule: NameRule, key: str, identities: frozenset[str], p: ParsedName, is_mod_id: bool) -> bool:
    if rule.mode == CSUB:
        return key in p.compact
    if rule.mode == TOKEN:
        return key in p.joins
    # exact / strict / review
    if p.identities & identities:
        return True
    if is_mod_id and p.compact in (key, key + "client", key + "mod"):
        return True
    if rule.mode in (STRICT, REVIEW_ONLY):
        return _adjacent_to_corroboration(p.tokens, key)
    return False


def _verdict(rule: NameRule, context: frozenset[str], package_hit: bool, allowlisted: bool) -> tuple[str, str]:
    if rule.mode == REVIEW_ONLY:
        return REVIEW, "ordinary word, review only"
    if rule.mode == STRICT and not (context & CORROBORATING) and not package_hit:
        return REVIEW, "ordinary word without client/hack context"
    negative = sorted(context & NEGATIVE)
    if negative:
        return REVIEW, "anti-cheat context: " + ", ".join(negative)
    if allowlisted:
        return REVIEW, "allowlisted mod id"
    return rule.category, ""


def _most_specific(hits: list[tuple[NameRule, str, NameHit]]) -> list[tuple[NameRule, str, NameHit]]:
    """One hit per display name (strongest verdict); drop entries contained in
    a longer matched entry of the same category ("bariton" in "baritone")."""
    best: dict[str, tuple[NameRule, str, NameHit]] = {}
    for item in hits:
        cur = best.get(item[2].display)
        if cur is None or VERDICT_RANK[item[2].verdict] > VERDICT_RANK[cur[2].verdict]:
            best[item[2].display] = item
    items = list(best.values())
    keys = [(k, h.category) for _, k, h in items]
    return [it for it in items if not any(it[1] != k and it[1] in k and it[2].category == cat for k, cat in keys)]


def _sorted(hits: list) -> list:
    return sorted(hits, key=lambda h: (-VERDICT_RANK[_h(h).verdict], _h(h).strength != STRONG))


def _h(x: NameHit | JarNameHit) -> NameHit:
    return x.hit if isinstance(x, JarNameHit) else x


def match_jar(
    file_name: str | None,
    meta_name: str | None,
    mod_id: str | None,
    *,
    package_hit: bool = False,
) -> list[JarNameHit]:
    """Red-name hits in a jar's file name, metadata name and mod id.

    ``package_hit``: a cheat package signature matched inside the jar, which
    corroborates ordinary-word client names. Placeholder metadata
    (``${name}``, ``Example Mod``) counts as absent.
    """
    fields: list[tuple[str, str, ParsedName]] = []
    if file_name:
        fields.append(("file", clean_file_name(file_name), parse_name(file_name, True)))
    if meta_name and not is_placeholder(meta_name):
        fields.append(("name", meta_name, parse_name(meta_name)))
    if mod_id and not is_placeholder(mod_id):
        fields.append(("mod_id", mod_id, parse_name(mod_id)))
    if not fields:
        return []
    context = frozenset(t for _, _, p in fields for t in p.tokens)
    allowlisted = bool(mod_id) and mod_id.strip().lower() in ALLOW_MODIDS
    per_field: dict[str, list[tuple[NameRule, str, NameHit]]] = {}
    for rule, key, identities in _compiled():
        matched = [(f, t) for f, t, p in fields if _field_match(rule, key, identities, p, f == "mod_id")]
        if not matched:
            continue
        verdict, note = _verdict(rule, context, package_hit, allowlisted)
        hit = NameHit(rule.entry, rule.display, rule.category, rule.strength, rule.mode, rule.severity, verdict, note)
        for f, _t in matched:
            per_field.setdefault(f, []).append((rule, key, hit))
    out: list[JarNameHit] = []
    texts = {f: t for f, t, _ in fields}
    for f, hits in per_field.items():
        out.extend(JarNameHit(h, f, texts[f]) for _, _, h in _most_specific(hits))
    return _sorted(out)


@lru_cache(maxsize=8192)
def _match_cached(text: str) -> tuple[NameHit, ...]:
    p = parse_name(text, True)
    if not p.compact:
        return ()
    hits = []
    for rule, key, identities in _compiled():
        if _field_match(rule, key, identities, p, False):
            verdict, note = _verdict(rule, frozenset(p.tokens), False, False)
            hits.append((rule, key, NameHit(rule.entry, rule.display, rule.category, rule.strength, rule.mode, rule.severity, verdict, note)))
    return tuple(_sorted([h for _, _, h in _most_specific(hits)]))


def match_names(text: str | None) -> list[NameHit]:
    """Red-name hits in a single text (file / executable / mod name).

    Each hit carries ``verdict`` (``cheat_client`` / ``banned_utility`` /
    ``review``), ``severity`` and ``strength``; strongest first. Never raises.
    """
    if not text:
        return []
    return list(_match_cached(str(text)[:512]))


def brand_tokens(min_len: int = 6) -> tuple[tuple[str, str], ...]:
    """``(compact, mode)`` of distinctive client brands, searched inside zip
    entry paths (``ru/nursultan/...``)."""
    return tuple(
        sorted(
            {
                (r.compact, r.mode)
                for r in NAME_RULES
                if r.brand and r.category == CHEAT_CLIENT and r.severity == "high" and len(r.compact) >= min_len
            }
        )
    )


def strong_cheat_tokens(min_len: int = 6) -> tuple[str, ...]:
    return tuple(t for t, _ in brand_tokens(min_len))


def rule_display(compact_token: str) -> str:
    for r in NAME_RULES:
        if r.compact == compact_token:
            return r.display
    return compact_token
