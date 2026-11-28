"""Red-name matcher: finds cheat-client / banned-utility names in free text.

Reusable by any analyzer that sees names (mod ids, jar names, executable
names from BAM / Prefetch / USN, ...)::

    >>> [h.display for h in match_names("Meteor-Client-0.5.8.jar")]
    ['Meteor Client']

Every entry of :data:`quirk_server.rednames.RED_NAMES` is classified here
(plus a few additions), with a per-entry **category**, **strength** and
**match mode**. The table is data: tune it without touching the matcher.

Match modes (text is lower-cased; "compact" = only letters and digits):

``substring``
    the compact entry occurs anywhere in the compact text. Only for long,
    distinctive brand names (``liquidbounce``, ``nursultan``) that never occur
    inside ordinary words.
``token``
    the compact entry equals one or more *adjacent* tokens, where tokens are
    split on punctuation, letter/digit and camelCase boundaries:
    ``MeteorClient`` / ``meteor-client`` / ``meteor client`` all match
    ``meteor client``.
``word``
    like ``token`` but without camelCase splitting, so ``CurryWurst`` does not
    yield ``wurst`` while ``wurst-7.0`` does.
``exact``
    the whole text (digit-only tokens ignored) equals the entry, optionally
    followed by ``client``/``hack``/``cheat``. For ordinary words such as
    ``nova``, ``delta``, ``chest``, ``future``: ``nova-skin`` and
    ``ChestShop`` never match, ``Nova Client`` does.
``off``
    never matches (kept to document a reviewed entry).

Strength is the signal strength of a hit: ``strong`` for names that identify
the software with practically no collisions, ``weak`` for names that are
ordinary words, also used by legitimate mods, or for mild QoL mods. How a hit
is turned into a severity depends on where the text came from and is decided
by the caller (see :data:`quirk_server.modcheck.rules.NAME_LEVELS`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from ..rednames import RED_NAMES

CHEAT_CLIENT = "cheat_client"
BANNED_UTILITY = "banned_utility"
CATEGORIES = (CHEAT_CLIENT, BANNED_UTILITY)

STRONG = "strong"
WEAK = "weak"

SUBSTRING = "substring"
TOKEN = "token"
WORD = "word"
EXACT = "exact"
OFF = "off"
MODES = (SUBSTRING, TOKEN, WORD, EXACT, OFF)

#: Words that may follow an ``exact`` entry ("Nova Client", "Delta Hack").
EXACT_SUFFIXES = ("client", "hack", "hacks", "cheat", "cheats")


@dataclass(frozen=True, slots=True)
class NameRule:
    entry: str
    category: str
    strength: str
    mode: str
    display: str
    #: ``rednames`` for entries of the original list, ``quirk`` for additions.
    source: str = "rednames"

    @property
    def compact(self) -> str:
        return _compact(self.entry)


@dataclass(frozen=True, slots=True)
class NameHit:
    entry: str
    display: str
    category: str
    strength: str
    mode: str

    @property
    def is_cheat_client(self) -> bool:
        return self.category == CHEAT_CLIENT


C, U = CHEAT_CLIENT, BANNED_UTILITY
S, W = STRONG, WEAK

# entry (lower-case, as in RED_NAMES) -> (category, strength, mode, display)
_RED_CLASSIFICATION: dict[str, tuple[str, str, str, str]] = {
    "catlean": (C, S, SUBSTRING, "Catlean"),
    "plintus": (C, S, SUBSTRING, "Plintus"),
    "feather": (U, W, EXACT, "Feather Client"),  # legit launcher client; also "Feather Falling" etc.
    "autototem": (U, S, TOKEN, "AutoTotem"),
    "akrien": (C, S, SUBSTRING, "Akrien"),
    "ares": (C, W, EXACT, "Ares"),  # squares, shares, hardware...
    "aristois": (C, S, SUBSTRING, "Aristois"),
    "armor hotswap": (U, S, TOKEN, "Armor Hotswap"),
    "arbuz": (C, W, WORD, "Arbuz"),  # Russian "watermelon"
    "atomic": (C, W, EXACT, "Atomic"),  # AtomicStryker's mods
    "autoattack": (U, S, TOKEN, "AutoAttack"),
    "aimbot": (C, S, TOKEN, "Aimbot"),
    "autoclicky": (U, S, SUBSTRING, "AutoClicky"),
    "bedrock breaker mode": (U, S, TOKEN, "Bedrock Breaker Mode"),
    "bleachhack": (C, S, SUBSTRING, "BleachHack"),
    "betterhitreg": (U, S, TOKEN, "BetterHitReg"),
    "calestial": (C, S, SUBSTRING, "Celestial"),
    "celestial": (C, W, WORD, "Celestial"),  # also sky / shader mods
    "celka": (C, S, WORD, "Celestial"),
    "chunk copy": (U, S, TOKEN, "Chunk Copy"),
    "clean cut": (U, S, TOKEN, "Clean Cut"),
    "clientcommands": (U, W, TOKEN, "clientcommands"),  # a harmless Modrinth mod shares the name
    "clickcrystals": (U, S, SUBSTRING, "ClickCrystals"),
    "crystal optimizer": (U, S, TOKEN, "Crystal Optimizer"),
    "camerautils": (U, S, SUBSTRING, "CameraUtils"),
    "chest": (U, W, EXACT, "chest"),  # ChestShop, Chest Tracker, ...
    "cutthrough": (U, S, TOKEN, "CutThrough"),
    "dauntiblyat": (C, S, SUBSTRING, "DauntiBlyat"),
    "deadcode": (C, S, WORD, "DeadCode"),
    "delta": (C, W, EXACT, "Delta"),  # DeltaBox, ...
    "diamond sim": (U, S, TOKEN, "Diamond Sim"),
    "doomsday": (C, W, WORD, "Doomsday"),
    "double hotbar": (U, W, TOKEN, "Double Hotbar"),
    "dreampool": (C, S, SUBSTRING, "DreamPool"),
    "elytra swap": (U, W, TOKEN, "Elytra Swap"),
    "elytra hack": (C, S, TOKEN, "Elytra Hack"),
    "entity outliner": (U, S, TOKEN, "Entity Outliner"),
    "entity xray": (U, S, TOKEN, "Entity X-Ray"),
    "expensive": (C, W, EXACT, "Expensive"),
    "exire": (C, W, WORD, "Exire"),
    "extazyy": (C, S, SUBSTRING, "Extazyy"),
    "feather client": (U, W, TOKEN, "Feather Client"),
    "forge hax": (C, S, TOKEN, "ForgeHax"),
    "freecam": (U, S, TOKEN, "Freecam"),
    "future": (C, W, EXACT, "Future"),
    "fuzeclient": (C, S, SUBSTRING, "FuzeClient"),
    "hakari": (C, W, WORD, "Hakari"),  # also an anime character (JJK addons)
    "hush": (C, W, EXACT, "Hush"),
    "huzuni": (C, S, SUBSTRING, "Huzuni"),
    "hach": (C, W, EXACT, "Hach"),
    "impact": (C, W, EXACT, "Impact"),
    "infinity": (C, W, EXACT, "Infinity"),
    "inertia": (C, W, EXACT, "Inertia"),
    "invmove": (U, S, TOKEN, "InvMove"),
    "inventory walk": (U, S, TOKEN, "Inventory Walk"),
    "inventory profiles next": (U, W, TOKEN, "Inventory Profiles Next"),
    "invtweaks": (U, W, TOKEN, "Inventory Tweaks"),
    "inventorysorter": (U, W, TOKEN, "Inventory Sorter"),
    "jex": (C, W, WORD, "Jex"),
    "konas": (C, S, WORD, "Konas"),
    "librarian trade finder": (U, S, TOKEN, "Librarian Trade Finder"),
    "liquidbounce": (C, S, SUBSTRING, "LiquidBounce"),
    "lowdurabilityswitcher": (U, S, SUBSTRING, "LowDurabilitySwitcher"),
    "meteor": (C, W, EXACT, "Meteor"),  # "meteor client" below is strong
    "minced": (C, W, WORD, "Minced"),  # food mods
    "mobhitbox": (U, S, TOKEN, "MobHitbox"),
    "moonhack": (C, S, SUBSTRING, "MoonHack"),
    "neverhook": (C, S, SUBSTRING, "NeverHook"),
    "nightware": (C, S, SUBSTRING, "NightWare"),
    "nodus": (C, S, WORD, "Nodus"),
    "nova": (C, W, EXACT, "Nova"),  # nova-skin, Nova (plugin framework), ...
    "nurik": (C, W, WORD, "Nursultan"),  # slang; also a first name
    "nursultan": (C, S, SUBSTRING, "Nursultan"),
    "nemo's inventory": (U, W, TOKEN, "Nemo's Inventory Sorting"),
    "ricardo": (C, W, EXACT, "Ricardo"),
    "richclient": (C, S, SUBSTRING, "RichClient"),
    "rogalik": (C, W, WORD, "Rogalik"),
    "rusherhack": (C, S, SUBSTRING, "RusherHack"),
    "sacurachorusfind": (U, S, SUBSTRING, "SacuraChorusFind"),
    "save searcher": (U, S, TOKEN, "Save Searcher"),
    "seed cracker": (U, S, TOKEN, "SeedCracker"),
    "sigma": (C, W, EXACT, "Sigma"),
    "skill client": (C, S, TOKEN, "Skill Client"),
    "smart moving": (U, W, TOKEN, "Smart Moving"),
    "squad": (C, W, EXACT, "Squad"),
    "step up": (U, W, TOKEN, "StepUp"),
    "swingthroughgrass": (U, S, SUBSTRING, "SwingThroughGrass"),
    "takker": (C, W, WORD, "Takker"),
    "thunderhack": (C, S, SUBSTRING, "ThunderHack"),
    "topkaautobuy": (U, S, SUBSTRING, "TopkaAutoBuy"),
    "troxill": (C, S, SUBSTRING, "Troxill"),
    "tweakeroo": (U, S, TOKEN, "Tweakeroo"),
    "topkaautodrop": (U, S, SUBSTRING, "TopkaAutoDrop"),
    "tool swap": (U, W, TOKEN, "Tool Swap"),
    "vape": (C, W, WORD, "Vape"),  # cosmetic "vape" item mods; see "vape client"
    "venus": (C, W, EXACT, "Venus"),
    "viaforge": (U, W, TOKEN, "ViaForge"),
    "viabackwards": (U, W, TOKEN, "ViaBackwards"),
    "viaproxy": (U, W, TOKEN, "ViaProxy"),
    "worlddownloader": (U, S, SUBSTRING, "World Downloader"),
    "xray": (U, S, TOKEN, "X-Ray"),
    "zamorozka": (C, S, SUBSTRING, "Zamorozka"),
    "mytheria": (C, S, SUBSTRING, "Mytheria"),
    "baritone": (U, S, TOKEN, "Baritone"),
    "rivalvisuals": (U, S, SUBSTRING, "RivalVisuals"),
    "happyvisuals": (U, S, SUBSTRING, "HappyVisuals"),
    "seedcracker": (U, S, TOKEN, "SeedCracker"),
    "seedcrackerx": (U, S, TOKEN, "SeedCrackerX"),
    "simplevisual": (U, S, TOKEN, "SimpleVisuals"),
    "simplevisuals": (U, S, TOKEN, "SimpleVisuals"),
    "bariton": (U, S, WORD, "Baritone"),
    "wexside": (C, S, SUBSTRING, "Wexside"),
    "invsorter": (U, W, TOKEN, "InvSorter"),
    "inventorytweaks": (U, W, TOKEN, "Inventory Tweaks"),
    "wurst": (C, W, WORD, "Wurst"),  # German word; "wurst client" / wurstclient are strong
    "spacetnttracker": (U, S, SUBSTRING, "SpaceTNTTracker"),
}

# Additions that are not in the original list: unambiguous "<name> client"
# forms of ordinary words, and well-known clients from the old memory
# profiles (core/memory_scan.py CHEAT_PROFILES) and signatures.py.
_EXTRA: dict[str, tuple[str, str, str, str]] = {
    "meteor client": (C, S, TOKEN, "Meteor Client"),
    "wurstclient": (C, S, SUBSTRING, "Wurst"),
    "wurst client": (C, S, TOKEN, "Wurst"),
    "future client": (C, S, TOKEN, "Future"),
    "impact client": (C, S, TOKEN, "Impact"),
    "inertia client": (C, S, TOKEN, "Inertia"),
    "sigma client": (C, S, TOKEN, "Sigma"),
    "celestial client": (C, S, TOKEN, "Celestial"),
    "expensive client": (C, S, TOKEN, "Expensive"),
    "atomic client": (C, S, TOKEN, "Atomic"),
    "doomsday client": (C, S, TOKEN, "Doomsday"),
    "minced client": (C, S, TOKEN, "Minced"),
    "vape client": (C, S, TOKEN, "Vape"),
    "vape lite": (C, S, TOKEN, "Vape Lite"),
    "rise client": (C, S, TOKEN, "Rise"),
    "flux client": (C, S, TOKEN, "Flux"),
    "entropy client": (C, S, TOKEN, "Entropy"),
    "sapphire client": (C, S, TOKEN, "Sapphire"),
    "tenacity client": (C, S, TOKEN, "Tenacity"),
    "astolfo client": (C, S, TOKEN, "Astolfo"),
    "moon client": (C, W, TOKEN, "Moon"),
    "delta client": (C, W, TOKEN, "Delta"),  # also a legit native (non-Java) client
    "novoline": (C, S, SUBSTRING, "Novoline"),
    "artibal": (C, S, SUBSTRING, "Artibal"),
    "nightx": (C, S, WORD, "NightX"),
    "kami blue": (C, S, TOKEN, "KAMI Blue"),
    "salhack": (C, S, SUBSTRING, "SalHack"),
    "earthhack": (C, S, SUBSTRING, "3arthh4ck"),
    "3arthh4ck": (C, S, SUBSTRING, "3arthh4ck"),
    "fdpclient": (C, S, SUBSTRING, "FDP Client"),
    "zeusclient": (C, S, SUBSTRING, "ZeusClient"),
    "wildclient": (C, S, SUBSTRING, "WildClient"),
    "wintware": (C, S, SUBSTRING, "WintWare"),
    "archware": (C, S, SUBSTRING, "ArchWare"),
    "boberware": (C, S, SUBSTRING, "BoberWare"),
    "killaura": (C, S, TOKEN, "KillAura"),
    "triggerbot": (C, S, TOKEN, "TriggerBot"),
    "aimassist": (C, S, TOKEN, "AimAssist"),
    "autoclicker": (U, S, TOKEN, "AutoClicker"),
    "xaeroplus": (U, S, TOKEN, "XaeroPlus"),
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
        # classification: weak, aligned on whole words.
        cat, strength, mode, display = _RED_CLASSIFICATION.get(entry, (C, W, WORD, raw.strip()))
        rules.append(NameRule(entry, cat, strength, mode, display, "rednames"))
    for entry, (cat, strength, mode, display) in _EXTRA.items():
        if entry not in seen:
            seen.add(entry)
            rules.append(NameRule(entry, cat, strength, mode, display, "quirk"))
    for r in rules:
        assert r.category in CATEGORIES and r.strength in (STRONG, WEAK) and r.mode in MODES, r
    return tuple(rules)


#: The complete, classified name table.
NAME_RULES: tuple[NameRule, ...] = _build_rules()

#: Entries of RED_NAMES that have no explicit classification (should be empty;
#: a test enforces it).
UNCLASSIFIED: tuple[str, ...] = tuple(
    sorted({n.strip().lower() for n in RED_NAMES} - set(_RED_CLASSIFICATION) - {""})
)

_MAX_TOKENS_PER_ENTRY = 5

# -- tokenisation ----------------------------------------------------------

_NON_ALNUM = re.compile(r"[^0-9a-zA-Z]+")
_COARSE = re.compile(r"[a-z]+|\d+")
_FINE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def _compact(text: str) -> str:
    return _NON_ALNUM.sub("", text).lower()


def coarse_tokens(text: str) -> list[str]:
    """Tokens split on punctuation and letter/digit boundaries."""
    return _COARSE.findall(text.lower())


def fine_tokens(text: str) -> list[str]:
    """Like :func:`coarse_tokens`, additionally split on camelCase."""
    out: list[str] = []
    for chunk in _NON_ALNUM.split(text):
        if chunk:
            out.extend(t.lower() for t in _FINE.findall(chunk))
    return out


def _joins(tokens: list[str]) -> set[str]:
    """All concatenations of 1..N adjacent tokens."""
    out: set[str] = set()
    n = len(tokens)
    for i in range(n):
        acc = ""
        for j in range(i, min(n, i + _MAX_TOKENS_PER_ENTRY)):
            acc += tokens[j]
            out.add(acc)
    return out


@lru_cache(maxsize=1)
def _compiled() -> tuple[tuple[NameRule, str], ...]:
    return tuple((r, r.compact) for r in NAME_RULES if r.mode != OFF and r.compact)


@lru_cache(maxsize=8192)
def _match_cached(text: str) -> tuple[NameHit, ...]:
    compact = _compact(text)
    if not compact:
        return ()
    fine = fine_tokens(text)
    coarse = coarse_tokens(text)
    fine_joins = _joins(fine)
    coarse_joins = _joins(coarse)
    no_digits = "".join(t for t in coarse if not t.isdigit())
    hits: list[tuple[NameRule, str]] = []
    for rule, key in _compiled():
        if rule.mode == SUBSTRING:
            ok = key in compact
        elif rule.mode == TOKEN:
            ok = key in fine_joins
        elif rule.mode == WORD:
            ok = key in coarse_joins
        else:  # EXACT
            ok = no_digits == key or any(no_digits == key + s for s in EXACT_SUFFIXES) or any(
                key + s in fine_joins for s in EXACT_SUFFIXES
            )
        if ok:
            hits.append((rule, key))
    if len(hits) > 1:
        # "meteor" inside "meteor client", "bariton" inside "baritone": keep
        # the most specific entry.
        keys = [k for _, k in hits]
        hits = [(r, k) for r, k in hits if not any(k != other and k in other for other in keys)]
    out: list[NameHit] = []
    seen: set[tuple[str, str]] = set()
    for rule, _ in hits:
        ident = (rule.display, rule.category)
        if ident in seen:
            continue
        seen.add(ident)
        out.append(NameHit(rule.entry, rule.display, rule.category, rule.strength, rule.mode))
    # strongest first
    out.sort(key=lambda h: (h.category != CHEAT_CLIENT, h.strength != STRONG))
    return tuple(out)


def match_names(text: str | None) -> list[NameHit]:
    """Red-name hits in ``text`` (a mod id, display name, file name, ...).

    Returns the most specific hit per display name, cheat clients and strong
    hits first. Never raises; empty/``None`` text gives no hits.
    """
    if not text:
        return []
    return list(_match_cached(str(text)[:512]))


def strong_cheat_tokens(min_len: int = 6) -> tuple[str, ...]:
    """Compact names of strong, ``substring``-mode cheat clients: distinctive
    enough to be searched for inside zip entry paths."""
    return tuple(
        sorted(
            {
                r.compact
                for r in NAME_RULES
                if r.category == CHEAT_CLIENT and r.strength == STRONG and r.mode == SUBSTRING and len(r.compact) >= min_len
            }
        )
    )


def rule_display(compact_token: str) -> str:
    for r in NAME_RULES:
        if r.compact == compact_token:
            return r.display
    return compact_token
