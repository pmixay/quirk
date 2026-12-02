"""Builds the ``mod_scan`` task spec sent to the agent (``ModScanSpec`` in
``crates/proto/src/msg.rs``).

Assumed agent semantics (document any divergence here):

* ``roots[].path`` may contain ``%ENV%`` variables and one ``*`` segment;
  ``max_depth`` is the number of directory levels descended below the root
  (files directly in the root are depth 0).
* ``exclude_prefixes`` are compared case-insensitively against absolute paths
  after ``%ENV%`` expansion; ``exclude_folder_names`` against each directory
  name; ``exclude_path_substrings`` (lower-case, ``\\``-separated) against the
  lower-cased directory path. Literal fallbacks are included next to the env
  forms in case expansion is not done for excludes.
* ``entry_hints`` are lower-case substrings matched against lower-cased zip
  entry names; matching entry names are returned in ``entry_samples``.
  Ideally the agent samples fairly across hints (a few samples per matching
  hint) so one hint with many matches cannot crowd out the rest.
"""

from __future__ import annotations

from . import rules

MIN_SIZE = 1000
MAX_JARS = 3000
MAX_HASH_BYTES = 128 * 1024 * 1024
MAX_ENTRY_SAMPLES = 64
NESTED_JAR_MIN_SIZE = 10_000

#: Jar-in-jar analysis and zip-bomb budgets (``NestedScanSpec`` in msg.rs; the
#: agent's built-in defaults are the same). Tuned against 79 large real mods
#: (docs/nested-jars.md): their maxima are depth 3, 122 nested jars, 101 MB
#: decompressed per jar, a 53.8 MB nested jar, 13.3k entries in one archive,
#: 26k entries per jar, 2 identical sibling jars, a 7.2:1 ratio on nested jars
#: over 1 MB and 0.7 s of nested work per jar.
NESTED_SPEC: dict[str, object] = {
    "enabled": True,
    "max_depth": 16,  # safety net only: recursion is caught by content hash
    "max_total_bytes": 512 << 20,  # 5x the largest real tree
    "max_entry_bytes": 192 << 20,  # 3.6x the largest real nested jar
    "max_total_entries": 400_000,  # 15x
    "max_archive_entries": 200_000,  # 15x
    "max_archives": 2000,  # 16x
    "jar_time_ms": 30_000,  # 45x
    "scan_time_ms": 300_000,
    "scan_max_nodes": 50_000,
    "ratio_min_bytes": 64 << 20,  # a bomb needs both: 64 MiB out ...
    "ratio_max": 100,  # ... at 100:1 or more (real nested jars: at most 7.2:1)
    "declared_entry_min": 512 << 20,  # declared, at the same ratio
    "declared_total_min": 2 << 30,  # declared total of one archive ...
    "declared_total_ratio": 50,  # ... at 50x its size (real: at most 4x)
    "fanout_min": 8,  # identical nested archives in one archive (real: at most 2)
    "extensions": [".jar", ".zip", ".litemod"],
}

# (path, max_depth). Everything the old checker's SCAN_DIRS covered
# (core/scanner.py, checkmods_standalone.ps1), widened where the old list had
# blind zones (see comments).
BASE_ROOTS: tuple[tuple[str, int], ...] = (
    ("%USERPROFILE%\\Downloads", 4),
    ("%USERPROFILE%\\Desktop", 4),
    ("%USERPROFILE%\\Documents", 3),
    ("%USERPROFILE%\\OneDrive\\Desktop", 4),
    ("%USERPROFILE%\\OneDrive\\Documents", 3),  # new: redirected Documents
    # The whole game dir instead of only \mods: catches jars parked in
    # resourcepacks/, config/, saves/... and client jars in versions/<id>/.
    ("%APPDATA%\\.minecraft", 3),
    ("%APPDATA%\\.tlauncher\\legacy\\Minecraft\\game", 3),
    ("%APPDATA%\\PrismLauncher\\instances", 5),
    ("%LOCALAPPDATA%\\PrismLauncher\\instances", 5),
    ("%APPDATA%\\PolyMC\\instances", 5),
    ("%LOCALAPPDATA%\\PolyMC\\instances", 5),
    ("%APPDATA%\\MultiMC\\instances", 5),
    ("%LOCALAPPDATA%\\MultiMC\\instances", 5),
    ("%USERPROFILE%\\curseforge\\minecraft\\Instances", 4),
    ("%USERPROFILE%\\Documents\\curseforge\\minecraft\\Instances", 4),  # CurseForge moved to Documents
    ("%USERPROFILE%\\curseforge\\minecraft\\Install", 3),  # CurseForge's vanilla-launcher dir (versions/<id>/)
    # Lunar Client game dirs: profiles\<name>[\<major>]\mods\fabric-<ver>\x.jar,
    # Modrinth-imported profiles go one level deeper.
    ("%USERPROFILE%\\.lunarclient\\profiles", 6),
    # LabyMod 4 loads Fabric mods from labymod-neo\fabric\<ver>\mods (depth 4
    # below .minecraft, deeper than the .minecraft root reaches).
    ("%APPDATA%\\.minecraft\\labymod-neo\\fabric", 3),
    ("%APPDATA%\\ATLauncher\\instances", 4),
    ("%LOCALAPPDATA%\\GDLauncher\\instances", 4),
    ("%APPDATA%\\gdlauncher_next\\instances", 4),  # GDLauncher (old Electron app)
    ("%APPDATA%\\gdlauncher_carbon\\data\\instances", 5),  # new: GDLauncher Carbon
    ("%LOCALAPPDATA%\\.ftba\\instances", 4),  # FTB App
    ("%APPDATA%\\.ftba\\instances", 4),  # FTB App (seen under Roaming too)
    ("%APPDATA%\\CCBlueX\\LiquidLauncher", 4),  # LiquidBounce's own launcher (cheat)
    ("%APPDATA%\\ModrinthApp\\profiles", 4),  # new: Modrinth App
    ("%APPDATA%\\com.modrinth.theseus\\profiles", 4),  # new: Modrinth App (old path)
    ("%APPDATA%\\hmcl", 4),
    ("%APPDATA%\\.hmcl", 4),  # new: HMCL default game dir
    ("%APPDATA%\\.technic\\mods", 2),
    ("%APPDATA%\\.technic\\modpacks", 4),  # new: where Technic actually keeps packs
    ("%APPDATA%\\.legacyfabric\\mods", 2),
    ("%APPDATA%\\.feather\\user-mods", 3),  # new: Feather client
    # (.minecraft\SKlauncher\mods is covered by the .minecraft root.)
)

EXCLUDE_PREFIXES: tuple[str, ...] = (
    "%SystemRoot%",
    "%ProgramFiles%",
    "%ProgramFiles(x86)%",
    "%ProgramData%",
    "C:\\Windows",
    "C:\\Program Files",
    "C:\\Program Files (x86)",
    "C:\\ProgramData",
)

# Old list minus "versions" (client jars in versions/<id>/ are where full
# cheat clients such as Celestial/Nursultan builds live), plus caches that
# only hold copies of mods or build tooling.
EXCLUDE_FOLDER_NAMES: tuple[str, ...] = (
    "libraries", "assets", "runtime", "jdk", "jre", "java", "python", "node_modules", "gradle", ".gradle", "maven",
    ".m2", "pip", "venv", ".venv", "site-packages", "__pycache__", ".git", ".idea", ".vs",
    ".fabric",  # remapped copies of mods (.fabric/remappedJars, processedMods)
    ".connector",  # Sinytra Connector cache
    "webcache", "webcache2",
)

EXCLUDE_PATH_SUBSTRINGS: tuple[str, ...] = ("\\libraries\\", "\\assets\\", "\\runtime\\")

EXTRA_DIR_DEPTH = 3


def entry_hints() -> list[str]:
    """Substrings of zip entry names the checker needs to see."""
    hints: list[str] = []
    hints += [p.prefix for p in rules.PACKAGE_SIGNATURES]
    hints += [d for d, _ in rules.ROOT_PACKAGE_TRAPS]
    hints += [token for token, _mode in rules.BRAND_TOKENS]
    hints += list(rules.MODULE_NAMES)
    hints += list(rules.PLUGIN_MARKERS)
    for mod in rules.POPULAR_MODS:
        hints += list(mod.packages)
    out: list[str] = []
    seen: set[str] = set()
    for h in hints:
        h = h.lower()
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _clean_dir(d: object) -> str | None:
    if not isinstance(d, str):
        return None
    d = d.strip().strip('"').strip()
    while len(d) > 3 and d[-1] in "\\/":
        d = d[:-1]
    if not d or "*" in d or "\x00" in d:
        return None
    return d.replace("/", "\\")


def build_mod_scan_spec(extra_game_dirs: list[str] | None = None) -> dict:
    """The full ``mod_scan`` task spec.

    ``extra_game_dirs``: game directories of running Minecraft processes
    (``--gameDir`` / working directory), typically from custom launchers
    outside ``.minecraft``. Each is scanned ``EXTRA_DIR_DEPTH`` levels deep,
    which covers its ``mods`` and ``versions`` folders.
    """
    roots = [{"path": p, "max_depth": depth} for p, depth in BASE_ROOTS]
    known = {r["path"].lower() for r in roots}
    for d in extra_game_dirs or []:
        cd = _clean_dir(d)
        if cd and cd.lower() not in known:
            known.add(cd.lower())
            roots.append({"path": cd, "max_depth": EXTRA_DIR_DEPTH})
    return {
        "kind": "mod_scan",
        "roots": roots,
        "exclude_prefixes": list(EXCLUDE_PREFIXES),
        "exclude_folder_names": list(EXCLUDE_FOLDER_NAMES),
        "exclude_path_substrings": list(EXCLUDE_PATH_SUBSTRINGS),
        "min_size": MIN_SIZE,
        "max_jars": MAX_JARS,
        "max_hash_bytes": MAX_HASH_BYTES,
        "entry_hints": entry_hints(),
        "max_entry_samples": MAX_ENTRY_SAMPLES,
        "nested_jar_min_size": NESTED_JAR_MIN_SIZE,
        "scan_archives": True,
        "nested": dict(NESTED_SPEC),
    }
