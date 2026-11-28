"""Fluddy hash DB loader, rule tables and the mod_scan spec."""

from __future__ import annotations

import gzip
import json

from quirk_server.modcheck import RULESET_VERSION, build_mod_scan_spec, get_hash_db
from quirk_server.modcheck.hashdb import DATA_FILE, HashDB
from quirk_server.modcheck import rules

FLUDDY_HACK = "441c35c1af0a974132b40c5e331ae122"
FLUDDY_NORMAL = "09a20b604fca05c896160672139bfd2b"


def test_shipped_hash_db():
    db = get_hash_db()
    assert db is get_hash_db()  # loaded once per process
    assert 190_000 < db.normal_count < 210_000
    assert db.hack_count == 225
    assert db.lookup(FLUDDY_HACK) == "hack"
    assert db.lookup(FLUDDY_NORMAL) == "normal"
    assert db.lookup(FLUDDY_NORMAL.upper()) == "normal"
    assert db.lookup("0" * 32) is None
    assert db.lookup(None) is None
    assert db.lookup("not-a-hash") is None


def test_shipped_hash_db_has_no_conflicting_rows():
    types: dict[str, set[str]] = {}
    with gzip.open(DATA_FILE, "rt") as f:
        next(f)
        for line in f:
            _, h, t = line.strip().split(",")
            types.setdefault(h.lower(), set()).add(t)
    assert not [h for h, t in types.items() if len(t) > 1]


def test_hash_db_from_rows():
    db = HashDB.from_rows([("a" * 32, "normal"), ("B" * 32, "hack"), ("c" * 32, "hack"), ("c" * 32, "normal"), ("zz", "normal")])
    assert db.lookup("a" * 32) == "normal"
    assert db.lookup("b" * 32) == "hack"
    assert db.lookup("c" * 32) == "hack"  # listed as both: hack wins
    assert len(db) == 3


def test_ruleset_version_and_tables():
    assert RULESET_VERSION.startswith(f"{rules.ANALYZER_REVISION}-")
    for sig in rules.PACKAGE_SIGNATURES:
        assert sig.prefix == sig.prefix.lower() and not sig.prefix.startswith("/")
        assert sig.level in rules.LEVELS
    for table in rules.NAME_LEVELS.values():
        assert all(v is None or v in rules.LEVELS for v in table.values())
    assert all(v in rules.LEVELS for v in rules.HEURISTIC_LEVELS.values())


OLD_SCAN_DIRS = [
    "%USERPROFILE%\\Downloads",
    "%USERPROFILE%\\Desktop",
    "%USERPROFILE%\\Documents",
    "%USERPROFILE%\\OneDrive\\Desktop",
    "%APPDATA%\\PrismLauncher\\instances",
    "%LOCALAPPDATA%\\PrismLauncher\\instances",
    "%USERPROFILE%\\curseforge\\minecraft\\Instances",
    "%USERPROFILE%\\.lunarclient\\profiles",
    "%APPDATA%\\MultiMC\\instances",
    "%LOCALAPPDATA%\\MultiMC\\instances",
    "%APPDATA%\\ATLauncher\\instances",
    "%APPDATA%\\PolyMC\\instances",
    "%LOCALAPPDATA%\\PolyMC\\instances",
    "%LOCALAPPDATA%\\GDLauncher\\instances",
    "%APPDATA%\\hmcl",
    "%APPDATA%\\.technic\\mods",
    "%APPDATA%\\.legacyfabric\\mods",
]


def test_spec_covers_old_scan_dirs():
    spec = build_mod_scan_spec([])
    assert spec["kind"] == "mod_scan"
    paths = {r["path"] for r in spec["roots"]}
    for d in OLD_SCAN_DIRS:
        assert d in paths, d
    # old .minecraft\mods, TLauncher ...\game\mods and SKlauncher\mods are
    # covered by their parent game dirs
    assert "%APPDATA%\\.minecraft" in paths
    assert "%APPDATA%\\.tlauncher\\legacy\\Minecraft\\game" in paths
    # new launchers
    assert "%APPDATA%\\ModrinthApp\\profiles" in paths
    assert all(isinstance(r["max_depth"], int) and r["max_depth"] >= 2 for r in spec["roots"])


def test_spec_fields_and_caps():
    spec = build_mod_scan_spec(None)
    expected = {
        "kind", "roots", "exclude_prefixes", "exclude_folder_names", "exclude_path_substrings", "min_size",
        "max_jars", "max_hash_bytes", "entry_hints", "max_entry_samples", "nested_jar_min_size", "scan_archives",
        "nested",
    }
    assert set(spec) == expected
    # NestedScanSpec in crates/proto/src/msg.rs (field names must match)
    assert set(spec["nested"]) == {
        "enabled", "max_depth", "max_total_bytes", "max_entry_bytes", "max_total_entries", "max_archive_entries",
        "max_archives", "jar_time_ms", "scan_time_ms", "scan_max_nodes", "ratio_min_bytes", "ratio_max",
        "declared_entry_min", "declared_total_min", "declared_total_ratio", "fanout_min", "extensions",
    }
    assert spec["nested"]["enabled"] is True and spec["nested"]["max_depth"] >= 8
    assert ".jar" in spec["nested"]["extensions"]
    assert spec["min_size"] == 1000
    assert spec["max_jars"] == 3000
    assert spec["nested_jar_min_size"] == 10_000
    assert spec["scan_archives"] is True
    assert "libraries" in spec["exclude_folder_names"]
    assert "versions" not in spec["exclude_folder_names"]  # client jars are inspected
    assert "%SystemRoot%" in spec["exclude_prefixes"]
    hints = spec["entry_hints"]
    assert "net/ccbluex/liquidbounce/" in hints
    assert "meteordevelopment/meteorclient/" in hints
    assert "net/wurstclient/" in hints
    assert "killaura" in hints and "plugin.yml" in hints
    assert all(h == h.lower() for h in hints)
    assert len(hints) == len(set(hints))
    json.dumps(spec)  # serialisable


def test_spec_extra_game_dirs():
    spec = build_mod_scan_spec(['  "D:\\Games\\Custom\\game\\"  ', "D:\\games\\custom\\GAME", "", None, "E:/MC/inst"])
    extra = [r for r in spec["roots"] if not r["path"].startswith("%")]
    assert extra == [
        {"path": "D:\\Games\\Custom\\game", "max_depth": 3},
        {"path": "E:\\MC\\inst", "max_depth": 3},
    ]
