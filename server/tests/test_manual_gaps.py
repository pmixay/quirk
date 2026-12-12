"""Gaps closed from the screenshare manuals: the guide's remaining memory
strings, more invisible characters in names, Defender exclusion events."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from test_modcheck_corpus import load

from quirk_server import plan
from quirk_server import signatures as sig
from quirk_server.analysis import eventlogs, filecheck, memory, usn
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.analysis.files import CHEAT_CODE_MARKERS
from quirk_server.analysis.names import has_invisible_chars, invisible_chars
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.modcheck.checker import parse_jar, path_signals
from quirk_server.modcheck.deep import _Matchers

T0 = int(time.time()) - 3600
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
EXCL = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\"


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, ?, ?, 'in_progress')",
               (T0, T0 + 1800))
    pin_id = db.scalar("SELECT id FROM pins")
    procs = {"processes": [{"pid": 200, "name": "javaw.exe", "path": "C:\\x\\javaw.exe",
                            "cmdline": "javaw.exe -cp x.jar net.minecraft.client.main.Main --version 1.21"}]}
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 1, 'processes', 0, ?)", (pin_id, pack_raw(procs)))
    return AnalysisContext(db, Settings(), pin_id)


def levels(rep) -> dict[str, str]:
    return {f.title: f.severity for f in rep.findings}


# -- memory strings ---------------------------------------------------------------------


def _hits(*patterns: str) -> dict:
    table = {p: w for w, _, p in plan.memory_signature_table()}
    return {"processes": [{"pid": 200, "name": "javaw.exe", "opened": True, "bytes_scanned": 1 << 30,
                           "hits": [{"sig_id": table[p.encode("latin-1")], "count": 1, "encoding": "ascii", "contexts": [p]}
                                    for p in patterns]}]}


@pytest.mark.parametrize("pattern,client", [
    ("net.minecraftforge.ASMEventHandler.31.wait(long, int)", "inject hitboxes"),
    ("by.kayn.", "by.kayn hitboxes"), ("by/kayn/", "by.kayn hitboxes"),
    ("forge.commons.", "DreamPool"), ("forge/commons/", "DreamPool"),
])
def test_distinctive_guide_strings_detect_alone(ctx, pattern, client):
    rep = memory.analyze(_hits(pattern), ctx)
    assert [(e.client, e.level) for e in rep.evidence] == [(client, "detect")]


def test_server_addresses_and_short_strings_need_a_second_string(ctx):
    rep = memory.analyze(_hits("51.38.144.18"), ctx)  # a server the player may have joined
    assert [e.level for e in rep.evidence] == ["warning"]
    assert not memory.analyze(_hits("3YT,<2"), ctx).evidence  # six characters: context
    rep = memory.analyze(_hits("3YT,<2", "51.38.144.18"), ctx)
    assert sorted((e.client, e.level) for e in rep.evidence) == [("Troxill Free", "detect"), ("Troxill Legit", "detect")]
    rep = memory.analyze(_hits("212.113.106.115", "{qZ<Dq"), ctx)
    assert [e.level for e in rep.evidence] == ["detect", "detect"]


def test_vec_dll_is_a_path_and_a_warning(ctx):
    assert [e.level for e in memory.analyze(_hits("\\vec.dll"), ctx).evidence] == ["warning"]
    assert not sig.is_code_path("vec.dll") and not sig.is_code_path("51.38.144.18")


def test_new_strings_are_no_log_markers_and_ips_stay_out_of_jars():
    for p in ("51.38.144.18", "212.113.106.115", "\\vec.dll", "3YT,<2"):
        assert p not in CHEAT_CODE_MARKERS
    variants = set(_Matchers().variant_sig)
    assert {"by.kayn.", "forge/commons/"} <= variants
    assert not {"51.38.144.18", "212.113.106.115", "3YT,<2"} & variants  # need a group, jars have none


# -- invisible characters -----------------------------------------------------------------


@pytest.mark.parametrize("name,chars", [
    ("Nurs\u00adultan.exe", ["U+00AD"]), ("cheat\u3164.jar", ["U+3164"]), ("\u115fa.exe", ["U+115F"]),
    ("a\u1160.dll", ["U+1160"]), ("x\u180ey.jar", ["U+180E"]), ("x\uffa0.jar", ["U+FFA0"]), ("abc\u200d.exe", ["U+200D"]),
    ("cheat\u200b.exe", ["U+200B"]), ("evil\u202egpj.exe", ["U+202E"]),
])
def test_invisible_characters(name, chars):
    assert invisible_chars(name) == chars


@pytest.mark.parametrize("name", [
    "\ud55c\uae00\ubaa8\ub4dc.jar",  # Korean
    "\ud55c\u3164\uae00.exe",  # Hangul filler between Korean syllables
    "\u1100\u1160\u11a8.exe",  # conjoining jamo with a filler
    "\u1820\u180e\u1821.exe",  # Mongolian vowel separator between Mongolian letters
    "\u0628\u0631\u0646\u0627\u0645\u0647\u200c\u0647\u0627.exe",  # Persian word with a zero-width non-joiner
    "\U0001F468\u200d\U0001F469.exe",  # emoji sequence
    "\u0447\u0438\u0442.jar", "sodium-fabric-0.6.0+mc1.21.1.jar", "Lunar Client v3.2.exe",
])
def test_scripts_that_use_these_characters_are_normal(name):
    assert not has_invisible_chars(name)


def _jar(name: str, meta_name: str | None = None):
    return parse_jar({"path": "C:\\Users\\a\\AppData\\Roaming\\.minecraft\\mods\\" + name, "name": name, "class_count": 5,
                      "meta": {"name": meta_name, "mod_id": None}})


def test_invisible_jar_name_in_the_mods_folder():
    s = [x for x in path_signals(_jar("sodium\u200b.jar", "Sodium")) if x.subject == "invisible_name"]
    assert [(x.level, x.finding) for x in s] == [("warning", True)] and "\\u200b" in s[0].reason


def test_no_legit_mod_file_name_has_invisible_characters():
    legit = load("legit_mods.json")
    flagged = [m["file_name"] for m in legit if any(s.subject == "invisible_name" for s in path_signals(_jar(m["file_name"], m.get("meta_name"))))]
    assert not flagged


def test_invisible_names_in_the_journal(ctx):
    recs = [{"name": "Discord\u200b.exe", "parent": "C:\\Users\\a\\Downloads", "time_unix": T0 - 600, "reasons": ["FILE_CREATE"], "file_ref": 1},
            {"name": "\ud55c\u3164\uae00.exe", "parent": "C:\\Users\\a", "time_unix": T0 - 600, "reasons": ["FILE_CREATE"], "file_ref": 2},
            {"name": "notes\u200b.txt", "parent": "C:\\Users\\a", "time_unix": T0 - 600, "reasons": ["FILE_CREATE"], "file_ref": 3}]
    rep = usn.analyze({"volumes": [{"volume": "C:", "records": recs}]}, ctx)
    assert levels(rep)["Invisible characters in program or archive names"] == "warning"
    t = next(t for t in rep.tables if t.title == "Names with invisible characters")
    assert [r[1] for r in t.rows] == ["C:\\Users\\a\\Downloads\\Discord\u200b.exe"]


def test_invisible_name_in_the_file_type_check(ctx):
    rep = filecheck.analyze({"scanned": 1, "mismatches": [
        {"path": "C:\\Users\\a\\Music\\song\u00ad.mp3", "ext": ".mp3", "magic_hex": "4d5a9000", "size": 10}]}, ctx)
    assert levels(rep)["Invisible characters in a file name"] == "warning"


# -- Defender 5007 --------------------------------------------------------------------------


def _5007(ts: int, new: str = "", old: str = "") -> dict:
    return {"channel": DEFENDER, "event_id": 5007, "time_unix": ts,
            "data": [["Product Name", "Microsoft Defender Antivirus"], ["Old Value", old], ["New Value", new]]}


def test_5007_is_queried_on_its_own():
    q = [x for x in plan._event_logs(None)["queries"] if 5007 in x["event_ids"]]
    assert q == [{"channel": DEFENDER, "event_ids": [5007], "provider": None, "max_age_hours": 24 * 7}]


def test_exclusion_added_shortly_before_the_check(ctx):
    rep = eventlogs.analyze({"events": [_5007(T0 - 3 * 3600, EXCL + "Paths\\C:\\Users\\a\\Downloads = 0x0")]}, ctx)
    assert levels(rep) == {"Defender exclusion added for a game or download folder within 24 hours of the check": "warning"}
    rep = eventlogs.analyze({"events": [_5007(T0 - 3 * 3600, EXCL + "Paths\\D:\\Games\\Tool = 0x0")]}, ctx)
    assert levels(rep) == {"Defender exclusion added for a file or folder within 24 hours of the check": "warning"}
    t = next(t for t in rep.tables if t.title == "Defender exclusion changes")
    assert t.rows[0][1:] == ["added", "paths", "D:\\Games\\Tool"]


def test_exclusion_for_a_cheat_file_is_a_detect(ctx):
    rep = eventlogs.analyze({"events": [_5007(T0 - 5 * 86_400, EXCL + "Paths\\C:\\Users\\a\\Desktop\\nursultan.exe = 0x0")]}, ctx)
    assert levels(rep) == {"Defender exclusion added for a Nursultan file": "detect"}


def test_old_dev_and_unrelated_changes_are_quiet(ctx):
    events = [
        _5007(T0 - 3 * 86_400, EXCL + "Paths\\C:\\Users\\a\\Downloads = 0x0"),  # older than a day: the registry check covers it
        _5007(T0 - 3600, EXCL + "Paths\\C:\\Users\\a\\AppData\\Local\\JetBrains\\Toolbox = 0x0"),
        _5007(T0 - 3600, "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Scan\\AvgCPULoadFactor = 0x32",
              "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Scan\\AvgCPULoadFactor = 0x14"),
    ]
    rep = eventlogs.analyze({"events": events}, ctx)
    assert {t: lv for t, lv in levels(rep).items() if lv != "info"} == {}
    assert "Defender exclusion added for a developer tool" in levels(rep)


def test_exclusion_removed_before_the_check(ctx):
    rep = eventlogs.analyze({"events": [_5007(T0 - 600, old=EXCL + "Extensions\\jar = 0x0")]}, ctx)
    assert [lv for t, lv in levels(rep).items() if t.startswith("Defender exclusion removed")] == ["warning"]
