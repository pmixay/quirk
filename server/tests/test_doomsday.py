"""Doomsday and other clients that hide inside the game.

Shapes taken from a real Doomsday loader jar (not stored here) and a real scan
of a game with it injected: single-letter loader classes directly in
``net/java/``, an encrypted payload behind Fabric / Forge / old Forge /
ModLoader / LabyMod / Java agent / ``java -jar`` entry points, a class loader
that is itself a hidden class, classes with names no compiler produces, and a
``doomsday`` cache folder in the working directory. Also: Lunar's anti-cheat
keeps blocklists of cheat strings in its heap, which are no evidence.
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path

import jarfixtures as J
import pytest

from quirk_server import plan
from quirk_server.analysis import jvm, memory, traces
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.modcheck.deep import analyze_bytes

LUNAR_CMD = ("C:\\Users\\steve\\.lunarclient\\jre\\bin\\javaw.exe -Xmx4G -cp lunar.jar com.moonsworth.lunar.genesis.Genesis "
             "--version 1.8.9 --gameDir C:\\Users\\steve\\.lunarclient\\offline\\multiver")
VANILLA_CMD = ("C:\\Program Files\\Java\\bin\\javaw.exe -cp x.jar net.minecraft.client.main.Main --version 1.21 "
               "--gameDir C:\\Users\\steve\\AppData\\Roaming\\.minecraft")


def _random(n: int) -> bytes:
    rng = random.Random(n)
    return bytes(rng.getrandbits(8) for _ in range(n))


def doomsday_like_jar(net_java: bool = True) -> bytes:
    pkg = "net/java" if net_java else "dev/hudplus"
    loader = (J.ClassBuilder(f"{pkg}/n").method_ref("java/lang/ClassLoader", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;")
              .string("/64FV7OQUIMC8I").build())
    return J.jar({
        f"{pkg}/n.class": loader,
        f"{pkg}/f.class": J.ClassBuilder(f"{pkg}/f").build(),
        f"{pkg}/h.class": J.ClassBuilder(f"{pkg}/h").build(),
        "mod_d.class": J.ClassBuilder("mod_d").build(),
        f"{pkg}/a": _random(120_000),
        "64FV7OQUIMC8I": _random(300_000),
        "META-INF/MANIFEST.MF": f"Manifest-Version: 1.0\r\nPremain-Class: {pkg.replace('/', '.')}.f\r\nMain-Class: {pkg.replace('/', '.')}.n\r\n",
        "fabric.mod.json": J.fabric_json("dd", "dd", entrypoints={"main": [f"{pkg.replace('/', '.')}.h"]}),
        "META-INF/mods.toml": 'modLoader="javafml"\nloaderVersion="[25,)"\nlicense=" "\n[[mods]]\nmodId="dd"\nversion="1.0"\n',
        "mcmod.info": '[{"modid":"dd","url":"","description":""}]',
        "addon3.json": '{"uuid":"bf6c3f3c-0c70-46b6-8e0d-16601f6e2850","name":"Full Bright","mainClass":"net.java.r"}',
    })


def levels(res, level: str) -> list[str]:
    return [f.title for f in res.findings if f.level == level]


# -- the loader jar (mods folder, LabyMod addons, uploads) -----------------------


def test_doomsday_loader_jar_is_detected():
    res = analyze_bytes(doomsday_like_jar(), "1UB37IN.jar")
    d = levels(res, "detect")
    assert "Cheat client loader classes" in d
    assert "Encrypted client behind every loader's entry point" in d
    assert "Doomsday" in {f.client for f in res.findings}
    # moderators see the jar's own entries, never the client name or the rule that matched
    assert not any("Doomsday" in f.title or "Doomsday" in f.detail for f in res.findings)
    loader = next(f for f in res.findings if f.title == "Cheat client loader classes")
    assert "net/java" not in loader.detail
    f = next(f for f in res.findings if f.title.startswith("Encrypted client"))
    assert "Fabric" in f.detail and "LabyMod addon" in f.detail and "Java agent" in f.detail


def test_encrypted_payload_without_the_disguises_is_a_warning():
    data = J.jar({
        "dev/hudplus/n.class": J.ClassBuilder("dev/hudplus/n")
        .method_ref("java/lang/ClassLoader", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;").build(),
        "dev/hudplus/blob": _random(100_000),
        "fabric.mod.json": J.fabric_json("hudplus", "HUD Plus"),
    })
    res = analyze_bytes(data, "hudplus.jar")
    assert "Decrypts its classes from bundled data" in levels(res, "warning")
    assert not levels(res, "detect")


def test_same_structure_elsewhere_is_still_caught_by_the_entry_points():
    res = analyze_bytes(doomsday_like_jar(net_java=False), "x.jar")
    assert levels(res, "detect") == ["Encrypted client behind every loader's entry point"]


def test_jinput_in_net_java_subpackages_is_not_doomsday():
    data = J.jar({"net/java/games/input/Controller.class": J.ClassBuilder("net/java/games/input/Controller").build(),
                  "fabric.mod.json": J.fabric_json("lib", "Lib")})
    assert not levels(analyze_bytes(data, "jinput.jar"), "detect")


def test_compressed_data_without_class_definition_is_quiet():
    data = J.jar({"assets/x/sounds.bin": _random(200_000), "fabric.mod.json": J.fabric_json("snd", "Sounds")})
    res = analyze_bytes(data, "sounds.jar")
    assert not [f for f in res.findings if "encrypt" in f.title.lower() or "Decrypts" in f.title]


# -- the game -----------------------------------------------------------------------


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, 0, 0, 'in_progress')")
    pin_id = db.scalar("SELECT id FROM pins")
    procs = {"processes": [{"pid": 100, "name": "javaw.exe", "path": "C:\\x\\javaw.exe", "cmdline": LUNAR_CMD},
                           {"pid": 200, "name": "javaw.exe", "path": "C:\\x\\javaw.exe", "cmdline": VANILLA_CMD}]}
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 1, 'processes', 0, ?)", (pin_id, pack_raw(procs)))
    return AnalysisContext(db, Settings(), pin_id)


def probe_report(**over) -> dict:
    base = {
        "ok": True, "classes_total": 100, "properties": [["java.version", "1.8.0_402"], ["user.dir", "C:\\Users\\steve\\.lunarclient\\offline\\multiver"]],
        "loaders": [{"id": 0, "class_name": "", "classes": 1},
                    {"id": 1, "class_name": "net.minecraft.launchwrapper.LaunchClassLoader", "classes": 3}],
        "sources": ["file:/C:/Users/steve/.lunarclient/offline/multiver/lunar-prod-optifine.jar"],
        "packages": [{"name": "net.minecraft.client", "loader": 1, "source": 0, "classes": ["Minecraft"]}],
        "hits": [], "agents": {"instrumentation_loaded": False}, "threads": [],
    }
    base.update(over)
    return base


def run_probe(ctx, report: dict, pid: int = 100):
    ctx.db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 2, 'jvm_probe', 0, ?)",
                   (ctx.pin_id, pack_raw({"available": True, "processes": [{"pid": pid, "injected": True, "report": report}]})))
    ctx._cache.pop("jvm_probe", None)
    return jvm.analyze({"available": True, "processes": [{"pid": pid, "injected": True, "report": report}]}, ctx)


def test_hidden_class_loader_with_memory_classes(ctx):
    """As seen in a real scan: 1413 classes loaded by a loader that is a hidden class."""
    r = probe_report()
    r["loaders"].append({"id": 2, "class_name": "wt \ue001.\ue002\ue0035b\ue004a\ue005ycbcxf.0x0000018812354000", "classes": 1416})
    r["packages"].append({"name": "wt \ue001", "loader": 2, "source": None,
                          "classes": [f"\ue010{i}jp\ue011e\ue0125\ue0134" for i in range(1413)]})
    rep = run_probe(ctx, r)
    d = [f for f in rep.findings if f.severity == "detect"]
    assert [f.title for f in d] == ["Classes defined from memory by a hidden class loader"]
    assert "\\ue001" in d[0].detail  # invisible characters are shown escaped


def test_obfuscated_names_from_memory(ctx):
    r = probe_report()
    r["loaders"].append({"id": 2, "class_name": "a.b.C", "classes": 30})
    r["packages"].append({"name": "x", "loader": 2, "source": None, "classes": [f"o\u0870{i}g\u08712ycbc" for i in range(30)]})
    rep = run_probe(ctx, r)
    assert "Classes defined from memory with obfuscated names" in [f.title for f in rep.findings if f.severity == "detect"]


@pytest.mark.parametrize("name", ["Игрок", "PlayerRenderer", "a", "Ab$1", "MixinMinecraft$Inner", "名前"])
def test_ordinary_names_are_not_obfuscated(name):
    assert not jvm._obfuscated_name(name)


@pytest.mark.parametrize("name", ["wt x", "a\u200bb", "o\u0870g", "x\ue000", "Иgrok"])
def test_obfuscated_names(name):
    assert jvm._obfuscated_name(name)


def test_plain_memory_classes_stay_a_warning(ctx):
    r = probe_report()
    r["loaders"].append({"id": 2, "class_name": "a.b.C", "classes": 3})
    r["packages"].append({"name": "x.y.client", "loader": 2, "source": None, "classes": ["Render", "Hud", "Gui"]})
    rep = run_probe(ctx, r)
    assert [f.title for f in rep.findings if f.severity in ("warning", "detect")] == ["Classes defined from memory, with no jar behind them"]


def test_doomsday_loader_classes_in_the_game(ctx):
    r = probe_report()
    r["sources"].append("file:/C:/Users/steve/AppData/Roaming/.minecraft/mods/dd.jar")
    r["packages"].append({"name": "net.java", "loader": 1, "source": 1, "classes": ["f", "h", "n"]})
    r["packages"].append({"name": "net.java.games.input", "loader": 1, "source": 0, "classes": ["Controller"]})
    rep = run_probe(ctx, r)
    assert not [f for f in rep.findings if f.severity == "detect"]  # no generic finding names it
    ev = [e for e in rep.evidence if e.client == "Doomsday"]
    assert len(ev) == 1 and "f, h, n in package net.java" in ev[0].proof


def test_reserved_interface_slot_is_context(ctx):
    r = probe_report(interfaces={"checked": True, "jvm_module": "jvm.dll", "hooks": [], "reserved": [
        {"table": "jni", "index": 3, "function": "", "kind": "reserved", "target": 0x1F0000, "target_module": None}]})
    rep = run_probe(ctx, r)
    assert not [f for f in rep.findings if f.severity in ("warning", "detect")]
    assert "A reserved JVM interface slot holds a pointer" in [f.title for f in rep.findings if f.severity == "info"]


# -- the heap of anti-cheat clients ----------------------------------------------------


def _memory_raw(pid: int, pattern: bytes, count: int = 4) -> dict:
    wid = next(w for w, _, p in plan.memory_signature_table() if p == pattern)
    return {"processes": [{"pid": pid, "name": "javaw.exe", "opened": True, "bytes_scanned": 1 << 30,
                           "hits": [{"sig_id": wid, "count": count, "encoding": "ascii",
                                     "contexts": ["...stubborn.website.........[doomsdayclient.com].......K....."]}]}]}


def test_lunar_blocklist_strings_are_not_evidence(ctx):
    rep = memory.analyze(_memory_raw(100, b"doomsdayclient.com"), ctx)
    assert not [f for f in rep.findings if f.severity in ("warning", "detect")]
    generic = next(t for t in rep.tables if t.title.startswith("Generic"))
    assert generic.rows  # still listed as context


def test_the_same_string_in_a_vanilla_game_is_a_detect(ctx):
    rep = memory.analyze(_memory_raw(200, b"doomsdayclient.com"), ctx)
    assert [(e.client, e.level) for e in rep.evidence] == [("Doomsday", "detect")]
    t = next(t for t in rep.tables if t.title.startswith("Signature hits"))
    assert t.private  # the signature is for admins


# -- the strings a public Doomsday memory checker searches for --------------------------


def _memory_hits(pid: int, *patterns: bytes) -> dict:
    table = {p: w for w, _, p in plan.memory_signature_table()}
    return {"processes": [{"pid": pid, "name": "javaw.exe", "opened": True, "bytes_scanned": 1 << 30,
                           "hits": [{"sig_id": table[p], "count": 1, "encoding": "ascii", "contexts": [f"..{p.decode()}.."]}
                                    for p in patterns]}]}


def test_long_doomsday_heap_string_is_enough_alone(ctx):
    rep = memory.analyze(_memory_hits(200, b"SEkQGOMFk]gRcHy`LH^"), ctx)
    assert [(e.client, e.level) for e in rep.evidence] == [("Doomsday", "detect")]
    assert "class/package path" not in rep.evidence[0].proof  # random text with a ']' is no package path


def test_short_doomsday_heap_string_alone_is_context(ctx):
    for weak in (b"VURwU", b"mz42dq", b"pHaPUMq", b"JJJJnnnn"):
        rep = memory.analyze(_memory_hits(200, weak), ctx)
        assert not rep.evidence, weak
        generic = next(t for t in rep.tables if t.title.startswith("Generic"))
        assert [r[2] for r in generic.rows] == [weak.decode()]


def test_short_doomsday_heap_strings_back_each_other_up(ctx):
    rep = memory.analyze(_memory_hits(200, b"VURwU", b"mz42dq"), ctx)
    assert sorted((e.client, e.level) for e in rep.evidence) == [("Doomsday", "detect")] * 2
    assert any("Together with 'mz42dq'" in e.proof for e in rep.evidence)
    # a long string backs a short one up as well
    rep = memory.analyze(_memory_hits(200, b"JJJJnnnn", b"sMS`EqNZ_U"), ctx)
    assert sorted(e.level for e in rep.evidence) == ["detect", "detect"]


def test_doomsday_heap_strings_in_lunar_stay_context(ctx):
    rep = memory.analyze(_memory_hits(100, b"VURwU", b"mz42dq", b"iTxHWpLAud"), ctx)
    assert not rep.evidence
    assert not [f for f in rep.findings if f.severity in ("warning", "detect")]


def test_short_doomsday_strings_back_each_other_up_in_memory_classes(ctx):
    table = {p: w for w, _, p in plan.memory_signature_table()}
    r = probe_report()
    r["loaders"].append({"id": 2, "class_name": "a.L", "classes": 2})
    r["packages"].append({"name": "x", "loader": 2, "source": None, "classes": ["Y", "Z"]})
    r["hits"] = [{"signature": table[b"pHaPUMq"], "class": "x.Y", "loader": 2, "source": None, "context": "pHaPUMq"}]
    assert ("Doomsday", "detect") not in [(e.client, e.level) for e in jvm.analyze(
        {"available": True, "processes": [{"pid": 200, "injected": True, "report": r}]}, ctx).evidence]
    r["hits"].append({"signature": table[b"VURwU"], "class": "x.Z", "loader": 2, "source": None, "context": "VURwU"})
    lv = [e.level for e in run_probe(ctx, r, pid=200).evidence if e.client == "Doomsday"]
    assert lv == ["detect", "detect"]


def test_short_doomsday_strings_are_not_matched_in_jars():
    from quirk_server import signatures as sig
    from quirk_server.modcheck import deep

    weak = {s.pattern for s in sig.MEMORY_SIGNATURES if sig.needs_corroboration(s) and s.client == "Doomsday"}
    assert weak == {"VURwU", "mz42dq", "pHaPUMq", "JJJJnnnn"}
    assert not weak & set(deep._Matchers().variant_sig)


def test_heap_search_skipped_only_for_probed_anticheat_clients(ctx):
    assert plan.heap_search_skipped(ctx) == []  # nothing probed yet
    ctx.db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 3, 'jvm_probe', 0, ?)",
                   (ctx.pin_id, pack_raw({"available": True, "processes": [
                       {"pid": 100, "injected": True, "report": {"ok": True}}, {"pid": 200, "injected": True, "report": {"ok": True}}]})))
    ctx._cache.pop("jvm_probe", None)
    assert plan.heap_search_skipped(ctx) == [100]
    spec = plan._memory(ctx)
    assert spec["skip_signature_pids"] == [100] and spec["max_region_bytes"] == 0
    rep = memory.analyze({"processes": [{"pid": 100, "name": "javaw.exe", "opened": True, "bytes_scanned": 0, "truncated": True}]}, ctx)
    titles = [f.title for f in rep.findings]
    assert "Heap of javaw.exe (PID 100) not searched for signatures" in titles
    assert not any("hit the size limit" in t for t in titles)


# -- the cache folder -------------------------------------------------------------------


def test_doomsday_cache_folder(ctx):
    rep = traces.analyze({"entries": [{"path": "C:\\Users\\steve\\AppData\\Roaming\\.minecraft\\doomsday", "exists": True},
                                      {"path": "C:\\Users\\steve\\Downloads\\doomsday", "exists": False},
                                      {"path": "C:\\Users\\steve\\notdoomsday", "exists": True}]}, ctx)
    assert not [f for f in rep.findings if f.severity == "detect"]
    assert [(e.client, e.level) for e in rep.evidence] == [("Doomsday", "detect")]
    assert ".minecraft\\doomsday" in rep.evidence[0].proof


def test_cache_folder_is_looked_for_in_working_directories(ctx):
    run_probe(ctx, probe_report(), pid=100)
    ctx.db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 4, 'prefetch', 0, ?)",
                   (ctx.pin_id, pack_raw({"files": [{"file_name": "JAVAW.EXE-1234ABCD.pf", "exe_name": "JAVAW.EXE",
                                                     "references": ["C:\\USERS\\STEVE\\DOWNLOADS\\1UB37IN.JAR"]}]})))
    ctx._cache.pop("prefetch", None)
    paths = [p.lower() for p in plan._stat_paths(ctx)["paths"]]
    assert "c:\\users\\steve\\.lunarclient\\offline\\multiver\\doomsday" in paths
    assert "c:\\users\\steve\\downloads\\doomsday" in paths
    assert "c:\\users\\steve\\appdata\\roaming\\.minecraft\\doomsday" in paths


# -- after the self-destruct (from a real scan) ----------------------------------------


def _usn(*recs) -> dict:
    return {"volumes": [{"volume": "C:", "journal_id": 0, "records": list(recs)}]}


def _r(ts: int, name: str, parent: str | None, reasons: list[str], ref: int = 7) -> dict:
    return {"time_unix": ts, "name": name, "parent": parent, "reasons": reasons, "file_ref": ref}


def _java_ran(ctx, *paths: str) -> None:
    ctx.db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 9, 'prefetch', 0, ?)",
                   (ctx.pin_id, pack_raw({"files": [{"file_name": "JAVAW.EXE-F500EE52.pf", "exe_name": "JAVAW.EXE",
                                                     "references": list(paths)}]})))
    ctx._cache.pop("prefetch", None)


def test_self_destruct_wipe_of_a_jar_java_ran(ctx):
    from quirk_server.analysis import usn

    t = int(__import__("time").time()) - 60
    dl = "C:\\Users\\pk020\\Downloads"
    _java_ran(ctx, f"{dl}\\HZ6UR9SU6BM.JAR")
    rep = usn.analyze(_usn(
        _r(t - 180, "Не подтвержден 717814.crdownload", dl, ["rename_old"], 5),
        _r(t - 180, "hz6ur9su6bm.jar", dl, ["rename_new", "close"], 5),
        _r(t, "hz6ur9su6bm.jar", dl, ["delete", "close"]),
        _r(t, "hz6ur9su6bm.jar", dl, ["create", "close"]),
        _r(t, "hz6ur9su6bm.jar", dl, ["delete", "close"]),
    ), ctx)
    d = [f for f in rep.findings if f.title.startswith("File wiped")]
    assert [(f.severity, f.title) for f in d] == [("detect", "File wiped and deleted after Java ran it")]
    assert "downloaded, run with Java" in d[0].detail
    # the same delete twice is one row
    rows = next(t for t in rep.tables if t.title.startswith("Deleted")).rows
    assert len([r for r in rows if r[1].lower().endswith("hz6ur9su6bm.jar")]) == 1


def test_wipe_without_java_is_a_warning_and_plain_delete_is_not_a_wipe(ctx):
    from quirk_server.analysis import usn

    t = int(__import__("time").time()) - 60
    dl = "C:\\Users\\pk020\\Downloads"
    rep = usn.analyze(_usn(_r(t, "tool.exe", dl, ["delete"]), _r(t + 1, "tool.exe", dl, ["create"]),
                           _r(t + 2, "tool.exe", dl, ["delete"]), _r(t, "other.jar", dl, ["delete"])), ctx)
    assert [(f.severity, f.title) for f in rep.findings if f.title.startswith("File wiped")] == [("warning", "File wiped and deleted")]
    # a re-download much later is not a wipe
    rep = usn.analyze(_usn(_r(t, "a.jar", dl, ["delete"]), _r(t + 60, "a.jar", dl, ["create"]), _r(t + 120, "a.jar", dl, ["delete"])), ctx)
    assert not [f for f in rep.findings if f.title.startswith("File wiped")]


def test_lunar_shim_jar_deleted_with_its_folder(ctx):
    """Lunar's Fabric shim unpacks into %TEMP%\\lunar-fabric-shim-<random>\\ and removes it:
    the journal has no folder, Java's prefetch knows where it was."""
    from quirk_server.analysis import traces, usn

    shim = "C:\\Users\\pk020\\AppData\\Local\\Temp\\LUNAR-FABRIC-SHIM-XUA96D\\MIXINEXTRAS-0.5.5.JAR"
    _java_ran(ctx, shim)
    t = int(__import__("time").time()) - 60
    rep = usn.analyze(_usn(_r(t, "mixinextras-0.5.5.jar", None, ["delete", "close"])), ctx)
    assert not [f for f in rep.findings if f.severity in ("warning", "detect")]
    rep = traces.analyze({"entries": [{"path": shim, "exists": False}]}, ctx)
    assert not [f for f in rep.findings if f.severity in ("warning", "detect")]


def test_renamed_scanner_download_is_recognised_by_its_exact_size(ctx):
    ctx.db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('BBBBBB', '', NULL, 0, 0, 'finished')")
    ctx.db.execute("INSERT INTO downloads (pin_id, token_hash, exe_sha256, exe_size, challenges, ip, user_agent, created_at) "
                   "VALUES ((SELECT id FROM pins WHERE pin = 'BBBBBB'), 'x', '', 6848000, '[]', '', '', 0)")
    from quirk_server.analysis.selfid import SelfIdentity

    me = SelfIdentity(ctx.db, ctx.pin_id, None, None)
    assert me.is_self_item({"original_path": "C:\\Users\\a\\Downloads\\quirk.exe", "size": 6848000})
    assert me.is_self_item({"original_path": "C:\\Users\\a\\Downloads\\quirk (2).exe", "size": 6848000})
    assert not me.is_self_item({"original_path": "C:\\Users\\a\\Downloads\\quirk.exe", "size": 4_000_000})  # another file
    assert not me.is_self_item({"path": "C:\\Users\\a\\Downloads\\quirk.exe"})  # no size: stays visible
    assert not me.is_self_item({"original_path": "C:\\Users\\a\\Downloads\\loader.exe", "size": 6848000})


def test_hidden_loader_detect_counts_only_its_own_classes(ctx):
    r = probe_report()
    r["sources"].append("file:/C:/Users/steve/.lunarclient/offline/multiver/genesis-0.1.0-SNAPSHOT-all.jar")
    r["loaders"].append({"id": 2, "class_name": "com.moonsworth.lunar.genesis.e", "classes": 20, "source": 1})
    r["loaders"].append({"id": 3, "class_name": "\x1d\x1c\x0ed.\x1e2\r.0x00000272ad5c1800", "classes": 1678})
    r["packages"].append({"name": "net.minecraft", "loader": 2, "source": None,
                          "classes": ["class_338$Anonymous$2f2463181dac35acb3668aef33257091", "class_630$a$d5e7d6a096513432b1d43fb7ca97d5b2"]})
    r["packages"].append({"name": "\x1d\x1c\x0ed", "loader": 3, "source": None, "classes": [f"\x1d{i}\x0f" for i in range(1678)]})
    r["hidden_classes"] = [{"name": "\x1d\x1c\x0ed.\x1e2\r.0x00000272ad5c1800", "loader": 3}]
    rep = run_probe(ctx, r)
    d = [f for f in rep.findings if f.severity == "detect"]
    assert [f.title for f in d] == ["Classes defined from memory by a hidden class loader"]
    assert "1678 classes" in d[0].detail and "net.minecraft" not in d[0].detail
    assert not [f for f in rep.findings if f.title == "Hidden classes that are not lambdas"]  # the loader itself, already reported



# -- client identification ----------------------------------------------------------------


def test_client_identification_and_redaction():
    from quirk_server import clients
    from quirk_server.report import StageReport, redact

    mem = StageReport("memory_scan", "Memory")
    mem.evidence_for("Doomsday", "javaw.exe (PID 1): 'sMS`EqNZ_U' found 1x")
    mem.table("Signature hits, javaw.exe (PID 1)", ["Client", "Pattern"], [["Doomsday", "sMS`EqNZ_U"]], private=True)
    files = StageReport("stat_paths", "Traced files")
    files.evidence_for("Doomsday", "its folder C:\\x\\doomsday exists")
    dns = StageReport("system_info", "System")
    dns.evidence_for("Vape", "DNS cache: vape.gg", "warning")
    old = StageReport("prefetch", "Prefetch")
    old.evidence_for("Akrien", "old trace", inactive=True)
    built = clients.build({k: (r.title, r.to_dict()) for k, r in
                           (("memory_scan", mem), ("stat_paths", files), ("system_info", dns), ("prefetch", old))})
    got = {f.title: f for f in built.findings}
    assert got["Doomsday client"].severity == "detect" and not got["Doomsday client"].inactive
    d = got["Doomsday client"]
    assert d.private and "- Memory: javaw.exe (PID 1): 'sMS`EqNZ_U' found 1x" in d.detail and "- Traced files:" in d.detail
    assert got["Vape client"].severity == "warning"
    assert got["Akrien client"].inactive
    # what a moderator receives: no evidence, no private tables or details
    for rep in (built.to_dict(), mem.to_dict()):
        r = redact(rep)
        text = json.dumps(r)
        assert "sMS`EqNZ_U" not in text and "evidence" not in r
    assert all(f["detail"] == "" for f in redact(built.to_dict())["findings"])  # no justification at all
    assert "sMS`EqNZ_U" in json.dumps(mem.to_dict())  # admins keep it


def test_strings_built_one_character_at_a_time():
    from quirk_server.modcheck.classfile import built_strings

    # aload_2; bipush 'D'; invokevirtual #40 append(C); pop; ... as Doomsday's loader does
    code = bytearray()
    for ch in "DoomsDay":
        code += bytes([0x2C, 0x10, ord(ch), 0xB6, 0x00, 40, 0x57])
    code += bytes([0xB1])  # return
    assert built_strings(bytes(code), {40}) == ["DoomsDay"]
    # sipush for characters above 127, iconst for small values; another method ref breaks the run
    code = bytes([0x11, 0x04, 0x1F, 0xB6, 0, 40, 0x11, 0x04, 0x20, 0xB6, 0, 40, 0x10, 0x41, 0xB6, 0, 40, 0x10, 0x42, 0xB6, 0, 40])
    assert built_strings(code, {40}) == ["ПРAB"]
    assert built_strings(bytes([0x10, 0x41, 0xB6, 0, 41] * 6), {40}) == []
    assert built_strings(bytes([0x10, 0x41, 0xB6, 0, 40] * 3), {40}) == []  # under 4 characters


def test_doomsday_obfuscator_fingerprint():
    marker = "\x16\x13\x0ft\x0f"
    names = [f"\x1d{i:04d}\x0e{marker}{chr(97 + i % 26)}{chr(98 + i % 20)}" for i in range(400)]
    found = jvm._build_marker(names)
    assert found and (marker[1:-1] in found)
    # printable names with a shared suffix (class_NNNN, ...Mixin) are not it
    assert jvm._build_marker([f"class_{i}" for i in range(400)]) is None
    assert jvm._build_marker([f"Render{i}Mixin" for i in range(400)]) is None
    assert jvm._build_marker(names[:100]) is None  # too few classes
    mixed = names[:300] + [f"\x1d{i}\x0eqq{i % 7}zz" for i in range(100)]
    assert jvm._build_marker(mixed) is None  # under 90% share it
