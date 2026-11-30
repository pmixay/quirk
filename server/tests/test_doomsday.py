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
    assert "Cheat client code: Doomsday loader" in d
    assert "Encrypted client behind every loader's entry point" in d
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
    d = [f for f in rep.findings if f.severity == "detect"]
    assert [f.title for f in d] == ["Cheat client code loaded in the game: Doomsday loader"]
    assert "classes f, h, n in package net.java" in d[0].detail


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
    assert "Doomsday signature in javaw.exe (PID 200)" in [f.title for f in rep.findings if f.severity == "detect"]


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
    d = [f for f in rep.findings if f.severity == "detect"]
    assert [f.title for f in d] == ["Doomsday cache folder present in the game folder"]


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
