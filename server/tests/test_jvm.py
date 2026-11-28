"""Game internals (JVM probe) analysis."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from quirk_server.analysis import jvm
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.plan import memory_signature_table

FIXTURE = Path(__file__).parent / "fixtures" / "jvm_probe_cheat_report.json"


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, 0, 0, 'in_progress')")
    pin_id = db.scalar("SELECT id FROM pins")
    procs = {"processes": [{"pid": 777, "name": "javaw.exe", "path": "C:\\Java\\bin\\javaw.exe",
                            "cmdline": "javaw.exe -javaagent:C:\\x\\agent.jar net.minecraft.client.main.Main --version 1.21"}]}
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 1, 'processes', 0, ?)", (pin_id, pack_raw(procs)))
    return AnalysisContext(db, Settings(), pin_id)


def run(ctx, report: dict, pid: int = 777):
    return jvm.analyze({"available": True, "processes": [{"pid": pid, "injected": True, "report": report}]}, ctx)


def by_level(rep, level: str) -> list[str]:
    return [f.title for f in rep.findings if f.severity == level]


def test_real_probe_report_of_an_injected_client(ctx):
    """Report captured from a real JVM (crates/jvmprobe/tests/attach.rs)."""
    rep = run(ctx, json.loads(FIXTURE.read_text()))
    detects = by_level(rep, "detect")
    assert "Cheat client code loaded in the game: LiquidBounce" in detects
    f = next(f for f in rep.findings if f.title.startswith("Cheat client code loaded"))
    assert "no jar (defined from memory)" in f.detail and "ProbeTarget$InjectLoader" in f.detail
    assert "Running in thread(s): cheat-thread" in f.detail
    # the agent is on the launch command here: context, not a flag
    assert "Java agent on the launch command" in by_level(rep, "info")
    assert not by_level(rep, "warning")


def report(**over) -> dict:
    base = {
        "ok": True, "classes_total": 10, "properties": [["java.version", "21.0.5"]],
        "loaders": [{"id": 0, "class_name": "", "classes": 1},
                    {"id": 1, "class_name": "net.fabricmc.loader.impl.launch.knot.KnotClassLoader", "classes": 3}],
        "sources": ["file:/C:/Users/steve/AppData/Roaming/.minecraft/mods/sodium.jar"],
        "packages": [{"name": "java.lang", "loader": 0, "source": None, "classes": ["Object"]},
                     {"name": "net.caffeinemc.mods.sodium", "loader": 1, "source": 0, "classes": ["Sodium"], "hidden": 2},
                     {"name": "net.minecraft.client", "loader": 1, "source": None, "classes": [], "hidden": 40}],
        "hits": [], "agents": {"instrumentation_loaded": False}, "threads": [],
    }
    base.update(over)
    return base


def test_clean_fabric_game_is_quiet(ctx):
    rep = run(ctx, report())
    assert not [f for f in rep.findings if f.severity != "info"], rep.findings


def test_classes_defined_from_memory(ctx):
    r = report()
    r["loaders"].append({"id": 2, "class_name": "a.b.C", "classes": 30})
    r["packages"].append({"name": "x.y.client.render", "loader": 2, "source": None, "classes": [f"C{i}" for i in range(30)]})
    rep = run(ctx, r)
    assert by_level(rep, "warning") == ["Classes defined from memory, with no jar behind them"]
    # generated classes and trusted clients' bundles are not flagged
    r = report()
    r["loaders"].append({"id": 2, "class_name": "com.moonsworth.lunar.genesis.Loader", "classes": 5})
    r["packages"].append({"name": "com.moonsworth.lunar.client", "loader": 2, "source": None, "classes": ["A", "B"]})
    r["packages"].append({"name": "jdk.proxy2", "loader": 1, "source": None, "classes": ["$Proxy12"]})
    assert not by_level(run(ctx, r), "warning")


def test_cheat_modules_and_signature_in_a_jar(ctx):
    wid = next(w for w, idx, p in memory_signature_table() if p == b"doomsdayclient.com")
    r = report()
    r["sources"].append("file:/C:/Users/steve/AppData/Roaming/.minecraft/mods/fps.jar")
    r["packages"].append({"name": "com.fps.boost.mods", "loader": 1, "source": 1, "classes": ["KillAura", "TriggerBotModule", "AutoClicker", "Gui"]})
    r["hits"] = [{"signature": wid, "class": "com.fps.boost.mods.KillAura", "loader": 1, "source": 1, "context": "https://doomsdayclient.com/auth"}]
    rep = run(ctx, r)
    assert "Cheat modules loaded in the game" in by_level(rep, "detect")
    assert "Doomsday signature in a loaded class" in by_level(rep, "detect")


def test_runtime_agent_with_memory_transformer(ctx):
    r = report(agents={"instrumentation_loaded": True, "instances": 1,
                       "transformers": [{"class": "a.T", "loader": 1, "source": None, "can_retransform": True}]})
    rep = run(ctx, r, pid=999)  # no -javaagent for this pid
    assert "Class transformer from an unknown Java agent" in by_level(rep, "detect")
    assert "Java agent attached while the game was running" in by_level(rep, "warning")


def test_boot_path_and_outside_jar(ctx):
    r = report(properties=[["jdk.boot.class.path.append", "C:\\Users\\steve\\AppData\\Local\\Temp\\x.jar"]])
    r["packages"].append({"name": "org.injected", "loader": 0, "source": None, "classes": ["Hook"]})
    r["sources"].append("file:/C:/Users/steve/Downloads/helper.jar")
    r["packages"].append({"name": "com.helper", "loader": 1, "source": 1, "classes": ["Main"]})
    warnings = by_level(run(ctx, r), "warning")
    assert "Classes added to the boot class path" in warnings
    assert "Boot class path extended" in warnings
    assert "Game classes loaded from a file outside the game folders" in warnings


def test_probe_failures(ctx):
    rep = jvm.analyze({"available": True, "processes": [
        {"pid": 1, "injected": False, "error": "32-bit Java is not supported by the probe yet"},
        {"pid": 2, "injected": True, "error": "the probe did not finish in time"},
    ]}, ctx)
    assert by_level(rep, "info") == ["Game could not be inspected from inside"]
    assert by_level(rep, "warning") == ["Game inspection did not finish"]


def test_source_paths():
    assert jvm.source_path("file:/C:/Users/a%20b/x.jar") == "C:\\Users\\a b\\x.jar"
    assert jvm.source_path("jar:file:/C:/m/a.jar!/") == "C:\\m\\a.jar"
    assert jvm.source_path("union:/C:/mods/a.jar%23123!/") == "union:/C:/mods/a.jar%23123!/"
