"""Native-level injection checks: JVMTI agent libraries loaded in the game,
threads started outside loaded modules, and cheat servers in the DNS cache."""

from __future__ import annotations

from pathlib import Path

import pytest

from quirk_server import signatures as sig
from quirk_server.analysis import memory, system
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.modcheck import deeprules

HOME = "C:\\Users\\pk020\\AppData\\Roaming\\.minecraft\\runtime\\java-runtime-gamma\\windows-x64\\java-runtime-gamma"
JAVA = f"{HOME}\\bin\\javaw.exe"
PROBE = "C:\\ProgramData\\quirk-a1b2c3d4e5f6\\qpa1b2c3d4e5f6.dll"
LABEL = "javaw.exe (PID 777)"


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) "
               "VALUES ('HVA97J', '', NULL, 2000000000, 2000003600, 'finished')")
    pin_id = db.scalar("SELECT id FROM pins WHERE pin = 'HVA97J'")
    db.execute("INSERT INTO sessions (id, pin_id, key_c2s, key_s2c, ip, agent_pid, created_at) "
               "VALUES ('s1', ?, x'00', x'00', '127.0.0.1', 920, 0)", (pin_id,))
    procs = {"processes": [
        {"pid": 920, "name": "quirk-HVA97J.exe", "path": "C:\\Users\\pk020\\Downloads\\quirk-HVA97J.exe"},
        {"pid": 777, "name": "javaw.exe", "path": JAVA, "cmdline": f'"{JAVA}" -Xmx4G net.minecraft.client.main.Main'},
        {"pid": 778, "name": "javaw.exe", "path": JAVA,
         "cmdline": f'"{JAVA}" -agentlib:jdwp=transport=dt_socket,server=y,address=5005 net.minecraft.client.main.Main'},
    ]}
    probe = {"processes": [{"pid": 777, "module_name": "qpa1b2c3d4e5f6.dll", "injected": True}]}
    info = {"system_drive": "C:", "se_debug": True, "uptime_secs": 7200, "boot_time_unix": 1_999_990_000}
    for i, (kind, raw) in enumerate((("processes", procs), ("jvm_probe", probe), ("system_info", info))):
        db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, ?, ?, 0, ?)",
                   (pin_id, i, kind, pack_raw(raw)))
    return AnalysisContext(db, Settings(), pin_id)


def mod(path: str, exports: tuple[str, ...] = (), base: int = 0x7FF0_0000_0000) -> dict:
    return {"name": path.rsplit("\\", 1)[-1], "path": path, "base": base, "size": 0x10000, "has_version_info": True,
            "agent_exports": list(exports)}


def proc(*extra_modules: dict, pid: int = 777, **over) -> dict:
    p = {
        "pid": pid, "name": "javaw.exe", "image_path": JAVA, "opened": True, "threads_total": 42,
        "modules": [mod(JAVA), mod(f"{HOME}\\bin\\server\\jvm.dll"), mod("C:\\Windows\\System32\\KERNEL32.DLL"),
                    mod(f"{HOME}\\bin\\java.dll"), *extra_modules],
    }
    p.update(over)
    return p


def run_memory(ctx: AnalysisContext, *procs: dict):
    # the analysis runner strips the scanner's own traces the same way
    return memory.analyze(ctx.without_self({"processes": list(procs)}) or {}, ctx)


def native(rep, level: str) -> list[str]:
    return [f.title for f in rep.findings if f.severity == level and f.category == "injection"]


def table(rep, prefix: str):
    return next((t for t in rep.tables if t.title.startswith(prefix)), None)


# ---------------------------------------------------------------------------
# JVMTI agent libraries
# ---------------------------------------------------------------------------


def test_clean_game_with_a_java_agent_is_quiet(ctx):
    rep = run_memory(ctx, proc(mod(f"{HOME}\\bin\\instrument.dll", ("Agent_OnAttach", "Agent_OnLoad", "Agent_OnUnload"))))
    assert native(rep, "warning") == [] and native(rep, "detect") == []
    assert table(rep, "JVMTI agent libraries").rows == [
        ["instrument.dll", f"{HOME}\\bin\\instrument.dll", "Agent_OnAttach, Agent_OnLoad, Agent_OnUnload", "JDK"]]


def test_jdk_found_through_jvm_dll_when_the_image_path_is_missing(ctx):
    rep = run_memory(ctx, proc(mod(f"{HOME}\\bin\\instrument.dll", ("Agent_OnLoad",)), image_path=""))
    assert native(rep, "warning") == [] and native(rep, "detect") == []


def test_jdk_directly_under_the_drive(ctx):
    java = "C:\\jdk17\\bin\\javaw.exe"
    p = proc(mod("C:\\jdk17\\bin\\instrument.dll", ("Agent_OnLoad",)), image_path=java)
    p["modules"][0] = mod(java)
    assert native(run_memory(ctx, p), "detect") == []


@pytest.mark.parametrize(("path", "level", "where"), [
    ("C:\\Users\\pk020\\Downloads\\agent.dll", "detect", "a user folder"),
    ("C:\\Users\\pk020\\AppData\\Local\\Temp\\lwjgl_pk020\\agent.dll", "detect", "a user folder"),
    ("C:\\Windows\\Temp\\agent.dll", "detect", "a temp folder"),
    ("D:\\stuff\\agent.dll", "detect", "another drive"),
    ("C:\\tools\\agent.dll", "detect", "an unknown folder"),
    ("C:\\Users\\pk020\\OneDrive\\agent.dll", "detect", "an unknown folder"),
    ("\\\\nas\\share\\agent.dll", "detect", "a network share"),
    ("C:\\Users\\pk020\\Downloads\\instrument.dll", "detect", "a user folder"),  # JDK name outside the JDK
    ("C:\\Program Files\\SomeProfiler\\bin\\agent.dll", "warning", "a program or launcher folder"),
    ("D:\\Program Files\\SomeProfiler\\agent.dll", "warning", "a program or launcher folder"),
    ("C:\\Users\\pk020\\AppData\\Roaming\\SomeApp\\agent.dll", "warning", "a program or launcher folder"),
    ("C:\\Users\\pk020\\.lunarclient\\offline\\natives\\agent.dll", "warning", "a program or launcher folder"),
    (f"{HOME}\\bin\\agent.dll", "warning", "the Java runtime folder"),  # not a JDK library
])
def test_agent_library_by_location(ctx, path, level, where):
    rep = run_memory(ctx, proc(mod(path, ("Agent_OnAttach",))))
    name = path.rsplit("\\", 1)[-1]
    assert native(rep, level) == [f"JVMTI agent library in {LABEL}: {name}"]
    finding = next(f for f in rep.findings if f.title.startswith("JVMTI"))
    assert f"loaded from {where}: {path}" in finding.detail
    assert "Agent_OnAttach" in finding.detail


def test_modules_without_agent_exports_are_not_agents(ctx):
    rep = run_memory(ctx, proc(mod("C:\\tools\\helper.dll")))
    assert not any(f.title.startswith("JVMTI") for f in rep.findings)
    assert table(rep, "JVMTI agent libraries") is None


def test_debugger_agent_attached_at_runtime(ctx):
    rep = run_memory(ctx, proc(mod(f"{HOME}\\bin\\jdwp.dll", ("Agent_OnLoad", "Agent_OnUnload"))))
    assert native(rep, "warning") == [f"Java debugger agent loaded in {LABEL}"]
    assert "attached while the game was running" in rep.findings[0].detail
    assert native(rep, "detect") == []


def test_debugger_agent_on_the_command_line(ctx):
    rep = run_memory(ctx, proc(mod(f"{HOME}\\bin\\jdwp.dll", ("Agent_OnLoad",)), pid=778))
    assert native(rep, "warning") == ["Java debugger agent loaded in javaw.exe (PID 778)"]
    assert "enabled on the game's command line" in rep.findings[0].detail


@pytest.mark.parametrize("path", [
    "C:\\Program Files\\Badlion Client\\native-modules\\badlion_js.dll",
    "C:\\Users\\pk020\\AppData\\Roaming\\Badlion Client\\native-modules\\badlion_js.dll",
])
def test_launcher_agent_is_accepted(ctx, path):
    rep = run_memory(ctx, proc(mod(path, ("Agent_OnLoad",))))
    assert native(rep, "warning") == [] and native(rep, "detect") == []
    assert table(rep, "JVMTI agent libraries").rows[0][3] == "accepted: Badlion Client"


def test_scanner_probe_module_and_thread_are_not_findings(ctx):
    probe_thread = {"tid": 4242, "start": 0x7FF1_0000_1000, "kind": "unlisted_image", "region_base": 0x7FF1_0000_1000,
                    "region_size": 0x8000, "alloc_base": 0x7FF1_0000_0000, "protect": 0x20, "module": PROBE}
    rep = run_memory(ctx, proc(mod(PROBE, ("Agent_OnAttach",), base=0x7FF1_0000_0000), foreign_threads=[probe_thread]))
    assert native(rep, "warning") == [] and native(rep, "detect") == []
    assert table(rep, "JVMTI agent libraries") is None
    assert table(rep, "Threads outside modules") is None


# ---------------------------------------------------------------------------
# Threads started outside loaded modules
# ---------------------------------------------------------------------------


def thread(kind: str, **over) -> dict:
    t = {"tid": 1234, "start": 0x2000_1200, "kind": kind, "region_base": 0x2000_1000, "region_size": 0x3000,
         "alloc_base": 0x2000_0000, "protect": 0x40, "module": None, "symbol": None}
    t.update(over)
    return t


def test_threads_inside_modules_are_quiet(ctx):
    rep = run_memory(ctx, proc(threads_total=57, threads_unreadable=2, foreign_threads=[]))
    assert native(rep, "warning") == [] and native(rep, "detect") == []
    assert ("Threads checked", 55) in rep.summary
    assert table(rep, "Threads outside modules") is None


def test_thread_in_unbacked_memory_is_detect(ctx):
    rep = run_memory(ctx, proc(foreign_threads=[thread("unbacked")]))
    assert native(rep, "detect") == [f"Thread running code from unbacked memory in {LABEL}"]
    f = rep.findings[0]
    assert "Thread 1234 starts at 0x20001200 in private memory (region 0x20001000, 12288 bytes, RWX)" in f.detail
    assert "PE header" not in f.detail
    assert table(rep, "Threads outside modules").rows == [[1234, "0x20001200", "unbacked", "0x20001000", 12288, "RWX", ""]]


def test_thread_in_a_manually_mapped_dll_names_the_pe_header(ctx):
    pe = [{"base": 0x2000_0000, "size": 0x4000, "protect": 0x40, "mapped_path": None}]
    rep = run_memory(ctx, proc(foreign_threads=[thread("unbacked")], private_pe=pe))
    detail = next(f.detail for f in rep.findings if f.title.startswith("Thread running"))
    assert "starts with a PE header" in detail


@pytest.mark.parametrize(("module", "level"), [
    ("C:\\Users\\pk020\\AppData\\Local\\Temp\\x\\hidden.dll", "detect"),
    ("C:\\Users\\pk020\\Desktop\\hidden.dll", "detect"),
    ("C:\\Program Files\\Vendor\\hidden.dll", "warning"),
])
def test_thread_in_a_hidden_module(ctx, module, level):
    rep = run_memory(ctx, proc(foreign_threads=[thread("unlisted_image", module=module, protect=0x20)]))
    assert native(rep, level) == [f"Thread running code from a hidden module in {LABEL}"]
    assert module in rep.findings[0].detail


def test_load_library_thread_is_warning(ctx):
    t = thread("load_library", start=0x7FF8_0001_2340, module="C:\\Windows\\System32\\kernel32.dll", symbol="LoadLibraryW")
    rep = run_memory(ctx, proc(foreign_threads=[t]))
    assert native(rep, "warning") == [f"DLL injection thread running in {LABEL}"]
    assert "LoadLibraryW (C:\\Windows\\System32\\kernel32.dll)" in rep.findings[0].detail
    assert native(rep, "detect") == []


def test_thread_from_freed_memory_is_warning(ctx):
    t = thread("freed", region_base=0, region_size=0, alloc_base=0, protect=0, module="evil.dll")
    rep = run_memory(ctx, proc(foreign_threads=[t]))
    assert native(rep, "warning") == [f"Thread started from freed memory in {LABEL}"]
    assert "unloaded evil.dll" in rep.findings[0].detail


def test_old_agent_results_without_the_new_fields(ctx):
    p = proc()
    for m in p["modules"]:
        del m["agent_exports"]
    del p["threads_total"]
    rep = run_memory(ctx, p)
    assert native(rep, "warning") == [] and native(rep, "detect") == []
    assert not any(k == "Threads checked" for k, _ in rep.summary)


# ---------------------------------------------------------------------------
# DNS cache
# ---------------------------------------------------------------------------


def run_system(ctx: AnalysisContext, dns: list[dict] | None, error: str | None = None):
    raw = {"system_drive": "C:", "se_debug": True, "uptime_secs": 7200, "boot_time_unix": 1_999_990_000}
    if dns is not None:
        raw["dns_cache"] = dns
    if error is not None:
        raw["dns_cache_error"] = error
    return system.analyze(ctx.without_self(raw) or {}, ctx)


def dns_findings(rep) -> list:
    return [f for f in rep.findings if f.category == "dns"]


def test_cheat_server_in_the_dns_cache(ctx):
    rep = run_system(ctx, [
        {"name": "www.google.com", "rtype": 1},
        {"name": "api.doomsdayclient.com", "rtype": 1},
        {"name": "doomsdayclient.com", "rtype": 28},
        {"name": "Auth.Vape.GG.", "rtype": 5},
    ])
    found = dns_findings(rep)
    assert [(f.severity, f.title) for f in found] == [("warning", "Cheat client server in the DNS cache")] * 2
    assert "api.doomsdayclient.com, doomsdayclient.com" in found[0].detail and "Doomsday" not in found[0].detail
    assert "auth.vape.gg" in found[1].detail
    assert {(e.client, e.level) for e in rep.evidence} == {("Doomsday", "warning"), ("Vape", "warning")}
    t = table(rep, "DNS cache")
    assert [r[2] for r in t.rows] == ["Doomsday server", "Vape server", "Doomsday server", ""]
    assert t.rows[-1] == ["www.google.com", "A", ""]
    assert ("DNS cache", "4 names") in rep.summary


def test_cheat_website_visit_is_context(ctx):
    """The bare site or www. is what a browser visit resolves: info, and no client evidence."""
    rep = run_system(ctx, [{"name": "www.doomsdayclient.com", "rtype": 1}, {"name": "vape.gg", "rtype": 1}])
    assert [(f.severity, f.title) for f in dns_findings(rep)] == [("info", "Cheat client website in the DNS cache")] * 2
    assert rep.evidence == []


@pytest.mark.parametrize("name", ["notdoomsdayclient.com", "doomsdayclient.com.example.org", "vape.gg.evil.net",
                                  "liquidbounce.network", "doomsday.com", "wurstclient"])
def test_lookalike_hosts_are_not_cheat_servers(ctx, name):
    assert dns_findings(run_system(ctx, [{"name": name, "rtype": 1}])) == []


def test_clean_dns_cache(ctx):
    names = ["www.google.com", "sessionserver.mojang.com", "api.minecraftservices.com", "cdn.discordapp.com",
             "api.modrinth.com", "launcher.mojang.com", "1.0.0.127.in-addr.arpa"]
    rep = run_system(ctx, [{"name": n, "rtype": 12 if n.endswith(".arpa") else 1} for n in names])
    assert dns_findings(rep) == []
    assert not any(f.severity == "detect" for f in rep.findings)
    t = table(rep, "DNS cache")
    assert len(t.rows) == len(names) and all(r[2] == "" for r in t.rows)
    assert ["1.0.0.127.in-addr.arpa", "PTR", ""] in t.rows


def test_dns_cache_unavailable(ctx):
    rep = run_system(ctx, [], error="the DNS Client service did not return its cache (error 1753)")
    assert dns_findings(rep) == []
    assert ("DNS cache", "unavailable") in rep.summary
    details = table(rep, "Details")
    assert ["DNS cache", "not read: the DNS Client service did not return its cache (error 1753)"] in details.rows


def test_agent_without_dns_collection(ctx):
    rep = run_system(ctx, None)
    assert table(rep, "DNS cache") is None
    assert not any(k == "DNS cache" for k, _ in rep.summary)


def test_cheat_domain_table():
    # the domain-like memory signatures, and nothing that is a Java package
    for d in ("doomsdayclient.com", "cortexclient.com", "stubborn.website"):
        assert d in sig.CHEAT_DOMAINS
    assert not any(d in sig.CHEAT_DOMAINS for d in ("net.wurstclient", "blc.client", "net.ccbluex.liquidbounce"))
    # every cheat-site host the jar deep analysis knows
    assert deeprules.CHEAT_DOMAINS.items() <= sig.CHEAT_DOMAINS.items()
    assert sig.cheat_domain("CDN.DoomsdayClient.com.") == "doomsdayclient.com"
    assert sig.cheat_domain("doomsdayclient.co") is None

