"""Launcher / client support: realistic Windows command lines and file
locations per launcher (see docs/launchers.md for sources).

For every launcher: the game process is recognised, its game directory and
(when the launcher passes it) the nickname are extracted, a clean launch
produces no finding at all, and cheat traces in that launcher's log / profile
locations are still detected.
"""

from __future__ import annotations

import base64
import time
from pathlib import Path

import pytest

from quirk_server import launchers, plan
from quirk_server.analysis import files as files_analysis
from quirk_server.analysis import processes as proc_analysis
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.modcheck.spec import build_mod_scan_spec

U = "C:\\Users\\Steve"
APPDATA = f"{U}\\AppData\\Roaming"
LOCAL = f"{U}\\AppData\\Local"
NICK = "Steve_PvP"
SECRETS = "--uuid *** --accessToken *** --clientId *** --xuid *** --userType msa"


def _java(path: str, args: str) -> str:
    return f'"{path}" {args}'


# (key, expected launcher key, process dict, expected game dir, expected nickname or None)
CASES: list[tuple[str, str, dict, str, str | None]] = []


def case(key: str, launcher: str, path: str, args: str, cwd: str, game_dir: str, nick: str | None, name: str = "javaw.exe"):
    proc = {"pid": 4000 + len(CASES), "ppid": 10, "name": name, "path": path, "cmdline": _java(path, args), "cwd": cwd,
            "start_time_unix": int(time.time()) - 300, "threads": 60}
    CASES.append((key, launcher, proc, game_dir, nick))


# Official Minecraft Launcher, Microsoft Store / Xbox app install (runtime under Packages).
_ms_java = (f"{LOCAL}\\Packages\\Microsoft.4297127D64EC6_8wekyb3d8bbwe\\LocalCache\\Local\\runtime\\java-runtime-delta"
            "\\windows-x64\\java-runtime-delta\\bin\\javaw.exe")
case("official_store", "official", _ms_java,
     "-XX:HeapDumpPath=MojangTricksIntelDriversForPerformance_javaw.exe_minecraft.exe.heapdump "
     f"-Djava.library.path={APPDATA}\\.minecraft\\bin\\5b2e1c0f -Dminecraft.launcher.brand=minecraft-launcher "
     f"-Dminecraft.launcher.version=3.4.12 -cp {APPDATA}\\.minecraft\\libraries\\org\\lwjgl\\lwjgl\\3.3.3\\lwjgl-3.3.3.jar;"
     f"{APPDATA}\\.minecraft\\versions\\1.21.4\\1.21.4.jar -Xmx2G -XX:+UseG1GC "
     f"-Dlog4j.configurationFile={APPDATA}\\.minecraft\\assets\\log_configs\\client-1.21.2.xml net.minecraft.client.main.Main "
     f"--username {NICK} --version 1.21.4 --gameDir {APPDATA}\\.minecraft --assetsDir {APPDATA}\\.minecraft\\assets "
     f"--assetIndex 19 {SECRETS} --versionType release",
     f"{APPDATA}\\.minecraft", f"{APPDATA}\\.minecraft", NICK)
# Official launcher, classic install (Program Files runtime) with Fabric.
case("official_fabric", "official",
     "C:\\Program Files (x86)\\Minecraft Launcher\\runtime\\java-runtime-gamma\\windows-x64\\java-runtime-gamma\\bin\\javaw.exe",
     f"-Dminecraft.launcher.brand=minecraft-launcher -cp {APPDATA}\\.minecraft\\libraries\\net\\fabricmc\\fabric-loader\\0.16.10\\"
     f"fabric-loader-0.16.10.jar -DFabricMcEmu=net.minecraft.client.main.Main -Xmx4G net.fabricmc.loader.impl.launch.knot.KnotClient "
     f"--username {NICK} --version fabric-loader-0.16.10-1.21.4 --gameDir {APPDATA}\\.minecraft --assetIndex 19 {SECRETS}",
     f"{APPDATA}\\.minecraft", f"{APPDATA}\\.minecraft", NICK)
# Lunar Client 1.8.9: bundled Zulu JRE in .lunarclient\jre, Genesis main class,
# per-profile --gameDir, no --username (the session comes from accounts.json).
_lunar_java = f"{U}\\.lunarclient\\jre\\44b6a4e3fb5f0f3d1c7a\\zulu17.44.53-ca-jre17.0.8.1-win_x64\\bin\\javaw.exe"
case("lunar", "lunar", _lunar_java,
     "--add-modules jdk.naming.dns --add-exports jdk.naming.dns/com.sun.jndi.dns=java.naming "
     f"-Djna.boot.library.path={U}\\.lunarclient\\offline\\multiver\\natives -Dlog4j2.formatMsgNoLookups=true "
     "--add-opens java.base/java.io=ALL-UNNAMED -Xms3072m -Xmx3072m -Xss2M "
     f"-Djava.library.path={U}\\.lunarclient\\offline\\multiver\\natives "
     f"-Dlog4j.configurationFile={U}\\.lunarclient\\logs\\game\\config.xml "
     f"-Dichor.logsFile={U}\\.lunarclient\\logs\\game\\ichor-boot.log -Dichor.usingIsolatedProfiles=true "
     "-XX:+DisableAttachMechanism -XX:-CreateCoredumpOnCrash "
     "-cp lunar-lang.jar;lunar-emote.jar;lunar.jar;optifine-0.1.0-SNAPSHOT-all.jar;v1_8-0.1.0-SNAPSHOT-all.jar;"
     "common-0.1.0-SNAPSHOT-all.jar;genesis-0.1.0-SNAPSHOT-all.jar com.moonsworth.lunar.genesis.Genesis "
     "--version 1.8.9 --accessToken 0 --assetIndex 1.8 --userProperties {} "
     f"--gameDir {U}\\.lunarclient\\profiles\\lunar\\1.8 --texturesDir {U}\\.lunarclient\\textures "
     f"--uiDir {U}\\.lunarclient\\ui\\8f2a --webosrDir {U}\\.lunarclient\\offline\\multiver\\natives "
     "--launcherVersion 3.3.6 --installationId 1c2d --launchId 9a8b --width 854 --height 480 "
     f"--workingDirectory . --classpathDir {U}\\.lunarclient\\offline\\multiver "
     "--ichorClassPath lunar.jar,genesis-0.1.0-SNAPSHOT-all.jar --ichorExternalFiles OptiFine_v1_8.jar --ipcPort 28190",
     f"{U}\\.lunarclient\\offline\\multiver", f"{U}\\.lunarclient\\profiles\\lunar\\1.8", None)
# Badlion Client 1.8.9 (now started from the Lunar launcher): Badlion JRE in
# %APPDATA%\Badlion Client\Data and its native agent badlion_js.dll.
case("badlion", "badlion", f"{APPDATA}\\Badlion Client\\Data\\jre1.8.0_51_cacert462b08\\bin\\javaw.exe",
     '-agentpath:"C:\\Program Files\\Badlion Client\\native-modules\\badlion_js.dll" -Xmx2G '
     f'-cp "{APPDATA}\\Badlion Client\\Data\\1.8.9.jar" net.minecraft.client.main.Main --username {NICK} --version 1.8.9 '
     f"--gameDir {APPDATA}\\.minecraft --assetIndex 1.8 {SECRETS}",
     f"{APPDATA}\\.minecraft", f"{APPDATA}\\.minecraft", NICK)
# LabyMod 4 on 1.8.9: launchwrapper with the LabyMod tweaker.
case("labymod", "labymod",
     f"{APPDATA}\\.minecraft\\runtime\\java-runtime-delta\\windows-x64\\java-runtime-delta\\bin\\javaw.exe",
     f"-Xmx3G -cp {APPDATA}\\.minecraft\\libraries\\net\\labymod\\LabyMod\\4\\LabyMod-4.jar;"
     f"{APPDATA}\\.minecraft\\libraries\\net\\minecraft\\launchwrapper\\1.12\\launchwrapper-1.12.jar net.minecraft.launchwrapper.Launch "
     f"--username {NICK} --version 1.8.9 --gameDir {APPDATA}\\.minecraft --assetIndex 1.8 {SECRETS} "
     "--dummyMainClass net.minecraft.client.main.Main "
     "--tweakClass net.labymod.core.loader.vanilla.launchwrapper.LabyModLaunchWrapperTweaker",
     f"{APPDATA}\\.minecraft", f"{APPDATA}\\.minecraft", NICK)
# Feather Client: ProxiedStart main class, crash file under feather\.
case("feather", "feather", f"{APPDATA}\\.feather\\jre\\zulu21\\bin\\javaw.exe",
     f"-Xmx4G -XX:+UseG1GC -XX:ErrorFile=feather/java_error.log -cp {APPDATA}\\.feather\\libraries\\feather.jar;"
     f"{APPDATA}\\.minecraft\\versions\\1.21.4\\1.21.4.jar net.digitalingot.rustextension.ProxiedStart "
     f"--username {NICK} --version 1.21.4 --gameDir {APPDATA}\\.minecraft --assetIndex 19 {SECRETS}",
     f"{APPDATA}\\.minecraft", f"{APPDATA}\\.minecraft", NICK)
# Modrinth App: theseus.jar is both the Java agent (from a temp dir) and the
# wrapper main class; the instance name is chosen by the player.
_mr_tmp = f"\\\\?\\{LOCAL}\\Temp\\.tmpA1b2C3\\theseus.jar"
case("modrinth", "modrinth", f"{APPDATA}\\ModrinthApp\\meta\\java_versions\\zulu21.44.17-ca-jre21.0.8-win_x64\\bin\\javaw.exe",
     f"-javaagent:{_mr_tmp} -Djava.library.path={APPDATA}\\ModrinthApp\\meta\\natives\\fabric-loader-0.16.10-1.21.4 "
     "-Dminecraft.launcher.brand=theseus -Dminecraft.launcher.version=0.10.3 "
     f"-cp {APPDATA}\\ModrinthApp\\meta\\libraries\\net\\fabricmc\\fabric-loader\\0.16.10\\fabric-loader-0.16.10.jar;{_mr_tmp};"
     f"{APPDATA}\\ModrinthApp\\meta\\versions\\fabric-loader-0.16.10-1.21.4\\fabric-loader-0.16.10-1.21.4.jar -Xmx4096M "
     "-Dmodrinth.internal.ipc.host=127.0.0.1 -Dmodrinth.internal.ipc.port=51234 "
     "com.modrinth.theseus.MinecraftLaunch net.fabricmc.loader.impl.launch.knot.KnotClient "
     f'--username {NICK} --version fabric-loader-0.16.10-1.21.4 --gameDir "{APPDATA}\\ModrinthApp\\profiles\\Rise of Fabulously Optimized" '
     f"--assetsDir {APPDATA}\\ModrinthApp\\meta\\assets --assetIndex 19 {SECRETS}",
     f"{APPDATA}\\ModrinthApp\\profiles\\Rise of Fabulously Optimized",
     f"{APPDATA}\\ModrinthApp\\profiles\\Rise of Fabulously Optimized", NICK)
# Prism Launcher: EntryPoint wrapper, game parameters go over stdin, so the
# game directory is the working directory and there is no --username.
case("prism", "prism", f"{APPDATA}\\PrismLauncher\\java\\java-runtime-delta\\bin\\javaw.exe",
     "-Xms512m -Xmx4096m -Duser.language=en "
     f"-cp {APPDATA}/PrismLauncher/libraries/org/lwjgl/lwjgl/3.3.3/lwjgl-3.3.3.jar;"
     f"{APPDATA}/PrismLauncher/libraries/com/mojang/minecraft/1.21.1/minecraft-1.21.1-client.jar;"
     f"{APPDATA}/PrismLauncher/libraries/NewLaunch.jar org.prismlauncher.EntryPoint",
     f"{APPDATA}\\PrismLauncher\\instances\\Future Pack\\.minecraft",
     f"{APPDATA}\\PrismLauncher\\instances\\Future Pack\\.minecraft", None)
# MultiMC (portable folder).
case("multimc", "multimc", "C:\\Program Files\\Eclipse Adoptium\\jre-8.0.432.6-hotspot\\bin\\javaw.exe",
     "-Xms512m -Xmx2048m -cp C:/Games/MultiMC/libraries/org/lwjgl/lwjgl/lwjgl/2.9.4/lwjgl-2.9.4.jar;"
     "C:/Games/MultiMC/libraries/com/mojang/minecraft/1.8.9/minecraft-1.8.9-client.jar;C:/Games/MultiMC/jars/NewLaunch.jar "
     "org.multimc.EntryPoint",
     "C:\\Games\\MultiMC\\instances\\1.8.9\\.minecraft", "C:\\Games\\MultiMC\\instances\\1.8.9\\.minecraft", None)
# CurseForge app (Forge 1.20.1 modpack).
case("curseforge", "curseforge",
     f"{U}\\curseforge\\minecraft\\Install\\runtime\\java-runtime-gamma\\windows-x64\\java-runtime-gamma\\bin\\javaw.exe",
     f"-Xmx8G -cp {U}\\curseforge\\minecraft\\Install\\libraries\\cpw\\mods\\bootstraplauncher\\1.1.2\\bootstraplauncher-1.1.2.jar "
     f"-Dminecraft.launcher.brand=minecraft-launcher cpw.mods.bootstraplauncher.BootstrapLauncher --username {NICK} "
     f'--version forge-47.3.0 --gameDir "{U}\\curseforge\\minecraft\\Instances\\All the Mods 9 - ATM9" '
     f"--assetsDir {U}\\curseforge\\minecraft\\Install\\assets --assetIndex 5 {SECRETS} --launchTarget forgeclient "
     "--fml.forgeVersion 47.3.0 --fml.mcVersion 1.20.1",
     f"{U}\\curseforge\\minecraft\\Instances\\All the Mods 9 - ATM9",
     f"{U}\\curseforge\\minecraft\\Instances\\All the Mods 9 - ATM9", NICK)
# ATLauncher.
case("atlauncher", "atlauncher",
     f"{APPDATA}\\ATLauncher\\runtimes\\minecraft\\java-runtime-gamma\\windows-x64\\java-runtime-gamma\\bin\\javaw.exe",
     f"-Dminecraft.launcher.brand=ATLauncher -Xmx4G -cp {APPDATA}\\ATLauncher\\libraries\\net\\fabricmc\\fabric-loader-0.16.10.jar "
     f"net.fabricmc.loader.impl.launch.knot.KnotClient --username {NICK} --version 1.20.1 "
     f"--gameDir {APPDATA}\\ATLauncher\\instances\\VanillaPlus --assetIndex 5 {SECRETS}",
     f"{APPDATA}\\ATLauncher\\instances\\VanillaPlus", f"{APPDATA}\\ATLauncher\\instances\\VanillaPlus", NICK)
# GDLauncher (Carbon): game dir is instances\<name>\instance.
case("gdlauncher", "gdlauncher", f"{APPDATA}\\gdlauncher_carbon\\data\\java\\temurin-17\\bin\\javaw.exe",
     f"-Xmx4G -cp {APPDATA}\\gdlauncher_carbon\\data\\libraries\\net\\fabricmc\\fabric-loader-0.16.10.jar "
     f"net.fabricmc.loader.impl.launch.knot.KnotClient --username {NICK} --version 1.20.1 "
     f'--gameDir "{APPDATA}\\gdlauncher_carbon\\data\\instances\\Better MC\\instance" --assetIndex 5 {SECRETS}',
     f"{APPDATA}\\gdlauncher_carbon\\data\\instances\\Better MC\\instance",
     f"{APPDATA}\\gdlauncher_carbon\\data\\instances\\Better MC\\instance", NICK)
# FTB App: adds three Java agents by bare file name (instance dir is the cwd).
_ftb_dir = f"{LOCAL}\\.ftba\\instances\\FTB StoneBlock 4"
case("ftb", "ftb", f"{LOCAL}\\.ftba\\bin\\runtime\\java-runtime-gamma\\bin\\javaw.exe",
     "-javaagent:log4jfixer.jar -javaagent:serialization.jar -javaagent:cfmalwarescanner.jar -Xmx6G "
     f"-cp {LOCAL}\\.ftba\\bin\\libraries\\cpw\\mods\\bootstraplauncher-1.1.2.jar cpw.mods.bootstraplauncher.BootstrapLauncher "
     f'--username {NICK} --version neoforge-21.1.77 --gameDir "{_ftb_dir}" --assetIndex 17 {SECRETS} --launchTarget forgeclient',
     _ftb_dir, _ftb_dir, NICK)
# Technic Launcher.
case("technic", "technic", f"{APPDATA}\\.technic\\runtimes\\java-runtime-gamma\\bin\\javaw.exe",
     f"-Xmx3G -cp {APPDATA}\\.technic\\cache\\launchwrapper-1.12.jar;{APPDATA}\\.technic\\modpacks\\tekkit\\bin\\minecraft.jar "
     f"net.minecraft.launchwrapper.Launch --username {NICK} --version 1.12.2 "
     f"--gameDir {APPDATA}\\.technic\\modpacks\\tekkit --assetIndex 1.12 {SECRETS} "
     "--tweakClass net.minecraftforge.fml.common.launcher.FMLTweaker",
     f"{APPDATA}\\.technic\\modpacks\\tekkit", f"{APPDATA}\\.technic\\modpacks\\tekkit", NICK)
# TLauncher game (shared .minecraft, version ids with spaces).
case("tlauncher", "official",
     f"{APPDATA}\\.minecraft\\runtime\\java-runtime-gamma\\windows-x64\\java-runtime-gamma\\bin\\javaw.exe",
     f"-Xmx2G -cp {APPDATA}\\.minecraft\\libraries\\net\\minecraft\\launchwrapper\\1.12\\launchwrapper-1.12.jar "
     f'net.minecraft.launchwrapper.Launch --username {NICK} --version "ForgeOptiFine 1.12.2" --gameDir {APPDATA}\\.minecraft '
     f"--assetIndex 1.12 {SECRETS} --tweakClass net.minecraftforge.fml.common.launcher.FMLTweaker",
     f"{APPDATA}\\.minecraft", f"{APPDATA}\\.minecraft", NICK)
# Legacy Launcher (TL Legacy): per-profile game dirs under game\home.
_legacy_dir = f"{APPDATA}\\.tlauncher\\legacy\\Minecraft\\game\\home\\Fabric 1.20.1"
case("legacy", "legacy", f"{APPDATA}\\.tlauncher\\legacy\\Minecraft\\game\\runtime\\java-runtime-gamma\\bin\\javaw.exe",
     f"-Xmx3G -cp {APPDATA}\\.tlauncher\\legacy\\Minecraft\\game\\libraries\\net\\fabricmc\\fabric-loader-0.16.10.jar "
     f'net.fabricmc.loader.impl.launch.knot.KnotClient --username {NICK} --version "Fabric 1.20.1" --gameDir "{_legacy_dir}" '
     f"--assetIndex 5 {SECRETS}",
     _legacy_dir, _legacy_dir, NICK)
# HMCL with an authlib-injector (Yggdrasil) account, user name with a space.
case("hmcl_authlib", "hmcl", "C:\\Program Files\\Java\\jdk-21\\bin\\javaw.exe",
     '"-javaagent:C:\\Users\\John Doe\\AppData\\Roaming\\.hmcl\\authlib-injector.jar=https://littleskin.cn/api/yggdrasil" '
     "-Dminecraft.launcher.brand=HMCL -Xmx4G -cp C:\\Games\\.minecraft\\libraries\\net\\fabricmc\\fabric-loader-0.16.10.jar "
     f"net.fabricmc.loader.impl.launch.knot.KnotClient --username {NICK} --version 1.21.4-Fabric "
     f"--gameDir C:\\Games\\.minecraft\\versions\\1.21.4-Fabric --assetIndex 19 {SECRETS}",
     "C:\\Games\\.minecraft", "C:\\Games\\.minecraft\\versions\\1.21.4-Fabric", NICK)
# GravitLauncher-based server launcher: parameters over a socket, cwd = client dir.
case("gravit", "gravit", "C:\\Users\\Steve\\AppData\\Roaming\\ProjectLauncher\\jre-full\\bin\\java.exe",
     "-Xmx4G -cp C:\\Users\\Steve\\AppData\\Roaming\\ProjectLauncher\\Launcher.jar;"
     "C:\\Users\\Steve\\AppData\\Roaming\\ProjectLauncher\\updates\\Survival\\libraries\\org\\lwjgl\\lwjgl-3.3.3.jar "
     "pro.gravit.launcher.client.ClientLauncherEntryPoint",
     "C:\\Users\\Steve\\AppData\\Roaming\\ProjectLauncher\\updates\\Survival",
     "C:\\Users\\Steve\\AppData\\Roaming\\ProjectLauncher\\updates\\Survival", None, name="java.exe")

CASE_IDS = [c[0] for c in CASES]

#: Launchers' own JVMs: not the game, no game dir, no "standalone jar" finding.
LAUNCHER_UIS = [
    ("tlauncher_ui", {"cmdline": f'"{APPDATA}\\.tlauncher\\jvms\\jre-x64\\bin\\javaw.exe" -Xmx512m -Dfile.encoding=UTF8 '
                                 f"-cp {APPDATA}\\.minecraft\\TLauncher-2.9.jar;{APPDATA}\\.minecraft\\tlauncher_libraries\\com\\google\\"
                                 "guava\\guava\\19.0\\guava-19.0.jar org.tlauncher.tlauncher.rmo.TLauncher",
                      "cwd": f"{U}\\Desktop"}),
    ("legacy_ui", {"cmdline": f'javaw.exe -cp "{APPDATA}\\.tlauncher\\legacy\\Minecraft\\launcher\\bootstrap.jar" '
                              "net.legacylauncher.bootstrap.BootstrapStarter", "cwd": f"{U}\\Downloads"}),
    ("sklauncher_ui", {"cmdline": f'"{U}\\AppData\\Roaming\\java\\jdk-21\\bin\\javaw.exe" -jar {APPDATA}\\.minecraft\\sklauncher-fx.jar',
                       "cwd": f"{APPDATA}\\.minecraft"}),
    ("technic_ui", {"cmdline": f"javaw.exe -Xmx1G -jar {APPDATA}\\.technic\\TechnicLauncher.jar", "cwd": f"{APPDATA}\\.technic"}),
    ("atlauncher_ui", {"cmdline": f"javaw.exe -cp {APPDATA}\\ATLauncher\\ATLauncher.jar com.atlauncher.App",
                       "cwd": f"{APPDATA}\\ATLauncher"}),
]


def _processes_raw(*procs: dict) -> dict:
    base = [{"pid": 100 + i, "ppid": 4, "name": f"svc{i}.exe", "path": f"C:\\Windows\\System32\\svc{i}.exe", "threads": 2}
            for i in range(20)]
    return {"processes": base + list(procs), "truncated": False}


def _findings(rep) -> list[tuple[str, str, str]]:
    return [(f.severity, f.title, f.detail) for f in rep.findings]


@pytest.fixture()
def ctx(tmp_path: Path):
    db = Database(tmp_path / "quirk.db")
    now = int(time.time())
    db.execute("INSERT INTO pins (pin, created_at, expires_at, status) VALUES ('ABC123', ?, ?, 'in_progress')", (now - 60, now + 900))
    pin_id = db.scalar("SELECT id FROM pins WHERE pin = 'ABC123'")
    c = AnalysisContext(db, Settings(data_dir=tmp_path, public_url="http://testserver", modrinth_enabled=False), pin_id)
    yield c
    db.close()


def _store(ctx: AnalysisContext, kind: str, raw: dict) -> None:
    ctx.db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 1, ?, ?, ?)",
                   (ctx.pin_id, kind, int(time.time()), pack_raw(raw)))
    ctx._cache.pop(kind, None)


def _blob(path: str, text: str) -> dict:
    data = text.encode()
    return {"path": path, "size": len(data), "modified_unix": int(time.time()) - 100, "data": base64.b64encode(data).decode(),
            "truncated": False}


# ---------------------------------------------------------------------------
# Process recognition
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key,launcher,proc,game_dir,nick", CASES, ids=CASE_IDS)
def test_game_process_recognised(key, launcher, proc, game_dir, nick):
    assert plan.looks_like_minecraft(proc["cmdline"]), key
    found = launchers.identify(proc)
    assert found is not None and found.key == launcher, (key, found)
    assert plan.game_dirs(_processes_raw(proc)) == [game_dir]
    assert plan._arg_value(proc["cmdline"], "--username") == nick


@pytest.mark.parametrize("key,launcher,proc,game_dir,nick", CASES, ids=CASE_IDS)
def test_clean_launch_has_no_findings(key, launcher, proc, game_dir, nick):
    rep = proc_analysis.analyze(_processes_raw(proc), None)
    assert _findings(rep) == [], key
    java_rows = next(t for t in rep.tables if t.title == "Java processes").rows
    assert java_rows[0][3] == "yes"
    assert java_rows[0][4] == launchers.identify(proc).name


@pytest.mark.parametrize("key,proc", LAUNCHER_UIS, ids=[k for k, _ in LAUNCHER_UIS])
def test_launcher_ui_is_not_the_game(key, proc):
    p = {"pid": 900, "ppid": 1, "name": "javaw.exe", "path": "", **proc}
    assert launchers.is_launcher_ui(p)
    assert not plan.looks_like_minecraft(p["cmdline"])
    assert plan.game_dirs(_processes_raw(p)) == []
    rep = proc_analysis.analyze(_processes_raw(p), None)
    assert _findings(rep) == []
    rows = next(t for t in rep.tables if t.title == "Java processes").rows
    assert rows[0][3] == "launcher"


def test_cheat_named_launcher_jar_still_detected():
    p = {"pid": 901, "ppid": 1, "name": "javaw.exe", "path": "",
         "cmdline": f"javaw.exe -jar {U}\\Downloads\\NursultanLauncher.jar", "cwd": f"{U}\\Downloads"}
    rep = proc_analysis.analyze(_processes_raw(p), None)
    assert [(f[0], f[1]) for f in _findings(rep)] == [("detect", "Java process runs a standalone jar")]


def test_main_class_parsing():
    lunar = next(c for c in CASES if c[0] == "lunar")[2]
    assert launchers.main_class(lunar["cmdline"]) == "com.moonsworth.lunar.genesis.Genesis"
    mr = next(c for c in CASES if c[0] == "modrinth")[2]
    assert launchers.main_class(mr["cmdline"]) == "com.modrinth.theseus.MinecraftLaunch"
    assert launchers.main_class('javaw.exe -Xmx1G -jar "C:\\a b\\x.jar"') is None
    assert launchers.jar_target('javaw.exe -Xmx1G -jar "C:\\a b\\x.jar"') == "C:\\a b\\x.jar"
    assert launchers.split_cmdline('"C:\\a b\\java.exe" "-javaagent:C:\\x y\\a.jar=1" -cp a;b M') == [
        "C:\\a b\\java.exe", "-javaagent:C:\\x y\\a.jar=1", "-cp", "a;b", "M"]


# ---------------------------------------------------------------------------
# Java agents: exact launcher agents only
# ---------------------------------------------------------------------------


def _with(proc: dict, extra_jvm: str) -> dict:
    exe, rest = proc["cmdline"].split('" ', 1)
    return {**proc, "cmdline": f'{exe}" {extra_jvm} {rest}'}


def _agent_findings(proc: dict) -> list[tuple[str, str, str]]:
    return [f for f in _findings(proc_analysis.analyze(_processes_raw(proc), None)) if "Java agent" in f[1]]


def _case(key: str) -> dict:
    return next(c for c in CASES if c[0] == key)[2]


def test_no_brand_wide_agent_allow():
    """An agent inside .lunarclient (Weave loader, cracked-account agents,
    cheat agents) is not trusted just because of the folder name."""
    lunar = _case("lunar")
    for agent in (f"-javaagent:{U}\\.lunarclient\\agents\\killaura.jar",
                  f"-javaagent:{U}\\.lunarclient\\CrackedAccount.jar={NICK}",
                  f"-javaagent:{U}\\.lunarclient\\weave-loader-1.2.0.jar"):
        found = _agent_findings(_with(lunar, agent))
        assert [f[0] for f in found] == ["warning"], (agent, found)
    feather = _case("feather")
    assert [f[0] for f in _agent_findings(_with(feather, f"-javaagent:{APPDATA}\\.feather\\agent.jar"))] == ["warning"]
    labymod = _case("labymod")
    assert [f[0] for f in _agent_findings(_with(labymod, f"-javaagent:{APPDATA}\\.minecraft\\labymod-neo\\a.jar"))] == ["warning"]


def test_cheat_named_agent_is_detect():
    found = _agent_findings(_with(_case("lunar"), f"-javaagent:{U}\\Downloads\\nursultan.jar"))
    assert [f[0] for f in found] == ["detect"]


def test_theseus_agent_needs_modrinth_main_class():
    official = _case("official_fabric")
    found = _agent_findings(_with(official, f"-javaagent:{LOCAL}\\Temp\\.tmpZZZ999\\theseus.jar"))
    assert [f[0] for f in found] == ["warning"]


def test_ftb_agents_only_with_ftb_context():
    official = _case("official_fabric")
    found = _agent_findings(_with(official, "-javaagent:log4jfixer.jar"))
    assert [f[0] for f in found] == ["warning"]
    # Same names with a directory are not FTB's bare-name agents.
    found = _agent_findings(_with(_case("ftb"), f"-javaagent:{U}\\Downloads\\serialization.jar"))
    assert [f[0] for f in found] == ["warning"]


def test_badlion_native_agent_exact_location():
    official = _case("official_fabric")
    found = _agent_findings(_with(official, f"-agentpath:{U}\\Downloads\\badlion_js.dll"))
    assert [f[0] for f in found] == ["warning"]
    found = _agent_findings(_with(official, f"-agentpath:{U}\\Downloads\\native-modules\\inject.dll"))
    assert [f[0] for f in found] == ["warning"]


def test_agent_allow_rules():
    assert launchers.agent_allowed("-javaagent", "C:\\x\\authlib-injector-1.2.5.jar=ely.by") == "authlib-injector"
    assert launchers.agent_allowed("-javaagent", "C:\\x\\Log4jPatcher-1.0.1.jar") == "Log4j patch agent"
    assert launchers.agent_allowed("-javaagent", "C:\\x\\authlib-injector-cheat.jar") is None
    assert launchers.agent_allowed("-javaagent", "C:\\x\\lunar-agent.jar") is None
    assert launchers.agent_allowed("-agentlib", "jdwp=transport=dt_socket,server=y") == "Java debugger"
    assert launchers.agent_allowed("-javaagent", "log4jfixer.jar", source=f"{LOCAL}\\.ftba\\instances\\x\\instance.json") == "FTB App"
    assert launchers.agent_allowed("-javaagent", "log4jfixer.jar", source=f"{APPDATA}\\PrismLauncher\\instances\\x\\instance.cfg") is None
    assert launchers.agent_allowed("-javaagent", "C:\\x\\log4j-fixer-cheat.jar") is None


# ---------------------------------------------------------------------------
# Game directories: cheat names vs. player-named instances
# ---------------------------------------------------------------------------


def test_instance_names_with_ordinary_words_are_not_cheats():
    # "Rise", "Future", "Impact" are cheat names but also ordinary words in
    # pack / instance names chosen by the player.
    for gd in (f"{APPDATA}\\ModrinthApp\\profiles\\Impact of the Future",
               f"{U}\\curseforge\\minecraft\\Instances\\Rise of Kingdoms",
               f"{U}\\.lunarclient\\profiles\\sigma-pvp\\1.8"):
        mr = _case("modrinth")
        cmd = mr["cmdline"].replace(f"{APPDATA}\\ModrinthApp\\profiles\\Rise of Fabulously Optimized", gd)
        rep = proc_analysis.analyze(_processes_raw({**mr, "cmdline": cmd}), None)
        assert _findings(rep) == [], gd


def test_windows_account_name_is_not_a_cheat_name():
    for key in ("official_store", "lunar", "curseforge"):
        p = _case(key)
        cmd = p["cmdline"].replace("C:\\Users\\Steve", "C:\\Users\\Astolfo")
        rep = proc_analysis.analyze(_processes_raw({**p, "cmdline": cmd, "path": p["path"].replace("Steve", "Astolfo")}), None)
        assert _findings(rep) == [], key


def test_cheat_names_in_game_dir_still_detected():
    mr = _case("modrinth")
    for gd in (f"{APPDATA}\\ModrinthApp\\profiles\\Wurst Pack", f"{APPDATA}\\.nursultan\\game", f"{APPDATA}\\Impact\\game"):
        cmd = mr["cmdline"].replace(f"{APPDATA}\\ModrinthApp\\profiles\\Rise of Fabulously Optimized", gd)
        rep = proc_analysis.analyze(_processes_raw({**mr, "cmdline": cmd}), None)
        assert [f[0] for f in _findings(rep)] == ["detect"], gd
    tl = _case("tlauncher")
    rep = proc_analysis.analyze(_processes_raw({**tl, "cmdline": tl["cmdline"].replace("ForgeOptiFine 1.12.2", "Wexside 1.16.5")}), None)
    assert [f[1] for f in _findings(rep)] == ["Cheat client name in the Minecraft launch arguments"]


def test_instance_segment():
    assert launchers.instance_segment(f"{APPDATA}\\PrismLauncher\\instances\\My Pack\\.minecraft") == (
        f"{APPDATA}\\PrismLauncher\\instances\\", "My Pack", "\\.minecraft")
    assert launchers.instance_segment(f"{APPDATA}\\.minecraft") is None


# ---------------------------------------------------------------------------
# Files the agent reads, mod-scan roots
# ---------------------------------------------------------------------------


def test_read_files_spec_covers_launcher_locations(ctx):
    _store(ctx, "processes", _processes_raw(_case("lunar"), _case("prism")))
    spec = plan._read_files(ctx)
    pats = [p.lower() for p in spec["patterns"]]
    assert len(spec["newest_per_pattern"]) == len(spec["patterns"])
    expected = [
        f"{U}\\.lunarclient\\profiles\\lunar\\1.8\\logs\\latest.log",  # running Lunar profile
        f"{APPDATA}\\PrismLauncher\\instances\\Future Pack\\.minecraft\\logs\\latest.log",  # running Prism instance
        "%userprofile%\\.lunarclient\\profiles\\*\\logs\\latest.log",
        "%userprofile%\\.lunarclient\\logs\\game\\*.log",
        "%appdata%\\.minecraft\\logs\\blclient\\minecraft\\latest.log",
        "%appdata%\\.minecraft\\feather\\logs\\latest.log",
        "%appdata%\\modrinthapp\\profiles\\*\\logs\\latest.log",
        "%userprofile%\\curseforge\\minecraft\\instances\\*\\logs\\latest.log",
        "%appdata%\\.tlauncher\\legacy\\minecraft\\game\\home\\*\\logs\\latest.log",
        "%appdata%\\.minecraft\\launcher_profiles_microsoft_store.json",
        "%appdata%\\prismlauncher\\instances\\*\\instance.cfg",
        "%userprofile%\\curseforge\\minecraft\\install\\versions\\*\\*.json",
    ]
    for e in expected:
        assert e.lower() in pats, e
    # Priority: logs before configs before crash reports; old crash reports capped.
    first_crash = min(i for i, p in enumerate(pats) if "crash-reports" in p)
    assert max(i for i, p in enumerate(pats) if p.endswith("latest.log")) < first_crash
    for p, n in zip(spec["patterns"], spec["newest_per_pattern"]):
        if "crash-reports" in p.lower():
            assert 0 < n <= 5
    assert len(pats) == len(set(pats))


def test_mod_scan_roots_cover_launcher_game_dirs():
    spec = build_mod_scan_spec([f"{U}\\.lunarclient\\profiles\\lunar\\1.8"])
    roots = {r["path"].lower(): r["max_depth"] for r in spec["roots"]}
    assert roots["%userprofile%\\.lunarclient\\profiles"] >= 5
    assert roots["%appdata%\\.minecraft\\labymod-neo\\fabric"] >= 2
    assert "%localappdata%\\.ftba\\instances" in roots
    assert "%appdata%\\gdlauncher_next\\instances" in roots
    assert "%userprofile%\\documents\\curseforge\\minecraft\\instances" in roots
    assert "%appdata%\\modrinthapp\\profiles" in roots
    assert "%appdata%\\prismlauncher\\instances" in roots
    assert f"{U}\\.lunarclient\\profiles\\lunar\\1.8".lower() in roots


def test_per_launch_launcher_files_are_not_deleted_evidence(ctx):
    from quirk_server.analysis import traces

    transient = [
        f"{LOCAL}\\Temp\\.tmpA1b2C3\\theseus.jar",  # Modrinth App agent, removed with its temp dir
        f"{APPDATA}\\.minecraft\\bin\\5b2e1c0f9a\\lwjgl.dll",  # official launcher natives
        f"{APPDATA}\\.minecraft\\versions\\1.12.2\\1.12.2-natives-657211009018800\\OpenAL64.dll",
    ]
    suspicious = [f"{U}\\Downloads\\loader.jar", f"{APPDATA}\\.minecraft\\bin\\5b2e1c0f9a\\nursultan.dll",
                  f"{LOCAL}\\Temp\\.tmpA1b2C3\\inject.jar"]
    _store(ctx, "prefetch", {"files": [{"file_name": "JAVAW.EXE-1A2B3C4D.pf", "references": transient + suspicious}]})
    raw = {"entries": [{"path": p, "exists": False, "is_dir": False, "size": 0, "attributes": 0} for p in transient + suspicious]}
    rep = traces.analyze(raw, ctx)
    flagged = set()
    for f in rep.findings:
        if f.severity in ("warning", "detect"):
            if f.detail.startswith("- "):  # grouped: one line per file
                flagged |= {line[2:].split(" (")[0] for line in f.detail.splitlines() if line.startswith("- ")}
            else:
                flagged.add(f.detail.split(" ")[0])
    assert flagged == set(suspicious)
    assert not any(p in f.detail for f in rep.findings for p in transient)


def _usn_raw(*records: dict) -> dict:
    return {"volumes": [{"volume": "C:", "journal_id": 0, "first_usn": 0, "next_usn": 100, "truncated": False,
                         "records": list(records)}]}


def _usn_rec(name: str, parent: str | None) -> dict:
    return {"time_unix": int(time.time()) - 5, "name": name, "parent": parent, "reasons": ["delete", "close"], "file_ref": 7}


def test_usn_per_launch_files_deleted_during_check(ctx):
    from quirk_server.analysis import usn

    # Game closed during the check: Modrinth removes its temp agent, the
    # official launcher its extracted natives (folders gone, parent unknown).
    rep = usn.analyze(_usn_raw(_usn_rec("theseus.jar", None), _usn_rec("lwjgl.dll", None),
                               _usn_rec("glfw.dll", f"{APPDATA}\\.minecraft\\bin\\5b2e1c0f9a"),
                               _usn_rec("theseus.jar", f"{LOCAL}\\Temp\\.tmpA1b2C3")), ctx)
    assert [f for f in rep.findings if f.severity == "detect"] == []
    # The same names in an ordinary folder, or any other jar, still count.
    rep = usn.analyze(_usn_raw(_usn_rec("theseus.jar", f"{U}\\Downloads")), ctx)
    assert [f.title for f in rep.findings if f.severity == "detect"] == ["Executables/archives/mods deleted shortly before or during the check"]
    # a jar whose folder was deleted with it: still reported, as a warning
    rep = usn.analyze(_usn_raw(_usn_rec("loader.jar", None)), ctx)
    assert [(f.severity, f.title) for f in rep.findings if f.severity != "info"] == [
        ("warning", "Files deleted shortly before or during the check, folder unknown")]
    assert "- loader.jar at " in rep.findings[0].detail
    # Lunar's per-launch ichor jar (real false positive) is a launcher file
    rep = usn.analyze(_usn_raw(_usn_rec("ichor-0.0.0.jar", None), _usn_rec("ichor-0.0.0.jar", f"{U}\\.lunarclient\\offline\\multiver")), ctx)
    assert not [f for f in rep.findings if f.severity != "info"]


# ---------------------------------------------------------------------------
# Logs and profiles in launcher locations
# ---------------------------------------------------------------------------


LOG_LOCATIONS = [
    f"{U}\\.lunarclient\\profiles\\lunar\\1.8\\logs\\latest.log",
    f"{U}\\.lunarclient\\logs\\game\\2026-11-28-1.log",
    f"{APPDATA}\\.minecraft\\logs\\blclient\\minecraft\\latest.log",
    f"{APPDATA}\\.minecraft\\feather\\logs\\latest.log",
    f"{APPDATA}\\PrismLauncher\\instances\\Pack\\.minecraft\\logs\\latest.log",
    f"{APPDATA}\\ModrinthApp\\profiles\\Pack\\logs\\latest.log",
    f"{U}\\curseforge\\minecraft\\Instances\\Pack\\logs\\latest.log",
    f"{APPDATA}\\.tlauncher\\legacy\\Minecraft\\game\\home\\Fabric 1.20.1\\logs\\latest.log",
    f"{U}\\.lunarclient\\profiles\\lunar\\1.8\\crash-reports\\crash-2026-11-28_12.00.00-client.txt",
]


@pytest.mark.parametrize("path", LOG_LOCATIONS)
def test_cheat_traces_in_launcher_logs(ctx, path):
    text = ("[12:00:01] [Client thread/INFO]: Setting user: Steve_PvP\n"
            "[12:00:05] [Client thread/INFO]: Loading net.ccbluex.liquidbounce.LiquidBounce\n"
            "[12:01:00] [Client thread/INFO]: Connecting to 127.0.0.1, 25566\n")
    rep = files_analysis.analyze({"files": [_blob(path, text)]}, ctx)
    titles = {(f.severity, f.title) for f in rep.findings}
    assert ("detect", "Cheat client code in a Minecraft log") in titles
    assert ("warning", "Game connected through a local proxy") in titles
    assert ctx.db.scalar("SELECT player_name FROM pins WHERE id = ?", (ctx.pin_id,)) == "Steve_PvP"


def test_lunar_placeholder_nick_ignored(ctx):
    # Lunar logs vanilla's random placeholder first, then the real account.
    text = ("[2025-05-22 10:00:40.100] [info]  [10:00:40] [Client thread/INFO]: Setting user: Player772\n"
            "[2025-05-22 10:00:48.158] [info]  [10:00:48] [Client thread/INFO]: [LC] Setting user: Steve_PvP\n"
            "[2025-05-22 10:01:10.182] [info]  [10:01:10] [Client thread/INFO]: Connecting to mc.hypixel.net, 25565\n")
    rep = files_analysis.analyze({"files": [_blob(f"{U}\\.lunarclient\\logs\\game\\2025-05-22-1.log", text)]}, ctx)
    assert [(f.severity, f.title, f.detail) for f in rep.findings] == [("info", "Minecraft accounts seen in logs", "Steve_PvP")]
    assert ctx.db.scalar("SELECT player_name FROM pins WHERE id = ?", (ctx.pin_id,)) == "Steve_PvP"


def test_clean_launcher_configs_have_no_findings(ctx):
    blobs = [
        _blob(f"{APPDATA}\\.minecraft\\launcher_profiles_microsoft_store.json",
              '{"profiles": {"a": {"lastVersionId": "fabric-loader-0.16.10-1.21.4", "javaArgs": "-Xmx4G -XX:+UseG1GC"}}}'),
        _blob(f"{APPDATA}\\PrismLauncher\\instances\\Pack\\instance.cfg",
              "[General]\nConfigVersion=1.2\nJvmArgs=-Xmx6G\nname=Future Pack\nOverrideJavaArgs=true\n"),
        _blob(f"{U}\\curseforge\\minecraft\\Instances\\ATM9\\minecraftinstance.json",
              '{"name": "All the Mods 9", "javaArgsOverride": "-Xmx8G", "gameVersion": "1.20.1"}'),
        _blob(f"{LOCAL}\\.ftba\\instances\\StoneBlock\\instance.json", '{"name": "FTB StoneBlock 4", "jvmArgs": "-Xmx6G"}'),
        _blob(f"{APPDATA}\\.tlauncher\\tlauncher-2.0.properties", "minecraft.javaargs=-Xmx2G\n"),
        _blob(f"{APPDATA}\\.minecraft\\versions\\BadlionClient-1.8.9\\BadlionClient-1.8.9.json",
              '{"id": "BadlionClient-1.8.9", "inheritsFrom": "1.8.9", "mainClass": "net.badlion.client.Main"}'),
        _blob(f"{APPDATA}\\.minecraft\\versions\\1.8.9-LabyMod-4\\1.8.9-LabyMod-4.json",
              '{"id": "1.8.9-LabyMod-4", "inheritsFrom": "1.8.9", "mainClass": "net.minecraft.launchwrapper.Launch"}'),
        _blob(f"{APPDATA}\\.minecraft\\versions\\authlib\\authlib.json",
              '{"id": "fabric-1.21.4", "mainClass": "net.fabricmc.loader.impl.launch.knot.KnotClient", "arguments": '
              '{"jvm": ["-javaagent:C:\\\\Users\\\\Steve\\\\.hmcl\\\\authlib-injector-1.2.5.jar=ely.by"]}}'),
    ]
    rep = files_analysis.analyze({"files": blobs}, ctx)
    assert [(f.severity, f.title) for f in rep.findings] == []


def test_agent_in_launcher_configs_is_flagged(ctx):
    blobs = [
        _blob(f"{APPDATA}\\PrismLauncher\\instances\\Pack\\instance.cfg",
              "[General]\nJvmArgs=-Xmx6G -javaagent:C:/Users/Steve/Downloads/agent.jar\nOverrideJavaArgs=true\n"),
        _blob(f"{U}\\curseforge\\minecraft\\Instances\\ATM9\\minecraftinstance.json",
              '{"javaArgsOverride": "-javaagent:C:\\\\Users\\\\Steve\\\\AppData\\\\Local\\\\Temp\\\\x.jar -Xmx8G"}'),
        _blob(f"{U}\\.lunarclient\\settings\\launcher.json",
              '{"jvmArguments": "-Xmx3G -javaagent:C:\\\\Users\\\\Steve\\\\.lunarclient\\\\weave-loader.jar"}'),
        _blob(f"{APPDATA}\\.minecraft\\launcher_profiles.json",
              '{"profiles": {"a": {"lastVersionId": "1.16.5-Wexside", "javaArgs": "-Xmx2G"}}}'),
    ]
    rep = files_analysis.analyze({"files": blobs}, ctx)
    got = [(f.severity, f.title) for f in rep.findings]
    assert got.count(("warning", "Launcher profile adds a Java agent")) == 3, got
    assert ("detect", "Launcher profile uses a cheat client version") in got


def test_agent_loaded_into_the_running_game_is_logged(ctx):
    """Java 21+ prints a warning when an agent is loaded dynamically (JEP 451)."""
    path = f"{APPDATA}\\.minecraft\\logs\\latest.log"
    text = ("[12:00:01] [Render thread/INFO]: Setting user: Steve\n"
            "[12:03:14] [Attach Listener/INFO] [STDERR]: WARNING: A Java agent has been loaded dynamically "
            "(file:/C:/Users/steve/AppData/Local/Temp/a8f3e1.jar)\n"
            "WARNING: A JVMTI agent has been loaded dynamically (C:\\Program Files\\Tool\\agent.dll)\n")
    rep = files_analysis.analyze({"files": [_blob(path, text)]}, ctx)
    got = {(f.severity, f.title) for f in rep.findings if "loaded into the running game" in f.title}
    assert got == {("detect", "Java agent was loaded into the running game"), ("warning", "JVMTI agent was loaded into the running game")}
    f = next(f for f in rep.findings if f.title.startswith("Java agent was loaded"))
    assert "C:\\Users\\steve\\AppData\\Local\\Temp\\a8f3e1.jar" in f.detail



def test_old_or_launcher_java_files_that_are_gone_are_context(ctx):
    """A clean PC: TLauncher's old runtime and libraries, IDE update patches,
    FlatLaf natives; the Java runs that loaded them are months old."""
    from quirk_server.analysis import traces

    old = int(time.time()) - 90 * 86400
    refs = [f"{APPDATA}\\.tlauncher\\legacy\\Minecraft\\jre\\x64\\bin\\sunmscapi.dll",
            f"{APPDATA}\\.tlauncher\\legacy\\Minecraft\\launcher\\libraries\\com\\mojang\\authlib\\1.5.24\\authlib-1.5.24.jar",
            f"{LOCAL}\\JetBrains\\PyCharm2025.3\\tmp\\patch-update\\patch-253.jar",
            f"{LOCAL}\\Temp\\flatlaf.temp\\flatlaf-windows-x86_64-1.dll"]
    _store(ctx, "prefetch", {"files": [{"file_name": "JAVAW.EXE-1A2B3C4D.pf", "last_runs_unix": [old], "references": refs}]})
    raw = {"entries": [{"path": p, "exists": False, "is_dir": False, "size": 0, "attributes": 0} for p in refs]}
    rep = traces.analyze(raw, ctx)
    assert not [f for f in rep.findings if f.severity in ("warning", "detect")]
    assert "Launcher, runtime and Windows files Java loaded no longer exist" in [f.title for f in rep.findings]


def test_old_cheat_downloads_java_ran_stay_visible(ctx):
    """Six-month-old Doomsday downloads (random names) and a combat mod run from
    Downloads: still reported, the random names as an inactive threat."""
    from quirk_server.analysis import prefetch as pf_analysis
    from quirk_server.analysis import traces

    old = int(time.time()) - 180 * 86400
    refs = [f"{U}\\Downloads\\A08OMF.JAR", f"{U}\\Downloads\\Y0M6VW2Q6K.JAR", f"{U}\\Downloads\\KVTI8GZH9.JAR",
            f"{U}\\Downloads\\T6-AUTOATTACK-V3_FABRIC-1.21.8.JAR", f"{U}\\Downloads\\fabric-installer-1.0.1.jar"]
    pf = {"files": [{"file_name": "JAVAW.EXE-9857496E.pf", "exe_name": "JAVAW.EXE", "last_runs_unix": [old], "references": refs}]}
    _store(ctx, "prefetch", pf)
    rep = pf_analysis.analyze(pf, ctx)
    d = [f for f in rep.findings if f.title.startswith("Random-named jar")]
    assert [(f.severity, f.inactive) for f in d] == [("detect", True)]
    assert "A08OMF.JAR" in d[0].detail and "AUTOATTACK" not in d[0].detail and "installer" not in d[0].detail
    raw = {"entries": [{"path": p, "exists": False, "is_dir": False, "size": 0, "attributes": 0} for p in refs]}
    rep = traces.analyze(raw, ctx)
    w = [f for f in rep.findings if f.title == "Files loaded by Java no longer exist"]
    assert len(w) == 1 and w[0].severity == "warning" and "T6-AUTOATTACK" in w[0].detail and "A08OMF" in w[0].detail


@pytest.mark.parametrize("path,risky", [
    ("C:\\Users\\pk020\\AppData\\Local\\JetBrains\\IntelliJIdea2025.3", False),
    ("C:\\Users\\pk020\\AppData\\Local\\Android\\Sdk", False),
    ("C:\\Users\\pk020\\.gradle", False),
    ("C:\\Users\\pk020\\AppData\\Roaming\\.minecraft", True),
    ("C:\\Users\\pk020\\Downloads", True),
    ("C:\\Users\\pk020\\AppData\\Local\\Temp\\x", True),
    ("C:\\Users\\pk020\\AppData", True),
    ("C:\\Users\\pk020\\AppData\\Roaming\\", True),
    ("C:\\", True),
    ("C:\\Users\\pk020\\.lunarclient", True),
])
def test_defender_exclusion_risk(path, risky):
    from quirk_server.analysis.registry import _risky_exclusion

    assert _risky_exclusion("paths", path.lower()) is risky
    assert _risky_exclusion("processes", "c:\\program files\\java\\bin\\javaw.exe")
    assert _risky_exclusion("extensions", ".jar") and not _risky_exclusion("extensions", ".iso")


def test_lunar_rewrites_its_files_at_launch():
    base = f"{U}\\.lunarclient\\offline\\multiver"
    for name in ("lunar.jar", "genesis-0.1.0-SNAPSHOT-all.jar", "lunar-fabric-mixins-0.1.0-SNAPSHOT-all.jar",
                 "common-0.1.0-SNAPSHOT-all-nomappings.jar", "client-natives-win-x86-v1_21_4.zip", "ul-resources.zip",
                 "natives\\Ultralight.dll", "natives\\msvcp140.dll"):
        assert launchers.is_transient_launcher_file(f"{base}\\{name}"), name
    # other jars there, and Lunar names elsewhere, are not the launcher's own
    assert not launchers.is_transient_launcher_file(f"{base}\\cheat.jar")
    assert not launchers.is_transient_launcher_file(f"{U}\\Downloads\\lunar.jar")
    assert not launchers.is_transient_launcher_file(f"{base}\\mods\\genesis.jar")
