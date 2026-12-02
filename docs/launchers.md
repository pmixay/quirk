# Launcher and client support (Windows)

What the checker knows about each popular launcher / client, where it comes from, and what is still
unconfirmed. Support means:

1. **Process recognition**: the game JVM is found (java image, main class), its game directory and,
   when the launcher passes one, the nickname are extracted, and a clean launch produces no finding.
2. **Files read**: logs, crash reports, launcher profiles / instance configs and version JSONs of the
   launcher are read, so the existing checks (cheat code in logs, local proxy connection, accounts in
   logs, cheat version ids, Java agents in profiles) work for it.
3. **Jar scan**: its game / instance folders are mod-scan roots, so dropped cheat jars are found.

Code: `server/quirk_server/launchers.py` (all launcher knowledge), used by `plan.py` (read-file
patterns, game dirs), `modcheck/spec.py` (scan roots), `analysis/processes.py`, `analysis/files.py`,
`analysis/traces.py` and `analysis/usn.py`. Tests: `server/tests/test_launchers.py`.

Path shorthands: `%APPDATA%` = `C:\Users\<user>\AppData\Roaming`, `%LOCALAPPDATA%` =
`C:\Users\<user>\AppData\Local`, `%USERPROFILE%` = `C:\Users\<user>`. **Unconfirmed** marks facts that
no source showed directly; the checker treats them conservatively (read if present, never trusted).

## Summary

| Launcher | Game JVM recognised by | Game dir from | Nickname from | Legit Java agent |
|---|---|---|---|---|
| Minecraft Launcher (classic + Microsoft Store / Xbox app) | runtime path, `minecraft.launcher.brand` | `--gameDir` | `--username` | none |
| Lunar Client | main class `com.moonsworth.lunar.genesis.Genesis` | `--gameDir` (per profile) | logs (`[LC] Setting user:`) | none |
| Badlion Client | `\Badlion Client\` paths | `--gameDir` / cwd | logs (`--username` unconfirmed) | `-agentpath:...\native-modules\badlion_js.dll` |
| LabyMod 4 | `net.labymod.` tweaker | `--gameDir` | `--username` | none |
| Feather Client | main class `net.digitalingot.rustextension.ProxiedStart` | `--gameDir` / cwd (unconfirmed) | logs (`--username` unconfirmed) | none seen |
| Modrinth App | main class `com.modrinth.theseus.MinecraftLaunch` | `--gameDir` | `--username` | `-javaagent:<temp>\.tmpXXXXXX\theseus.jar` |
| Prism / PolyMC / MultiMC | main class `org.prismlauncher.EntryPoint` / `org.polymc.EntryPoint` / `org.multimc.EntryPoint` | working directory | logs only (stdin launch) | none (authlib-injector accounts: authlib-injector) |
| CurseForge app | `\curseforge\minecraft\` paths | `--gameDir` | `--username` | none |
| ATLauncher | `\ATLauncher\` paths | `--gameDir` | `--username` | none by default |
| GDLauncher (old + Carbon) | `\gdlauncher_next\`, `\gdlauncher_carbon\` | `--gameDir` | `--username` | none |
| FTB App | `\.ftba\` paths | `--gameDir` / cwd | `--username` | `log4jfixer.jar`, `serialization.jar`, `cfmalwarescanner.jar` (bare names) |
| Technic | `\.technic\` paths | `--gameDir` | `--username` | none |
| TLauncher | game: `.minecraft`; launcher JVM: `org.tlauncher.tlauncher.rmo.TLauncher` | `--gameDir` | `--username` | none |
| Legacy Launcher (TL Legacy) | `\.tlauncher\legacy\` paths | `--gameDir` (`game\home\<profile>`) | `--username` | none |
| SKLauncher | `.minecraft` | `--gameDir` | `--username` | none |
| HMCL / PCL2 | `minecraft.launcher.brand`, `\.hmcl\` | `--gameDir` (version isolation: `versions\<id>`) | `--username` | authlib-injector |
| GravitLauncher server launchers (RU projects) | main class `pro.gravit.launcher.client.ClientLauncherEntryPoint` | working directory | not on the command line | none |

"Launcher (best guess)" and "Main class" are shown per Java process in the Processes stage. The
launcher name is information only: nothing is allowed or flagged because of it.

## What changed in the checks

* **Java agents**: the old substring allow list (`lunar`, `feather`, `badlion`, `labymod`, `essential`,
  `log4j`, ...) accepted any agent whose path contained a brand word, e.g. a cheat in
  `.lunarclient\agents\`. Agents are now accepted only by exact file name plus location or launch
  context (`launchers.agent_allowed`):

  | Agent | Accepted when |
  |---|---|
  | `authlib-injector[-<version>].jar` | file name matches exactly (HMCL, PCL2, Prism / ElyPrism authlib-injector accounts, Legacy-style Yggdrasil launchers) |
  | `theseus.jar` | the same command line runs main class `com.modrinth.theseus.MinecraftLaunch` (Modrinth App) |
  | `log4jfixer.jar`, `serialization.jar`, `cfmalwarescanner.jar` | bare file name (no folder) and the process runs from `\.ftba\` (FTB App), or the profile file is under `\.ftba\` |
  | `Log4jPatcher-<version>.jar` | exact published name (CreeperHost Log4Shell patch agent) |
  | `-agentpath:...\native-modules\badlion_js.dll` | exact folder + file name (Badlion Client) |
  | `-agentlib:jdwp`, `idea_rt.jar`, `debugger-agent.jar`, `yjpagent.dll`, `\JetBrains\` | developer tooling, kept from the old list |

  Command lines are now split with Windows quoting, so `"-javaagent:C:\Users\John Doe\..."` is one
  value (before, the path was cut at the space and the agent was reported).
* **Launcher JVMs are not the game**: TLauncher, Legacy Launcher, Technic, ATLauncher, HMCL, SKLauncher
  (and `-jar` launches of launcher jars) are recognised as the launcher's own JVM, so their working
  directory is not taken as a game directory and they are not counted as Minecraft instances.
* **Cheat names in `--gameDir`**: the Windows account folder (`C:\Users\<name>`) is ignored, and inside a
  player- or pack-named instance folder (Modrinth profiles, CurseForge instances, Prism / ATLauncher /
  GDLauncher / FTB `instances`, Technic modpacks, Lunar profiles, Legacy `home`) only distinctive cheat
  names count; ordinary words that are also client names (Rise, Future, Impact, Sigma, Vape, Meteor,
  Astolfo, Expensive, Doomsday, Celestial, ...) no longer raise a detect there.
* **Per-launch files**: Modrinth App's `theseus.jar` (extracted to a fresh temp folder per launch and
  deleted with it) and LWJGL / GLFW / OpenAL natives that launchers extract and remove
  (`.minecraft\bin\<hash>\`, `versions\<id>\<id>-natives-<n>\`, `natives\`) are not reported as
  "file loaded by Java no longer exists" or "deleted during the check". Cheat-named files in those
  places still are.
* **Logs**: Lunar Client first logs vanilla's placeholder `Setting user: Player<0-999>` and then the
  real account; the placeholder is dropped when a real name is in the same log.
* **Version JSONs**: main classes of client packages (`com.moonsworth.lunar.`, `net.badlion.`,
  `net.labymod.`, `net.digitalingot.`) and the launcher wrapper classes count as known.
* **Read budget**: the `read_files` spec has a new per-pattern `newest_per_pattern` limit (agent
  change, additive, `#[serde(default)]`), and patterns are ordered logs, configs, version JSONs, crash
  reports, so old crash reports or many instances cannot crowd out the logs of the running game.

## Per launcher

### Minecraft Launcher (Mojang / Microsoft), including Microsoft Store / Xbox app

| | |
|---|---|
| Install dir | Classic: `C:\Program Files (x86)\Minecraft Launcher\`. Store / Xbox app: `%LOCALAPPDATA%\Packages\Microsoft.4297127D64EC6_8wekyb3d8bbwe\` |
| JRE / image | `...\Minecraft Launcher\runtime\java-runtime-<gamma|delta|...>\windows-x64\java-runtime-<x>\bin\javaw.exe`; Store: `%LOCALAPPDATA%\Packages\Microsoft.4297127D64EC6_8wekyb3d8bbwe\LocalCache\Local\runtime\...`; newer installs also `%APPDATA%\.minecraft\runtime\...`. Image `javaw.exe` |
| Main class | from the version JSON: `net.minecraft.client.main.Main`, Fabric `net.fabricmc.loader.impl.launch.knot.KnotClient`, Quilt, Forge `cpw.mods.bootstraplauncher.BootstrapLauncher` / `net.minecraftforge.bootstrap.ForgeBootstrap`, NeoForge `net.neoforged.fml.startup.Client`, legacy `net.minecraft.launchwrapper.Launch` |
| Command line | `-Dminecraft.launcher.brand=minecraft-launcher -Dminecraft.launcher.version=<v>`, `-cp ...`, `--username <nick> --version <id> --gameDir <dir> --assetsDir ... --accessToken *** ...` |
| Game dir | `%APPDATA%\.minecraft` (profile setting can change it) |
| Logs / crashes | `<gameDir>\logs\latest.log`, `<gameDir>\crash-reports\*.txt` |
| Profiles | `.minecraft\launcher_profiles.json`; Store launcher: `launcher_profiles_microsoft_store.json` (both read); versions `.minecraft\versions\<id>\<id>.json` |
| Java agent | none |
| Nickname | `--username`, logs |

References: [Prism JavaUtils.cpp (runtime folders incl. Store path)](https://github.com/PrismLauncher/PrismLauncher/blob/develop/launcher/java/JavaUtils.cpp),
[HMCL JavaManager.java](https://github.com/HMCL-dev/HMCL/blob/main/HMCL/src/main/java/org/jackhuang/hmcl/java/JavaManager.java),
[Vivecraft installer (`launcher_profiles_microsoft_store.json`)](https://github.com/jrbudda/Vivecraft_116/blob/master/installer/Installer.java),
[wiki.vg: Launching the game](https://wiki.vg/Launching_the_game),
[Vencord GameDetection matcher (main classes per loader)](https://github.com/Vencord/GameDetection/blob/main/src/matcher.cc).

### Lunar Client

| | |
|---|---|
| Install dir | Electron launcher `%LOCALAPPDATA%\Programs\Lunar Client\Lunar Client.exe` (older builds: `...\Programs\lunarclient\`, unconfirmed for current) |
| JRE / image | `%USERPROFILE%\.lunarclient\jre\<checksum>\zulu<ver>-ca-jre<ver>-win_x64\bin\javaw.exe` (Java 17 for 1.8.9 to 1.20.1, 21 for 1.20.6+, 25 for 26.x) |
| Main class | `com.moonsworth.lunar.genesis.Genesis` (old: `com.moonsworth.lunar.patcher.LunarMain`); Genesis then starts `net.minecraft.client.main.Main` in its own class loader |
| Command line | `-Djava.library.path=...\offline\multiver\natives -Dlog4j.configurationFile=...\logs\game\config.xml -Dichor.logsFile=...\ichor-boot.log -Dichor.usingIsolatedProfiles=true -XX:+DisableAttachMechanism -cp lunar.jar;genesis-...jar;... com.moonsworth.lunar.genesis.Genesis --version 1.8.9 --accessToken 0 --assetIndex 1.8 --userProperties {} --gameDir <profile dir> --texturesDir ... --workingDirectory . --classpathDir ...\offline\multiver --ichorClassPath ... --ichorExternalFiles ... --ipcPort 28190`. Working directory `%USERPROFILE%\.lunarclient\offline\multiver` |
| Game dir | per profile: `%USERPROFILE%\.lunarclient\profiles\<major>` or `...\profiles\<profile>\<major>` (e.g. `profiles\lunar\1.8`, `profiles\1.21`, `profiles\vanilla\1.21`); vanilla files are still downloaded into `%APPDATA%\.minecraft` |
| Logs | `<profile dir>\logs\latest.log`; launcher-side game logs `%USERPROFILE%\.lunarclient\logs\game\*.log` (newest 3 read); old layout `offline\multiver\logs\latest.log` |
| Crash reports | `<profile dir>\crash-reports\*.txt` |
| Profiles / config | `%USERPROFILE%\.lunarclient\settings\launcher.json` (read for `-javaagent` in custom JVM arguments); profiles DB `db\profiles.db` (not read); accounts `settings\game\accounts.json` (contains tokens, never read) |
| Mods (jar scan) | `profiles\<...>\mods\fabric-<ver>\*.jar` (root `%USERPROFILE%\.lunarclient\profiles`, depth 6) |
| Java agent | none in the official launch. Third-party launchers add agents (Weave loader, cracked-account agents, lunar-client-qt agents); they are reported like any other agent |
| Nickname | not on the command line; logs: `[LC] Setting user: <nick>` after a vanilla placeholder `Setting user: Player<n>` |

References: [pcl-lite LUNAR.md (re-implemented Lunar launch, 2026)](https://github.com/askbbtsk/pcl-lite/blob/HEAD/docs/LUNAR.md),
[lunar-analysis launcher-internals.md](https://github.com/SynthetixCrypto/lunar-analysis/blob/HEAD/launcher-internals.md),
[lcgo launch.go](https://github.com/KotonBads/lcgo/blob/HEAD/utils/launch.go),
[Prism overlay parsing tests (Lunar log lines)](https://github.com/Amund211/prism/blob/main/prism/tests/prism/overlay/test_parsing.py),
[droppher README (`.lunarclient/logs/game`)](https://github.com/TechHog8984/droppher),
profile folders seen in many mod READMEs, e.g. [elemental-wands AGENTS.md](https://github.com/C0L0RSS/elemental-wands/blob/HEAD/AGENTS.md),
[Lunar: how to add your own mods](https://lunarclient.com/news/how-to-add-your-own-mods-to-lunar-client).

### Badlion Client

Lunar acquired Badlion in March 2025; the standalone Badlion launcher is gone and Badlion is started
from the Lunar launcher (Badlion tab, enabled by default on Windows).

| | |
|---|---|
| Install dir | Electron app `C:\Program Files\Badlion Client\`; data `%APPDATA%\Badlion Client\` (`Data\`, `logs\`) |
| JRE / image | `%APPDATA%\Badlion Client\Data\jre1.8.0_51_cacert462b08\bin\javaw.exe` (1.8.9), `Data\zulu-17...` for newer versions; Lunar setting `settings.badlion.javaPath` can override it |
| Main class | unconfirmed (game jar `%APPDATA%\Badlion Client\Data\<version>.jar`) |
| Command line | `-agentpath:C:\Program Files\Badlion Client\native-modules\badlion_js.dll` (native JVMTI agent that rewrites classes), rest unconfirmed |
| Game dir | `%APPDATA%\.minecraft` (with `badlion_settings.json`, `BLClient-*`) |
| Logs | `%APPDATA%\.minecraft\logs\blclient\minecraft\latest.log` (chat logs in `logs\blclient\chat\`, not read); launcher logs `%APPDATA%\Badlion Client\logs\launcher\` (not read) |
| Crash reports | `.minecraft\crash-reports\` |
| Versions | `.minecraft\versions\BadlionClient-<ver>\` (with `inheritsFrom`) |
| Java agent | `-agentpath:...\native-modules\badlion_js.dll` only (exact folder + name) |
| Nickname | logs (`Setting user:`); `--username` unconfirmed |

References: [Lunar acquires Badlion](https://lunarclient.com/news/lunar-client-acquires-badlion-client),
[How to launch Badlion on Lunar](https://www.lunarclient.com/news/how-to-launch-badlion-client-on-lunar-client-step-by-step-guide),
[Badlion forum thread with JVM args (`badlion_js.dll` agentpath, Sept 2023)](https://www.badlion.net/forum/thread/351350),
[mod-agent how-it-works (Badlion native `-agentpath` agent)](https://github.com/curxxed-mc/mod-agent/blob/HEAD/docs/how-it-works.md),
[mod-agent BadlionLauncherSetup.java (`Badlion Client\Data\jre*`, `settings.badlion.javaPath`)](https://github.com/curxxed-mc/mod-agent/blob/HEAD/src/main/java/dev/curxxed/agent/badlion/BadlionLauncherSetup.java),
[PCL log listing Badlion JREs](https://github.com/bedkillerspacex-boop/Southside-island-nextgen),
[TRS-Launcher client importer notes](https://github.com/theredstonee/TRS-Launcher/blob/HEAD/src-tauri/crates/core/src/import/clients.rs),
[GDLauncher Carbon vanilla importer (BadlionClient-1.16.5 fixture)](https://github.com/gorilla-devs/GDLauncher-Carbon/blob/HEAD/crates/carbon_app/src/managers/instance/importer/vanilla.rs),
overlay configs with the log path, e.g. [cubelify docs](https://github.com/cubelify/cubelify-docs/blob/HEAD/docs/overlay/getting-started/initial-setup.md), [AllTheLogs CommonLogLocations](https://github.com/JustAlittleWolf/AllTheLogs/blob/HEAD/src/main/java/me/wolfii/allthelogs/client/files/CommonLogLocations.java).

### LabyMod 4

| | |
|---|---|
| Install dir | LabyMod Launcher (`LabyModLauncherSetup-<v>.exe`, per-user install per its winget manifest; exact folder unconfirmed); launcher config `%APPDATA%\LabyMod\launcher-config.json` |
| JRE / image | unconfirmed (Java 21 for current versions) |
| Main class | `net.minecraft.launchwrapper.Launch` with `--tweakClass net.labymod.core.loader.vanilla.launchwrapper.LabyModLaunchWrapperTweaker --dummyMainClass net.minecraft.client.main.Main` (1.8.9 / 1.12.2); other versions from LabyMod's manifest |
| Game dir | `%APPDATA%\.minecraft` (LabyMod data in `.minecraft\labymod-neo\`); launcher instances unconfirmed |
| Logs | `.minecraft\logs\latest.log` |
| Mods (jar scan) | Fabric mods in `.minecraft\labymod-neo\fabric\<ver>\mods\` (new root, the `.minecraft` root does not reach depth 4); addons `labymod-neo\addons\*.jar` (covered by the `.minecraft` root, addon format not parsed) |
| Java agent | none |
| Nickname | `--username`, logs; accounts `.minecraft\labymod-neo\accounts.json` (tokens, not read) |

References: [MCTL labymod.go (LabyMod 4 launch arguments)](https://github.com/MoonCC233/MCTL/blob/HEAD/internal/minecraft/labymod.go),
[StreamChat build.gradle (tweaker main class)](https://github.com/unordentlich/StreamChat),
[k0t1k labymod.rs (`labymod-neo/fabric/<ver>/mods`)](https://github.com/hhhhhffd/_k0t1k/blob/HEAD/packages/core/src/client/labymod.rs),
[PCL-CE (labymod-neo paths)](https://github.com/PCL-Community/PCL-CE),
[laby-launcher-zh-cn README (`%APPDATA%\LabyMod\launcher-config.json`)](https://github.com/xcqm12/laby-launcher-zh-cn),
[Flathub: Laby Launcher](https://flathub.org/en/apps/net.labymod.LabyMod).

### Feather Client

| | |
|---|---|
| Install dir | Feather Launcher (`%APPDATA%\Feather Launcher\` seen in one tool's list, unconfirmed), data `%APPDATA%\.feather\` (`user-mods\`, `mods\feather-mods.json`, `accounts.json`, `player-server\`) |
| JRE / image | unconfirmed |
| Main class | `net.digitalingot.rustextension.ProxiedStart` |
| Command line | `-XX:ErrorFile=feather/java_error.log` (relative to the game dir), rest unconfirmed |
| Game dir | `%APPDATA%\.minecraft` (Feather writes into `.minecraft\feather\`); `%APPDATA%\.feather\profiles\*` listed as instances by one tool (unconfirmed) |
| Logs | `%APPDATA%\.minecraft\feather\logs\latest.log`; `.feather\profiles\*\logs\latest.log` (read if present, unconfirmed) |
| Mods (jar scan) | `%APPDATA%\.feather\user-mods\<ver>-fabric\*.jar` (existing root) |
| Java agent | none seen in any source; agents in `.feather\` are reported |
| Nickname | logs; `--username` unconfirmed |

References: [crashdetector DetectorFeather.java](https://github.com/FeatureCreepEAP/crashdetector/blob/HEAD/src/main/java/com/asbestosstar/crashdetector/detectorlanzer/DetectorFeather.java),
[SkyHanni launcher constants](https://github.com/SkyHanniStudios/SkyHanni-REPO/blob/main/constants/Launchers.json),
[Prism overlay tests (`feather/logs/latest.log`)](https://github.com/Amund211/prism/blob/main/prism/tests/prism/overlay/test_parsing.py),
[kyra overlay config](https://github.com/kyizl/kyra),
[Sentinal AddSentinalUtils.cs (`.feather\user-mods`)](https://github.com/PolrFlare/Sentinal),
[AllTheLogs (`.feather/profiles`)](https://github.com/JustAlittleWolf/AllTheLogs/blob/HEAD/src/main/java/me/wolfii/allthelogs/client/files/CommonLogLocations.java).

### Modrinth App

| | |
|---|---|
| Install dir | Tauri desktop app (install folder unconfirmed, not needed by the checker) |
| Data | `%APPDATA%\ModrinthApp\` (older: `%APPDATA%\com.modrinth.theseus\`) |
| JRE / image | `%APPDATA%\ModrinthApp\meta\java_versions\zulu<ver>-ca-jre<ver>-win_x64\bin\javaw.exe` |
| Main class | `com.modrinth.theseus.MinecraftLaunch <real main class> ...`; `theseus.jar` is on the class path and the JVM gets `-javaagent:<temp>\.tmpXXXXXX\theseus.jar` (extracted to a fresh temp folder per launch, deleted afterwards) |
| Command line | `-Dmodrinth.internal.ipc.host=... -Dmodrinth.internal.ipc.port=... -Dminecraft.launcher.brand=theseus`, version-JSON placeholders (`--username`, `--gameDir`, ...) |
| Game dir | `%APPDATA%\ModrinthApp\profiles\<profile>` (also the working directory) |
| Logs / crashes | `<profile>\logs\latest.log`, `<profile>\crash-reports\` |
| Profiles | SQLite `app.db` (not read); per-profile `profile.json` only in old versions |
| Java agent | `theseus.jar` only with the Modrinth main class in the same command line |
| Nickname | `--username`, logs |

References: [modrinth/code launcher/mod.rs](https://github.com/modrinth/code/blob/main/packages/app-lib/src/launcher/mod.rs),
[launcher/args.rs](https://github.com/modrinth/code/blob/main/packages/app-lib/src/launcher/args.rs),
[util/io.rs (`get_resource_file!` temp dir)](https://github.com/modrinth/code/blob/main/packages/app-lib/src/util/io.rs),
[crash reports with `MinecraftLaunch` frames](https://github.com/Liamgrayskull/Inquisitive),
[PCL Java.cs (`ModrinthApp\meta\java_versions`)](https://github.com/Meloong-Git/PCL),
[jvm-inspector (Modrinth theseus.jar as known agent)](https://github.com/gmh5225/awesome-game-security/blob/HEAD/archive/ItzMeow80/jvm-inspector.txt).

### Prism Launcher / PolyMC / MultiMC

| | |
|---|---|
| Install dir | Prism: `%LOCALAPPDATA%\Programs\PrismLauncher\`, data `%APPDATA%\PrismLauncher\` (portable: next to the exe); PolyMC `%APPDATA%\PolyMC\`; MultiMC portable folder |
| JRE / image | any; Prism-managed Java in `%APPDATA%\PrismLauncher\java\<runtime>\bin\javaw.exe` |
| Main class | `org.prismlauncher.EntryPoint` / `org.polymc.EntryPoint` / `org.multimc.EntryPoint`; `-cp` holds `NewLaunch.jar` plus all libraries; game parameters (user name, game dir, real main class) are written to stdin, not to the command line |
| Game dir | the working directory: `instances\<name>\.minecraft` (older instances `minecraft`) |
| Logs / crashes | `<instance>\.minecraft\logs\latest.log`, `crash-reports\` |
| Configs | `instances\<name>\instance.cfg` (`JvmArgs=`, read), `mmc-pack.json` (components, not read) |
| Java agent | none; `+agents` from MultiMC-format component patches and authlib-injector accounts add agents (authlib-injector accepted by name) |
| Nickname | logs only |

References: [Prism LauncherPartLaunch.cpp](https://github.com/PrismLauncher/PrismLauncher/blob/develop/launcher/minecraft/launch/LauncherPartLaunch.cpp),
[AltDetectorX launcher roots (`Programs\PrismLauncher`, `.ftba`, `Feather Launcher`, ...)](https://github.com/Extez61/AltDetectorX),
[Vencord GameDetection matcher](https://github.com/Vencord/GameDetection/blob/main/src/matcher.cc),
[Spud-Launcher README (instance layouts)](https://github.com/LisiastyCWKS/Spud-Launcher),
[ElyPrismLauncher metadata (authlib-injector)](https://github.com/ElyPrismLauncher/Launcher).

### CurseForge app

| | |
|---|---|
| Install dir | CurseForge app (Overwolf or standalone) |
| JRE / image | `%USERPROFILE%\curseforge\minecraft\Install\runtime\java-runtime-<x>\windows-x64\java-runtime-<x>\bin\javaw.exe` |
| Main class | from the version JSON (vanilla / Forge / NeoForge / Fabric) |
| Game dir | `%USERPROFILE%\curseforge\minecraft\Instances\<pack>` (newer installs may use `Documents\curseforge\...`) |
| Logs / crashes | `<instance>\logs\latest.log`, `<instance>\crash-reports\` |
| Configs | `<instance>\minecraftinstance.json` (`javaArgsOverride`, read); vanilla-launcher dir `Install\` with `launcher_profiles.json` and `versions\` (read, also a default game dir and scan root) |
| Java agent | none |
| Nickname | `--username`, logs |

References: [AllTheMods FAQ](https://github.com/AllTheMods/alltheguides/blob/HEAD/docs/help/faq.md),
[Winapp2 entries (`curseforge\minecraft\install` logs)](https://github.com/MoscaDotTo/Winapp2),
[PCL Java.cs (`curseforge\minecraft\Install\runtime`)](https://github.com/DDZmumo/PCL-Living-Fork),
[Spud-Launcher README](https://github.com/LisiastyCWKS/Spud-Launcher).

### ATLauncher

| | |
|---|---|
| Install dir / data | `%APPDATA%\ATLauncher\` (portable folder possible); launcher JVM main class `com.atlauncher.App` |
| JRE / image | `%APPDATA%\ATLauncher\runtimes\minecraft\java-runtime-<x>\...\bin\javaw.exe` (unconfirmed exact layout) |
| Main class | from the version JSON |
| Game dir | `%APPDATA%\ATLauncher\instances\<name>` |
| Logs / config | `<instance>\logs\latest.log`; `<instance>\instance.json` (read) |
| Java agent | none by default; agents from imported MultiMC packs (`+agents`) are reported |
| Nickname | `--username`, logs |

References: [ATLauncher build.gradle (main class)](https://github.com/ATLauncher/ATLauncher/blob/master/build.gradle),
[InstanceInstaller.java (MultiMC `+agents`)](https://github.com/ATLauncher/ATLauncher/blob/master/src/main/java/com/atlauncher/workers/InstanceInstaller.java),
[Spud-Launcher README](https://github.com/LisiastyCWKS/Spud-Launcher).

### GDLauncher (old Electron app and Carbon)

| | |
|---|---|
| Data | old: `%APPDATA%\gdlauncher_next\`; Carbon: `%APPDATA%\gdlauncher_carbon\data\` |
| Game dir | old: `gdlauncher_next\instances\<name>`; Carbon: `gdlauncher_carbon\data\instances\<name>\instance` |
| Logs | `<game dir>\logs\latest.log` (Carbon may also keep launcher-side logs in `instances\<name>\logs`, unconfirmed) |
| Configs | old `instances\<name>\config.json`, Carbon `instances\<name>\instance.json` (read) |
| JRE / main class | unconfirmed JRE folder; main class from the version JSON |
| Java agent | none |

References: [XneonTeam launcher README (Carbon path)](https://github.com/XneonTeam/Xneon-Launcher),
[steves-simple-storage scripts (`instance\mods`)](https://github.com/scuba10steve/steves-simple-storage),
[TweakList (`gdlauncher_next\instances`)](https://github.com/couleur-tweak-tips/TweakList),
[GDLauncher Carbon minecraft.rs (JVM argument parsing)](https://github.com/gorilla-devs/GDLauncher-Carbon).

### FTB App

| | |
|---|---|
| Data | `%LOCALAPPDATA%\.ftba\` (`bin\`, `instances\`); `%APPDATA%\.ftba\` is also listed by one tool, both are read |
| Game dir | `.ftba\instances\<name>` (metadata in `.ftbapp\`), working directory |
| Logs / config | `<instance>\logs\latest.log`, `<instance>\instance.json` (read) |
| Java agent | `-javaagent:log4jfixer.jar`, `-javaagent:serialization.jar`, `-javaagent:cfmalwarescanner.jar` as bare file names relative to the instance folder (support agents from the FTB meta API) |
| JRE | unconfirmed (FTB-managed runtime under `.ftba\bin\`) |

References: [FTB-App Instance.java](https://github.com/FTBTeam/FTB-App/blob/main/subprocess/src/main/java/dev/ftb/app/pack/Instance.java),
[FTB meta API `public/helpers/meta`](https://api.feed-the-beast.com/v1/modpacks/public/helpers/meta).

### Technic Launcher

| | |
|---|---|
| Data | `%APPDATA%\.technic\`; launcher JVM main class `net.technicpack.launcher.LauncherMain` (`TechnicLauncher.jar`) |
| Game dir | `%APPDATA%\.technic\modpacks\<pack>` |
| Logs | `<pack>\logs\latest.log` |
| JRE | unconfirmed (`.technic\runtimes\` assumed in tests) |
| Java agent | none |

References: [LauncherV3 packaging plugin (main class)](https://github.com/TechnicPack/LauncherV3),
[Spud-Launcher README](https://github.com/LisiastyCWKS/Spud-Launcher).

### TLauncher

| | |
|---|---|
| Launcher JVM | `%APPDATA%\.tlauncher\jvms\<jre>\bin\javaw.exe -cp %APPDATA%\.minecraft\TLauncher-<v>.jar;...\tlauncher_libraries\... org.tlauncher.tlauncher.rmo.TLauncher` (recognised as launcher, not game) |
| Game JRE | `.minecraft\runtime\...` or `.tlauncher\jvms\...` |
| Game dir | `%APPDATA%\.minecraft` (shared with the official launcher) |
| Logs | `.minecraft\logs\latest.log`; launcher logs `%APPDATA%\.tlauncher\logs\tlauncher\*.log` (not read) |
| Profiles | `.minecraft\TlauncherProfiles.json` (also holds TLauncher accounts), `%APPDATA%\.tlauncher\tlauncher-2.0.properties` (read) |
| Java agent | none seen |
| Nickname | `--username`, logs |

References: [TLauncher command line in a user script](https://github.com/My-DWM-Environment/scripts),
[watermedia DefensiveCheck (`.tlauncher/jvms`, TLauncher classes)](https://github.com/SrRapero720/watermedia),
[LoadModer launcher folder notes](https://github.com/2Hafast8/LoadModer/blob/HEAD/docs/struktur-folder-launcaher-minecraft.md),
[TRS-Launcher importer notes (`TlauncherProfiles.json` accounts)](https://github.com/theredstonee/TRS-Launcher/blob/HEAD/src-tauri/crates/core/src/import/clients.rs).

### Legacy Launcher (formerly TL Legacy)

| | |
|---|---|
| Launcher JVM | bootstrap `net.legacylauncher.bootstrap.BootstrapStarter` / `Bootstrap` (older `ru.turikhay.tlauncher.bootstrap.Bootstrap`), launcher `net.legacylauncher.LegacyLauncherBridged` |
| Game dir | `%APPDATA%\.tlauncher\legacy\Minecraft\game` (installer default `minecraft.gamedir=<AppDir>\game`), per-profile `game\home\<profile>` |
| Logs | `game\home\<profile>\logs\latest.log`, `game\logs\latest.log` |
| Java agent | none (ely.by support replaces the authlib library instead of using an agent) |
| Nickname | `--username`, logs |

References: [LegacyLauncher/archive (bootstrap manifest, installer script)](https://github.com/LegacyLauncher/archive),
[stalkerzone docs (`game\home\Forge 1.20.1\logs`)](https://github.com/Grilik/stalkerzone),
[deobso ELY.md (authlib replacement, not an agent)](https://github.com/s0uryyy/deobso).

### SKLauncher

| | |
|---|---|
| Launcher JVM | `java -jar %APPDATA%\.minecraft\sklauncher-fx.jar` (or `SKlauncher-<v>.jar`), data `.minecraft\sklauncher\`, may download Java to `%APPDATA%\java\` |
| Game dir | `%APPDATA%\.minecraft` (custom directory possible; 3.2+ "instances" layout `sklauncher-data-v4\instances\<name>` seen in a custom folder, default location unconfirmed) |
| Logs | `.minecraft\logs\latest.log`; launcher log `.minecraft\sklauncher\sklauncher_logs.txt` (not read) |
| Java agent | none |

References: [sklauncher_logs.txt sample](https://github.com/Aproxyphasia/minecraft_1.12.2_hugemodded),
[Migueleada README (SKLauncher files)](https://github.com/SoyRA/Migueleada),
[Photon-2 port notes (`sklauncher-data-v4\instances`)](https://github.com/Santi-PdR/Photon-2).

### HMCL / PCL2 (popular in the Chinese scene, same mechanics)

`.minecraft` next to the launcher or in `%APPDATA%`, "version isolation" puts the game dir in
`.minecraft\versions\<id>\` (its `logs\latest.log` is read for `%APPDATA%\.minecraft`). Third-party
accounts use `-javaagent:...\authlib-injector.jar=<yggdrasil url>` (accepted by name).

References: [HMCL DefaultLauncher.java (java agents)](https://github.com/HMCL-dev/HMCL/blob/main/HMCLCore/src/main/java/org/jackhuang/hmcl/launch/DefaultLauncher.java),
[HMCL build (main class `org.jackhuang.hmcl.Main`)](https://github.com/HMCL-dev/HMCL).

### GravitLauncher server launchers (Russian projects)

Many Russian servers ship their own launcher built on GravitLauncher. The game JVM runs
`pro.gravit.launcher.client.ClientLauncherEntryPoint` and receives its parameters over an encrypted
local socket, so there is no `--gameDir` / `--username` on the command line; the working directory
(the client folder under the project's `updates\`) is used as game dir. Current versions add no Java
agent. Folder names differ per project, so only running instances are scanned.

References: [GravitLauncher ClientLauncherProcess.java](https://github.com/GravitLauncher/Launcher/blob/master/components/launcher-runtime/src/main/java/pro/gravit/launcher/runtime/client/ClientLauncherProcess.java).

## Not supported yet / future work

* **Internal mod systems** of Lunar (built-in mods), Badlion, LabyMod (addons are scanned as plain jars,
  not parsed), Feather (`feather-mods.json`) and Essential: not parsed.
* **Weave loader** (Lunar mod loader via `-javaagent`): reported as an unknown Java agent; Weave mods
  in `%USERPROFILE%\.weave\mods` are not a scan root yet.
* **Lunar** `db\profiles.db` (profile list and custom game directories) and Modrinth `app.db`: SQLite,
  not read; custom Lunar game directories are only covered while the game runs.
* **LabyMod Launcher instances**, **Feather profiles**, **SKLauncher instances**: default folders
  unconfirmed; covered while the game runs (game dir from the process).
* **Badlion / Feather / LabyMod exact command lines** (JRE folder, main class, whether `--username` is
  passed): unconfirmed; tests use plausible command lines built from the confirmed parts.
* **Celestial (LunarCN third-party Lunar launcher, `%APPDATA%\celestial`)** shares its name with the
  Russian "Celestial" cheat; the existing name rules flag `celestial` in process names, version ids and
  `--gameDir`. Not changed here; moderators should check the context.
* **Salwyrr, Pojav, CheatBreaker-style legacy clients**: not covered (inactive or not Windows Java).
* **Native DLL allow hints** for the DLL scan (`MC_JNI_ALLOW_PATH_HINTS`: `.lunarclient`, `badlion`,
  `feather`, `labymod`, `\essential\`) are still folder-based; tightening them needs the actual file
  names of each client's native libraries.
* Account files of launchers (`accounts.json`, `launcher_accounts*.json`, Lunar `accounts.json`) are
  never read: they hold access tokens. Note that `TlauncherProfiles.json` (read since before this
  change) also contains TLauncher account data.


## Per-launch files of Lunar

Lunar's launcher rewrites its own game files in `.lunarclient\offline\<branch>\` at every launch: `lunar*.jar`,
`genesis-*.jar`, `common-*.jar`, `modern-*.jar`, the native zips (`*natives*.zip`, `ul-*.zip`) and the extracted
`natives\*.dll`. They are deleted and written again within seconds, so their deletion in the journal is not evidence.
Other files in that folder, and the same names anywhere else, are judged as usual. Its Fabric shim unpacks into a new
`%TEMP%\lunar-fabric-shim-<random>\` for each launch and removes it. When the journal lost the folder of such a jar,
the path Java's prefetch recorded identifies it.
