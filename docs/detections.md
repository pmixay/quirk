# Detection catalogue

Every finding has a **name** (shown on top) and a **justification** (path, hash, matched value… shown
underneath). Levels:

| Level | Meaning | Score |
|---|---|---|
| `info` | Facts and logs (something disabled, context that can only support a verdict). | 2, at most 8 per family |
| `warning` | Bigger violation / malfunction; shown as info with a "!" badge ("suspicious"). | 12 per finding, a family is capped at 36 |
| `detect` | Severe, highly suspicious or confirmed signal — checks with practically no false positives. | 100 each |

Verdict: score ≥ 100 → **Cheater** (one detect is enough, no cross-family confirmation needed);
score ≥ 12 → **Suspicious**; otherwise **Clean**. Weak signals together are capped at 99, so volume
alone never makes a player a cheater. The panel shows findings in a Detects / Warnings / Info switcher
(each with its source check) and the raw per-check data under Details.

**Incomplete scans.** A scan whose critical check did not fully run ends as **Error**, not Finished, and its verdict
is never **Clean** (`server/quirk_server/health.py`). Each such check, and the scan (the most serious one), has a
justification:

| Justification | When |
|---|---|
| Failed | A collector failed or crashed on the agent; the server could not prepare the task or analyse its result (or could not use a mod scan result); a memory scan or JVM probe read no game process |
| Partially completed | The memory scanner or the JVM probe read some of the game processes, not all |
| Unsupported | The collector or the JVM probe says it does not support this PC (e.g. a 32-bit Java) |
| Skipped intentionally | No Minecraft was running, so the memory scan and the JVM probe were skipped |

Windows-setup cases (USN journal off, an event log channel disabled, no prefetch folder, no DNS cache) are reported
inside the check's result and stay findings of that check; steps with nothing to inspect (no DLLs, no traced files)
and uploads of unknown mods are not counted. The status is settled again after every analysis, so a re-analysis can
fix it.

"T0" below is when the PIN was created, i.e. when the player was called for the check. **"In the window"** means
from 30 minutes before T0 onwards (`QUIRK_RECENT_WINDOW_MINUTES`): players often clean up right before they are
called, so traces from that window count as harshly as traces during the check. Older history of the journals is
context only.

**Inactive threats.** A named cheat (Nursultan, a loader, a cleaner...) whose trace is more than 7 days older than T0,
or whose trace keeps no time (MuiCache, Compatibility Assistant, a Recycle Bin item without a date), is still listed
with the detects but marked **inactive threat** (moon icon) and scored like a warning: on its own it makes the player
suspicious, not a cheater. Any recent trace of the same cheat elsewhere is an active detect as usual. Generic evidence
(a program disguised as a data file, a system binary name outside Windows) goes inactive only when its run is known to
be older than 7 days; with no time it stays active. Applies to execution traces (Prefetch, BAM, UserAssist, MuiCache,
Compatibility Assistant, PCA), journal records, Recycle Bin items, file-dialog / Run / WinRAR history (by the key's
last write), Defender detection events and deleted traced files. Tampering (renamed or deleted prefetch files, cleared
logs) is never inactive, and neither is anything present right now (running processes, files on disk, memory, the JVM
probe, mods).

Sources: the old checker, the reviewed manuals ([Oreon SS](proposals/oreon-ss.md), [Guide 6.0](proposals/guide-6.0.md)).

## Client identification

Checks stay generic: "Classes defined from memory by a hidden class loader", "File wiped and deleted after Java ran
it" and the like never name a client. When a check also sees **exact evidence of one specific client**, it records it
privately, and this section turns all of a scan's evidence into one finding per client, shown first on the check page:

| Check | Level |
|---|---|
| "<Client> client": exact evidence of that client anywhere in the scan (its code or signatures in the game or in a jar, its own files or folders); older than 7 days: inactive threat | detect |
| The same with only plain-text mentions (a client name in memory outside code, its servers in the DNS cache) | warning |

Admins see every piece of evidence as the finding's detail. Moderators see only that the client was identified, with
no detail: the evidence, the signature tables and the detail of signature findings are never sent to them, so what the
scanner looks for does not leak. Sources of evidence today:
- memory signatures (heap, and constant pools inside the game);
- cheat packages loaded in the game;
- Doomsday's loader classes, and its obfuscator's fingerprint (a hidden class loader whose 200+ unprintable class
  names share one build marker before their last 1 or 2 characters);
- client folders (Doomsday's `doomsday` download cache);
- cheat jars in the mods scan, and package, signature and website findings of uploaded jars;
- strings a jar builds one character at a time to keep them out of the constant pool;
- cheat servers in the DNS cache.

## Agent integrity (server-side tamper checks)

Agents not running as administrator are refused at the handshake.

| Check | Level |
|---|---|
| Agent executable hash differs from the copy served for this PIN | detect |
| Binary range challenge failed / skipped | detect |
| Debugger attached to the agent | detect |
| Download token of another PIN | detect |
| Replayed / out-of-order message, unauthenticated message, result for a task not issued / of the wrong type | detect |
| Hostname or agent PID changes during the scan; agent missing from its own process list | detect |
| Clock skew > 5 min, IP change, implausible task durations or memory throughput, too few processes, memory scan skipped requested PIDs, scan aborted on the PC, second activation attempt | warning |

## Virtual machine / sandbox (first stage)

Runs before anything else; the agent only collects raw evidence, the rules are on the server
([vm-detection.md](vm-detection.md)). A Hyper-V host (VBS, HVCI, WSL2, Docker, the Sandbox feature) is recognised by its
root-partition CPUID privileges and is never flagged.

| Check | Level |
|---|---|
| Scanner runs inside a virtual machine or Windows Sandbox: strong evidence from 2 or more families (VM firmware strings, VM PCI ids or emulated legacy chipset, virtual disks / buses, running guest drivers, guest tools, VM MAC on a hardware adapter, guest CPUID signature / Hyper-V child partition / nested flag / QEMU CPU model, Sandbox user), or one strong family plus medium evidence from 2 others | detect |
| One strong VM family only (e.g. only VMware PCI ids, only a VM MAC); medium indicators from 2 families (hidden-hypervisor CPUID timing, WAET table, ACPI OEM ids patched at runtime, emulated legacy NIC / audio, OVMF / SeaBIOS firmware) | warning |
| One medium indicator (timing alone is not reported); virtualization software installed (VirtualBox, VMware, Hyper-V, WSL, Docker); a VM running during the check; Remote Desktop session; VM-like hardware profile next to another indicator | info |

## System

| Check | Level |
|---|---|
| PC restarted in the window | warning |
| Cheat client server (a subdomain of a known cheat site, e.g. `api.` or `auth.`) in the DNS cache (also client evidence, at warning level) | warning |
| Cheat client website itself (bare domain or `www.`, a browser visit resolves it too) in the DNS cache (no client evidence) | info |
| Restarted shortly before the scan, unusual agent parent, SeDebugPrivilege unavailable; the DNS cache as a table | info |

## Processes

| Check | Level |
|---|---|
| Cheat client name in the Minecraft `--version` / `--gameDir` (the Windows account folder is ignored; in player-named instance folders only distinctive names count) | detect |
| Running program disguised as a data file (`.png`, `.mp3`, `.txt`, …); a `.dll` / `.sys` / `.mui`-named image outside Windows system folders and Program Files ([dll-accounting.md](dll-accounting.md)) | detect |
| Windows system binary name running outside `C:\Windows` | detect |
| Invisible / bidirectional characters in a process file name (zero-width and bidi controls, word joiners, BOM, soft hyphen, Hangul fillers, Mongolian vowel separator; not a Hangul filler or the Mongolian separator next to letters of its script, nor a zero-width joiner inside a non-Latin word or emoji) | detect |
| Process name matches a distinctive cheat/loader/cleaner name | detect |
| Command line targets the running javaw PID (non-screenshare tool) | detect |
| `-javaagent` / `-agentpath` not from a known launcher; launcher agents are accepted only by exact name plus location or launch context (authlib-injector, Modrinth `theseus.jar` with its main class, FTB App agents, Badlion `native-modules\badlion_js.dll`), see [launchers.md](launchers.md); cheat-named agent → detect | warning |
| Debugger / memory editor running | warning |
| Program with an unusual extension (`.ocx`, `.drv`, `.ax`, `.efi` follow the same location rule as `.dll`); standalone `java -jar` (launcher jars such as TLauncher, SKLauncher, ATLauncher, Technic exempt; cheat-named → detect) | warning / info |
| Library-named image running from Program Files or a Windows system folder | info |

## Game internals (JVM probe)

The agent loads a probe into each 64-bit Minecraft java process and asks the JVM what is loaded
([jvm-probe.md](jvm-probe.md)). The memory scan below still searches the game's heap: obfuscated clients decrypt their
strings at runtime, so only the heap and native memory hold them, while the probe sees constant pools.

| Check | Level |
|---|---|
| Cheat client code loaded (a known cheat package, wherever it came from, including Freecam and Baritone): client evidence | client identification |
| Memory signature in the constant pool of a loaded class (class references and the cheat's own classes: detect; string literals: the signature's level): client evidence | client identification |
| Several classes named like cheat modules (KillAura, TriggerBot, AutoClicker...) in one package | detect |
| Class transformer of a Java agent with no jar behind it or a cheat-named jar | detect |
| JNI / JVMTI / JavaVM function table entries pointing out of the JVM library, or entry points patched with a jump out of it (a client hiding its classes from inspection; HotSpot's own fast `Get<Type>Field` stubs in its code cache are not hooks) | detect |
| Game class (`net.minecraft`, `com.mojang`, vanilla's obfuscated default package) whose constant pool names a class defined from memory: the game was patched to call injected code (a trusted client's own classes from its install folder excepted) | detect |
| Game code redefined while running (a frame of an obsolete method of a game class; other classes, or a launcher agent on the command line: warning) | detect |
| Hidden classes that are not lambdas or method handles, in a package with no jar behind it (named like cheat modules or in a cheat package: detect; defined by a mod's or client's own code, e.g. Lunar's expression classes or Ixeris: listed only) | warning |
| Classes loaded from a jar that was deleted afterwards (in Temp, Downloads, Desktop, or cheat-named: detect; elsewhere, e.g. a mod deleted while the game ran: warning; launchers' per-launch files excepted) | warning |
| Classes defined from memory by a class loader that is itself a hidden class (Doomsday) | detect |
| Classes defined from memory with names no compiler produces (control, private-use or unassigned characters, spaces, mixed scripts in one name), 5 or more | detect |
| Doomsday's loader classes (single-letter classes directly in package `net.java`; its subpackages are real libraries), Doomsday's obfuscator fingerprint: client evidence | client identification |
| Classes defined from memory (no jar) by a non-standard class loader (a trusted client's own loader from its install folder generating `Name$Anonymous$<32 hex>` classes, as Lunar does, excepted; anything else in that loader is still reported) | warning |
| A reserved JNI / JVMTI slot holds a pointer (nothing calls it, so not a hook) | info |
| Java agent attached while the game was running (no `-javaagent` on its command line) | warning |
| Non-JDK classes in the bootstrap loader; `jdk.boot.class.path.append` set | warning |
| Game classes loaded from a jar in Downloads, Desktop, Documents or a temp folder (cheat-named: detect) | warning |
| The probe did not finish in time | warning |
| Could not inspect (32-bit Java, no JVM, probe missing); Java agent on the launch command | info |

## Memory (java / javaw)

Signatures are sent per scan; hits come with a printable context. A hit inside a Java package/class path
(`net/wurstclient/…`) is raised to its "code" level. Clients with their own anti-cheat (Lunar, Badlion, Feather,
LabyMod) keep blocklists of exactly these strings in their heap (`meteorclient`, `wurstclient`, `doomsdayclient.com`...
side by side), so in their processes heap hits are context only, and when the probe inspected the game the heap is not
searched at all; their classes are judged from inside the game instead. Large committed regions are read in chunks
(a multi-GB heap used to be skipped region by region).

| Check | Level |
|---|---|
| Cheat package/class/domain identifiers and published obfuscated strings (LiquidBounce, Meteor, Wurst, Vape, Doomsday, Troxill, inject hitboxes, …): client evidence, signature tables admins only | client identification (detect) |
| Short signatures of one family (Doomsday's 5 to 8 character heap strings, Troxill's `3YT,<2`, the server addresses of Troxill and Blessed): context alone (addresses: warning, as they can be a server the player joined), client evidence (detect) once two different members hit in the same process; never matched in jars | client identification (detect) |
| Client names in plain text (chat/MOTD possible): client evidence | client identification (warning; detect in code context) |
| Generic feature words (killaura, clickgui, …) | table only (context) |
| Manually mapped PE image in private executable memory | detect |
| Image mapped but hidden from the module list (user folder → detect) | warning |
| Injected code referencing JNI/JVM attach or remote-process APIs | detect / warning |
| Known cheat DLL loaded / unloaded; DLL named like `C_1251.NLS`; no-version-info DLL from a user folder with a known cheat size | detect |
| No-version-info DLL from a user folder | warning |
| Cheat client name in the game window title | detect |
| Thread started in private or mapped memory outside every module (shellcode or a manually mapped DLL) | detect |
| Thread started in an image hidden from the module list (user folder: detect) | warning |
| JVMTI agent library (exports `Agent_OnAttach` / `Agent_OnLoad` / `Agent_OnUnload`) outside the JDK, from a user folder, temp, a network share, another drive or an unknown folder | detect |
| JVMTI agent library in Program Files, Windows, ProgramData, AppData, a launcher folder or the Java runtime folder (launcher agents accepted by exact name, e.g. Badlion `native-modules\badlion_js.dll`); Java debugger agent `jdwp.dll` loaded | warning |
| Thread still running at `LoadLibrary*` / `LdrLoadDll` (a DLL injection in progress); thread whose start memory was freed | warning |
| JDK agent libraries (`instrument.dll`, `hprof.dll`) in the Java runtime folder | table only (context) |
| Minecraft not running during the check; memory unreadable | warning |

## Mods

Implemented in `server/quirk_server/modcheck/`. Identical files are grouped by hash; per jar:

1. moderator override by hash (`clean` / `cheat`) wins;
2. Fluddy hash DB (MD5): `hack` → **detect**; `normal` → the jar is finished as **clean**
   (policy facts such as "this is Tweakeroo" stay visible as info only). Exception: Freecam and
   Baritone count as cheats even as genuine releases;
3. Modrinth (SHA-512, cached; "not found" expires after 7 days): a published file downgrades
   name-based hits one level and skips file-name heuristics; network errors make a jar "unverified",
   never suspicious;
4. content rules (cached per hash + ruleset version + reported contents), popular-mod spoof check,
   then per-path checks (never cached).

| Check | Level |
|---|---|
| Hash DB `hack`; moderator "cheat" override | detect |
| Cheat package path inside the jar (LiquidBounce, Meteor, Wurst, BleachHack, …, also shaded) | detect |
| Freecam or Baritone: code (`net/xolt/freecam/`, `baritone/`) or the jar's own name / mod id, even when the hash DB or Modrinth knows the file | detect (file name only: warning) |
| Distinctive cheat brand in an entry folder (`ru/nursultan/…`) or in the jar's own mod id / name / main class | detect |
| Weaker cheat-name hits (file name only, medium-severity clients); ≥ 3 cheat-module class names (KillAura…) outside server plugins | warning |
| Ordinary-word client names (e.g. a client called like a common English word) without a corroborating word (`client`, `hack`, `recode`…) or a cheat package | info (review hint) |
| Name hit next to an anti-cheat word (`anti`, `detect`, `snitch`…) or on an allowlisted mod id | info (review hint) |
| Claims a popular mod (Sodium, Iris, Fabric API…) but the exact file is unknown and its code is missing | warning |
| File named exactly like a popular mod whose metadata is unrelated (impersonation); jar that is not a valid zip; invisible characters in the jar's file name (same characters and exceptions as process names; names inside the jar are not judged) | warning |
| Banned-utility mods (X-Ray, Tweakeroo, inventory tweaks, seed crackers…) with an unknown file | warning |
| Banned-utility mods whose exact file is in the hash DB as normal or published on Modrinth | info |
| Jar cap reached (filler jars could hide a cheat) | warning |
| Fork of a popular mod with its code present; file name unrelated to metadata (name mismatch); Xaero's Minimap ≥ 25.3.0 (by mod id `xaerominimap`) | info |
| Jars that could not be checked at all (Modrinth off or unreachable) | info (one finding per scan) |
| Unknown to hash DB and Modrinth | table only (with how many scans saw the file) |
| `.jar.jar`; nested jar outside the jar-in-jar folders | table note |
| Same name and package rules on jars nested inside jars at any depth; nested jars of a verified jar are checked like a Modrinth-verified file | same levels as top-level jars |
| Zip bomb in a jar in a game folder: overlapping entries, archive that contains itself (zip quine), 8 or more identical nested archives (42.zip style) | detect (warning outside game folders) |
| Extreme compression ratio (64 MiB or more at 100:1 or more), bomb-sized declared sizes, unlisted local headers, contradicting local/central headers, nesting deeper than 16, more than 200,000 entries | warning in a game folder (info elsewhere) |
| Jar-in-jar check stopped at a budget | info (one finding per scan) |
| CRC/size mismatches, impossible declared sizes, duplicate entry names, embedded jar that is not a zip, nested archive not inspected | table note |

Name rules run on every scan (they use the file name, so they are not cached). `${name}` and
"Example Mod" placeholders count as no identity; file names are URL-decoded and `(1)` / `- Copy`
suffixes are ignored. The corpus test (`server/tests/test_modcheck_corpus.py`) checks 2,849 legit mods
(none above info), 272 cheats (all caught) and 8 ambiguous mods (at most info).

Fabric/Forge jar-in-jar (`META-INF/jars`, `META-INF/jarjar`) is normal and never flagged by itself; nested jars are analysed at
any depth, see [nested-jars.md](nested-jars.md); versioned file
names (`sodium-fabric-0.5.8+mc1.20.1.jar` vs "Sodium") are not "renamed". The false-positive review of
the name list and heuristics is in [modcheck-fp-analysis.md](modcheck-fp-analysis.md).

## Uploaded mods (deep analysis)

Jars the hash DB, the mod cache and Modrinth cannot resolve are uploaded at the end of the scan and analysed on the
server ([mod-upload.md](mod-upload.md)); moderators can also upload jars in the panel's Mod scanner.

| Check | Level |
|---|---|
| Cheat package path or brand anywhere in an uploaded jar (all entries, nested jars); memory signature in a class name or class reference; cheat-client website/auth host in the code; native code with cheat strings or that attaches to the JVM and names Minecraft classes | detect |
| "Cheat client loader classes": classes or data directly in a package folder only a cheat loader uses (`net/java/`, also in the mods-folder scan; client evidence for Doomsday); "Cheat client signature in the code", also in strings the code builds one character at a time (its detail is for admins); an encrypted class payload (extensionless entries of 64 KiB or more that look random, decrypted by the jar's own `defineClass` code) behind entry points of 4 or more loaders at once (Fabric, Forge, old Forge, ModLoader, LabyMod addon, Java agent, `java -jar`) | detect |
| Encrypted class payload with fewer entry points | warning |
| Native code naming Minecraft classes; loads code from the internet; 4+ cheat-module names as strings; Discord webhook; Java agent targeting the game; heavy obfuscation or a cheat-favoured obfuscator; encrypted class entries; overlapping entries, zip bomb, zip quine; mod file changed during the check; uploaded bytes do not match the mod scan; unrequested upload | warning |
| Commercial obfuscator; short class names; knockback-packet mixin; Windows natives; agent entry point; defineClass in own code; Minecraft code/reflection without metadata; unusual zip structure; analysis stopped early; mod file removed during the check | info |
| Memory signature in a string literal | the signature's level (code level when the literal is a class path) |

## Prefetch

| Check | Level |
|---|---|
| `.pf` whose header executable differs from its file name (Windows never renames them) | detect |
| Program disguised as a data file was run (a `.dll`-named image counts only outside Windows system folders and Program Files: its full path comes from the `.pf` references; with no resolvable path it stays detect) | detect |
| Cheat/loader/cleaner executable run (more than 7 days before T0: inactive threat) | detect |
| Java loaded a cheat-named jar/DLL | detect |
| Two or more random-named jars (letters and digits, such as `A08OMF.jar`) run with Java from Downloads, Desktop, Documents or Temp: Doomsday's loader download pattern (one: warning; older than 7 days: inactive threat) | detect |
| Prefetch folder recreated in the window | detect |
| Java loaded a DLL from a user folder; prefetch disabled / looks cleared / all files newer than boot; unusual extension (not for 29-character names, which Windows cuts: Defender's `AM_DELTA_PATCH_...EXE` shows as `.EX`) | warning |
| Library-named image in Program Files or a Windows system folder (a known vendor image, e.g. DiskInternals' `DiskInternals.Preview.dll`, in its own folder is quiet) | info |

## USN journal

| Check | Level |
|---|---|
| Prefetch file renamed; cheat-named file renamed to hide it; cheat-named file created/deleted (more than 7 days before T0: inactive threat) | detect |
| A jar, exe or dll Java ran was wiped: deleted, written again and deleted within 5 seconds, as Doomsday's self-destruct does (without a Java run: warning; older than 7 days: inactive) | detect |
| Executables/archives/mods deleted in the window (user folders, game folders, Recycle Bin, other drives; not updater/installer cleanup in Program Files, AppData or temp); ≥ 3 `.pf` deleted in the window; journal recreated in the window | detect |
| Journal turned off on the system drive (`ERROR_JOURNAL_NOT_ACTIVE` 1179 or a deletion in progress) | detect |
| Mods deleted while Minecraft ran; programs, scripts or archives whose name holds invisible characters | warning |
| Journal unreadable on other drives or for other reasons | info |

## BAM, UserAssist, MuiCache, Compatibility Assistant, PCA (Windows 11)

Shared rules for every execution trace. MuiCache and Compatibility Assistant keep no run time: a named cheat there is an
inactive threat unless another trace shows a recent run. MuiCache resource references (`@shell32.dll,-21787`) are labels
read from a DLL, not runs, and each program counts once (`.FriendlyAppName` and `.ApplicationCompany` are one entry).

| Check | Level |
|---|---|
| Distinctive cheat/loader/cleaner name run (more than 7 days before T0 or time unknown: inactive threat) | detect |
| Program disguised as a data file (`.dll` / `.sys` / `.mui` only outside Windows system folders and Program Files); system binary name outside Windows; invisible characters (run known to be more than 7 days old: inactive threat) | detect |
| Unusual extension | warning |
| Library-named program in Program Files | info |
| Generic cheat word as the whole name (`impact.exe`) | info |
| BAM unreadable or empty | warning |

## Recycle Bin

| Check | Level |
|---|---|
| Cheat-named file (deleted more than 7 days before T0: inactive threat); executables/archives deleted in the window | detect |
| Recycle Bin changed in the window | warning |
| Mod jar deleted | info |

## Services and event logs

| Check | Level |
|---|---|
| EventLog/PcaSvc/DPS/bam restarted or stopped in the window; event log cleared in the window; event log service stopped without reboot in the window; Defender detected a cheat-named file (more than 7 days before T0: inactive threat) | detect |
| EventLog/PcaSvc/DPS/bam disabled, stopped, missing or restarted after boot; system time changed in the window (by a program or the user; not the clock read back after sleep or boot, a time-zone change, or Windows Time adjusting by under 10 minutes) | warning |
| Defender exclusion added (event 5007) for a cheat-named file | detect |
| Defender exclusion added within 24 hours of the check (developer tool folders excepted); a game, download or AppData exclusion, a `.jar`/`.dll`/`.exe` extension or java removed from the exclusions in the window | warning |
| SysMain/DiagTrack disabled, log clears before the window, other Defender detections, exclusions for developer tools | info |

## Registry traces

| Check | Level |
|---|---|
| Cheat-named file in file-dialog history, recent documents, Run dialog, WinRAR history (key last written more than 7 days before T0: inactive threat); Defender exclusion for a cheat file | detect |
| DLL picked in a file dialog in the window | detect |
| Defender exclusion covering game, launcher, download or temp folders, a whole drive or profile root, any other AppData folder, Java, or the jar/dll/exe extensions; prefetch disabled | warning |
| Defender exclusion of a developer tool's own folder (JetBrains, Android SDK / Studio, Gradle, Maven) | info |
| DLL picked in a file dialog earlier; other Defender exclusions | info |

## Game and system files

| Check | Level |
|---|---|
| Hosts file redirects the checker, Mojang auth or Modrinth domains | detect |
| Cheat client code in `latest.log` / crash reports | detect |
| Launcher profile or installed version with a cheat client version id | detect |
| Java 21+ log line "A Java/JVMTI agent has been loaded dynamically" for an agent in a user folder or cheat-named (an agent injected into the running game) | detect |
| The same for an agent elsewhere; game connected through a local proxy (`Connecting to 127.0.0.1`); launcher/version profile adds a Java agent; version with an unknown main class | warning |
| Accounts seen in logs, custom hosts entries, modded main classes | info |

Covers the log, crash report and profile locations of Lunar, Badlion, Feather, LabyMod, Prism / MultiMC / PolyMC, CurseForge,
Modrinth App, ATLauncher, GDLauncher, FTB App, Technic, Legacy Launcher and HMCL version isolation ([launchers.md](launchers.md)).
The "Java agent in a launcher profile" check also reads Prism `instance.cfg`, CurseForge `minecraftinstance.json`,
ATLauncher / GDLauncher / FTB `instance.json`, Lunar `settings\launcher.json` and Microsoft Store profiles.

| Impact client libraries in the game folder | detect |
| `doomsday` folder (Doomsday loader's download cache) in the game folder, the game's working directory or the folder of a jar Java started: client evidence | client identification |
| Baritone libraries (`libraries/cabaletta`) in the game folder | detect |
| X-Ray libraries; `baritone` settings folder in the game directory (Baritone ran at some point) | warning |

## DLL files (user locations)

| Check | Level |
|---|---|
| Known cheat DLL name or cheat-named DLL; cheat client strings; native DLL referencing Minecraft classes | detect |
| DLL with the exact size of a published cheat DLL; JVM-attach + cheat words | warning |
| JVM-attach DLL, generic words, modified in the window (updaters do this constantly) | info |

## File types

| Check | Level |
|---|---|
| Windows executable disguised as image/audio/jar/… | detect |
| Java class or archive disguised as another type; exact "mp3 hitboxes" size; invisible characters in the file name | warning |

## Traced files

| Check | Level |
|---|---|
| Cheat-named program that was run and is now deleted; cheat-named file loaded by Java and now deleted (last recorded run more than 7 days before T0 or unknown: inactive threat) | detect |
| Other files loaded by Java that no longer exist, at any age, one finding listing them (not launcher per-launch files: Modrinth `theseus.jar`, extracted natives; not files in launcher, Java runtime and library folders, or in Windows, Program Files and the Defender platform folder, which their owners update) | warning |
| Executed files that no longer exist | info |

## Not implemented (yet)

Network connections of javaw (local proxy chains), crash dumps of failed injections, exact-size file
sweep with hash confirmation, ShellBags, browser downloads (privacy decision), USB history — see the
proposals for details.
