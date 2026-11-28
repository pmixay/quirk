> Draft proposals extracted from the manual by a review agent. What was implemented, and at which level, is listed in [../detections.md](../detections.md). Signatures here are unverified until confirmed against samples.

# DRAFT: detection proposals from "Гайд по проверкам 6.0" (78 pp.)

Source: the screenshare manual for HolyWorld moderators (RU). Page numbers are PDF pages. The guide is a manual playbook
built on Everything, Process Hacker, NirSoft tools (LastActivityView, ExecutedProgramsList, RecentFilesView, WinPrefetchView,
BrowserDownloadsView, USBDriveLog), ShellBag Analyzer, RegScanner, JournalTrace, CachedProgramsList and the third-party
"FluddyChecker". Each item below names the raw artifact one of those tools reads, so our agent can collect it directly.

## Conventions used below
- **T0** = when the check started (moderator froze/called the player), *not* when the agent connected: the player gets ~7 min
  to install software first (p3). The server must store T0 per session; many rules say "after T0".
- **14-day window**: the guide's main rule (p7, p9, p17, p20…) is that cheat *residue* (config, folder, trace) newer than 14 days
  means a ban; storing a cheat .jar means a ban at any age (p10). "<14d" = event/mtime within 14 days before T0.
- Severity: **critical** = direct proof (cheat present/running, forged artifact); **high** = strong trace <14d or tampering during
  the check; **warning** = policy breach or suspicious sign; **info** = moderator context only.
- Prerequisite (S): SystemInfo should also return agent UTC time, time zone and boot time (`NtQuerySystemInformation`
  SystemTimeOfDayInformation), so the server can correct clock skew before comparing artifact times with T0.

---

## 1. Ranked proposals

### P1. PrefetchScan (new task)
- **Guide:** a renamed prefetch file in JournalTrace means cleaning: `NURSULTAN.EXE-C453E2C6.pf -> UPDATE.EXE-C453E2C6.pf`,
  `2TJAG2JG.EXE-0B51C968.pf -> Discord.EXE-0B51C968.pf` (p55). WinPrefetchView shows `JAVAW.EXE-*.pf` referencing `m4ximlem.jar`,
  "this is the cheat" (p58), and conhost/cmd launching `hitbox.png` (p57). ShellBag cleaner run =
  `SHELLBAG_ANALYZER_CLEANER.EXE-CA261144.pf` (p21, p56).
- **Collect:** for every `C:\Windows\Prefetch\*.pf`: name, ctime, mtime, size. Decompress Win10+ files (`MAM\x04` + uint32 size)
  with `RtlDecompressBufferEx(COMPRESSION_FORMAT_XPRESS_HUFF)` (workspace from `RtlGetCompressionWorkSpaceSize`). Parse the SCCA
  header (v30/31): exe name UTF-16 @0x10 (60 bytes), path hash @0x4C, 8 last-run FILETIMEs from @0x80, run count @0xD0 (@0xC8 in
  the 216-byte variant), filename-strings section. Referenced files: all of them for JAVA/JAVAW/CMD/CONHOST/CONSENT/RUNDLL32/
  OPENCONSOLE/WINDOWSTERMINAL; for other pf only entries under `\USERS\` or ending .jar/.dll/.exe/.png/.mp3/.txt/.bat. Folder
  facts: .pf count, oldest .pf ctime, `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters\EnablePrefetcher` (DWORD, 0 = off).
- **Rules:**
  - **critical:** exe part of the .pf name ≠ exe name in its header (Windows never renames .pf). Optional: recompute the SCCA path
    hash from the referenced exe path and compare with the hash in the name.
  - **high:** exe name with a non-executable extension (.PNG/.MP3/.TXT/.JPG/.OSZ…): "mp3/png hitboxes" run through cmd under any
    name (p57, p63–64). Allowlist .EXE/.TMP (Inno Setup)/.SCR/.COM.
  - **high:** exe name matches the cheat/cleaner database and ran <14d (**warning** if older); JAVA/JAVAW pf references a
    cheat-named .jar or a .dll under `\USERS\`.
  - **info:** JAVA/JAVAW pf references a .jar outside launcher/mods/library dirs, or a file that no longer exists.
  - **warning:** prefetch cleared/disabled: `EnablePrefetcher`=0, <30 .pf on a system installed >14d ago, or every .pf created after
    the last boot.
- **FP:** low for header mismatch and media extensions (never happen on a clean system); medium for "looks cleared" (some
  optimizers wipe Prefetch). **Effort** M · **Admin** yes (Prefetch ACL) · **Caps** ≤1024 files, ≤4 MB decompressed per file,
  ≤300 referenced entries per pf, 2 MB output, 15 s.

### P2. Non-.exe image execution (server rule on BAM + extend Processes + small CrashDumps collector)
- **Guide:** mp3 hitboxes "with any name and extension, launched via the command line" as `<file> <javaw PID>` (p63). Crash dumps
  like `1111.txt.10548.dmp` in `%LOCALAPPDATA%\CrashDumps` reveal a failed injection (p64). Defender hit on `Pictures\1920x1080.osz` (p47).
- **Collect:** (a) existing BAM paths, no agent change. (b) Processes: full image path (`QueryFullProcessImageNameW`), creation time
  (`GetProcessTimes`) and cmdline (PEB, as already done for java) for **every** process whose image extension ≠ .exe or whose image
  is under Users\*\{Desktop,Downloads,AppData\Local\Temp}. (c) Listing of `C:\Users\*\AppData\Local\CrashDumps\*.dmp` (name, size,
  mtime) and folder names `C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_<image>_*`.
- **Rules:** **critical** if a process cmdline contains a running javaw's PID. **high** if a BAM entry, running process, dump or WER
  folder has an image extension outside {.exe,.tmp,.scr,.com} (ignore System, Registry, Secure System, Memory Compression, Idle).
  **info**: javaw.exe crash dumps.
- **FP:** low (normal software never runs media/text-extension images). **Effort** S · **Admin** yes for other users'
  cmdlines/profiles · **Caps** ≤50 cmdlines of ≤4 KB, ≤200 dump files.

### P3. ServiceState + service tampering (new task)
- **Guide:** checks `PcaSvc`, `DPS`, `SysMain`, `EventLog`, `bam` (p18, p75): stopped → warn, stopped again after a warn → ban.
  Restarted services → ban: the DPS svchost start time must match system uptime within seconds (p18–19).
- **Collect:** per service: `QueryServiceStatusEx(SC_STATUS_PROCESS_INFO)` (state, PID), `QueryServiceConfigW` (dwStartType),
  `QueryServiceConfig2W(SERVICE_CONFIG_DELAYED_AUTO_START_INFO)`, registry `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Start`;
  host-PID creation time (`GetProcessTimes`) and the services sharing that PID (`EnumServicesStatusExW`); boot time. System log via
  `EvtQuery` (14 d, ≤200): Service Control Manager 7036 (state change), 7040 (start-type change), 7034 (crash) for these services.
  *Beyond the guide (same intent as its EventLog check):* System 104 and Security 1102 (log cleared): time, channel, user.
- **Rules:**
  - **warning:** service stopped/disabled ("policy: rule 2.4"); **high** if server player history already has a warn for it.
  - **high:** 7036 "stopped" or 7040 "disabled" for these services between T0−30 min and now.
  - **high:** DPS/PcaSvc/EventLog host process started >10 min after boot with no nearby 7034 crash.
  - **high:** log cleared <14d (**info** if older).
- **FP:** medium for stopped/disabled (SSD/"debloat" guides disable SysMain/DPS; hence policy warning, not a cheat finding);
  low–medium for restart (Windows Update or crashes; 7034 and update events explain those); low for cleared logs.
  **Effort** S · **Admin** yes (svchost times, Security log) · **Caps** fixed service list, ≤200 events.

### P4. UsnJournal (new task; the JournalTrace equivalent)
- **Guide:** deletes/renames in `.minecraft`, `mods`, Downloads, Desktop (p31–35): `DoomeDay 0.6.4.jar -> NoFog.jar` then deleted,
  `Nursultan.exe -> Discord.exe`, `Expensive.rar`/`xray.rar` deleted, `nw2wq8e2ybr.jar -> FabricLoader.jar`, `vec.dll`/`_.dll`
  deleted. Prefetch cleaning and renamed log dates (`2024-07-04-1.log.gz -> 2024-06-04.gz`) (p55). Cortex residue in Temp "ending .O" (p50).
- **Collect:** `CreateFileW("\\.\C:")` → `FSCTL_QUERY_USN_JOURNAL` (UsnJournalID — in practice the journal-creation FILETIME,
  verify; FirstUsn, NextUsn, LowestValidUsn, MaximumSize) → `FSCTL_READ_USN_JOURNAL` from FirstUsn, ReasonMask = FILE_DELETE |
  RENAME_OLD_NAME | RENAME_NEW_NAME | FILE_CREATE | CLOSE, `USN_RECORD_V2/V3`. Resolve parent FRNs to paths via a directory map from
  `FSCTL_ENUM_USN_DATA` (directories only) plus the journal's own records for deleted folders. Agent-side filter: extension
  .jar/.dll/.exe/.zip/.rar/.7z/.pf/.log/.gz/.bat or name ending ".O", **or** parent under .minecraft/.tlauncher/.lunarclient/
  Downloads/Desktop/Windows\Prefetch/`*\Temp`/$Recycle.Bin. Return usn, time, reason flags, name, parent path, attributes. Repeat for
  every other fixed NTFS volume holding a Minecraft dir.
- **Rules:**
  - **critical:** rename of a .pf file.
  - **high:** ≥10 .pf deletions within 60 s (Windows prunes one at a time); file whose old name matches the cheat database renamed
    to a different name; .jar/.exe/.dll/.zip/.rar under a watched dir deleted after T0; Recycle Bin activity after T0; journal created
    after last boot or <24 h ago (deleted and recreated).
  - **warning:** oldest record <2 h old (wrap or tampering); rename in `.minecraft\logs` other than log4j rotation
    (`latest.log -> YYYY-MM-DD-N.log`).
  - **info:** unmatched deletes before T0 (timeline), ".O" files in Temp.
- **FP:** low for pf rename/mass delete, journal recreate and cheat-name renames; medium for generic deletes (hence info).
  **Effort** L · **Admin** yes · **Caps** last ≤64 MB of journal, ≤20,000 filtered records, 30 s per volume.

### P5. RecycleBin (new task)
- **Guide:** open `C:\$Recycle.Bin` and check the bin's modification date; emptied after the check started → ban (p17).
- **Collect:** per fixed drive `X:\$Recycle.Bin\<SID>\`: folder mtime and every `$I*` file — v1 (Vista–8.1): int64 version=1, int64
  size, FILETIME deleted, WCHAR[260] path; v2 (Win10+): int64 version=2, int64 size, FILETIME, uint32 nchars, WCHAR path[nchars];
  whether the matching `$R*` exists.
- **Rules:** **high**: `<SID>` folder mtime > T0 (emptied/used during the check); $I deletion time > T0; deleted .jar/.dll/.exe/.zip/.rar
  with a cheat-database name, deleted <14d. **info**: other deleted executables/archives.
- **FP:** low for after-T0 (the player should not touch files during the check). **Effort** S · **Admin** yes for other SIDs ·
  **Caps** ≤2000 $I per drive.

### P6. Javaw extras (extend MemoryScan + Processes; mostly server rules)
- **Guide:** F3 shows a client name in the version string, e.g. `1.16.5-Impact_4.9.1-OptiFine_HD_U_G8` (p7). Unloaded modules with
  banned sizes, and loaded .dll with empty Description + banned size (p24–25), e.g. `C_1249.dll` 1.43 MB posing next to the real
  `C_1251.NLS` (p26). Memory strings over Private+Image+Mapped regions, min length 4 (p26–27); detection list p64–67. vec.dll only
  on Java 8 (p78).
- **Collect:** (a) existing javaw cmdline, no agent change. (b) javaw window titles (`EnumWindows` + `GetWindowTextW`) and creation
  time. (c) per loaded module: path, SizeOfImage, has-version-resource flag (`GetFileVersionInfoSizeW`==0 → empty Description).
  (d) unloaded modules: `RtlGetUnloadEventTraceEx` gives the ntdll ring-buffer address; `ReadProcessMemory` the same address in 64-bit
  javaw; entries `RTL_UNLOAD_EVENT_TRACE` {Base, SizeOfImage, Sequence, TimeDateStamp, CheckSum, ImageName[32]}, 16–64 of them.
  (e) MemoryScan returns per-signature hit **count** + one 64-byte context snippet.
- **Rules:**
  - **high:** cmdline (`--version`, `--gameDir`, classpath, `-Dminecraft.client.jar`) or window title contains a cheat-client token.
  - **critical/high:** module with no version info, outside Windows/JRE/Program Files, SizeOfImage ±0.5% of 8.95, 8.9, 1.54, 1.43
    or 1.42 MB. **high:** unloaded module with a banned size and non-system name; module named like `C_\d+\.dll`.
  - **warning:** `-agentpath:`/`-agentlib:` outside the JRE. **info:** Java major version (vec.dll context).
  - Memory signatures: see section 4 for per-signature thresholds.
- **FP:** low for cmdline/title tokens and size + no version + user path; medium–high for size alone (p6 itself excludes
  System32/WinSxS DLLs of 1464/1576 KB — the same sizes as the hitbox DLLs). **Effort** S (a–c, e), M (d) · **Admin** yes ·
  **Caps** ≤512 modules, 64 unloaded entries, 10 titles.

### P7. PcaTraces (new task: memory of explorer.exe and the PcaSvc/DcomLaunch svchosts + PCA files on disk)
- **Guide:** explorer.exe strings `file:///C:/…*.exe` = exe launch history (Inject.exe, 2tjag2jg.exe; p48). PcaClient lines
  `TRACE,0000,0000,PcaClient,MonitorProcess,C:\Users\…\Nursultan.exe,Time,0` (p48, p72); `Parameters list is too long` = red flag
  (p72). Doomsday: svchost hosting `pcasvc` and `dcomlaunch`, Private+Mapped strings, filter ".jar" (p49). String cleaner leaves
  `crtxprd` in explorer (p77).
- **Collect:** PIDs: explorer.exe per interactive session; svchost PIDs of PcaSvc and DcomLaunch (`QueryServiceStatusEx`). Scan
  Private+Mapped (explorer also Image) for ASCII/UTF-16 strings ≥4 chars matching **server-supplied** patterns (defaults: lines with
  `PcaClient,` up to 520 chars; strings starting `file:///`; drive paths ending .exe/.jar/.dll). Return unique strings + region type.
  *Beyond the guide, same PCA source:* on Win11 22H2+ also `C:\Windows\appcompat\pca\PcaAppLaunchDic.txt` (`path|timestamp` lines)
  and `PcaGeneralDb0.txt`/`PcaGeneralDb1.txt`.
- **Rules:** **high**: path matches the cheat/injector/cleaner database (Nursultan, Avalone, shellbag_analyzer_cleaner, Inject.exe…),
  dated PCA-file entries only <14d; `crtxprd` or `.website Cleaner` in explorer. **warning**: "Parameters list is too long".
  **info**: random-looking 8–12-char exe names in Desktop/Downloads (2tjag2jg.exe, 1hafhasf2.exe) or paths that no longer exist.
- **FP:** low for database matches; medium for random-name heuristics (hence info). **Effort** M · **Admin** yes (SYSTEM svchost)
  · **Caps** ≤1.5 GB scanned and 20 s per process, ≤2000 unique strings.

### P8. HostsTamper (new task, tiny)
- **Guide:** `ping fluddy.com` → 127.0.0.1, or fluddy in `hosts` → ban (p37); a related bypass makes the browser/checker close (p36).
- **Collect:** `%SystemRoot%\System32\drivers\etc\hosts` (≤64 KB raw); `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DataBasePath`
  (hosts can be relocated); `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` ProxyEnable/ProxyServer.
- **Rules:** **high** if any entry maps our checker/panel/download domain, anti-cheat sites, AnyDesk or the game domain to loopback
  or an invalid address. **warning** if DataBasePath is non-default.
- **FP:** low if the domain list is limited to check-related domains (ad-block hosts files don't list them). **Effort** S ·
  **Admin** no · **Caps** 64 KB.

### P9. RegistryTraces (new task; what LastActivityView, ExecutedProgramsList, CachedProgramsList, RecentFilesView, RegScanner read)
- **Guide:** RegScanner: `HKCU\…\Explorer\ComDlg32\OpenSavePidlMRU\dll` (`MRUListEx`) or `RecentDocs\.dll` with key modified time
  <14d → "injected cheat" (p22). `RecentDocs\.rar` holding `Wexside.rar` and `HKCU\Software\WinRAR\ArcHistory` (p53). Do not ban on
  `Explorer\WordWheelQuery` (search history, p54). Win+R history (p17). "Recent saved files" listed `LOAD.dll`, `C:\dll\a.dll`,
  `D:\TopkaVisualsCrack.dll` (p71). Exe launch history and deleted exes (p28, p30, p51–52, p57, p73).
- **Collect:** for HKCU and each loaded `HKU\<SID>`, every key with its LastWriteTime (`RegQueryInfoKeyW`):
  - `Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\*` (PIDL REG_BINARY + MRUListEx, uint32 array
    ending 0xFFFFFFFF); `…\ComDlg32\LastVisitedPidlMRU` (UTF-16 name of the exe that showed the dialog + folder PIDL).
  - `…\Explorer\RecentDocs` and every `\.<ext>` subkey (UTF-16 name + shell item); `…\Explorer\RunMRU` (values `a`..`z`, REG_SZ
    `cmd\1`, MRUList).
  - `…\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count` and `{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}\Count`
    (ROT13 names; 72-byte data, run count @+4, last-run FILETIME @+60).
  - `Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache` (`<path>.FriendlyAppName`/`.ApplicationCompany`);
    `Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store` (value names = exe paths).
  - `Software\WinRAR\ArcHistory`, `DialogEditHistory\ArcName`.
  - Raw value bytes (≤4 KB) + best-effort path from `SHGetPathFromIDListW` for PIDLs.
- **Rules:**
  - **high:** name/path matches the cheat/banned-mod database and the entry is <14d (MRU: MRUListEx[0] carries the key's
    LastWriteTime; UserAssist: its own FILETIME). **warning** if older.
  - **warning:** OpenSavePidlMRU\dll written <14d (the guide bans; players do pick DLLs legitimately). **high** if the DLL is in a
    user dir and gone now, or the dialog's exe (LastVisitedPidlMRU) is unknown or in the injector database.
  - **info:** exe run from Downloads/Desktop/Temp with no version info or no longer present. Never flag WordWheelQuery.
- **FP:** low for dated database matches; medium for the bare DLL-dialog trace. **Effort** M (shell-item decoding can be
  server-side) · **Admin** no for HKCU, yes for other loaded hives · **Caps** ≤300 values per key, ≤4 KB per value.

### P10. MinecraftArtifacts (extend ModScan)
- **Guide:** version jar heavier than vanilla → "cheats embedded in version" (p9–10, size table; LabyMod/ProstoCraft exempt).
  `libraries\cabaletta`, `libraries\com\github\ImpactDevelopment`, `libraries\net\minecraftxray` <14d (p13). Banned-mod keybinds
  (p7). X-ray resource packs (p7, p63) via `assets/minecraft/models/block/xray*.json` or "Copyright 2018 Filmjolk David Grindholmen".
  Config residue (p14); configs `.celka/.wex/.akr` (p63). LabyMod `addons-1.16.5` (p13), `%USERPROFILE%\.lunarclient\profiles\*\mods`
  (p14). Via (p12): ViaFabric/ViaFabricPlus/ViaForge/ViaProxy/ViaMCP banned anywhere; ViaVersion/ViaBackwards/ViaRewind/ViaLoader OK
  inside a server `plugins` dir.
- **Collect:** per `versions\<id>\`: jar size + sha1, plus `id`/`inheritsFrom`/`downloads.client` from `<id>.json`. Presence + mtime
  of the three library dirs. `options.txt` (≤64 KB: `key_*` lines, `resourcePacks`). Per `resourcepacks` zip/folder: entry names
  under `assets/minecraft/models/block/` and whether any .json contains "Filmjolk". Name/mtime/type of everything in `config\`
  (≤2000). Extra roots: LabyMod addons, Lunar profiles' mods.
- **Rules:** **high**: jar sha1 ≠ Mojang `downloads.client.sha1` for a vanilla id with no inheritsFrom, outside LabyMod/ProstoCraft
  dirs; library dir exists and is <14d (**warning** if older); keybind/config name in the banned-mod database <14d. **critical**:
  x-ray pack present (the guide bans any version). Via jars per the p12 rules (**critical/high**).
- **FP:** low (hash vs Mojang; distinctive folder/file names). **Effort** M · **Admin** no · **Caps** ≤2000 config entries, ≤50
  packs, ≤4096 zip entries each.

### P11. AccountsAndLogs (extend ModScan or small new task)
- **Guide:** log `setting user:` lines give account names; banned alts → ban evasion (rule 2.9; except bans under clauses 1.5/2.2)
  (p16, p70). Account files `config/ias.json`, `LabyMod/accounts.json`, `usercache.json`, `tlauncher_profiles.json`,
  `TlauncherProfiles.json` (p16, p70). `connecting to <numeric IP>` followed by HolyWorld messages = proxy → ban (p16, p40). Log
  keywords Baritone, XRay, X-Ray, Impact, Inertia, Meteor, Nursultan in logs <14d (p17); Venus, Leon, Чит, esp (p41).
- **Collect:** **only** names/uuids, extracted agent-side from the account files — never ship access tokens (these files hold
  credentials). From `logs\latest.log` + `logs\*.log.gz` (gunzip) of the last 14 days: lines matching server-supplied regexes
  (default `Connecting to`, `Setting user:`, keyword list) with file name and line number.
- **Rules:** **high** if a nick matches an active ban on our server (ban-evasion policy; server data, exact match). **warning** if the
  connect target is a numeric IP not in our official list; keyword hit outside `[CHAT]` lines <14d. Discard chat-line keyword hits.
- **FP:** low for exact banned-nick match (siblings share PCs, so the moderator confirms); high for chat keywords, so drop them.
  **Effort** S–M · **Admin** no · **Caps** ≤20 MB decompressed logs, ≤500 returned lines.

### P12. FileSweep (new task; the "Everything" equivalent, driven by server-supplied lists)
- **Guide:** Everything name lists (p5); exact-size searches (p6, p51, p63, p75, p77, p78); .exe 16–19 MB with empty version info =
  Cortex/Nurik/Celka (p50); Doomsday loader `ext:jar size:600kb-4000kb content:mod_d` (p6); WiseFolderHider size 10071288, signer
  "Lespeed Technology" (p6).
- **Collect:** walk all fixed drives with `FindFirstFileExW(FindExInfoBasic, FIND_FIRST_EX_LARGE_FETCH)` (size/times come from
  WIN32_FIND_DATAW without opening files); skip `C:\Windows\WinSxS` and reparse points. Return files whose size is in the server
  size set, or whose extension + name token match server lists (.jar .dll .exe .zip .rar .7z .celka .wex .akr). Per match: path, size,
  c/m/a times, attributes; for exe/dll: has-version-info, Authenticode signer subject (`WinVerifyTrust` + `CryptQueryObject`);
  `:Zone.Identifier` ADS (HostUrl/ReferrerUrl); for 2000–4000 KB jars outside `mods`: whether central-directory names contain `mod_d`.
- **Rules** (sizes in section 4): **critical**: exact size within its extension constraint, outside `C:\Windows\` (743424 is a
  legit `mspaint.exe` in SysWOW64/WinSxS, p76); size 10071288 signed by Lespeed. **high**: 14720-byte .dll in a user dir without
  version info (vec.dll); name-token match in MC/launcher/Downloads/Desktop <14d. **info**: other name hits; 5–20 MB exe in user
  dirs without version info (p50, p76); Zone.Identifier host on cdn.discordapp.com/Telegram/file hosts (p30).
- **FP:** low–medium for 6–8-digit exact sizes with extension and path constraints; high for bare substrings ("impact" = Genshin
  Impact, "chest", "through", "optimizer", "delta", "nova") — require whole tokens + MC context. **Effort** M · **Admin** yes
  (all profiles) · **Caps** ≤1.5 M entries visited, 90 s, ≤5000 matches, ≤100 signature checks.

### P13. DefenderHistory (new task)
- **Guide:** Windows Security → Protection history: blocked cheat exes; mp3 hitboxes "often" show up here under any name, e.g.
  `Trojan:Win32/Wacatac.H!ml` on `Pictures\1920x1080.osz` (p47).
- **Collect:** `EvtQuery` on `Microsoft-Windows-Windows Defender/Operational`, events 1116/1117 (time, Threat Name, Path, Process
  Name, Action), 5001 (real-time protection off), 5007 (config change, incl. added exclusions); last 30 days.
- **Rules:** **high**: detection path matches the cheat database, a banned size (cross-check FileSweep) or MC/launcher dirs, <14d.
  **warning**: exclusion added for MC/Downloads/Desktop dirs (5007). **info**: other detections, RTP off.
- **FP:** low–medium (generic `Wacatac!ml` also hits cracked games; hence only path/name matches go above info). **Effort** S ·
  **Admin** yes (recommended) · **Caps** ≤500 events.

### P14. RecentLnk (new task)
- **Guide:** Recent `.lnk` files are residue (p7, p17–18): `MobHitbox-1.16.5 - Forge.jar.lnk`, `Xray_Ultimate_1.20.2_v5.0.0.zip.lnk`,
  `ViaMCP.lnk`, `AkrienAntiLeak.lnk`, `CalestialCrack.lnk`.
- **Collect:** per profile `%APPDATA%\Microsoft\Windows\Recent\*.lnk`: name, ctime, mtime; ShellLink header target FILETIMEs
  (creation/access/write @0x1C/0x24/0x2C), target size @0x34, LinkInfo LocalBasePath; whether the target exists now.
- **Rules:** **high**: target name in the cheat/banned-mod database and .lnk mtime <14d (**warning** if older); **critical** if the
  target still exists and is .jar/.exe/.dll (storage).
- **FP:** low with database matching. **Effort** S (jump lists later, L) · **Admin** no for own profile · **Caps** ≤2000 .lnk.

### P15. UsbHistory (new task)
- **Guide:** USB stick removed after the check was called → ban (p29); files listed from a drive that no longer exists → ask for
  that stick (p71).
- **Collect:** `SetupDiGetClassDevsW(NULL, L"USBSTOR", NULL, DIGCF_ALLCLASSES)` (no DIGCF_PRESENT, so absent devices too); per device
  `SetupDiGetDevicePropertyW`: FriendlyName, serial (instance id), DEVPKEY_Device_FirstInstallDate/LastArrivalDate/LastRemovalDate
  (FILETIME; property set `{83da6326-97a6-4088-9453-a1923f573b29}`, ids 101–103); current volumes/letters (`GetLogicalDriveStringsW`).
- **Rules:** **high** if LastRemovalDate > T0 (the guide bans; the moderator should confirm). **info**: same-day removal; drive
  letters seen in MRU/BAM/Prefetch/PCA paths (P1/P7/P9) but not mounted.
- **FP:** medium (phones/headsets also enumerate; restrict to USBSTOR/removable disks). **Effort** S–M · **Admin** no · **Caps**
  ≤256 devices.

### P16. BrowserDownloads (new task, privacy-gated)
- **Guide:** BrowserDownloadsView, Filename + Web Page URL, last 14 days (p23); loaders served from
  `cortexclient.com/account/assets/loaders/` as `Avira Pro.exe`, `Viber.exe` (p50); exe from `cdn.discordapp.com/attachments/...` (p30).
- **Collect:** Chromium `History` → `downloads` + `downloads_url_chains` (target_path, tab_url, referrer, start_time, total_bytes,
  state) for Chrome/Edge/Yandex/Opera/Brave; Firefox `places.sqlite` download annotations. Copy each DB with share-read first. Last
  30 days. Downloads only, never browsing history.
- **Rules:** **high**: URL host in the cheat-domain database (cortexclient.com, doomsdayclient.com…), or filename in the cheat
  database, <14d. **info**: exe/jar/dll from Discord CDN/Telegram/file hosts.
- **FP:** low for domain matches. **Effort** M (bundled SQLite) · **Admin** no · **Caps** ≤1000 rows, URLs truncated to 512 chars.

### P17. ShellBags (new task, lower priority)
- **Guide:** ShellBag Analyzer: folders deleted/modified <14d with cheat names (p20); cleaning traces `shellbag_analyzer_cleaner.ini`,
  `ShellBag Backups*` (p21); shellbag history starting long after install date → suspect cleaning (p56).
- **Collect:** `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` and
  `HKCU\Software\Microsoft\Windows\Shell\BagMRU`, recursive: key path, LastWriteTime, MRUListEx, raw shell items (≤2 KB); OS install
  date (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate`).
- **Rules:** **high**: folder name in the database (e.g. `Celka`, `Impact`, `libraries\cabaletta`, `com\github\ImpactDevelopment`,
  `Baritone`) <14d; cleaner traces (combine with P1/P12). **warning**: oldest node >30 days newer than install date.
- **FP:** low–medium (folder names are noisier than file names). **Effort** L (shell items) · **Admin** no · **Caps** ≤5000
  nodes, depth ≤20.

### P18. FirewallApps (new task, tiny)
- **Guide:** Windows Firewall allowed-apps list, look for nursultan/celestial (p46–47).
- **Collect:** REG_SZ rule strings under `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`
  (`v2.x|Action=…|App=<path>|Name=…`): `App=` paths + key LastWriteTime.
- **Rules:** **warning** if an App path/Name matches the cheat database; **high** if that file still exists (no per-rule timestamp).
- **FP:** low. **Effort** S · **Admin** no · **Caps** ≤5000 rules.

### P19. VmIndicators (extend SystemInfo)
- **Guide:** `systeminfo` / Device Manager disks: virtual, vbox, vmware (p41).
- **Collect:** SMBIOS manufacturer/product (`GetSystemFirmwareTable('RSMB')`), disk FriendlyNames (SetupAPI disk class), display
  adapter names.
- **Rules:** **info/warning** "check running inside a VM" on a VM vendor string. Do not use the CPUID hypervisor bit (Hyper-V/VBS
  sets it on normal Win11).
- **FP:** low with vendor strings only. **Effort** S · **Admin** no.

### P20. NvidiaAppHistory (optional; format must be verified)
- **Guide:** NVIDIA Control Panel → Program Settings → Add → sort by recent: executables that ran (p76).
- **Collect:** raw `C:\ProgramData\NVIDIA Corporation\Drs\nvAppTimestamps` (≤1 MB) + UTF-16 paths found in it.
- **Rules:** cheat-database match with a recent timestamp → **high**. **FP:** low. **Effort** M (format unverified) ·
  **Admin** no.

---

## 2. Recommended to implement first (low FP)

Automatic accusations (**critical/high**) — an innocent player essentially never produces these:
1. **P1 Prefetch:** .pf name ≠ header (renamed prefetch); non-executable image name in a .pf; cheat/cleaner exes run <14d; javaw pf
   referencing a cheat-named jar.
2. **P2 Non-.exe images** in BAM, running processes, CrashDumps or WER; cmdline containing the javaw PID (mp3/png hitbox loaders).
3. **P4 UsnJournal**, subset first: .pf rename or mass delete, cheat-named file renamed/deleted, .jar/.exe/.dll deleted after T0,
   journal recreated. The full timeline can come later.
4. **P5 Recycle Bin:** bin emptied/used after T0; cheat-named $I entries.
5. **P6 Javaw extras:** cheat tokens in cmdline/window title; no-version-info + user-path + banned-size modules; the "safe" memory
   signatures from section 4.
6. **P7 PCA traces:** cheat/injector/cleaner paths in PcaClient lines, explorer `file:///` strings or `PcaAppLaunchDic.txt`;
   `crtxprd` in explorer.
7. **P8 Hosts:** check-related domains redirected.
8. **P10 MC artifacts:** version jar hash ≠ Mojang; cabaletta/ImpactDevelopment/minecraftxray libraries <14d; x-ray packs; banned
   Via variants.
9. **P12 FileSweep**, exact sizes only, with extension + path constraints: autobuy 7204864/9332326, mp3 hitbox 9400174,
   WiseFolderHider 10071288 + signer, string cleaner 18126848, fake lag 831424.
10. **P3 Services:** "log cleared" and "service stopped during the check (7036 after T0)" as **high** tampering.

Info for the moderator — show as context, never as the reason for a ban:
- Disabled PcaSvc/DPS/SysMain/EventLog/bam: a **warning** for policy (rule 2.4), mirroring the guide's warn-then-ban flow; not a
  cheat finding.
- Recent DLL in a file-open dialog (OpenSavePidlMRU\dll) and USB removal after T0: the guide bans on both, but each needs moderator
  confirmation.
- Random-named or unsigned 5–20 MB exes in Desktop/Downloads; exes downloaded from Discord CDN/Telegram/file hosts; exes that ran
  but are gone.
- Exact banned-alt nick matches (policy decision), VM indicators, non-chat log keyword hits, ShellBag/firewall name hits.

---

## 3. Rejected or deferred (one line each)
- **Screenshot review** (p11): visual judgment of hitboxes/chat; not automatable.
- **F3 / keybind / resource-pack GUI checks** (p7): replaced by the cmdline/title rules and options.txt/resourcepacks parsing (P6/P10).
- **Third-party mod analyzers (fluddy.com, holyjournal)** (p11–13): external dependency; our Modrinth hash lookup + name DB cover it.
- **Recaf / hitbox bytecode heuristics** (AxisAlignedBB, method_5829, isKeyDown…, p59–62): legit mods use the same symbols, high FP;
  at most an info hint on classes ModScan already samples.
- **"Run the suspicious exe/jar to see if a loader GUI opens"** (p6, p29–30, p50, p76): never execute player files; hashes, sizes,
  signer and version info stand in.
- **conhost/consent launched near javaw** (p57), **Taskmgr/OpenConsole timelines** (p64): too common on clean systems; timeline only.
- **"DPS svchost with the highest I/O"** (p19): replaced by SCM PID + process creation time (P3).
- **WordWheelQuery** (p54): the guide itself forbids acting on it.
- **Chat-log keyword hits** ("Чит", "esp", "xray" in `[CHAT]`; p17, p41): other players type these words.
- **Everything exclusion settings, AnyDesk setup/ads, macOS/Linux/phone procedures** (p3–4, p37–47): tool-specific or out of scope
  for a Windows agent.
- **Telegram/VK message search** (p72): unacceptable for privacy; human-only, consent-based.
- **"16–19 MB exe with empty version info = Cortex"** as a verdict (p50): many unsigned tools match; info only (P12).
- **Bare name-substring sweeps for generic words** (impact, chest, delta, nova, future, through, optimizer…, p5): need whole tokens +
  MC context, otherwise high FP.
- **AmCache/ShimCache** (not in the guide): useful later for SHA-1 of deleted exes, but the locked hive needs VSS/raw NTFS (L); deferred.

---

## 4. Signatures and indicators from the guide (verbatim)

**Cheat/tool name tokens (Everything list 1, p5):**
impact | wurst | bleachhack | aristois | huzuni | skillclient | nodus | inertia | ares | sigma | meteor | atomic | zamorozka | liquidbounce |
nurik | nursultan | celestial | calestial | celka | expensive | neverhook | excellent | wexside | wildclient | minced | deadcode | akrien |
jigsaw | future | jessica | dreampool | vape | infinity | flux | squad | norules | konas | zeusclient | richclient | ghost_client |
rusherhack | thunderhack | moonhack | winner | nova | exire | doomsday | nightware | ricardo | extazyy | troxill | antileak | arbuz | .akr |
.wex | dauntiblyat | rename_me_please | editme | takker | fuzeclient | wisefolder | netlimiter | flauncher | clean-main | vec.dll |
USBOblivion.exe | Feather | delta | eclipse | venus | jex | hakari | hush | hach
(Generic words need token + MC context: ares, atomic, future, infinity, flux, squad, winner, nova, delta, eclipse, venus, impact, Feather.)

**Banned-mod tokens (Everything list 2, p5):**
bariton | xray | x-ray | spambot | CleanCut | spam_bot | inventory_walk | player_highlighter | aimbot | freecam | bedrock_breaker_mode |
viaversion | double_hotbar | elytra_swap | armor_hotswap | smart_moving | chest | savesearcher | worlddownloader | topkautobuy |
topkaautobuy | gumballoff | tweakeroo | mob_hitbox | librarian_trade_finder | sacurachorusfind | autoattack | entity_outliner |
clickcrystals | crystal_optimizer | crystal | optimizer | entity_xray | invmove | viabackwards | viarewind | viafabric | viaforge | viaproxy |
vialoader | viamcp | hitbox | chunkcopy | elytrahack | SeedCracker | DiamondSim | ForgeHax | StepUp | clientcommands | xaero | worldmap |
InventoryProfiles | auto-clicker | autoclick | Control-Tweaks | SwingThroughGrass | through | camerautils | mobhealthbar

**More names by page:**
- p9 (.minecraft folders): Impact, Wurst, NeverHook, Wexside, Celestial, ViaMCP, baritone.
- p12 (Via): always banned ViaFabric, ViaFabricPlus, ViaForge, ViaProxy, ViaMcp; OK only in server `plugins`: ViaVersion, ViaBackwards,
  ViaRewind, ViaLoader.
- p13 (mod analysis): ban on Neat, ChunkAnimator, TapeMouse, Sprinting; ReplayMod and TopkaVisuals (LabyMod) OK (visual mods); library
  dirs `libraries/cabaletta`, `libraries/com/github/ImpactDevelopment`, `libraries/net/minecraftxray`.
- p23 (downloads): Impact, inertia, meteor, wild, expensive, nursultan, doomsday, drip, vape, prestige, vec.dll; Xray, freecam,
  elytraswap, cheststealer, autobuy.
- p28 (LastActivityView): Akrien, Impact, Nurik, DoomsDay, DauntiBlyat, Nursultan; `.bat` cleaners run before the check.
- p7: `MobHitbox-1.16.5 - Forge.jar`, `Xray_Ultimate_1.20.2_v5.0.0.zip`, `Xray_Ultimate_1.16_v3.7.2.zip`, `AkrienAntiLeak`,
  `CalestialCrack`; version id `1.16.5-Impact_4.9.1-OptiFine_HD_U_G8`; keybind category "Advanced XRay" ("Enable XRay", "Open Gui").
- Random-named loaders: `fDeUvwv3Hf.exe`/`fDeUvwv3Hf.jar` (DoomsDay, p29); `2tjag2jg.exe`, `1hafhasf2.exe`, `Avalone.exe`, `Inject.exe`
  (p48); `5s91tiyqxc.exe` (p52); `m4ximlem.jar` (p58); `nw2wq8e2ybr.jar` → `FabricLoader.jar` (p35); `ghjhGjasj.exe` from
  cdn.discordapp.com (p30).
- p34–35 (USN examples): `DoomeDay 0.6.4.jar` → `NoFog.jar`; `Nursultan.exe` → `Discord.exe`; `Expensive.rar`, `xray.rar`,
  `elytraswap.txt`, `TopkaVisuals_v2_9.jar`, `TopkaHealth_1_16_5_Forge.jar`, `_.dll`.
- p55: `NURSULTAN.EXE-C453E2C6.pf` → `UPDATE.EXE-C453E2C6.pf`; `2TJAG2JG.EXE-0B51C968.pf` → `Discord.EXE-0B51C968.pf`.
- p71: `LOAD.dll`, `C:\dll\a.dll`, `D:\TopkaVisualsCrack.dll`, `DLL-Injection-master\...\asdasd.dll`.
- p73: `Desktop\Chrome.exe`, `Desktop\Nursultan.exe` flagged "?hack"; mods flagged as cheats: `Neat-1_7_24FO.jar`,
  `TMmouse fabric 1.16.5.jar`, `ViewModel 1.16.5-forge.jar`, a fake `OptiFine 1.16.5.jar`; `ElytraSwap 1.15.2.jar` (p74).
- p51 (fake lag, size 831424): `Fortnite.exe`, `Unicorn net.exe`.
- p50 (Cortex loaders): `Avira Pro.exe`, `Viber.exe` from `https://cortexclient.com/account/assets/loaders/`; Temp residue name ending `.O`.
- p49: `doomsdayclient.com`; loader window "Inject / Advanced inject / Install / Updates", "Found minecraft processes", v2.4.
- p76 (Avalon): GUI tabs "HitBox TriggerBot AimAssist", "Combat Player Movement Render"; seen as `CoolCheat.exe` and as `winword.exe`
  on Desktop (1726 KB).
- p77–78 (vec.dll): names `vec.dll`, `9_.dll`, `adobe audition.dll`, `vec.dll.html`, `DiscordSetup.exe`, `svhost.exe`, `wildclient.dll`,
  `JournalTrace.exe`, `JournalTrace (1).exe`, `iTunesHelper.exe`, `top 1.exe`, `start.dll`, `vec (1).dll`; may sit in
  `ProcessHacker\plugins\`; injected into Notepad, Telegram, browsers, ProcessHacker; Java 8 on LabyMod3/Forge/Vanilla.
- p78 ("zero hitboxes"): disguised as `ShulkerBoxTooltip_1_16.jar`.
- Cleaners/hiders: `shellbag_analyzer_cleaner.exe`, `shellbag_analyzer_cleaner.ini`, folder `ShellBag Backups Day=…`,
  `SHELLBAG_ANALYZER_CLEANER.EXE-CA261144.pf` (p21); `USBOblivion.exe` (p5); WiseFolderHider signed by `Lespeed Technology` (p6).
- X-ray packs (p63): `assets/minecraft/models/block/xray*.json` (`xray_top.json`, `xray_all.json`…); text
  `Copyright 2018 Filmjolk David Grindholmen`. Config extensions `.celka`, `.wex`, `.akr`.

**Exact file sizes (bytes), with the guide's extension constraint:**

| Size | Ext | Meaning | Page |
|---|---|---|---|
| 7204864 | .dll | autobuy | p6 |
| 9332326 | .dll | old autobuy | p6 |
| 9400174 | any | mp3 hitboxes | p6, p63 |
| 1613824, 1499136, 1488896 | .dll/.jar | hitboxes | p6 |
| 10071288 | .exe | WiseFolderHider | p6 |
| 831424 | .exe | fake lag | p51 |
| 824320, 743424, 1767424 | .exe | Avalon | p75 |
| 18126848 | .exe | string cleaner | p77 |
| 14720 | .dll | vec.dll | p78 |
| 1421 (unit unclear) | .jar | zero hitboxes | p78 |

- Exclusions: .dll of 1464 KB and 1576 KB in `C:\Windows\WinSxS` and `System32` (p6); `mspaint.exe` 726 KB in SysWOW64/WinSxS (p76).
- Doomsday loader: .jar 2000–4000 KB containing `mod_d` (p6). Cortex: .exe 16000–19000 KB with empty version info (p50).
- javaw loaded/unloaded module sizes (Process Hacker "Size", p25): 8.95 MB hitboxes, 8.9 MB `auto_buy.dll`, 1.54 MB hitboxes, 1.43 MB
  `dauntiblyat.dll`, 1.42 MB hitboxes; `C_1249.dll` 1.43 MB (p26). These match the p6 file sizes: 9400174 ≈ 8.96 MB,
  9332326 ≈ 8.90 MB, 1613824 ≈ 1.54 MB, 1499136 ≈ 1.43 MB, 1488896 ≈ 1.42 MB.

**Vanilla client.jar sizes (p10; prefer Mojang sha1):** 1.16–1.16.1 17 083 KB · 1.16.2–1.16.3 17 096 · 1.16.4–1.16.5 17 136 ·
1.17 19 079 · 1.17.1 19 089 · 1.18 19 569 · 1.18.1 19 573 · 1.18.2 19 785 · 1.19 20 960 · 1.19.1 21 137 · 1.19.2 21 138 ·
1.19.3 22 173 · 1.19.4 22 927 · 1.20 22 489 · 1.20.1 22 490 · 1.20.2 22 643 KB.

**javaw memory strings (p27, p63, p64–67).** "Safe" = distinctive enough for an automatic verdict; "count/context" = needs a
threshold or a co-occurring hit.
- Safe:
  - Under `ASM:` lines: `bushroot`, `ALLATORIxDEMO`; class markers `me.bushroot.hb.Modules.Hitbox`,
    `de.xyndra.entity_xray.EntityListener`, `net.doctorfyro.elytraswapperforge` (p27).
  - Doomsday (20.01.2025) `sMS`EqNZ_U`, `DniuE^qJNEV`; Blessed (20.01.2025) `212.113.106.115`, `{qZ<Dq` (p64).
  - TROXILL (03.12.2024) (p65): Free `YXA[X^]A[X]Y[YYZ`, `q^l;gd@Q`, `3YT,<2`; Legit `YA[AXAXAX[`, `ruwxvuvyzyz}||}~`, `troxil`,
    `51.38.144.18`; Beta `net/minecraft/client/renderer/RenderState$$Lambda+0x000001e7d29d9930` (volatile lambda address; not alone).
  - `stubborn.website` (MP3/PNG hitbox, p63, p65); `chs/Main`, `chs/MM`, `chs/EH` (inject hitboxes);
    `net.minecraftforge.ASMEventHandler.31.wait(long, int)`; `chs/90` (AUTOBUY V2); `BaoBab:` (LabyMod hitboxes) (p66).
  - DREAMPOOL `dreampool`, `TriggerBOT` (free), `forge.commons.` (premium, also in ASM) (p66).
  - `ZDCoder` (Lunar cheat), `radioegor146` (any jar→dll converter), `by.kayn` (hitbox/griefing mods incl. "zero hits", p78),
    `sjuuOiqotmus` (paste) (p67); `vec.dll` (p78).
- Count/context:
  - Pipe runs `|||||||||||||||||||||||||||||` in ASM lines (≥20 consecutive) (p27).
  - `allatori` ("one string possible, many = ban", p66); `magicthein` ("many `magictheinjecting`", p67).
  - `Hitbox:` (VERTZAH, 2–3 hits; also `Reach:`); `chs/Profiller` (Topka hits — "may fire on Topka hitbox/HP display") (p66).
  - `Self Destruct` (Francium; LabyMod exception); `blessed` (Blessed crack Forge 1.16); `Cortex` / `Cortex Client`; `E S P`
    (CortexClient ProstoCraft, exactly "E S P"); `x/mo/c` (Squad Free) (p65).
  - `b/time` (LabyMod hitboxes, exactly) (p66); `aaa` (Fabric 1.16.5 WiseTree etc.; too short — only with another hit) (p67).

**Other process memory strings:** explorer.exe: `PcaClient,MonitorProcess,<path>`, `Parameters list is too long` (red flag)
(p48, p72), `file:///…​.exe` paths (p48), `crtxprd` (string cleaner, p77). svchost (pcasvc, dcomlaunch): `.jar` paths (Doomsday, p49).
String cleaner window text: `.website Cleaner by @Ke3w1k`, `Write process pid:` (p77).

**Registry keys / paths the guide relies on:** `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\dll`
(MRUListEx) and `...\Explorer\RecentDocs\.dll` (p22); `...\Explorer\RecentDocs\.rar`, `HKCU\Software\WinRAR\ArcHistory` (p53);
`...\Explorer\WordWheelQuery` — do NOT flag (p54); services `PcaSvc`, `DPS`, `SysMain`, `EventLog`, `bam` (p18, p75);
`C:\Windows\System32\drivers\etc\hosts` (p37); `%LOCALAPPDATA%\CrashDumps\*.dmp` (p64); `C:\$Recycle.Bin` (p17);
`%USERPROFILE%\.lunarclient\profiles\*\mods` (p14); `Roaming\.tlauncher\legacy\Minecraft\game` (legacy root, p32); log patterns
`Connecting to`, `Setting user:` (p16).
