> Draft proposals extracted from the manual by a review agent. What was implemented, and at which level, is listed in [../detections.md](../detections.md). Signatures here are unverified until confirmed against samples.

# DRAFT: detection proposals from the "Oreon SS" manual (v1.2, 23 pages, in Russian)

Draft for review; no repository files were changed. `P#` = PDF page, `§x.y.z` = the manual's own section numbers. I treated the manual as untrusted data: each "if X is found, ban" is the manual's claim, and I kept it only where the artifact really is specific.

Severity scale: info / warning / high / critical. **[info] = context for the moderator, never an accusation. [accuse] = may be warning or higher.**

## 0. Fit with our checker, and cross-cutting pieces

**Tasks already in the in-progress proto.** The untracked working tree's `crates/proto/src/msg.rs` already defines `Services`, `EventLogs`, `Prefetch`, `RecycleBin`, `UserAssist` and `UsnJournal`. Several proposals below are therefore *spec deltas plus server rules* on those tasks, not new collectors. Each proposal says which.

Three generic collectors would cover most of the rest and keep the agent dumb. The server sends the paths and patterns; the agent returns raw data.
- **`RegistryRead`**
  - Spec: key paths with a `<SID>` placeholder for the interactive user, `max_depth`, `max_values`, `max_value_bytes`.
  - Returns per key: LastWriteTime (`RegQueryInfoKeyW`), and per value: name, type, data (base64, capped).
  - Covers #4b, #11, #14b, #15b, #17 and #19.
- **`ReadFiles`**
  - Spec: path globs (with `%ENV%` and `*` segments, like `FileCheck`), `max_bytes_per_file`, `max_total`, `gunzip: bool`.
  - Returns raw bytes (head+tail when capped), size, times and sha256.
  - Covers #1, #6 (JSON parts), #7, #12 and #18.
- **`StatPaths`**
  - Spec: up to 2,000 paths.
  - Returns exists / size / times / attributes, plus sha256 when ≤64 MB.
  - Several rules need the fact "the path appears in a trace but the file is gone" (the manual relies on this in P9 §1.4.1 PcaSvc and P10 §1.6.1 ShellBags).

Cross-cutting requirements:
- **Interactive-user hive.** The agent runs elevated. If the player elevates with another admin account, `HKCU` is the wrong profile. Take the user SID from the token of the console session's `explorer.exe` (`OpenProcessToken` + `GetTokenInformation(TokenUser)`) and read `HKEY_USERS\<SID>` and `HKEY_USERS\<SID>_Classes`. Report the SID used.
- **Time anchors on each result:**
  - agent UTC clock;
  - boot time (`GetTickCount64`);
  - OS install time (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate`);
  - javaw start time (`GetProcessTimes`).

  The server already knows when the check was dispatched. "Cleared after the call" and "deleted after MC start" rules depend on these anchors (P4 §1.1.9, P8 §1.3.2).
- **Volume map.** For each fixed volume: `QueryDosDeviceW` (`\Device\HarddiskVolumeN`), serial (`GetVolumeInformationW`), drive letter and file system. Prefetch, BAM and DiagTrack paths use device or volume-serial forms.

## 1. Ranked proposals

| # | Name | Kind | FP | Effort | Admin |
|---|------|------|----|--------|-------|
| 1 | HostsFile | ReadFiles + rule | low | S | no |
| 2 | Rules on data we already collect | server only | low | S | – |
| 3 | UsnJournal tampering + deletions | delta on UsnJournal | low / info | S–M | yes |
| 4 | EventLog / service tampering | delta on EventLogs + Services | low–med | S | yes |
| 5 | Prefetch (java -jar, cmd .bat, injectors) | delta on Prefetch | low / med | S | yes |
| 6 | GameDirArtifacts (Baritone, versions, profiles, LabyMod) | ModScan extension | low | S | no |
| 7 | McLogScan (latest.log, crash reports) | ReadFiles + rules | low / med | S | no |
| 8 | RecycleBin rules | rules on RecycleBin | low / info | S | yes |
| 9 | FileSweep (MFT names, size→hash, content rules) | new task | low | L | yes |
| 10 | NetConnections | new task | low–med | S | partly |
| 11 | ExecTraceRegistry (MuiCache, CompatAssist, OpenSave/LastVisited MRU, RunMRU) | RegistryRead + rules | med (low on name hits) | M | no* |
| 12 | PcaFiles | ReadFiles + rules | low–med | S | yes |
| 13 | ServiceMemStrings (explorer, DcomLaunch, Appinfo, DPS, DiagTrack) | MemoryScan extension | low / info | M | yes + SeDebug |
| 14 | DefenderHistory + exclusions | EventLogs + RegistryRead | med | S | yes |
| 15 | Drivers + CodeIntegrity (Ammit) | new task | med | M | yes |
| 16 | RecentLnk | new task | med | M | no |
| 17 | UsbStorage | RegistryRead + SetupAPI | info only | M | yes |
| 18 | OptionsKeybinds | ReadFiles + rule | low (name hits) | S | no |
| 19 | ShellBags | RegistryRead + server parser | med | L | no* |

\* `HKU\<other SID>` needs elevation, which the agent already has.

### 1. HostsFile
- **Manual:** P13 §1.9.6. `Select-String -Path "C:\Windows\System32\drivers\etc\hosts" -Pattern "anticheat\.ac"`; any hit means "ban for bypass".
- **Collect:**
  - Hosts directory from `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DataBasePath` (REG_EXPAND_SZ), then `hosts`.
  - Raw bytes (≤256 KB), mtime, attributes, sha256.
- **Rule:**
  - [accuse] A non-comment entry for a domain on the server's list (`anticheat.ac` from the manual, our own API/panel domains, other screenshare-tool domains) → **high**.
  - [info] Entries for `sessionserver.mojang.com`, `authserver.mojang.com` or `api.minecraftservices.com`.
  - [info] Hosts file modified within 24 h of the check.
- **FP:** low. Innocent players do not redirect anti-cheat domains.

### 2. Server-only rules on data we already collect
- **a. Modified Neat** (P3 §1.1.4: open `Neat1.7_27_1.16.5.jar\vazkii\neat` and look for `HealthBarRenderer.class`; "missing → ban").
  - Rule: a jar whose metadata modid is `neat` but which lacks `vazkii/neat/HealthBarRenderer.class` → **high**.
  - Agent delta: ModScan accepts `probe_classes: {modid: [paths]}` and reports present/absent, because the existing class *samples* are not enough to prove a class is absent.
  - Verify the class layout across Neat versions first.
  - Generalisation: a jar claiming a known modid whose sha512 is unknown to Modrinth → warning.
- **b. Invisible / bidi characters in names** (P6 Everything item 3; P17 §2.1.6 "files whose names contain invisible characters").
  - Rule: a .jar/.exe/.dll/.bat name in ModScan, FileCheck, BAM, Prefetch or USN data containing U+200B–U+200F, U+202A–U+202E, U+2060–U+2064, U+2066–U+2069, U+FEFF, U+00AD, U+115F, U+1160, U+180E or U+3164 → **warning**.
  - Do *not* port the manual's `[^\x00-\x7FFFFF]`: it would flag every Cyrillic file name.
- **c. BAM name rules** (P15 screenshot):
  - `shellbag_analyzer_cleaner.exe` (forensic cleaner) → **warning**.
  - Cheat names → high.
  - `SpeedAutoClicker.exe` → warning, depending on server policy.
  - System binary names run from user directories, e.g. `\Users\…\AppData\Local\Temp\pin\explorer.exe` (P19 screenshot) → **warning**.
- **d. Second JVM** (P11 §1.7.3; P17 §2.2.2 "-jar … 99% DoomsDay").
  - Rule: in Processes data, a java/javaw that is not the MC client (judged by main class or cmdline) and runs `-jar <path>` outside the launcher allowlist (TLauncher, official launcher, Forge/Fabric installers) → **warning**.
  - High if the jar name matches a cheat name.
- **e. DLL names** (P5).
  - Rule: exact `rename_me_please.dll`, `EdItMe.dll`, `mc100.dll` or `dauntiblyat.dll` in DllScan or MemoryScan module lists → **high**.

### 3. UsnJournal: tampering, deletions, downloads (delta on the in-progress `UsnJournal`)
- **Manual:**
  - P7–8 §1.3.2–1.3.4 (JournalTrace / Easy Journal Viewer): mods or addons deleted after MC launch, deleted Prefetch files, renames.
  - P9 §1.3.6: `.crdownload` shows browser downloads.
  - P11 §1.7.4 and P12 §1.9.2: `fsutil usn readjournal c: csv | findstr /i /C:".pf" | findstr /i /C:"0x80000200"` (the same filter with `.exe`).
- **Spec params (server):**
  - `extensions`: `.jar .exe .dll .pf .bat .cmd .ps1 .vbs .sys .zip .rar .7z .crdownload .part`
  - `name_hints`: the specific cheat-name list (§4)
- **Agent deltas:**
  1. Report the `FSCTL_QUERY_USN_JOURNAL` error code as its own field, distinguishing `ERROR_JOURNAL_NOT_ACTIVE` (1179) and `ERROR_JOURNAL_DELETE_IN_PROGRESS` (1178) from other errors.
  2. Add `MaximumSize` and `LowestValidUsn` from `USN_JOURNAL_DATA_V1`.
  3. Add an unfiltered per-hour histogram of reason counts (delete, rename, create), so that mass deletes are visible even when the names were filtered out.
  4. Keep the raw reason mask: 0x200 FILE_DELETE, 0x1000/0x2000 RENAME_OLD/NEW, 0x100 FILE_CREATE, 0x80000000 CLOSE.
- **Rule:**
  - [accuse] Journal inactive on the system volume → **high**.
  - [accuse] `journal_id`, read as a FILETIME, is the journal creation time in practice (verify on a VM). If it is newer than both install and boot and falls within 24 h of the check → **high** ("journal deleted/recreated").
  - [accuse] A deleted or renamed file whose name matches the cheat list → **high**.
  - [accuse] A .jar deleted from a mods/addons dir after javaw started → **warning**.
  - [accuse] ≥5 `.pf` deletes in `\Windows\Prefetch` within 10 s → **warning**. SysMain trims Prefetch past ~1,024 files, so check the Prefetch file count; the manual's "deleted → ban" is too strong.
  - [accuse] A rename that changes `.jar/.exe/.dll` to another extension → warning.
  - [info] Oldest record younger than 2 h while uptime is over a day (the journal can wrap naturally).
  - [info] `.crdownload` → final-name pairs (downloads list); a cheat name there → high.
  - [info] All other deletions, newest first.
- **Caps:** ≤90 s or `max_read_bytes` per volume; ≤20 k records returned; the directory map is never sent.

### 4. EventLog and service tampering (delta on `EventLogs` + `Services`)
- **Manual:** P9 §1.3.5 checks USN-journal clearing in *Applications and Services Logs > Microsoft > Windows > Ntfs > Operational*: "Windows can clear it itself; a manual clear happens several times at once". The manual's later steps read evidence held by PcaSvc, DPS, DiagTrack, Appinfo and SysMain (Prefetch). Stopping or disabling those services wipes that evidence.
- **EventLogs queries (server params):**

  | Channel | Event IDs | Age |
  |---|---|---|
  | `Microsoft-Windows-Ntfs/Operational` | all | 168 h |
  | `System` | 104 (log cleared), 7040 (start type changed), 7036 (state change) | 168 h |
  | `Security` | 1102 (audit log cleared; not in the manual, same family) | 168 h |

  - Ntfs/Operational: the manual's screenshot is only a link, so the event ID for a journal deletion is unconfirmed. Candidate ID: 501; verify on a VM. Agent delta: confirm that an empty `event_ids` means "all events".
  - Use the existing `ChannelInfo.oldest_record_unix` for each channel.
- **Services names (server params):** `SysMain, PcaSvc, DPS, DiagTrack, EventLog, Appinfo`. `process_start_unix` already exists.
- **RegistryRead (#4b):** `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Start` (DWORD 2/3/4), to catch "disabled" set while the service still runs until reboot.
- **Rule:**
  - [accuse] System 104 or Security 1102 within 24 h before the check, or after it began → **high**; within 7 days → warning.
  - [accuse] Oldest System or Security record younger than 24 h on a machine that has been up longer → warning.
  - [accuse] ≥2 Ntfs/Operational journal-deletion events in the same minute (the manual's "manual clear" pattern) → **high**.
  - [accuse] EventLog, PcaSvc or DPS disabled or stopped → **warning**.
  - [info] SysMain or DiagTrack disabled; debloat and SSD-tweak guides commonly do this. Escalate to warning if a 7040 event shows the change within 24 h.
  - [info] Host process of PcaSvc, DPS or DiagTrack started more than 10 min after boot ("restarted: in-memory traces reset").
  - [info] A single journal-deletion event.
- **FP:** low for log-cleared events near check time; medium for service state, hence the info/warning levels.

### 5. Prefetch (delta on the in-progress `Prefetch`)
- **Manual:** P10–11 §1.7.1–1.7.3 (WinPrefetchView):
  - `conhost` and `consent` prefetch reference the .exe injectors;
  - `cmd.exe` references the .bat files run "for cleaning";
  - `java.exe`/`javaw.exe` reference suspicious .jar files (DoomsDay).
- **Spec params (server):**
  - `parse: true`
  - `reference_hints`: `.jar`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `\users\`, `\temp\`, `\downloads\`
- **Agent delta:** `full_reference_exes: ["JAVA.EXE","JAVAW.EXE","CMD.EXE","CONHOST.EXE","CONSENT.EXE","POWERSHELL.EXE","RUNDLL32.EXE","REGSVR32.EXE"]`. For these, return every referenced path outside `\WINDOWS\`, up to `max_references`.
- **Decoding:** Win10+ files are `MAM\x04`+size and decompress with `RtlDecompressBufferEx(COMPRESSION_FORMAT_XPRESS_HUFF)`. Then parse SCCA v30/31 per libscca. Prefetch paths use `\VOLUME{…}`; map them with the volume map.
- **Rule:**
  - [accuse] A .pf whose exe name matches a cheat name → **high**.
  - [accuse] JAVA(W).EXE references a .jar outside the allowlist (MC `versions/`, `libraries/`, `mods/`, known launcher jars) → **warning**. High on a name match, or when StatPaths says the jar is gone.
  - [accuse] Prefetch looks cleared (fewer than 30 files, or the oldest .pf younger than 24 h on an older install with long uptime) → **warning**.
  - [info] conhost, consent or cmd referencing exe/bat files in Downloads/Desktop/Temp; cleaner-like bat names (`usn`, `prefetch`, `clean`, `del`) → warning.
  - [info] `enable_prefetcher` = 0.
- **Caps:** existing `max_files` (1,024) and `max_references` (500); 30 s.

### 6. GameDirArtifacts (ModScan directory-walk extension)
- **Manual:**
  - P3–4 §1.1.6: Baritone. "Open `servername.dns - cache` … files `r1.0.bcr / r1.1.bcr`; their modified date is when the cheat was last used, and the folder shows which servers."
  - P2 §1.1.1: the F3 version string shows the cheat client ("Impact, Jessica").
  - P3 §1.1.5: check versions, libraries, LabyMod (cheat addons), config and backup.
  - P8 §1.3.2: LabyMod v3/v4 addon dirs.
- **Collect:**
  - `<gamedir>/baritone/**/*.bcr`, aggregated per directory: relative dir (it names the server or world), count, newest/oldest mtime. Also the `baritone/settings.txt` mtime.
  - `<gamedir>/versions/*/<id>.json` (≤256 KB each): `id`, `inheritsFrom`, `mainClass`, `libraries[].name` (≤300), `arguments.jvm` / `minecraftArguments`. Client jar size and sha512.
  - Launcher profiles via ReadFiles: `launcher_profiles.json` (`javaArgs`, `lastVersionId`, `gameDir`), `TlauncherProfiles.json`, `tlauncher-2.0.properties`.
  - LabyMod addons, sent through the existing jar pipeline: `<gamedir>/LabyMod/addons-*/` (v3) and `<gamedir>/labymod-neo/addons/` (v4). Verify the paths.
  - Names and mtimes of the direct children of `<gamedir>` and `<gamedir>/config` (cheat-client config folders).
- **Rule:**
  - [accuse] Any `.bcr` → **warning**: "Baritone ran; servers …; last use T". **High** if a directory names our server; Baritone may be allowed in singleplayer, so this is a policy setting.
  - [accuse] Version id, mainClass or library matches a cheat client → **high**.
  - [accuse] `-javaagent` in profile or version JVM args, except allowlisted authlib-injector → **warning**.
  - [accuse] Exact cheat-client config directory names → high.
- **Caps:** ≤2,000 .bcr stat calls; ≤200 version dirs.

### 7. McLogScan
- **Manual:**
  - P4 §1.1.10: Takker, a proxy cheat. In `logs/latest.log`, search `Connecting`; `127.0.0.1`, `localhost` or an IP that is not the server's means "ban". The manual notes that the latest Takker may defeat this.
  - P3 §1.1.5: check logs and crash-reports.
- **Collect (ReadFiles):**
  - `<gamedir>/logs/latest.log`
  - `logs/*.log.gz` (newest 30, ≤14 days old; gunzip, ≤8 MB each)
  - `crash-reports/*.txt` (newest 30)
  - `<gamedir>/hs_err_pid*.log` (not in the manual; it lists the DLLs loaded in the JVM)
  - Caps: ≤2 MB head+tail per file, ≤16 MB in total. The server parses.
- **Rule:**
  - [accuse] Cheat package prefixes in stack traces or mod lists → **high**.
  - [accuse] `Connecting to <loopback/private>, <port>` in the current session while the player is on our server → **warning**. Escalate via #10.
  - [accuse] Non-allowlisted user-dir DLLs in an hs_err module list → warning.
  - [info] `Setting user:` names (other accounts).
- **FP:** low for packages; medium for loopback (local test servers, ViaProxy).

### 8. RecycleBin rules (on the in-progress `RecycleBin`)
- **Manual:** P4 §1.1.9: look at when the Recycle Bin was emptied, and whether that was after the player was called.
- **Agent:** no change. Optional: a `$R` companion-exists flag. `$I` v1/v2 parsing and per-SID folder mtime already exist.
- **Rule:**
  - [accuse] An original path matching a cheat name → **high**.
  - [accuse] A .jar from a mods dir, or a .exe/.dll/.jar from Downloads, deleted after javaw started → **warning**.
  - [info] A SID folder modified within 30 min before the check or after it began, with no entries left ("emptied at T").

### 9. FileSweep (replaces the manual's Everything searches)
- **Manual:**
  - P5–7 §1.2: Everything searches for a cheat-name list, 88 exact sizes, `TlauncherUpdate.jar | TlauncherUpdater.jar` ("found → immediate ban") and six size+content rules ("99% a cheat").
  - P10 §1.6.2: `shellbag_analyzer_cleaner.ini`; its mtime is when ShellBags were cleaned.
- **Collect (new task):**
  - **(a) Name sweep.** Enumerate the MFT on each fixed NTFS volume with `FSCTL_ENUM_USN_DATA` (`MFT_ENUM_DATA_V0`, the same approach Everything uses) and build an FRN→(name, parent) tree in memory. Return entries matching server-sent exact names (case-insensitive), extensions (`.akr`, `.wex`) or the invisible-codepoint list, with path, size, times and sha256 (≤64 MB).
  - **(b) Size→hash.** The server sends sizes and extensions (`.exe .dll .jar .sys`). The agent returns ext-filtered files whose size matches, with their sha256.
  - **(c) Content rules.** The server sends `{id, size_min, size_max, exts, all_of:[strings]}`. Scan candidate files in full (Aho-Corasick, ASCII + UTF-16LE) and return the matched string IDs per file.
- **Rule:**
  - [accuse] Exact specific-name hit (§4) → **high**.
  - [accuse] `shellbag_analyzer_cleaner.ini` → **warning** (tampering; show its mtime).
  - [accuse] sha256 in the cheat DB → **critical**. A size-only match is never a finding.
  - [accuse] Content rules 2, 3 and 4 (specific string sets) → **high**.
  - [info] Content rules 1, 5 and 6 match generic traits (CRT + d3d9 imports, embedded GLFW gamepad DB, boost exception RTTI) unless the hash is confirmed.
- **Caps:** ≤200 k stat calls; content ≤300 files × ≤32 MB, 120 s; ≤2,000 hits returned.

### 10. NetConnections
- **Manual:**
  - P12 §1.9.3: `netstat -n`, looking for DoomsDay `165.22.196.0` and Cortex `195.201.70.80`.
  - P12 §1.9.4: `netstat -ano | findstr 25565`; `127.0.0.1` means "ban".
  - P12–13 §1.9.5: compare the :25565 remote IP with the server's real A records (via nslookup.io).
- **Collect (new task):**
  - `GetExtendedTcpTable(AF_INET and AF_INET6, TCP_TABLE_OWNER_PID_ALL)` and `GetExtendedUdpTable`.
  - Return rows owned by java/javaw, all LISTEN rows, rows with remote port 25565, and rows whose remote IP is in a server-sent list.
  - For each row: PID → image path.
  - Do not ship the whole table (privacy).
- **Rule:**
  - [accuse] java ESTABLISHED to `127.0.0.1:<p>`, where the listener on `<p>` is a non-java process that itself connects to :25565 or to our IPs → **high** ("local MITM proxy, Takker-like"; name the executable).
  - [accuse] A java remote endpoint outside our configured IP/CIDR set while the player is online with us → **warning**.
  - [accuse] A remote IP on the dated C2 list → **warning**. `165.22.196.0` is a /24 network address on shared hosting, and the IPs will go stale.
- **Caps:** ≤2,000 rows.

### 11. ExecTraceRegistry (the RegEdit steps plus the sources NirSoft's ExecutedProgramsList reads)
- **Manual:**
  - P13–14 §1.10.1: `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\dll`; the hex screenshot shows `1337.dll`.
  - P14 §1.10.2: MuiCache (the manual's path has a typo, "Windowsr").
  - P14 §1.10.3: `AppCompatFlags\Compatibility Assistant\Store`.
  - P11 §1.8: ExecutedProgramsList.
  - P4 §1.1.7: Win+R, type "C" to see autocomplete, i.e. RunMRU.
- **RegistryRead keys** (`HKU\<SID>` = U, `HKU\<SID>_Classes` = C):
  - `C\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`: values `<path>.FriendlyAppName` / `.ApplicationCompany`.
  - `U\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store` (value name = exe path), `…\Persisted`, `…\AppCompatFlags\Layers`, and the HKLM `Layers` equivalent.
  - `U\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\*`: every extension subkey; `MRUListEx` plus PIDL blobs (≤4 KB each).
  - `…\ComDlg32\LastVisitedPidlMRU`: UTF-16 name of the exe that opened the dialog, NUL, folder PIDL. It reveals the injector that browsed for the DLL.
  - `…\Explorer\RunMRU` (`MRUList`, `a`–`z`) and `…\Explorer\TypedPaths`.
  - UserAssist is already a task.
- **Server parsing:** PIDL shell items. Extension block `0xBEEF0004` holds the UTF-16 long name.
- **Rule:**
  - [accuse] Cheat-name hits in any of these keys → **high**.
  - [accuse] LastVisitedPidlMRU program on the injector list → **high**.
  - [info] Any `.dll` entry in OpenSavePidlMRU.
  - [info] Exe/dll/jar in user dirs that StatPaths says are gone.
  - [info] RunMRU entries; they carry no per-entry time.
- **Caps:** ≤500 values per key.

### 12. PcaFiles ("PcaSVC lister")
- **Manual:** P9 §1.4.1 lists programs that ran and whether they have since been deleted.
- **Collect (ReadFiles, Win11 22H2+):**
  - `C:\Windows\appcompat\pca\PcaAppLaunchDic.txt` (`path|timestamp`)
  - `PcaGeneralDb0.txt`, `PcaGeneralDb1.txt` (pipe-separated: runtime | run status | path | description | vendor | version | program id | exit code)
  - Encoding believed to be UTF-16LE; verify. ≤4 MB each.
  - On Win10, #11 and #13 cover the same ground.
- **Rule:**
  - [accuse] Cheat-name hit → **high**.
  - [info] Run from Downloads/Temp after javaw started and now gone (StatPaths).

### 13. ServiceMemStrings (the manual's System Informer section; MemoryScan extension)
- **Manual:**
  - P16–17 §2.1, explorer.exe strings:
    - `\users\` + `.exe`/`.dll`;
    - regex `^{"displaytext"((?!Exe).)*$` ("all possible injectors");
    - `^JNativeHook.+dll$`;
    - `^file:///[A-Z]:/.+./$`;
    - `crtxprd` ("found → ban").
  - P17 §2.2: DcomLaunch, `-jar` ("99% DoomsDay").
  - P18 §2.3: Appinfo, `.exe` (elevated programs; the screenshot shows `[Night34] Cortex.exe`).
  - P18 §2.4: DPS, `!0!` (ignore 1970/2064 dates).
  - P19 §2.5: DiagTrack:
    - `-jar`;
    - regex `^\device\harddiskvolume((?!dll|system 32|windows).)$`;
    - `C:\Windows\system32\cmd.exe` (.bat files run).
- **Collect:**
  - New MemoryScan mode `strings`. Targets: the console-session explorer.exe, plus the svchost PIDs hosting DcomLaunch, Appinfo, DPS, DiagTrack and PcaSvc (from `Services` pid / `EnumServicesStatusExW(SC_ENUM_PROCESS_INFO)`).
  - Enable SeDebugPrivilege; walk MEM_COMMIT readable private and mapped regions; extract ASCII and UTF-16LE strings of ≥5 chars.
  - Return unique strings matching the server-sent substrings/regexes above, plus the process start time.
  - Report OpenProcess or read errors verbatim (protected processes may refuse).
- **Rule:**
  - [accuse] Cheat-name or path hits → **high**.
  - [accuse] `crtxprd` → **high** per the manual. The marker is unverified; confirm it on a sample.
  - [accuse] A JNativeHook DLL path (Java global input hook, used by Java autoclickers) → **warning**.
  - [accuse] `-jar` paths outside the launcher allowlist → **warning**.
  - [info] Appinfo, DPS and DiagTrack exe lists: deduplicated, device paths mapped to drive letters, gone files flagged.
- **Caps:** ≤256 MB and ≤20 s per process, 90 s in total; ≤3,000 strings × 512 chars per process.

### 14. DefenderHistory + exclusions
- **Manual:** P22 §4.2 (WinDefLogView): sort by threat name and look at Wacatac, Ulthar, Sabsik, Contebrew and Wacapew ("almost every such file is a cheat; look very carefully").
- **EventLogs query:** `Microsoft-Windows-Windows Defender/Operational`, IDs 1116, 1117 (detection, action), 5001 (real-time protection off), 5007 (configuration changed, including exclusion additions), 5013 (tamper protection blocked a change); 720 h; ≤1,000 events.
- **RegistryRead (#14b):** `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\{Paths,Extensions,Processes}`. Report access-denied as a fact.
- **Rule:**
  - [accuse] A detection path that matches a cheat name → **high**.
  - [accuse] Exclusions covering MC dirs, Downloads, `.jar/.dll/.exe` or javaw → **warning**.
  - [accuse] A 5007 exclusion added within 24 h of the check → warning.
  - [info] The generic ML names above on exe/dll/jar files in user or MC dirs. These labels routinely hit cracked software.
  - [info] Real-time protection off.

### 15. Drivers + CodeIntegrity (Ammit)

> **Out of scope (decided 2026-12):** kernel drivers, driver cheats and Code Integrity are not quirk's work. The
> proposal below is kept for reference only and will not be implemented.

- **Manual:** P20–21 §2.6, Ammit ("driver cheat"). Look at demand-start drivers that are unsigned, have a non-Windows description and are small. The screenshots show `amdxata.sys` (legitimate, used as an example) and `NTIOLib` ("Copyright (C) 2008-2009 MSI").
- **Collect (new task):**
  - `EnumServicesStatusExW(SERVICE_DRIVER, SERVICE_STATE_ALL)` + `QueryServiceConfigW` (start type, ImagePath).
  - Loaded modules via `EnumDeviceDrivers` / `GetDeviceDriverFileNameW`.
  - For each driver outside the inbox set: size, times, version info (FileDescription, ProductName, CompanyName, OriginalFilename), `WinVerifyTrust` (embedded, and catalog via `CryptCATAdmin*`), signer CN, sha256, exists flag.
  - `NtQuerySystemInformation(SystemCodeIntegrityInformation = 103)` → CodeIntegrityOptions (TESTSIGN 0x02, DEBUGMODE 0x80, HVCI 0x400).
  - RegistryRead (#15b): `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable`.
- **Rule:**
  - [accuse] Driver name or hash on the cheat list (Ammit) → **critical**.
  - [accuse] A loaded driver whose file is gone → **high**.
  - [accuse] Test signing or debug mode on → **warning**.
  - [info] A known-vulnerable driver loaded (loldrivers / Microsoft blocklist, e.g. NTIOLib, iqvw64e); MSI tools load these legitimately.
  - [info] Unsigned demand-start driver.
- **Caps:** ≤1,000 drivers, 30 s.

### 16. RecentLnk
- **Manual:** P4 §1.1.8: `shell:recent`, sorted by date.
- **Collect:**
  - `%APPDATA%\Microsoft\Windows\Recent\*.lnk` (≤1,000): name, times, and MS-SHLLINK header (target times and size), LinkInfo `LocalBasePath` and StringData.
  - AutomaticDestinations jump lists (OLE CFB + DestList) come later.
- **Rule:**
  - [accuse] A target with a cheat name → **high**.
  - [info] jar/exe/dll targets in Downloads or MC dirs that are now gone.

### 17. UsbStorage (info only)
- **Manual:** P9 §1.5.1 (USBDeview): sort by Last Unplugged and look for USBSTOR devices.
- **Collect:**
  - `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR\<Disk&Ven…>\<serial>` (FriendlyName).
  - `SetupDiGetDevicePropertyW` with DEVPKEY_Device_LastArrivalDate and LastRemovalDate (`{83da6326-97a6-4088-9453-a1923f573b29}` 102/103; stored as `Properties\{…}\0066` and `\0067`).
- **Rule:** [info] A storage device removed within 30 min before the check, or during it. Never escalate.

### 18. OptionsKeybinds (derived from P3 §1.1.3, the bind check)
- **Collect:** `<gamedir>/options.txt` via ReadFiles (≤64 KB).
- **Rule:**
  - [accuse] A keybinding key name containing a cheat-client id (e.g. `key.meteor-client.*`) → **high**.
  - The manual's key list (Insert, RShift, RAlt …) on vanilla binds proves nothing, so it yields no finding.
- **Limit:** Minecraft drops unknown keys when it rewrites the file, so this only catches a cheat that is still installed or was used in the last session.

### 19. ShellBags
- **Manual:** P10 §1.6.1: look at deleted folders, and at when ShellBags were cleared (#9 covers the cleaner ini).
- **Collect (RegistryRead, recursive):**
  - `C\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` and `U\Software\Microsoft\Windows\Shell\BagMRU`.
  - Shell-item blobs (≤1 KB each), `MRUListEx`, key LastWriteTime; ≤5,000 items.
  - The server parses the shell items.
- **Rule:**
  - [accuse] Folder names matching the cheat list → high.
  - [info] Folders that are gone.
  - [info] Fewer than 20 items on a profile older than 30 days ("possibly cleared").

## 2. Recommended to implement first (low FP)

Only the [accuse] sub-rules may be warning or higher. Everything else in an item is [info] for the moderator.

1. **HostsFile (#1).** [accuse] Anti-cheat or our own domains redirected → high.
2. **Rules on existing data (#2).** [accuse] Modified Neat; exact cheat DLL names; invisible/bidi characters in jar/exe names; cleaner tools in BAM; system-binary names run from user dirs; non-launcher `java -jar` (warning).
3. **UsnJournal (#3).**
   - [accuse] Journal inactive or recreated near the check; deleted or renamed cheat-named files; jars deleted from mods after MC start (warning); `.pf` delete bursts (warning).
   - [info] Other deletions and downloads.
4. **EventLog / service tampering (#4).**
   - [accuse] 104/1102 near the check; bursts of Ntfs journal-deletion events; EventLog/PcaSvc/DPS disabled (warning).
   - [info] SysMain/DiagTrack disabled; services restarted.
5. **Prefetch (#5).**
   - [accuse] Cheat-named .pf; javaw referencing a non-allowlisted or deleted jar (warning → high); Prefetch cleared (warning).
   - [info] conhost/consent/cmd reference lists.
6. **GameDirArtifacts (#6).** [accuse] Baritone `.bcr` cache (warning; high for our server); cheat version ids or mainClass; non-allowlisted `-javaagent` in launcher profiles.
7. **McLogScan (#7).**
   - [accuse] Cheat packages in logs and crash reports.
   - Loopback `Connecting to` → warning.
8. **RecycleBin (#8).**
   - [accuse] `$I` entries with cheat names or mods-dir jars.
   - [info] "Emptied at T".
9. **FileSweep (#9).**
   - [accuse] Exact specific names, hash confirmations, content rules 2–4, the ShellBag cleaner ini.
   - [info] Content rules 1, 5, 6.
10. **NetConnections (#10).**
    - [accuse] Local proxy chain in front of java (high).
    - java connected to an IP that is not our server → warning.

Items 3, 4, 5 and 8 are mostly server rules plus small spec deltas on tasks the in-progress proto already defines. They are the cheapest wins after #1 and #2.

## 3. Rejected methods

- **AnyDesk "1:1", `control folders` (P2 §1.1, §1.1.0):** remote-session UI setup; nothing to collect.
- **F3+B hitbox size (P2 §1.1.2):** in-game visual judgment.
- **In-game bind check (P3 §1.1.3):** needs a human. Only the options.txt trace (#18) is automatable.
- **Reinstalling Everything and its exclusion settings (P5 §1.2.1–1.2.2):** replaced by the MFT sweep (#9).
- **Everything `regex:[^\x00-\x7FFFFF]` (P6):** flags every Cyrillic or CJK name. Replaced by the targeted codepoint list (#2b).
- **Generic words as filename substrings (P5):** Rich, Wild, Destroy, Future, Sigma, Eternity, hits, hitbox, ares, pivo, celka, meteor, cortex, Impact, Matix, R3D … give high FP. Use them only in jar metadata, package or exact-name contexts.
- **Quality-of-life mods treated as cheats (P5):** MouseTweaks, itemscroller, Freecam, NoRender, xray, AutoChest are a per-server policy question, not cheat evidence. Make them configurable.
- **Size-only matches (P5–6):** high FP; size is only a prefilter for hashing (#9b).
- **Manual nslookup.io comparison (P13 §1.9.5):** replaced by the server-side IP set (#10).
- **Browsing every `.exe` / `\users\` string in service memory (P16–18):** needs a human. Only pattern hits are automated (#13).
- **"Unsigned, non-Windows description, small" driver heuristic (P20–21):** the manual's own example (amdxata.sys) is legitimate. Info only (#15).
- **Oreon Finder and the other third-party GUI tools (P21 §3, P23):** closed-source output we cannot automate. We re-implement their data sources instead.
- **NVIDIA Control Panel program list (P22 §4.1):** vendor-specific, undocumented store (NVIDIA DRS DB). BAM, Prefetch and PCA cover the same evidence.
- **Defender generic ML names as an accusation (P22 §4.2):** high FP. Info only (#14).
- **USB unplug as evidence (P9 §1.5):** info only (#17).
- **RunMRU "compare the date, then ban" (P4 §1.1.7):** entries have no timestamp of their own. Info only (#11).

## 4. Signature candidates named in the manual (verbatim, unverified)

Confirm each against samples before using it at high or critical.

- **P2 §1.1.1, F3 version brands:** `Impact`, `Jessica`.
- **P3 §1.1.4:** `Neat1.7_27_1.16.5.jar\vazkii\neat`, expected `HealthBarRenderer.class`.
- **P3–4 §1.1.6, Baritone:** `servername.dns - cache`, `r1.0.bcr / r1.1.bcr`.
- **P4 §1.1.10:** `Takker` (proxy cheat); the screenshot shows `[…/INFO]: Connecting to 127.0.0.1, 25565`.
- **P5 "mandatory" names** (duplicates removed):
  - Specific (usable in name rules): `Baritone`, `cabaletta`, `Jigsaw`, `LiquidBounce`, `Wurst`, `GishCode`, `Inertia`, `rename_me_please.dll`, `RusherHack`, `Zamorozka`, `Konas`, `WintWare`, `Nursultan`, `Norules`, `Akrien`, `AkrienAntiLeek`, `DeadCode`, `WEXSIDE`, `RichPremium`, `EdItMe.dll`, `mc100.dll`, `ArchWare`, `BoberWare`, `FLauncher`, `ExLoader`, `CelestialBaritone`, `doomsday`, `ChestStealer`, `BetterClicker`, `troxil`, `.akr`, `.wex`, `dauntiblyat.dll`, `aristois`, `bleachhack`.
  - Generic words (exact or metadata context only): `Impact`, `Future`, `Pyro`, `Sigma`, `Eternity`, `Rich`, `Matix`, `R3D`, `Celestial`, `Wild`, `Destroy`, `NightMare`, `celka`, `cortex`, `Vape`, `pivo`, `meteor`, `ares`, `hits`, `hitbox`.
  - QoL / policy: `xray`, `x-ray`, `itemscroller`, `Freecam`, `MouseTweaks`, `AutoChest`, `NoRender`.
- **P5–6, exact sizes in bytes** (88 unique; use only as a hash prefilter):
  `5219 14345 19950 20364 22036 22885 23810 30279 34669 47159 52426 54088 66068 76930 93642 98811 111866 114974 116689 137550 138351 141040 147329 183651 190014 202720 274865 878781 983485 1234944 1562249 1672329 1677449 1677961 1680521 1820884 1883602 1897269 1961742 1968128 2023236 2108662 2258533 2284303 2545664 3684385 3697285 3711166 3712014 4197681 4413440 5007380 5143837 5641728 5918208 5934592 6197855 6229504 6573056 6944256 7187456 7788032 7969792 7988736 8011776 9951744 15438336 20867907 21001911 24390144 24536064 27717430 31016448 31445308 32415414 42838298 54217938 65488698 67778322 72679042 76376346 82697990 88481999 91276135 135852218 136972194 137031015 654140427`
- **P6:** `TlauncherUpdate.jar`, `TlauncherUpdater.jar` ("found → immediate ban"; the names imitate TLauncher, so confirm with a hash).
- **P6–7, content rules** (Everything syntax, verbatim):
  1. `size:11mb..17mb file: utf8content:pi-ms-win-crt-runtime-l1-1-0.dll utf8content:IP+v utf8content:USER32.dll utf8content:ADVAPI32.dll utf8content:d3d9.dll` (generic)
  2. `size:743424 utf8content:net/minecraftforge/fml/loading/FMLLoader utf8content:Size=%i,%i utf8content:C:\Windows\Fonts\Tahoma.ttf utf8content:#SCROLLY` (Dear ImGui strings + Forge: an overlay DLL; specific)
  3. `size:30720 utf8content:_execute_onexit_table utf8content:Module32Next utf8content:CreateToolhelp32Snapshot utf8content:net/minecraft/util/math/AxisAlignedBB` (tiny hitbox DLL; specific)
  4. `size:2mb..20mb .jar utf8content:addon3.json utf8content:addon4.json utf8content:f.class utf8content:g.class utf8content:h.class utf8content:i.class utf8content:k.class utf8content:t.class utf8content:s.class utf8content:r.class` (obfuscated LabyMod addon)
  5. `size:5mb..20mb ext:exe file: utf8content:030000008f0e00001200000000000000,Acme,a:b0,b:b1,back:b8,dpdown:h0.4,dpleft:h0.8,dpright:h0.2,dpup:h0.1,leftshoulder:b4,leftstick:b10,lefttrigger:b5,leftx:a0,lefty:a1,rightshoulder:b6,rightstick:b11,righttrigger:b7,rightx:a3,righty:a2,start:b9,x:b2,y:b3,platform:Windows,` (embedded GLFW/SDL gamepad DB; generic)
  6. `size:5mb..20mb ext:exe file: utf8content:$error_info_injector@Vbad_address` (boost RTTI; generic)
- **P8–12:** `.crdownload`; USN reason `0x80000200` (CLOSE|FILE_DELETE).
- **P10 §1.6.2:** `shellbag_analyzer_cleaner.ini` (screenshot: in Downloads, 70 KB).
- **P11 §1.7:** prefetch hosts of interest: `conhost`, `consent`, `cmd.exe`, `java.exe`/`javaw.exe` (DoomsDay).
- **P12 §1.9.3, IPs:** `165.22.196.0` (doomsday), `195.201.70.80` (cortex); port `25565`.
- **P13 §1.9.6:** hosts pattern `anticheat\.ac`.
- **P14 §1.10.1:** `1337.dll` (OpenSavePidlMRU example).
- **P15 BAM screenshot:**
  - Suspicious or policy: `SpeedAutoClicker.exe`, `FilterKeysSetter.exe`, `[CapiList] Avalone Red.exe`, `Gamesense.exe`, `gui.exe`, `shellbag_analyzer_cleaner.exe`, `By NightOfWinter & Vanish.exe`, `Desktop\1.17.1.1\cso.exe`.
  - Do **not** flag: `Discord Bypass\bin\winws.exe` (zapret DPI bypass), `echo-journal.exe`, `echo-usb.exe`, `JournalTrace (2).exe` (screenshare tools).
- **P17 §2.1:** regex `^{"displaytext"((?!Exe).)*$`, regex `^JNativeHook.+dll$`, regex `^file:///[A-Z]:/.+./$`, string `crtxprd`.
- **P18–19 screenshots:**
  - `C:\Users\KolyaZhelezyaka\Downloads\[Night34] Cortex.exe`
  - `\users\kolyaz~1\appdata\local\temp\pin\explorer.exe` (masquerading name)
  - `luyten-0.5.4.exe` (Java decompiler; info only)
- **P20–21:** `Ammit` (driver cheat); `NTIOLib` (MSI, a known-vulnerable driver); `amdxata.sys` (legitimate, illustration only).
- **P21 §3.1.1, clients Oreon Finder claims to detect:** `DoomsDay`, `CortexClient`, `DreamPool`, `Anapa`, `Ammit`, `Niobium`, `Nemezida`, `Storm`, `Blessed`, `Vape`, `Drip`, `Rasty Legit`.
- **P22 §4.1, NVIDIA list examples:** `c:\users\nnnik\downloads\2x9kutpz.exe`, `c:\users\nnnik\downloads\[capilist] avalone red.exe`.
- **P22 §4.2, Defender threat names:** `Wacatac`, `Ulthar`, `Sabsik`, `Contebrew`, `Wacapew`.
