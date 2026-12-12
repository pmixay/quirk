# Screenshare manuals: what is not implemented

This compares the two reviewed manuals ([Oreon SS](proposals/oreon-ss.md), [Guide 6.0](proposals/guide-6.0.md)) with
the scanner: [detections.md](detections.md) and the code. About 80 of the manuals' automatable rules, and 25 of the
guide's javaw memory strings, are implemented and are not listed here.

**Fixed while writing this list:**
- An inactive USN journal on the system drive is now a detect (the agent reports error 1179; the old rule looked for
  other text and never fired).
- The guide's Doomsday loader jar is now recognised (see [doomsday.md](doomsday.md)).

**Closed since (December 2026):**
- The guide's remaining javaw memory strings: Troxill `3YT,<2` and `51.38.144.18`, Blessed `212.113.106.115`, DreamPool
  `forge.commons.`, the inject-hitboxes `ASMEventHandler.31.wait(long, int)` line, `by.kayn` and `vec.dll`. Server
  addresses and the six-character Troxill string count as a detect only next to another string of the same client
  (signature groups, as for Doomsday's short strings); alone they are a warning or context.
- Invisible characters: U+00AD, U+115F, U+1160, U+180E, U+3164 and U+FFA0 added. Hangul fillers and the Mongolian
  separator next to letters of their own script, and zero-width joiners inside non-Latin words or emoji, are normal
  and not flagged. Now also checked in the file names of jars in mods folders, in journal names of programs, scripts
  and archives, and in the file type check (warning). Class and package names inside jars are never judged this way.
- Defender 5007: exclusions added within 24 hours of the check (warning; detect for a cheat-named file) and
  exclusions removed shortly before it (warning).

**Out of scope:** kernel drivers, driver cheats and Code Integrity (test signing, vulnerable drivers) are not
quirk's work and are not planned.

## Missing or partial

### USN journal
- Journal health details: error-code field, maximum size, lowest valid USN, per-hour delete and rename histogram.
- Oldest record younger than 2 hours (wrap or tampering): collected, shown only as a stat.
- `.jar`, `.exe` or `.dll` renamed to another extension (warning): not ruled.
- `.crdownload` to final-name pairs (a downloads list): the extension is collected, there is no pairing.
- Logs renamed or redated in `.minecraft\logs`: `.log` and `.gz` are not collected.
- Cortex residue in Temp (names ending in `.O`).
- Full paths of files in deleted folders: shown as "folder unknown"; no "anything under .minecraft, Downloads or Temp"
  filter.

### Event logs and services
- Ntfs/Operational journal-deletion events and the "two within a minute" rule.
- SCM 7034 (service crash) for "restarted with no crash nearby".
- Service `Start` value in the registry (disabled while still running), DelayedAutoStart.
- Appinfo and DiagTrack state changes. The "disabled after a recent 7040" rule works for SysMain only.
- Oldest System or Security record younger than 24 hours on a machine up longer: only within the 30-minute window.
- Player history (warn, then ban on a repeat).
- Defender:
  - 1116/1117 are read for 14 days, not the manuals' 30;
  - 5001 and 5013 are missing;
  - escalation for detections in game or launcher folders, or of banned sizes, is missing.

### Prefetch
- Reference lists of cmd, conhost, consent, powershell, rundll32, regsvr32 and terminals: an exe or bat in a user
  folder, cleaner-like bat names. Only java/javaw references are judged today.
- Java prefetch naming a jar outside launcher and mod folders: a table note, no finding.
- Recomputing the prefetch path hash.

### Registry
- LastVisitedPidlMRU (which program opened the dialog).
- OpenSavePidlMRU and RecentDocs for every extension: only dll, jar, exe and rar are read.
- TypedPaths, Compatibility Assistant\Persisted, AppCompatFlags\Layers.
- WinRAR DialogEditHistory.
- Full shell-item parsing for full paths (needed for "the DLL is in a user folder and now gone").
- Every loaded user hive: only the interactive user's.
- "Traced file is gone" for dialog history, RecentDocs, PCA and UserAssist paths.

### Hosts and network
- Hosts file relocation (`DataBasePath`), "modified within 24 hours", system proxy settings, more protected domains
  (fluddy.com, AnyDesk, the server's own domain).
- Network connections of java: a local MITM proxy, connections to non-server IPs, known C2 addresses, `:25565`.
- Log line "Connecting to" a numeric IP that is not the server: only local proxies are flagged.

### Game folder, logs and mods
- Baritone cache details (per-server folders, last use, settings.txt time): only "baritone folder exists".
- Version folders:
  - cheat names in `libraries[].name`;
  - client jar hash against Mojang's.
- Library folders judged by age (recent: high).
- Cheat-client config folders directly in the game folder and in `config\`.
- `options.txt` keybinds (`key.meteor-client.*`, X-Ray) and resource packs; X-ray resource packs.
- Via mods:
  - ViaFabric, ViaFabricPlus, ViaMCP, ViaRewind and ViaLoader are not listed;
  - "Via only as a server plugin" is not checked.
- Modified Neat (class missing).
- Banned mods named in the guide:
  - Neat, ChunkAnimator, TapeMouse, Sprinting, ViewModel;
  - fake OptiFine, the ShulkerBoxTooltip disguise;
  - list-2 tokens.
- LabyMod addons are scanned as jars; their format is not parsed.
- Rotated logs (`*.log.gz`), `hs_err_pid*.log`, keywords outside chat lines.
- Account names from account files: not read on purpose, because they hold tokens.
- Cheat names in the class path or `-Dminecraft.client.jar`: only `--version` and `--gameDir` are checked.
- A second JVM running `java -jar`: info, the proposal says warning.

### File sweep, sizes and content
- Name sweep of all fixed drives (MFT).
- The 88 exact sizes with hash confirmation. The guide's sizes are only partly used: DLL sizes, and 9400174 only
  together with a magic mismatch.
- Content rules for exe and DLL combinations (FMLLoader/Tahoma, onexit/Toolhelp, GLFW gamepad DB, boost RTTI).
- Big exe without version information (info).
- Authenticode signer and version information of files on disk.
- `Zone.Identifier` download source (Discord CDN, Telegram).
- `TlauncherUpdate.jar`.
- `shellbag_analyzer_cleaner.ini` on disk.

### Memory of other processes
- explorer and the svchosts of DcomLaunch, Appinfo, DPS, DiagTrack and PcaSvc:
  - JNativeHook DLL names;
  - `PcaClient,MonitorProcess` paths;
  - `-jar` paths;
  - DPS `!0!`;
  - the "Write process pid" cleaner window text.
- Random 8 to 12 character exe names in Desktop or Downloads.

### javaw memory strings
- Count or context rules: pipe runs, `Hitbox:` / `Reach:`, `chs/Profiller`, Cortex names, `E S P` and others.

### Collectors that do not exist
- Recent `.lnk` files.
- USB storage history.
- ShellBags.
- Browser downloads (a privacy decision).
- Firewall allowed-apps list.
- NVIDIA application timestamps.
- Crash dumps and WER reports.
- The Recycle Bin `$R` companion file.

### Name lists
- From the Oreon BAM screenshots:
  - FilterKeysSetter, Gamesense, gui.exe, "By NightOfWinter & Vanish";
  - cso.exe, luyten.
- Oreon Finder clients:
  - Anapa, Ammit, Niobium, Nemezida, Storm, Rasty Legit;
  - Jessica, BetterClicker, CelestialBaritone.
- Guide tokens: nodus, arbuz, ghost_client, clean-main, netlimiter, hakari, jessica.
- vec.dll disguise names (`svhost.exe`, `9_.dll`, `start.dll`, `adobe audition.dll`); typo-squats of system names. The
  name `vec.dll` itself, its size and its path in memory are detected.
- "nodus" is a cheat-mod token but not yet a program-name token.
- Defender ML threat names get no special handling (by design they are not an accusation).

## Rejected or deferred in the proposals

- Visual or human checks:
  - remote-desktop setup;
  - F3+B hitboxes, binds in game;
  - screenshots;
  - browsing every string in service memory.
- Third-party GUI tools: Oreon Finder, FluddyChecker, holyjournal, ShellBag Analyzer, USBDeview. The scanner reads
  their data sources instead.
- High false-positive rules:
  - non-ASCII file names;
  - generic words as substrings;
  - size-only matches;
  - Defender ML names as an accusation;
  - hitbox bytecode heuristics;
  - conhost or consent near javaw;
  - chat-log keywords;
  - WordWheelQuery.
- Running the player's files to see what opens: never.
- Quality-of-life mods as a per-server policy: they are a fixed banned-utility warning today.
- Out of scope: kernel drivers and Code Integrity (driver cheats, test signing, vulnerable drivers).
- Deferred:
  - jump lists;
  - AmCache and ShimCache (need raw NTFS or VSS reads);
  - macOS and Linux (on the roadmap).
