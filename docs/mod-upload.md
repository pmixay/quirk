# Mod upload and deep analysis

The mod check identifies most jars by hash (hash DB, moderator overrides, Modrinth, the mod cache). A jar
nobody can identify used to be judged from what the agent reports about it: metadata and a sample of entry
names. Now the agent uploads such jars to the server, which reads their bytes (code, metadata, mixins,
nested jars, native libraries) and reports what it finds in the check. Moderators can run the same
analysis on jars of their own in the panel's **Mod scanner** page.

Code: protocol `crates/proto/src/msg.rs` (`UploadFilesSpec`, `UploadFilesResult`), agent
`crates/agent/src/tasks/upload.rs`, server `server/quirk_server/modcheck/uploads.py` (selection, intake,
storage, stage report), `deep.py` (analysis), `deeprules.py` (rule tables), `zipsafe.py` (zip reader),
`classfile.py` (class file reader), panel endpoints `web/modscan.py`, page in `web/static/panel.js`.

## During a scan

### Which jars are uploaded

The plan's last step, `upload_files` ("Sending unknown mods for analysis"), runs after every forensic step,
so an upload can never delay or block the forensic collection, and the `mod_scan` analysis (with its
Modrinth batch lookup) has normally finished by then. The step builder decides from local data only and
never waits for the network:

| Left out | Why |
|---|---|
| Moderator override (`clean` or `cheat`) on any of the jar's hashes | Already decided |
| Fluddy hash DB knows the MD5 (`normal` or `hack`) | Already decided |
| Mod cache: Modrinth `found` | Published file |
| Mod cache: verdict `cheat` or `clean` | Already decided by the mods stage |
| Bytes already stored, or a current deep analysis exists (any scan or the panel) | Never requested again |
| No hash (unreadable or over the agent's hash cap), not a zip | Cannot be verified |
| Vanilla client jars (`versions/1.20.1/1.20.1.jar`) | Mojang's game jar |

When the Modrinth lookup has not finished (or failed), the jar counts as unknown and is uploaded: an
unnecessary upload costs bandwidth, a missed one costs a detection. Identical files are requested once
(one path per hash). Order: jars the mods stage rated suspicious first, then mods before custom client
jars, smallest first.

### Transfer

The task lists each file with its path, expected size and the hashes `mod_scan` reported (SHA-512, SHA-1,
MD5). The agent reads each file once into memory, hashes it again and sends it only when size and every
given hash still match; otherwise it reports the file as `changed` (with its new hashes), `missing`,
`too_large`, `over_budget`, `error` or `cancelled`. File data travels base64-encoded in the normal
encrypted, compressed result message.

| Setting | Default | Meaning |
|---|---|---|
| `QUIRK_UPLOADS` | `1` | Upload unknown mods during scans. |
| `QUIRK_UPLOAD_MAX_FILE_MB` | `32` | Largest jar a scan uploads. |
| `QUIRK_UPLOAD_MAX_TASK_MB` | `32` | File data per upload task; clamped to 40 MiB (base64 grows data by a third; the protocol allows 96 MiB of JSON and the server 64 MiB of request body). |
| `QUIRK_UPLOAD_MAX_SCAN_MB` | `256` | File data per scan. |
| `QUIRK_UPLOAD_RETENTION_DAYS` | `30` | Uploaded bytes are deleted this many days after their last use; analysis results stay. |
| `QUIRK_MODSCAN_MAX_FILE_MB` | `50` | Panel mod scanner: largest file. |

The agent also caps each file at 64 MiB and each answer at 64 MiB whatever the server asks. When the files
do not fit one task the step repeats: `Step.repeat` in `plan.py` builds the step again after each result
until the builder returns nothing (at most 16 upload tasks per scan, each path is tried once). The first
upload task goes out even when nothing needs uploading but unidentified jars were analysed before, so the
stage can report them; with no unidentified jar at all the step is skipped.

An upload holds the agent's session for the whole transfer (heartbeats wait), so while `upload_files` runs
the sweeper allows 300 s of silence before a scan counts as *Connection lost* (90 s otherwise). The step's
ETA weight is 8 s (`eta.py`), learned from finished scans like the others.

### Intake and storage

Inside the agent message transaction the server decodes each sent file, recomputes all four hashes,
compares them with what `mod_scan` reported for that path and checks that the bytes are a zip. Accepted
files are written to `<data>/uploads/<aa>/<sha256>` (mode 0600, write to a temporary name then rename),
deduplicated by SHA-256, and recorded in `modcheck_files` (hashes, size, file name, source `scan` or
`panel`, first seen, last used, the deep result and its rules version). The stored task result keeps
metadata only (path, status, size, hashes) and accumulates over the upload tasks of the scan. Uploaded bytes
are never executed and never served back by any endpoint.

### The "Uploaded mods" stage

The deep findings appear in their own stage, **Uploaded mods** (`upload_files`), not merged into **Mods**:

* the mods stage is finished and cached long before the uploads arrive; re-running it after every upload
  task would redo its Modrinth and cache work, while a separate stage is analysed as each chunk arrives;
* the deep result is cached by SHA-256 and its own rules version, independently of the mods stage's cache
  (keyed by SHA-512, ruleset version and the agent's reported contents);
* findings keep their own categories (`upload_files:<family>`) in the score, so warnings from bytes do not
  eat into the mods stage's per-category caps;
* the two stages stay independent in the code, which keeps the mods checker untouched.

Every finding names the jar and its path, then the evidence (`sodium-plus.jar (C:\...\mods\sodium-plus.jar):
org/sodiumplus/Auth: auth.vape.gg (...)`). To avoid repeating the mods stage, the content-rule findings
(cheat package paths, brands, module class names) are left out for jars the mods stage already rated
suspicious unless they reach detect, and policy facts (banned utilities) are never repeated. Upload
anomalies are findings of their own:

| Finding | Level |
|---|---|
| Mod file changed during the check (bytes differ from what the mod scan hashed minutes earlier) | warning |
| Uploaded file does not match the mod scan (the agent sent other bytes than it hashed) | warning |
| Agent sent a file the server did not ask for | warning |
| Mod file removed during the check | info (deletions are judged by the USN journal checks) |

Tables: analysed jars (verdict, uploaded now or earlier, number of findings, SHA-256), jars not uploaded
with the reason (file cap, scan budget, changed, missing...), the deep tables of every jar, and how many
jars needed no upload and why.

## Deep analysis

### Reading the archive (bomb-safe)

`zipsafe.py` mirrors the agent's walker (docs/nested-jars.md) and reads archives the way Java does:

* the end record (zip64 resolved) is read first; a declared entry count larger than the budget, or than the
  room the central directory has (46 bytes per entry), is refused before any per-entry state exists;
* data is inflated by our own loop (stored and raw deflate, the only methods Java loads) in 64 KiB steps:
  the input is bounded by the central directory's compressed size, the output only by our caps; declared
  uncompressed sizes and CRCs are never trusted (a lying header must not hide what the game can load);
* overlapping entries, local headers that are missing or contradict the directory, encrypted entries,
  unsupported methods, duplicate names and bomb-sized declared sizes are evidence, never errors;
* nested archives (`.jar`, `.zip`, `.litemod` anywhere) are walked recursively; a nested archive equal to an
  ancestor (zip quine) is reported and not opened, identical nested archives are analysed once.

Budgets per uploaded file, all levels together (same as the agent's `NESTED_SPEC`): 512 MiB decompressed,
192 MiB per entry, 8 MiB per class file, 400,000 entries (200,000 per archive), 2,000 nested archives, depth
16, 60 s; inflation stops at 64 MiB out at 100:1. A budget stop is an info finding ("Analysis stopped
early"); a bomb is a warning.

### What is read

* Metadata: `fabric.mod.json`, `quilt.mod.json`, `META-INF/mods.toml`, `META-INF/neoforge.mods.toml`,
  `mcmod.info`, `plugin.yml` / `paper-plugin.yml` / `bungee.yml`, `velocity-plugin.json`, `litemod.json`,
  the manifest (`Main-Class`, agent entry points, `MixinConfigs`, `TweakClass`, `FMLCorePlugin`), OptiFine.
* Mixin configs (from the metadata, the manifest and root `*mixin*.json`) and, per mixin class, its targets
  from the `@Mixin` annotation in the class file.
* Every class file: constant pool (UTF-8 entries, string literals, class / method / field references),
  class name, super class, interfaces, member names, class-level annotations. Nothing is interpreted.
* Native libraries (`.dll`, `.so`, `.dylib`, `.jnilib`, `.exe`, `.sys`, extension-less binaries), recognised
  by their headers (PE, ELF, Mach-O).

### Checks and levels

| Check | Level |
|---|---|
| Mod check content rules over **every** entry name, nested jars included: cheat package paths (LiquidBounce, Meteor, Wurst, ..., Freecam, Baritone), distinctive cheat brands in package folders | detect (as in the mods stage) |
| Memory signature in a class's own name or in a class reference / descriptor (`net/ccbluex/liquidbounce/...`) | detect (path-like signatures) or the signature's code level |
| Memory signature in a string literal | the signature's plain level; its code level when the literal is a package or class path; info-level signatures are table rows only |
| Cheat client website or auth host in a string literal (`vape.gg`, `liquidbounce.net`, `meteorclient.com`, `doomsdayclient.com`, ...; exact host or subdomain) | detect |
| Native Windows code with cheat client strings | detect |
| Native Windows code that attaches to the JVM (`JNI_GetCreatedJavaVMs`, ImGui overlay) and names Minecraft classes | detect |
| Native Windows code that names Minecraft classes | warning |
| Native code that attaches to a JVM and names cheat features | warning |
| Loads code from the internet: a class that downloads (URL / HTTP client) and defines classes from bytes, or a `URLClassLoader` with a remote URL, next to a literal URL with a real host | warning |
| Four or more cheat-module names as whole string literals (`KillAura`, `Trigger Bot`, `auto_crystal`; generic words such as speed, reach, velocity left out), outside server plugins | warning |
| Three or more cheat-module class names; banned-utility package paths | warning (mods stage rules) |
| Discord webhook URL in the code (how session stealers send tokens) | warning |
| Java agent entry point (`Premain-Class`, `Agent-Class`, `Launcher-Agent-Class`) in the jar itself that names Minecraft classes | warning |
| Heavily obfuscated code: at least 25 % (and 10) of the classes with confusing names (`IlIlIl`, keywords, non-ASCII) | warning |
| Watermark of an obfuscator favoured by cheat clients (Allatori demo, Skidfuscator, Paramorphism, Branchlock, qProtect, Binscure, Radon, Bozar, Caesium, native-obfuscator) | warning |
| Watermark of a commercial obfuscator also used by paid legit mods (Allatori, Zelix KlassMaster, Stringer, DashO, yGuard) | info |
| Mostly one- or two-letter class names (ProGuard style) | info |
| Three or more `.class` entries that are not class files (encrypted code for a custom loader) | warning |
| Overlapping zip entries; zip bomb; self-containing archive | warning |
| Mixin into knockback packets (velocity / explosion packets in official, Yarn, MCP and intermediary names) | info (supporting evidence) |
| Windows native code inside the jar; Java agent entry point without Minecraft references; defines classes from bytes at runtime (the jar's own code); Minecraft code or reflection into Minecraft without any mod metadata (the jar itself); unusual zip structure; nesting too deep; analysis stopped early | info |
| Mixins into attack and interaction code (`MultiPlayerGameMode` and friends), libraries that define classes, JNI loaders, reflection, hosts, packages, nested jars | table only |

Obfuscation is never more than a warning: paid legit mods obfuscate too. The native-obfuscator marker
(`radioegor146`), a detect in the memory and JVM checks, is handled here as an obfuscation marker
(warning). Mixin targets are supporting evidence only. The deep result is cached without name rules; the
panel adds the mod check's name rules for the uploaded file name and the jar's metadata on each request
(the mods stage already judges names during scans). A jar's verdict ignores policy facts (banned utilities)
like the mods stage.

### Cache

`modcheck_files.deep_json` holds the result with `deeprules.DEEP_VERSION`, a hash of the deep rule tables,
`DEEP_REVISION`, the mod check's `RULESET_VERSION` and the memory and DLL signatures. A result with another
version is recomputed from the stored bytes on first use; when the bytes are gone (retention) the old
result is shown and a later scan uploads the file again. Concurrent analyses of the same file are
serialized per SHA-256. Panel uploads record their Modrinth answer in the mod cache, so a later scan with
the same file skips the lookup (and the upload).

## Panel: Mod scanner

Reached from the package icon in the top bar ("Mod scanner" tooltip), route `#/mods`.

* Drop up to 10 jars on the drop zone or pick them with the folder icon; each file is one request
  (`POST /api/panel/modscan`, raw body, `X-File-Name`), two at a time.
* One result card per jar: file name, verdict (Clean / Suspicious / Cheat) and size; lookup chips (hash DB:
  known clean build / known cheat / unknown; Modrinth project and version with a link when this exact file
  is published; how many checks saw the file; whether the analysis was reused; moderator overrides);
  metadata (name, mod id, version, loader, authors, entry point, metadata files); the check view's
  Detects / Warnings / Info / Details switcher with the same finding style (crosshair icon for detects).
  Details: entries, classes, nested jars, native libraries, analysis time, then the tables (signatures,
  URLs and domains, runtime code loading, native libraries, mixins with their targets, Java agent,
  reflection, obfuscation, nested jars, packages, archive structure) and the four hashes.
* A "Recent" list shows the last analysed jars from scans and from the panel; clicking one opens its card
  (`GET /api/panel/modscan/{sha256}`, `GET /api/panel/modscan/recent`).

Endpoints require a signed-in moderator and the CSRF header (`current_user`). The body is read with a hard
cap (50 MiB, never trusting `Content-Length`); only zip content is accepted (415 otherwise); 10 uploads per
minute and 120 per hour per moderator (429); at most two analyses run at once (others wait up to 120 s,
then 503). File names are reduced to a printable base name.

The page follows the panel's design: flat dark-green design system, Benzin headings, Montserrat text, icon buttons
with hover tooltips, white count circles, no inline styles or scripts (strict CSP; DOM built with `h()`,
classes in `style.css`).

## False-positive measurement

220 legit jars downloaded from the Modrinth API (kept outside the repository): the top projects by downloads
for Fabric (130), Forge (45) and NeoForge (45), latest version each. Among them Fabric API, Create (Forge),
Sodium, Iris, Lithium, Distant Horizons, Essential, JEI, REI, Architectury, Cloth Config, Fabric Language
Kotlin, Kotlin for Forge, Sinytra Connector, Simple Voice Chat, Xaero's Minimap and World Map, Replay Mod,
Controlify, C2ME, Embeddium, FancyMenu, Better Combat, Freecam. OptiFine is not on Modrinth.

| | Jars | Share |
|---|---|---|
| No finding | 204 | 92.7 % |
| Info only | 15 | 6.8 % |
| Warning | 0 | 0 % |
| Detect | 1 | Freecam (a cheat by project policy, found by its package; correct) |

Info findings on legit jars: Windows native code inside the jar (8: Simple Voice Chat, Distant Horizons,
C2ME, Controlify, Crash Assistant...), defines classes from bytes in the jar's own code (7: Embeddium,
Entity Model Features, Konkrete, Ixeris...), Xaero's Minimap version fact (1), reflection into Minecraft
in a jar without metadata (1: Sinytra Connector). With the panel's name rules added, one banned-utility
warning (InvMove; policy facts do not change the verdict) and two restricted-utility infos appear, exactly
as in the mods stage.

What tuning removed (each measured on the corpus before the change): "downloads and defines classes" on
any URL use (3 warnings: Essential, javassist, lenni0451 class transformer; `URL.openStream` mostly reads
jar resources) now needs a literal URL with a real host; Java agent entry points in nested libraries
(kotlinx-coroutines' debug agent) are table rows; mixins into attack / interaction code (21 jars, about one
popular mod in ten) are table rows; "defines classes" and "Minecraft code without metadata" only count for
the jar's own code, not for libraries nested in it (17 and 2 jars before).

Speed: median 0.19 s per jar, 95th percentile 1.8 s, slowest 18 s (Essential: 50 MB, 23,700 classes, 30
nested jars), 127 s for all 220 jars on one core. Real mods stay far below every budget.

Synthetic cheat-like jars (built in the tests from scratch: class files with the markers, crafted zips) are
all caught at the expected level: cheat domain, cheat package reference and JVM-attaching native code
(detect), cheat package two levels deep (detect, once), remote code loading, module-name strings, confusing
names, encrypted classes, webhook, game-targeting agent (warning), overlapping entries and bombs (warning).

Reproducing: download jars into a folder, then run `analyze_bytes` from `quirk_server.modcheck.deep` over
each (`include_names=True` for the panel view).

## Tests

* Agent (`upload.rs`): sent, changed (hash mismatch), missing, too large, over budget; per-task byte
  accounting. Protocol: the upload spec and result are additive (old fields optional, data base64).
* `test_deep.py`: class parser (pool, references, `@Mixin` targets, garbage and truncated input), zip reader
  (lying sizes, inflation and byte budgets, declared-size bombs, bomb class entries, overlapping entries,
  entry budget, forged entry count, depth and time budgets, non-zips), every check on synthetic jars, levels
  of string-literal signatures, obfuscation levels, agent levels, plugins, name rules.
* `test_uploads.py`: full scans through the encrypted fake agent (upload, analysis, cheater verdict, no
  re-request on a second scan, known jars not uploaded, chunking under the task cap, scan budget, changed /
  mismatching / missing files, candidate rules, retention), panel endpoints (results, cache reuse, override,
  name rules, 415 / 413 / 403 / 401 / 429, file name sanitising).
* `test_flow.py`: the fake agent answers `upload_files`; the step is the last one and only runs with
  unidentified jars.

## Limits and risks

* Upload time: a 32 MiB jar over a slow uplink (2 Mbit/s) takes about two minutes; the agent's HTTP send
  timeout is 180 s and network errors retry the same body. A failed upload task ends the scan's upload step
  (earlier chunks are kept); everything else was collected before.
* A jar larger than the per-file cap, or beyond the scan budget, is listed as not uploaded (table) and
  judged by the mods stage only.
* Vanilla client jars are never uploaded, so a modified `versions/1.20.1/1.20.1.jar` is only caught by the
  existing checks (names, game internals, memory). Verifying them against Mojang's published hashes would
  close this.
* The deep analysis runs in the analysis pool (two threads, Python): a large unknown jar delays the other
  analyses of that scan by seconds; a hostile jar is bounded by the 60 s and byte budgets.
* Code that decrypts its classes at runtime is only visible through its loader (encrypted class entries,
  obfuscation, remote loading): the payload itself is not analysed.
* Cheat client domains and module names are a curated list; new clients need entries in `deeprules.py`.
