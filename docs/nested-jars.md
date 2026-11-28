# Jars inside jars and zip-bomb protection

The mod check analyses archives nested inside jars at any depth (Fabric `META-INF/jars/`, Forge/NeoForge
`META-INF/jarjar/`, and nested archives anywhere else) exactly like top-level jars, and protects the agent
against zip bombs while doing so. A cheat hidden inside a legit-looking jar is caught as if it were a
top-level jar; legit jar-in-jar (Fabric API, Create, Sinytra Connector, Essential, ...) stays quiet.

Code: agent `crates/agent/src/tasks/ziptree.rs` (walk, budgets, structure checks), `mods.rs` (collector),
protocol `crates/proto/src/msg.rs` (`NestedScanSpec`, `NestedArchive`, `ZipFinding`, `NestedStats`), server
`server/quirk_server/modcheck/checker.py` (pipeline, report), `rules.py` (bomb levels), `spec.py` (budgets).

## Agent

### What is opened

Every entry whose lower-case name ends in `.jar`, `.zip` or `.litemod` (spec `extensions`), wherever it sits,
with a non-zero compressed size. Each one is decompressed into memory, hashed (MD5, SHA-1, SHA-512 like
top-level jars), opened as a zip, read like a top-level jar (loader metadata, hinted entry samples, embedded
jar names, class count) and walked in turn. The result is a flat list `JarInfo.nested` (parents before
children), each record carrying its entry chain from the top-level jar, e.g.
`["META-INF/jars/lib.jar", "META-INF/jars/cheat.jar"]`.

### Reading like Java, never trusting headers

* Data is read through our own decoder (stored / raw deflate): the compressed stream is bounded by the
  central directory's compressed size (like Java's `ZipFile`), the output only by our caps. The declared
  uncompressed size and the CRC are not enforced, because Java does not enforce them either: a lying header
  must not hide content the game can still load. A CRC that does not match is reported (`crc_mismatch`).
* Before a central directory is parsed, the end-of-central-directory record (zip64 resolved) is read on its
  own and the declared entry count is checked against the per-archive and per-jar budgets and against the
  room the central directory has (46 bytes per entry), so no parser allocates per-entry state for a forged
  count.
* Every decompression streams 64 KiB chunks into a buffer with a hard cap, checks the deadline and the
  cancel flag after each chunk, and stops as soon as the output is bomb-like (64 MiB out at 100:1 or more,
  measured against the compressed bytes actually consumed).
* Encrypted entries and compression methods other than stored/deflate are not opened (the game cannot load
  them either) and are reported as not inspected.

### Dedupe and recursion

* Entries that start at the same local header, or whose raw compressed bytes are identical (SHA-256 of the
  raw data, only computed for entries that share CRC, sizes and method, bounded by 2x the byte budget),
  are inflated once; the copies are reported as duplicates. At most 16 identical copies are reported per
  archive (real mods: at most 2); all of them count towards the fan-out evidence.
* A nested archive whose SHA-512 equals one of its ancestors (the top-level jar included) is a
  self-containing archive (zip quine): it is reported (`recursive_archive`) and not opened again.
* A content already walked in this jar or earlier in the scan is reported as `duplicate: true` with its
  hashes only, without details or children (the server fills them in from the first report). Zip evidence
  found inside that content is copied to the later jar, re-rooted under its chain.
* The depth limit (16) is only a last-resort net: real mods reach depth 3, recursion is caught by hash
  first, and the byte/entry/archive/time budgets bound the walk at any depth.

### Structure checks (every archive, top-level included)

From the raw central directory (duplicates included, unlike the zip crate's per-name map) and the local
headers, read in file order:

* overlapping entries: several entries sharing bytes, or starting at the same local header (the
  non-recursive zip bomb);
* local headers that are missing, carry another name or compression method, or point past the end
  (`header_mismatch`), and local CRC/size disagreements outside data descriptors (`header_size_mismatch`);
* local file headers in gaps between entries that the central directory does not list
  (`hidden_local_entries`, visible to stream readers only);
* declared sizes: impossible for the method (stored size != compressed size, deflate above 1032:1), one entry
  of at least 512 MiB at 100:1 or more, or an archive declaring at least 2 GiB in total at 50x its own size;
* duplicate entry names (Gradle `DuplicatesStrategy.INCLUDE` builds do this legitimately: note only).

### Budgets

Per top-level jar, across all depths; reaching one stops descending, records a `budget_*` finding and never
fails the scan. Values come from the server (`spec.py` `NESTED_SPEC`, same as the agent defaults); the agent
clamps them to hard ceilings (for example at most 1 GiB per entry, 4 GiB per jar, depth 64).

| Budget | Value | Largest real value (79 mods) | Margin |
|---|---|---|---|
| Decompressed bytes per top-level jar | 512 MiB | 101 MB (Essential, fabric) | 5x |
| Decompressed bytes per nested archive | 192 MiB | 53.8 MB (Essential's inner jar) | 3.6x |
| Central-directory entries per jar (all depths) | 400,000 | 26,222 (Essential) | 15x |
| Entries in one archive | 200,000 | 13,334 (Create Fabric) | 15x |
| Nested archives per jar | 2,000 | 122 (Create Fabric) | 16x |
| Time per jar (nested walk) | 30 s | 0.59 s (Essential) | 50x |
| Time per scan (nested walks) | 300 s | 5.3 s for all 79 mods incl. hashing | |
| Nested archives reported per scan | 50,000 | 971 for all 79 mods | |
| Depth (safety net) | 16 | 3 (Connector, Create Fabric, Essential, LambDynamicLights) | 5x |

Bomb thresholds (ratio checks always combined with an absolute size, because a high ratio on a small file is
normal, e.g. 50:1 for Terralith's 1.4 MB `overworld.json`):

| Threshold | Value | Largest real value |
|---|---|---|
| Measured inflation | 64 MiB out at 100:1 | 7.2:1 on nested jars over 1 MB |
| Declared entry | 512 MiB at 100:1 | 53.8 MB at about 1:1 |
| Declared archive total | 2 GiB at 50x the archive size | 218 MB at 4x (Essential) |
| Identical nested archives in one archive (fan-out) | 8 | 2 |

Peak memory is bounded by the byte budget (worst case about 512 MiB for a hostile chain of large,
incompressible nested jars); bombs stop at 64 MiB. Measured: 84 MiB peak RSS for the whole real corpus,
78 MiB for the full-size bombs below.

## Protocol (additive)

* `ModScanSpec.nested: NestedScanSpec` (`#[serde(default)]`; absent from an older server: built-in defaults).
* `JarInfo.nested: Vec<NestedArchive>`, `JarInfo.zip_findings: Vec<ZipFinding>`,
  `JarInfo.nested_stats: Option<NestedStats>`, all `#[serde(default)]`.
* `NestedArchive`: chain, size, compressed size, hashes, `zip_ok`, metadata, entry/class counts, entry
  samples, embedded jar names, `duplicate`, `skipped` (why it was not inspected).
* `ZipFinding`: kind, chain (empty: the top-level jar itself), detail, count, bytes.

## Server

### Pipeline

`parse_nested` turns each record into a `Jar` whose path is the chain
(`C:\...\mods\innocent.jar > META-INF/jars/lib.jar > META-INF/jars/cheat.jar`). Duplicate records are filled
in from the first full report of the same SHA-512, subtree included, so every containing jar sees the same
nested jars. Records the agent skipped (budget, bomb, encrypted) are kept for the tables only. Nested jars
then join the normal pipeline: grouping by hash with identical files anywhere in the scan, moderator
overrides, hash DB, Modrinth, content rules (cached per hash, ruleset version and reported contents like any
jar), name rules (the nested file name is judged like a top-level file name), popular-mod spoofing.

Differences for nested jars:

* **Verification is inherited.** A nested jar whose nearest verified container (moderator `clean`, hash DB
  `normal`, Modrinth `found`, at any level above) is not a known cheat is checked like a Modrinth-verified
  file: it is not looked up, name-based hits drop one level, policy facts become info, spoof and file-name
  heuristics are skipped, but cheat code (package paths, brands in entry folders) still detects and the
  cheat mods (Freecam, Baritone) stay cheats. Rationale: the outer file is exactly what its author
  published, and its nested jars are part of it.
* Modrinth lookups run one batch per depth, so children of a verified jar are never looked up.
* Per-path heuristics: only impersonation; nested files are named by whoever built the outer jar (Loom uses
  the Maven artifact name), not renamed by the player, so the name-mismatch and `.jar.jar` notes do not
  apply. Folder-name rules do not apply either.
* An embedded "jar" that is no zip is a table note, not the top-level "not a valid zip" warning.
* A nested jar the agent analysed is no longer judged a second time by the outer jar's "embedded jar name"
  rule (older agents, which only list names, keep that rule).
* The containing jar's status is unchanged; its row in "All jars" gets a `Nested` summary (for example
  `2: 1 cheat, 1 unknown`). A flagged nested jar is its own finding and row in "Cheats" / "Suspicious jars".

### Report

* Findings carry the chain in `Path:` and a `Nested N levels deep: innocent.jar > lib.jar > cheat.jar (outer
  jar: <verification>)` line.
* Stats: `Jars scanned`, `Clean (...)`, `Unknown`, `Unverified` and `Cache hits` count top-level jars;
  `Cheats`, `Suspicious` and `Banned / restricted` count every jar; new `Nested jars` and
  `Nested jars (distinct)`.
* "Jars inside jars" table: one row per flagged nested jar; the rest grouped per outer jar and status
  (`49 nested jars: fabric-api-base, ...`), skipped ones grouped with their reasons; capped at 400 rows.
  Fabric API is a single row. Nested jars never appear in "Unknown mods" or in the "Jars not checked
  against Modrinth" finding.
* "Zip structure" table: every piece of agent evidence with its level (`note`, `budget` or the finding
  level).

### Zip-bomb evidence: levels

Zip evidence becomes signals of the jar it belongs to (family `bomb`, category `mods.bomb`), so status,
tables and finding grouping follow the normal rules. It depends on where the jar lies, so it is evaluated
per scan and never cached. A game folder is a path with a segment such as `mods`, `versions`, `.minecraft`,
`instances`, `profiles`, a launcher folder (`rules.GAME_DIR_MARKERS`).

| Evidence | Game folder | Elsewhere | Why |
|---|---|---|---|
| Overlapping entries, self-containing archive (quine), 8+ identical nested archives (42.zip style) | detect | warning | No build tool produces these: the jar was crafted. In a folder the game loads jars from, the only purpose is to stall or crash screenshare tools (anti-forensics), and the jar can still work as a mod because Java only reads what it needs. In Downloads it may be a curiosity or a test file. |
| Extreme measured inflation, bomb-sized declared sizes, unlisted local headers, local/central header contradictions, nesting deeper than 16, more than 200,000 entries | warning | info | Bomb-like or anti-analysis, but a damaged or very unusual file could show them too. |
| CRC or local size mismatches, impossible declared sizes, entry count larger than the central directory, duplicate names | table note | table note | Legit tools produce some of them; a broken zip already has its own warning. |
| Budget reached (bytes, entries, archives, time, scan-wide nodes, nested archive over the size cap) | info (one finding per scan, `mods.scan`) | same | Coverage fact: deeper nested jars were not checked. Never raised for real mods. |

A file verified by the hash DB or Modrinth keeps zip evidence as info only; a moderator `clean` override
drops it.

## Tuning results

### Real mods

79 jars downloaded from the Modrinth API (kept outside the repository): Fabric API (1.19.2, 1.20.1, 1.21.1),
Create (NeoForge, Forge, Fabric), Sinytra Connector (NeoForge, Forge), Forgified Fabric API, Essential
(Fabric, Forge), ModernFix (3 loaders), Sodium, Iris, Distant Horizons, Fabric Language Kotlin, Kotlin for
Forge, C2ME, QSL/QFAPI, owo-lib, Architectury, Cloth Config, REI, JEI, Valkyrien Skies, Figura, Simple Voice
Chat, Lithium, FerriteCore, GeckoLib, KubeJS, AE2, Mekanism, LambDynamicLights, EMF, ETF, Xaero's Minimap,
JourneyMap, Replay Mod, Embeddium, Oculus, Polymer, Carpet, Physics Mod, Axiom, Tectonic, Terralith, Create
Aeronautics, Ad Astra, Bobby, Noxesium, YUNG's API, Puzzles Lib, Connector Extras, Mod Menu, Debugify, EMI,
Farmer's Delight, Supplementaries, Moonlight, Quark, Waystones, Balm, Sophisticated Backpacks, Chunky, BCLib,
BetterEnd, WTHIT, LibJF, Sodium Extra, Exordium, VulkanMod, Nvidium.

Agent (release build, one run over all jars): 971 nested archives (762 distinct), 5.3 s in total including
hashing every file, slowest jar 0.77 s (Essential, 52 MB with a 54 MB inner jar; 0.59 s of it nested work),
84 MiB peak RSS, **zero zip findings** (no overlap, header, hidden-entry, ratio, declared-size, fan-out or
budget evidence), nothing skipped, every nested archive a valid zip.

Server, all jars placed in `.minecraft\mods`:

* with live Modrinth: 75 jars clean by Modrinth, 4 by the hash DB, all 971 nested jars clean (inherited or
  their own verification), **no new finding** (the only finding is the existing Xaero's Minimap info),
  "Jars inside jars" has 52 rows (one per mod with nested jars), 1.3 s analysis, 0.2 s on the cached rerun;
* offline (nothing to inherit, every nested jar unverified): still no new finding.

### Synthetic bombs (full size, release build, default budgets)

| File | Size | Time | Evidence |
|---|---|---|---|
| 42.zip style: 4 levels of 16 identical archives, leaves of 16 x 4 GiB zeros | 118 MB | 0.93 s (mostly hashing the file) | fan-out at every level, declared entry/total at the leaves; each level inflated once (77 MB) |
| Overlapping entries: 10,000 entries on one 1 GiB kernel, named like jars | 1.5 MB | 45 ms | overlap, header mismatch, declared entry/total, fan-out, inflation stopped at 64 MiB |
| Zip quine (Russ Cox construction, inflates to itself) | 540 B | 0.1 ms | self-containing archive |
| Single entry: nested jar of 2 GiB zeros | 2 MB | 41 ms | inflation stopped at 64 MiB, declared entry/total |
| 100 levels of distinct nesting | 18 KB | 2 ms | depth limit at 16 |

Peak RSS for all five: 78 MiB.

### Reproducing

```
# agent: per-jar time, nested counts, findings, peak RSS; writes the mod_scan result as JSON
QUIRK_JAR_CORPUS=<dir of jars> QUIRK_JAR_OUT=<out.json> QUIRK_HINTS=<entry hints as JSON> \
  cargo test --release -p quirk-agent corpus_measure -- --ignored --nocapture
```

Feed the JSON to `ModChecker.analyze` (with or without an HTTP client) to see the server's view.

## Tests

* Agent (`ziptree.rs`, fixtures generated at test time): legit jar-in-jar at depth 2 with duplicates and
  scan-wide dedupe; disabled analysis; a real zip quine (top-level and nested); 42.zip-style recursion;
  overlapping-entry bomb; depth limit; huge-ratio entry (bomb stop), large incompressible entry (budget
  note), declared-size bombs; byte, archive, entry and scan-time budgets; lying size/CRC headers that must not
  hide content; header name mismatch, hidden local entries, duplicate names; forged entry count;
  cancellation; EOCD parsing with truncated comments.
* Protocol: old specs and old results still deserialize.
* Server (`test_modcheck_checker.py`): cheat two levels deep (detect with its chain, Modrinth batches per
  depth); 40 nested modules of a verified jar (no finding, no lookups, one table row); cheat code inside a
  verified jar still detects while a name-only hit drops a level; nested file name judged like a top-level
  one and not reported twice; duplicate expansion across containers; cache by hash; skipped and broken nested
  archives as notes; malformed records; bomb levels by location, notes, budget info, verified files.

## Limits and remaining risks

* Archives in user folders (`.zip`, `.rar`, `.7z` in Downloads) are still listed by name only; only jars are
  walked.
* An entry not named `.jar`, `.zip` or `.litemod` (a jar disguised as `data.bin` and loaded by a custom
  class loader) is not opened. Its outer jar's own code and names are still checked.
* Compression methods other than stored/deflate and encrypted entries are not opened (Java cannot load them
  either).
* The byte budget bounds memory at about 512 MiB for a deliberately hostile jar of large, incompressible
  nested jars; real mods stay under 100 MiB.
* A budget stop leaves deeper levels unchecked; it is reported (info), never silent.
* Verification inheritance trusts the outer file: a cheat author who gets a jar published on Modrinth with a
  nested cheat whose code is unknown to the package rules would only be caught by name, one level lower.
