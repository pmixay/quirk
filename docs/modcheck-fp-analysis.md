# Mod-check false-positive analysis

Date: 2026-11-28. This analyses the `RED_NAMES` list in `server/quirk_server/rednames.py`
and the old mod heuristics in `core/scanner.py` (lines ~1108-1539) and
`checkmods_standalone.ps1`. It proposes replacement rules for `quirk_server/modcheck/`.
The regression data is in `server/tests/fp_corpus/` (see its README).

## 0. Summary

The old checker is unusable on current mod lists. On today's mods it flags most legit
jars, and it still misses banned utilities whose names are glued together or contain spaces.

Hashing a sample of real releases shows why this matters. The clean hash DB covers 72% of
2023-24 releases, 16% of 2025 releases and **0 of 25 releases from 2026** (random releases
of the top-300 Modrinth mods). Almost every up-to-date mod therefore reaches the
heuristics.

| Measurement (legit = Modrinth mods that are not themselves a banned utility) | Old rules | Proposed rules |
|---|---|---|
| Top-600 legit jars (n = 2,032, real metadata) with at least one flag (Cheat / Renamed / Xaero) | **1,678 (82.6%)** | 0 red-name flags; 12 low-severity notices (0.6%) |
| Of which: "renamed" by name ratio (Python / PowerShell) | 77.0% / 72.1% | 0.24% "name mismatch" (low) |
| Of which: "renamed" by nested jar > 10 KB | 29.3% | 0.5% "nested jar outside JiJ dirs" (info) |
| Legit Modrinth projects hit by `RED_NAMES` (10,937 projects; every jar name, title as metadata name) | 482 (4.4%), 62.4M combined downloads | 7 (0.06%), 0.39M downloads |
| Real legit jars hit by `RED_NAMES` (2,762 jars, deliberately collision-heavy sample) | 620 (22.4%) | 3 (0.11%) |
| Banned-utility projects on Modrinth caught (134 projects) | 114 (85%) | 131 (98%) |
| Real banned-utility jars caught (182 jars) | 143 (78.6%) | 177 (97.3%) |
| Corpus: `legit_mods.json` flagged / `cheats.json` caught | 664 of 2,849 / 239 of 272 | 0 / 272 |

The ten most important changes are below. Section 6 has the full prioritised list.

1. **Stop matching `RED_NAMES` as raw substrings.** Normalise names first, then pick a match mode per entry (section 3.2). Match the file name, the metadata name **and** the mod id.
2. **Demote 12 entries to review-only.** These are ordinary words, or not cheats at all: `chest`, `feather`, `feather client`, `delta`, `nova`, `infinity`, `atomic`, `squad`, `hush`, `hach`, `ricardo`, `venus`. Together they account for 335 of the 486 distinct legit projects the substring rule hits, for example Nether Chested (7.1M downloads), Iron Chests, RSInfinityBooster (3.4M) and Deltabox Lib (2.0M).
3. **Use strict matching for client names that are ordinary words.** This covers `meteor`, `wurst`, `future`, `impact`, `sigma`, `vape`, `celestial`, `expensive`, `inertia`, `ares` and `doomsday`. Flag `cheat_client` only with a corroborating word (client, hack, recode, nextgen, ...) or a package signature; otherwise emit a review hint.
4. **Downgrade anti-cheat mods to review using negative-context words** (`anti`, `detect(or)`, `snitch`, `fake`, `no`, `not`, `disable`, `shield`, `guard`, ...). AntiXray (638k downloads), the Anti-Freecam mods, MeteorDetect, Inertia Anti Cheat, Auto Totem Detector and NovaShield are currently flagged as the cheats they detect.
5. **Delete the name-ratio "renamed" rule (old FP rate 72-77%).** Replace it with a token-aware relation test (§4.2): an unrelated name becomes a low "name mismatch" notice, and impersonating a popular mod becomes a high signal (0 FP, 13-16 of 16 renamed test cheats).
6. **Delete "nested .jar > 10 KB = renamed" (29% FP).** Fabric `META-INF/jars/` and Forge `META-INF/jarjar/` are normal. Instead, recurse into nested jars and run the whole pipeline on each one.
7. **Fix metadata reading before any name rule.** The old readers never parse `META-INF/neoforge.mods.toml`, so 56% of NeoForge-only jars get no name and 30% get a wrong one (`neoforge`, `NeoForge`, `modShadeJar`, `neoforge_minimap`). Parse the TOML `[[mods]]` table properly and return the mod id.
8. **Rewrite the Xaero rule.** It currently flags every Xaero's Minimap release since 25.3.0 (27 Dec 2025; the latest release is 26.6.2), while NeoForge builds of the same version escape it. Identify the mod by id `xaerominimap` only, parse the mod's own version correctly, and emit an informational notice rather than a flag.
9. **Treat "unknown on Modrinth" as information, not a finding.** Use it only to escalate other signals. Batch the lookups, and do not count network errors as "unknown".
10. **Use stronger evidence first.** The hash DB's 225 `hack` hashes are the highest-confidence verdict, followed by class-package signatures for well-known clients. A small mod-id allowlist turns the remaining name-identical legit collisions into review hints.

---

## 1. Scope and how the old checker behaves

Pipeline in `core/scanner.py::_analyze_single_mod`; the PowerShell `Scan-Mods` has the same structure:

1. Red-name check against the **file name**: the first entry for which `entry in file_name.lower()` holds. A hit marks the jar as a cheat and stops the pipeline.
2. Read metadata, then run the same red-name check against the **metadata name**. A hit marks a cheat and stops.
3. Xaero's Minimap >= 25.3.0 check.
4. "Renamed" check: file-name vs metadata-name ratio > 0.5, OR `.jar.jar`, OR any nested `*.jar` > 10,000 bytes.
5. SHA-512 lookup on Modrinth. A 404 counts as "Unknown"; a network error is silently ignored.

In the new server the clean-hash DB (198,753 `normal` + 225 `hack` MD5s) runs first. Every
heuristic therefore applies only to jars missing from the DB. As shown above, that now
means nearly every current release.

Other defects found while reading the old code (not FP-measured, but worth avoiding):

* `rednames.py` keeps the original case: `AutoTotem`, `BetterHitReg`, `seedcrackerX`, `SpaceTNTTracker`. The old loaders lowercased every entry. A port that checks `entry in name.lower()` without lowercasing the entry can never match these four.
* 23 entries contain a space (`crystal optimizer`, `inventory profiles next`, `forge hax`, `skill client`, `step up`, ...). Jar names almost never contain spaces: 1,290 of the 144,133 Modrinth jar names do. Old substring matching could therefore only hit these entries through the metadata name, never through a file name like `ForgeHax-1.12.2.jar` or `SkillClient.jar`.
* `_load_red_names` returns a `set`. Which entry gets reported for a jar is therefore nondeterministic.
* PowerShell: the "main class vs file name" check has an empty body. Archive members (`.zip/.rar/.7z`) are keyed as `archive:path`, so their metadata and hash reads fail and only the substring name check runs.
* Python's `_read_forge_meta` uses unanchored greedy regexes. A `version = "${file.jarVersion}"` placeholder becomes the "version".

## 2. Method and corpus

All data came from the public Modrinth API (`api.modrinth.com/v2`, User-Agent
`quirk-fp-analysis/0.1`, at most ~4 requests/s) and its CDN. Collection date: 2026-11-28.

| Layer | Source | Size |
|---|---|---|
| Titles and slugs | `GET /v2/search?facets=[["project_type:mod"]]&index=downloads`, top 10,000 of 80,248 mods. Plus a `query=<entry>` search for each of the 116 entries (up to 100 hits each) to reach long-tail collisions | **11,071 projects** |
| Real jar file names | `GET /v2/project/{id}/version` for the top 600 projects and for all 618 projects that collide with an entry or are Xaero-related | **144,133 unique `.jar` names** from 1,214 projects (134k versions) |
| Real metadata | HTTP `Range` reads of the zip central directory plus `fabric.mod.json`, `quilt.mod.json`, `META-INF/(neoforge.)mods.toml`, `mcmod.info` and `MANIFEST.MF`. Covers the latest jar per loader family plus one older release for the top 600 projects, and the latest jars of the colliding and Xaero projects. Nothing was executed; bytes were only parsed | **2,945 jars** (2,944 readable): file name, display name, mod id, version, nested jars with sizes, class names |
| Clean-DB coverage | Full download and MD5 of 75 random top-300 releases, checked against `fluddy_hashes.csv.gz` | 18/25 (2023-24), 4/25 (2025), 0/25 (2026) present |

**Labelling.** Every project that collided with an entry under any mode was reviewed by hand
(title and description) and labelled in one of two ways:

* *target*: it **is** the thing the entry bans. Examples: Freecam for `freecam`, every auto-totem mod for `AutoTotem`.
* *collateral*: it is anything else, and counts as a false positive.

Cheat clients themselves are not on Modrinth, so for `cheat_client` entries every Modrinth
hit is collateral.

**Match modes compared.** "Tokens" means splitting on separators (`-_.+ []()'`), camelCase
boundaries and letter/digit boundaries, then lowercasing. *Identity* means the tokens left
after dropping numbers, single letters glued to numbers (`v1`, `1.20.x`), release words
(`alpha beta pre rc release snapshot build mc minecraft universal ...`), loader names
(`fabric forge neoforge quilt ...`) unless the loader name is the first token (as in
`fabric-api` or `ForgeHax`), and the generic words `client mod edition the`.

| Mode | Definition | Example |
|---|---|---|
| `substr` (old) | `entry.lower() in name.lower()` | `ares` hits "Bountiful Fa**res**" |
| `csub` (compact substring) | `compact(entry) in compact(name)`, where compact joins all tokens | `elytra swap` hits `jjelytraswap`, `ElytraSwapper` |
| `token` | some run of consecutive name tokens concatenates exactly to `compact(entry)` | `seed cracker` hits `SeedCracker`, `seedcracker`, `Seed-Cracker`, but not `seedcrackers` |
| `exact` | `identity(name) == identity(entry)`, or normalised mod id == entry (optionally with a `client`/`mod` suffix) | `meteor` hits `meteor-client-0.5.8.jar` and "Meteor Client", but not "Meteorite Client" |

**Limitations.**

* CurseForge has no keyless API, so CurseForge-only mods are unmeasured. Many Russian-scene client names (`hakari`, `rogalik`, `minced`, `celka`) have zero Modrinth collisions but could collide there.
* Cheat jars were not downloaded. `cheat_client` test cases are synthetic, modelled on typical release naming.
* The intent behind some entries had to be inferred; these are marked "unverified" below.

## 3. RED_NAMES

### 3.1 Findings

* **Generic words dominate the false positives.** Old `substr` across all 116 entries hits 486 distinct legit projects (492 entry/project pairs) and 5,645 legit jar names. Four entries cause most of it:
  * `chest`: 111 projects, including Nether Chested 7.1M, Iron Chests: Restocked 3.9M, Iron Chests 2.9M and Chest Tracker;
  * `infinity`: 89 projects, including RSInfinityBooster 3.4M, Bow Infinity Fix 2.7M and Infinity With Mending 1.2M;
  * `nova`: 42;
  * `delta`: 40.

  Next come `feather` (39), `celestial` (31; Enhanced Celestials 2.6M), `expensive` (20, all "Too Expensive" anvil fixes), `impact` (20), `meteor` (19, meteorite and meteor-shower mods), `future` (14; Future MC 1.3M), `xray` (11, anti-xray mods) and `sigma` (10).
* **Token matching alone is not enough for words.** `token` still hits 361 legit projects, because "Infinity Buttons" and "Iron Chests" contain the whole word. `exact` hits only 30 projects, but it misses features embedded in longer names ("Marlow's Crystal Optimizer", "Purpir ElytraSwap"). No single mode works for every entry, so the mode has to be chosen per entry.
* **Anti-cheat mods are named after the cheat they fight.** Examples: AntiXray (638k), Plymouth: Anti-Xray, MinerTrack Anti XRay, Xray Snitch, Anti-Freecam / AntiFreecam (Evolved / Updated), MeteorDetect ("detects meteor client"), Inertia Anti Cheat, Auto Totem Detector, Bomb Squad (`squad`; it notifies about exploit users), and NovaShield (`nova`; mod verification). Negative-context words handle all of them.
* **Joke and fake mods.** "Meteorite Client" ("A fake Meteor Client... NOT A HACK"), Bratwurst (fake Wurst logo), Fake VapeV4 (cosmetic HUD) and NiceWurst (Wurst fork with the cheat modules removed; it still ships `net.wurstclient` classes).
* **Real cheat-client names are clean.** Of 55 entries recommended as `cheat_client`, 44 have **zero** collisions on Modrinth under any mode (liquidbounce, nursultan, thunderhack, aristois, wexside, ...). The rest are the ordinary-word clients, which strict mode handles.
* **Multi-word and glued names.** The old matcher misses 33 of the 272 must-flag corpus cases, for example `ForgeHax-1.12.2.jar` (`forge hax`), `cleancut-*.jar` (`clean cut`), `ToolSwap-*.jar` (`tool swap`), `StepUp` (`step up`) and `jjelytraswap` (glued prefix). `csub` and `token` catch them.
* **Duplicates and aliases.** Several entries cover the same target: `calestial`/`celestial`, `seed cracker`/`seedcracker`/`seedcrackerX`, `simplevisual`/`simplevisuals`, `bariton`/`baritone`, `nurik`/`nursultan`, `invtweaks`/`inventorytweaks`, `inventorysorter`/`invsorter`, and `feather`/`feather client`. Keep them as aliases of one rule, so a report names a single target.

### 3.2 Recommended matching algorithm

```
normalise(name):
    url-decode (%2B -> +); strip trailing ".jar"(+".jar")*, " (1)", "- Copy"
    split camelCase (XRay -> x ray, LiquidBounce -> liquid bounce), letter|digit boundaries,
    and any non-alphanumeric run (also drops the apostrophe: nemo's -> nemos)
    tokens = lowercase pieces;  compact = "".join(tokens)
    identity = tokens minus numbers / single letters glued to numbers / release words /
               loader words (unless first) / {client, mod, edition, the}

for each rule (entry + aliases) and each of (file_name, meta_name, mod_id):
    csub   : compact(entry) in compact(name)                 # entries with >= 8 letters, 0 collisions
    token  : a run of name tokens concatenates to compact(entry)
    exact  : identity(name) == identity(entry) or normalised mod_id == entry
    strict : exact, or entry run directly next to a corroborating token;
             verdict = rule.category only if the names contain a corroborating word
             {client, hack, hacks, cheat, cheats, recode, nextgen, crack, cracked, ghost}
             or a package signature matches; otherwise "review"
    review-only : verdict "review" (never an automatic flag)

    if any name token in NEGATIVE = {anti, detect, detector, detection, snitch, blocker, kick, ban,
        fake, not, no, disable, disabler, shield, guard, protect, protection, checker, remover, removed}
        -> downgrade to "review"
    if mod_id in ALLOW_MODIDS -> downgrade to "review"
```

* **Package signatures.** These are confident and cheap: check the class list you already enumerate.
  * Meteor: `meteordevelopment.meteorclient`
  * Wurst: `net.wurstclient`
  * LiquidBounce: `net.ccbluex.liquidbounce`
  * BleachHack: `org.bleachhack`, `bleach.hack`
  * ThunderHack: `thunder.hack`
  * RusherHack: `org.rusherhack`
  * Baritone: `baritone.`
  * SeedcrackerX: `kaptainwutax.seedcrackerx`

  A signature hit is a strong verdict regardless of the jar's name, which also catches renamed and metadata-spoofed jars. NiceWurst needs an allowlist entry.
* **Mod-id allowlist** derived from this corpus. All of these become review hints:

  | Mod id | Mod |
  |---|---|
  | `boatstepup`, `boat_step_up` | Boat Step Up |
  | `mr_x_rayworld` | X-Ray World Generation datapack, 354k downloads |
  | `rexray` | Re:X-ray And Super Tools, an item mod |
  | `meteordetect`, `inertiaanticheat`, `antixray`, `anti_xray`, `antifreecam` | anti-cheat mods |
  | `nicewurst` | NiceWurst |

  Do not allowlist `elytraswap`: the banned Elytra Swap mod and the End-ship loot mod share that id.
* **Evidence order.**
  1. Hash DB `hack` → `cheat_client` (certain).
  2. Hash DB `normal` → clean; stop.
  3. Package signature.
  4. Red-name rule on metadata name or mod id.
  5. Red-name rule on the file name only.

  Report every source that matched (file / meta / id / pkg), so the screensharer can see why.

Measured with a reference implementation of exactly this algorithm:

* **Legit FPs.** 3 of 2,762 real legit jars:
  * End-ship `ElytraSwap`, which has the same mod id as the banned mod;
  * Freecam Spectator, a server-side spectator toggle;
  * `simplevisuals`, where it is unclear whether this is the intended mod.

  All three are in `ambiguous.json`.
* **Review hints.** 47 real legit jars (1.7%, collision-heavy sample) and 41 of 10,937 projects (0.4%) get one. Most come from negative context (AntiXray and the like) and strict entries without corroboration (Celestial, Future MC, Inertia!, the meme "Sigma" mods).
* **Banned-utility recall.** 177 of 182 jars. The misses have no banned word in any name: Camera Tweaks (which contains a freecam), ChestStealer (only reachable through `chest`), "ElytraS", and a ClickCrystals script editor.

### 3.3 Per-entry table

Column key:

* **Old substring FP**: legit projects / legit jar names hit by the old rule.
* **Token FP** and **Exact FP**: legit projects hit in those modes.
* **Modrinth targets**: projects that are the banned thing itself, true positives in the best mode.
* **Top legit collisions**: the most-downloaded collateral projects under the old rule.

The counts are raw per-mode counts over 11,071 projects and 144,133 jar names, before
negative-context filtering, strict corroboration or the allowlist. A project counts once
per entry if its title, slug or any of its jar names matches. The severity scale is high /
medium / low / info / none.

| # | Entry | Category | Match | Severity | Old substring FP (projects / jar names) | Token FP | Exact FP | Modrinth targets | Top legit collisions (old substring) | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `catlean` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 2 | `plintus` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 3 | `feather` | remove-or-human-review | review-only | none | 39 / 245 | 26 | 2 | 0 | Feather remake (1.1M); No Feather Trample (166k); FeatherMorphClient (46k) | Not a cheat. Collides with Feathers stamina mod, Feather Falling tweaks, FeatherLib, Golden Feather... Duplicate of "feather client" anyway. |
| 4 | `AutoTotem` | banned_utility | csub | high | 1 / 0 | 2 | 0 | 18 | Autototem detector (406) | mixed case in RED_NAMES: lowercase before matching. FP: "Auto Totem Detector" (detects the cheat) - use negative context words. |
| 5 | `akrien` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 6 | `ares` | cheat_client | strict | medium | 7 / 194 | 1 | 1 | 0 | Bountiful Fares (3.7M); Shifting Wares (281k); Midnight Nightmares (140k) | Ares client (2b2t). Substring hits Bountiful Fares (3.7M), Shifting Wares, Nightmares... |
| 7 | `aristois` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 8 | `armor hotswap` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 0 | - | vanilla has armor hot-swap since 1.19.4; questionable |
| 9 | `arbuz` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 10 | `atomic` | remove-or-human-review | review-only | low | 8 / 21 | 5 | 1 | 0 | Nuclear and Atomic Bombs (6k); Create: Atomic (5k); Atomics Client (4k) | collides with Create: Atomic, Atomic Bomb...; no specific cheat client identified for this bare word |
| 11 | `autoattack` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 5 | - |  |
| 12 | `aimbot` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 13 | `autoclicky` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 14 | `bedrock breaker mode` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 0 | - |  |
| 15 | `bleachhack` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 16 | `BetterHitReg` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 2 | - | client-side hit registration; mixed case |
| 17 | `calestial` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 18 | `celestial` | cheat_client | strict | high | 31 / 494 | 24 | 4 | 0 | Enhanced Celestials (2.6M); Sun and Moon Celestial Configuration (663k); Celestial (629k) | Russian Celestial client. "Celestial" (sky mod, 630k dl), Enhanced Celestials (2.6M dl) collide. |
| 19 | `celka` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 20 | `chunk copy` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 0 | - |  |
| 21 | `clean cut` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - | attack through grass |
| 22 | `clientcommands` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 3 | - | Earthcomputer clientcommands: enchantment/RNG cracking. Mod id "clientcommands" |
| 23 | `clickcrystals` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 2 | - |  |
| 24 | `crystal optimizer` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 14 | - | Marlow's Crystal Optimizer has 5.4M downloads; allowed on many servers -> policy-dependent |
| 25 | `camerautils` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - | Camera Utils (6.2M dl): zoom/3rd-person tweaks; questionable ban |
| 26 | `chest` | remove-or-human-review | review-only | none | 111 / 2606 | 73 | 0 | 1 | Nether Chested (7.1M); Iron Chests: Restocked (3.9M); Iron Chests (2.9M) | collides with Iron Chests, Chest Cavity, Nether Chested 7M dl, Chest Tracker... Replace by specific entries: "cheststealer", "chest esp". |
| 27 | `cutthrough` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - | attack through grass; 19M downloads |
| 28 | `dauntiblyat` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 29 | `deadcode` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 30 | `delta` | remove-or-human-review | review-only | low | 40 / 173 | 22 | 1 | 0 | Deltabox Lib (2.0M); [TACZ] DeltaForce Melee Pack (412k); XiaoXue's Delta Force mod (173k) | collides with Deltarune, Delta Force, DeltaBox Lib, DeltaLogger...; no specific cheat client identified for this bare word |
| 31 | `diamond sim` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 0 | - | ore simulation = seed-based x-ray |
| 32 | `doomsday` | cheat_client | strict | medium | 0 / 0 | 0 | 0 | 0 | - | Doomsday ghost client (injected). No Modrinth collisions but a common word. |
| 33 | `double hotbar` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 3 | - |  |
| 34 | `dreampool` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 35 | `elytra swap` | banned_utility | csub | low | 0 / 0 | 1 | 1 | 14 | - | FP: "ElytraSwap" (End-ship loot worldgen) |
| 36 | `elytra hack` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - | multi-word: match as token sequence / compact "elytrahack" |
| 37 | `entity outliner` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 0 | - | entity glow/ESP |
| 38 | `entity xray` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 39 | `expensive` | cheat_client | strict | high | 20 / 138 | 20 | 0 | 0 | Anvil Never Too Expensive (1.9M); NoExpensive (393k); Too Expensive Removed (81k) | Russian Expensive client. ~20 "Too Expensive" anvil mods collide. |
| 40 | `exire` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 41 | `extazyy` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 42 | `feather client` | remove-or-human-review | review-only | none | 0 / 0 | 0 | 2 | 0 | - | Feather Client is a legitimate PvP launcher/client (like Lunar/Badlion), not a cheat. |
| 43 | `forge hax` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 44 | `freecam` | banned_utility | token | medium | 5 / 46 | 5 | 0 | 26 | AntiFreecam (15k); AntiFreecam-evolved (5k); Anti-Freecam (4k) | FP: Anti-Freecam / AntiFreecam (Evolved/Updated) server mods; freecam-command / spectator-freecam are server-side spectator toggles. Use negative context ("anti"). freecam-command/spectator-freecam (server-side spectator toggles named "Freecam") are name-indistinguishable and counted as targets. |
| 45 | `future` | cheat_client | strict | high | 14 / 59 | 12 | 1 | 0 | Future MC (1.3M); Pterrorsaurs (Horror) (42k); Futurepack Mod (9k) | Future Client (2b2t). "Future MC" (1.3M dl) normalises to the same identity -> needs mod id/package. |
| 46 | `fuzeclient` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 47 | `hakari` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - | also a Jujutsu Kaisen character name: JJK addon mods may contain it; token mode, prefer exact |
| 48 | `hush` | remove-or-human-review | review-only | low | 4 / 10 | 2 | 1 | 0 | The Hush (813); Hushed Storage (144); ChatTranslator (96) | collides with The Hush, Lush Hush, Hushed Storage; no specific cheat client identified for this bare word |
| 49 | `huzuni` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - | legacy (1.4-1.8) client; keep, harmless |
| 50 | `hach` | remove-or-human-review | review-only | low | 2 / 1 | 0 | 0 | 0 | Hach's CraftTweaks (308); Hachimitsu MIDI Player for MC (207) | collides with Hach's CraftTweaks, Hachimitsu MIDI; no specific cheat client identified for this bare word |
| 51 | `impact` | cheat_client | strict | high | 20 / 88 | 15 | 1 | 0 | Impactor (705k); Impact Frames (170k); Epic Fight - impactful (85k) | Impact client (1.12-1.16, Baritone-based). Collides with Impactful, Impact Frames, Impactor... |
| 52 | `infinity` | remove-or-human-review | review-only | low | 89 / 886 | 88 | 5 | 0 | RSInfinityBooster (3.4M); Bow Infinity Fix (2.7M); Infinity With Mending (1.2M) | collides with Infinity enchant fixes, Infinity Buttons, Infinity Nexus...; no specific cheat client identified for this bare word |
| 53 | `inertia` | cheat_client | strict | medium | 4 / 51 | 4 | 1 | 0 | Inertia Anti Cheat (107k); [NEW] Camera Inertia! - Cross Platform 3.0 (5k); Inertia! (3k) | Inertia client (anarchy). Collides with "Inertia!" camera mod and Inertia Anti Cheat. |
| 54 | `invmove` | banned_utility | token | medium | 0 / 0 | 0 | 0 | 4 | - |  |
| 55 | `inventory walk` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 0 | - |  |
| 56 | `inventory profiles next` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 2 | - | 43M downloads; sorting/auto-refill. Old substring never matched file names (spaces); matched meta name only |
| 57 | `invtweaks` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 3 | - |  |
| 58 | `inventorysorter` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 3 | - |  |
| 59 | `jex` | cheat_client | exact | high | 0 / 0 | 0 | 0 | 0 | - | 3 letters: token match only as a whole token/identity, never substring |
| 60 | `konas` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 61 | `librarian trade finder` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - |  |
| 62 | `liquidbounce` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 63 | `lowdurabilityswitcher` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - |  |
| 64 | `meteor` | cheat_client | strict | high | 19 / 162 | 3 | 0 | 0 | Meteorite Client (98k); Scape and Run: Parasites Meteorite (77k); Skyfall: Meteorites (50k) | Meteor Client: mod id "meteor-client", package meteordevelopment.meteorclient. Bare "meteor" hits meteorite/meteor-shower mods and the anti-cheat "MeteorDetect". |
| 65 | `minced` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - | food word ("minced meat"): token mode keeps it out of Farmer's-Delight-style names |
| 66 | `mobhitbox` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 0 | - |  |
| 67 | `moonhack` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 68 | `neverhook` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 69 | `nightware` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 70 | `nodus` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - | legacy (1.5-1.8) client; keep, harmless |
| 71 | `nova` | remove-or-human-review | review-only | low | 42 / 156 | 24 | 3 | 0 | Cobblemon: NoValidation (1.2M); Domestication Innovation (1.0M); Thermal Innovation (660k) | collides with NovaCore, Nova Client HUD mod, NovaShield anti-cheat client, Innovation...; no specific cheat client identified for this bare word |
| 72 | `nurik` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 73 | `nursultan` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 74 | `nemo's inventory` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - |  |
| 75 | `ricardo` | remove-or-human-review | review-only | low | 1 / 0 | 1 | 0 | 0 | Ricardo and the Gold Miners (86) | collides with "Ricardo and the Gold Miners"; no specific cheat client identified for this bare word |
| 76 | `richclient` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 77 | `rogalik` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - | Russian for "bagel/roguelike": token mode |
| 78 | `rusherhack` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 79 | `sacurachorusfind` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 80 | `save searcher` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 0 | - | unidentified; keep as low |
| 81 | `seed cracker` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 82 | `sigma` | cheat_client | strict | high | 10 / 24 | 10 | 4 | 0 | Sigma Visuals (7k); Sigma Edit (2k); Sigma & Gigachad Mod (2k) | Sigma/Jello client (1.8-1.16, mostly a standalone launcher). Collides with meme "sigma" mods. |
| 83 | `skill client` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 84 | `smart moving` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - | movement overhaul (crawl/climb), legacy |
| 85 | `squad` | remove-or-human-review | review-only | low | 2 / 5 | 2 | 0 | 0 | Soul Squad Origins (2k); Bomb Squad (374) | collides with Bomb Squad (anti-exploit notifier!) and Soul Squad Origins; no specific cheat client identified for this bare word |
| 86 | `step up` | banned_utility | token | medium | 2 / 0 | 2 | 0 | 6 | Boat Step Up (28k); Boat Step Up (5k) | FP: Boat Step Up (boats only) |
| 87 | `swingthroughgrass` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 0 | - |  |
| 88 | `takker` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 89 | `thunderhack` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 90 | `topkaautobuy` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 91 | `troxill` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 92 | `tweakeroo` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 4 | - | Tweakeroo (8M dl) is a mainstream technical-player mod: policy-dependent |
| 93 | `topkaautodrop` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 94 | `tool swap` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 7 | - |  |
| 95 | `vape` | cheat_client | strict | medium | 6 / 14 | 4 | 0 | 0 | Vapeaholic (Fabric) (8k); Vapeaholic (6k); We Get it You Vape (4k) | Vape v4/Lite is injected (exe/dll), not a mods-folder jar: name hits are mostly Vapeaholic/Vape Manager. |
| 96 | `venus` | remove-or-human-review | review-only | low | 0 / 0 | 0 | 0 | 0 | - | no Modrinth collision, but a planet name used by space mods; no specific cheat client identified for this bare word |
| 97 | `viaforge` | banned_utility | exact | info | 0 / 0 | 0 | 0 | 1 | - | protocol translation, not a cheat |
| 98 | `viabackwards` | banned_utility | exact | info | 0 / 0 | 0 | 0 | 1 | - | protocol translation (usually server-side), not a cheat |
| 99 | `viaproxy` | banned_utility | exact | info | 0 / 0 | 0 | 0 | 0 | - | standalone proxy app, not a mod |
| 100 | `worlddownloader` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 4 | - |  |
| 101 | `xray` | banned_utility | token | high | 11 / 212 | 12 | 0 | 4 | AntiXray (638k); MinerTrack Anti XRay (154k); Xray Snitch (90k) | FP: 9 server-side anti-xray mods (AntiXray, Plymouth: Anti-Xray, MinerTrack...), Xray Snitch, X-Ray World Generation datapack, Re:XrayAndSuperTools. Use negative context ("anti", "snitch"). |
| 102 | `zamorozka` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 103 | `mytheria` | cheat_client | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 104 | `baritone` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 105 | `rivalvisuals` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 0 | - | "visuals" HUD mods for RU servers (target ESP / trails); unverified feature set |
| 106 | `happyvisuals` | banned_utility | csub | medium | 0 / 0 | 0 | 0 | 0 | - |  |
| 107 | `seedcracker` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 108 | `seedcrackerX` | banned_utility | csub | high | 0 / 0 | 0 | 0 | 0 | - | redundant with "seedcracker" under token matching (x suffix) |
| 109 | `simplevisual` | banned_utility | exact | medium | 1 / 7 | 1 | 1 | 0 | simplevisuals (2k) | "simplevisuals" on Modrinth (2.4k dl) is an immersion mod - unclear if same; substring "simplevisual" redundant with "simplevisuals" |
| 110 | `simplevisuals` | banned_utility | exact | medium | 1 / 7 | 1 | 1 | 0 | simplevisuals (2k) |  |
| 111 | `bariton` | banned_utility | token | high | 0 / 0 | 0 | 0 | 0 | - | substring of "baritone"; keep only as token/exact (Russian spelling) |
| 112 | `wexside` | cheat_client | token | high | 0 / 0 | 0 | 0 | 0 | - |  |
| 113 | `invsorter` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 0 | - |  |
| 114 | `inventorytweaks` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 2 | - |  |
| 115 | `wurst` | cheat_client | strict | high | 2 / 46 | 1 | 0 | 0 | NiceWurst (77k); Bratwurst (11k) | Wurst: mod id "wurst", package net.wurstclient. "Bratwurst"/"NiceWurst" are fakes/non-cheat forks. |
| 116 | `SpaceTNTTracker` | banned_utility | csub | low | 0 / 0 | 0 | 0 | 1 | - | TNT timer HUD; mixed case |

### 3.4 Entries that are not cheats, or should not be automatic flags

* **`feather`, `feather client`**: Feather Client is a legitimate PvP launcher/client (FPS, cosmetics), in the same class as Lunar or Badlion. `feather` alone collides with about 40 Modrinth projects (the Feathers stamina mod, Feather Falling tweaks, FeatherLib, Golden Feather, ...). Remove both, or make them a policy notice.
* **`chest`**: an item word, not a cheat. The likely intent is ChestStealer (Modrinth `cheststealer`, auto-loot) or Chest ESP. Replace it with the specific entries `cheststealer` and `chest esp`, both `banned_utility` matched as `csub`.
* **`viaforge`, `viabackwards`, `viaproxy`**: protocol translators. ViaBackwards is usually a server plugin and ViaProxy is a standalone proxy application, not a mod. They are only relevant if a server bans version spoofing. Keep them as `info` at most.
* **QoL mods that are mainstream or vanilla-like.** Ban them only if the server's policy says so; severity low or info:
  * `inventory profiles next` (43M downloads), `invtweaks`, `inventorytweaks`, `inventorysorter`, `invsorter`, `nemo's inventory` (sorting);
  * `camerautils` (Camera Utils, 6.2M; zoom and third-person tweaks);
  * `armor hotswap` (vanilla since 1.19.4);
  * `double hotbar`, `smart moving`, `librarian trade finder`, `lowdurabilityswitcher`, `SpaceTNTTracker`;
  * `cutthrough` (Cut Through, 19M), `clean cut`, `swingthroughgrass` (attack through grass).
* **Policy-dependent PvP mods** that many servers allow: `tweakeroo` (8.1M), `crystal optimizer` (Marlow's 5.4M), `freecam` (23.7M). They remain `banned_utility`, with severity configurable per server.
* **Unidentified bare words**: `delta`, `nova`, `infinity`, `atomic`, `squad`, `hush`, `hach`, `ricardo`, `venus`. No specific cheat client could be tied to them. "Nova Client" on Modrinth is a legit HUD mod, and NovaShield is a mod-verification client. Make them review-only, or remove them until someone documents what they target.
* **Unverified intent**: `diamond sim` (probably an ore simulator, i.e. seed-based x-ray), `chunk copy`, `save searcher`, `mobhitbox`, `rivalvisuals`, `happyvisuals`, `simplevisual(s)`. None of them collides with anything, so they are harmless to keep, but their severity is a guess.
* **Legacy clients** (`nodus`, `huzuni`, `zamorozka`): real cheats for 1.4-1.12. Harmless to keep.

## 4. Heuristics

### 4.1 Prerequisite: metadata extraction

| Issue | Measured |
|---|---|
| `META-INF/neoforge.mods.toml` is never read (Python matches `META-INF/mods.toml` only; PowerShell too) | 430 NeoForge-only top-600 jars: **242 (56%) get no name** and **131 (30%) a wrong one** from the `MANIFEST.MF` fallback (`neoforge` ×78, `NeoForge` ×23, `modShadeJar`, `neoforge_minimap`, a quoted `"Inventory Profiles Next"`) |
| Regex `displayName\s*=\s*"(.+)"` / `version\s*=\s*"(.+)"`: unanchored and greedy, and does not handle single quotes or `${...}` placeholders | wrong values whenever a value contains quotes, uses `'...'`, or is a Gradle placeholder |
| No mod id is extracted at all | mod id is the most stable identity: present in 2,925 of 2,944 jars |
| Template metadata is left unreplaced | real Modrinth jars carry name `${name}` / id `${id}`, or `Example Mod` / `examplemod` |

Recommendation:

* Parse JSON and TOML properly. For (neo)forge, take the first `[[mods]]` table: `modId`, `displayName`, `version`.
* Precedence: `fabric.mod.json` > `quilt.mod.json` > `neoforge.mods.toml` > `mods.toml` > `mcmod.info` > `MANIFEST.MF Implementation-Title`.
* Treat `^\$\{.*\}$`, `example mod`, `examplemod`, `modid` and `template` as "no identity".
* URL-decode file names: 293 Modrinth names contain `%2B` or `%20`.

### 4.2 "Renamed" by file-name vs metadata-name ratio

**Old FP.**

* On real jars (file name vs the metadata name the old reader extracts), top-600 legit jars: Python positional diff > 0.5 flags **77.0%**; PowerShell Levenshtein > 0.5 flags **72.1%**.
* With project titles as the metadata proxy over 135,058 file/title pairs: Python **93.5%**, PowerShell **89.5%**.
* Examples (PowerShell ratio against the project title): `sodium-fabric-0.8.14-beta.2+mc1.21.1.jar` vs "Sodium" scores 0.83; `jei-1.21.1-neoforge-19.76.1.483.jar` vs "Just Enough Items (JEI)" 0.87; `fabric-api-0.167.1+26.4.jar` vs "Fabric API" 0.61.

**Why it fails.**

* Version, loader and MC suffixes are most of the file name: 121,721 of 144,133 names carry an MC version and 112,606 a loader. Since 2026, MC versions are year-based (`26.1`-`26.3`), which adds even more digits.
* The Python version compares characters by position, so a single insertion misaligns everything after it.
* Abbreviations (JEI, YACL, ETF/EMF, C2ME, `t_and_t`, `ctov`) and display names that differ from the file stem ("Cloth Config v26.3").

**Proposed replacement, `relation(file_name, [meta_name, mod_id])`.** The names are related if any of these holds:

1. Raw compact containment: `compact(meta)` (≥ 3 chars) is inside `compact(file)`, digits kept. Covers `e4mc`, `ae2`, `c2me`.
2. Identity containment: `identity(file)` and `identity(meta)` (the shorter ≥ 3 chars) contain one another. Also try the metadata identity with loader words kept ("Fabric API", "Kotlin for Forge", "Forgified Fabric API").
3. A shared distinctive token: ≥ 4 chars, not in a stop list (`mod api lib core client config addon compat fix port extra better simple more utils ...`), equal or a ≥ 4-char prefix of the other; or, for tokens ≥ 5 chars, one inside the other.
4. Acronym: the file identity, or its first token, equals the initials of the metadata tokens (`jei` = Just Enough Items, `ipn`, `yacl`), or the reverse.
5. Fuzzy fallback: normalised Levenshtein similarity of the identities ≥ 0.6, or a longest common substring ≥ 5 chars covering ≥ 50% of the shorter identity.

Not related means a **`name_mismatch`, severity low**: shown to the screensharer but never counted as a cheat.

| | Result |
|---|---|
| FP on real jars (2,944) | 7 (0.24%). All genuine upstream inconsistencies: `26.3_neo-26.3-12.0.2.jar` = LostCities, `celestialswords` = "Bleach Katana Cataclysm", `FIC` = "Fly Inertia", ... |
| FP on file/title pairs (30k sample) | 0.35%, mostly renamed projects (FabricSkyboxes → Nuit, wmch → Chat Patches, optiboxes → Skyboxify), which real mod ids usually resolve |
| Swap test: file of mod A, metadata of a random mod B, as a model of renamed jars | **99.0% detected** (4,952 of 5,000). The misses are genuinely related pairs (BetterF3 / "Better Beds", RoughlyEnoughItems / "Just Enough Breeding") |

**Add an "impersonation" signal, severity high.**

* **Rule:** `identity(file_name)` equals the identity of a *popular known mod*, but the jar's own mod id or name is unrelated. A popular known mod means the top ~2,000 Modrinth slugs, titles and real mod ids, plus OptiFine.
* **Example:** a file called `sodium-fabric-0.5.8+mc1.20.1.jar` whose mod id is `meteor-client`.
* **Results:** 0 hits on the 2,849 legit corpus entries. 13 of 16 renamed-cheat cases were caught using only slugs and titles; the 3 misses (`jei`, `voicechat`, OptiFine) need the real mod-id list.
* **Escalation:** combined with "hash unknown to the DB and to Modrinth", this is the strongest rename evidence available.

A cheat that also spoofs its metadata (id `sodium`, name "Sodium") defeats every name rule.
For that case use: "claims the identity of a known Modrinth project but its SHA-512 is
unknown to Modrinth and its MD5 is not in the DB" → medium. Then package signatures and
nested-jar recursion.

### 4.3 Nested `.jar` > 10 KB

* **Old FP:** 596 of 2,032 top-600 legit jars (**29.3%**), including Sodium, Iris, Fabric API, JourneyMap, Xaero's Minimap ≥ 25.3 (bundled XaeroLib) and Cobblemon.
* **Where the nested jars sit** (604 jars): `META-INF/jars/` (Fabric/Quilt jar-in-jar) in 451; `META-INF/jarjar/` (Forge/NeoForge JarJar) in 147; elsewhere in only 11. Those 11 are legit too: Essential (`essential-loader*.jar` at root), Sinytra Connector (`fabric-mixin.jar`), Controlify (`META-INF/embeddedJars/`), CustomSkinLoader (`META-INF/jar-jar/`) and ReplayMod (`com/replaymod/render/utils/lwjgl.jar`).
* **Undeclared nested jars are not a signal.** 23 jars with a `fabric.mod.json` carry nested jars missing from its `jars` list, among them Iris, JourneyMap and WorldEdit. Do not use "undeclared" as a signal either.

Proposal:

* Never flag on size or presence.
* Ignore nested jars under `META-INF/jars/`, `META-INF/jarjar/`, `META-INF/jar-jar/` and `META-INF/embeddedJars/`.
* **Recurse** into every nested jar, one or two levels deep, with the full pipeline: hash DB, package signatures, metadata, red names. A cheat hidden inside a legit-looking wrapper is then reported as itself ("Meteor Client inside sodium-fabric.jar").
* A nested jar *with mod metadata* outside those directories → info notice "embedded mod outside loader JiJ directories". Expected rate is about 0.5%: Essential, Connector, ReplayMod.

### 4.4 `.jar.jar`

1 of 144,133 Modrinth names has it, and it is legit: `Cobblemon-neoforge-1.7.0+1.21.1.jar.jar`.
Windows hides known extensions, so the file shows as `x.jar`. Keep it as a **low** signal
that only escalates other findings. Strip the extra extension before name matching.

### 4.5 Xaero's Minimap ≥ 25.3.0

What 25.3.0 changed (official changelog, 27 Dec 2025):

* The config system was reworked into profiles, including **server-enforced** profiles with server-side radar categories and cave-mode permissions.
* Code moved into the bundled XaeroLib.
* The separate Fair-Play edition stopped after `FP24.2.1` (July 2024).

The rule presumably exists because, from 25.3 on, radar and cave mode are only restricted
when a server enforces a profile. That is a policy check, not a cheat.

| Issue | Measured |
|---|---|
| Flags every current release | All Xaero's Minimap releases since 25.3.0 (latest 26.6.2, Oct 2026). In the sample, all 6 distinct Fabric/Forge builds ≥ 25.3 were flagged; Xaero's Minimap has 122M downloads |
| Misses NeoForge builds of the same versions | Both NeoForge builds ≥ 25.3 escaped: the old reader returns the name `neoforge_minimap` (no "xaero"), and the class fallback never fires |
| Also flagged as "Renamed" | 25.3+ ships `META-INF/jars/xaerolib-*.jar` / `META-INF/jarjar/xaerolib-*.jar` (> 10 KB) |
| `'xaero' in name` matches other mods | Xaero's World Map (1.x), XaeroPlus (2.x), XaeroLib (1.x), Xaero Zoomout (2.x). Saved today only by their low version numbers; any of them reaching version 25.3 would be flagged |
| Version parsing | Python takes the **first** `X.Y(.Z)`, so a combined version such as `1.21.11-25.3.5` parses as 1.21.11 and is missed. With 26.x MC versions, file-name based parsing would read the MC version (`xaerominimap-fabric-26.3-26.6.2` → 26.3). PowerShell strips non-digits (`1.21.11-25.3.5` → `1.21.1125.3.5`), which throws |
| Class-name fallback | `xaero`/`minimap` classes are found in 85 sampled jars: JourneyMap, FancyMenu (`MinimapEntrySegment`), ImmediatelyFast compat mixins. The "version in class name" parse fired on 0 of 2,944 jars. It is dead code that only adds risk |

Proposal:

* Match mod id `xaerominimap` exactly (legacy: `XaeroMinimap`). Exclude `xaerominimapfair`, `xaeroworldmap`, `xaeroplus`, `xaerolib`, `xaerozoomout` and all addons.
* Read the version from the metadata `version` field. If it looks like `<loader>-<mc>-<ver>`, take the **last** `X.Y.Z`.
* Compare against a configurable threshold, default 25.3.0.
* Emit **info**: "Xaero's Minimap ≥ 25.3: radar and cave mode depend on the server profile; check the config". Never emit `cheat_client` or `banned_utility`.
* Drop the class-name fallback.

### 4.6 "Unknown" (SHA-512 not on Modrinth)

* Missing from Modrinth is the normal state for:
  * CurseForge-only mods and builds (many popular mods publish different files there);
  * modpack-repacked jars;
  * private server packs;
  * launcher, installer and server jars found in Downloads, Desktop and Documents (`fabric-installer`, `forge-*-installer`, TLauncher, SKlauncher).
* The old code also mixes two different results: HTTP 404 means "unknown", while a timeout or other network error means "not checked" and is silently dropped.

Recommendation:

* Show "unknown" as **info** and never count it as a finding. Use it only as an escalator: unknown + impersonation, unknown + red-name hit on a file name only, unknown + nested embedded mod.
* Query in one batch (`POST /v2/version_files` with `{"hashes": [...], "algorithm": "sha512"}`) and cache the results.
* Report network failures as "not checked".
* Optionally add CurseForge fingerprints (murmur2) when a key is configured.

## 5. Corpus files

See `server/tests/fp_corpus/README.md`.

* `legit_mods.json`: 2,849 entries; 665 collide with the old substring rule, and 120 are realistic file-name variants.
* `cheats.json`: 272 entries.
  * 167 are real Modrinth banned-utility jars.
  * 105 are synthetic: typical cheat-client naming, metadata-stripped jars, 16 renamed cheats and a `.jar.jar`.
* `ambiguous.json`: 8 name-identical cases that should become review hints.

The reference implementation of §3.2 passes all three files: 0 legit flagged, 272 of 272
cheats flagged, and every ambiguous entry produces a hint.

## 6. Prioritised rule changes

**P0: fix before shipping.** Each of these alone removes hundreds of FPs per scan population.

1. Metadata reader:
   * parse `neoforge.mods.toml`;
   * parse TOML `[[mods]]` properly;
   * return the mod id;
   * filter placeholder metadata;
   * URL-decode file names.
2. Remove the name-ratio rename rule and the nested-jar-size rule as flags. Replace them with `relation()` (low `name_mismatch`), impersonation (high), and nested-jar recursion (§4.2-4.3).
3. Normalised per-entry matching (`csub` / `token` / `exact` / `strict` / `review-only`) over file name, metadata name and mod id. Lowercase all entries.
4. Move the 12 generic or non-cheat entries to review-only (`chest`, `feather`, `feather client`, `delta`, `nova`, `infinity`, `atomic`, `squad`, `hush`, `hach`, `ricardo`, `venus`).
5. Strict mode for the 11 ordinary-word client names (`meteor`, `wurst`, `future`, `impact`, `sigma`, `vape`, `celestial`, `expensive`, `inertia`, `ares`, `doomsday`).
6. Negative-context downgrade (the anti-cheat mods).
7. Xaero rule:
   * exact mod id;
   * correct version parsing;
   * info severity;
   * no class fallback.

**P1: high value.**

8. Evidence order: hash `hack`, then hash `normal` (stop), then package signatures, then metadata/id red names, then file-name red names. Report the match source.
9. Mod-id allowlist for name-identical legit mods (§3.2). Review it whenever the list changes.
10. "Unknown" as info and escalator; batched and cached Modrinth lookups; network errors reported as "not checked".
11. Per-entry severity and category (table §3.3), plus a per-server policy switch for the questionable utilities: IPN, Tweakeroo, Camera Utils, Cut Through, Freecam, the crystal optimizers and the Via* tools.

**P2: list hygiene.**

12. Merge the aliases into one rule each (§3.1).
13. Replace `chest` with `cheststealer` and `chest esp`. Add feature aliases: `elytraswapper`, `toolswapper`, `auto totem`.
14. Record the client package and mod id for each `cheat_client` entry as it becomes known (`meteor-client`, `wurst`, `liquidbounce`, ...). An exact id plus a package is far stronger than a name.
15. Re-run this analysis against CurseForge names once an API key is available, for the Russian-scene names that have no Modrinth presence.
