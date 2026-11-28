# Mod-check false-positive corpus

Regression data for the mod checker in `quirk_server/modcheck/`. It was built from
Modrinth on 2026-11-28 and is explained in `docs/modcheck-fp-analysis.md`. Each file
is a JSON array with one object per line.

| File | Entries | Contract |
|---|---|---|
| `legit_mods.json` | 2,849 | Must **not** get a `cheat_client` or `banned_utility` verdict. An informational or "review" hint is allowed but should be rare. |
| `cheats.json` | 272 (78 `cheat_client`, 194 `banned_utility`) | **Must** get the verdict in `expected`, or a stronger one. |
| `ambiguous.json` | 8 | Name-identical collisions. Should produce a human-review hint (`expected: "review"`), never an automatic flag. |

## Common fields (all files)

| Field | Type | Meaning |
|---|---|---|
| `file_name` | str | Jar file name as it would sit on disk. |
| `meta_name` | str or null | Display name from the jar's own metadata: `fabric.mod.json` `name`, `quilt.mod.json` `metadata.name`, the first `[[mods]]` `displayName` in `META-INF/neoforge.mods.toml` or `META-INF/mods.toml`, `mcmod.info` `name`, or else `MANIFEST.MF` `Implementation-Title`. Some real jars ship unreplaced template values such as `${name}` or `Example Mod`; they are kept on purpose. |
| `mod_id` | str or null | `id` / `modId` / `modid` from the same metadata. It is null when the jar has none. |

## Optional fields

These help with debugging. A checker must not depend on them.

* `project`: Modrinth project slug the jar came from.
* `source`:
  * `modrinth-jar`: a real file. The name, metadata and id were read from the jar on Modrinth's CDN.
  * `variant-of:<file>`: a realistic rename of a real legit jar, such as a browser duplicate `(1)`, a `[1.20.1] ` prefix, a `-1` suffix, a user-typed `"<Name> <version>.jar"`, or a URL-encoded `%2B`.
  * `synthetic`: hand-written from typical real-world cheat release naming. The `cheats.json` and `ambiguous.json` entries without a `project` are of this kind.
* `collides_with` (legit only): the `RED_NAMES` entries that the **old** plain-substring rule matched on `file_name` or `meta_name`. 665 legit entries carry it. These are the tricky cases: Nether Chested, Iron Chests, Enhanced Celestials, Bountiful Fares, the Infinity/Mending fixes, the "Too Expensive" anvil mods, AntiXray, Meteorite mods and so on.
* `rule` (cheats only): the `RED_NAMES` entry that should fire.
* `note`: why the entry is interesting. Examples: `renamed: file name of a popular legit mod, metadata of the banned mod`, or `metadata stripped: file name is the only signal`.

## What the files contain

* **legit_mods.json**
  * The latest jar per loader family (Fabric, Forge, NeoForge), plus one older release, for the 600 most-downloaded Modrinth mods.
  * The latest jars of every Modrinth project whose title, slug or file name collides with a `RED_NAMES` entry under substring or token matching.
  * 120 file-name variants.
  * Excluded: projects that *are* the banned utility (for example Freecam, Tweakeroo, InvMove, the AutoTotem mods, the crystal optimizers). Those are in `cheats.json`.
* **cheats.json**
  * 167 real Modrinth jars of banned utilities, at most 3 per project. Only those a name rule can catch are included; for example, Camera Tweaks has a freecam feature but nothing in its name says so.
  * 105 synthetic entries:
    * well-known cheat clients with their typical file and metadata naming;
    * metadata-stripped cheat jars, where only the file name is left;
    * 16 renamed cheats: a popular legit mod's file name (`sodium-fabric-0.5.8+mc1.20.1.jar`, `OptiFine_1.16.5_HD_U_G8.jar`, ...) with the cheat's metadata, including one `.jar.jar`;
    * banned utilities that are not on Modrinth, such as Baritone, SeedcrackerX, Advanced XRay and World Downloader.
* **ambiguous.json**: legit mods whose name or mod id equals a banned word, where only a human or a curated mod-id allowlist can decide. Examples: `Celestial` (sky mod) against the Russian Celestial client, `Future MC` against Future Client, `Inertia!` (camera mod) against the Inertia client, the End-ship `ElytraSwap`, and `Freecam Spectator`. Some of them are also listed in `legit_mods.json`. That is consistent: a review hint is expected, a flag is not.

## Known limits

* Most names come from Modrinth. CurseForge-only mods were not checked, because its API needs a key; many Russian-scene names (`hakari`, `rogalik`, `minced`, ...) could still collide there.
* `cheat_client` entries are synthetic. Real cheat jars were not downloaded.
* Name rules alone cannot catch a cheat whose metadata impersonates a legit mod (id `sodium`, name `Sodium`). The hash database and package-signature checks handle that case. It is not represented here.

## Using it in tests (sketch)

```python
import json, pathlib
CORPUS = pathlib.Path(__file__).parent / "fp_corpus"
load = lambda n: json.loads((CORPUS / n).read_text(encoding="utf-8"))

def test_legit_not_flagged():
    for m in load("legit_mods.json"):
        v = classify(m["file_name"], m["meta_name"], m["mod_id"])   # checker under test
        assert v not in ("cheat_client", "banned_utility"), m

def test_cheats_flagged():
    rank = {"banned_utility": 1, "cheat_client": 2}
    for m in load("cheats.json"):
        v = classify(m["file_name"], m["meta_name"], m["mod_id"])
        assert rank.get(v, 0) >= rank[m["expected"]], m
```
