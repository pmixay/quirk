# Mod scanner: indicators from a third-party checker

A moderator supplied 28 text reports from a public Telegram mod checker (`@Jarka_Checker_bot`) for one set of jars. We
have the reports only, not the jars; nothing was run. This compares what that checker flags with the deep analysis
([mod-upload.md](../mod-upload.md), `server/quirk_server/modcheck/deep.py`, `deeprules.py`) and proposes rules. The
report text was treated as data. Two reports are duplicates (`javaclient`, `Optifine`), so there are 26 distinct jars.

**The "legit" jars are not legit.** Every jar named after a real mod carries cheat code in its own report:

| Jar | Claims to be | What the report shows |
|---|---|---|
| `appleskin-fabric-...-3.0.8` | AppleSkin | `EntityHitboxMixin.hb$scaleHitbox` (hitbox mixin); class `Il` with `Runtime` and a file download |
| `Clumps.jar` | Clumps | `libs/fmt32.dll` + `libs/fmt64.dll`, `System.load` in `API.<clinit>`; `setBoundingBox` on `PlayerEntity` in `Clumps.render` |
| `konkrete_fabric_1.9.18` | Konkrete | classes `de/keksuccino/konkrete/modules/a`, `b`; `b.a` calls attack + swing |
| `notenoughanimations-...-mc1.20.4` | Not Enough Animations | `000/x64-windows.dll` extracted with `File.createTempFile` and loaded in `Loader.<clinit>` |
| `totemcounter-1.6.1` | Totem Counter | package `org/apache/core/e/e/`, "expand players hitbox", "TriggerBot", attack + swing in `onPlayerTick` of 7 classes |
| `discord-rpc-1.0.0` | Discord RPC library | `dev/mark/system/`: `AuraModule`, `TriggerBotModule`, `AimAssistModule`, `HitboxModule` |
| `CreativeCore_v2.1.1_mc1.16.5` | CreativeCore | writes player yaw/pitch (`instantRotate`, `smoothlyRotate`), `setGlowing` on players, `setBoundingBox` in `tickUpdate`, 77 `lIlI` methods, HTTPS POST + `ProcessBuilder` |
| `ModernFix-1.0` | ModernFix (never 1.0) | `ru/nedan/leizu/module/impl/AimAssist`, `TriggerBot.attack` calls attack + swing |
| `Optifine.jar`, `autoteleport-forge1.16.5` | OptiFine / unknown | the same `libs/fmt*.dll` loader as `Clumps.jar` and `triggerbot.jar`; `Hitbox` class sets player boxes on `RenderPlayerEvent` |

So the false-positive filter below rests on the *libraries* bundled in these jars (JNA, Jankson, json-smart,
junixsocket, Gson, orbit, Discord IPC) and on known legit mod behaviour, not on the jars as a whole. Every new rule
still needs the 220-jar corpus run from [mod-upload.md](../mod-upload.md) before it ships.

## Summary

Level: **A** = cheat on its own (detect), **B** = suspicious alone or only in combination (warning / score), **C** =
context (table or info). "Today" is what the current rules would do, read from the code (expected, not run).

| Indicator | Seen in | quirk today | Proposal | Level |
|---|---|---|---|---|
| Attack call + swing call in one class (synthetic click) | 12 jars (below) | no: method refs are only used for `defineClass`/URL/JNI in `_Run.calls` | A1 | A |
| Attack call from a tick handler | totemcounter, triggerbot, Xiu, Astral, GHClient, discord-rpc | no | A1 | A |
| Field `nothing_to_see_here` | triggerbot, ChatUtils, CustomHitboxes | no: `ClassInfo.field_names` is parsed but unused | A2 | A |
| `libs/fmt32.dll` + `libs/fmt64.dll` loaded from `API.<clinit>` | triggerbot, Optifine, Clumps, autoteleport | info ("Windows native code inside the jar", `_Run.native`); JNI load is a table row | A3 | A |
| Client-side `setGlowing` on players (ESP) | CreativeCore | no | A4 | A |
| `setBoundingBox` on players from a non-entity class (hitboxes) | Optifine, Clumps, CreativeCore, discord-rpc | no | A5 | A |
| `SelfDestruct` / `UnHook` class that swaps in a published jar or runs commands | Xiu, GHClient, leonware | no (`Self Destruct` is an info memory signature; never matches class names) | A6 | A (name alone B) |
| Claims a popular mod + any B combat/native indicator | 8 of the jars above | partial: `spoof_signal` covers 20 mods with packages, `impersonation` needs file name != metadata | A7 | A |
| Attack call alone (input handler, `Player.attack`) | stg (`func_71059_n`) | no | B1 | B |
| `doAttack` / attack-key emulation | leonware (`method_1536`), AttackAura (`keyAttack`) | no | B2 | B |
| Mixin that changes `Entity.getBoundingBox`'s return value | GHClient, appleskin | mixin target is a table row (Entity is not in `COMBAT_TARGETS`) | B3 | B |
| Writes the client player's yaw/pitch | CreativeCore | no | B4 | B |
| Reflection to `Entity.getFlag` (`method_5795`) / `Camera.clipToSpace` (`method_19318`) | discord-rpc | table row ("Reflection into Minecraft") | B5 | B |
| `Runtime.exec` / `ProcessBuilder` in own code | Astral, ChatUtils, CustomHitboxes, triggerbot, leonware, pulse, CreativeCore, appleskin | no | B6 | B (with B7/A2), else C |
| HTTP POST with headers in own code | ChatUtils, CustomHitboxes, triggerbot, CreativeCore, leonware | no (`URL_FETCH` only for remote code loading) | B7 | B (combined) |
| `lIlI` method and field names, normal class names | ChatUtils (41), CustomHitboxes (32), CreativeCore (77) | no: only class names count (`CONFUSING_SHARE`) | B8 | B |
| Unknown Windows DLL extracted and loaded, no known native library | notenoughanimations, javaclient (`loader.dll`) | info | B9 | B |
| More module names (ESP family, self-destruct, `xray`, `freecam`, `hitbox`) and module package trees | GHClient, Xiu, leonware, discord-rpc, pulse, Astral | partial: `MODULE_NAMES` (3+ classes) and `MODULE_LITERALS` (4+ strings) | B10 | B |
| "Bypasses ... Anti-TriggerBot", aim ML feature names | Xiu, leonware | no | B11 | B |
| Client packages: `net/gothbreach/ghclient/`, `dev/nil/xiu/`, `sweetie/leonware/`, `ru/nedan/leizu/`, `dev/neverdie/` | GHClient, Xiu, leonware, ModernFix-1.0, pulse | no (not in `PACKAGE_SIGNATURES` / brands) | B12 | A once verified |
| Branchlock | 6.jar | warning (`OBFUSCATORS`) | keep | B |
| Mixin into `Keyboard.onKey` (`method_1466`), `renderHitbox` mixins, AABB math, event subscription counts | ModernFix-1.0, Xiu, totemcounter, pulse, stg | mixin table rows | C | C |
| Webhook prefixes without a token, Mojang/Xbox auth URLs, Spotify, Discord IPC | Astral, leonware, totemcounter | full webhooks warn (`WEBHOOK_RE`); rest are table rows | keep | C |

The 12 jars with attack + swing in one class: Astral, AttackAura, AutoMaceSwap, BVCritHelper, GHClient, ModernFix-1.0,
Xiu, discord-rpc, konkrete, totemcounter, triggerbot (`func_78764_a` + `func_184609_a`), leonware. Today the deep
analysis would rate most of the 26 jars clean or info; GHClient and leonware reach warning (module names, the
`nursultan`/`akrien` strings), 6.jar warning (Branchlock). None reaches detect.

## Method names

Matching is by `(owner, name)` in the constant pool's Methodref/Fieldref entries. Owners differ by call site
(`class_746` vs `class_1657` for the same method), so every owner in the hierarchy is listed. Names from the reports
are certain; the rest are marked *verify* and must be checked against the mapping files before use.

| Meaning | Mojang (NeoForge, Forge 1.20.6+) | Intermediary (Fabric) | MCP class + SRG (Forge 1.8-1.16) | Forge 1.17-1.20.4 SRG |
|---|---|---|---|---|
| Attack an entity | `MultiPlayerGameMode.attack` | `class_636.method_2918` | `PlayerController(MP).func_78764_a` | `m_105223_` *verify* |
| Swing | `LivingEntity.swing` | `method_6104` on `class_1309`, `class_1657`, `class_746` | `func_184609_a` (1.9+); 1.8 `EntityPlayerSP.func_71038_i` *verify* | `m_6674_` *verify* |
| Player attacks directly | `Player.attack` | `class_1657.method_7324` *verify* | `EntityPlayer.func_71059_n` | *verify* |
| Left click | `Minecraft.startAttack` | `class_310.method_1536` | `func_147116_af` *verify* | *verify* |
| Right click | `Minecraft.startUseItem` | `class_310.method_1583` *verify* | `func_147121_ag` *verify* | *verify* |
| Set bounding box | `Entity.setBoundingBox` | `class_1297.method_5857` | `func_174826_a` | `m_20011_` *verify* |
| Get bounding box | `Entity.getBoundingBox` | `method_5829` | `func_174813_aQ` *verify* | `m_20191_` *verify* |
| Glowing | `Entity.setGlowingTag` (1.17+) | `method_5834` *verify* | `func_184195_f` | *verify* |
| Yaw / pitch | `yRot`/`xRot`, `setYRot`/`setXRot` | `method_36456`/`method_36457` *verify* | fields `field_70177_z` / `field_70125_A` | *verify* |
| Keyboard input | `KeyboardHandler.keyPress` | `class_309.method_1466` | - | - |

Player classes (owners for A4/A5/B4): `Player`, `LocalPlayer`, `AbstractClientPlayer`, `RemotePlayer`; `class_1657`,
`class_746`, `class_742`, `class_745` (*verify* the last two); MCP `PlayerEntity`, `ClientPlayerEntity`,
`AbstractClientPlayerEntity`, `RemoteClientPlayerEntity`, `EntityPlayer`, `EntityPlayerSP`, `EntityOtherPlayerMP`.
`MC_MEMBER_RE` does not match Forge 1.17-1.20.4 names (`m_105223_`, `f_19857_`); extend it to `^[mf]_\d+_$`.

## Immediate cheat indicators (A)

**A1. Synthetic attack.** A class references an attack method (row "Attack an entity" or "Player attacks directly")
and either a swing method or a tick event (Forge `TickEvent$ClientTickEvent` / `$PlayerTickEvent` in its
descriptors, Fabric `ClientTickEvents`, or a `@Mixin` into `Minecraft.tick` / `class_310.method_1574` *verify*). The
class must not itself be a `@Mixin` into `Minecraft`/`MultiPlayerGameMode` (those wrap the vanilla click). Seen in 12
jars; in each the swing reference follows the attack within a few lines. Vanilla only attacks from the mouse handler, so a
mod that attacks and swings on its own is clicking for the player. Known legit callers are controller mods
(Controlify, MidnightControls) that call `startAttack` only (B2) and are on Modrinth anyway. Ship as warning for one
corpus run, then detect if no legit jar hits.

**A2. Hiding field name.** A field named exactly `nothing_to_see_here` in the jar's own code. In ChatUtils and CustomHitboxes it sits
in one class and its `$1`..`$5` inner classes, next to `Runtime.exec` (3x), an HTTP POST with headers, `lIlI` method
names and hidden `Class.forName` results kept in `lIlI` fields (ChatUtils also XOR-encrypts strings); in triggerbot it
is in 9 classes, next to `Runtime.exec` and an HTTP request with headers. One template, and the POST suggests a
session stealer as well. Detect with B6 or B7 in the same jar; warning alone.

**A3. The `fmt` native loader.** Entries `libs/fmt32.dll` and `libs/fmt64.dll` together, with a `System.load` reference
in the jar (the reports name class `API`, `<clinit>`). Four jars across three disguises (OptiFine, Clumps, a
triggerbot). `fmt` is a C++ formatting library that no Java mod ships as a DLL. Add a `KNOWN_NATIVE_SETS` table
(paths and, once a moderator supplies a sample, SHA-256 of each DLL and strings for `DLL_SIGNATURES`).

**A4. Client-side glowing on players.** A reference to the glowing setter whose owner is a client player class
(`AbstractClientPlayerEntity.func_184195_f` in CreativeCore). Server code cannot name client classes, and making other
players glow on your own screen is player ESP.

**A5. Hitbox via `setBoundingBox`.** The bounding-box setter with a player-class owner, or with the `Entity` owner from
a class that is not an `Entity` subclass (own super chain inside the jar) and handles a render or tick event
(`RenderPlayerEvent`, as in `Optifine.jar`'s `Hitbox`). The genuine Clumps pattern stays clean: `EntityXPOrbBig`
builds an AABB in its own `onUpdate` (`func_70071_h_`) and is an entity subclass. discord-rpc's `NoArmorStandModule`
also calls it from render handlers on `class_1297`.

**A6. Self-destruct.** A class whose simple name is `SelfDestruct` or `UnHook` (with module suffixes) together with,
in the jar, a literal URL ending in `.jar` on `cdn.modrinth.com` or another host (Xiu downloads ImmediatelyFast to put
in its place), `Runtime.exec`, or file deletion. Name alone: B (counts as a module name, B10).

**A7. Disguised popular mod.** The jar's metadata id/name or file name is a popular mod (`rules.popular_identities()`,
which already holds AppleSkin, Clumps, Konkrete, Not Enough Animations, Totem Counter, CreativeCore, ModernFix,
OptiFine) and the deep analysis found any B1-B5, B9 or A-level evidence. A deep result only exists for files unknown to
the hash DB and Modrinth, so this jar is an unpublished build of a famous mod that carries combat or native-loader
code. Raise the strongest such finding to detect with the title "Disguised as X". Also add genuine packages to
`POPULAR_MODS` so `spoof_signal` sees foreign code: `squeek/appleskin/`, `com/blamejared/clumps/`,
`de/keksuccino/konkrete/`, `dev/tr7zw/notenoughanimations/`, `org/embeddedt/modernfix/` (all *verify*; konkrete shows
that injected classes can live inside the genuine namespace, so packages alone are not enough).

## Suspicious in combination (B)

- **B1. Attack call alone** (no swing, no tick): warning. stg ("hit mobs without breaking grass", 1.12.2) calls
  `EntityPlayer.func_71059_n` from `LeftClickEventHandler.onLeftClick` after its own AABB raytrace (`func_72321_a`,
  `func_72327_a`): hitting through grass. Many servers ban it; it is not an aura.
- **B2. Click emulation**: `startAttack` / `startUseItem`, `KeyMapping` press emulation, or reflection on the attack key
  (`keyAttack`, `attackKey`, `keyBindAttack`). Warning; with A1's tick condition, detect. Controller mods call these
  legitimately (published, so not uploaded).
- **B3. Hitbox mixin**: a `@Mixin` targeting `Entity`/`class_1297` whose pool holds a "Get bounding box" name or the
  pick radius (`getPickRadius`, `func_70111_Y`, intermediary *verify*) together with `setReturnValue`. Needs mixin
  method annotations (plan step 1). Warning; FP: entity scaling mods (Pehkui), which are published.
- **B4. Aim**: `putfield` to the client player's yaw and pitch (or their setters) outside a `@Mixin`, in a class that
  also iterates entities. Reading yaw is everywhere (minimaps, HUDs), so this needs opcodes, not pool refs. Warning.
- **B5. Reflection to ESP and camera internals**: `method_5795`/`getFlag` (glowing flag), `method_19318`/`clipToSpace`
  (camera clip). Info; counts toward A7.
- **B6. Commands**: `Runtime.exec` or `ProcessBuilder` in the jar's own code (not nested libraries). Info alone (opening
  a browser for OAuth, JNA's `ldconfig`); warning with B7, A2 or A6.
- **B7. Outgoing POST**: `setRequestMethod` + `getOutputStream` (or `HttpClient` with a body) in a class that also uses
  B6 or member obfuscation (B8): warning ("sends data out and runs commands"). Alone it is telemetry or a crash upload.
- **B8. Member obfuscation**: 20 or more methods/fields matching `[Il]{6,}` across 3+ classes while class names look
  normal. Warning (obfuscation never goes above warning, like `CONFUSING_SHARE`).
- **B9. Unknown native loader**: a Windows DLL in the jar plus `System.load` and `File.createTempFile` in the jar's own
  code, with no known native library package (`com/sun/jna/`, `org/lwjgl/`, `org/newsclub/net/unix/`,
  `ai/catboost/`, `org/sqlite/`, Netty, Opus/RNNoise of Simple Voice Chat, ...). Warning; A3 when the set is known.
  The 8 legit jars with Windows natives in the corpus (Simple Voice Chat, Distant Horizons, C2ME, Controlify, Crash
  Assistant, ...) set the allowlist.
- **B10. Module names**: add class names `targetesp`, `playeresp`, `storageesp`, `blockesp`, `itemesp`, `selfdestruct`,
  `entityaura` to `rules.MODULE_NAMES`; generic words (`hitbox`, `aura`, `esp`, `reach`) only with a `module`/`hack`/
  `feature` suffix (a second suffix tuple). Literals: `xray`, `freecam`, `hitbox`, `entityaura`, `autocart`. A class
  under a path segment `module(s)/combat/`, `modules/render/` or `features/modules/` counts once more. Thresholds stay.
- **B11. Cheat descriptions**: a literal with `bypass` next to a module name or "anti-cheat" ("Bypasses stray's
  Anti-TriggerBot"), and a literal holding 3+ of `target_yaw`, `target_pitch`, `yaw_delta`, `pitch_delta`,
  `since_attack` (leonware's CatBoost aim model header). Warning each; not in server plugins.
- **B12. New client packages**: GHClient `net/gothbreach/ghclient/`, Xiu `dev/nil/xiu/`, leonware `sweetie/leonware/`,
  `ru/nedan/leizu/` (in ModernFix-1.0), pulse `dev/neverdie/`. Detect as `PACKAGE_SIGNATURES` once a second sample or a
  public release confirms the name. Too generic to add: `dev/mark/system/`, `pulse/`, `com/amethyst/standalone/`.
  `org/apache/core/` (totemcounter) is not an Apache project (*verify*): a `ROOT_PACKAGE_TRAPS` candidate.

Context only (C): mixins into `Keyboard.onKey` (keybind and controller mods do this), `renderHitbox` mixins (hitbox
colour mods), AABB construction and raytrace math, event subscription counts, nested jars, the Discord webhook prefix
without a token (Astral's "log coordinates to a webhook"), Microsoft/Xbox auth URLs with `accounts.json` (account
switchers), Spotify and translation APIs, `t.me` and Modrinth links, `/register` and `/l` auto-login strings.

## Rejected as false positives

The checker raised these on library code or ordinary mod code; they are not cheat indicators.

| Flag | Shown on | Why |
|---|---|---|
| Field named `size`/`SIZE` | JNA `WinDef$*`, Gson `LinkedTreeMap`, json-smart `RelationalOperator` | Normal Java names |
| "Forbidden class name" by substring (`esp`, `aim`) | `ApiResponse`, `EntityDespawnListener`, JNA `Carbon$EventTypeSpec`, `Sspi$SecPkgContext_Lifespan`, `javax/annotation/MatchesPattern`, `AutoRespawnModule` | Substrings of ordinary words; quirk's whole-name matching (`checker.content_signals` step 3) already avoids this |
| `[Laby TriggerBot]`, `[Laby ESP]` on method `a` | ProGuard names in konkrete, pulse, discord-rpc | One-letter names; quirk reports short names as info |
| Reflection (`getDeclaredMethod`, `setAccessible`, `invoke`, `forName`) | JNA, Jankson (`MarshallerImpl`, `POJODeserializer`), json-smart, junixsocket, Gson, compat layers | Every library does this; quirk keeps it as table/info |
| `[Reflection Hitbox]` (class with `Constructor` and `Method` fields) | `TextCompat`, JNA `ReflectionUtils`, orbit `LambdaListener` | Reflection caches |
| `defineClass` | json-smart `DynamicClassLoader` (konkrete) | Library; quirk already limits it to own code (info) |
| `System.load`, temp-file extraction, `ldconfig -p` exec | JNA (javaclient), junixsocket and CatBoost (leonware) | How native libraries load; B9's allowlist |
| `Runtime.getRuntime` alone | `PerformanceManager`, `AutoSaveManager`, `ConfigManager` | Memory and CPU queries |
| `Infinity` strings, `Mozilla/5.0` UA | Jankson, Gson, HTTP utils | Parsers and HTTP clients |
| Discord RPC / IPC strings | leonware, totemcounter, Astral | Rich presence |
| `hitbox` keyword in strings or class names | CustomHitboxes (a hitbox colour mod), Localization tables | Visual hitbox mods are common; CustomHitboxes is caught by A2 instead |
| Swing call alone | `AutoFarm`, `Nuker`, `placeBlock`, `useItem` helpers | Placing and mining swing too; only A1's pairing counts |
| AxisAlignedBB creation, event subscription counts | almost every report | Normal mod code |

## Per-jar notes

- **javaclient**: the whole jar is JNA plus a root-level `loader.dll`: a Java front end that loads a native injector.
  Nothing Minecraft-specific in Java; B9 (unknown DLL next to JNA) is the only hook, plus DLL strings if a sample comes.
- **6.jar**: Branchlock only. The checker's advice ("no readable classes means cheat") matches quirk's
  `BAD_CLASS_MIN` warning.
- **BVElytraSwap**, **pulse**: no attack calls. Elytra swap is an inventory macro; pulse is a visual client with
  `AutoPotion`, `ItemSwap`, `TargetEsp`. Policy, not detect.
- **AutoMaceSwap** links its Modrinth page: if that exact file is published, quirk never uploads it and only name rules
  apply. Consider a moderator `cheat` override by hash for such "utility" combat mods.
- **CustomHitboxes**, **ChatUtils**: the A2 template inside harmless-looking mods. Treat as malware too.

## Implementation plan

1. `classfile.py`: keep `with_members`, and per method record name, descriptor, method-level annotations
   (`@SubscribeEvent`, Mixin `@Inject`/`@Redirect`/`@ModifyReturnValue` with their `method` values) and the
   `invoke*`/`putfield` references of its Code (opcode-length walk with `tableswitch`/`lookupswitch`/`wide`; stop on
   error, never raise). Class-level co-occurrence is enough for A1, A2, A3, A5-A7 and can ship first; B3/B4 need this.
   Check the corpus speed numbers (median 0.19 s per jar) afterwards.
2. `deeprules.py`: `ATTACK_CALLS`, `SWING_CALLS`, `CLICK_CALLS`, `BBOX_CALLS`, `GLOW_CALLS`, `ROTATION_REFS`,
   `PLAYER_CLASSES`, `ENTITY_ROOTS`, `TICK_EVENTS`, `RENDER_EVENTS`, `HIDING_MEMBER_NAMES`, `KNOWN_NATIVE_SETS`,
   `NATIVE_LIBRARY_PACKAGES`, `SELF_DESTRUCT_NAMES`, `HITBOX_MIXIN_METHODS`; widen `MC_MEMBER_RE`; extend
   `MODULE_LITERALS`. Add all to `_version()` and bump `DEEP_REVISION` so cached results are recomputed.
3. `rules.py`: B10 class names and a suffixed-names tuple, `POPULAR_MODS` packages (A7), B12 packages after
   verification (bumps `RULESET_VERSION`).
4. `deep.py`: collect the new refs in `_Run.calls`, judge them in `archive_findings` (own code only, nested libraries
   excluded, as for `defineClass`), add the A7 escalation after the walk using `top_meta` and the file name, and new
   families (`combat`, `stealer`) so score categories stay separate. New table "Game actions" (class, method, call).
5. `jarfixtures.py` / `test_deep.py`: `ClassBuilder` support for fields, methods with Code and method annotations;
   fixtures per mapping set for A1 (intermediary, MCP+SRG, Mojang), A2, A3 (`fake_dll` under `libs/fmt*.dll`), A4, A5
   and the Clumps-style own-entity negative, A6, A7 (fabric id `appleskin` + hitbox mixin); negatives: JNA-bundling
   mod, controller mod calling `startAttack` only (warning), block placer calling swing only (nothing), json-smart
   `defineClass` (info).
6. Corpus: run the 220 legit jars (and the 600-project corpus jars if downloaded again) before enabling detect; A-rules
   must hit none. Record the numbers in [mod-upload.md](../mod-upload.md) and update the tables there and in
   [detections.md](../detections.md).
7. Ask the moderator for the jars (or at least `libs/fmt32.dll`, `libs/fmt64.dll`, `000/x64-windows.dll`,
   `loader.dll`) to add hashes and DLL strings, and to confirm the *verify* names against them.
