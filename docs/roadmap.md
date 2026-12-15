# Roadmap

Deferred work, in rough priority order. Items move into `detections.md` when they ship.

## Keep detection data off the player's PC

Today the server sends signatures (memory and constant-pool patterns, name hints) to the scanner for each scan. They
are encrypted in transit but sit in the scanner's memory, where a determined attacker could read them.

- Send hashes instead of patterns where matching allows it: class names, package names and constant-pool strings can
  be hashed by the probe (per-scan salt) and matched on the server.
- Move matching to the server: the probe already returns every loaded class name; it can return salted hashes of
  constant-pool strings so the server does the matching.
- Keep raw patterns only for the native memory fallback, sent per process and wiped after use.

## Obfuscation and hardening of the scanner

- Obfuscate the agent and the probe (strings, control flow), rotate per build.
- Integrity checks inside the probe (its own code, JVMTI and JNI function tables) and cross-checks between the
  in-process view and the outside memory view, to catch cheats that hook JVMTI to hide.
- Per-download variation of the binary beyond the embed slot.

## Launcher-specific mods

Lunar, Badlion, LabyMod and Feather have their own mod and addon systems that are not parsed yet (the folders are
scanned for jars, see [launchers.md](launchers.md)). Parse their mod lists and bundles, and tune the JVM probe's trusted
client namespaces from real reports of each client.

## macOS and Linux

Windows only for now. A macOS and Linux agent needs its own collectors (processes, files, logs, launch traces) and the
probe already builds there (its test runs on Linux through `Agent_OnAttach`).

## JVM probe

- 32-bit Java (32-bit probe build, WOW64-aware injection).
- Minecraft classes modified at runtime on vanilla, mixin targets of unknown mods.
- A database of known cheat class hashes built from probe reports.
- Cross-check loaded jars against the mod scan.

## Unknown mods

- Rules from a third-party checker's reports on 26 cheat jars, most disguised as popular mods: synthetic attack
  calls, the `nothing_to_see_here` field, the `fmt32/fmt64.dll` loader, hitboxes, ESP and disguised popular mods. Plan
  and false-positive notes: [proposals/mod-scanner-improvements.md](proposals/mod-scanner-improvements.md).
- Bytecode features of unknown jars (combat hooks, rendering through walls, reach changes) from class summaries the
  agent sends.
- Moderator decisions (this mod is clean / a cheat) from the panel, stored in the mod cache and applied to every
  later scan.

## Operations

- Update signatures and reference lists without redeploying the server.
- A Windows CI job that runs a full scan end to end against a local server.
