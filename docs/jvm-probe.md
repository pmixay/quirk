# JVM probe

The JVM probe is a small library (`crates/jvmprobe`) that the agent loads into each Minecraft java process. Inside
the process it asks the JVM itself, through JNI and JVMTI, what is loaded and running. It is read-only: nothing is
redefined, retransformed or suspended, and the library is unloaded when it is done.

## What it collects

| Data | How | Used for |
|---|---|---|
| Every loaded class, grouped by package, class loader and code source (the jar it came from, or none) | `GetLoadedClasses`, `GetClassLoader`, `Class.getProtectionDomain().getCodeSource().getLocation()` | cheat packages, classes defined from memory, boot class path additions, cheat module names, jars outside the game folders |
| Constant pools of non-JDK classes, searched for the server's signatures | `GetConstantPool` + Aho-Corasick inside the probe | signature hits attributed to a class, its loader and its jar |
| Class loaders (class, name, parent, own jar) | JNI calls on the loader objects | unknown loaders and what they loaded |
| Java agents and the class transformers they registered | heap walk for `sun.instrument.InstrumentationImpl` (only when it is loaded), then its transformer lists | agents attached at runtime, transformers with no jar behind them |
| Every thread's stack (24 frames) | `GetAllStackTraces` | which flagged code is running |
| JVM properties (version, command, boot class path appends, agent-related keys) | JVMTI system properties, `System.getProperty` | boot class path changes |

On a test JVM with ~900 classes the whole run takes under 10 ms. A modded game has 30 to 60 thousand classes; the
constant-pool scan has a 20 s budget (classes are still listed after it), and the agent abandons the probe after 90 s.

## How it gets into the game

1. The agent embeds the probe DLL at build time (CI builds `quirk-jvmprobe` first and refuses to build without it).
2. It writes the DLL to a fresh folder under `%ProgramData%` (readable by the game's user), reads it back and compares it
   with the embedded copy, and keeps it open with write and delete sharing denied, so it cannot be swapped.
3. It writes a parameter block, the DLL path and the request into the game process, calls `LoadLibraryW` there with
   `CreateRemoteThread`, finds the module, and starts the probe's `quirk_probe_run` export with the block.
4. Request and report are sealed with ChaCha20-Poly1305 under a key that exists only for that run.
5. It reads the report from the buffer the probe published, frees it, unloads the probe, frees the block and deletes
   the file. A probe that does not finish in time is left alone, because killing a thread inside the JVM could
   deadlock the game.

The probe's file, folder and module name are excluded from every other check (see `analysis/selfid.py`), and so is
the probe's own thread (`quirk-probe`).

## Can it replace memory scanning?

Partly, and that is how it is wired now:

- **Replaced:** the signature search. For a process the probe inspected, the memory scan no longer searches the
  heap for signatures (`skip_signature_pids`). The probe matches the same signatures in the constant pools of the
  classes that are actually loaded, which is faster, cannot be confused by chat messages or server MOTDs, and says
  which class, loader and jar each hit belongs to.
- **Kept:** the native checks (manually mapped PE images, modules hidden from the module list, injected code that
  references JNI or JVM attach APIs, loaded and recently unloaded cheat DLLs, window titles). They look at the process
  from outside, below the JVM, where injected native code lives, and a cheat in the same process could lie to an
  in-process view.
- **Fallback:** when the probe cannot run (32-bit Java, no `jvm.dll`, injection refused, a build without the probe),
  the memory scan does the full signature search as before.

## Checks (initial set)

See "Game internals (JVM probe)" in [detections.md](detections.md).

## Limits and next steps

- 64-bit Java only for now (32-bit needs a 32-bit probe build and WOW64-aware injection).
- A cheat already in the process could hook JVMTI or JNI to hide itself; cross-checks against the outside memory view
  are future work.
- The lists of known class loaders, generated class names and trusted client namespaces
  (`server/quirk_server/jvm_signatures.py`) should be tuned from real reports of Fabric, Forge, NeoForge, Lunar,
  Badlion, LabyMod and Feather games.
- Next checks to build on the same data: Minecraft classes modified at runtime on vanilla, mixin targets of unknown
  mods, a hash database of known cheat classes, and cross-checking loaded jars against the mod scan.
