# Doomsday: forensics and detection

Notes from a Doomsday loader jar a moderator supplied (disassembled with `javap`, never run) and from a real scan of a
Lunar game it was injected into. The jar itself is not stored in the repository.

## The loader jar

- One jar for every way of starting it. All of them call the same bootstrap:
  - `Main-Class` (`java -jar`);
  - `Premain-Class` with `Can-Retransform-Classes` (`-javaagent`);
  - a Fabric entrypoint and a Forge `mods.toml`, both with mod id `dd`;
  - `mcmod.info` for old Forge;
  - a ModLoader `mod_d` class;
  - two LabyMod addon descriptors (`addon3.json`, `addon4.json`) that pose as the legit "Full Bright" addon.
- Its own classes are single letters directly in package `net.java` (`net.java.f`, `.h`, `.n`...), a name chosen to
  look like the Java runtime.
- `net.java.n` is a `ClassLoader`. It reads extensionless resources (`/64FV7OQUIMC8I`, 2.2 MB, and `/net/java/a` to
  `/net/java/e`), decrypts them, and `defineClass`es the result with no code source. The real client never exists as
  a file.
- Its strings are built character by character at runtime (`StringBuilder.append(char)`), so its constant pools hold no
  readable text. Decoded:
  - "Error load DoomsDay";
  - "Error load DoomsDay - update not found";
  - "Stored 1/2/3";
  - "doomsday";
  - `VirtualAlloc`, `VirtualProtect`, `VirtualFree` through JNA (`com.sun.jna.Native`, `kernel32`): it maps native
    code into the process;
  - `java.io.tmpdir`, the process id from `RuntimeMXBean`.
- It downloads updates over a raw `SocketChannel` to hard-coded IP addresses (no DNS lookup). It caches them as files
  with numeric names in a folder called `doomsday` under the working directory, unless it is configured otherwise.

## What the real scan showed

- Inside the game:
  - 1413 classes defined from memory with names full of private-use characters;
  - their class loader is itself a hidden class (`wt ....0x0000018812354000`).
- Prefetch: `java.exe` loaded `Downloads\1UB37IN.JAR`, a random name, and that jar has since been deleted.
- In the Lunar process, the heap holds Lunar's own anti-cheat blocklist. It contains `doomsdayclient.com`, the
  published Doomsday strings and dozens of other clients' names. String hits there are no evidence.

## After the self-destruct

A second real scan, taken after Doomsday's self-destruct, still showed:
- its 1678 classes, loaded by the hidden class loader (classes stay in memory until the game closes);
- the random-named download jars in Java's prefetch references;
- the journal: Chrome finished the download (`.crdownload` renamed to `hz6ur9su6bm.jar`). Three minutes later the jar
  was deleted, created and deleted again within the same second.

## What a public Doomsday checker looks for

A moderator supplied "Meow Doomsday Fucker", a public Doomsday memory checker (.NET 6 single-file program; its assembly
was unpacked and decompiled, never run). It has two features:
- It reads every committed, readable region below 100 MB of each `java.exe` / `javaw.exe` process (read-only,
  read-write, read-execute and read-write-execute; guard pages skipped). It looks for nine ASCII strings and reports
  "Doomsday client detected" on the first hit. It only tests offsets that are multiples of 4, which fits Java's
  Latin-1 string arrays in the heap: these are strings of the client as they sit in the game's memory.
- Its "JAR parser" only downloads Orbdiff's JARParser from GitHub and starts it. That tool lists the jars that Java's
  prefetch files reference, which the prefetch check already covers.

The nine strings are now memory signatures (they are kept in `signatures.py`, sent only for the scan and shown only to
admins). quirk searches at every offset, in ASCII and UTF-16, and through the whole heap, so it finds everything that
checker finds. The strings are not all equally safe:
- Five are 10 to 19 characters of random-looking text. One hit is a detect, like the two strings published in the 6.0
  guide.
- Four are short or repetitive (5 to 8 characters, one of them `JJJJnnnn`), and could turn up by chance in a large heap
  or in texture data. Alone they are only context. They belong to the same group as the other Doomsday strings: when
  two different strings of that group hit in one process, each one counts as a detect. The game internals check uses
  the same rule for strings it finds in classes. Jar scans never match the short ones, because a jar has no group to
  back them up.

As with every heap signature, hits in Lunar, Badlion, Feather or LabyMod stay context, because their anti-cheat
blocklists contain such strings.

## Identification

Every check above is generic and names no client. "Doomsday client" is a separate finding that the client
identification builds from exact evidence (see "Client identification" in [detections.md](detections.md)):
- the loader's `net.java` classes in the game or in a jar;
- its `doomsday` folder;
- its known strings in memory (the short ones only together with another one);
- strings it builds one character at a time in a jar ("Error load DoomsDay", `--doomsdayargs=`);
- its obfuscator's fingerprint in the game: a hidden class loader and 200+ unprintable class names that share one build
  marker before their last 1 or 2 characters. In the post-self-destruct scan, 99.7% of 1678 names did.

Admins see the evidence as the finding's detail; moderators see "Doomsday client" with no detail.

## Checks that catch it

| Trace | Check |
|---|---|
| Hidden class loader with memory-defined classes | Game internals: detect |
| Obfuscated class names from memory | Game internals: detect |
| `net.java.*` classes loaded in the game (mod or agent) | Game internals: detect |
| Loader jar in a mods folder or LabyMod addons folder | Mod scan: `net/java/` rule, detect |
| Loader jar uploaded or scanned in the panel | Deep analysis: `net/java/` rule and "encrypted client behind every loader's entry point", detect |
| `doomsday` cache folder in the game folder, the game's working directory or next to a jar Java ran | Traced files: detect |
| Jar run with Java and deleted | Traced files: warning, and the journal's deletion rules when it happened in the window |
| Random download names (`1UB37IN.jar`, `HZ6UR9SU6BM.jar`) run with Java | Prefetch: detect for two or more |
| Self-destruct: the jar deleted, written again and deleted within a second, minutes after Chrome finished downloading it | Journal: "File wiped and deleted after Java ran it", detect |
| Its strings in the game's heap (6.0 guide, public Doomsday checker) | Memory: client evidence (short strings: two different ones in one process) |
| Native code mapped through JNA | Memory: threads started in unbacked memory, PE headers or API strings in private executable memory (only when it leaves such traces) |
| Its cloud traffic | Not visible by name: it connects to raw IP addresses, so the DNS cache does not show it |
