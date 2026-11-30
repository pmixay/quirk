# DLL accounting

`.dll` used to sit in `signatures.DATA_EXTENSIONS`, so any execution trace that
named a DLL was reported as "Program disguised as a .dll file was run" (detect).
A clean Windows 11 scan produced such detects for `shell32.dll`,
`appresolver.dll`, `windows.storage.dll`, `explorerframe.dll` (MuiCache, each
twice) and for the DiskInternals preview image (Prefetch).

## Root causes

1. **MuiCache lists every program twice.** Each executable has a
   `<path>.FriendlyAppName` and a `<path>.ApplicationCompany` value; both were
   stripped to the same path and judged separately (and the same key exists in
   more than one hive). Fix: one entry per program and source
   (`registry.py`, also `executed_paths`).
2. **Resource references.** MuiCache also stores `@C:\...\shell32.dll,-21787`
   labels that were read from a DLL. These are not executions and are skipped
   explicitly (`libraries.is_resource_reference`).
3. **`.dll` was treated as a data extension**, regardless of location. DLLs
   appear in MuiCache / BAM / UserAssist / PCA when a host (`rundll32`,
   `control.exe`, shell handlers) uses them, and in Prefetch when a vendor tool
   really runs a DLL-named image. Fix: a DLL-family class judged by location.
4. **Prefetch ignored its own evidence.** A `.pf` lists the image's full path
   among its references; it is now resolved (`Volumes`) and judged by folder.

## Reference data

`signatures.LIBRARY_EXTENSIONS` (extension -> level outside trusted folders):
`.dll`, `.sys`, `.mui` detect (as before: they were data extensions); `.ocx`,
`.drv`, `.ax`, `.efi` warning (as before: unusual extension). `.cpl` stays an
executable extension. `.nls` stays a data extension.

`analysis/libraries.py`:

* `SYSTEM_LIBRARY_DIRS`: below `\Windows`: System32 (incl. DriverStore,
  drivers), SysWOW64, Sysnative, WinSxS, Microsoft.NET, assembly, SystemApps,
  ImmersiveControlPanel, SystemResources, servicing, ShellExperiences, INF,
  Boot, Globalization, System. Writable folders inside Windows (Temp, Tasks,
  Tracing, debug, spool, Fonts, Registration\CRMLog) and any other Windows
  subfolder are not trusted. `%SystemRoot%`, `%windir%`, `\SystemRoot` are
  expanded.
* `INSTALL_ROOT_RE`: `Program Files`, `Program Files (x86)` (admin-writable
  only). ProgramData and AppData are deliberately not trusted.
* `VENDOR_LIBRARY_IMAGES`: DLL-named images that a vendor really runs, valid
  only in the vendor's own Program Files folder (`DiskInternals.Preview.dll`
  in `\DiskInternals\`). The same name in Downloads/Temp is judged normally.
* `is_resource_reference`, `resolve_image_path`, `judge_library_image`.

DLL hosts (rundll32, regsvr32, dllhost, `dotnet x.dll`, Electron/Chromium) were
checked: they appear as `.exe` traces and never produce a DLL-named image, so
they need no data; their DLL targets are only seen via MuiCache-style traces and
are covered by the location rule. Not added on purpose.

## Levels

| Trace | Location of the DLL-family file | Level |
|---|---|---|
| MuiCache, Compatibility Assistant, BAM, UserAssist, PCA | Windows system library folders | nothing |
| Prefetch, running process (real process image) | Windows system library folders | info |
| any | Program Files, not a known vendor image | info |
| any | known vendor image in its vendor folder | nothing |
| any | user folders, Temp, AppData, ProgramData, other drives, Windows root or Windows\Temp, unknown folder | unchanged: detect (`.dll`, `.sys`, `.mui`) / warning (`.ocx`, `.drv`, `.ax`, `.efi`) |
| Prefetch without a resolvable image path | unknown | unchanged detect; known vendor name: warning |

Cheat-name matching is independent of location (a cheat-named DLL in System32 or
Program Files is still detect). Executables renamed to `.png`, `.mp3`, `.txt`,
`.jar`, `.zip`, ... stay detect in every location.

## Audited, unchanged

* `memory.py` modules / unloaded modules: cheat names, user-folder DLLs without
  version info and size matches are unaffected by `.dll` being a library;
  `unlisted_images` already skips the Windows folder.
* `dlls.py`: scans user locations only; system paths are allowlisted by the agent.
* `filecheck.py` (`.exe`/`.dll` exemption for MZ files): left alone, extending it
  to `.sys` would hide a driver loader in Downloads.
* The file-dialog "DLL picked" rule (registry) is a different signal and is unchanged.

## docs/detections.md rows to change

* "Running program disguised as a data file" and "Program disguised as a data file
  was run" (Prefetch, BAM block): add "a `.dll`/`.sys`/`.mui` image only counts
  outside Windows system folders and Program Files (info there; vendor images
  in their own folder are quiet)".
* "Program with an unusual extension": note that `.ocx/.drv/.ax/.efi` follow the
  same location rule.
* New info row: "DLL-named program image in Program Files or the Windows folder".
* MuiCache: "resource references (`@...dll,-N`) are not executions; one entry per program".
