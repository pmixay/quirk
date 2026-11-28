# VoidCheck

Memory forensics & mod scanning tool for Minecraft cheat detection.

## Features

- **Memory Forensics** — scans Java process memory for known cheat signatures, DLL injection, hidden modules, Java agents
- **Mod Scanner** — analyzes .jar mods against a cheat database (loaded from GitHub Gist), checks metadata, Modrinth API, Xaero's minimap detection, renamed cheats
- **DLL Scanner** — checks system for suspicious/cheat DLLs, recently deleted DLLs
- **BAM Registry** — reads Browser Access Monitor keys for recent execution history
- **Filecheck** — verifies Minecraft launcher and game files for tampering
- **Tool Catalog** — manages external anti-cheat tools (install, run, delete)

## Architecture

- `desktop_pyqt.py` — PyQt6 desktop app with WebEngine UI, bridge to Python core
- `core/memory_scan.py` — Win32 API memory forensics (ctypes), cheat profiles, signature scanning (multithreaded, 8 threads)
- `core/scanner.py` — DLL analysis, mod scanning, BAM registry, tool catalog, filecheck
- `ui/` — HTML/CSS/JS frontend (WebChannel bridge to Python)
- `checkmods_standalone.ps1` — standalone PowerShell mod scanner

## Build

```
pip install pyinstaller PyQt6 PyQt6-WebEngine
python -m PyInstaller --noconfirm VoidCheck.spec
```

Output: `dist/VoidCheck.exe`

## Requirements

- Windows 10/11
- Python 3.13+
- PyQt6 + PyQt6-WebEngine
