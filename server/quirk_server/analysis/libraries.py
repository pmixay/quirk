"""Libraries (DLL family) in execution traces.

Execution traces (BAM, UserAssist, MuiCache, Compatibility Assistant, PCA,
Prefetch, running processes) name *programs*. A name that ends in ``.dll`` is
not automatically "a program renamed to a data extension": Windows records
DLLs that a host (``rundll32``, ``control.exe``, shell preview handlers...)
loaded, and a few vendor tools really ship a DLL-named image. What matters is
**where** the file lives, so this module holds the reference data and a single
judgement that every trace source shares.

Levels (the same evidence is never weakened where it is suspicious):

* user folder, temp, other drive, unknown folder, ProgramData -> unchanged
  (``.dll``/``.sys``/``.mui`` detect, other library extensions warning);
* Program Files / Program Files (x86) / WindowsApps -> info (context);
* known vendor image in its own install folder -> nothing;
* Windows system library folders -> nothing for host-launched traces, info for
  a real process image.

Cheat-name matching is separate (``names.match_exec_name``) and applies
everywhere, including the folders above.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .. import signatures as sig
from .names import basename, extension

LIBRARY_EXTENSIONS = sig.LIBRARY_EXTENSIONS  # table lives in signatures.py

#: Folders below the Windows directory that hold system libraries (Windows is
#: protected, so a library there is not user-placed).
SYSTEM_LIBRARY_DIRS = (
    "system32", "syswow64", "sysnative", "winsxs", "microsoft.net", "assembly", "systemapps",
    "immersivecontrolpanel", "systemresources", "servicing", "shellexperiences", "inf", "boot",
    "globalization", "system",
)  # system32\driverstore and system32\drivers are below system32
#: Writable by non-admin processes even inside the Windows folder: never trusted.
_WINDOWS_WRITABLE = ("\\temp\\", "\\tasks\\", "\\tracing\\", "\\debug\\", "\\registration\\crmlog", "\\spool\\", "\\fonts\\")
#: Machine-wide install roots for ordinary applications (admin-writable only;
#: ProgramData and AppData are deliberately not here).
INSTALL_ROOT_RE = re.compile(r"^(?:[a-z]:)?\\program files(?: \(x86\))?\\", re.IGNORECASE)
_WINDOWS_RE = re.compile(r"^(?:[a-z]:)?\\windows\\", re.IGNORECASE)
_ENV_ROOTS = (
    (re.compile(r"^%(?:systemroot|windir)%", re.IGNORECASE), "\\windows"),
    (re.compile(r"^\\systemroot", re.IGNORECASE), "\\windows"),
    (re.compile(r"^%programfiles(?:\(x86\))?%", re.IGNORECASE), "\\program files"),
)

#: Vendor tools that really run a DLL-named image from their own install
#: folder (DiskInternals' shell preview host). Image name -> folder fragment
#: that must appear below Program Files. Anywhere else the same name is judged
#: like any DLL-named image, so copying the name into Downloads does not help.
VENDOR_LIBRARY_IMAGES: dict[str, str] = {
    "diskinternals.preview.dll": "\\diskinternals\\",
}

#: MuiCache stores indirect resource strings next to executable entries:
#: ``@C:\Windows\System32\shell32.dll,-21787`` or ``ms-resource:`` names.
_RESOURCE_REF = re.compile(r"^@|,\s*-\d+$|ms-resource:", re.IGNORECASE)


def is_resource_reference(value_name: str) -> bool:
    """True for string-resource references (labels read out of a DLL), which
    are not an execution of that DLL."""
    return bool(_RESOURCE_REF.search(value_name.strip()))


def _expand(path: str) -> str:
    p = path.strip().strip('"')
    for pat, repl in _ENV_ROOTS:
        m = pat.match(p)
        if m:
            p = repl + p[m.end():]
            break
    return p.replace("/", "\\")


def location_class(path: str) -> str:
    """``system`` (Windows library folders), ``install`` (Program Files...) or
    ``other`` (everything else, including unknown folders)."""
    low = _expand(path).lower()
    if _WINDOWS_RE.match(low):
        rest = _WINDOWS_RE.sub("", low, count=1)
        if any(w in "\\" + rest for w in _WINDOWS_WRITABLE):
            return "other"
        if any(rest.startswith(d + "\\") for d in SYSTEM_LIBRARY_DIRS):
            return "system"
        return "other"
    if INSTALL_ROOT_RE.match(low):
        return "install"
    return "other"


@dataclass(slots=True, frozen=True)
class LibraryVerdict:
    severity: str  # "detect" | "warning" | "info" | "" (nothing to report)
    kind: str  # "disguise" | "unusual" | "context"
    location: str  # "system" | "install" | "vendor" | "other"


def judge_library_image(path: str, process_image: bool = False) -> LibraryVerdict:
    """Level of a program trace whose file has a library extension.

    ``process_image`` is True when the trace proves the file itself was the
    process image (Prefetch, running process); False for traces that also
    record the targets of library hosts (MuiCache, BAM, UserAssist, PCA)."""
    ext = extension(path)
    base = LIBRARY_EXTENSIONS.get(ext, "warning")
    loc = location_class(path)
    if loc == "system":
        return LibraryVerdict("info" if process_image else "", "context", "system")
    if loc == "install":
        frag = VENDOR_LIBRARY_IMAGES.get(basename(path).lower())
        if frag and frag in _expand(path).lower():
            return LibraryVerdict("", "context", "vendor")
        return LibraryVerdict("info", "context", "install")
    return LibraryVerdict(base, "disguise" if base == "detect" else "unusual", "other")


def verdict_title(v: LibraryVerdict, path: str, verb: str = "was run") -> tuple[str, str]:
    """``(title, category)`` for a non-empty verdict, with the wording the
    pipeline already used for the detect / warning levels."""
    ext = extension(path)
    if v.kind == "disguise":
        return f"Program disguised as a {ext} file {verb}", "fake_ext"
    if v.kind == "unusual":
        return f"Program with an unusual extension ({ext}) {verb}", "fake_ext"
    where = "the Windows folder" if v.location == "system" else "an install folder"
    return f"Library-named program ({ext}) {verb} from {where}", "library_image"


def resolve_image_path(image_name: str, references: list[str], normalize: Callable[[str], str] = lambda s: s) -> str | None:
    """Full path of a prefetch image: the reference whose file name equals the
    image name (a prefetch file lists its own image among the files it touched)."""
    want = image_name.strip().lower()
    for ref in references:
        path = normalize(ref)
        if basename(path).lower() == want:
            return path
    return None
