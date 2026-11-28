"""Batch Modrinth lookups by file hash.

``POST {api}/version_files`` with ``{"hashes": [...], "algorithm": "sha512"}``
returns ``{hash: version}`` for the hashes Modrinth knows; absent hashes are
not on Modrinth. Project slugs/titles come from ``GET {api}/projects?ids=``.

Network problems never turn into "not found": the affected hashes are
reported as failed and the checker treats them as unverified.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

log = logging.getLogger("quirk.modcheck")

USER_AGENT = "quirk-server/0.1"
BATCH = 200
PROJECT_BATCH = 100
TIMEOUT = 20.0


@dataclass(slots=True)
class ModrinthVersion:
    project_id: str
    version_id: str = ""
    version_number: str = ""
    version_name: str = ""
    filename: str = ""
    loaders: list[str] = field(default_factory=list)
    project_slug: str = ""
    project_title: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> ModrinthVersion | None:
        if not isinstance(d, dict) or not d.get("project_id"):
            return None
        return cls(
            project_id=str(d.get("project_id") or ""),
            version_id=str(d.get("version_id") or ""),
            version_number=str(d.get("version_number") or ""),
            version_name=str(d.get("version_name") or ""),
            filename=str(d.get("filename") or ""),
            loaders=[str(x) for x in d.get("loaders") or [] if isinstance(x, str)],
            project_slug=str(d.get("project_slug") or ""),
            project_title=str(d.get("project_title") or ""),
        )

    @property
    def label(self) -> str:
        name = self.project_title or self.project_slug or self.project_id
        return f"{name} {self.version_number}".strip()


@dataclass(slots=True)
class LookupResult:
    found: dict[str, ModrinthVersion] = field(default_factory=dict)
    not_found: set[str] = field(default_factory=set)
    failed: set[str] = field(default_factory=set)
    error: str | None = None


def _parse_version(h: str, v: Any) -> ModrinthVersion | None:
    if not isinstance(v, dict) or not v.get("project_id"):
        return None
    files = v.get("files") if isinstance(v.get("files"), list) else []
    filename = ""
    for f in files:
        if not isinstance(f, dict):
            continue
        hashes = f.get("hashes") if isinstance(f.get("hashes"), dict) else {}
        if h in {str(x).lower() for x in hashes.values()}:
            filename = str(f.get("filename") or "")
            break
    return ModrinthVersion(
        project_id=str(v.get("project_id")),
        version_id=str(v.get("id") or ""),
        version_number=str(v.get("version_number") or ""),
        version_name=str(v.get("name") or ""),
        filename=filename,
        loaders=[str(x) for x in v.get("loaders") or [] if isinstance(x, str)][:8],
    )


def lookup_hashes(
    http: httpx.Client,
    api: str,
    hashes: list[str],
    algorithm: str = "sha512",
    *,
    timeout: float = TIMEOUT,
) -> LookupResult:
    """Looks up file hashes on Modrinth. Stops at the first failing batch
    (the remaining hashes are marked failed) so an unreachable API costs one
    timeout, not one per batch."""
    res = LookupResult()
    todo = sorted({h.lower() for h in hashes if h})
    url = api.rstrip("/") + "/version_files"
    for i in range(0, len(todo), BATCH):
        chunk = todo[i : i + BATCH]
        if res.error is not None:
            res.failed.update(chunk)
            continue
        try:
            r = http.post(
                url,
                json={"hashes": chunk, "algorithm": algorithm},
                headers={"User-Agent": USER_AGENT},
                timeout=timeout,
            )
            if r.status_code != 200:
                res.error = f"Modrinth answered HTTP {r.status_code}"
                res.failed.update(chunk)
                continue
            data = r.json()
            if not isinstance(data, dict):
                res.error = "unexpected Modrinth response"
                res.failed.update(chunk)
                continue
        except (httpx.HTTPError, ValueError) as e:
            res.error = f"Modrinth unreachable: {type(e).__name__}"
            res.failed.update(chunk)
            continue
        found = {str(k).lower(): v for k, v in data.items()}
        for h in chunk:
            v = _parse_version(h, found.get(h)) if h in found else None
            if v is not None:
                res.found[h] = v
            else:
                res.not_found.add(h)
    if res.error:
        log.warning("modrinth lookup: %s (%d hashes unverified)", res.error, len(res.failed))
    return res


def fetch_projects(http: httpx.Client, api: str, project_ids: list[str], *, timeout: float = TIMEOUT) -> dict[str, tuple[str, str]]:
    """``project_id -> (slug, title)``; failures are ignored (best effort)."""
    out: dict[str, tuple[str, str]] = {}
    ids = sorted({p for p in project_ids if p})
    url = api.rstrip("/") + "/projects"
    for i in range(0, len(ids), PROJECT_BATCH):
        chunk = ids[i : i + PROJECT_BATCH]
        try:
            r = http.get(url, params={"ids": json.dumps(chunk)}, headers={"User-Agent": USER_AGENT}, timeout=timeout)
            if r.status_code != 200:
                break
            data = r.json()
        except (httpx.HTTPError, ValueError):
            break
        if not isinstance(data, list):
            break
        for p in data:
            if isinstance(p, dict) and p.get("id"):
                out[str(p["id"])] = (str(p.get("slug") or ""), str(p.get("title") or ""))
    return out
