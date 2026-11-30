"""Client identification: which cheat clients the evidence points to.

Analyzers keep their findings generic ("Classes defined from memory by a hidden
class loader", "File wiped and deleted after Java ran it"). When they also see
exact evidence of one specific client (its code or signatures in the game, its
files, its servers), they record it as private evidence on their stage report
(:meth:`StageReport.evidence_for`). This module turns all of a scan's evidence
into one "<Client> client" finding per client:

* the finding is a detect when any exact evidence was found (a warning when
  only plain-text mentions were);
* moderators see the client and where the evidence was found (game memory,
  loaded classes, files...), never the evidence itself;
* admins also see every piece of evidence (signatures, matched strings).
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from .report import StageReport, severity_rank

if TYPE_CHECKING:
    from .db import Database

KIND = "clients"
TITLE = "Client identification"


def build(stage_reports: dict[str, tuple[str, dict]]) -> StageReport | None:
    """``stage_reports``: kind -> (stage title, stored report dict)."""
    by_client: dict[str, list[tuple[str, str, str, bool]]] = defaultdict(list)
    for _kind, (title, rep) in stage_reports.items():
        for e in (rep or {}).get("evidence") or []:
            if isinstance(e, dict) and e.get("client"):
                by_client[str(e["client"])].append((title, str(e.get("proof") or ""), str(e.get("level") or "detect"),
                                                    bool(e.get("inactive"))))
    if not by_client:
        return None
    rep = StageReport(KIND, TITLE)
    rows = []
    for client in sorted(by_client, key=str.lower):
        items = by_client[client]
        active = [i for i in items if not i[3]]
        pool = active or items
        level = max((i[2] for i in pool), key=severity_rank)
        where = sorted({i[0] for i in items})
        n = len(items)
        f = rep.add(level, f"{client} client",
                    f"{n} piece{'s' if n != 1 else ''} of evidence that this is {client}, found in: {', '.join(where)}. "
                    "The evidence itself is shown to admins only.", "client", inactive=not active)
        f.private_detail = "\n".join(f"- {t}: {p}" for t, p, _, _ in items[:30]) + (f"\nand {n - 30} more" if n > 30 else "")
        rows += [[client, t, p, lv + (" (old)" if old else "")] for t, p, lv, old in items]
    rep.table("Client evidence", ["Client", "Found in", "Evidence", "Level"], rows, open=True, private=True)
    return rep


def report(db: Database, pin_id: int, titles: dict[str, str]) -> dict[str, Any] | None:
    """The client identification report of a scan, from its stored stage reports."""
    reps: dict[str, tuple[str, dict]] = {}
    for row in db.query("SELECT kind, analysis FROM results WHERE pin_id = ? AND analysis IS NOT NULL", (pin_id,)):
        try:
            reps[row["kind"]] = (titles.get(row["kind"], row["kind"]), json.loads(row["analysis"]))
        except ValueError:
            continue
    built = build(reps)
    return built.to_dict() if built else None
