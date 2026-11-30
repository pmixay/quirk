"""Report model shared by every analyzer.

Each finished agent task is turned into one :class:`StageReport`. The panel
renders reports generically (summary cards, findings, collapsible tables), so
a new detection module needs no UI work: it only has to fill a ``StageReport``.

Finding levels (product rules):

* ``info`` — facts and logs (something disabled, a trace that only *supports*
  a verdict). Shown neutral.
* ``warning`` — a bigger violation or malfunction than info; rendered like
  info with a "!" badge ("suspicious, needs attention").
* ``detect`` — severe violation / highly suspicious / confirmed signal; checks
  that give (practically) no false positives. One detect flags the scan on its
  own — detections never require confirmation from other families.

Every finding has a name (``title``, shown on top) and a justification
(``detail``: path, hash, matched value...) shown underneath.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES: tuple[str, ...] = ("info", "warning", "detect")
_RANK = {name: i for i, name in enumerate(SEVERITIES)}
#: Older/finer names accepted for convenience and mapped onto the 3 levels.
ALIASES = {"high": "detect", "critical": "detect", "low": "info", "medium": "warning"}

#: Score contribution per finding. A detect alone reaches the "cheater"
#: threshold; info/warning add up per category (capped) and can never reach
#: it on their own, however many there are.
WEIGHTS = {"info": 2, "warning": 12, "detect": 100}
INFO_CAP_PER_CATEGORY = 8
CATEGORY_CAP = 36
NON_DETECT_CAP = 99
#: Verdict thresholds on the score.
#: Verdicts are exactly clean / suspicious / cheater.
THRESHOLDS = (("cheater", 100), ("suspicious", 12))

DEFAULT_TABLE_CAP = 500


def normalize_severity(severity: str | None) -> str | None:
    if severity is None:
        return None
    s = ALIASES.get(severity, severity)
    return s if s in _RANK else None


def severity_rank(severity: str | None) -> int:
    """-1 for ``None``/unknown, otherwise the index in :data:`SEVERITIES`."""
    s = normalize_severity(severity)
    return -1 if s is None else _RANK[s]


def max_severity(values: list[str | None]) -> str | None:
    best: str | None = None
    for v in values:
        if severity_rank(v) > severity_rank(best):
            best = normalize_severity(v)
    return best


@dataclass(slots=True)
class Finding:
    """One detection: ``title`` = name, ``detail`` = justification."""

    severity: str
    title: str
    detail: str = ""
    category: str = ""
    #: An old trace (more than 7 days before the check, or time unknown): still
    #: listed with the detects, marked inactive, and scored like a warning.
    inactive: bool = False

    def __post_init__(self) -> None:
        s = normalize_severity(self.severity)
        if s is None:
            raise ValueError(f"unknown severity {self.severity!r}")
        self.severity = s


@dataclass(slots=True)
class Table:
    title: str
    columns: list[str]
    rows: list[list[Any]]
    #: Number of rows before capping (``None`` when not capped).
    total: int | None = None
    note: str = ""
    #: Rendered expanded instead of collapsed.
    open: bool = False


@dataclass(slots=True)
class StageReport:
    stage: str
    title: str
    summary: list[tuple[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    #: Set when the stage could not run fully (error text for the moderator).
    error: str | None = None

    # -- builders ---------------------------------------------------------

    def add(self, severity: str, title: str, detail: str = "", category: str = "", inactive: bool = False) -> Finding:
        f = Finding(severity, title, detail, category, bool(inactive))
        self.findings.append(f)
        return f

    def stat(self, label: str, value: Any) -> None:
        self.summary.append((label, value))

    def table(
        self,
        title: str,
        columns: list[str],
        rows: list[list[Any]],
        *,
        cap: int = DEFAULT_TABLE_CAP,
        note: str = "",
        open: bool = False,
    ) -> Table | None:
        """Adds a table (skipped when empty), keeping at most ``cap`` rows."""
        if not rows:
            return None
        total = len(rows) if len(rows) > cap else None
        t = Table(title, columns, [list(r) for r in rows[:cap]], total, note, open)
        self.tables.append(t)
        return t

    # -- accessors --------------------------------------------------------

    @property
    def max_severity(self) -> str | None:
        return max_severity(["warning" if f.inactive and f.severity == "detect" else f.severity for f in self.findings])

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["summary"] = [[k, v] for k, v in self.summary]
        d["max_severity"] = self.max_severity
        # Most severe first; stable within a level.
        d["findings"].sort(key=lambda f: (-_RANK[f["severity"]], f.get("inactive", False)))
        return d


def score(findings: list[tuple[str, str]]) -> int:
    """Combines ``(severity, category)`` pairs into one score.

    * every detect adds 100 (one detect = "cheater", no cross-family
      confirmation needed);
    * warnings (12) and infos (2, at most 8 per category) add up per category,
      each category capped at 36, all of them together at 99 — any warning,
      or infos from several families, make the scan "suspicious" for a
      moderator to review, but volume alone never makes it "cheater".
    """
    detect = 0
    infos: dict[str, int] = {}
    warns: dict[str, int] = {}
    for sev, cat in findings:
        s = normalize_severity(sev)
        key = cat or "general"
        if s == "detect":
            detect += WEIGHTS["detect"]
        elif s == "warning":
            warns[key] = warns.get(key, 0) + WEIGHTS["warning"]
        elif s == "info":
            infos[key] = min(INFO_CAP_PER_CATEGORY, infos.get(key, 0) + WEIGHTS["info"])
    weak = sum(min(CATEGORY_CAP, warns.get(k, 0) + infos.get(k, 0)) for k in set(warns) | set(infos))
    return detect + min(NON_DETECT_CAP, weak)


def verdict_for(score_value: int) -> str:
    for name, threshold in THRESHOLDS:
        if score_value >= threshold:
            return name
    return "clean"
