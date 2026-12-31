"""Data model for the universal, fail-closed rule scanner.

A scan produces leads, never findings. It reuses the existing
``CandidateFlag`` contract (the same fields the Solidity/Rust/Go rules emit)
and the existing objective taxonomy (``objectives._OBJECTIVE_CATALOG``), so a
new language cannot invent a new verdict.

The coverage ledger is the point: a language carrying production code with no
rule pack is ``UNSUPPORTED`` and the scan is ``BLOCKED`` -- never "clean".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..ingest.flags import CandidateFlag
from ..objectives import _OBJECTIVE_CATALOG
from .triage import Triage

SEVERITIES = ("info", "low", "medium", "high", "critical")

#: Coverage status of one language in a tree.
SCANNED = "SCANNED"
UNSUPPORTED = "UNSUPPORTED"
ALLOWED = "ALLOWED"

#: The pack applied to every file, regardless of language.
GENERIC = "Generic"


@dataclass
class ScanContext:
    """What a ``match_filter`` may read beyond the file it is handed.

    ``root`` and ``path`` let a filter resolve the import closure -- a library's
    declared return type, a base contract's state variable -- because a rule
    about a call needs the callee, and the callee is often in another file.
    ``cache`` is per file, so a filter that reads the closure does it once.
    """

    root: Optional[Path] = None
    path: Optional[Path] = None
    cache: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ScanRule:
    """One regex rule: a vulnerable shape, an optional guard, and the question.

    ``guard`` is matched against the same line (plus ``guard_lines`` preceding
    lines) and suppresses the lead -- that is how the guarded twin stays clean.
    """

    name: str
    category: str
    severity: str
    languages: tuple[str, ...]
    pattern: str
    guard: str = ""
    guard_lines: int = 0
    #: The matched construct's own function body must also match this, or the
    #: lead is suppressed. A decorator alone says nothing about whether the
    #: function can hand control to a callee.
    body_requires: str = ""
    rationale: str = ""
    question: str = ""
    #: A rule matches *code*, never prose. Comments are blanked before matching
    #: so ``@dev Public functions ...`` cannot fire a rule about declarations; a
    #: rule that genuinely wants comment text (a TODO/debug marker) opts in here.
    match_comments: bool = False
    #: A type-level check a regex cannot express. It is handed the file's own
    #: text, the match, and a :class:`ScanContext` (the tree root, so a filter
    #: can read the import closure), and returns whether the lead stands. Used
    #: where the same text is a bug for one type and not another --
    #: ``encodePacked`` collides only when a dynamic value is packed.
    match_filter: Optional[Callable[[str, Any, Optional["ScanContext"]], bool]] = None

    def __post_init__(self) -> None:
        if self.category not in _OBJECTIVE_CATALOG:
            raise ValueError(
                f"scan rule {self.name!r}: category {self.category!r} is not in "
                f"objectives._OBJECTIVE_CATALOG"
            )
        if self.severity not in SEVERITIES:
            raise ValueError(
                f"scan rule {self.name!r}: unknown severity {self.severity!r}"
            )
        re.compile(self.pattern)
        if self.guard:
            re.compile(self.guard)


@dataclass(frozen=True)
class LanguageCoverage:
    """What a tree contains for one language and whether it was opened."""

    language: str
    files: int
    status: str
    pack: str = ""
    reason: str = ""

    @property
    def blocked(self) -> bool:
        return self.status == UNSUPPORTED and self.files > 0

    def to_dict(self) -> dict:
        return {
            "language": self.language,
            "files": self.files,
            "status": self.status,
            "pack": self.pack,
            "blocked": self.blocked,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SuppressedLead:
    """A rule that matched but was suppressed by its guard regex.

    Recorded, never silently dropped: a guard is a proximity heuristic, so a
    real vulnerable shape next to an unrelated safe-looking token stays
    reviewable instead of being lost.
    """

    rule: str
    category: str
    path: str
    line: int
    guard: str
    evidence: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "category": self.category,
            "path": self.path,
            "line": self.line,
            "guard": self.guard,
            "evidence": self.evidence,
        }


@dataclass
class ScanReport:
    """The result of scanning a tree: coverage, leads and an honest verdict."""

    root: str
    coverage: tuple[LanguageCoverage, ...] = ()
    flags: tuple[CandidateFlag, ...] = ()
    scanned_languages: tuple[str, ...] = ()
    suppressed: tuple[SuppressedLead, ...] = ()
    triage: tuple[Triage, ...] = ()
    reused_files: int = 0
    checkpoint: str = ""

    @property
    def blocked(self) -> bool:
        return any(c.blocked for c in self.coverage)

    @property
    def partial(self) -> bool:
        return any(c.status == ALLOWED for c in self.coverage)

    @property
    def verdict(self) -> str:
        if self.blocked:
            return "BLOCKED"
        if self.partial:
            return "PARTIAL"
        return "SCANNED"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "verdict": self.verdict,
            "scanned_languages": list(self.scanned_languages),
            "reused_files": self.reused_files,
            "checkpoint": self.checkpoint,
            "coverage": [c.to_dict() for c in self.coverage],
            "flags": [f.as_dict() for f in self.flags],
            "triage": [t.to_dict() for t in self.triage],
            "flag_count": len(self.flags),
            "suppressed": [s.as_dict() for s in self.suppressed],
            "suppressed_count": len(self.suppressed),
            "honesty": (
                "A flag is a lead, never a finding. A clean scan is not a proof "
                "of safety."
            ),
        }

    def render_markdown(self) -> str:
        lines = [f"# Scan — {self.root}", "", f"Verdict: **{self.verdict}**", ""]
        if self.coverage:
            lines += ["| language | files | status | pack |", "|---|---|---|---|"]
            for c in self.coverage:
                lines.append(
                    f"| {c.language} | {c.files} | {c.status} | {c.pack or '—'} |"
                )
            lines.append("")
        if self.blocked:
            missing = [c.language for c in self.coverage if c.blocked]
            lines.append(
                "BLOCKED — no rule pack for production language(s): "
                + ", ".join(missing)
                + ". A scan that did not open them is not a clean result."
            )
            lines.append("")
        if self.flags:
            triage_by = {(t.rule, t.path, t.line): t for t in self.triage}
            lines += [
                "| rule | category | severity | triage | location | evidence |",
                "|---|---|---|---|---|---|",
            ]
            for f in self.flags:
                evidence = (f.evidence or "").replace("|", "\\|")[:120]
                t = triage_by.get((f.rule, f.path, f.line))
                lines.append(
                    f"| {f.rule} | {f.category} | {f.severity_hint} | "
                    f"{t.disposition if t else 'UNKNOWN'} | {f.path}:{f.line} | {evidence} |"
                )
        else:
            lines.append("No leads. This is not a proof of safety.")
        if self.suppressed:
            lines.append("")
            lines.append(
                f"## Suppressed by guard ({len(self.suppressed)}) — review these"
            )
            lines += ["| rule | location | evidence |", "|---|---|---|"]
            for s in self.suppressed:
                evidence = (s.evidence or "").replace("|", "\\|")[:120]
                lines.append(f"| {s.rule} | {s.path}:{s.line} | {evidence} |")
        lines.append("")
        lines.append(
            "A flag is a lead, never a finding. Confirm it with a reproduction."
        )
        return "\n".join(lines) + "\n"
