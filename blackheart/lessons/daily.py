"""The daily upgrade loop: learn from the feeds, then name what to build next.

``lessons daily`` composes the two halves an operator runs every day -- ``sync``
(ingest the internet feeds and map each lesson to a model) and ``backlog`` (the
learned mechanisms with no model, as implementation tasks). It adds no engine and
never probes a target. A feed that cannot be read is ``SOURCE_UNAVAILABLE`` (the
CLI exits 2), never "nothing new".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..tactics import ingest
from .backlog import ImplementationTask, backlog, name_only


@dataclass
class DailyReport:
    lessons: int = 0
    usable: int = 0
    unmapped: int = 0
    corpus_total: int = 0
    corpus_gaps: int = 0
    tasks: list[ImplementationTask] = field(default_factory=list)
    name_only: list[str] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)
    #: Techniques the recorded incident corpus names and the bug-class ledger does
    #: not place: the class-level half of "what to build next".
    classes_missing: list[str] = field(default_factory=list)
    classes_placed: int = 0
    classes_declared: int = 0

    def to_dict(self) -> dict:
        return {
            "lessons": self.lessons,
            "usable": self.usable,
            "unmapped": self.unmapped,
            "corpus": {"total": self.corpus_total, "gaps": self.corpus_gaps},
            "tasks": [t.to_dict() for t in self.tasks],
            "name_only": list(self.name_only),
            "unavailable": list(self.unavailable),
            "classes": {"placed": self.classes_placed,
                        "declared_out_of_scope": self.classes_declared,
                        "missing": list(self.classes_missing)},
        }

    def render(self) -> str:
        lines = [
            f"lessons: {self.lessons} in this ingest, {self.usable} usable, "
            f"{self.unmapped} need a model",
            f"corpus: {self.corpus_total} tactics, {self.corpus_gaps} gaps",
        ]
        if self.tasks:
            lines.append("")
            lines.append(f"build next ({len(self.tasks)} implementation task(s)):")
            for task in self.tasks[:20]:
                lines.append(f"  - {task.mechanism[:88]}  ->  {task.nearest_category}")
        else:
            lines.append("no unmapped mechanism: every learned lesson maps to a model")
        if self.name_only:
            lines.append(f"learned names with no mechanism (not tasks): {len(self.name_only)}")
        lines.append(
            f"classes: {self.classes_placed} incident technique(s) placed on the "
            f"bug-class ledger, {self.classes_declared} declared out of scope, "
            f"{len(self.classes_missing)} missing")
        for name in self.classes_missing[:10]:
            lines.append(f"  - MISSING CLASS: {name}  ->  blackheart taxonomy --reconcile")
        if self.unavailable:
            lines.append(f"SOURCE_UNAVAILABLE: {', '.join(self.unavailable)}")
        return "\n".join(lines)


def daily(corpus, *, cache_dir: str, feeds=(), offline: bool = False,
          limit: int | None = None) -> DailyReport:
    """One day's loop: ingest the feeds, then name what to build next.

    ``feeds`` is the already-merged feed list (the CLI resolves operator feeds and
    raises ``FeedRefused`` before calling here, so a bad feed never reaches the
    network as a silent miss).
    """
    report = ingest(tuple(feeds), cache_dir=cache_dir, offline=offline, limit=limit)
    corpus.observe(report.observations)
    corpus.merge(report.tactics)
    if report.tactics or report.observations:
        corpus.save()
    tasks = backlog(corpus)
    names = name_only(corpus)
    summary = corpus.summary()
    from ..taxonomy.feed import recorded_report

    classes = recorded_report()
    return DailyReport(
        lessons=len(report.tactics),
        usable=len([t for t in report.tactics if t.usable]),
        unmapped=len([t for t in report.tactics if not t.usable]),
        corpus_total=summary["total"],
        corpus_gaps=summary["gaps"],
        tasks=list(tasks),
        name_only=list(names),
        unavailable=[r.feed for r in report.unavailable],
        classes_missing=[r.technique for r in classes.missing],
        classes_placed=len(classes.by("PLACED")),
        classes_declared=len(classes.by("DECLARED")),
    )
