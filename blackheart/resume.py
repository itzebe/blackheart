"""Resume: what an unattended session should start, read from the state on disk.

The framework could wake itself on a schedule (``autohunt``, the automations, the
hourly watch) but a *new interactive session* had no such hook: it waited to be
told. This module is the missing decision -- it reads the watch registry and says
which targets are authorised by their own program and still unworked, in the
order worth starting, with the reason each other target is not started.

It runs no engine. The caller runs ``autohunt``/``drive`` on the first item, so a
resume cannot silently widen a scope or invent work: every item is a target whose
own policy already authorises it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional


@dataclass(frozen=True)
class ResumeItem:
    slug: str
    reason: str
    live_testing: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"slug": self.slug, "reason": self.reason, "live_testing": self.live_testing}


@dataclass
class ResumePlan:
    start: tuple[ResumeItem, ...] = ()
    skipped: tuple[tuple[str, str], ...] = ()

    @property
    def empty(self) -> bool:
        return not self.start

    def to_dict(self) -> dict[str, Any]:
        return {"start": [i.to_dict() for i in self.start],
                "skipped": [{"slug": s, "reason": r} for s, r in self.skipped]}

    def render(self) -> str:
        if self.empty:
            head = "RESUME -- nothing to start"
        else:
            head = f"RESUME -- {len(self.start)} target(s) to start"
        lines = [head]
        for i in self.start:
            mode = "live testing" if i.live_testing else "source review only"
            lines.append(f"  START {i.slug}  ({mode})  {i.reason}")
        for slug, reason in self.skipped:
            lines.append(f"  skip  {slug}: {reason}")
        return "\n".join(lines)


def resume_plan(targets: Optional[Iterable[Any]] = None, *, limit: int = 5) -> ResumePlan:
    """Rank the authorised, unworked targets; name why every other one is skipped.

    Authorisation is the program's own, never this module's: an item is offered
    only when the registry record says the program permits the work. A policy
    that restricts testing is *started*, in source-review mode -- a restriction
    narrows the work, it does not forbid it.
    """
    if targets is None:
        from .watch.registry import load_registry

        targets = load_registry()

    start: list[ResumeItem] = []
    skipped: list[tuple[str, str]] = []
    for t in targets:
        slug = str(getattr(t, "slug", "") or "?")
        if not getattr(t, "submission_permitted", False):
            skipped.append((slug, f"the program does not permit it ({getattr(t, 'authz_source', 'unknown')})"))
            continue
        status = str(getattr(t, "program_status", "") or "").upper()
        if status and status != "ACTIVE":
            skipped.append((slug, f"program status {status}"))
            continue
        research_only = bool(getattr(t, "research_only", False))
        start.append(ResumeItem(
            slug=slug,
            reason=("policy restricts live testing: read the source"
                    if research_only else "authorised by its own policy: work it"),
            live_testing=not research_only,
        ))

    start.sort(key=lambda i: (not i.live_testing, i.slug))
    return ResumePlan(start=tuple(start[:limit]) if limit else tuple(start),
                      skipped=tuple(skipped))
