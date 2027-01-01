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

import os
from dataclasses import dataclass
from typing import Any, Iterable, Optional

# An optional operator-declared first target (BLACKHEART_RESUME_PRIORITY). A
# priority decides order only -- it never authorises a program the registry does
# not carry, and a name it does not carry is simply not offered.
DEFAULT_PRIORITY: tuple[str, ...] = ()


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


def priority_list(priority: Optional[Iterable[str]] = None) -> tuple[str, ...]:
    """The operator's priority order: the argument, else the environment, else the default."""
    if priority is not None:
        return tuple(str(p).strip().lower() for p in priority if str(p).strip())
    env = os.environ.get("BLACKHEART_RESUME_PRIORITY", "")
    names = tuple(p.strip().lower() for p in env.split(",") if p.strip())
    return names or DEFAULT_PRIORITY


def resume_plan(targets: Optional[Iterable[Any]] = None, *, limit: int = 5,
                priority: Optional[Iterable[str]] = None) -> ResumePlan:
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

    order = priority_list(priority)

    def rank(item: ResumeItem) -> tuple:
        slug = item.slug.lower()
        ahead = order.index(slug) if slug in order else len(order)
        return (ahead, not item.live_testing, item.slug)

    start.sort(key=rank)
    return ResumePlan(start=tuple(start[:limit]) if limit else tuple(start),
                      skipped=tuple(skipped))


def wake_machine(task_id: str = "resume", *, ensure_fn: Optional[Any] = None) -> str:
    """Wake the execution machine before any task, and say what happened.

    This is the pre-task barrier the cloud layer already implements: it returns a
    *verified* machine or refuses. Called before a plan is offered so a session
    never starts work on a cold box, and the status travels with the plan instead
    of being assumed. ``ensure_fn`` is injectable so the two outcomes can be
    tested without a machine.
    """
    if ensure_fn is None:
        try:
            from .cloud.ssh import probe_from_env

            ssh = probe_from_env()
        except Exception as exc:  # noqa: BLE001 - a refused gateway is a verdict
            return f"machine: NOT READY ({exc})"
        if ssh:
            return f"machine: {ssh}"
        try:
            from .cloud.lifecycle import (
                ensure_execution_environment_ready as barrier,
            )

            ensure_fn = barrier
        except Exception as exc:  # noqa: BLE001 - a missing layer is a status, not a crash
            return f"machine: unavailable ({exc})"
    if ensure_fn is None:  # the import above bound nothing; never call None
        return "machine: unavailable (no pre-task barrier)"
    try:
        identity = ensure_fn(task_id=task_id)
    except Exception as exc:  # noqa: BLE001 - the barrier refuses, and the refusal is reported
        return f"machine: NOT READY ({exc})"
    name = getattr(identity, "name", "") or "?"
    state = getattr(identity, "state", "") or "?"
    via = getattr(identity, "via", "") or "?"
    return f"machine: ready ({name} {state} via {via})"
