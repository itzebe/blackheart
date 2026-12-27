"""Turn a lesson the engine cannot execute into an implementation task.

The corpus records a mechanism it learned but cannot model as ``UNMAPPED``. That
is the model backlog: a lesson with no engine behind it, and the honest place to
say so. This module writes the *task*, never the model -- generating a target
would be a fake model, and a fake model is worse than a named gap.

Each task names the file, the class shape, the guarded twin, the registry line,
the coverage mapping and the acceptance bar, so implementing a lesson is a
mechanical job with a test that already knows what "done" means.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..tactics.compose import nearest_category
from ..tactics.corpus import TacticCorpus

#: Where a model of each tactic family belongs, by the family's own vocabulary.
_TARGET_FILES = {
    "fund_release": "blackheart/invariants/defi_targets.py",
    "accounting": "blackheart/invariants/defi_targets.py",
    "state_machine": "blackheart/invariants/logic_targets.py",
    "authorization": "blackheart/invariants/logic_targets.py",
    "market": "blackheart/invariants/defi_targets.py",
}


@dataclass
class ImplementationTask:
    tactic_id: str
    name: str
    mechanism: str
    family: str
    signals: tuple[str, ...]
    nearest_category: str
    nearest_shared: int
    steps: tuple[str, ...]
    acceptance: str
    status: str = "TODO"

    def to_dict(self) -> dict:
        return {
            "tactic_id": self.tactic_id, "name": self.name,
            "mechanism": self.mechanism, "family": self.family,
            "signals": list(self.signals),
            "nearest_category": self.nearest_category,
            "nearest_shared": self.nearest_shared,
            "steps": list(self.steps), "acceptance": self.acceptance,
            "status": self.status,
        }


def name_only(corpus: TacticCorpus) -> tuple[str, ...]:
    """Learned names with no mechanism fingerprint -- not yet a lesson.

    An incident heading is a name, and a name is not a mechanism: there is
    nothing to implement until a document describes how it worked.
    """
    return tuple(t.id for t in corpus.tactics if not t.signals)


def backlog(corpus: TacticCorpus,
            scaffolded: frozenset[str] = frozenset()) -> list[ImplementationTask]:
    """One implementation task per learned mechanism that has no model.

    ``scaffolded`` names the tactics that already have a failing-first test, so a
    scaffolded lesson is not proposed again as if nothing had been written.
    """
    out: list[ImplementationTask] = []
    for gap in corpus.gaps():
        if gap["id"] in scaffolded:
            continue
        tactic = next((t for t in corpus.tactics if t.id == gap["id"]), None)
        if tactic is None or not tactic.signals:
            continue
        nearest = nearest_category(tactic)
        category, shared = nearest[0] if nearest else ("", 0)
        target_file = _TARGET_FILES.get(tactic.family,
                                        "blackheart/invariants/attack_targets.py")
        stem = "".join(part.capitalize() for part in tactic.id.split("-")) or "Learned"
        steps = (
            f"add a Target subclass {stem} in {target_file} with "
            f"reset/ops/invariants/step",
            f"add {stem}Guarded differing in exactly one control",
            "register the pair in blackheart/invariants/registry.py with one kind, "
            "adjacent, vulnerable first",
            (f"map that kind to {category or 'the nearest category'} in "
             f"blackheart/invariants/coverage.py (CATEGORY_EXTRA_KINDS)"),
            f"add the differential test: {stem} fires, {stem}Guarded holds",
        )
        out.append(ImplementationTask(
            tactic_id=tactic.id, name=tactic.name, mechanism=tactic.mechanism[:300],
            family=tactic.family, signals=tactic.signals,
            nearest_category=category, nearest_shared=shared, steps=steps,
            acceptance=("`blackheart differential` reports the pair; the guarded "
                        "twin is silent at --runs 10; the class ledger counts the "
                        "kind"),
        ))
    return out


def render(tasks: list[ImplementationTask], names_only: int = 0) -> str:
    if not tasks:
        tail = (f" ({names_only} learned name(s) carry no mechanism fingerprint and "
                f"are not tasks)" if names_only else "")
        return ("no unmodelled lesson: every learned mechanism has an executable "
                f"model behind it{tail}")
    lines = [f"model backlog: {len(tasks)} learned mechanism(s) with no model"]
    if names_only:
        lines.append(f"  ({names_only} further learned name(s) carry no mechanism "
                     f"fingerprint and are not tasks)")
    for index, task in enumerate(tasks, start=1):
        near = (f"{task.nearest_category} (shared words: {task.nearest_shared})"
                if task.nearest_category else "nothing modelled nearby")
        lines.append(f"  {index:2}. {task.name}  [{task.tactic_id}]")
        lines.append(f"      mechanism: {task.mechanism[:140]}")
        lines.append(f"      signals:   {', '.join(task.signals[:6]) or 'none'}")
        lines.append(f"      nearest:   {near}")
        for step in task.steps:
            lines.append(f"      - {step}")
        lines.append(f"      done when: {task.acceptance}")
    lines.append("A backlog entry is a lesson with no engine behind it, not a gap "
                 "in the search.")
    return "\n".join(lines)
