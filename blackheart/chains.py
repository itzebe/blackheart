"""Attack-chain generator.

Builds multi-operation attack hypotheses from a template catalog. Each chain is a
test hypothesis (never a claim) combining several operations, actors, contracts and
state transitions. Chains are bound to the objective they serve.
"""

from __future__ import annotations

import os
from typing import Any

from .models import AttackChain, AttackerObjective
from .util import read_json

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def load_templates(path: str | None = None) -> list[dict[str, Any]]:
    path = path or os.path.join(DATA_DIR, "chains.json")
    raw = read_json(path, default={"templates": []})
    return list(raw.get("templates", []))


class ChainGenerator:
    def __init__(self, templates: list[dict[str, Any]] | None = None):
        self.templates = templates if templates is not None else load_templates()

    def generate(
        self,
        target: str,
        objectives: list[AttackerObjective] | None = None,
        actors: list[str] | None = None,
        contracts: list[str] | None = None,
        only_categories: list[str] | None = None,
    ) -> list[AttackChain]:
        objectives = objectives or []
        by_cat: dict[str, list[AttackerObjective]] = {}
        for o in objectives:
            by_cat.setdefault(o.category, []).append(o)
        actors = actors or ["attacker", "victim", "protocol"]
        contracts = contracts or []

        out: list[AttackChain] = []
        for tpl in self.templates:
            cat = tpl.get("objective_category", "")
            if only_categories and cat not in only_categories:
                continue
            matching = by_cat.get(cat, [])
            objective_id = matching[0].objective_id if matching else ""
            out.append(
                AttackChain.new(
                    title=tpl["title"],
                    steps=list(tpl.get("steps", [])),
                    objective_id=objective_id,
                    actors=list(actors),
                    contracts=list(contracts),
                    state_transitions=[f"step {i + 1}: {s}" for i, s in enumerate(tpl.get("steps", []))],
                    expected_invariant=tpl.get("expected_invariant", ""),
                    impact_hypothesis=tpl.get("impact_hypothesis", ""),
                    target=target,
                )
            )
        return out

    def templates_for(self, category: str) -> list[dict[str, Any]]:
        return [t for t in self.templates if t.get("objective_category") == category]
