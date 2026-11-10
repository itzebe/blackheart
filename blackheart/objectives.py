"""Attacker objective engine.

Generates attacker objectives *before* any function-level review, from a catalog of
adversarial categories (Section 2A). Objectives are structured records: attacker
capabilities, preconditions, assets at risk, entry points, trust boundaries, the
expected security invariant, a candidate attack sequence, and a safe test
environment. The catalog is intentionally broader than any single checklist.
"""

from __future__ import annotations

import os
from typing import Any

from .models import AttackerObjective
from .util import read_json

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def load_catalog(path: str | None = None) -> list[dict[str, Any]]:
    path = path or os.path.join(DATA_DIR, "objectives.json")
    raw = read_json(path, default={"categories": []})
    return list(raw.get("categories", []))


class ObjectiveEngine:
    """Turns the catalog into concrete, target-bound attacker objectives."""

    def __init__(self, catalog: list[dict[str, Any]] | None = None):
        self.catalog = catalog if catalog is not None else load_catalog()

    def categories(self) -> list[str]:
        return [c["id"] for c in self.catalog]

    def generate(
        self,
        target: str,
        entry_points: list[str] | None = None,
        trust_boundaries: list[str] | None = None,
        categories: list[str] | None = None,
        assets_at_risk: list[str] | None = None,
    ) -> list[AttackerObjective]:
        """Generate one structured objective per selected catalog category.

        Entry points and trust boundaries discovered by the attack-surface step are
        folded into every objective so downstream stages share one structured record.
        """
        entry_points = entry_points or []
        trust_boundaries = trust_boundaries or []
        assets_at_risk = assets_at_risk or []
        selected = set(categories) if categories else None

        out: list[AttackerObjective] = []
        for cat in self.catalog:
            if selected is not None and cat["id"] not in selected:
                continue
            out.append(
                AttackerObjective.new(
                    title=cat["title"],
                    category=cat["id"],
                    target=target,
                    attacker_capabilities=list(cat.get("attacker_capabilities", [])),
                    preconditions=list(cat.get("preconditions", [])),
                    assets_at_risk=sorted(set(list(cat.get("assets_at_risk", [])) + assets_at_risk)),
                    entry_points=list(entry_points),
                    trust_boundaries=sorted(
                        set(list(cat.get("trust_boundaries", [])) + trust_boundaries)
                    ),
                    expected_invariant=cat.get("expected_invariant", ""),
                    attack_sequence=list(cat.get("attack_sequence", [])),
                    safe_test_environment=cat.get("safe_test_environment", ""),
                )
            )
        return out

    def prioritize(self, objectives: list[AttackerObjective]) -> list[AttackerObjective]:
        """Rank objectives by expected impact, accessibility, novelty, testability.

        Scoring is heuristic and documented so it is not mistaken for a measurement:
        impact and accessibility dominate; testability breaks ties. The order is a
        planning aid, never a claim about the target.
        """
        weight = {
            "asset_theft": 5,
            "unbacked_credit": 5,
            "accounting_manipulation": 4,
            "collateral_manipulation": 4,
            "authn_bypass": 5,
            "priv_escalation": 4,
            "replay_forgery": 3,
            "sig_bypass": 3,
            "liquidation_bypass": 4,
            "cross_protocol_trust": 4,
            "cross_contract_interaction": 4,
            "rounding_precision": 3,
            "state_inconsistency": 3,
            "ordering_timing": 3,
            "info_disclosure": 3,
        }
        return sorted(
            objectives,
            key=lambda o: (weight.get(o.category, 2), len(o.entry_points)),
            reverse=True,
        )
