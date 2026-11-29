"""Assemble the manipulation leads and chains into an honest plan.

The plan is the "think outside the box" output: the question, the value-release
leads, the composed chains, and the honesty line. It is a plan, not a finding.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..mindset import ATTACKER_QUESTION
from .chains import Chain
from .match import LEAD, UNTESTABLE, ManipulationReport

HONESTY = (
    "Leads only. Each lead is a hypothesis until its probe runs and produces "
    "evidence; a probe that fails is NOT_REPRODUCED, never 'clean'. The "
    "single-contract model has no external link, so a lead that needs one is "
    "UNTESTABLE until a protocol composition or a fork supplies it."
)


@dataclass(frozen=True)
class ManipulationPlan:
    target: str
    leads: tuple[dict, ...]
    untestable: tuple[dict, ...]
    chains: tuple[dict, ...]
    question: str = ATTACKER_QUESTION
    honesty: str = HONESTY

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "question": self.question,
            "leads": list(self.leads),
            "untestable": list(self.untestable),
            "chains": list(self.chains),
            "honesty": self.honesty,
        }


def build_plan(report: ManipulationReport, chains: tuple[Chain, ...] = (),
               *, max_leads: int = 20) -> ManipulationPlan:
    leads = tuple(c.to_dict() for c in report.candidates
                  if c.status == LEAD)[:max_leads]
    untestable = tuple(c.to_dict() for c in report.candidates
                       if c.status == UNTESTABLE)[:max_leads]
    return ManipulationPlan(
        target=report.target,
        leads=leads,
        untestable=untestable,
        chains=tuple(c.to_dict() for c in chains),
    )
