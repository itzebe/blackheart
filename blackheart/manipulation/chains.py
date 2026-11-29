"""Compose matched primitives into multi-step manipulation chains.

A single primitive is a lead. A chain is a *sequence* of leads that compose:
borrow power, change what the code believes, then take the value out. The
composer is bounded and only uses primitives that already matched the target;
it never invents a step the surface does not show.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .catalog import BY_ID
from .match import LEAD, ManipulationReport

#: Which primitives can usefully follow another. The relation is about
#: mechanism, not class: a flash loan funds a price move; a price move feeds a
#: borrow or a liquidation; a signature replay enables a permit front-run.
COMPOSES: dict[str, tuple[str, ...]] = {
    "flash-loan": (
        "oracle-manipulation", "governance-flashloan", "liquidation-window",
        "sandwich", "donation-inflation", "first-depositor",
    ),
    "oracle-manipulation": (
        "share-asset-desync", "liquidation-window", "rounding-direction",
        "interest-rounding",
    ),
    "governance-flashloan": ("access-confusion", "role-confusion", "one-shot-init"),
    "donation-inflation": ("first-depositor", "rounding-direction"),
    "first-depositor": ("rounding-direction",),
    "signature-replay": ("permit-frontrun", "allowance-reuse"),
    "permit-frontrun": ("allowance-reuse", "fake-token-return"),
    "allowance-reuse": ("fake-token-return", "double-claim"),
    "access-confusion": (
        "delegatecall-confusion", "role-confusion", "one-shot-init",
        "storage-collision",
    ),
    "one-shot-init": ("storage-collision", "delegatecall-confusion"),
    "queue-window": ("share-asset-desync", "paused-bypass"),
    "paused-bypass": ("queue-window", "double-claim"),
    "reentrancy": ("double-claim", "callback-reorder"),
    "callback-reorder": ("double-claim",),
    "fake-token-return": ("fee-on-transfer", "share-asset-desync"),
    "fee-on-transfer": ("share-asset-desync",),
    "share-asset-desync": ("double-claim", "rounding-direction"),
    "rounding-direction": ("double-claim",),
    "interest-rounding": ("share-asset-desync", "liquidation-window"),
    "liquidation-window": ("rounding-direction",),
    "timestamp-dependence": ("frontrun", "queue-window"),
    "order-dependence": ("double-claim", "paused-bypass"),
    "frontrun": ("sandwich", "liquidation-window"),
}


@dataclass(frozen=True)
class Chain:
    steps: tuple[str, ...]
    rationale: str
    score: float
    probe: str

    def to_dict(self) -> dict:
        return {
            "steps": list(self.steps),
            "rationale": self.rationale,
            "score": self.score,
            "probe": self.probe,
        }


def compose_chains(report: ManipulationReport, *, max_steps: int = 3,
                   limit: int = 20) -> tuple[Chain, ...]:
    """Bounded DFS over the composed leads; returns the strongest chains."""
    leads = {c.primitive.id: c for c in report.candidates if c.status == LEAD}
    if not leads:
        return ()
    fund_release = {pid for pid, c in leads.items()
                    if c.primitive.family == "fund_release"}
    paths: list[tuple[str, ...]] = []

    def walk(path: tuple[str, ...]) -> None:
        if len(path) >= max_steps:
            return
        last = path[-1]
        follow = set(COMPOSES.get(last, ()))
        if BY_ID[last].family != "fund_release":
            follow |= fund_release
        for nxt in sorted(follow):
            if nxt in leads and nxt not in path:
                walk(path + (nxt,))
                paths.append(path + (nxt,))

    for pid in sorted(leads):
        walk((pid,))

    chains: list[Chain] = []
    seen: set[tuple[str, ...]] = set()
    for path in paths:
        if len(path) < 2 or path in seen:
            continue
        seen.add(path)
        score = round(sum(leads[p].score for p in path) / len(path), 3)
        rationale = " -> ".join(leads[p].primitive.name for p in path)
        probe = "; then ".join(leads[p].primitive.probe for p in path)
        chains.append(Chain(path, rationale, score, probe))
    chains.sort(key=lambda c: (-c.score, -len(c.steps), c.steps))
    return tuple(chains[:limit])
