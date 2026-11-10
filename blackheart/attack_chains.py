"""Attack-chain generator.

Builds multi-operation hypotheses that combine several steps, contracts, roles, or
state transitions. These are *test hypotheses*, not claims that a target is
vulnerable. Each chain carries the preconditions that must hold, the invariant it
would violate, and a priority derived from impact and attacker accessibility.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict, replace
from typing import Optional


@dataclass
class AttackChain:
    id: str
    name: str
    objective_id: str
    steps: list[str]
    preconditions: list[str]
    invariant: str
    impact: str
    accessibility: str          # low | medium | high (how easy for an attacker)
    testability: str            # low | medium | high
    novelty: str                # low | medium | high
    safe_environment: str = "local fork / isolated deployment"
    status: str = "hypothesis"  # hypothesis | testing | disproven | candidate | confirmed

    def priority(self) -> int:
        """Higher is more valuable to test first."""
        weight = {"low": 1, "medium": 2, "high": 3}
        return (
            weight.get(self.impact, 1) * 3
            + weight.get(self.accessibility, 1) * 2
            + weight.get(self.testability, 1)
            + weight.get(self.novelty, 1)
        )

    def to_dict(self) -> dict:
        d = asdict(self)
        d["priority"] = self.priority()
        return d


TEMPLATES: list[AttackChain] = [
    AttackChain(
        "AC-01", "Deposit -> borrow -> transfer -> withdraw", "OBJ-02",
        ["deposit collateral", "borrow against it", "transfer the position or collateral",
         "withdraw the original collateral", "check whether debt is left unbacked"],
        ["a transferable position", "borrow limit derived from current collateral"],
        "Outstanding credit never exceeds properly valued collateral.",
        "high", "high", "high", "high",
    ),
    AttackChain(
        "AC-02", "Approve -> callback -> external interaction -> state update", "OBJ-08",
        ["approve a malicious spender", "trigger the spend", "re-enter during the callback",
         "observe state before it settles", "extract value"],
        ["a callback path (ERC777/hook/onERC*)", "no effective reentrancy guard"],
        "State is consistent at every observable point.",
        "high", "high", "high", "medium",
    ),
    AttackChain(
        "AC-03", "Create authorization -> change state -> replay authorization", "OBJ-06",
        ["create a valid authorization", "change the relevant state",
         "replay the authorization", "observe a duplicated effect"],
        ["a signature/voucher entry point", "no nonce or domain separation"],
        "An authorization is valid exactly once for one intended operation.",
        "high", "high", "medium", "high",
    ),
    AttackChain(
        "AC-04", "Modify collateral -> trigger liquidation -> exploit accounting", "OBJ-11",
        ["open a position", "modify the collateral value", "make the position unhealthy",
         "liquidate", "exploit the accounting update during seizure"],
        ["controllable collateral value", "liquidation path with an external call"],
        "Liquidation cannot seize a healthy position or leave bad debt.",
        "high", "medium", "medium", "high",
    ),
    AttackChain(
        "AC-05", "Bridge/teleport -> settle -> reverse or replay", "OBJ-12",
        ["initiate a cross-chain message", "settle on the destination",
         "attempt to replay or reverse the message", "observe duplicated settlement"],
        ["a message-passing integration", "weak message authentication"],
        "A cross-domain message settles exactly once.",
        "high", "medium", "medium", "high",
    ),
    AttackChain(
        "AC-06", "Upgrade -> initialize -> exercise privileged functionality", "OBJ-03",
        ["upgrade to a new implementation", "call initialize again",
         "acquire or reset privileged state", "exercise admin functionality"],
        ["an upgradeable proxy", "an initializer without a guard"],
        "Initialization happens exactly once and only by an authorized principal.",
        "high", "high", "medium", "high",
    ),
    AttackChain(
        "AC-07", "Change oracle state -> borrow -> restore oracle state", "OBJ-09",
        ["establish a position", "temporarily manipulate the price",
         "borrow against the manipulated value", "restore the price"],
        ["spot or thin price source", "borrow limit uses the spot value"],
        "Collateral is valued at a manipulation-resistant price.",
        "high", "medium", "medium", "high",
    ),
    AttackChain(
        "AC-08", "Deposit -> withdraw -> deposit (rounding drift)", "OBJ-10",
        ["deposit the smallest unit", "withdraw the smallest unit",
         "repeat many times", "measure drift in the attacker's favour"],
        ["no minimum size", "rounding direction favours the caller"],
        "Rounding never creates value for one party at another's expense.",
        "medium", "high", "high", "high",
    ),
    AttackChain(
        "AC-09", "Donate underlying -> trigger exchange-rate change -> redeem", "OBJ-05",
        ["transfer underlying directly to the pool", "trigger an exchange-rate update",
         "redeem shares at the manipulated rate"],
        ["share price derived from raw balances", "no donation resistance"],
        "The share price reflects only genuine, accounted deposits.",
        "high", "high", "high", "medium",
    ),
    AttackChain(
        "AC-10", "Zero/low share mint -> exploit rounding -> redeem", "OBJ-10",
        ["mint at the minimum boundary", "exploit rounding in the share math",
         "redeem more than deposited"],
        ["empty or near-empty pool", "rounding that truncates in the attacker's favour"],
        "The first depositor cannot inflate the share price against later depositors.",
        "high", "high", "high", "high",
    ),
]


def generate(objective_ids: Optional[list[str]] = None) -> list[AttackChain]:
    chains = [replace(c, status="hypothesis") for c in TEMPLATES]
    if objective_ids:
        chains = [c for c in chains if c.objective_id in objective_ids]
    return sorted(chains, key=lambda c: c.priority(), reverse=True)


def to_json(chains: list[AttackChain]) -> str:
    return json.dumps({"chains": [c.to_dict() for c in chains]}, indent=2)


def render(chains: list[AttackChain]) -> str:
    lines = []
    for c in chains:
        lines.append(f"[{c.id}] {c.name}  (priority={c.priority()}, status={c.status})")
        lines.append(f"    objective : {c.objective_id}")
        lines.append(f"    invariant : {c.invariant}")
        for i, s in enumerate(c.steps, 1):
            lines.append(f"      {i}. {s}")
        lines.append(f"    impact={c.impact} access={c.accessibility} "
                     f"test={c.testability} novelty={c.novelty}")
        lines.append("")
    return "\n".join(lines)
