"""Fixture wiring the vault into the invariant-breaking engine.

Provides:

* the system factory, actors and random argument generators,
* the security invariants that must always hold,
* a reachability classifier used after minimisation,
* a hand-written exploit (the *known* attack) used as a regression anchor,
* the fuzz-discovered counterexample test.

The fixture is the engine's own test double: the vulnerable vault contains a real,
reachable defect (donation share-price inflation) so the whole pipeline — fuzz,
minimise, reproduce, classify, emit regression test — can be verified end to end.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any, Callable

from ..invariants import FuzzEngine, InvariantSpec, Op
from .vault import VaultFixed, VaultVulnerable

ACTORS = ["attacker", "victim"]


def gen_amount(rng: random.Random) -> dict[str, Any]:
    # A mix of tiny and moderate amounts makes the rounding/donation boundary reachable.
    if rng.random() < 0.3:
        return {"amount": rng.randint(1, 5)}
    return {"amount": rng.randint(1, 1000)}


ARG_GENERATORS: dict[str, Callable[[random.Random], dict[str, Any]]] = {
    "deposit": gen_amount,
    "withdraw": gen_amount,
    "donate": gen_amount,
}


# ---------------------------------------------------------------------------
# Invariants
# ---------------------------------------------------------------------------


def inv_principal_preserved(state) -> bool:
    """Every holder's redeemable value must not fall below their net principal.

    A direct donation legitimately *raises* share value, so this is a lower bound: a
    holder with positive net principal must always be able to redeem at least that
    principal. The vulnerable vault breaks this for the victim after a donation.
    """
    for actor, principal in state.contrib.items():
        if principal <= 0:
            continue
        if state.total_shares == 0:
            return False
        if state.redeemable(actor) < principal:
            return False
    return True


def inv_solvent(state) -> bool:
    """The vault must hold enough real assets to honour every outstanding share.

    Sums the (floored) redeemable value of every holder and requires it not to exceed
    the vault's real token balance. Non-vacuous: it fails if any holder's recorded
    shares imply more assets than the vault can pay out.
    """
    if state.total_shares == 0:
        return state.balance >= 0
    redeemable_total = sum(state.redeemable(a) for a in state.shares)
    return redeemable_total <= state.balance


def inv_no_negative(state) -> bool:
    return state.balance >= 0 and state.total_shares >= 0 and all(s >= 0 for s in state.shares.values())


INVARIANTS = [
    InvariantSpec("principal_preserved", inv_principal_preserved, "redeemable >= net principal for every holder"),
    InvariantSpec("solvent", inv_solvent, "vault holds enough assets to honour all shares"),
    InvariantSpec("no_negative", inv_no_negative, "no negative balances or shares"),
]


# ---------------------------------------------------------------------------
# Reachability classifier
# ---------------------------------------------------------------------------


def classify_reachability(sequence: list[Op], invariant: str) -> str:
    """All ops are permissionless public entry points, so any account can drive them.

    We additionally detect the canonical donation-inflation shape to describe *why*
    the finding is attacker-reachable.
    """
    ops = [op.op for op in sequence]
    actors = {op.actor for op in sequence}
    if "donate" in ops and "deposit" in ops and len(actors) >= 2:
        return "yes: permissionless ops; donation-then-deposit inflation shape observed"
    if all(op.op in ("deposit", "withdraw", "donate") for op in sequence):
        return "yes: every operation is a permissionless public entry point"
    return "unknown"


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------


@dataclass
class FixtureHarness:
    system_factory: Callable[[], Any]
    invariants: list[InvariantSpec]
    arg_generators: dict[str, Callable[[random.Random], dict[str, Any]]]
    reachability: Callable[[list[Op], str], str]


def build_fixture_harness(vulnerable: bool = True) -> FixtureHarness:
    factory = (lambda: VaultVulnerable(actors=list(ACTORS))) if vulnerable else (
        lambda: VaultFixed(actors=list(ACTORS))
    )
    return FixtureHarness(
        system_factory=factory,
        invariants=list(INVARIANTS),
        arg_generators=dict(ARG_GENERATORS),
        reachability=classify_reachability,
    )


def build_engine(vulnerable: bool = True) -> FuzzEngine:
    h = build_fixture_harness(vulnerable)
    return FuzzEngine(
        system_factory=h.system_factory,
        invariants=h.invariants,
        actors=list(ACTORS),
        arg_generators=h.arg_generators,
    )


# ---------------------------------------------------------------------------
# The known attack (regression anchor)
# ---------------------------------------------------------------------------


def known_exploit_sequence() -> list[Op]:
    """Minimal hand-written donation attack against the vulnerable vault.

    attacker deposits 1, donates 10000, victim deposits 1000 -> victim mints 0
    shares and cannot redeem their principal.
    """
    return [
        Op("deposit", "attacker", {"amount": 1}),
        Op("donate", "attacker", {"amount": 10000}),
        Op("deposit", "victim", {"amount": 1000}),
    ]


def known_exploit_demonstration() -> dict[str, Any]:
    engine = build_engine(vulnerable=True)
    seq = known_exploit_sequence()
    violations, state = engine.run_sequence(seq)
    return {
        "sequence": [op.to_dict() for op in seq],
        "victim_principal": state.contrib.get("victim", 0),
        "victim_shares": state.shares.get("victim", 0),
        "victim_redeemable": state.redeemable("victim"),
        "violations": [v.to_dict() for v in violations],
        "vulnerable": bool(violations),
    }


def fixed_holds_demonstration() -> dict[str, Any]:
    engine = build_engine(vulnerable=False)
    seq = known_exploit_sequence()
    violations, _ = engine.run_sequence(seq)
    return {"sequence": [op.to_dict() for op in seq], "violations": [v.to_dict() for v in violations], "fixed_holds": not violations}
