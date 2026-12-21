"""Executable models for three invariant *families* the engine did not carry.

The certifier can only break a class it has a shape for. Conservation,
authorization, solvency and rounding are already modelled; these are the three
structural properties an attacker breaks that no conservation check expresses:

``monotonic``
    A counter that must never go backwards -- a nonce, an epoch, a total-issued
    counter. A ``rotate``/``reset`` that lowers it lets a value from the old
    epoch be reused. The invariant compares the live counter against the value
    the deployed state started at, so the model needs no history.
``unique``
    A consumed identifier (a nonce, a nullifier, a claim id) is accepted once.
    The vulnerable ``redeem`` pays every time it is called with a nonce at or
    below the current one; the guarded one refuses a repeat. The invariant
    asserts the number of payouts never exceeds the number of *distinct*
    identifiers consumed, which a single state can check.
``reachable``
    A user's funds are never stranded: no reachable state holds a positive claim
    while the only path out is closed. The vulnerable ``pause`` is callable by
    anyone and permanent; the guarded one is owner-only (unreachable for the
    unprivileged actor) and reversible.

Each is a vulnerable/guarded pair that differs in one method, and each breaks
only on the vulnerable twin. They are engine fixtures -- no I/O, no network, no
real funds -- and a model is a *representative* of its family, never proof the
family is absent from a target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

# --------------------------------------------------------------------------- #
# Family 1: a monotonic counter (nonce / epoch / total-issued)
# --------------------------------------------------------------------------- #

MONOTONIC_SEED = 1_000


@dataclass
class MonotonicState:
    counter: int = MONOTONIC_SEED
    #: The value the deployed state started at. A monotone counter never goes
    #: below it; only a reset does, and a reset is the defect.
    floor: int = MONOTONIC_SEED
    issued: int = 0


class MonotonicCounter(PureState, Target):
    """A ``rotate`` that resets the counter to zero, letting old values replay."""

    name = "monotonic-counter-reset"
    ACTORS = ["attacker", "user"]

    def reset(self) -> MonotonicState:
        return MonotonicState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("issue", ["user"], {}, weight=2,
                   description="a user consumes the counter (it advances by one)"),
            OpSpec("rotate", ["attacker"], {}, weight=6,
                   description="rotate the epoch (reachable by anyone)"),
        ]

    def _rotate(self, counter: int) -> int:
        """Vulnerable: reset the counter, so a value from the old epoch is valid again."""
        return 0

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "monotonic:counter",
                "the counter never falls below the value the deployed state started "
                "at, so a value consumed in an earlier epoch cannot be reused",
                lambda st: st.counter >= st.floor,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: MonotonicState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "issue":
            st.counter += 1
            st.issued += 1
        elif op == "rotate":
            st.counter = self._rotate(st.counter)

    def snapshot(self, st: MonotonicState) -> dict[str, Any]:
        return {"counter": st.counter, "issued": st.issued}


class GuardedMonotonicCounter(MonotonicCounter):
    """The control: ``rotate`` advances the epoch, never resets it."""

    name = "monotonic-counter-reset-guarded"

    def _rotate(self, counter: int) -> int:
        return counter + 1


# --------------------------------------------------------------------------- #
# Family 2: a consumed identifier is unique (nonce / nullifier / claim id)
# --------------------------------------------------------------------------- #

@dataclass
class UniqueState:
    nonce: int = 10
    #: Every nonce a ``redeem`` was accepted for. A list on purpose: the model
    #: records every acceptance, so a repeat is visible in one state.
    used: list[int] = field(default_factory=list)
    payouts: int = 0
    wallet: dict[str, int] = field(default_factory=dict)


class UniqueNonce(PureState, Target):
    """A ``redeem`` that accepts any nonce at or below the current one, repeatedly."""

    name = "unique-nonce-replay"
    ACTORS = ["attacker", "user"]

    def reset(self) -> UniqueState:
        return UniqueState(wallet={"attacker": 0, "user": 100})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("fund", ["user"], {"amount": [10]}, weight=1,
                   description="a user funds the reward pool"),
            OpSpec("redeem", ["attacker"], {"nonce": [9, 10]}, weight=8,
                   description="redeem a signed nonce for a fixed reward"),
        ]

    def _accepts(self, st: UniqueState, nonce: int) -> bool:
        """Vulnerable: any nonce at or below the current one is valid, every time."""
        return nonce <= st.nonce

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "unique:consumed-nonce",
                "a nonce is paid at most once: the payout count never exceeds the "
                "number of distinct nonces consumed",
                lambda st: st.payouts <= len(set(st.used)),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: UniqueState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "fund":
            amount = int(params["amount"])
            if st.wallet.get(actor, 0) < amount:
                return
            st.wallet[actor] -= amount
        elif op == "redeem":
            nonce = int(params["nonce"])
            if not self._accepts(st, nonce):
                return
            st.used.append(nonce)
            st.payouts += 1

    def snapshot(self, st: UniqueState) -> dict[str, Any]:
        return {"payouts": st.payouts, "used": list(st.used)}


class GuardedUniqueNonce(UniqueNonce):
    """The control: a nonce is consumed exactly once."""

    name = "unique-nonce-replay-guarded"

    def _accepts(self, st: UniqueState, nonce: int) -> bool:
        return nonce == st.nonce and nonce not in st.used


# --------------------------------------------------------------------------- #
# Family 3: a user's funds are never stranded (reachability / freeze)
# --------------------------------------------------------------------------- #

@dataclass
class ReachableState:
    claims: dict[str, int] = field(default_factory=dict)
    paused: bool = False


class FreezeVault(PureState, Target):
    """An unguarded, permanent ``pause`` that strands every user's claim."""

    name = "reachability-freeze"
    ACTORS = ["attacker", "user"]

    def reset(self) -> ReachableState:
        return ReachableState(claims={"attacker": 0, "user": 100})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", ["user"], {"amount": [50]}, weight=2,
                   description="a user deposits and records a claim"),
            OpSpec("pause", ["attacker"], {}, weight=6,
                   description="close the withdraw path (reachable by anyone)"),
            OpSpec("withdraw", ["user", "attacker"], {}, weight=1,
                   description="withdraw the caller's claim"),
        ]

    def _pause_allowed(self, actor: str) -> bool:
        """Vulnerable: anyone may pause, and the pause is permanent."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "reachable:no-stranded-claim",
                "no reachable state holds a positive claim while the only path out "
                "is closed, so no user's funds are stranded",
                lambda st: not (st.paused and any(v > 0 for v in st.claims.values())),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ReachableState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "deposit":
            st.claims[actor] = st.claims.get(actor, 0) + int(params["amount"])
        elif op == "pause":
            if self._pause_allowed(actor):
                st.paused = True
        elif op == "withdraw":
            if st.paused:
                return
            amount = st.claims.get(actor, 0)
            if amount <= 0:
                return
            st.claims[actor] = 0

    def snapshot(self, st: ReachableState) -> dict[str, Any]:
        return {"claims": dict(st.claims), "paused": st.paused}


class GuardedFreezeVault(FreezeVault):
    """The control: only the owner may pause, and the unprivileged actor cannot."""

    name = "reachability-freeze-guarded"

    def _pause_allowed(self, actor: str) -> bool:
        return actor == "owner"
