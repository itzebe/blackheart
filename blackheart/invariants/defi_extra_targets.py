"""Executable models for four DeFi/cross-chain classes the registry did not hold.

Each pair differs in exactly one method, so the guarded twin is the control that
proves the invariant is not vacuous:

* ``wrapped-native-backing`` -- an unwrap that pays the native asset without
  burning the wrapped one leaves the wrapped supply unbacked.
* ``merkle-claim`` -- a claim with no ``claimed`` check lets one actor claim twice.
* ``spending-limit`` -- a spend that ignores the cap lets a session key exceed it.
* ``l2-proof-finalised`` -- a withdrawal released before its proof finalises.

The honest limit is stated in ``docs/TAXONOMY.md``: these are state machines, not
implementations of a Merkle verifier, a session-key validator or a rollup. What is
modelled is the accounting around the primitive, which is where the loss is.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Wrapped native: an unwrap must burn the wrapped asset
# --------------------------------------------------------------------------- #

@dataclass
class WrapState:
    wrapped: dict[str, int] = field(default_factory=dict)
    native_held: int = 0


class WrappedNativeBacking(PureState, Target):
    """``unwrap`` pays the native asset but never burns the wrapped one."""

    name = "wrapped-native-backing"
    ACTORS = ["attacker", "user"]

    def reset(self) -> WrapState:
        return WrapState(wrapped={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("wrap", ["attacker", "user"], {"amount": [1, 10]}, weight=6),
            OpSpec("unwrap", ["attacker", "user"], {"amount": [1, 10]}, weight=8),
        ]

    def _burn(self, st: WrapState, actor: str, amount: int) -> None:
        """Vulnerable: the wrapped balance is not debited, so supply stays high."""

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "wrap:native-backing",
                "the wrapped supply is fully backed: the sum of wrapped balances "
                "never exceeds the native held",
                lambda st: sum(st.wrapped.values()) <= st.native_held,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: WrapState, op: str, actor: str, params: dict[str, Any]) -> None:
        amount = int(params.get("amount", 0))
        if op == "wrap":
            st.wrapped[actor] = st.wrapped.get(actor, 0) + amount
            st.native_held += amount
        elif op == "unwrap":
            if st.wrapped.get(actor, 0) < amount:
                return
            self._burn(st, actor, amount)
            st.native_held -= amount

    def snapshot(self, st: WrapState) -> dict[str, Any]:
        return {"wrapped": dict(st.wrapped), "native_held": st.native_held}


class GuardedWrappedNativeBacking(WrappedNativeBacking):
    """The control: unwrap burns the wrapped asset it pays out."""

    name = "wrapped-native-backing-guarded"

    def _burn(self, st: WrapState, actor: str, amount: int) -> None:
        st.wrapped[actor] -= amount


# --------------------------------------------------------------------------- #
# 2. Merkle airdrop: a leaf is claimed once
# --------------------------------------------------------------------------- #

@dataclass
class MerkleState:
    claimed: set[str] = field(default_factory=set)
    payouts: dict[str, int] = field(default_factory=dict)


class MerkleClaim(PureState, Target):
    """``claim`` never records the claim, so one actor claims repeatedly."""

    name = "merkle-claim"
    ACTORS = ["attacker", "user"]

    def reset(self) -> MerkleState:
        return MerkleState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("claim", ["attacker", "user"], {"leaf": [1, 2]}, weight=8,
                   description="claim an airdrop leaf with a Merkle proof"),
        ]

    def _accepts(self, st: MerkleState, actor: str) -> bool:
        """Vulnerable: no per-address claimed check."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "merkle:claimed-once",
                "each address claims its leaf at most once: the total paid never "
                "exceeds the number of distinct claimants",
                lambda st: sum(st.payouts.values()) <= len(st.claimed),
                severity_if_broken="high",
            ),
        ]

    def step(self, st: MerkleState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "claim":
            return
        if not self._accepts(st, actor):
            return
        st.claimed.add(actor)
        st.payouts[actor] = st.payouts.get(actor, 0) + 1

    def snapshot(self, st: MerkleState) -> dict[str, Any]:
        return {"claimed": sorted(st.claimed), "payouts": dict(st.payouts)}


class GuardedMerkleClaim(MerkleClaim):
    """The control: an address that already claimed is refused."""

    name = "merkle-claim-guarded"

    def _accepts(self, st: MerkleState, actor: str) -> bool:
        return actor not in st.claimed


# --------------------------------------------------------------------------- #
# 3. Session-key spending limit
# --------------------------------------------------------------------------- #

@dataclass
class SpendingState:
    spent: int = 0
    cap: int = 10


class SpendingLimitBypass(PureState, Target):
    """``spend`` never enforces the session key's cap."""

    name = "spending-limit"
    ACTORS = ["attacker", "user"]

    def reset(self) -> SpendingState:
        return SpendingState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("spend", ["attacker", "user"], {"amount": [1, 5, 10]}, weight=8,
                   description="spend through a session key with a rolling cap"),
        ]

    def _allows(self, st: SpendingState, amount: int) -> bool:
        """Vulnerable: the cap is never checked."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "spending-limit:cap",
                "a session key never spends past its cap in a period: the total "
                "spent never exceeds the cap",
                lambda st: st.spent <= st.cap,
                severity_if_broken="medium",
            ),
        ]

    def step(self, st: SpendingState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "spend":
            return
        amount = int(params.get("amount", 0))
        if not self._allows(st, amount):
            return
        st.spent += amount

    def snapshot(self, st: SpendingState) -> dict[str, Any]:
        return {"spent": st.spent, "cap": st.cap}


class GuardedSpendingLimit(SpendingLimitBypass):
    """The control: a spend that would pass the cap is refused."""

    name = "spending-limit-guarded"

    def _allows(self, st: SpendingState, amount: int) -> bool:
        return st.spent + amount <= st.cap


# --------------------------------------------------------------------------- #
# 4. L2 withdrawal: a release needs a finalised proof
# --------------------------------------------------------------------------- #

@dataclass
class RollupState:
    proven: int = 0
    released: int = 0
    received: dict[str, int] = field(default_factory=dict)


class L2WithdrawBeforeFinality(PureState, Target):
    """``withdraw`` releases value without a finalised proof."""

    name = "l2-withdraw-before-finality"
    ACTORS = ["attacker", "user"]

    def reset(self) -> RollupState:
        return RollupState(received={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("prove", ["attacker", "user"], {"amount": [1, 10]}, weight=4),
            OpSpec("withdraw", ["attacker", "user"], {"amount": [1, 10]}, weight=8),
        ]

    def _finalised(self, st: RollupState, amount: int) -> bool:
        """Vulnerable: no finality check -- any amount may be released."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "l2:proof-finalised",
                "a withdrawal is released only against a finalised proof: the "
                "amount released never exceeds the amount proven",
                lambda st: st.released <= st.proven,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: RollupState, op: str, actor: str, params: dict[str, Any]) -> None:
        amount = int(params.get("amount", 0))
        if op == "prove":
            st.proven += amount
        elif op == "withdraw":
            if not self._finalised(st, amount):
                return
            st.released += amount
            st.received[actor] = st.received.get(actor, 0) + amount

    def snapshot(self, st: RollupState) -> dict[str, Any]:
        return {"proven": st.proven, "released": st.released,
                "received": dict(st.received)}


class GuardedL2Withdraw(L2WithdrawBeforeFinality):
    """The control: a withdrawal above the finalised amount is refused."""

    name = "l2-withdraw-before-finality-guarded"

    def _finalised(self, st: RollupState, amount: int) -> bool:
        return st.released + amount <= st.proven
