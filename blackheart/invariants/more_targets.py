"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``signature-malleability`` -- a permit deduplicates by the *raw signature
    bytes*, but ECDSA is malleable: ``(r, s)`` and ``(r, n-s)`` are both valid for
    the same nonce. An attacker submits one, then the mutated twin, and the
    authorization is spent twice. Distinct from ``permit-replay`` (the *same*
    signature replayed) and ``allowance-reuse`` (on-chain allowance state).
  * ``unbounded-loop-dos`` -- a payout loops over every member in one transaction;
    an attacker joins until the loop exceeds the gas budget, so distribution
    reverts for everyone. Distinct from ``griefing-dos`` (one *frozen position*
    blocks a path): here the grief is *unbounded work*, not blocked state.
  * ``unchecked-underflow`` -- a transfer subtracts from a balance without a
    check, so a transfer larger than the balance wraps to a huge value and the
    ledger's conservation invariant breaks (the classic ``unchecked`` / pre-0.8
    arithmetic bug).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Signature malleability -- same nonce, two valid encodings
# --------------------------------------------------------------------------- #

@dataclass
class MalleableSigState:
    allowance: int = 100
    owner_balance: int = 1000
    spender_wallet: int = 0
    spent: int = 0
    sig_used: set[str] = field(default_factory=set)
    nonce_used: bool = False


class SignatureMalleabilityToken(PureState, Target):
    """A permit that deduplicates by raw signature bytes, not by nonce."""

    name = "signature-malleability"
    ACTORS = ["attacker"]

    def reset(self) -> MalleableSigState:
        return MalleableSigState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("submit", self.ACTORS, {"variant": ["low", "high"]}, weight=5,
                   description="submit a valid signature encoding for the same nonce"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _already_used(self, st: MalleableSigState, variant: str) -> bool:
        """Vulnerable: dedupe by the raw encoding, which ECDSA malleability bypasses."""
        return variant in st.sig_used

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "authorization-used-once",
                "one signed authorization is spent at most once",
                lambda st: st.spent <= st.allowance,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: MalleableSigState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "submit":
            return
        variant = str(params["variant"])
        if self._already_used(st, variant):
            return
        st.sig_used.add(variant)
        st.nonce_used = True
        amount = min(st.allowance, st.owner_balance)
        if amount <= 0:
            return
        st.owner_balance -= amount
        st.spender_wallet += amount
        st.spent += amount

    def snapshot(self, st: MalleableSigState) -> dict[str, Any]:
        return {
            "allowance": st.allowance,
            "owner_balance": st.owner_balance,
            "spender_wallet": st.spender_wallet,
            "spent": st.spent,
            "sig_used": sorted(st.sig_used),
            "nonce_used": st.nonce_used,
        }


class GuardedSignatureMalleabilityToken(SignatureMalleabilityToken):
    """Same permit, but the authorization is bound to its nonce, not its encoding."""

    name = "signature-malleability-guarded"

    def _already_used(self, st: MalleableSigState, variant: str) -> bool:
        return st.nonce_used


# --------------------------------------------------------------------------- #
# 2. Unbounded loop DoS -- grief distribution by growing the set
# --------------------------------------------------------------------------- #

@dataclass
class LoopState:
    members: int = 1
    cursor: int = 0
    stalled: int = 0


class UnboundedLoopDistributor(PureState, Target):
    """A distributor that pays every member in a single unbounded loop."""

    name = "unbounded-loop-dos"
    ACTORS = ["attacker"]
    GAS_CAP = 2                    # members a single call can afford to process

    def reset(self) -> LoopState:
        return LoopState(members=1, cursor=0, stalled=0)

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("join", self.ACTORS, {}, weight=5,
                   description="join the set the distributor loops over"),
            OpSpec("distribute", self.ACTORS, {}, weight=5,
                   description="pay every pending member in one loop"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _process(self, st: LoopState) -> None:
        """Vulnerable: one pass over everything; over the gas budget it stalls."""
        pending = st.members - st.cursor
        if pending <= 0:
            return
        if pending > self.GAS_CAP:
            st.stalled += 1
            return
        st.cursor = st.members

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "distribution-never-stalls",
                "a distribution always makes progress; no member can make it run out of gas",
                lambda st: st.stalled == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: LoopState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "join":
            st.members += 1
        elif op == "distribute":
            self._process(st)

    def snapshot(self, st: LoopState) -> dict[str, Any]:
        return {"members": st.members, "cursor": st.cursor, "stalled": st.stalled}


class GuardedUnboundedLoopDistributor(UnboundedLoopDistributor):
    """Same distributor, but each call processes a bounded batch and advances a cursor."""

    name = "unbounded-loop-dos-guarded"

    def _process(self, st: LoopState) -> None:
        st.cursor = min(st.members, st.cursor + self.GAS_CAP)


# --------------------------------------------------------------------------- #
# 3. Unchecked underflow -- a transfer larger than the balance wraps
# --------------------------------------------------------------------------- #

@dataclass
class UnderflowState:
    balance: dict[str, int] = field(default_factory=dict)
    total_supply: int = 100


class UncheckedUnderflowToken(PureState, Target):
    """A token whose transfer subtracts without checking the balance."""

    name = "unchecked-underflow"
    ACTORS = ["attacker"]
    UINT_MAX = 2**256 - 1

    def reset(self) -> UnderflowState:
        st = UnderflowState()
        st.balance = {"attacker": 100, "alt": 0}
        st.total_supply = 100
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer", self.ACTORS, {"amount": [50, 150, 1000]}, weight=5,
                   description="transfer tokens; the debit is unchecked"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _debit(self, st: UnderflowState, amount: int) -> bool:
        """Vulnerable: subtract with wrapping arithmetic, never checking the balance."""
        st.balance["attacker"] = (st.balance["attacker"] - amount) % (self.UINT_MAX + 1)
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "supply-conserved",
                "the sum of balances always equals the total supply",
                lambda st: sum(st.balance.values()) == st.total_supply,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: UnderflowState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "transfer":
            return
        amount = int(params["amount"])
        if amount <= 0:
            return
        if not self._debit(st, amount):
            return
        st.balance["alt"] = (st.balance["alt"] + amount) % (self.UINT_MAX + 1)

    def snapshot(self, st: UnderflowState) -> dict[str, Any]:
        return {"balance": dict(st.balance), "total_supply": st.total_supply}


class GuardedUncheckedUnderflowToken(UncheckedUnderflowToken):
    """Same token, but the debit is refused when the balance is insufficient."""

    name = "unchecked-underflow-guarded"

    def _debit(self, st: UnderflowState, amount: int) -> bool:
        if st.balance["attacker"] < amount:
            return False
        st.balance["attacker"] -= amount
        return True
