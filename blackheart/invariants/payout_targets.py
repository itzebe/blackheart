"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``timing-cliff`` -- a vesting claim checks the *end* of the schedule but not
    the *cliff*, so the beneficiary claims before the vesting start. Distinct from
    ``timing-expiry`` (an operation accepted after its deadline): this is the
    *lower bound*.
  * ``arbitrary-call`` -- a batch executor calls a caller-supplied target from its
    own address, so the attacker makes it call a token's ``transfer`` and drains
    the vault. Distinct from ``proxy-unguarded-upgrade`` (the upgrade path): this
    is a *one-off call*.
  * ``outcome-losing-side-payout`` -- a resolved market pays a position without
    checking it matches the winning outcome, so the losing side redeems. Distinct
    from ``outcome`` (merge accounting): this is *payout authorisation*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Timing cliff -- a claim before the vesting start
# --------------------------------------------------------------------------- #

@dataclass
class CliffState:
    now: int = 5
    cliff: int = 10
    end: int = 20
    vault: int = 1000
    attacker_balance: int = 0
    claimed: bool = False


class ClaimBeforeCliff(PureState, Target):
    """A vesting claim that checks the end but not the cliff."""

    name = "timing-cliff"
    ACTORS = ["attacker"]

    def reset(self) -> CliffState:
        return CliffState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("claim", self.ACTORS, {}, weight=5,
                   description="claim the vested amount"),
            OpSpec("tick", self.ACTORS, {}, weight=5,
                   description="advance time"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_claim(self, st: CliffState) -> bool:
        """Vulnerable: checks the end of the schedule but not the cliff."""
        return st.now <= st.end

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-claim-before-cliff",
                "the beneficiary never claims before the cliff",
                lambda st: st.attacker_balance == 0 or st.now >= st.cliff,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: CliffState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "tick":
            st.now += 5
            return
        if op != "claim" or st.claimed or not self._may_claim(st):
            return
        amount = st.vault
        st.vault = 0
        st.attacker_balance += amount
        st.claimed = True

    def snapshot(self, st: CliffState) -> dict[str, Any]:
        return {
            "now": st.now,
            "cliff": st.cliff,
            "end": st.end,
            "vault": st.vault,
            "attacker_balance": st.attacker_balance,
            "claimed": st.claimed,
        }


class GuardedClaimBeforeCliff(ClaimBeforeCliff):
    """Same claim, but it also requires the cliff to have passed."""

    name = "timing-cliff-guarded"

    def _may_claim(self, st: CliffState) -> bool:
        return st.cliff <= st.now <= st.end


# --------------------------------------------------------------------------- #
# 2. Arbitrary call -- a batch executor calls a caller-supplied target
# --------------------------------------------------------------------------- #

@dataclass
class CallState:
    vault_balance: int = 1000
    attacker_balance: int = 0


class ArbitraryCall(PureState, Target):
    """A batch executor that calls any caller-supplied target from its own address."""

    name = "arbitrary-call"
    ACTORS = ["attacker"]

    def reset(self) -> CallState:
        return CallState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {"target": [0, 1]}, weight=5,
                   description="execute a call to a caller-supplied target"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_call(self, st: CallState, target: int) -> bool:
        """Vulnerable: any target may be called."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "attacker-cannot-drain-vault",
                "an unprivileged caller never drains the vault",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: CallState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute":
            return
        target = int(params["target"])
        if not self._may_call(st, target):
            return
        if target == 1:  # the token contract, called with transfer(attacker, balance)
            st.attacker_balance += st.vault_balance
            st.vault_balance = 0

    def snapshot(self, st: CallState) -> dict[str, Any]:
        return {
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedArbitraryCall(ArbitraryCall):
    """Same executor, but only an allowlisted target may be called."""

    name = "arbitrary-call-guarded"

    def _may_call(self, st: CallState, target: int) -> bool:
        return target == 0


# --------------------------------------------------------------------------- #
# 3. Outcome losing-side payout -- a resolved market pays the losing side
# --------------------------------------------------------------------------- #

@dataclass
class OutcomeState:
    outcome: str = "yes"
    position: str = "no"
    payout_pool: int = 1000
    attacker_balance: int = 0
    redeemed: bool = False


class LosingSidePayout(PureState, Target):
    """A resolved market that pays a position without checking it won."""

    name = "outcome-losing-side-payout"
    ACTORS = ["attacker"]

    def reset(self) -> OutcomeState:
        return OutcomeState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("redeem", self.ACTORS, {}, weight=5,
                   description="redeem a position"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _pays(self, st: OutcomeState) -> bool:
        """Vulnerable: pays any position, winning or losing."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "losing-side-not-paid",
                "the losing side never gets paid",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: OutcomeState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "redeem" or st.redeemed or not self._pays(st):
            return
        amount = st.payout_pool
        st.payout_pool = 0
        st.attacker_balance += amount
        st.redeemed = True

    def snapshot(self, st: OutcomeState) -> dict[str, Any]:
        return {
            "outcome": st.outcome,
            "position": st.position,
            "payout_pool": st.payout_pool,
            "attacker_balance": st.attacker_balance,
            "redeemed": st.redeemed,
        }


class GuardedLosingSidePayout(LosingSidePayout):
    """Same market, but only the winning position is paid."""

    name = "outcome-losing-side-payout-guarded"

    def _pays(self, st: OutcomeState) -> bool:
        return st.position == st.outcome
