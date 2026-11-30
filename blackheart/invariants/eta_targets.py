"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``lending-repay-onbehalfof`` -- a ``repay`` debits the ``onBehalfOf`` account
    instead of the payer, so an attacker clears its debt with a victim's funds.
    Distinct from ``liquidation-overpay`` / the portfolio pairs: this is the
    *payer*.
  * ``vault-withdraw-zero-shares`` -- a withdrawal of ``shares == 0`` still pays
    out. Distinct from the zero-deposit / share-accounting pairs: the *zero-share
    withdraw*.
  * ``governance-eta-zero`` -- a proposal with an unset ``eta`` executes
    immediately. Distinct from ``governance-no-timelock`` (a skipped delay): the
    *unset ETA*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Lending repay onBehalfOf -- the onBehalfOf account is debited
# --------------------------------------------------------------------------- #

@dataclass
class RepayState:
    attacker_debt: int = 500
    attacker_balance: int = 1000
    victim_balance: int = 1000


class RepayOnBehalfOf(PureState, Target):
    """A repay that debits the onBehalfOf account instead of the payer."""

    name = "lending-repay-onbehalfof"
    ACTORS = ["attacker"]

    def reset(self) -> RepayState:
        return RepayState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("repay", self.ACTORS, {}, weight=5,
                   description="repay with onBehalfOf"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _debits_payer(self, st: RepayState) -> bool:
        """Vulnerable: the onBehalfOf account is debited, not the payer."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "payer-is-debited",
                "the payer's balance, not the victim's, is debited",
                lambda st: st.victim_balance == 1000,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: RepayState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "repay" or st.attacker_debt == 0:
            return
        amount = min(500, st.attacker_debt)
        if self._debits_payer(st):
            st.attacker_balance -= amount
        else:
            st.victim_balance -= amount
        st.attacker_debt -= amount

    def snapshot(self, st: RepayState) -> dict[str, Any]:
        return {
            "attacker_debt": st.attacker_debt,
            "attacker_balance": st.attacker_balance,
            "victim_balance": st.victim_balance,
        }


class GuardedRepayOnBehalfOf(RepayOnBehalfOf):
    """Same repay, but the payer is debited."""

    name = "lending-repay-onbehalfof-guarded"

    def _debits_payer(self, st: RepayState) -> bool:
        return True


# --------------------------------------------------------------------------- #
# 2. Vault withdraw zero shares -- a zero-share withdrawal pays out
# --------------------------------------------------------------------------- #

@dataclass
class ZeroSharesState:
    total_shares: int = 1000
    total_assets: int = 1000
    attacker_balance: int = 0


class ZeroSharesWithdraw(PureState, Target):
    """A vault that pays out for a zero-share withdrawal."""

    name = "vault-withdraw-zero-shares"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroSharesState:
        return ZeroSharesState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="withdraw zero shares"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_shares(self, st: ZeroSharesState, shares: int) -> bool:
        """Vulnerable: no zero check, so the withdrawal pays out."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-shares-pays-nothing",
                "a zero-share withdrawal pays nothing",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ZeroSharesState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "withdraw":
            return
        shares = 0
        if self._rejects_zero_shares(st, shares):
            return
        st.attacker_balance += 100
        st.total_assets -= 100

    def snapshot(self, st: ZeroSharesState) -> dict[str, Any]:
        return {
            "total_shares": st.total_shares,
            "total_assets": st.total_assets,
            "attacker_balance": st.attacker_balance,
        }


class GuardedZeroSharesWithdraw(ZeroSharesWithdraw):
    """Same vault, but a zero-share withdrawal is refused."""

    name = "vault-withdraw-zero-shares-guarded"

    def _rejects_zero_shares(self, st: ZeroSharesState, shares: int) -> bool:
        return shares == 0


# --------------------------------------------------------------------------- #
# 3. Governance eta zero -- a proposal with no ETA executes immediately
# --------------------------------------------------------------------------- #

@dataclass
class EtaState:
    eta: int = 0
    executed: bool = False


class EtaZero(PureState, Target):
    """A governance module that executes a proposal with an unset ETA."""

    name = "governance-eta-zero"
    ACTORS = ["attacker"]

    def reset(self) -> EtaState:
        return EtaState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="execute a proposal with eta == 0"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_execute(self, st: EtaState) -> bool:
        """Vulnerable: no ETA check, so the proposal executes immediately."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "eta-required",
                "a proposal never executes without an ETA",
                lambda st: not st.executed,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: EtaState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or st.executed:
            return
        if self._may_execute(st):
            st.executed = True

    def snapshot(self, st: EtaState) -> dict[str, Any]:
        return {"eta": st.eta, "executed": st.executed}


class GuardedEtaZero(EtaZero):
    """Same module, but an unset ETA refuses execution."""

    name = "governance-eta-zero-guarded"

    def _may_execute(self, st: EtaState) -> bool:
        return st.eta > 0
