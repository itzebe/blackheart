"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``lending-repay-zero-onbehalf`` -- a repay with ``onBehalfOf == address(0)``
    burns the credit. Distinct from the repay-debits-wrong-account pair: the
    *credit recipient* is the zero address.
  * ``governance-executor-zero`` -- a proposal with ``executor == address(0)``
    still executes. Distinct from the zero quorum / zero voting period / unset
    ETA pairs: the *executor*.
  * ``oracle-decimals-zero`` -- a feed with ``decimals == 0`` prices a borrow.
    Distinct from ``oracle-decimals-mismatch`` (two feeds disagree): a single
    feed with *no scaling*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Lending repay to onBehalfOf == address(0) -- the credit is burned
# --------------------------------------------------------------------------- #

@dataclass
class RepayOnBehalfState:
    attacker_debt: int = 500
    attacker_balance: int = 1000
    burned_credit: int = 0


class RepayZeroOnBehalf(PureState, Target):
    """A lending market that credits address(0) on repay."""

    name = "lending-repay-zero-onbehalf"
    ACTORS = ["attacker"]

    def reset(self) -> RepayOnBehalfState:
        return RepayOnBehalfState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("repay", self.ACTORS, {}, weight=5,
                   description="repay with onBehalfOf == address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_onbehalf(self, st: RepayOnBehalfState, on_behalf_of: str) -> bool:
        """Vulnerable: no check, so the credit is burned."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "credit-not-burned",
                "a repay never credits address(0)",
                lambda st: st.burned_credit == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: RepayOnBehalfState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "repay":
            return
        on_behalf_of = "address(0)"
        if self._rejects_zero_onbehalf(st, on_behalf_of):
            return
        st.attacker_balance -= 100
        st.attacker_debt -= 100
        st.burned_credit += 100

    def snapshot(self, st: RepayOnBehalfState) -> dict[str, Any]:
        return {
            "attacker_debt": st.attacker_debt,
            "attacker_balance": st.attacker_balance,
            "burned_credit": st.burned_credit,
        }


class GuardedRepayZeroOnBehalf(RepayZeroOnBehalf):
    """Same market, but a repay to address(0) is refused."""

    name = "lending-repay-zero-onbehalf-guarded"

    def _rejects_zero_onbehalf(self, st: RepayOnBehalfState, on_behalf_of: str) -> bool:
        return on_behalf_of == "address(0)"


# --------------------------------------------------------------------------- #
# 2. Governance executor zero -- a proposal with no executor still runs
# --------------------------------------------------------------------------- #

@dataclass
class ExecutorState:
    executor: str = "address(0)"
    executed: bool = False


class ExecutorZero(PureState, Target):
    """A governor that executes a proposal with an unset executor."""

    name = "governance-executor-zero"
    ACTORS = ["attacker"]

    def reset(self) -> ExecutorState:
        return ExecutorState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="execute with executor == address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_no_executor(self, st: ExecutorState) -> bool:
        """Vulnerable: no executor check, so the proposal executes."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "executor-required",
                "a proposal never executes without an executor",
                lambda st: not st.executed,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ExecutorState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or st.executed:
            return
        if self._rejects_no_executor(st):
            return
        st.executed = True

    def snapshot(self, st: ExecutorState) -> dict[str, Any]:
        return {"executor": st.executor, "executed": st.executed}


class GuardedExecutorZero(ExecutorZero):
    """Same governor, but an unset executor refuses execution."""

    name = "governance-executor-zero-guarded"

    def _rejects_no_executor(self, st: ExecutorState) -> bool:
        return st.executor == "address(0)"


# --------------------------------------------------------------------------- #
# 3. Oracle decimals zero -- a feed with no scaling prices a borrow
# --------------------------------------------------------------------------- #

@dataclass
class DecimalsState:
    decimals: int = 0
    attacker_gain: int = 0


class DecimalsZero(PureState, Target):
    """A lending market that prices a borrow on a feed with no decimals."""

    name = "oracle-decimals-zero"
    ACTORS = ["attacker"]

    def reset(self) -> DecimalsState:
        return DecimalsState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("consume", self.ACTORS, {}, weight=5,
                   description="consume a feed with decimals == 0"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_decimals(self, st: DecimalsState) -> bool:
        """Vulnerable: no decimals check, so the unscaled price is trusted."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "decimals-required",
                "a feed with no decimals never prices a borrow",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: DecimalsState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "consume":
            return
        if self._rejects_zero_decimals(st):
            return
        st.attacker_gain = 100

    def snapshot(self, st: DecimalsState) -> dict[str, Any]:
        return {"decimals": st.decimals, "attacker_gain": st.attacker_gain}


class GuardedDecimalsZero(DecimalsZero):
    """Same market, but a feed with no decimals refuses the borrow."""

    name = "oracle-decimals-zero-guarded"

    def _rejects_zero_decimals(self, st: DecimalsState) -> bool:
        return st.decimals <= 0
