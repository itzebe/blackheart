"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``lending-supply-zero`` -- a supply of ``assets == 0`` mints shares.
    Distinct from the zero-amount borrow / repay pairs: the *supply* side.
  * ``governance-execute-stale-eta`` -- an execute with an ETA in the past.
    Distinct from the unset-ETA / no-timelock pairs: the ETA is *stale*.
  * ``staking-withdraw-zero-receiver`` -- a staking withdraw to ``address(0)``
    burns the stake. Distinct from the vault withdraw pair: the *staking pool*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Lending supply zero -- shares minted for nothing
# --------------------------------------------------------------------------- #

@dataclass
class SupplyZeroState:
    attacker_shares: int = 0
    minted_shares: int = 0


class SupplyZero(PureState, Target):
    """A lending market that mints shares for a zero-asset supply."""

    name = "lending-supply-zero"
    ACTORS = ["attacker"]

    def reset(self) -> SupplyZeroState:
        return SupplyZeroState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("supply", self.ACTORS, {}, weight=5, description="supply zero"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_assets(self, st: SupplyZeroState, assets: int) -> bool:
        """Vulnerable: no zero check, so shares are minted for nothing."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-shares-without-assets",
                "a supply of zero assets mints no shares",
                lambda st: st.minted_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SupplyZeroState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "supply":
            return
        assets = 0
        if self._rejects_zero_assets(st, assets):
            return
        st.minted_shares += 100

    def snapshot(self, st: SupplyZeroState) -> dict[str, Any]:
        return {
            "attacker_shares": st.attacker_shares,
            "minted_shares": st.minted_shares,
        }


class GuardedSupplyZero(SupplyZero):
    """Same market, but a zero-asset supply is refused."""

    name = "lending-supply-zero-guarded"

    def _rejects_zero_assets(self, st: SupplyZeroState, assets: int) -> bool:
        return assets == 0


# --------------------------------------------------------------------------- #
# 2. Governance execute stale ETA -- the timelock window has passed
# --------------------------------------------------------------------------- #

@dataclass
class StaleEtaState:
    now: int = 1000
    eta: int = 500
    executed: bool = False


class ExecuteStaleEta(PureState, Target):
    """A governor that executes a proposal with a stale ETA."""

    name = "governance-execute-stale-eta"
    ACTORS = ["attacker"]

    def reset(self) -> StaleEtaState:
        return StaleEtaState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="execute with a stale ETA"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_stale(self, st: StaleEtaState) -> bool:
        """Vulnerable: no staleness check, so the proposal executes."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-stale-execution",
                "a proposal with a stale ETA is never executed",
                lambda st: not st.executed,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: StaleEtaState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or st.executed:
            return
        if self._rejects_stale(st):
            return
        st.executed = True

    def snapshot(self, st: StaleEtaState) -> dict[str, Any]:
        return {"now": st.now, "eta": st.eta, "executed": st.executed}


class GuardedExecuteStaleEta(ExecuteStaleEta):
    """Same governor, but a stale ETA refuses execution."""

    name = "governance-execute-stale-eta-guarded"

    def _rejects_stale(self, st: StaleEtaState) -> bool:
        return st.now > st.eta + 100


# --------------------------------------------------------------------------- #
# 3. Staking withdraw to address(0) -- the stake is burned
# --------------------------------------------------------------------------- #

@dataclass
class WithdrawZeroReceiverState:
    attacker_staked: int = 1000
    burned_stake: int = 0


class StakingWithdrawZeroReceiver(PureState, Target):
    """A staking pool that burns the stake for a withdraw to address(0)."""

    name = "staking-withdraw-zero-receiver"
    ACTORS = ["attacker"]

    def reset(self) -> WithdrawZeroReceiverState:
        return WithdrawZeroReceiverState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="withdraw to address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_receiver(
        self, st: WithdrawZeroReceiverState, receiver: str
    ) -> bool:
        """Vulnerable: no check, so the stake is burned."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-burn-on-withdraw",
                "a staking withdraw never burns the stake to address(0)",
                lambda st: st.burned_stake == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: WithdrawZeroReceiverState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "withdraw":
            return
        receiver = "address(0)"
        if self._rejects_zero_receiver(st, receiver):
            return
        st.attacker_staked -= 100
        st.burned_stake += 100

    def snapshot(self, st: WithdrawZeroReceiverState) -> dict[str, Any]:
        return {
            "attacker_staked": st.attacker_staked,
            "burned_stake": st.burned_stake,
        }


class GuardedStakingWithdrawZeroReceiver(StakingWithdrawZeroReceiver):
    """Same pool, but a withdraw to address(0) is refused."""

    name = "staking-withdraw-zero-receiver-guarded"

    def _rejects_zero_receiver(
        self, st: WithdrawZeroReceiverState, receiver: str
    ) -> bool:
        return receiver == "address(0)"
