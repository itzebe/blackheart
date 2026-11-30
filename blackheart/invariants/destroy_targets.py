"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``selfdestruct-forced-balance`` -- a vault that uses ``address(this).balance``
    as total assets, so a ``selfdestruct`` send inflates the share price and the
    attacker extracts more than its share of the *real* deposits. Distinct from
    ``amm-first-depositor-donation`` (an explicit transfer): this is a *forced*
    balance that the vault cannot reject.
  * ``erc1155-batch-reentrancy`` -- a batch redeem pays the full balance per item
    but debits the shared balance once, so a batch of N items pays N times.
    Distinct from ``callback-reentrancy`` (an ERC20 hook) and
    ``erc721-callback-reentrancy`` (a single item): this is the *batch* hook.
  * ``governance-no-timelock`` -- a queued proposal executes with no delay
    because ``eta`` is set to ``now`` instead of ``now + delay``. Distinct from
    ``flashloan-governance`` (voting power) and ``governance-double-execution``
    (replay): this is the *delay*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Selfdestruct forced balance -- address(this).balance inflated
# --------------------------------------------------------------------------- #

@dataclass
class ForcedState:
    real_balance: int = 1000
    forced: int = 0
    total_shares: int = 1000
    attacker_shares: int = 1
    attacker_out: int = 0


class SelfdestructForcedBalance(PureState, Target):
    """A vault that uses its raw ETH balance as total assets."""

    name = "selfdestruct-forced-balance"
    ACTORS = ["attacker"]

    def reset(self) -> ForcedState:
        return ForcedState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("force_eth", self.ACTORS, {}, weight=5,
                   description="force ETH in via selfdestruct"),
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="redeem shares at the inflated price"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_force(self, st: ForcedState) -> bool:
        """Vulnerable: a forced balance is counted as total assets."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "redemption-not-inflated",
                "the attacker never extracts more than its share of the real deposits",
                lambda st: st.attacker_out <= 1,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: ForcedState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "force_eth":
            if self._may_force(st):
                st.forced += 1000
            return
        if op != "withdraw" or st.attacker_shares == 0:
            return
        payout = st.attacker_shares * (st.real_balance + st.forced) // st.total_shares
        st.attacker_out += payout
        st.real_balance = max(0, st.real_balance - payout)
        st.total_shares -= st.attacker_shares
        st.attacker_shares = 0

    def snapshot(self, st: ForcedState) -> dict[str, Any]:
        return {
            "real_balance": st.real_balance,
            "forced": st.forced,
            "total_shares": st.total_shares,
            "attacker_shares": st.attacker_shares,
            "attacker_out": st.attacker_out,
        }


class GuardedSelfdestructForcedBalance(SelfdestructForcedBalance):
    """Same vault, but it tracks its own deposits and ignores a forced balance."""

    name = "selfdestruct-forced-balance-guarded"

    def _may_force(self, st: ForcedState) -> bool:
        return False


# --------------------------------------------------------------------------- #
# 2. ERC1155 batch reentrancy -- pays per item, debits once
# --------------------------------------------------------------------------- #

@dataclass
class BatchState:
    vault_items: int = 2
    vault_balance: int = 1000
    attacker_balance: int = 0


class ERC1155BatchReentrancy(PureState, Target):
    """A batch redeem that pays the full balance per item."""

    name = "erc1155-batch-reentrancy"
    ACTORS = ["attacker"]

    def reset(self) -> BatchState:
        return BatchState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("redeem_batch", self.ACTORS, {}, weight=5,
                   description="redeem a batch of ERC1155 items"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _pays_per_item(self, st: BatchState) -> bool:
        """Vulnerable: the full balance is paid for every item in the batch."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "attacker-cannot-exceed-vault",
                "the attacker never extracts more than the vault holds",
                lambda st: st.attacker_balance <= 1000,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: BatchState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "redeem_batch" or st.vault_items <= 0:
            return
        n = st.vault_items
        if self._pays_per_item(st):
            st.attacker_balance += st.vault_balance * n
        else:
            st.attacker_balance += st.vault_balance
        st.vault_items = 0
        st.vault_balance = 0

    def snapshot(self, st: BatchState) -> dict[str, Any]:
        return {
            "vault_items": st.vault_items,
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedERC1155BatchReentrancy(ERC1155BatchReentrancy):
    """Same redeem, but the balance is paid once for the whole batch."""

    name = "erc1155-batch-reentrancy-guarded"

    def _pays_per_item(self, st: BatchState) -> bool:
        return False


# --------------------------------------------------------------------------- #
# 3. Governance no timelock -- eta == now instead of now + delay
# --------------------------------------------------------------------------- #

@dataclass
class TimelockState:
    eta: int = 100
    now: int = 100
    executed: bool = False
    attacker_gain: int = 0


class NoTimelock(PureState, Target):
    """A queued proposal that executes with no delay."""

    name = "governance-no-timelock"
    ACTORS = ["attacker"]

    def reset(self) -> TimelockState:
        return TimelockState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="execute a queued proposal"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _timelock_elapsed(self, st: TimelockState) -> bool:
        """Vulnerable: eta was set to now, so there is no delay."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "proposal-delay-honoured",
                "a queued proposal never executes before its delay",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: TimelockState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or st.executed or not self._timelock_elapsed(st):
            return
        st.executed = True
        st.attacker_gain += 1000

    def snapshot(self, st: TimelockState) -> dict[str, Any]:
        return {
            "eta": st.eta,
            "now": st.now,
            "executed": st.executed,
            "attacker_gain": st.attacker_gain,
        }


class GuardedNoTimelock(NoTimelock):
    """Same proposal, but it waits for the full delay."""

    name = "governance-no-timelock-guarded"

    def _timelock_elapsed(self, st: TimelockState) -> bool:
        return st.now >= st.eta + 100
