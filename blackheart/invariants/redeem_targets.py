"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``lending-borrow-zero-onbehalf`` -- a borrow with ``onBehalfOf ==
    address(0)`` mints debt to nobody. Distinct from the zero-amount borrow: the
    *credit recipient* is the zero address.
  * ``staking-stake-zero-rewards`` -- a zero-amount stake accrues rewards.
    Distinct from the zero-amount unstake / claim-without-stake pairs: the
    *stake* side.
  * ``vault-redeem-zero-receiver`` -- a redeem to ``address(0)`` burns shares.
    Distinct from the zero-asset redeem: the *receiver*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Lending borrow to onBehalfOf == address(0) -- debt minted to nobody
# --------------------------------------------------------------------------- #

@dataclass
class BorrowOnBehalfState:
    attacker_debt: int = 0
    attacker_balance: int = 0
    burned_credit: int = 0


class BorrowZeroOnBehalf(PureState, Target):
    """A lending market that credits address(0) on borrow."""

    name = "lending-borrow-zero-onbehalf"
    ACTORS = ["attacker"]

    def reset(self) -> BorrowOnBehalfState:
        return BorrowOnBehalfState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("borrow", self.ACTORS, {}, weight=5,
                   description="borrow with onBehalfOf == address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_onbehalf(self, st: BorrowOnBehalfState, on_behalf_of: str) -> bool:
        """Vulnerable: no check, so the debt is minted to nobody."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "credit-not-burned",
                "a borrow never credits address(0)",
                lambda st: st.burned_credit == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: BorrowOnBehalfState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "borrow":
            return
        on_behalf_of = "address(0)"
        if self._rejects_zero_onbehalf(st, on_behalf_of):
            return
        st.attacker_debt += 100
        st.attacker_balance += 100
        st.burned_credit += 100

    def snapshot(self, st: BorrowOnBehalfState) -> dict[str, Any]:
        return {
            "attacker_debt": st.attacker_debt,
            "attacker_balance": st.attacker_balance,
            "burned_credit": st.burned_credit,
        }


class GuardedBorrowZeroOnBehalf(BorrowZeroOnBehalf):
    """Same market, but a borrow to address(0) is refused."""

    name = "lending-borrow-zero-onbehalf-guarded"

    def _rejects_zero_onbehalf(self, st: BorrowOnBehalfState, on_behalf_of: str) -> bool:
        return on_behalf_of == "address(0)"


# --------------------------------------------------------------------------- #
# 2. Staking stake zero -- rewards accrue on a zero stake
# --------------------------------------------------------------------------- #

@dataclass
class StakeZeroState:
    attacker_staked: int = 0
    attacker_rewards: int = 0


class StakeZeroRewards(PureState, Target):
    """A staking pool that accrues rewards for a zero-amount stake."""

    name = "staking-stake-zero-rewards"
    ACTORS = ["attacker"]

    def reset(self) -> StakeZeroState:
        return StakeZeroState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("stake", self.ACTORS, {}, weight=5, description="stake zero"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: StakeZeroState, amount: int) -> bool:
        """Vulnerable: no zero check, so rewards accrue on nothing."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-rewards-without-stake",
                "a zero-amount stake accrues no rewards",
                lambda st: st.attacker_rewards == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: StakeZeroState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "stake":
            return
        amount = 0
        if self._rejects_zero(st, amount):
            return
        st.attacker_rewards += 100

    def snapshot(self, st: StakeZeroState) -> dict[str, Any]:
        return {
            "attacker_staked": st.attacker_staked,
            "attacker_rewards": st.attacker_rewards,
        }


class GuardedStakeZeroRewards(StakeZeroRewards):
    """Same pool, but a zero-amount stake is refused."""

    name = "staking-stake-zero-rewards-guarded"

    def _rejects_zero(self, st: StakeZeroState, amount: int) -> bool:
        return amount == 0


# --------------------------------------------------------------------------- #
# 3. Vault redeem to address(0) -- shares burned for nothing
# --------------------------------------------------------------------------- #

@dataclass
class RedeemReceiverState:
    attacker_shares: int = 1000
    burned_shares: int = 0
    attacker_balance: int = 0


class RedeemZeroReceiver(PureState, Target):
    """A vault that burns shares for a redeem to address(0)."""

    name = "vault-redeem-zero-receiver"
    ACTORS = ["attacker"]

    def reset(self) -> RedeemReceiverState:
        return RedeemReceiverState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("redeem", self.ACTORS, {}, weight=5,
                   description="redeem to address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_receiver(self, st: RedeemReceiverState, receiver: str) -> bool:
        """Vulnerable: a zero receiver is accepted, so the shares are burned."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-burn-on-redeem",
                "a redeem never burns shares to address(0)",
                lambda st: st.burned_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: RedeemReceiverState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "redeem":
            return
        receiver = "address(0)"
        if self._rejects_zero_receiver(st, receiver):
            return
        st.attacker_shares -= 100
        st.burned_shares += 100

    def snapshot(self, st: RedeemReceiverState) -> dict[str, Any]:
        return {
            "attacker_shares": st.attacker_shares,
            "burned_shares": st.burned_shares,
            "attacker_balance": st.attacker_balance,
        }


class GuardedRedeemZeroReceiver(RedeemZeroReceiver):
    """Same vault, but a redeem to address(0) is refused."""

    name = "vault-redeem-zero-receiver-guarded"

    def _rejects_zero_receiver(self, st: RedeemReceiverState, receiver: str) -> bool:
        return receiver == "address(0)"
