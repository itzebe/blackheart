"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``vault-redeem-zero-assets`` -- a redeem of ``assets == 0`` burns shares for
    nothing. Distinct from the zero-asset deposit / zero-share withdrawal pairs:
    the *zero-asset redeem*.
  * ``lending-repay-zero`` -- a repay of ``amount == 0`` clears the debt.
    Distinct from the zero borrow: the *zero repay*.
  * ``oracle-heartbeat-zero`` -- a feed whose ``heartbeat`` is unset is never
    stale, so a borrow is priced on a dead feed. Distinct from
    ``oracle-staleness`` (an old ``updatedAt``): the *missing heartbeat*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Vault redeem zero assets -- a zero-asset redeem burns shares
# --------------------------------------------------------------------------- #

@dataclass
class RedeemState:
    attacker_shares: int = 1000
    total_assets: int = 1000
    attacker_balance: int = 0


class RedeemZero(PureState, Target):
    """A vault that burns shares for a zero-asset redeem."""

    name = "vault-redeem-zero-assets"
    ACTORS = ["attacker"]

    def reset(self) -> RedeemState:
        return RedeemState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("redeem", self.ACTORS, {}, weight=5,
                   description="redeem zero assets"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: RedeemState, assets: int) -> bool:
        """Vulnerable: no zero check, so the redeem burns shares."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-redeem-burns-nothing",
                "a zero-asset redeem burns no shares",
                lambda st: st.attacker_shares == 1000,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RedeemState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "redeem":
            return
        assets = 0
        if self._rejects_zero(st, assets):
            return
        st.attacker_shares -= 100

    def snapshot(self, st: RedeemState) -> dict[str, Any]:
        return {
            "attacker_shares": st.attacker_shares,
            "total_assets": st.total_assets,
            "attacker_balance": st.attacker_balance,
        }


class GuardedRedeemZero(RedeemZero):
    """Same vault, but a zero-asset redeem is refused."""

    name = "vault-redeem-zero-assets-guarded"

    def _rejects_zero(self, st: RedeemState, assets: int) -> bool:
        return assets == 0


# --------------------------------------------------------------------------- #
# 2. Lending repay zero -- a zero-amount repay clears the debt
# --------------------------------------------------------------------------- #

@dataclass
class RepayZeroState:
    attacker_debt: int = 500
    attacker_balance: int = 1000


class RepayZero(PureState, Target):
    """A lending market where a zero repay clears the debt."""

    name = "lending-repay-zero"
    ACTORS = ["attacker"]

    def reset(self) -> RepayZeroState:
        return RepayZeroState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("repay", self.ACTORS, {}, weight=5, description="repay zero"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: RepayZeroState, amount: int) -> bool:
        """Vulnerable: no zero check, so the debt is cleared for free."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-repay-clears-nothing",
                "a zero-amount repay does not reduce debt",
                lambda st: st.attacker_debt == 500,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RepayZeroState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "repay":
            return
        amount = 0
        if self._rejects_zero(st, amount):
            return
        st.attacker_debt -= 500

    def snapshot(self, st: RepayZeroState) -> dict[str, Any]:
        return {
            "attacker_debt": st.attacker_debt,
            "attacker_balance": st.attacker_balance,
        }


class GuardedRepayZero(RepayZero):
    """Same market, but a zero repay is refused."""

    name = "lending-repay-zero-guarded"

    def _rejects_zero(self, st: RepayZeroState, amount: int) -> bool:
        return amount == 0


# --------------------------------------------------------------------------- #
# 3. Oracle heartbeat zero -- a feed with no heartbeat is never stale
# --------------------------------------------------------------------------- #

@dataclass
class HeartbeatState:
    updated_at: int = 1000
    clock: int = 2000
    attacker_gain: int = 0


class HeartbeatZero(PureState, Target):
    """A lending market that prices a borrow on a feed with no heartbeat."""

    name = "oracle-heartbeat-zero"
    ACTORS = ["attacker"]

    def reset(self) -> HeartbeatState:
        return HeartbeatState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("borrow", self.ACTORS, {}, weight=5,
                   description="borrow against a feed with no heartbeat"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_stale(self, st: HeartbeatState, heartbeat: int) -> bool:
        """Vulnerable: no heartbeat check, so the dead feed is trusted."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "stale-feed-blocks-borrow",
                "a feed with no heartbeat never prices a borrow",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: HeartbeatState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "borrow":
            return
        heartbeat = 0
        if self._rejects_stale(st, heartbeat):
            return
        st.attacker_gain = 100

    def snapshot(self, st: HeartbeatState) -> dict[str, Any]:
        return {
            "updated_at": st.updated_at,
            "clock": st.clock,
            "attacker_gain": st.attacker_gain,
        }


class GuardedHeartbeatZero(HeartbeatZero):
    """Same market, but a missing or expired heartbeat refuses the borrow."""

    name = "oracle-heartbeat-zero-guarded"

    def _rejects_stale(self, st: HeartbeatState, heartbeat: int) -> bool:
        return heartbeat <= 0 or (st.clock - st.updated_at) > heartbeat
