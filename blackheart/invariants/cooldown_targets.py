"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``lending-withdraw-zero`` -- a withdraw of ``amount == 0`` closes the
    position. Distinct from the vault zero-share withdrawal: the *position* is
    released with no amount moved.
  * ``staking-stake-zero-cooldown`` -- a zero-amount stake starts the cooldown.
    Distinct from the zero-stake-rewards pair: the *cooldown* is the effect.
  * ``oracle-future-timestamp`` -- an answer with a future ``updatedAt``.
    Distinct from the stale-round / negative-answer pairs: the *timestamp*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Lending withdraw zero -- the position closes for nothing
# --------------------------------------------------------------------------- #

@dataclass
class ZeroWithdrawState:
    attacker_collateral: int = 1000
    attacker_debt: int = 1000
    closed: bool = False


class WithdrawZeroPosition(PureState, Target):
    """A lending market that closes a position on a zero-amount withdraw."""

    name = "lending-withdraw-zero"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroWithdrawState:
        return ZeroWithdrawState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="withdraw zero and close the position"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_amount(self, st: ZeroWithdrawState, amount: int) -> bool:
        """Vulnerable: no zero check, so the position closes."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-close-without-withdraw",
                "a zero-amount withdraw never closes the position",
                lambda st: not st.closed,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ZeroWithdrawState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "withdraw" or st.closed:
            return
        amount = 0
        if self._rejects_zero_amount(st, amount):
            return
        st.attacker_collateral -= amount
        st.closed = True

    def snapshot(self, st: ZeroWithdrawState) -> dict[str, Any]:
        return {
            "attacker_collateral": st.attacker_collateral,
            "attacker_debt": st.attacker_debt,
            "closed": st.closed,
        }


class GuardedWithdrawZeroPosition(WithdrawZeroPosition):
    """Same market, but a zero-amount withdraw is refused."""

    name = "lending-withdraw-zero-guarded"

    def _rejects_zero_amount(self, st: ZeroWithdrawState, amount: int) -> bool:
        return amount == 0


# --------------------------------------------------------------------------- #
# 2. Staking stake zero -- the cooldown starts for nothing
# --------------------------------------------------------------------------- #

@dataclass
class ZeroCooldownState:
    attacker_staked: int = 0
    cooldown_started: bool = False


class StakeZeroCooldown(PureState, Target):
    """A staking pool that starts a cooldown on a zero-amount stake."""

    name = "staking-stake-zero-cooldown"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroCooldownState:
        return ZeroCooldownState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("stake", self.ACTORS, {}, weight=5,
                   description="stake zero and start the cooldown"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: ZeroCooldownState, amount: int) -> bool:
        """Vulnerable: no zero check, so the cooldown starts."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-cooldown-without-stake",
                "a zero-amount stake starts no cooldown",
                lambda st: not st.cooldown_started,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: ZeroCooldownState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "stake" or st.cooldown_started:
            return
        amount = 0
        if self._rejects_zero(st, amount):
            return
        st.cooldown_started = True

    def snapshot(self, st: ZeroCooldownState) -> dict[str, Any]:
        return {
            "attacker_staked": st.attacker_staked,
            "cooldown_started": st.cooldown_started,
        }


class GuardedStakeZeroCooldown(StakeZeroCooldown):
    """Same pool, but a zero-amount stake is refused."""

    name = "staking-stake-zero-cooldown-guarded"

    def _rejects_zero(self, st: ZeroCooldownState, amount: int) -> bool:
        return amount == 0


# --------------------------------------------------------------------------- #
# 3. Oracle future timestamp -- an answer dated in the future
# --------------------------------------------------------------------------- #

@dataclass
class FutureTimestampState:
    now: int = 1000
    updated_at: int = 1000
    accepted: bool = False


class OracleFutureTimestamp(PureState, Target):
    """An oracle that accepts an answer with a future timestamp."""

    name = "oracle-future-timestamp"
    ACTORS = ["attacker"]

    def reset(self) -> FutureTimestampState:
        return FutureTimestampState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("submit", self.ACTORS, {}, weight=5,
                   description="submit an answer dated in the future"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_future(self, st: FutureTimestampState, updated_at: int) -> bool:
        """Vulnerable: no timestamp check, so the future answer is stored."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "timestamp-not-future",
                "an answer is never dated in the future",
                lambda st: st.updated_at <= st.now,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: FutureTimestampState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "submit" or st.accepted:
            return
        updated_at = st.now + 1000
        if self._rejects_future(st, updated_at):
            return
        st.updated_at = updated_at
        st.accepted = True

    def snapshot(self, st: FutureTimestampState) -> dict[str, Any]:
        return {
            "now": st.now,
            "updated_at": st.updated_at,
            "accepted": st.accepted,
        }


class GuardedOracleFutureTimestamp(OracleFutureTimestamp):
    """Same oracle, but a future timestamp is refused."""

    name = "oracle-future-timestamp-guarded"

    def _rejects_future(self, st: FutureTimestampState, updated_at: int) -> bool:
        return updated_at > st.now
