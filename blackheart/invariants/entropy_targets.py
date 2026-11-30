"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``weak-randomness`` -- a lottery derives its outcome from a block value the
    attacker can bias, so the attacker grinds until it wins. Distinct from
    ``timing-expiry`` (a deadline): this is the *entropy source*.
  * ``oracle-incomplete-round`` -- a consumer uses a Chainlink answer whose
    ``answeredInRound`` is behind ``roundId``, so it borrows against a price that
    has not settled for the current round. Distinct from ``oracle-staleness``
    (``updatedAt`` freshness) and ``oracle-zero-price``: this is the *round
    completeness* check.
  * ``permit-zero-deadline`` -- a permit treats ``deadline == 0`` as "never
    expires", so a signature with no real deadline authorises. Distinct from
    ``permit-deadline`` (an expired signature accepted): this is the *zero
    sentinel*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Weak randomness -- the attacker grinds a block-derived outcome
# --------------------------------------------------------------------------- #

@dataclass
class RngState:
    rng: int = 1
    wins: int = 0
    plays: int = 0
    attacker_gain: int = 0


class WeakRandomness(PureState, Target):
    """A lottery whose outcome is a block value the attacker can bias."""

    name = "weak-randomness"
    ACTORS = ["attacker"]

    def reset(self) -> RngState:
        return RngState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("grind", self.ACTORS, {"value": [2, 4, 6, 8]}, weight=5,
                   description="bias the block-derived randomness"),
            OpSpec("play", self.ACTORS, {}, weight=5,
                   description="play the lottery"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_grind(self, st: RngState) -> bool:
        """Vulnerable: the attacker controls the entropy source."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "fair-win-rate",
                "the attacker cannot win more than half the plays",
                lambda st: st.wins * 2 <= st.plays + 1,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RngState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "grind":
            if self._may_grind(st):
                st.rng = int(params["value"])
            return
        if op != "play":
            return
        st.plays += 1
        if st.rng % 2 == 0:
            st.wins += 1
            st.attacker_gain += 100

    def snapshot(self, st: RngState) -> dict[str, Any]:
        return {
            "rng": st.rng,
            "wins": st.wins,
            "plays": st.plays,
            "attacker_gain": st.attacker_gain,
        }


class GuardedWeakRandomness(WeakRandomness):
    """Same lottery, but the outcome comes from an unbiasable source."""

    name = "weak-randomness-guarded"

    def _may_grind(self, st: RngState) -> bool:
        return False


# --------------------------------------------------------------------------- #
# 2. Oracle incomplete round -- answeredInRound behind roundId
# --------------------------------------------------------------------------- #

@dataclass
class RoundState:
    round_id: int = 5
    answered_in_round: int = 4
    price: int = 100
    borrowed: int = 0


class IncompleteRound(PureState, Target):
    """A consumer that uses an answer from an incomplete round."""

    name = "oracle-incomplete-round"
    ACTORS = ["attacker"]

    def reset(self) -> RoundState:
        return RoundState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("borrow", self.ACTORS, {}, weight=5,
                   description="borrow against the oracle price"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _round_complete(self, st: RoundState) -> bool:
        """Vulnerable: an answer from an older round is accepted."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "borrow-within-true-collateral",
                "the borrower never borrows more than the settled collateral value",
                lambda st: st.borrowed <= 500,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: RoundState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "borrow" or not self._round_complete(st):
            return
        st.borrowed = st.price * 10

    def snapshot(self, st: RoundState) -> dict[str, Any]:
        return {
            "round_id": st.round_id,
            "answered_in_round": st.answered_in_round,
            "price": st.price,
            "borrowed": st.borrowed,
        }


class GuardedIncompleteRound(IncompleteRound):
    """Same consumer, but it refuses an answer from an incomplete round."""

    name = "oracle-incomplete-round-guarded"

    def _round_complete(self, st: RoundState) -> bool:
        return st.answered_in_round >= st.round_id


# --------------------------------------------------------------------------- #
# 3. Permit zero deadline -- deadline == 0 treated as "never expires"
# --------------------------------------------------------------------------- #

@dataclass
class PermitState:
    deadline: int = 0
    now: int = 100
    used: bool = False
    spent: int = 0


class ZeroDeadlinePermit(PureState, Target):
    """A permit that treats a zero deadline as no expiry."""

    name = "permit-zero-deadline"
    ACTORS = ["attacker"]

    def reset(self) -> PermitState:
        return PermitState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("spend", self.ACTORS, {}, weight=5,
                   description="spend a permit"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_spend(self, st: PermitState) -> bool:
        """Vulnerable: a zero deadline means 'never expires'."""
        return st.deadline == 0 or st.now <= st.deadline

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-permit-without-deadline",
                "a permit with no real deadline never authorises",
                lambda st: st.spent == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: PermitState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "spend" or st.used or not self._may_spend(st):
            return
        st.spent = 100
        st.used = True

    def snapshot(self, st: PermitState) -> dict[str, Any]:
        return {
            "deadline": st.deadline,
            "now": st.now,
            "used": st.used,
            "spent": st.spent,
        }


class GuardedZeroDeadlinePermit(ZeroDeadlinePermit):
    """Same permit, but a zero deadline is refused."""

    name = "permit-zero-deadline-guarded"

    def _may_spend(self, st: PermitState) -> bool:
        return st.deadline > 0 and st.now <= st.deadline
