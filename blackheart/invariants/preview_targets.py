"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``erc4626-preview-mismatch`` -- ``redeem`` pays less than ``previewRedeem``,
    so an integrator that lends against the preview is short. Distinct from the
    share-accounting and cap pairs: this is the *preview/actual* divergence.
  * ``info-getter-leak`` -- a ``view`` returns the contract's secret to any
    caller, with no owner check. Distinct from ``info-disclosure`` (a user reads
    *another user's* record): this is the *contract's own secret*.
  * ``oracle-round-zero`` -- a consumer accepts an uninitialised feed
    (``roundId == 0``). Distinct from ``oracle-staleness`` (``updatedAt``) and
    ``oracle-incomplete-round`` (``answeredInRound``): this is the *zero round*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. ERC4626 preview mismatch -- redeem pays less than previewRedeem
# --------------------------------------------------------------------------- #

@dataclass
class PreviewState:
    shares: int = 1000
    vault_assets: int = 1000
    expected: int = 0
    actual: int = 0
    redeemed_expected: int = 0
    redeemed: bool = False


class PreviewMismatch(PureState, Target):
    """A vault whose redeem pays less than its preview."""

    name = "erc4626-preview-mismatch"
    ACTORS = ["attacker"]

    def reset(self) -> PreviewState:
        return PreviewState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("preview", self.ACTORS, {}, weight=5,
                   description="read previewRedeem"),
            OpSpec("redeem", self.ACTORS, {}, weight=5,
                   description="redeem shares"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _actual_equals_preview(self, st: PreviewState) -> bool:
        """Vulnerable: redeem applies a fee the preview does not show."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "redeem-at-least-preview",
                "the actual payout is at least the preview",
                lambda st: not st.redeemed or st.actual >= st.redeemed_expected,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: PreviewState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "preview":
            st.expected = st.shares * st.vault_assets // 1000
            return
        if op != "redeem":
            return
        st.redeemed_expected = st.expected
        if self._actual_equals_preview(st):
            st.actual = st.expected
        else:
            st.actual = st.shares * st.vault_assets // 1000 * 95 // 100
        st.redeemed = True

    def snapshot(self, st: PreviewState) -> dict[str, Any]:
        return {
            "shares": st.shares,
            "vault_assets": st.vault_assets,
            "expected": st.expected,
            "actual": st.actual,
            "redeemed_expected": st.redeemed_expected,
            "redeemed": st.redeemed,
        }


class GuardedPreviewMismatch(PreviewMismatch):
    """Same vault, but the actual payout matches the preview."""

    name = "erc4626-preview-mismatch-guarded"

    def _actual_equals_preview(self, st: PreviewState) -> bool:
        return True


# --------------------------------------------------------------------------- #
# 2. Info getter leak -- the contract's secret returned to any caller
# --------------------------------------------------------------------------- #

@dataclass
class SecretState:
    secret: int = 42
    leaked: bool = False


class GetterLeak(PureState, Target):
    """A view that returns the contract's secret with no access check."""

    name = "info-getter-leak"
    ACTORS = ["attacker"]

    def reset(self) -> SecretState:
        return SecretState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("read_secret", self.ACTORS, {}, weight=5,
                   description="read the contract secret"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_read(self, st: SecretState, actor: str) -> bool:
        """Vulnerable: any caller may read the secret."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "secret-not-leaked",
                "the secret is never returned to an unprivileged caller",
                lambda st: not st.leaked,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SecretState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "read_secret" or not self._may_read(st, actor):
            return
        st.leaked = True

    def snapshot(self, st: SecretState) -> dict[str, Any]:
        return {"secret": st.secret, "leaked": st.leaked}


class GuardedGetterLeak(GetterLeak):
    """Same getter, but only the owner may read."""

    name = "info-getter-leak-guarded"

    def _may_read(self, st: SecretState, actor: str) -> bool:
        return actor == "owner"


# --------------------------------------------------------------------------- #
# 3. Oracle round zero -- an uninitialised feed is accepted
# --------------------------------------------------------------------------- #

@dataclass
class RoundZeroState:
    round_id: int = 0
    price: int = 100
    borrowed: int = 0


class RoundZero(PureState, Target):
    """A consumer that accepts an uninitialised feed (roundId == 0)."""

    name = "oracle-round-zero"
    ACTORS = ["attacker"]

    def reset(self) -> RoundZeroState:
        return RoundZeroState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("borrow", self.ACTORS, {}, weight=5,
                   description="borrow against an uninitialised feed"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _round_valid(self, st: RoundZeroState) -> bool:
        """Vulnerable: round 0 is accepted."""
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

    def step(self, st: RoundZeroState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "borrow" or not self._round_valid(st):
            return
        st.borrowed = st.price * 10

    def snapshot(self, st: RoundZeroState) -> dict[str, Any]:
        return {
            "round_id": st.round_id,
            "price": st.price,
            "borrowed": st.borrowed,
        }


class GuardedRoundZero(RoundZero):
    """Same consumer, but a zero round is refused."""

    name = "oracle-round-zero-guarded"

    def _round_valid(self, st: RoundZeroState) -> bool:
        return st.round_id > 0
