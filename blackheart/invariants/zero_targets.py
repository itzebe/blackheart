"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``vault-zero-deposit`` -- a deposit of ``assets == 0`` mints a share. Distinct
    from the share-accounting / donation pairs: this is the *zero amount*.
  * ``auction-zero-bid`` -- a zero bid wins the auction. Distinct from the
    settlement pairs: this is the *zero bid*.
  * ``oracle-derived-decimals`` -- a derived price divides two feeds of different
    decimals without normalising, so the price is off by a power of ten. Distinct
    from ``oracle-decimals-mismatch`` (a raw feed's exponent): this is the
    *derived* price.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Vault zero deposit -- a zero-asset deposit mints a share
# --------------------------------------------------------------------------- #

@dataclass
class ZeroDepositState:
    total_shares: int = 1000
    total_assets: int = 1000
    attacker_shares: int = 0


class ZeroDeposit(PureState, Target):
    """A vault that mints a share for a zero-asset deposit."""

    name = "vault-zero-deposit"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroDepositState:
        return ZeroDepositState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {}, weight=5,
                   description="deposit zero assets"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: ZeroDepositState, assets: int) -> bool:
        """Vulnerable: no zero check, so the deposit mints a share."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-deposit-mints-nothing",
                "a zero-asset deposit mints no shares",
                lambda st: st.attacker_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ZeroDepositState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "deposit":
            return
        assets = 0
        if self._rejects_zero(st, assets):
            return
        st.attacker_shares += 1
        st.total_shares += 1

    def snapshot(self, st: ZeroDepositState) -> dict[str, Any]:
        return {
            "total_shares": st.total_shares,
            "total_assets": st.total_assets,
            "attacker_shares": st.attacker_shares,
        }


class GuardedZeroDeposit(ZeroDeposit):
    """Same vault, but a zero-asset deposit is refused."""

    name = "vault-zero-deposit-guarded"

    def _rejects_zero(self, st: ZeroDepositState, assets: int) -> bool:
        return assets == 0


# --------------------------------------------------------------------------- #
# 2. Auction zero bid -- a zero bid wins
# --------------------------------------------------------------------------- #

@dataclass
class ZeroBidState:
    highest_bid: int = 0
    attacker_owns: bool = False


class ZeroBid(PureState, Target):
    """An auction that accepts a zero bid."""

    name = "auction-zero-bid"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroBidState:
        return ZeroBidState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("bid", self.ACTORS, {}, weight=5, description="bid zero"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _refuses_bid(self, st: ZeroBidState, amount: int) -> bool:
        """Vulnerable: a zero bid is accepted (not refused)."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-bid-never-wins",
                "a zero bid never wins the auction",
                lambda st: not st.attacker_owns,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ZeroBidState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "bid":
            return
        amount = 0
        if self._refuses_bid(st, amount):
            return
        st.highest_bid = amount
        st.attacker_owns = True

    def snapshot(self, st: ZeroBidState) -> dict[str, Any]:
        return {"highest_bid": st.highest_bid, "attacker_owns": st.attacker_owns}


class GuardedZeroBid(ZeroBid):
    """Same auction, but a bid must be greater than zero."""

    name = "auction-zero-bid-guarded"

    def _refuses_bid(self, st: ZeroBidState, amount: int) -> bool:
        return amount == 0


# --------------------------------------------------------------------------- #
# 3. Oracle derived decimals -- a derived price with mismatched decimals
# --------------------------------------------------------------------------- #

@dataclass
class DerivedState:
    price: int = 0
    attacker_gain: int = 0


class DerivedPriceDecimals(PureState, Target):
    """A derived price that divides two feeds without normalising decimals."""

    name = "oracle-derived-decimals"
    ACTORS = ["attacker"]

    def reset(self) -> DerivedState:
        return DerivedState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("trade", self.ACTORS, {}, weight=5,
                   description="trade against a derived price"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _normalizes_decimals(self, st: DerivedState, dec_a: int, dec_b: int) -> bool:
        """Vulnerable: no normalisation, so the price is off by 10**(dec_a-dec_b)."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-gain-on-derived-price",
                "the attacker never profits from a decimals-mismatched derived price",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: DerivedState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "trade":
            return
        dec_a, dec_b = 8, 6
        if self._normalizes_decimals(st, dec_a, dec_b):
            st.price = 2000
            return
        st.price = 2000 * 10 ** (dec_a - dec_b)
        st.attacker_gain = 1000

    def snapshot(self, st: DerivedState) -> dict[str, Any]:
        return {"price": st.price, "attacker_gain": st.attacker_gain}


class GuardedDerivedPriceDecimals(DerivedPriceDecimals):
    """Same derived price, but the decimals are normalised."""

    name = "oracle-derived-decimals-guarded"

    def _normalizes_decimals(self, st: DerivedState, dec_a: int, dec_b: int) -> bool:
        return True
