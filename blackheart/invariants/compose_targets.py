"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``delegatecall-storage-overwrite`` -- a contract ``delegatecall``s to a
    caller-supplied target, which writes the owner slot in the contract's own
    storage and then drains it. Distinct from ``arbitrary-call`` (a ``call`` that
    moves funds) and ``proxy-unguarded-upgrade`` (the upgrade path): this is the
    *delegatecall storage context*.
  * ``oracle-zero-price`` -- a consumer accepts a zero oracle price, so a debt is
    cleared for free. Distinct from ``oracle-staleness`` (an old answer) and
    ``oracle-twap-fallback`` (a fallback feed): this is the *missing zero check*.
  * ``cross-protocol-unguarded-rate`` -- a consumer prices collateral off a second
    contract's rate that any caller can set, so the attacker inflates the rate and
    borrows against it. Distinct from ``cross-protocol-strategy`` (a self-reported
    asset balance): this is an *unauthenticated rate setter*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Delegatecall -- a caller-supplied target overwrites the owner slot
# --------------------------------------------------------------------------- #

@dataclass
class DelegateState:
    owner: str = "owner"
    vault_balance: int = 1000
    attacker_balance: int = 0


class DelegateStorageOverwrite(PureState, Target):
    """A contract that delegatecalls to any caller-supplied target."""

    name = "delegatecall-storage-overwrite"
    ACTORS = ["attacker"]

    def reset(self) -> DelegateState:
        return DelegateState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {"target": [0, 1]}, weight=5,
                   description="delegatecall to a caller-supplied target"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_delegate(self, st: DelegateState, target: int) -> bool:
        """Vulnerable: any target is accepted."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "owner-unchanged",
                "an unprivileged caller never overwrites the owner",
                lambda st: st.owner == "owner" and st.attacker_balance == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: DelegateState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute":
            return
        target = int(params["target"])
        if not self._may_delegate(st, target):
            return
        if target == 1:  # the malicious implementation writes the owner slot
            st.owner = "attacker"
            st.attacker_balance += st.vault_balance
            st.vault_balance = 0

    def snapshot(self, st: DelegateState) -> dict[str, Any]:
        return {
            "owner": st.owner,
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedDelegateStorageOverwrite(DelegateStorageOverwrite):
    """Same entry point, but only the trusted implementation is accepted."""

    name = "delegatecall-storage-overwrite-guarded"

    def _may_delegate(self, st: DelegateState, target: int) -> bool:
        return target == 0


# --------------------------------------------------------------------------- #
# 2. Oracle zero price -- a debt cleared for free
# --------------------------------------------------------------------------- #

@dataclass
class PriceState:
    debt: int = 1000
    price: int = 0
    paid: int = 0
    repaid: bool = False


class ZeroPriceRepay(PureState, Target):
    """A repay that accepts a zero oracle price."""

    name = "oracle-zero-price"
    ACTORS = ["attacker"]

    def reset(self) -> PriceState:
        return PriceState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("repay", self.ACTORS, {}, weight=5,
                   description="repay the debt at the oracle price"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _price_ok(self, st: PriceState) -> bool:
        """Vulnerable: a zero (or negative) price is accepted."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "debt-repaid-at-value",
                "the debt is only cleared by paying its value",
                lambda st: not st.repaid or st.paid >= 1000,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: PriceState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "repay" or st.repaid or not self._price_ok(st):
            return
        st.paid += st.debt * st.price // 1000
        st.debt = 0
        st.repaid = True

    def snapshot(self, st: PriceState) -> dict[str, Any]:
        return {
            "debt": st.debt,
            "price": st.price,
            "paid": st.paid,
            "repaid": st.repaid,
        }


class GuardedZeroPriceRepay(ZeroPriceRepay):
    """Same repay, but a non-positive price is refused."""

    name = "oracle-zero-price-guarded"

    def _price_ok(self, st: PriceState) -> bool:
        return st.price > 0


# --------------------------------------------------------------------------- #
# 3. Cross-protocol -- a consumer trusts an unguarded rate setter
# --------------------------------------------------------------------------- #

@dataclass
class RateState:
    rate: int = 1
    collateral: int = 1000
    borrowed: int = 0


class UnguardedRate(PureState, Target):
    """A lending market that reads a rate any caller can set."""

    name = "cross-protocol-unguarded-rate"
    ACTORS = ["attacker"]

    def reset(self) -> RateState:
        return RateState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("set_rate", self.ACTORS, {"rate": [1, 2, 5, 10]}, weight=5,
                   description="set the second contract's rate"),
            OpSpec("borrow", self.ACTORS, {}, weight=5,
                   description="borrow against collateral"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_set_rate(self, st: RateState, actor: str) -> bool:
        """Vulnerable: any caller can set the rate."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "borrow-within-collateral",
                "the borrower never borrows more than the collateral's true value",
                lambda st: st.borrowed <= 1000,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: RateState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "set_rate":
            if self._may_set_rate(st, actor):
                st.rate = int(params["rate"])
            return
        if op != "borrow":
            return
        st.borrowed = st.collateral * st.rate

    def snapshot(self, st: RateState) -> dict[str, Any]:
        return {
            "rate": st.rate,
            "collateral": st.collateral,
            "borrowed": st.borrowed,
        }


class GuardedUnguardedRate(UnguardedRate):
    """Same market, but only the owner may set the rate."""

    name = "cross-protocol-unguarded-rate-guarded"

    def _may_set_rate(self, st: RateState, actor: str) -> bool:
        return actor == "owner"
