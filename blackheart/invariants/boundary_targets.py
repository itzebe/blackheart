"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``oracle-twap-fallback`` -- a consumer prices with a TWAP but silently falls
    back to the *spot* price when the TWAP is unavailable, so an attacker who
    makes the TWAP unavailable and moves spot borrows against a manipulated
    price. Distinct from ``oracle-staleness`` (a stale feed with no freshness
    check) and ``oracle`` (reading spot directly): this is the *fallback* path.
  * ``signature-domain-collision`` -- a signature is deduplicated *per function*
    because the domain separator omits the function selector, so one signature is
    replayed on a second function. Distinct from ``cross-chain-signature-replay``
    (no chainId), ``signature-malleability`` (encoding) and
    ``permit-deadline-bypass`` (expiry): this is the *selector*.
  * ``reporter-spoof`` -- a consumer trusts a price report from whoever
    registered as the reporter, and registration is unguarded, so an attacker
    becomes the reporter and reports an arbitrary price. Distinct from
    ``cross-contract`` (a strategy's self-reported holdings): this is *reporter
    identity*.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Oracle TWAP fallback -- an unavailable TWAP falls back to spot
# --------------------------------------------------------------------------- #

@dataclass
class TwapFallbackState:
    twap: int = 1
    spot: int = 1
    twap_ready: bool = True
    collateral: int = 1000
    debt: int = 0
    cash: int = 10**6


class OracleTwapFallback(PureState, Target):
    """A lending market that falls back to spot when the TWAP is unavailable."""

    name = "oracle-twap-fallback"
    ACTORS = ["attacker"]
    LTV_BPS = 10_000
    BPS_DENOM = 10_000
    TRUE_PRICE = 1

    def reset(self) -> TwapFallbackState:
        return TwapFallbackState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("disturb", self.ACTORS, {}, weight=5,
                   description="make the TWAP unavailable and push spot"),
            OpSpec("borrow", self.ACTORS, {"amount": [500, 5000]}, weight=5,
                   description="borrow against the reported price"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _price(self, st: TwapFallbackState) -> int:
        """Vulnerable: silently falls back to spot when the TWAP is unavailable."""
        return st.twap if st.twap_ready else st.spot

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-overborrow",
                "debt never exceeds the collateral at the true price",
                lambda st: st.debt <= st.collateral * self.TRUE_PRICE,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: TwapFallbackState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "disturb":
            st.twap_ready = False
            st.spot = 10000
            return
        if op != "borrow":
            return
        price = self._price(st)
        if price <= 0:
            return
        headroom = st.collateral * price * self.LTV_BPS // self.BPS_DENOM - st.debt
        borrowed = min(int(params["amount"]), max(0, headroom), st.cash)
        if borrowed <= 0:
            return
        st.debt += borrowed
        st.cash -= borrowed

    def snapshot(self, st: TwapFallbackState) -> dict[str, Any]:
        return {
            "twap": st.twap,
            "spot": st.spot,
            "twap_ready": st.twap_ready,
            "collateral": st.collateral,
            "debt": st.debt,
            "cash": st.cash,
        }


class GuardedOracleTwapFallback(OracleTwapFallback):
    """Same market, but it refuses to price when the TWAP is unavailable."""

    name = "oracle-twap-fallback-guarded"

    def _price(self, st: TwapFallbackState) -> int:
        return st.twap if st.twap_ready else 0


# --------------------------------------------------------------------------- #
# 2. Signature domain collision -- the selector is not bound
# --------------------------------------------------------------------------- #

@dataclass
class DomainState:
    allowance: int = 100
    owner_balance: int = 1000
    actions: int = 0
    nonce_used: bool = False
    used: dict[int, bool] = field(default_factory=dict)


class SignatureDomainCollision(PureState, Target):
    """A signature deduplicated per function, so it is replayable on another function."""

    name = "signature-domain-collision"
    ACTORS = ["attacker"]

    def reset(self) -> DomainState:
        st = DomainState()
        st.used = {0: False, 1: False}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("submit", self.ACTORS, {"fn": [0, 1]}, weight=5,
                   description="submit a signature to one of two functions"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _already_used(self, st: DomainState, fn: int) -> bool:
        """Vulnerable: deduplicated per function, so the same signature works twice."""
        return st.used.get(fn, False)

    def _mark_used(self, st: DomainState, fn: int) -> None:
        st.used[fn] = True
        st.nonce_used = True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "signature-used-once",
                "a signature authorises exactly one action",
                lambda st: st.actions <= 1,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: DomainState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "submit":
            return
        fn = int(params["fn"])
        if self._already_used(st, fn):
            return
        self._mark_used(st, fn)
        amount = min(st.allowance, st.owner_balance)
        if amount <= 0:
            return
        st.owner_balance -= amount
        st.actions += 1

    def snapshot(self, st: DomainState) -> dict[str, Any]:
        return {
            "allowance": st.allowance,
            "owner_balance": st.owner_balance,
            "actions": st.actions,
            "nonce_used": st.nonce_used,
            "used": dict(st.used),
        }


class GuardedSignatureDomainCollision(SignatureDomainCollision):
    """Same permit, but the domain binds the selector through a single nonce."""

    name = "signature-domain-collision-guarded"

    def _already_used(self, st: DomainState, fn: int) -> bool:
        return st.nonce_used


# --------------------------------------------------------------------------- #
# 3. Reporter spoof -- the consumer trusts an unauthenticated reporter
# --------------------------------------------------------------------------- #

@dataclass
class ReporterState:
    reporter: str = "trusted"
    reported_value: int = 1
    collateral: int = 1000
    debt: int = 0
    cash: int = 10**6


class CrossContractReporterSpoof(PureState, Target):
    """A consumer that trusts a price report from whoever registered as the reporter."""

    name = "reporter-spoof"
    ACTORS = ["attacker"]
    LTV_BPS = 10_000
    BPS_DENOM = 10_000
    TRUE_PRICE = 1

    def reset(self) -> ReporterState:
        return ReporterState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("register", self.ACTORS, {}, weight=5,
                   description="register as the price reporter"),
            OpSpec("report", self.ACTORS, {"value": [1, 100]}, weight=5,
                   description="the registered reporter reports a price"),
            OpSpec("borrow", self.ACTORS, {"amount": [500, 5000]}, weight=5,
                   description="borrow against the reported price"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_register(self, st: ReporterState) -> bool:
        """Vulnerable: anyone may register as the reporter."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-overborrow",
                "debt never exceeds the collateral at the true price",
                lambda st: st.debt <= st.collateral * self.TRUE_PRICE,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ReporterState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "register":
            if self._may_register(st):
                st.reporter = "attacker"
            return
        if op == "report":
            if st.reporter != "attacker":
                return
            st.reported_value = int(params["value"])
            return
        if op != "borrow":
            return
        headroom = st.collateral * st.reported_value * self.LTV_BPS // self.BPS_DENOM - st.debt
        borrowed = min(int(params["amount"]), max(0, headroom), st.cash)
        if borrowed <= 0:
            return
        st.debt += borrowed
        st.cash -= borrowed

    def snapshot(self, st: ReporterState) -> dict[str, Any]:
        return {
            "reporter": st.reporter,
            "reported_value": st.reported_value,
            "collateral": st.collateral,
            "debt": st.debt,
            "cash": st.cash,
        }


class GuardedCrossContractReporterSpoof(CrossContractReporterSpoof):
    """Same consumer, but only the trusted reporter may register."""

    name = "reporter-spoof-guarded"

    def _may_register(self, st: ReporterState) -> bool:
        return False
