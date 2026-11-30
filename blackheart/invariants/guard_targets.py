"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``proxy-unguarded-upgrade`` -- the proxy's upgrade entry point has no admin
    check, so an unprivileged caller points it at a malicious implementation and
    drains the vault. Distinct from ``proxy-initializer`` (a re-callable
    initializer): this is the *upgrade authorisation*.
  * ``wrapper-stale-rate`` -- a wrapper mints shares at an exchange rate cached at
    deploy, so after the underlying appreciates a depositor is over-minted and the
    vault becomes insolvent at the true rate. Distinct from ``wrapper`` (a
    wrapper-share vs rebasing-underlying divergence): this is a *stale cached
    rate*.
  * ``native-receive-reentrancy`` -- a native-ETH withdrawal sends before zeroing
    the balance, so the attacker's ``receive()`` re-enters and withdraws again.
    Distinct from ``callback-reentrancy`` (an ERC20 hook) and
    ``cross-function-reentrancy`` (a sibling function): this is the *native
    transfer* callback.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Proxy unguarded upgrade -- anyone may repoint the implementation
# --------------------------------------------------------------------------- #

@dataclass
class UpgradeState:
    implementation: str = "safe"
    caller: str = "attacker"
    vault_balance: int = 1000
    attacker_balance: int = 0


class UnguardedUpgrade(PureState, Target):
    """A proxy whose upgrade entry point has no admin check."""

    name = "proxy-unguarded-upgrade"
    ACTORS = ["attacker"]

    def reset(self) -> UpgradeState:
        return UpgradeState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("upgrade", self.ACTORS, {}, weight=5,
                   description="point the proxy at a new implementation"),
            OpSpec("drain", self.ACTORS, {}, weight=5,
                   description="run the new implementation's drain"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_upgrade(self, st: UpgradeState) -> bool:
        """Vulnerable: no admin check on the upgrade entry point."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "attacker-cannot-drain-vault",
                "an unprivileged caller never drains the vault",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: UpgradeState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "upgrade":
            if self._may_upgrade(st):
                st.implementation = "malicious"
            return
        if op != "drain" or st.implementation != "malicious":
            return
        amount = st.vault_balance
        st.vault_balance = 0
        st.attacker_balance += amount

    def snapshot(self, st: UpgradeState) -> dict[str, Any]:
        return {
            "implementation": st.implementation,
            "caller": st.caller,
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedUnguardedUpgrade(UnguardedUpgrade):
    """Same proxy, but only the admin may upgrade."""

    name = "proxy-unguarded-upgrade-guarded"

    def _may_upgrade(self, st: UpgradeState) -> bool:
        return st.caller == "owner"


# --------------------------------------------------------------------------- #
# 2. Wrapper stale rate -- shares minted at a cached exchange rate
# --------------------------------------------------------------------------- #

@dataclass
class WrapperRateState:
    underlying: int = 2000
    total_shares: int = 1000
    cached_rate: int = 1


class StaleRateWrapper(PureState, Target):
    """A wrapper that mints shares at an exchange rate cached at deploy."""

    name = "wrapper-stale-rate"
    ACTORS = ["attacker"]
    PRECISION = 1
    TRUE_RATE = 2

    def reset(self) -> WrapperRateState:
        return WrapperRateState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {"amount": [1000]}, weight=5,
                   description="deposit underlying at the wrapper's cached rate"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _shares_for(self, st: WrapperRateState, amount: int) -> int:
        """Vulnerable: mints at the stale cached rate, over-minting after appreciation."""
        return amount * st.cached_rate // self.PRECISION

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "shares-backed-at-true-rate",
                "every share is backed by underlying at the true rate",
                lambda st: st.underlying * self.PRECISION >= st.total_shares * self.TRUE_RATE,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: WrapperRateState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "deposit":
            return
        amount = int(params["amount"])
        shares = self._shares_for(st, amount)
        st.underlying += amount
        st.total_shares += shares

    def snapshot(self, st: WrapperRateState) -> dict[str, Any]:
        return {
            "underlying": st.underlying,
            "total_shares": st.total_shares,
            "cached_rate": st.cached_rate,
        }


class GuardedStaleRateWrapper(StaleRateWrapper):
    """Same wrapper, but shares are minted at the underlying's true rate."""

    name = "wrapper-stale-rate-guarded"

    def _shares_for(self, st: WrapperRateState, amount: int) -> int:
        return amount * self.PRECISION // self.TRUE_RATE


# --------------------------------------------------------------------------- #
# 3. Native receive reentrancy -- send before zeroing the balance
# --------------------------------------------------------------------------- #

@dataclass
class NativeReentryState:
    balance: int = 100
    initial_balance: int = 100
    vault_balance: int = 100
    total_sent: int = 0
    reentered: bool = False


class NativeReceiveReentrancy(PureState, Target):
    """A native-ETH withdrawal that sends before zeroing the balance."""

    name = "native-receive-reentrancy"
    ACTORS = ["attacker"]
    ZERO_BEFORE_SEND = False

    def reset(self) -> NativeReentryState:
        return NativeReentryState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="withdraw native ETH"),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "withdrawals-capped-at-balance",
                "withdrawals never exceed the deposited balance",
                lambda st: st.total_sent <= st.initial_balance,
                severity_if_broken="critical",
            ),
        ]

    def _withdraw(self, st: NativeReentryState) -> None:
        if st.balance <= 0:
            return
        amount = st.balance
        if self.ZERO_BEFORE_SEND:
            st.balance = 0
        st.total_sent += amount
        st.vault_balance -= amount
        # the native send triggers the attacker's receive(), which re-enters once
        if not st.reentered:
            st.reentered = True
            self._withdraw(st)
        if not self.ZERO_BEFORE_SEND:
            st.balance = 0

    def step(self, st: NativeReentryState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "withdraw":
            self._withdraw(st)

    def snapshot(self, st: NativeReentryState) -> dict[str, Any]:
        return {
            "balance": st.balance,
            "initial_balance": st.initial_balance,
            "vault_balance": st.vault_balance,
            "total_sent": st.total_sent,
            "reentered": st.reentered,
        }


class GuardedNativeReceiveReentrancy(NativeReceiveReentrancy):
    """Same withdrawal, but the balance is zeroed before the native send."""

    name = "native-receive-reentrancy-guarded"
    ZERO_BEFORE_SEND = True
