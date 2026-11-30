"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``proxy-selfdestruct`` -- a proxy delegatecalls to an implementation that can
    ``selfdestruct``, which destroys the proxy's code and strands its balance.
    Distinct from ``delegatecall-storage-overwrite`` (a storage write) and
    ``proxy-unguarded-upgrade`` (the upgrade path): this is *code destruction*.
  * ``erc4626-max-deposit-bypass`` -- a vault's ``deposit`` never checks
    ``maxDeposit``, so the vault exceeds its own cap. Distinct from the share
    accounting and first-depositor pairs: this is the *cap*.
  * ``timing-tolerance`` -- an entry window accepts a 15-second tolerance, so a
    miner shifts the block timestamp and enters after the close. Distinct from
    ``timing-expiry`` (an expired signature) and ``timing-cliff``: this is the
    *tolerance* around a deadline.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Proxy selfdestruct -- the implementation destroys the proxy
# --------------------------------------------------------------------------- #

@dataclass
class ProxyState:
    proxy_code: int = 1
    vault_balance: int = 1000
    attacker_balance: int = 0


class ProxySelfdestruct(PureState, Target):
    """A proxy whose implementation can selfdestruct."""

    name = "proxy-selfdestruct"
    ACTORS = ["attacker"]

    def reset(self) -> ProxyState:
        return ProxyState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="delegatecall to the implementation"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _impl_may_selfdestruct(self, st: ProxyState) -> bool:
        """Vulnerable: the implementation may selfdestruct."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "proxy-code-intact",
                "the proxy's code is never destroyed",
                lambda st: st.proxy_code == 1,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: ProxyState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or not self._impl_may_selfdestruct(st):
            return
        st.proxy_code = 0
        st.attacker_balance += st.vault_balance
        st.vault_balance = 0

    def snapshot(self, st: ProxyState) -> dict[str, Any]:
        return {
            "proxy_code": st.proxy_code,
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedProxySelfdestruct(ProxySelfdestruct):
    """Same proxy, but its implementation cannot selfdestruct."""

    name = "proxy-selfdestruct-guarded"

    def _impl_may_selfdestruct(self, st: ProxyState) -> bool:
        return False


# --------------------------------------------------------------------------- #
# 2. ERC4626 max-deposit bypass -- the cap is never enforced
# --------------------------------------------------------------------------- #

@dataclass
class CapState:
    vault_balance: int = 1000
    cap: int = 1000
    attacker_shares: int = 0


class MaxDepositBypass(PureState, Target):
    """A vault whose deposit ignores its own cap."""

    name = "erc4626-max-deposit-bypass"
    ACTORS = ["attacker"]

    def reset(self) -> CapState:
        return CapState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {"amount": [1000, 2000, 5000]}, weight=5,
                   description="deposit assets"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _within_cap(self, st: CapState, amount: int) -> bool:
        """Vulnerable: the deposit cap is never checked."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "deposit-within-cap",
                "the vault never exceeds its deposit cap",
                lambda st: st.vault_balance <= st.cap,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: CapState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "deposit":
            return
        amount = int(params["amount"])
        if not self._within_cap(st, amount):
            return
        st.vault_balance += amount
        st.attacker_shares += amount

    def snapshot(self, st: CapState) -> dict[str, Any]:
        return {
            "vault_balance": st.vault_balance,
            "cap": st.cap,
            "attacker_shares": st.attacker_shares,
        }


class GuardedMaxDepositBypass(MaxDepositBypass):
    """Same vault, but the deposit is refused above the cap."""

    name = "erc4626-max-deposit-bypass-guarded"

    def _within_cap(self, st: CapState, amount: int) -> bool:
        return st.vault_balance + amount <= st.cap


# --------------------------------------------------------------------------- #
# 3. Timing tolerance -- a miner enters after the close
# --------------------------------------------------------------------------- #

@dataclass
class ToleranceState:
    close: int = 100
    now: int = 101
    entered: bool = False
    attacker_gain: int = 0


class TimestampTolerance(PureState, Target):
    """An entry window with a 15-second tolerance."""

    name = "timing-tolerance"
    ACTORS = ["attacker"]

    def reset(self) -> ToleranceState:
        return ToleranceState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("enter", self.ACTORS, {}, weight=5,
                   description="enter after the close"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_enter(self, st: ToleranceState) -> bool:
        """Vulnerable: a 15-second tolerance is accepted."""
        return st.now <= st.close + 15

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-entry-after-close",
                "no entry is accepted after the close",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ToleranceState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "enter" or st.entered or not self._may_enter(st):
            return
        st.entered = True
        st.attacker_gain += 100

    def snapshot(self, st: ToleranceState) -> dict[str, Any]:
        return {
            "close": st.close,
            "now": st.now,
            "entered": st.entered,
            "attacker_gain": st.attacker_gain,
        }


class GuardedTimestampTolerance(TimestampTolerance):
    """Same window, but the close is strict."""

    name = "timing-tolerance-guarded"

    def _may_enter(self, st: ToleranceState) -> bool:
        return st.now <= st.close
