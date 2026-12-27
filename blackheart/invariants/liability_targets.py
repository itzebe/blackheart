"""Executable target for the balance-vs-liability drain class.

A contract accrues fees it owes to a **distinct party** (a treasury) in a counter
(``owed``) while the native it holds (``balance``) backs that counter. A
``withdraw``/``sweep`` entry point that pays out the **whole** ``balance`` -- rather
than only the excess over the liability -- moves funds owed to the treasury to
whoever calls it and leaves the treasury's own sweep unable to pay. The
**unprivileged** case is the one modelled here: the entry point is reachable by
any caller, so the drain is an ordinary attacker's gain, not a trusted-role
action.

The vulnerable and guarded variants differ in exactly one method,
:meth:`TreasuryVault._withdraw_amount`: the vulnerable one returns the whole
balance, the guarded one returns only ``balance - owed`` (the excess). One
invariant makes the defect explicit and persistent:

  * ``balance-covers-liability`` -- ``balance >= owed`` at all times, so the
    treasury's accrued fees can always be swept.

It breaks the moment a ``withdraw`` pays out the liability, and stays broken (the
shortfall is never recovered), so the fuzzer sees a persistent violation; the
guarded twin keeps it. This is an engine fixture -- no I/O, no network, no real
funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


@dataclass
class TreasuryState:
    balance: int = 0                                    # native the contract holds
    owed: int = 0                                       # fees accrued to the treasury (a distinct party)
    wallet: dict[str, int] = field(default_factory=dict)   # external balances
    treasury: int = 0                                   # paid out to the treasury
    drained_total: int = 0                              # paid out via withdraw()

    def can_sweep(self) -> bool:
        return self.balance >= self.owed


class TreasuryVault(PureState, Target):
    """A contract whose ``withdraw()`` pays out the whole balance, ignoring the liability."""

    name = "liability-drain"
    ACTORS = ["attacker", "user", "treasury"]

    def reset(self) -> TreasuryState:
        st = TreasuryState()
        # Prior mints accrued 10000 of fees owed to the treasury; the balance backs it.
        st.balance = 10_000
        st.owed = 10_000
        st.wallet = {"attacker": 0, "user": 1_000, "treasury": 0}
        st.treasury = 0
        st.drained_total = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("accrue", ["user"], {"fee": [100, 500, 1000]}, weight=2,
                   description="a user mints and pays a fee that accrues to the treasury"),
            OpSpec("withdraw", ["attacker"], {}, weight=6,
                   description="call the withdraw() entry point (reachable by anyone)"),
            OpSpec("sweep", ["treasury"], {}, weight=1,
                   description="the treasury sweeps its accrued fees"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _withdraw_amount(self, balance: int, owed: int) -> int:
        """Vulnerable: pay out the whole balance, including the treasury's fees."""
        return balance

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "balance-covers-liability",
                "the contract always holds at least the fees it owes the treasury, "
                "so the treasury's sweep can pay",
                lambda st: st.balance >= st.owed,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: TreasuryState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "accrue":
            fee = min(int(params["fee"]), st.wallet.get(actor, 0))
            if fee <= 0:
                return
            st.wallet[actor] -= fee
            st.balance += fee
            st.owed += fee
        elif op == "withdraw":
            amount = self._withdraw_amount(st.balance, st.owed)
            if amount <= 0:
                return
            st.balance -= amount
            st.wallet[actor] = st.wallet.get(actor, 0) + amount
            st.drained_total += amount
        elif op == "sweep":
            amount = min(st.owed, st.balance)
            if amount <= 0:
                return
            st.balance -= amount
            st.owed -= amount
            st.treasury += amount

    def snapshot(self, st: TreasuryState) -> dict[str, Any]:
        return {
            "balance": st.balance,
            "owed": st.owed,
            "treasury": st.treasury,
            "wallet": dict(st.wallet),
        }


class GuardedTreasuryVault(TreasuryVault):
    """The control: ``withdraw()`` pays out only the excess over the liability."""

    name = "liability-drain-guarded"

    def _withdraw_amount(self, balance: int, owed: int) -> int:
        """Guarded: pay out only what is not owed to the treasury."""
        return balance - owed if balance > owed else 0
