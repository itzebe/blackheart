"""Executable target for the fee-on-transfer accounting class.

A vault credits a depositor with the **requested** amount, but the underlying is a
fee-on-transfer token, so the vault receives ``amount - fee``. The ledger then
promises more than the vault holds: the last withdrawer cannot be paid, and every
depositor's credited balance is overstated. This is distinct from
``silent-transfer`` (a transfer that moves *nothing* and returns false) -- here the
transfer succeeds and moves *less*.

The vulnerable and guarded variants differ in exactly one method,
:meth:`FeeOnTransferVault._credit_for`: the vulnerable one credits the nominal
amount, the guarded one credits what actually arrived. Two invariants make the
defect explicit and persistent:

  * ``ledger-never-exceeds-holdings`` -- ``sum(credit) <= pool``;
  * ``cumulative-credit-backed``    -- ``credited_total <= received_total``.

Both break the moment a fee-bearing deposit is credited nominally and stay broken
(the over-credit is never recovered), so the fuzzer sees a persistent violation;
the guarded twin keeps both. This is an engine fixture -- no I/O, no network, no
real funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


@dataclass
class FeeTokenState:
    pool: int = 0                                      # tokens the vault holds
    credit: dict[str, int] = field(default_factory=dict)   # internal ledger
    wallet: dict[str, int] = field(default_factory=dict)   # external balance
    initial: dict[str, int] = field(default_factory=dict)
    received_total: int = 0                            # cumulative tokens received
    credited_total: int = 0                            # cumulative credit issued

    def claims(self) -> int:
        return sum(self.credit.values())


class FeeOnTransferVault(PureState, Target):
    """A vault that credits the requested deposit, ignoring the transfer fee."""

    name = "fee-on-transfer"
    ACTORS = ["attacker", "victim"]
    FEE_BPS = 100          # the token burns 1% of every transfer
    BPS_DENOM = 10_000

    def reset(self) -> FeeTokenState:
        st = FeeTokenState()
        # The vault already holds the victim's funds and owes them 10000; the
        # attacker is the only actor who moves funds, so any violation is
        # attacker-reachable (mirrors the silent-transfer fixture).
        st.pool = 10000
        st.credit = {"attacker": 0, "victim": 10000}
        st.wallet = {"attacker": 1000, "victim": 0}
        st.initial = {"attacker": 1000, "victim": 10000}
        st.received_total = 10000
        st.credited_total = 10000
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", ["attacker"], {"amount": [100, 500, 1000]},
                   weight=5, description="deposit a fee-on-transfer token, receive credit"),
            OpSpec("withdraw", ["attacker"], {"amount": [100, 500, 1000]},
                   weight=4, description="withdraw credited balance from the pool"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _credit_for(self, amount: int, received: int) -> int:
        """Vulnerable: credit the requested amount, ignoring the fee taken in transit."""
        return amount

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "ledger-never-exceeds-holdings",
                "the sum of credited balances never exceeds the tokens the vault holds",
                lambda st: st.claims() <= st.pool,
                severity_if_broken="high",
            ),
            InvariantSpec(
                "cumulative-credit-backed",
                "cumulative credit issued never exceeds cumulative tokens received",
                lambda st: st.credited_total <= st.received_total,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: FeeTokenState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "deposit":
            amount = min(int(params["amount"]), st.wallet.get(actor, 0))
            if amount <= 0:
                return
            fee = (amount * self.FEE_BPS) // self.BPS_DENOM
            received = amount - fee
            if received <= 0:
                return
            st.wallet[actor] -= amount
            st.pool += received
            st.received_total += received
            credit = self._credit_for(amount, received)
            st.credit[actor] = st.credit.get(actor, 0) + credit
            st.credited_total += credit
        elif op == "withdraw":
            amount = min(int(params["amount"]), st.credit.get(actor, 0), st.pool)
            if amount <= 0:
                return
            st.credit[actor] -= amount
            st.pool -= amount
            st.wallet[actor] = st.wallet.get(actor, 0) + amount

    def snapshot(self, st: FeeTokenState) -> dict[str, Any]:
        return {
            "pool": st.pool,
            "credit": dict(st.credit),
            "wallet": dict(st.wallet),
            "claims": st.claims(),
            "received_total": st.received_total,
            "credited_total": st.credited_total,
        }


class GuardedFeeOnTransferVault(FeeOnTransferVault):
    """Same vault, but a deposit is credited with the amount that actually arrived."""

    name = "fee-on-transfer-guarded"

    def _credit_for(self, amount: int, received: int) -> int:
        return received
