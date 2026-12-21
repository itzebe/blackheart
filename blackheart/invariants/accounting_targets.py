"""The aggregate-ledger divergence class, executable.

EVAA's Main Pool (December 2026) is the reference incident, and it is a *class*,
not a one-off. A protocol keeps the same quantity twice -- once as an aggregate
(``totalDebt``, ``totalDeposits``, ``poolBalance``, a module total) and once as
per-account state (``debt[user]``, ``deposit[user]``, ``balanceOf``) -- and one
code path updates one of them without the other, **without reverting**. The two
ledgers disagree; every function that divides by, multiplies by, or prices
against the aggregate inherits the false value, and the attacker borrows against
it.

The incident's five steps, each a defect the model carries:

1. a failed deposit is rolled back on the sub-account but not on the pool, so the
   sub-account holds a claim the pool never recorded (``failed_deposit``);
2. a repayment drives the aggregate below its true value, the update is rejected,
   and the rejection is *swallowed* -- the sub-account is never told
   (``repay``);
3. a withdrawal removes deposits the pool never recorded, collapsing the
   aggregate to zero while the tokens never left (``withdraw``);
4. the interest rate divides by the now-zero aggregate and explodes with no
   utilisation cap (``_rate``);
5. the inflated claim is accepted as collateral and the pool is drained
   (``borrow``).

The guarded twin restores the two controls the incident lacked: an aggregate
update that cannot be applied **reverts the whole operation** instead of being
clamped or skipped, and a rate derived from the aggregate is **capped**. Either
control alone breaks the chain; together they are the fix.

This is the engine's model of the class, so every search strategy -- random,
adaptive, coverage-guided and the bounded-exhaustive certifier -- can *break* it.
It is deterministic, has no I/O, no network and no real funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


@dataclass
class LedgerState:
    #: The pool's own aggregate of recorded deposits and debt.
    deposits: int = 0
    debt: int = 0
    #: The per-account ledger the pool keeps beside the aggregate.
    user_deposit: dict[str, int] = field(default_factory=dict)
    user_debt: dict[str, int] = field(default_factory=dict)
    #: Assets actually lent out.
    borrowed: int = 0
    #: How many aggregate updates were rejected and swallowed -- the defect's
    #: fingerprint, and what an operator watches for in a real trace.
    silent_rejections: int = 0
    last_effect: str = ""


class LedgerDesync(PureState, Target):
    """A pool whose aggregate and per-account ledger can disagree.

    The aggregate is what the pool believes it holds and owes; the per-account
    ledger is what each sub-account believes. A lending pool reads the aggregate
    for its utilisation and its rate, and the per-account ledger for collateral,
    so a divergence between them is directly monetisable.
    """

    name = "ledger-desync"
    ACTORS = ["attacker"]

    #: The rate is derived from utilisation, which is what makes a collapsed
    #: aggregate explode. ``RATE_BASE`` is the pool's rate at full utilisation.
    RATE_BASE = 1_000
    #: The ceiling a correct pool puts on that rate.
    RATE_CAP = 1_000

    def reset(self) -> LedgerState:
        return LedgerState(user_deposit={"attacker": 0}, user_debt={"attacker": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {"amount": [100]}, weight=5,
                   description="deposit collateral, recorded on both ledgers"),
            OpSpec("failed_deposit", self.ACTORS, {"amount": [100]}, weight=5,
                   description="a deposit that fails after the sub-account was credited"),
            OpSpec("repay", self.ACTORS, {"amount": [100]}, weight=4,
                   description="repay a debt the pool may not have recorded"),
            OpSpec("withdraw", self.ACTORS, {"amount": [100]}, weight=5,
                   description="withdraw collateral the pool may not have recorded"),
            OpSpec("borrow", self.ACTORS, {"amount": [10, 1_000_000]}, weight=6,
                   description="borrow against the pool's collateral valuation"),
        ]

    # -- the controls the guarded twin restores ----------------------------- #
    def _failed_deposit(self, st: LedgerState, actor: str, amount: int) -> None:
        """Vulnerable: the sub-account keeps the credit; the pool never records it.

        This is the asymmetric rollback. The operation returns success, so the
        caller has no reason to retry, and the two ledgers now disagree.
        """
        st.user_deposit[actor] += amount
        st.silent_rejections += 1
        st.last_effect = "unrecorded-deposit"

    def _repay(self, st: LedgerState, actor: str, amount: int) -> None:
        """Vulnerable: an aggregate that cannot cover the repayment is clamped."""
        pay = min(amount, st.user_debt[actor])
        if pay == 0:
            return
        st.user_debt[actor] -= pay
        if st.debt >= pay:
            st.debt -= pay
        else:
            st.silent_rejections += 1
        st.last_effect = "repay"

    def _withdraw(self, st: LedgerState, actor: str, amount: int) -> None:
        """Vulnerable: the aggregate is decremented for a deposit it never had."""
        take = min(amount, st.user_deposit[actor])
        if take == 0:
            return
        st.user_deposit[actor] -= take
        if st.deposits >= take:
            st.deposits -= take
        else:
            st.silent_rejections += 1
        st.last_effect = "withdraw"

    def _rate(self, st: LedgerState) -> int:
        """Vulnerable: utilisation with no cap, and a denominator that can reach 0."""
        return self.RATE_BASE * st.borrowed // max(1, st.deposits)

    def _deposit(self, st: LedgerState, actor: str, amount: int) -> None:
        st.user_deposit[actor] += amount
        st.deposits += amount
        st.last_effect = "deposit"

    def _borrow(self, st: LedgerState, actor: str, amount: int) -> None:
        if self._collateral(st, actor) < st.borrowed + amount:
            return
        st.borrowed += amount
        st.last_effect = "borrow"

    def _collateral(self, st: LedgerState, actor: str) -> int:
        return st.user_deposit[actor] * (1 + self._rate(st))

    def _ledger_deposits(self, st: LedgerState) -> int:
        return sum(st.user_deposit.values())

    def _ledger_debt(self, st: LedgerState) -> int:
        return sum(st.user_debt.values())

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "aggregate-deposits-equal-ledger",
                "the pool's recorded deposits equal the sum of the per-account ledger",
                lambda st: st.deposits == self._ledger_deposits(st),
                severity_if_broken="high",
            ),
            InvariantSpec(
                "aggregate-debt-equal-ledger",
                "the pool's recorded debt equals the sum of the per-account ledger",
                lambda st: st.debt == self._ledger_debt(st),
                severity_if_broken="high",
            ),
            InvariantSpec(
                "interest-rate-within-cap",
                "a rate derived from utilisation never exceeds the pool's cap",
                lambda st: self._rate(st) <= self.RATE_CAP,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "borrow-within-true-collateral",
                "borrowed value never exceeds collateral valued at the capped rate",
                lambda st: st.borrowed <= self._ledger_deposits(st) * (1 + self.RATE_CAP),
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: LedgerState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_effect = ""
        amount = int(params.get("amount", 0))
        if op == "deposit":
            self._deposit(st, actor, amount)
        elif op == "failed_deposit":
            self._failed_deposit(st, actor, amount)
        elif op == "repay":
            self._repay(st, actor, amount)
        elif op == "withdraw":
            self._withdraw(st, actor, amount)
        elif op == "borrow":
            self._borrow(st, actor, amount)

    def snapshot(self, st: LedgerState) -> dict[str, Any]:
        return {
            "deposits": st.deposits,
            "debt": st.debt,
            "user_deposit": dict(st.user_deposit),
            "user_debt": dict(st.user_debt),
            "borrowed": st.borrowed,
            "rate": self._rate(st),
            "silent_rejections": st.silent_rejections,
            "last_effect": st.last_effect,
        }


class GuardedLedgerDesync(LedgerDesync):
    """The same pool with the two missing controls: fail closed, and cap the rate."""

    name = "ledger-desync-guarded"

    def _failed_deposit(self, st: LedgerState, actor: str, amount: int) -> None:
        # Fail closed: an operation that cannot complete both ledger updates
        # reverts, so neither the credit nor the rejection survives.
        st.last_effect = "reverted"

    def _repay(self, st: LedgerState, actor: str, amount: int) -> None:
        pay = min(amount, st.user_debt[actor])
        if pay == 0 or st.debt < pay:
            return
        st.user_debt[actor] -= pay
        st.debt -= pay
        st.last_effect = "repay"

    def _withdraw(self, st: LedgerState, actor: str, amount: int) -> None:
        take = min(amount, st.user_deposit[actor])
        if take == 0 or st.deposits < take:
            return
        # A withdrawal must leave the position healthy: collateral behind an
        # outstanding debt is not free to remove.
        if (st.user_deposit[actor] - take) * (1 + self._rate(st)) < st.borrowed:
            return
        st.user_deposit[actor] -= take
        st.deposits -= take
        st.last_effect = "withdraw"

    def _rate(self, st: LedgerState) -> int:
        return min(self.RATE_BASE * st.borrowed // max(1, st.deposits), self.RATE_CAP)
