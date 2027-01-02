"""The self-funded credit loop, executable.

Relay (January 2027) is the reference incident, and it is a *class*. The attacker
did not break in. It made the protocol send value to itself, and the protocol's
deposit-recognition path counted every round trip as a fresh deposit -- so the
protocol's own solvers paid each one out. Reported shape: ~40 round trips in a
few minutes, ~1,253 ETH paid against deposits no money ever backed, and the
protocol drained on every chain it had paused.

The defect is not "a transfer was miscounted". It is that **the credit ledger
accepts an event the protocol itself can emit**, and the payout path is the thing
that emits it. Once that loop closes, each payout manufactures the deposit that
justifies the next payout, and the protocol pays the attacker with its own
balance until the balance is gone.

Three ways in, all present in real indexers and solvers:

1. ``self_transfer`` -- the protocol's own outbound transfer (a refund, a rebate,
   a gas top-up, a solver paying a quote) is observed inbound and credited. The
   Relay shape.
2. ``reindex`` -- the *same* transfer is credited twice because the recognition
   path has no idempotency key (a re-org, a re-index, a replayed webhook).
3. ``spoof`` -- an inbound transfer is credited to an account without checking
   that the value came *from* that account, so a third party's transfer (or the
   attacker's own dust to a shared address) becomes someone else's deposit.

The guarded twin restores the three controls the incident lacked: the recognition
path ignores value the protocol itself emitted, every credit carries an
idempotency key, and a credit must be funded by a pull from the credited account.
Either control alone breaks the loop; together they are the fix.

This is the engine's model of the class, so every search strategy -- random,
adaptive, coverage-guided and the bounded-exhaustive certifier -- can *break* it.
It is deterministic, has no I/O, no network and no real funds.

Honest limit: Relay's solver is off-chain, so this models the *accounting shape*
the solver trusted, not its code. A witness here is a lead about the model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


@dataclass
class CreditLoopState:
    #: Value the protocol actually took in from users. Monotone by construction:
    #: only a real deposit raises it, and a payout never lowers it.
    received: int = 0
    #: Value the protocol has paid out against the credit ledger.
    paid_out: int = 0
    #: The protocol's own balance available to settle claims -- a solver's
    #: inventory, a relayer's float. This is what a credit loop drains.
    treasury: int = 100_000
    #: Per-account credit the payout path honours.
    credit: dict[str, int] = field(default_factory=dict)
    #: How many credits were manufactured without money moving. The defect's
    #: fingerprint, and what an operator watches for in a real trace.
    manufactured_credits: int = 0
    last_effect: str = ""


class CreditLoop(PureState, Target):
    """A protocol that credits deposits from inbound events it can itself emit."""

    name = "credit-loop"
    ACTORS = ["attacker"]

    #: The smallest real deposit that opens the loop: the attacker needs one
    #: genuine position for the recognition path to attribute round trips to.
    SEED_DEPOSIT = 1
    #: One manufactured round trip. Small on purpose -- the real incident used
    #: ~$1 test withdrawals to establish the path, then repeated it.
    LOOP_AMOUNT = 100

    def reset(self) -> CreditLoopState:
        return CreditLoopState(credit={"attacker": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {"amount": [self.SEED_DEPOSIT]}, weight=5,
                   description="a real deposit: value is pulled in, so receipts rise"),
            OpSpec("self_transfer", self.ACTORS, {"amount": [self.LOOP_AMOUNT]}, weight=6,
                   description="the protocol's own outbound transfer, observed inbound and credited"),
            OpSpec("reindex", self.ACTORS, {"amount": [self.LOOP_AMOUNT]}, weight=5,
                   description="the same transfer credited a second time (no idempotency key)"),
            OpSpec("spoof", self.ACTORS, {"amount": [self.LOOP_AMOUNT]}, weight=5,
                   description="an inbound transfer credited to an account that did not fund it"),
            OpSpec("claim", self.ACTORS, {"amount": [self.LOOP_AMOUNT, 100_000]}, weight=6,
                   description="the payout path settles a credited deposit"),
        ]

    # -- the recognition path, as the incident had it ----------------------- #
    def _deposit(self, st: CreditLoopState, actor: str, amount: int) -> None:
        st.received += amount
        st.treasury += amount
        st.credit[actor] = st.credit.get(actor, 0) + amount
        st.last_effect = "deposit"

    def _self_transfer(self, st: CreditLoopState, actor: str, amount: int) -> None:
        """Vulnerable: value the protocol emitted comes back and is credited.

        Nothing enters ``received`` and the treasury does not move -- no money
        moved -- but the credit ledger grows, and the payout path honours it.
        """
        st.credit[actor] = st.credit.get(actor, 0) + amount
        st.manufactured_credits += 1
        st.last_effect = "self-credited"

    def _reindex(self, st: CreditLoopState, actor: str, amount: int) -> None:
        """Vulnerable: the same transfer is credited again."""
        st.credit[actor] = st.credit.get(actor, 0) + amount
        st.manufactured_credits += 1
        st.last_effect = "recredited"

    def _spoof(self, st: CreditLoopState, actor: str, amount: int) -> None:
        """Vulnerable: credit is attributed to an account that did not fund it."""
        st.credit[actor] = st.credit.get(actor, 0) + amount
        st.manufactured_credits += 1
        st.last_effect = "unfunded-credit"

    def _claim(self, st: CreditLoopState, actor: str, amount: int) -> None:
        """The payout path: pays a credited deposit out of the treasury."""
        pay = min(amount, st.credit.get(actor, 0), st.treasury)
        if pay == 0:
            return
        st.credit[actor] -= pay
        st.paid_out += pay
        st.treasury -= pay
        st.last_effect = "claim"

    def _unpaid_receipts(self, st: CreditLoopState) -> int:
        return st.received - st.paid_out

    def _outstanding_credit(self, st: CreditLoopState) -> int:
        return sum(st.credit.values())

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "unpaid-receipts-cover-claims",
                "outstanding credit never exceeds what the protocol received and has not paid",
                lambda st: self._outstanding_credit(st) <= self._unpaid_receipts(st),
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "payouts-never-exceed-receipts",
                "the protocol never pays out more than it actually received",
                lambda st: st.paid_out <= st.received,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "treasury-never-negative",
                "the protocol's own balance never goes below zero",
                lambda st: st.treasury >= 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: CreditLoopState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_effect = ""
        amount = int(params.get("amount", 0))
        if op == "deposit":
            self._deposit(st, actor, amount)
        elif op == "self_transfer":
            self._self_transfer(st, actor, amount)
        elif op == "reindex":
            self._reindex(st, actor, amount)
        elif op == "spoof":
            self._spoof(st, actor, amount)
        elif op == "claim":
            self._claim(st, actor, amount)

    def snapshot(self, st: CreditLoopState) -> dict[str, Any]:
        return {
            "received": st.received,
            "paid_out": st.paid_out,
            "treasury": st.treasury,
            "credit": dict(st.credit),
            "manufactured_credits": st.manufactured_credits,
            "last_effect": st.last_effect,
        }


class GuardedCreditLoop(CreditLoop):
    """The same protocol with the three missing controls restored."""

    name = "credit-loop-guarded"

    def _self_transfer(self, st: CreditLoopState, actor: str, amount: int) -> None:
        # The recognition path ignores value the protocol itself emitted.
        st.last_effect = "ignored-self-transfer"

    def _reindex(self, st: CreditLoopState, actor: str, amount: int) -> None:
        # Every credit carries an idempotency key, so the same transfer is one
        # credit no matter how many times it is observed.
        st.last_effect = "ignored-replay"

    def _spoof(self, st: CreditLoopState, actor: str, amount: int) -> None:
        # A credit must be funded by a pull from the credited account: no pull,
        # no credit.
        st.last_effect = "unfunded-rejected"

    def _claim(self, st: CreditLoopState, actor: str, amount: int) -> None:
        # A payout is bounded by real, unclaimed receipts as well as by the
        # ledger, so a credit the receipts do not cover cannot be settled.
        pay = min(amount, st.credit.get(actor, 0), st.treasury, self._unpaid_receipts(st))
        if pay <= 0:
            return
        st.credit[actor] -= pay
        st.paid_out += pay
        st.treasury -= pay
        st.last_effect = "claim"
