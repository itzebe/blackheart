"""Cross-chain settlement and threshold-quorum attack-class models.

These are the two surfaces BLACKHEART had no executable model for before this
module: **cross-chain settlement accounting** (a deposit or an egress settled
more than once) and a **threshold-signature quorum** (a vault action authorised
by fewer distinct key shares than the threshold requires).

Each pair is a *representative* of its class, not Chainflip's code and not a
proof that every instance of the class is caught. The shapes are drawn from real
cross-chain settlement failures: a deposit credited once on the happy path and
paid again through a second recognition/refund path, and an egress paid twice
when a broadcast is retried. A counterexample from this module is a lead, never a
finding.

The non-vacuity contract is the same as every other pair: the vulnerable model
must yield an attacker-reachable violation, the guarded control must hold, and
the two differ in exactly one decision method.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Cross-chain deposit -- settled once, then refunded through a second path
# --------------------------------------------------------------------------- #

@dataclass
class DepositState:
    balances: dict[str, int] = field(
        default_factory=lambda: {"attacker": 0, "victim": 0})
    vault: int = 1000
    settlement_count: dict[str, int] = field(default_factory=dict)
    refund_count: dict[str, int] = field(default_factory=dict)
    last_paid: int = 0


class CrossChainDeposit(PureState, Target):
    """A deposit that can be both settled and refunded, so it is paid twice.

    The correct ingress credits a deposit exactly once: a settled deposit can no
    longer be refunded, and a refunded deposit can no longer be settled. The
    vulnerable ingress tracks the two paths independently and never consults the
    other, so an attacker who controls the reference/refund trigger collects the
    deposit on the happy path and again as a "failed" refund -- the shape of the
    September 2026 Tron memo exploit.
    """

    name = "cross-chain-deposit"
    AMOUNT = 100

    def reset(self) -> DepositState:
        st = DepositState()
        st.settlement_count = {"d1": 0, "d2": 0}
        st.refund_count = {"d1": 0, "d2": 0}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("settle", ["attacker"], {"deposit_id": ["d1", "d2"]}, weight=5,
                   description="credit a witnessed deposit"),
            OpSpec("refund", ["attacker"], {"deposit_id": ["d1", "d2"]}, weight=5,
                   description="refund a deposit treated as failed"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _can_settle(self, st: DepositState, deposit_id: str) -> bool:
        """Vulnerable: no cross-path check."""
        return True

    def _can_refund(self, st: DepositState, deposit_id: str) -> bool:
        """Vulnerable: a settled deposit can still be refunded."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "deposit-settled-at-most-once",
                "a deposit is credited at most once",
                lambda st: all(v <= 1 for v in st.settlement_count.values()),
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "deposit-refunded-at-most-once",
                "a deposit is refunded at most once",
                lambda st: all(v <= 1 for v in st.refund_count.values()),
                severity_if_broken="high",
            ),
            InvariantSpec(
                "no-double-payment",
                "a deposit is either settled or refunded, never both",
                lambda st: all(
                    st.settlement_count[k] + st.refund_count[k] <= 1
                    for k in st.settlement_count
                ),
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "vault-not-overdrawn",
                "settlement and refunds never overdraw the vault",
                lambda st: st.vault >= 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: DepositState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_paid = 0
        deposit_id = str(params["deposit_id"])
        if op == "settle" and self._can_settle(st, deposit_id):
            st.settlement_count[deposit_id] += 1
            st.balances[actor] = st.balances.get(actor, 0) + self.AMOUNT
            st.vault -= self.AMOUNT
            st.last_paid = self.AMOUNT
        elif op == "refund" and self._can_refund(st, deposit_id):
            st.refund_count[deposit_id] += 1
            st.balances[actor] = st.balances.get(actor, 0) + self.AMOUNT
            st.vault -= self.AMOUNT
            st.last_paid = self.AMOUNT

    def snapshot(self, st: DepositState) -> dict[str, Any]:
        return {
            "balances": dict(st.balances),
            "vault": st.vault,
            "settlement_count": dict(st.settlement_count),
            "refund_count": dict(st.refund_count),
            "last_paid": st.last_paid,
        }


class GuardedCrossChainDeposit(CrossChainDeposit):
    """Same ingress, but a deposit is settled xor refunded, once."""

    name = "cross-chain-deposit-guarded"

    def _can_settle(self, st: DepositState, deposit_id: str) -> bool:
        return st.settlement_count[deposit_id] == 0 and st.refund_count[deposit_id] == 0

    def _can_refund(self, st: DepositState, deposit_id: str) -> bool:
        return st.refund_count[deposit_id] == 0 and st.settlement_count[deposit_id] == 0


# --------------------------------------------------------------------------- #
# 2. Egress -- one egress id paid twice when a broadcast is retried
# --------------------------------------------------------------------------- #

@dataclass
class EgressState:
    balances: dict[str, int] = field(
        default_factory=lambda: {"attacker": 0, "victim": 0})
    vault: int = 2000
    settlement_count: dict[str, int] = field(default_factory=dict)
    last_paid: int = 0


class EgressRetry(PureState, Target):
    """A withdrawal that pays again when its broadcast is retried.

    The correct egress marks an id settled and refuses to pay it a second time,
    whether the second attempt is a retry after an abort or a duplicate broadcast.
    The vulnerable egress treats every attempt as a fresh payout, so an attacker
    who can force a retry (a fee spike, a reorg, a stalled batch) is paid twice
    for one withdrawal.
    """

    name = "egress-retry"
    AMOUNT = 250

    def reset(self) -> EgressState:
        st = EgressState()
        st.settlement_count = {"e1": 0, "e2": 0}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("broadcast", ["attacker"], {"egress_id": ["e1", "e2"]}, weight=5,
                   description="broadcast a withdrawal"),
            OpSpec("retry", ["attacker"], {"egress_id": ["e1", "e2"]}, weight=5,
                   description="retry a stalled or aborted broadcast"),
        ]

    def _can_pay(self, st: EgressState, egress_id: str) -> bool:
        """Vulnerable: a retry pays again."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "egress-settled-at-most-once",
                "an egress id is paid at most once",
                lambda st: all(v <= 1 for v in st.settlement_count.values()),
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "vault-not-overdrawn",
                "egress payouts never overdraw the vault",
                lambda st: st.vault >= 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: EgressState, op: str, actor: str, params: dict[str, Any]) -> None:
        st.last_paid = 0
        if op not in ("broadcast", "retry"):
            return
        egress_id = str(params["egress_id"])
        if not self._can_pay(st, egress_id):
            return
        st.settlement_count[egress_id] += 1
        st.balances[actor] = st.balances.get(actor, 0) + self.AMOUNT
        st.vault -= self.AMOUNT
        st.last_paid = self.AMOUNT

    def snapshot(self, st: EgressState) -> dict[str, Any]:
        return {
            "balances": dict(st.balances),
            "vault": st.vault,
            "settlement_count": dict(st.settlement_count),
            "last_paid": st.last_paid,
        }


class GuardedEgressRetry(EgressRetry):
    """Same egress, but a settled id is never paid again."""

    name = "egress-retry-guarded"

    def _can_pay(self, st: EgressState, egress_id: str) -> bool:
        return st.settlement_count[egress_id] == 0


# --------------------------------------------------------------------------- #
# 3. Threshold signing -- a vault action authorised below the quorum
# --------------------------------------------------------------------------- #

@dataclass
class ThresholdState:
    balances: dict[str, int] = field(
        default_factory=lambda: {"attacker": 0, "victim": 0})
    vault: int = 100_000
    submitted_count: dict[str, int] = field(default_factory=dict)
    execution_count: int = 0
    weak_execution_count: int = 0
    threshold: int = 3


class ThresholdSigning(PureState, Target):
    """A vault that executes on a *claimed* quorum instead of distinct shares.

    The correct signer executes only when at least ``threshold`` distinct key
    shares have been submitted; a duplicate submission does not count twice, and
    a caller-supplied count is ignored. The vulnerable signer trusts the claimed
    count and never checks distinctness, so a single share -- or one share
    repeated -- authorises a vault transaction. This is a representative of the
    threshold-signature quorum class, not a model of FROST or Schnorr itself.
    """

    name = "threshold-signing"
    PAYOUT = 1000

    def reset(self) -> ThresholdState:
        st = ThresholdState()
        st.submitted_count = {f"s{i}": 0 for i in range(1, 6)}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("submit_share", ["attacker"], {"share": [f"s{i}" for i in range(1, 6)]},
                   weight=6, description="submit one key share for a signing ceremony"),
            OpSpec("execute", ["attacker"], {"claimed_quorum": [1, 2, 3, 5]}, weight=3,
                   description="execute a vault transaction with a claimed quorum"),
        ]

    def _distinct(self, st: ThresholdState) -> int:
        return sum(1 for count in st.submitted_count.values() if count > 0)

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_execute(self, st: ThresholdState, claimed_quorum: int) -> bool:
        """Vulnerable: trusts the caller's claimed quorum."""
        return claimed_quorum >= 1

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "execution-requires-threshold",
                "a vault action executes only with at least the threshold of distinct shares",
                lambda st: st.weak_execution_count == 0,
                severity_if_broken="critical",
            ),
            InvariantSpec(
                "vault-not-overdrawn",
                "vault executions never overdraw the vault",
                lambda st: st.vault >= 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ThresholdState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "submit_share":
            st.submitted_count[str(params["share"])] += 1
            return
        if op != "execute":
            return
        claimed = int(params["claimed_quorum"])
        if not self._may_execute(st, claimed):
            return
        st.execution_count += 1
        st.balances[actor] = st.balances.get(actor, 0) + self.PAYOUT
        st.vault -= self.PAYOUT
        if self._distinct(st) < st.threshold:
            st.weak_execution_count += 1

    def snapshot(self, st: ThresholdState) -> dict[str, Any]:
        return {
            "balances": dict(st.balances),
            "vault": st.vault,
            "submitted_count": dict(st.submitted_count),
            "execution_count": st.execution_count,
            "weak_execution_count": st.weak_execution_count,
        }


class GuardedThresholdSigning(ThresholdSigning):
    """Same vault, but execution requires the threshold of distinct shares."""

    name = "threshold-signing-guarded"

    def _may_execute(self, st: ThresholdState, claimed_quorum: int) -> bool:
        return self._distinct(st) >= st.threshold
