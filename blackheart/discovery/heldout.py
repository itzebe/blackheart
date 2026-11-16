"""Blind holdout cases for the historical-rediscovery benchmark (mission 3.A).

These cases are kept in a **separate module** from the development corpus
(:mod:`blackheart.discovery.corpus`) so the headline recall number is not a
tuned-on result. They use mechanisms that do not appear in the development
corpus, and the discovery engine has never been adjusted against them.

They follow the same contract as the corpus: a vulnerable model and a patched
model that differ by exactly the defence, both implementing the same invariant.
Nothing here executes anything or contacts a network; these are local, in-memory
models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target
from .corpus import HistoricalCase


# H-H1. Double refund -- a refund path with no single-use binding on the order.

@dataclass
class RefundState:
    escrow: dict[str, int] = field(default_factory=dict)
    refunded: dict[str, int] = field(default_factory=dict)
    refund_count: int = 0


class DoubleRefundMarket(PureState, Target):
    name = "heldout-double-refund-vulnerable"
    ATTACKER = "attacker"

    def reset(self) -> RefundState:
        return RefundState(escrow={self.ATTACKER: 100})

    def ops(self) -> list[OpSpec]:
        return [OpSpec("cancel", [self.ATTACKER], {}, weight=5)]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("single-refund",
                              "an order is refunded at most once",
                              lambda st: st.refund_count <= 1,
                              severity_if_broken="high")]

    def step(self, st: RefundState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "cancel":
            amt = st.escrow.get(actor, 0)
            if amt:
                # Vulnerable: escrow is credited back but never cleared.
                st.refunded[actor] = st.refunded.get(actor, 0) + amt
                st.refund_count += 1


class SingleRefundMarket(DoubleRefundMarket):
    name = "heldout-double-refund-patched"

    def step(self, st: RefundState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "cancel":
            amt = st.escrow.get(actor, 0)
            if amt:
                st.escrow[actor] = 0          # Patched: clear escrow -> single use.
                st.refunded[actor] = st.refunded.get(actor, 0) + amt
                st.refund_count += 1


# H-H2. Stale privilege -- a session captures the role at open and honours it
#       after the user is demoted.

@dataclass
class StalePrivState:
    role: dict[str, str] = field(default_factory=dict)
    session_role: dict[str, str] = field(default_factory=dict)
    session_open: dict[str, bool] = field(default_factory=dict)
    unauthorized_ops: int = 0


class StalePrivilegeSession(PureState, Target):
    name = "heldout-stale-privilege-vulnerable"
    ATTACKER, ADMIN = "attacker", "admin"

    def reset(self) -> StalePrivState:
        # The attacker legitimately starts as an admin, then is demoted.
        return StalePrivState(role={self.ATTACKER: "admin", self.ADMIN: "admin"})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("open_session", [self.ATTACKER], {}, weight=3),
            OpSpec("demote", [self.ADMIN], {}, weight=3),
            OpSpec("privileged_action", [self.ATTACKER], {}, weight=5),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("no-stale-privilege",
                              "a demoted user cannot perform a privileged action",
                              lambda st: st.unauthorized_ops == 0,
                              severity_if_broken="high")]

    def step(self, st: StalePrivState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "open_session":
            st.session_open[actor] = True
            st.session_role[actor] = st.role.get(actor, "user")
        elif op == "demote":
            st.role[self.ATTACKER] = "user"
        elif op == "privileged_action":
            # Vulnerable: authorizes from the role captured at session open.
            if st.session_role.get(actor) == "admin" and st.role.get(actor) != "admin":
                st.unauthorized_ops += 1


class StalePrivilegeSessionGuarded(StalePrivilegeSession):
    name = "heldout-stale-privilege-patched"

    def step(self, st: StalePrivState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "open_session":
            st.session_open[actor] = True
            st.session_role[actor] = st.role.get(actor, "user")
        elif op == "demote":
            st.role[self.ATTACKER] = "user"
        elif op == "privileged_action":
            # Patched: authorizes from the *current* role, so a demoted user is
            # denied and no unauthorized action can occur.
            if st.role.get(actor) != "admin":
                pass


def holdout_cases() -> list[HistoricalCase]:
    return [
        HistoricalCase(
            case_id="HH1-double-refund",
            title="Order refunded twice (no single-use binding)",
            protocol="Order-book refund class",
            root_cause="logic-error",
            year=2022, loss_usd=None,
            invariant_statement="an order is refunded at most once",
            attacker_outcome="receive the same refund more than once",
            reference="Workflow idempotency class",
            advisory="double-refund class",
            vulnerable=DoubleRefundMarket, patched=SingleRefundMarket,
            holdout=True),
        HistoricalCase(
            case_id="HH2-stale-privilege",
            title="Demoted user keeps a session privilege (stale authorization)",
            protocol="Session/authorization class",
            root_cause="state-staleness",
            year=2022, loss_usd=None,
            invariant_statement="a demoted user cannot perform a privileged action",
            attacker_outcome="retain a privilege after it is revoked",
            reference="OWASP session-fixation / stale-authz class",
            advisory="stale-authorization class",
            vulnerable=StalePrivilegeSession, patched=StalePrivilegeSessionGuarded,
            holdout=True),
    ]
