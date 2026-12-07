"""Turn a watch cycle's leads into a ranked list of actions.

A change is not an action. After a cycle the operator's real question is "what do
I do next, and what is it worth?" This module answers it with the program's own
declared facts -- the change type, the participation gates and the target's value
class -- and never with a second composite score:

* a deployment change is ``REVERIFY``: re-bind the source and re-run the pipeline;
* a security-relevant repository change is ``RESCAN``: re-scan and re-ingest;
* a policy change is ``REASSESS``: re-read the official policy before any work;
* a change that is not security-relevant is ``NOTE``;
* a target whose participation gates are closed is ``BLOCKED``: read it, but do
  not act on it.

Ordering is by the action's payoff class, then by the program's declared value
class (``high`` before ``medium`` before ``low``), then by target slug. A policy
change never outranks a deployment change, because a policy is a permission and a
deployment is a fact. No number decides eligibility: the gates do.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .classify import CONTRACT_KINDS, REPO_KINDS, Kind, Lead

__all__ = [
    "Action",
    "ActionClass",
    "action_for_lead",
    "rank_actions",
    "render_actions",
    "ACTION_ORDER",
]


class ActionClass:
    REVERIFY = "REVERIFY"   # deployment changed: re-bind and re-run
    RESCAN = "RESCAN"       # security-relevant repo change: re-scan
    REASSESS = "REASSESS"   # policy changed: re-read before any work
    NOTE = "NOTE"           # informational; record it
    BLOCKED = "BLOCKED"     # participation gate closed


#: Payoff order. A deployment fact outranks a repository signal, which outranks a
#: policy permission; a blocked target is ranked last because it cannot be acted on.
ACTION_ORDER = {
    ActionClass.REVERIFY: 0,
    ActionClass.RESCAN: 1,
    ActionClass.REASSESS: 2,
    ActionClass.NOTE: 3,
    ActionClass.BLOCKED: 4,
}
_VALUE_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class Action:
    target: str
    target_name: str
    action: str
    reason: str
    engine: str
    eligible: bool
    value_class: str
    lead_status: str = ""
    evidence: tuple[str, ...] = ()
    detected_at: str = ""

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "target_name": self.target_name,
            "action": self.action,
            "reason": self.reason,
            "engine": self.engine,
            "eligible": self.eligible,
            "value_class": self.value_class,
            "lead_status": self.lead_status,
            "evidence": list(self.evidence),
            "detected_at": self.detected_at,
        }


def _action(lead: Lead, action: str, reason: str, engine: str,
            *, eligible: bool) -> Action:
    target = lead.target
    return Action(
        target=target.slug,
        target_name=target.name,
        action=action,
        reason=reason,
        engine=engine,
        eligible=eligible,
        value_class=target.value_class,
        lead_status=lead.status,
        evidence=tuple(lead.event.evidence_urls),
        detected_at=lead.event.detected_at,
    )


def action_for_lead(lead: Lead) -> Action:
    """The next action a classified lead calls for, with its honest gate."""
    target = lead.target
    event = lead.event
    if lead.policy_blocked or target.research_only:
        reason = lead.block_reason or (
            "participation gates are closed: monitor and research only")
        return _action(lead, ActionClass.BLOCKED, reason, "", eligible=False)

    if event.kind in CONTRACT_KINDS:
        return _action(
            lead, ActionClass.REVERIFY,
            f"deployment change ({event.kind}) on {event.component}: re-bind the "
            f"verified source and re-run the pipeline",
            "blackheart pipeline --source", eligible=True)

    if event.kind in REPO_KINDS and event.security_relevant:
        return _action(
            lead, ActionClass.RESCAN,
            "security-relevant repository change: re-scan and re-ingest the "
            "changed surface",
            "blackheart scan", eligible=True)

    if event.kind in (Kind.POLICY_NEW, Kind.POLICY_CHANGED):
        return _action(
            lead, ActionClass.REASSESS,
            "official policy changed: re-read it before any work, then re-screen "
            "the known-issue corpus",
            "blackheart preflight", eligible=target.submission_permitted)

    return _action(
        lead, ActionClass.NOTE,
        "change is not security-relevant; record it and move on",
        "", eligible=False)


def _failure_action(target, failure: str) -> Action:
    return Action(
        target=target.slug,
        target_name=target.name,
        action=ActionClass.NOTE,
        reason=f"source inaccessible ({failure}): a blind spot, never a clean check",
        engine="blackheart watch status",
        eligible=False,
        value_class=target.value_class,
    )


def rank_actions(report) -> list[Action]:
    """Every actionable lead in a cycle, highest payoff first."""
    actions: list[Action] = []
    for target_report in getattr(report, "targets", []) or []:
        for lead in getattr(target_report, "leads", []) or []:
            actions.append(action_for_lead(lead))
        failures = getattr(target_report, "failures", []) or []
        if failures and not getattr(target_report, "leads", None):
            actions.extend(_failure_action(target_report.target, f)
                           for f in failures)
    actions.sort(key=lambda a: (
        ACTION_ORDER.get(a.action, 9),
        _VALUE_ORDER.get(a.value_class, 9),
        a.target,
    ))
    return actions


def render_actions(actions: Iterable[Action]) -> str:
    """A short, scannable action list. No score, only the class and the gate."""
    items = list(actions)
    if not items:
        return "no actions: no change and no failure this cycle"
    lines = [f"{len(items)} action(s), highest payoff first"]
    for item in items:
        gate = "eligible" if item.eligible else "NOT eligible"
        lines.append(f"  {item.action:9} {item.value_class:6} {item.target:18} {gate}")
        lines.append(f"            {item.reason}")
        if item.engine:
            lines.append(f"            run: {item.engine}")
    return "\n".join(lines)
