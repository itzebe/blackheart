"""Watch actions: a change becomes a next step, ranked by payoff class."""

from blackheart.watch.actions import (
    ActionClass,
    action_for_lead,
    rank_actions,
    render_actions,
)
from blackheart.watch.classify import Kind, Lead, Status, make_event
from blackheart.watch.registry import Eligibility, Target


def _target(slug="acme", value_class="high", permitted=True, status="ACTIVE"):
    return Target(
        slug=slug, name=slug.upper(), group="A", program_status=status,
        eligibility=Eligibility(
            ai_agent_allowed="true" if permitted else "unknown",
            participation_authorized=permitted,
            platform_participation_allowed=permitted,
        ),
        value_class=value_class,
    )


def _event(kind, component="Vault", security=False, urls=()):
    return make_event(target="acme", kind=kind, component=component,
                      summary="a change", evidence_urls=urls,
                      security_relevant=security)


def _lead(target, event, *, blocked=False, reason=""):
    return Lead(event=event, target=target, status=Status.NEW_ACTIONABLE_CHANGE,
                score=0, components={}, rationale=[], policy_blocked=blocked,
                block_reason=reason)


class _TargetReport:
    def __init__(self, target, leads=(), failures=()):
        self.target = target
        self.leads = list(leads)
        self.failures = list(failures)


class _Report:
    def __init__(self, targets):
        self.targets = list(targets)


def test_a_deployment_change_is_reverify_and_eligible():
    action = action_for_lead(_lead(_target(), _event(Kind.CONTRACT_CODE)))
    assert action.action == ActionClass.REVERIFY
    assert action.eligible is True
    assert "pipeline --source" in action.engine


def test_a_security_repository_change_is_rescan():
    action = action_for_lead(_lead(_target(), _event(Kind.REPO_HEAD, security=True)))
    assert action.action == ActionClass.RESCAN
    assert action.eligible is True


def test_a_non_security_repository_change_is_only_a_note():
    action = action_for_lead(_lead(_target(), _event(Kind.REPO_HEAD)))
    assert action.action == ActionClass.NOTE
    assert action.eligible is False


def test_a_policy_change_is_reassess():
    action = action_for_lead(_lead(_target(), _event(Kind.POLICY_CHANGED)))
    assert action.action == ActionClass.REASSESS
    assert "preflight" in action.engine


def test_a_gated_target_is_blocked():
    action = action_for_lead(_lead(_target(permitted=False),
                                   _event(Kind.CONTRACT_CODE)))
    assert action.action == ActionClass.BLOCKED
    assert action.eligible is False


def test_rank_orders_deployment_before_policy_and_by_value_class():
    report = _Report([
        _TargetReport(_target("low", "low"),
                      [_lead(_target("low", "low"), _event(Kind.CONTRACT_CODE))]),
        _TargetReport(_target("policy", "high"),
                      [_lead(_target("policy", "high"), _event(Kind.POLICY_CHANGED))]),
        _TargetReport(_target("high", "high"),
                      [_lead(_target("high", "high"), _event(Kind.CONTRACT_CODE))]),
        _TargetReport(_target("gated", "high", permitted=False),
                      [_lead(_target("gated", "high", permitted=False),
                             _event(Kind.CONTRACT_CODE))]),
    ])
    ranked = rank_actions(report)
    assert [a.target for a in ranked] == ["high", "low", "policy", "gated"]
    assert [a.action for a in ranked] == [
        ActionClass.REVERIFY, ActionClass.REVERIFY,
        ActionClass.REASSESS, ActionClass.BLOCKED,
    ]


def test_a_source_failure_is_a_note_not_a_clean_check():
    report = _Report([_TargetReport(_target("down"), failures=["HTTP 500"])])
    ranked = rank_actions(report)
    assert len(ranked) == 1
    assert ranked[0].action == ActionClass.NOTE
    assert "blind spot" in ranked[0].reason


def test_render_actions_is_scannable():
    action = action_for_lead(_lead(_target(), _event(Kind.CONTRACT_CODE)))
    text = render_actions([action])
    assert "REVERIFY" in text
    assert "eligible" in text
    assert "run: blackheart pipeline --source" in text
