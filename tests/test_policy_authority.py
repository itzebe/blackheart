"""The program's own policy authorises the work; the operator is not asked.

These tests are the acceptance bar for "the brain reads the rules and acts":
a verified policy that invites testing yields a record the real gate accepts
with no operator participation flag anywhere, and every refusal (restriction,
ban on automation, unverified page, no invitation, out-of-scope asset) is a
reason rather than a silent grant.
"""

from __future__ import annotations

import pytest

from blackheart.authz import AuthorizationError, assert_authorized, program_checks_pass
from blackheart.authz.policy_authority import (
    forbids_automation,
    permits_active_testing,
    record_from_policy,
    restricts_live_testing,
)
from blackheart.program_intel.policy import AssetClass, NormalizedPolicy, ScopeEntry

PERMITS = """
# Acme Bug Bounty

We welcome submissions of security vulnerabilities in the assets listed below.

## In scope

- https://app.acme.example
- https://api.acme.example

## Out of scope

- https://legacy.acme.example

Rewards are paid per severity. Please include a proof of concept.
"""

RESTRICTS_LIVE = """
# Acme Bug Bounty

We welcome submissions. Testing of live systems is not permitted; source review
of the published repositories is welcome.

## In scope

- https://app.acme.example
"""

FORBIDS_AUTOMATION = """
# Acme Bug Bounty

We welcome submissions, but automated scanning is not permitted against any Acme
asset. Manual testing only.

## In scope

- https://app.acme.example
"""

NO_INVITATION = """
# Acme Security

This page describes our disclosure process and our engineering team.
"""


def _policy(text: str, *, in_scope=("https://app.acme.example",),
            out_of_scope=(), url="https://acme.example/security") -> NormalizedPolicy:
    scope = [ScopeEntry(asset=a, classification=AssetClass.IN_SCOPE) for a in in_scope]
    scope += [ScopeEntry(asset=a, classification=AssetClass.OUT_OF_SCOPE)
              for a in out_of_scope]
    return NormalizedPolicy(program="acme", source_url=url, source_text=text,
                            scope=scope, retrieved_at="2026-12-31T00:00:00Z")


# -- the authority is the policy -------------------------------------------- #

def test_a_policy_that_invites_testing_authorises_the_real_gate():
    record = record_from_policy(_policy(PERMITS))
    assert record is not None
    assert record.policy_authority.startswith("policy:https://acme.example/security")
    assert record.asset_classes["https://app.acme.example"] == "AUTHORIZED"
    ok, blockers = program_checks_pass(record)
    assert ok, blockers
    # The end-to-end claim: the asset gate passes with no operator flag set.
    assert_authorized(record, "https://app.acme.example")


def test_no_operator_participation_field_is_needed():
    record = record_from_policy(_policy(PERMITS))
    assert record.nigerian_eligible is None
    assert record.payout_feasible is None
    ok, blockers = program_checks_pass(record)
    assert ok, blockers


def test_an_out_of_scope_asset_is_refused():
    record = record_from_policy(_policy(PERMITS, out_of_scope=("https://legacy.acme.example",)))
    assert record.asset_classes["https://legacy.acme.example"] == "OUT_OF_SCOPE"
    with pytest.raises(AuthorizationError):
        assert_authorized(record, "https://legacy.acme.example")


def test_an_asset_the_policy_never_names_is_refused():
    record = record_from_policy(_policy(PERMITS))
    with pytest.raises(AuthorizationError):
        assert_authorized(record, "https://elsewhere.example")


# -- a restriction is obeyed, not overridden -------------------------------- #

def test_a_policy_that_restricts_live_testing_yields_passive_only():
    policy = _policy(RESTRICTS_LIVE)
    assert restricts_live_testing(policy)
    record = record_from_policy(policy)
    assert record is not None
    assert record.asset_classes["https://app.acme.example"] == "PASSIVE_ONLY"
    with pytest.raises(AuthorizationError):
        assert_authorized(record, "https://app.acme.example")
    assert permits_active_testing(policy) is False


def test_a_policy_that_forbids_automation_yields_no_authority_at_all():
    policy = _policy(FORBIDS_AUTOMATION)
    assert forbids_automation(policy)
    assert record_from_policy(policy) is None
    assert permits_active_testing(policy) is False


def test_a_page_that_invites_nothing_is_not_an_authority():
    assert record_from_policy(_policy(NO_INVITATION)) is None


def test_an_unverified_policy_is_never_an_authority():
    policy = _policy(PERMITS)
    policy.source_text = ""
    assert record_from_policy(policy) is None
