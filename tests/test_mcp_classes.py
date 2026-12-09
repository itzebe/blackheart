"""Tests for the MCP-server attack class.

An MCP server is an OAuth 2.1 protected resource before it is a tool surface, and
the classes a bounty program accepts for it are authorization classes. All five
are executable here and are held to the same non-vacuity discipline as every
other pair: the vulnerable model must yield an attacker-reachable violation, the
guarded twin must yield none, and the two must differ only in the one control.

Three of the five are **authorization-logic** models: their live behaviour needs
a real tenant, token or consent grant, so the model carries a recorded
live-validation caveat. The ledger counts them as modelled and never claims the
live test happened.
"""

from __future__ import annotations

import pytest

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import (
    LIVE_VALIDATION,
    PROSE_ONLY,
    Coverage,
    coverage_report,
    coverage_summary,
)
from blackheart.invariants.mcp_targets import (
    AudienceConfusedVerifier,
    ConsentBypass,
    CorsResource,
    GuardedAudienceVerifier,
    GuardedConsentBypass,
    GuardedCorsResource,
    GuardedScopeOverreach,
    GuardedTenantDisclosure,
    ScopeOverreach,
    TenantDisclosure,
)
from blackheart.invariants.registry import make_target
from blackheart.objectives import available_categories


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


# --------------------------------------------------------------------------- #
# Per-class contrast: the vulnerable model breaks, the guarded one holds
# --------------------------------------------------------------------------- #

def test_cors_credential_leak_is_exploitable_and_guarded_is_not():
    vuln = _run(CorsResource)
    guard = _run(GuardedCorsResource)
    assert vuln.failures, "a reflected Origin with allow-credentials must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-cross-origin-credential-read" for f in vuln.failures)
    assert guard.failures == [], "an allowlist must refuse an unlisted origin"


def test_null_origin_is_never_granted_a_credentialed_read_when_guarded():
    guard = _run(GuardedCorsResource)
    assert not any(f.inv_id == "no-null-origin-trust" for f in guard.failures)


def test_token_audience_confusion_is_exploitable_and_guarded_is_not():
    vuln = _run(AudienceConfusedVerifier)
    guard = _run(GuardedAudienceVerifier)
    assert vuln.failures, "accepting a token for another resource/tenant must be findable"
    assert any(f.inv_id == "no-cross-tenant-disclosure" for f in vuln.failures)
    assert any(f.inv_id == "token-bound-to-resource" for f in vuln.failures)
    assert guard.failures == [], "audience+tenant binding must refuse a foreign token"


def test_consent_bypass_is_exploitable_and_guarded_is_not():
    vuln = _run(ConsentBypass)
    guard = _run(GuardedConsentBypass)
    assert vuln.failures
    assert any(f.inv_id == "no-token-to-unconsented-client" for f in vuln.failures)
    assert guard.failures == [], "a code bound to its client/redirect must refuse the exchange"


def test_cross_tenant_disclosure_is_exploitable_and_guarded_is_not():
    vuln = _run(TenantDisclosure)
    guard = _run(GuardedTenantDisclosure)
    assert vuln.failures
    assert any(f.inv_id == "no-cross-tenant-disclosure" for f in vuln.failures)
    assert guard.failures == [], "the token's tenant must be authoritative"


def test_scope_overreach_is_exploitable_and_guarded_is_not():
    vuln = _run(ScopeOverreach)
    guard = _run(GuardedScopeOverreach)
    assert vuln.failures
    assert any(f.inv_id == "no-scope-overreach" for f in vuln.failures)
    assert guard.failures == [], "the source-of-truth permission must be re-checked"


def test_the_guarded_and_vulnerable_models_differ_only_in_the_control():
    """The differential must isolate one control, not a whole redesign."""
    assert CorsResource()._allowed("https://evil.example") is True
    assert GuardedCorsResource()._allowed("https://evil.example") is False
    assert GuardedCorsResource()._allowed("null") is False
    assert GuardedCorsResource()._allowed("https://app.atlassian.com") is True

    v, g = AudienceConfusedVerifier(), GuardedAudienceVerifier()
    assert v._token_valid("https://mcp.example/v2/mcp", "site-b") is True
    assert g._token_valid("https://mcp.example/v2/mcp", "site-b") is False
    assert g._token_valid("https://mcp.example/v1/mcp", "site-a") is True

    code = ConsentBypass().reset().codes["c0"]
    assert ConsentBypass()._exchange_allowed(code, "attacker-client") is True
    assert GuardedConsentBypass()._exchange_allowed(code, "attacker-client") is False
    assert GuardedConsentBypass()._exchange_allowed(
        {"client": "legit-client", "redirect": "https://legit.example/cb"}, "legit-client"
    ) is True

    assert TenantDisclosure()._tenant_allowed("site-a", "site-b") is True
    assert GuardedTenantDisclosure()._tenant_allowed("site-a", "site-b") is False
    assert GuardedTenantDisclosure()._tenant_allowed("site-a", "site-a") is True

    state = ScopeOverreach().reset()
    assert ScopeOverreach()._allowed(state, "read:jira-work", "B") is True
    assert GuardedScopeOverreach()._allowed(state, "read:jira-work", "B") is False
    assert GuardedScopeOverreach()._allowed(state, "read:jira-work", "A") is True


@pytest.mark.parametrize("vuln,guard", [
    ("mcp-cors", "mcp-cors-guarded"),
    ("mcp-audience", "mcp-audience-guarded"),
    ("mcp-consent", "mcp-consent-guarded"),
    ("mcp-tenant", "mcp-tenant-guarded"),
    ("mcp-scope", "mcp-scope-guarded"),
])
def test_mcp_pairs_are_registered_and_contrast_through_the_registry(vuln, guard):
    cfg = FuzzConfig(runs=400, steps_per_run=10, seed=0)
    vr = StatefulFuzzer(make_target(vuln), cfg).run()
    gr = StatefulFuzzer(make_target(guard), cfg).run()
    assert [f for f in vr.failures if f.reachable_by_attacker], \
        f"{vuln} produced no attacker-reachable violation"
    assert not gr.failures, f"{guard} must not violate any invariant"


# --------------------------------------------------------------------------- #
# The ledger must be honest about what it can and cannot execute
# --------------------------------------------------------------------------- #

def test_every_mcp_category_is_modelled():
    mcp_categories = {
        "cors-credential-leak",
        "token-audience-confusion",
        "mcp-cross-tenant-disclosure",
        "mcp-scope-overreach",
        "mcp-consent-bypass",
    }
    assert mcp_categories <= set(available_categories())
    report = {c.category: c for c in coverage_report()}
    for cat in mcp_categories:
        assert report[cat].coverage is Coverage.MODELLED, cat
        assert report[cat].targets, f"{cat} claims modelled with no registered target"
    # The three live-system classes carry a recorded caveat; it is not silence.
    for cat in ("mcp-cross-tenant-disclosure", "mcp-scope-overreach",
                "mcp-consent-bypass"):
        assert report[cat].reason == LIVE_VALIDATION[cat]
        assert cat not in PROSE_ONLY


def test_every_objective_category_is_modelled_and_the_live_limit_is_named():
    summary = coverage_summary()
    assert summary["categories"] == 30
    assert summary["modelled"] == 30
    assert summary["prose_only"] == 0
    assert summary["unmodelled"] == 0
    assert len(summary["live_validation"]) == 3
    assert "not exhaustive" in summary["note"]


def test_coverage_cli_reports_full_model_coverage_with_the_live_caveat(capsys):
    from blackheart.cli import main

    rc = main(["coverage"])
    out = capsys.readouterr().out
    assert "30/30" in out
    assert "live validation not claimed" in out
    assert "live-validation caveat" in out
    assert rc == 0
