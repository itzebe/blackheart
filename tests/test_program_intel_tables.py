"""A published program policy is often a *rendered page*, and its rules are tables.

The failure this guards against is the one that matters most for eligibility: a
policy whose scope is a table was read as one glued token, so the scope came back
empty while the policy still reported itself verified, and a rewards table priced
by a header row priced nothing. Every assertion below is a fact the fixture page
actually publishes. Nothing here fetches the network.
"""

from __future__ import annotations

from blackheart.bounty.pricing import price_severity
from blackheart.program_intel import PolicyNormalizer, coerce_band, html_to_text
from blackheart.program_intel.policy import AssetClass, Band

# The shape of a real rendered policy page (a Freshdesk solution article): a scope
# table, a rewards table whose band sits above its amount cell, an ineligible list
# and a known-issues list.
POLICY_HTML = """
<html><body>
<div class="article">
  <p>TABLE OF CONTENTS Scope Severity &amp; Rewards Ineligible Reports
     Known Issues Rules How to Submit</p>

  <h2>Scope</h2>
  <p>Only assets explicitly listed below are eligible. A subdomain hosting a
     third-party service is out of scope.</p>
  <table>
    <tr><td>Asset</td><td>Status</td><td>Accepted Severities</td></tr>
    <tr><td>www.example.com</td><td>In scope</td><td>Critical High</td></tr>
    <tr><td>Third-party hosted services</td><td>Out of scope</td><td></td></tr>
    <tr><td>All other domains</td><td>Out of scope</td><td></td></tr>
  </table>

  <h2>Severity &amp; Rewards</h2>
  <p>Bounties are paid in BTC. Amounts are indicative.</p>
  <table>
    <tr><td><b>Critical</b></td></tr>
    <tr><td>$1,000+</td><td>Direct and immediate risk to users.</td></tr>
    <tr><td><b>High</b></td></tr>
    <tr><td>$100 &ndash; $500</td>
        <td>Read or modify highly sensitive data without authorization.</td></tr>
  </table>

  <h2>Ineligible Reports</h2>
  <ul>
    <li>Reports from AI-based scanners or automated tools without a live,
        working proof-of-concept</li>
    <li>Generic DDoS or rate-limiting issues</li>
  </ul>

  <h2>Known Issues</h2>
  <ul>
    <li>Sessions are not invalidated on password or email change</li>
    <li>Logout does not destroy other active sessions</li>
  </ul>

  <h2>Rules</h2>
  <ul><li>Do not disclose publicly before the bug has been fixed</li></ul>
</div>
</body></html>
"""


def _policy():
    return PolicyNormalizer().normalize(
        html_to_text(POLICY_HTML), program="example",
        source_url="https://help.example.com/policy",
    )


def test_a_table_row_is_read_as_cells_not_one_glued_token():
    text = html_to_text(POLICY_HTML)
    assert "www.example.com | In scope | Critical High" in text
    # A header row is not an asset and not a class rule.
    assert "Asset | Status | Accepted Severities" in text


def test_the_scope_table_names_the_in_scope_asset_and_the_excluded_ones():
    policy = _policy()
    assert policy.in_scope_assets() == ["www.example.com"]
    assert policy.out_of_scope_assets() == [
        "Third-party hosted services", "All other domains"]
    entry = next(e for e in policy.scope if e.asset == "www.example.com")
    assert entry.classification is AssetClass.IN_SCOPE
    assert entry.severity_notes == "Critical High"


def test_a_rewards_table_prices_the_band_above_the_amount_row():
    policy = _policy()
    assert policy.payouts["critical"] == "$1,000+"
    assert policy.payouts["high"] == "$100 \u2013 $500"
    for severity in ("critical", "high"):
        pricing = price_severity(policy, severity)
        assert pricing.recognised and pricing.reward_available is True, pricing.reason
    # A band the program never named is *unknown*, never "unpaid".
    assert price_severity(policy, "medium").reward_available is None


def test_an_ineligible_report_rule_is_a_restriction_not_a_payout_rule():
    policy = _policy()
    joined = " ".join(policy.testing_restrictions)
    assert "AI-based scanners" in joined
    assert "live, working proof-of-concept" in joined


def test_the_published_known_issues_are_kept():
    policy = _policy()
    joined = " ".join(policy.known_issues)
    assert "Sessions are not invalidated on password or email change" in joined


def test_a_band_word_is_matched_whole_so_prose_is_not_a_severity():
    # "below" contains "low"; reading it as a Low band invented a class rule and
    # a severity floor out of a prose sentence.
    assert coerce_band("below are eligible") is Band.UNKNOWN
    assert coerce_band("Critical") is Band.CRITICAL
    assert coerce_band("High severity") is Band.HIGH
    assert coerce_band("Highly sensitive") is Band.UNKNOWN


def test_a_policy_that_names_no_scope_is_an_uncertainty_not_an_empty_verified_scope():
    policy = PolicyNormalizer().normalize(
        "# Program\n\n## Rewards\nCritical: $1000\n", program="x",
        source_url="https://example.test/policy",
    )
    assert policy.scope == []
    assert any("no scope entry" in u for u in policy.uncertainties)
