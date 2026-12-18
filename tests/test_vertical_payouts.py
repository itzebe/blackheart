"""A reward table captured as a vertical token stream is still the program's table.

Published pages flatten a severity/amount table into consecutive lines, so the
label became a "definition" and each figure a keyless payout. The gate then could
not price any severity, and a payable Medium was unassessable.
"""

from __future__ import annotations

from blackheart.bounty.pricing import price_severity
from blackheart.program_intel.normalize import PolicyNormalizer

TABLE = """GitHub Bug Bounty
Rewards
Critical
$10,000
$30,000+
High
$5,000
$20,000
Medium
$2,000
$7,500
Low
$250
$1,000
"""


def test_a_vertical_table_pairs_each_severity_with_its_amounts():
    policy = PolicyNormalizer().normalize(TABLE, program="github",
                                          source_url="https://example.test")
    assert policy.payouts["critical"] == "$10,000 / $30,000+"
    assert policy.payouts["medium"] == "$2,000 / $7,500"
    pricing = price_severity(policy, "medium")
    assert pricing.recognised is True
    assert pricing.reward_available is True


def test_prose_that_mentions_a_band_is_not_a_table_label():
    text = ("Critical vulnerabilities that let an attacker take over an account "
            "are eligible.\nThe reward is decided case by case.\n")
    policy = PolicyNormalizer().normalize(text, program="x",
                                          source_url="https://example.test")
    assert "critical" not in policy.payouts


def test_an_inline_amount_is_not_replaced_by_a_later_label():
    text = "Critical: $10,000\nCritical\n$1\n"
    policy = PolicyNormalizer().normalize(text, program="x",
                                          source_url="https://example.test")
    assert policy.payouts["critical"] == "$10,000"
