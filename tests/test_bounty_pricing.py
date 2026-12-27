"""A program's own severity table decides whether it pays, not the operator.

The impact-to-severity step stays human. Everything after it -- does this program
recognise the severity, and does it pay for it -- is read from the published table,
and the table outranks any claim the record makes about it.
"""

from __future__ import annotations

from blackheart.bounty import Disposition, gate_candidate, sha256_text
from blackheart.bounty.gate import CandidateRecord
from blackheart.bounty.pricing import price_severity
from blackheart.program_intel.normalize import PolicyNormalizer

TABLE = """Acme Labs
In scope
- Vault
Rewards
| Severity | Reward |
|---|---|
| Critical | up to $50,000 |
| High | up to $10,000 |
| Medium | up to $2,000 |
| Low | not eligible |
Proof of concept required.
"""

FLOOR = """Acme Labs
In scope
- Vault
Minimum severity: medium
Rewards
Critical 50000
High 10000
Medium 2000
"""


def _policy(text: str = TABLE):
    return PolicyNormalizer().normalize(
        text, program="Acme", source_url="https://acme.example/scope",
        version="rev-1", retrieved_at="2026-01-01T00:00:00Z")


def test_a_paid_severity_is_priced_from_the_table():
    out = price_severity(_policy(), "high")
    assert out.recognised is True
    assert out.reward_available is True
    assert "10,000" in out.payout
    assert "pays high" in out.reason


def test_a_severity_the_table_refuses_is_not_payable():
    out = price_severity(_policy(), "low")
    assert out.recognised is True
    assert out.reward_available is False
    assert "not eligible" in out.evidence


def test_a_severity_the_table_never_names_is_not_recognised():
    out = price_severity(_policy(), "critical")
    assert out.recognised is True  # the table names it
    out = price_severity(_policy("""Acme Labs
In scope
- Vault
Rewards
High 10000
Medium 2000
"""), "critical")
    assert out.recognised is False
    assert out.reward_available is None


def test_a_band_below_the_programs_floor_is_not_payable():
    out = price_severity(_policy(FLOOR), "low")
    assert out.reward_available is False
    assert "minimum eligible severity" in out.reason


def test_no_severity_stated_cannot_be_priced():
    out = price_severity(_policy(), "")
    assert out.recognised is False
    assert out.reward_available is None
    assert "no severity stated" in out.reason


def test_info_is_not_a_bounty_severity():
    out = price_severity(_policy(), "info")
    assert out.recognised is False
    assert "not a bounty severity" in out.reason


# --------------------------------------------------------------------------- #
# The gate: the table outranks the record
# --------------------------------------------------------------------------- #
RECORD_POLICY = """Acme Labs
In scope
- Vault
Rewards
| Severity | Reward |
|---|---|
| High | up to $10,000 |
| Medium | up to $2,000 |
| Low | not eligible |
"""


def _record(**kw) -> CandidateRecord:
    base = dict(
        candidate_id="C-1", target="Vault", component="Vault",
        program="Acme", policy_url="https://acme.example/scope",
        policy_verified_at="2026-01-01T00:00:00Z", policy_revision="rev-1",
        policy_sha256=sha256_text(RECORD_POLICY), policy_text=RECORD_POLICY,
        in_scope_assets=["Vault"], out_of_scope_assets=[],
        severity_criteria={}, required_impact="drain the vault",
        reward_conditions="", demonstrated_impact="drain the vault",
        attacker_prerequisites=["unprivileged user"],
        reproduction_status="CONFIRMED", review_independence="INDEPENDENT_MODEL",
        reviewer="ollama:qwen", evidence_refs=["ev/run.txt"],
        root_cause="missing access check", affected_deployment="0xvault",
        deployment_verified=True,
        deployment_truth={"status": "SOURCE_VERIFIED", "address": "0x" + "1" * 40,
                          "chain_id": 1, "source_status": "verified",
                          "source_bound": True,
                          "runtime_binding": {"status": "EXACT", "bound": True}},
        asset_scope="in_scope", vulnerability_class="access-control",
        program_severity="high", impact_meets_policy=True, known_or_fixed=False,
        known_issue_check={"verdict": "NOVEL", "score": 0.0,
                           "reason": "screened; no documented issue matched"},
        duplicate_check="no public report", remediation_check="unfixed",
        reward_available=True, expected_payout="$10000",
        policy_sections=["Rewards > High"],
    )
    base.update(kw)
    return CandidateRecord(**base)


def test_the_table_refusal_outranks_an_asserted_reward():
    policy = _policy(RECORD_POLICY)
    out = gate_candidate(_record(
        program_severity="low", reward_available=True,
        policy_pricing=price_severity(policy, "low").to_dict()))
    assert out.disposition == Disposition.VALID_NOT_PAYABLE
    assert any("own table does not pay" in b for b in out.blockers)
    assert any("not eligible" in b for b in out.blockers)


def test_a_severity_the_table_does_not_name_is_not_submission_ready():
    policy = _policy(RECORD_POLICY)
    out = gate_candidate(_record(
        program_severity="critical",
        policy_pricing=price_severity(policy, "critical").to_dict()))
    assert out.disposition == Disposition.POTENTIALLY_PAYABLE
    assert any("does not name severity" in b for b in out.blockers)


def test_the_table_fills_a_silent_reward_claim():
    policy = _policy(RECORD_POLICY)
    out = gate_candidate(_record(
        reward_available=None, expected_payout="",
        policy_pricing=price_severity(policy, "high").to_dict()))
    assert out.disposition == Disposition.SUBMISSION_READY


def test_a_record_without_pricing_keeps_the_operator_stated_behaviour():
    out = gate_candidate(_record())
    assert out.disposition == Disposition.SUBMISSION_READY


ROUND_TABLE = """Acme Labs
In scope
- Vault
Rewards
- Critical: up to 100000 USD
- High: up to 25000 USD
- Medium: up to 5000 USD
- Low: up to 500 USD
"""


def test_a_round_thousand_payout_is_not_read_as_zero():
    """`0 usd` as a substring also matched `100000 usd`.

    Every program that pays round figures -- nearly all of them -- had its whole
    table read as "the program's table does not pay", so a Critical came back
    unpaid while the reason quoted the line that pays it. The zero marker has to
    be a whole figure.
    """
    policy = _policy(ROUND_TABLE)
    for band in ("critical", "high", "medium", "low"):
        out = price_severity(policy, band)
        assert out.reward_available is True, (band, out.reason)


def test_a_stated_zero_payout_is_still_unpaid():
    for line in ("Critical: $0", "Critical: 0 USD", "Critical: 0usd"):
        out = price_severity(_policy(
            "Acme Labs\nIn scope\n- Vault\nRewards\n" + line + "\n"), "critical")
        assert out.reward_available is False, (line, out.reason)
        assert "does not pay" in out.reason
