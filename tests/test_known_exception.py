"""A documented rule that names its own eligible case must not close that case.

The program's ineligible page mixes two kinds of entry: a statement that a
specific bug is already answered, and a *rule* that excludes a class while naming
the case that stays eligible. Only the program's own verbatim words can clear its
own rule, so a candidate can leave ``POSSIBLY_KNOWN`` only by quoting them.
"""

from __future__ import annotations

import hashlib

from blackheart.bounty.gate import CandidateRecord, gate
from blackheart.bounty.known_gate import (apply_known_issues,
                                          documented_exception,
                                          known_issue_screen)
from blackheart.program_intel.known import KnownIssue, KnownIssueCorpus

RULE_TEXT = (
    "[GitHub CLI] Tokens sent to the host you configured \u2014 The CLI sends your "
    "credentials to the host it is configured to talk to. Reports that a token is "
    "sent to a host it is configured for, or works against the API it was issued "
    "for, are working as designed. A report may be eligible if you can show a "
    "token being sent to a host it is not configured for, or to a host the command "
    "did not target."
)
POLICY_TEXT = "Rules of Engagement\n" + RULE_TEXT + "\n"
CITATION = ("A report may be eligible if you can show a token being sent to a host "
            "it is not configured for, or to a host the command did not target.")


def _corpus() -> KnownIssueCorpus:
    issue = KnownIssue(issue_id="K-rule", text=RULE_TEXT, category="credential-exposure")
    return KnownIssueCorpus(program="github", issues=[issue])


def _record(**over) -> CandidateRecord:
    base = dict(
        candidate_id="c1", target="cli/cli", component="GitHub CLI", program="github",
        in_scope_assets=["GitHub CLI"], out_of_scope_assets=[], exclusions=[],
        severity_criteria={"medium": "$2,000"}, attacker_prerequisites=["token set"],
        evidence_refs=["poc.sh"], policy_pricing={"medium": "$2,000"},
        policy_sections=["ineligible"], root_cause="pagination follows the Link host",
        demonstrated_impact="the token went to a host the command did not target",
        reproduction_status="REPRODUCED", vulnerability_class="credential-exposure",
        policy_url="https://bounty.github.com/rules",
        policy_verified_at="2026-12-18T00:00:00Z",
        policy_revision="retrieved 2026-12-18",
        policy_text=POLICY_TEXT,
        policy_sha256=hashlib.sha256(POLICY_TEXT.encode()).hexdigest(),
        asset_scope="in_scope",
        impact_meets_policy=True, program_severity="medium",
    )
    base.update(over)
    return CandidateRecord(**base)


def test_a_verbatim_eligibility_sentence_clears_the_rule():
    record = _record(policy_citation=CITATION)
    match = apply_known_issues(record, _corpus())
    assert known_issue_screen(record)[0] == "NOVEL"
    assert CITATION in match.reason


def test_a_paraphrase_is_not_a_citation():
    record = _record(policy_citation=(
        "a token sent to a host the command did not target may be eligible"))
    apply_known_issues(record, _corpus())
    assert known_issue_screen(record)[0] != "NOVEL"


def test_an_ineligible_clause_cannot_clear_anything():
    record = _record(policy_citation=(
        "Reports that a token is sent to a host it is configured for, or works "
        "against the API it was issued for, are working as designed."))
    apply_known_issues(record, _corpus())
    assert known_issue_screen(record)[0] == "KNOWN"


def test_an_absent_citation_keeps_the_rule_closed():
    record = _record()
    apply_known_issues(record, _corpus())
    assert known_issue_screen(record)[0] == "KNOWN"


def test_the_helper_rejects_a_citation_that_is_not_in_the_issue():
    issue = KnownIssue(issue_id="K-other", text="something else entirely")
    record = _record(policy_citation=CITATION)
    assert documented_exception(record, issue) is None


def test_the_gate_reaches_a_payable_assessment_on_the_quoted_exception():
    record = _record(policy_citation=CITATION, duplicate_check="searched, no strong match")
    apply_known_issues(record, _corpus())
    outcome = gate(record)
    assert outcome.disposition != "F_NOT_ASSESSED"
    assert outcome.disposition != "C_VALID_NOT_PAYABLE"
