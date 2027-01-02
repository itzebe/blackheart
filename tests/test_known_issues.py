"""The preflight must read a program's documents and exclude its known issues.

These tests pin the three properties the feature exists for:

  * only genuinely documented exclusions are extracted -- a scope bullet is never
    mistaken for a known issue;
  * a candidate that restates a documented issue is reported as known, and one
    that does not is not;
  * the exclusion reaches the bounty gate, so a known issue can never be called
    submission-ready, whatever its reproduction status.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from blackheart.bounty import CandidateRecord, Disposition, gate_candidate
from blackheart.bounty.known_gate import apply_known_issues
import blackheart.program_intel.known as known_mod
from blackheart.program_intel.preflight import (
    BLOCKED_NO_DOCUMENTS,
    BLOCKED_UNREACHABLE,
    READY,
    READY_NO_KNOWN_ISSUES,
    html_to_text,
    load_corpus,
    preflight,
)
from blackheart.program_intel.known import (
    KnownIssueCorpus,
    Verdict,
    extract_known_issues,
)

POLICY = """# Acme Bug Bounty

## Scope

- https://app.acme.test
- AcmeVault 0x1234

## Out of scope

- Self-XSS on any page
- Missing rate limit on the login endpoint
- Clickjacking on marketing pages

## Known issues

- Verbose error messages on /api/debug disclose stack traces (reported 2024, acknowledged)
- Session cookie missing SameSite flag on the legacy /v1 endpoints (fixed in v2.3)
- Open redirect on /login?next= (by design, used for onboarding)

## Severity

Critical: 9.0-10.0
"""


def _corpus(text: str = POLICY, program: str = "Acme") -> KnownIssueCorpus:
    corpus = KnownIssueCorpus(program=program)
    corpus.add_text(text, source_url="https://acme.test/security")
    return corpus


# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #

def test_extracts_every_documented_exclusion():
    issues = extract_known_issues(POLICY, source_url="https://acme.test/security")
    texts = [i.text for i in issues]
    assert "Self-XSS on any page" in texts
    assert "Missing rate limit on the login endpoint" in texts
    assert any("Open redirect on /login?next=" in t for t in texts)


def test_scope_bullets_are_not_known_issues():
    """A URL under "Scope" is an asset, not an exclusion."""
    texts = [i.text for i in extract_known_issues(POLICY)]
    assert not any(t.startswith("https://app.acme.test") for t in texts)
    assert not any("AcmeVault" in t for t in texts)


def test_section_ends_at_the_next_heading():
    text = "## Known issues\n- one real issue\n## Rewards\n- 1000 USD\n"
    texts = [i.text for i in extract_known_issues(text)]
    assert texts == ["one real issue"]


def test_a_known_issue_section_keeps_its_subsections():
    """Every `## item` under one `# Known issues` heading is an issue.

    Chainflip publishes its known issues this way; closing the section at the
    second subsection dropped all but the first.
    """
    text = (
        "# Known Issues and Deliberate Design Decisions\n\n"
        "This list is not exhaustive.\n\n"
        "## Boost risk model\n\n"
        "Boosted deposits are credited before the deposit is final.\n\n"
        "## External reorgs beyond safety margins\n\n"
        "A reorged transaction may be processed again.\n\n"
        "## KeyManager\n\n"
        "Zero-address keys and genesis governor rotation are deliberate.\n"
    )
    texts = [i.text for i in extract_known_issues(text)]
    assert any("Boosted deposits" in t for t in texts)
    assert any("reorged transaction" in t for t in texts)
    assert any("Zero-address keys" in t for t in texts)


def test_a_sibling_section_still_ends_the_known_issue_section():
    text = (
        "## Known issues\n\n"
        "### Alpha\n\nAlpha is accepted.\n\n"
        "### Beta\n\nBeta is accepted.\n\n"
        "## Rewards\n\n- 1000 USD\n"
    )
    texts = [i.text for i in extract_known_issues(text)]
    assert "Alpha is accepted." in texts
    assert "Beta is accepted." in texts
    assert not any("1000 USD" in t for t in texts)


def test_status_is_read_from_the_program_wording():
    by_text = {i.text: i.status for i in extract_known_issues(POLICY)}
    assert by_text["Session cookie missing SameSite flag on the legacy /v1 endpoints "
                   "(fixed in v2.3)"] == "fixed"
    assert by_text["Self-XSS on any page"] == "open"


def test_a_short_bullet_is_an_issue_not_a_heading():
    """A four-word bullet under a known section must survive, not open a heading."""
    text = "## Known issues\n- Out of scope: admin key rotation\n- Self-XSS anywhere\n"
    texts = [i.text for i in extract_known_issues(text)]
    assert texts == ["Out of scope: admin key rotation", "Self-XSS anywhere"]


def test_none_section_yields_no_issues():
    assert extract_known_issues("## Known issues\n- None\n") == []


def test_html_is_reduced_to_headings_and_text():
    html = ("<html><body><h2>Known issues</h2><ul>"
            "<li>Self-XSS on any page</li></ul><script>ignore()</script>"
            "<h2>Scope</h2><p>app.acme.test</p></body></html>")
    text = html_to_text(html)
    assert "## Known issues" in text
    assert "ignore()" not in text
    assert [i.text for i in extract_known_issues(text)] == ["Self-XSS on any page"]


# --------------------------------------------------------------------------- #
# A published register of accepted findings
# --------------------------------------------------------------------------- #

#: The shape a program's "known risks" page actually has: the page heading is
#: "Known risks", each entry is a link whose id, title, description and the
#: severity/status/category cells are all inline (so the reduction glues them
#: together), and the prose around the entries describes the register.
REGISTER = """<html><body>
<h1>Known risks</h1>
<nav><a href="/risks">Known risks</a><a href="/policy">How we disclose</a></nav>
<section>
<h2>Spending limits</h2>
<p>Spend authority granted outside the proposal process.</p>
<div>
<a href="/risks/v4-18"><span>V4-18</span><span>Spending-limit members are independent of multisig members</span><span>A spending limit can authorize anyone, including non-members. Removing a member does not remove their spending limits.</span><span>Not a defect</span><span>By design</span><span>Misconfiguration</span></a>
<a href="/risks/v4-22"><span>V4-22</span><span>The remover chooses who collects the rent when a spending limit is removed</span><span>Removing a spending limit sends the account balance to an account chosen by the remover.</span><span>Low</span><span>Accepted</span><span>Documented behavior</span></a>
</div>
<h3>Fixed before deployment</h3>
<table><tr><td>TOB-7</td><td>Multisig creation could be front-run by copying an unsigned create key.</td><td>High</td><td>Create key must sign.</td></tr></table>
</section>
<h1>Bug bounty</h1>
<h3>Duplicate reports</h3>
<p>b_i = 2^(R - r_i) / (2^R - 1)</p>
</body></html>"""


def _register_issues():
    return extract_known_issues(html_to_text(REGISTER), kind="known-issues")


def test_a_numbered_register_is_read_entry_by_entry():
    """Each numbered entry is one issue, not one issue per cell."""
    by_id = {i.text.split(":")[0]: i.text for i in _register_issues()}
    assert set(by_id) == {"V4-18", "V4-22", "TOB-7"}
    assert "Removing a member does not remove their spending limits" in by_id["V4-18"]
    assert "account chosen by the remover" in by_id["V4-22"]
    assert "Create key must sign" in by_id["TOB-7"]
    # The severity/status cells are not entries of their own.
    assert not any(t in {"High", "Low", "Accepted", "By design"} for t in by_id)


def test_the_prose_around_a_register_is_not_an_issue():
    texts = [i.text for i in _register_issues()]
    assert not any("Spend authority granted outside" in t for t in texts)


def test_a_process_section_is_not_a_known_issue_list():
    """"Duplicate reports" splits a reward; it does not document an issue."""
    texts = [i.text for i in _register_issues()]
    assert not any("2^(R" in t for t in texts)


def test_a_nav_link_does_not_open_a_section():
    """A plain "Known risks" link in the nav is not a section label."""
    text = "Known risks\nHow we disclose\n## Scope\n- app.acme.test\n"
    assert extract_known_issues(text) == []


def test_a_table_cell_containing_a_cue_does_not_open_a_section():
    """A cell that happens to say "de-duplicated" is not a heading."""
    text = ("## Fixes\nLowMembers sorted and de-duplicated first.\n"
            "- 1000 USD\n")
    assert extract_known_issues(text) == []


def test_a_restated_register_entry_is_known():
    """The corpus the register builds must catch a restatement of its headline."""
    corpus = KnownIssueCorpus(program="Acme")
    corpus.add_text(html_to_text(REGISTER), source_url="https://acme.test/risks",
                    kind="known-issues")
    match = corpus.match(
        "Spending-limit members are independent of multisig members"
    )
    assert match.verdict is Verdict.KNOWN
    assert match.issue is not None and match.issue.text.startswith("V4-18")


def test_a_register_entry_is_matched_on_its_headline_not_its_explanation():
    """A restatement is caught on the title, whatever the explanation says.

    The explanation printed beside an entry is context. Requiring a candidate to
    restate it too scored a verbatim title match at 0.42 -- below the review
    threshold -- so the match is computed on the headline.
    """
    corpus = KnownIssueCorpus(program="Acme")
    corpus.add_text(html_to_text(REGISTER), source_url="https://acme.test/risks",
                    kind="known-issues")
    assert corpus.match("The remover chooses who collects the rent when a "
                        "spending limit is removed").verdict is Verdict.KNOWN


def test_a_restated_headline_is_known_and_cites_the_entry():
    """A register entry restated in its own words is an exclusion, with its id."""
    corpus = KnownIssueCorpus(program="Acme")
    corpus.add_text(html_to_text(REGISTER), source_url="https://acme.test/risks",
                    kind="known-issues")
    for candidate, entry in (
        ("Spending-limit members are independent of multisig members", "V4-18"),
        ("The remover chooses who collects the rent when a spending limit is removed",
         "V4-22"),
        ("Multisig creation could be front-run by copying an unsigned create key",
         "TOB-7"),
    ):
        match = corpus.match(candidate)
        assert match.verdict is Verdict.KNOWN, candidate
        assert match.issue is not None and match.issue.text.startswith(entry)


def test_an_explanation_only_restatement_names_the_entry_it_may_be():
    """The headline is identity; the explanation is context.

    This candidate restates V4-18's *explanation* and not its title, so it is not
    ``KNOWN`` -- the conservative direction, because a false ``KNOWN`` suppresses
    a real bug. It is also not silent: the best match travels with the verdict, so
    a reviewer reads V4-18 before starting.
    """
    corpus = KnownIssueCorpus(program="Acme")
    corpus.add_text(html_to_text(REGISTER), source_url="https://acme.test/risks",
                    kind="known-issues")
    match = corpus.match(
        "A spending limit can authorize a non-member, and removing a member does "
        "not remove their spending limits"
    )
    assert match.verdict is not Verdict.KNOWN
    assert match.issue is not None and match.issue.text.startswith("V4-18")
    assert "V4-18" in match.reason or "K-" in match.reason


def test_a_compound_and_its_spaced_form_are_one_term():
    """A program writes "spending-limit" and "spending limit" on the same page."""
    from blackheart.program_intel.known import tokens

    assert "spending" in tokens("spending-limit") and "limit" in tokens("spending-limit")
    corpus = _corpus("## Known issues\n- Missing spending-limit check on withdraw\n")
    assert corpus.match("Missing spending limit check on withdraw").verdict is Verdict.KNOWN


def test_generic_words_alone_never_exclude():
    """Sharing "proposal", "execution" and "vault" is a review, not an exclusion."""
    corpus = _corpus(
        "## Known issues\n- Proposal execution does not check the vault balance\n")
    match = corpus.match(
        "A reentrancy in proposal execution lets a caller drain the vault")
    assert match.verdict is not Verdict.KNOWN


def test_an_issue_added_after_a_match_is_matched():
    """The term weights are recomputed when the corpus grows."""
    corpus = _corpus("## Known issues\n- alpha beta gamma\n")
    assert corpus.match("alpha beta gamma").verdict is Verdict.KNOWN
    corpus.add_text("## Known issues\n- delta epsilon zeta\n", source_url="u")
    assert corpus.match("delta epsilon zeta").verdict is Verdict.KNOWN


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("candidate,expected", [
    ("Self-XSS in the profile bio allows script execution", Verdict.KNOWN),
    ("Missing rate limit on the login endpoint allows brute force", Verdict.KNOWN),
    ("Open redirect on /login?next= enables phishing", Verdict.KNOWN),
    ("Rate limit missing on password reset", Verdict.POSSIBLY_KNOWN),
    ("Stored XSS in the comment field allows session theft", Verdict.NOVEL),
    ("SQL injection in the invoice export", Verdict.NOVEL),
])
def test_match_verdicts(candidate, expected):
    assert _corpus().match(candidate).verdict is expected


def test_narrow_class_is_excluded_whatever_the_page():
    """A program that excludes self-XSS excludes it everywhere."""
    match = _corpus().match("Self-XSS on the admin console")
    assert match.verdict is Verdict.KNOWN


def test_broad_class_alone_needs_review():
    """The same class on a different endpoint is a review, not an exclusion."""
    match = _corpus().match("Missing rate limit on the signup endpoint")
    assert match.verdict is Verdict.POSSIBLY_KNOWN


def test_empty_corpus_is_unverified_not_novel():
    match = KnownIssueCorpus(program="Empty").match("anything at all")
    assert match.verdict is Verdict.UNVERIFIED


def test_match_cites_the_issue_and_its_source():
    match = _corpus().match("Missing rate limit on the login endpoint")
    assert match.issue is not None
    assert match.issue.issue_id.startswith("K-")
    assert match.issue.source_url == "https://acme.test/security"


def test_corpus_roundtrip_preserves_issues_and_provenance(tmp_path):
    corpus = _corpus()
    path = corpus.save(tmp_path / "acme.json")
    loaded = KnownIssueCorpus.load(path)
    assert [i.issue_id for i in loaded.issues] == [i.issue_id for i in corpus.issues]
    assert loaded.sources[0]["source"] == "https://acme.test/security"
    assert loaded.summary()["issues"] == len(corpus.issues)


# --------------------------------------------------------------------------- #
# Preflight
# --------------------------------------------------------------------------- #

def test_preflight_reads_files_and_writes_a_corpus(tmp_path):
    doc = tmp_path / "policy.md"
    doc.write_text(POLICY)
    report = preflight("Acme", [str(doc)], root=tmp_path / "corpora")
    assert report.state == READY
    assert report.ready
    assert len(report.issues) >= 6
    assert (tmp_path / "corpora" / "acme.json").is_file()
    assert report.documents[0].sha256 == hashlib.sha256(
        POLICY.encode()).hexdigest()


def test_preflight_without_documents_is_blocked(tmp_path):
    report = preflight("Acme", [], root=tmp_path)
    assert report.state == BLOCKED_NO_DOCUMENTS
    assert not report.ready
    assert report.gaps


def test_preflight_with_only_unreachable_documents_is_blocked(tmp_path):
    report = preflight("Acme", [str(tmp_path / "missing.md")], root=tmp_path)
    assert report.state == BLOCKED_UNREACHABLE
    assert not report.ready
    assert "no such file" in report.documents[0].error


def test_preflight_with_no_recognised_section_says_so(tmp_path):
    doc = tmp_path / "policy.md"
    doc.write_text("# Acme\n\n## Scope\n- app.acme.test\n")
    report = preflight("Acme", [str(doc)], root=tmp_path)
    assert report.state == READY_NO_KNOWN_ISSUES
    assert report.ready
    assert any("no known-issue section" in gap for gap in report.gaps)


def test_operator_can_state_an_issue_directly(tmp_path):
    doc = tmp_path / "policy.md"
    doc.write_text("# Acme\n\n## Scope\n- app.acme.test\n")
    report = preflight("Acme", [str(doc)], root=tmp_path,
                          extra_issues=["Reflected XSS in the search box"])
    assert [i.text for i in report.issues] == ["Reflected XSS in the search box"]


def test_load_corpus_by_program_name(tmp_path):
    doc = tmp_path / "policy.md"
    doc.write_text(POLICY)
    preflight("Acme", [str(doc)], root=tmp_path)
    corpus = load_corpus("Acme", root=tmp_path)
    assert corpus is not None and len(corpus) >= 6
    assert load_corpus("Nothing", root=tmp_path) is None


# --------------------------------------------------------------------------- #
# Gate integration
# --------------------------------------------------------------------------- #

def _record(**overrides) -> CandidateRecord:
    text = "Acme policy: in scope app.acme.test"
    base = dict(
        candidate_id="CAND-1",
        target="acme",
        component="app.acme.test",
        program="Acme",
        policy_url="https://acme.test/security",
        policy_verified_at="2026-12-01T00:00:00+00:00",
        policy_sha256=hashlib.sha256(text.encode()).hexdigest(),
        policy_text=text,
        asset_scope="in_scope",
        vulnerability_class="rate-limit",
        root_cause="no rate limit on the login endpoint allows password guessing",
        demonstrated_impact="credential stuffing",
        reproduction_status="CONFIRMED", review_independence="INDEPENDENT_MODEL", reviewer="ollama:qwen",
        evidence_refs=["evidence-1"],
        deployment_verified=True,
        impact_meets_policy=True,
        program_severity="medium",
        reward_available=True,
        policy_sections=["Scope > In scope"],
    )
    base.update(overrides)
    return CandidateRecord(**base)


def test_known_issue_blocks_submission():
    record = _record()
    match = apply_known_issues(record, _corpus())
    assert match.verdict is Verdict.KNOWN
    assert record.known_or_fixed is True
    assert record.known_issue_check["verdict"] == "KNOWN"
    assert "documented known issue" in record.duplicate_check
    out = gate_candidate(record)
    assert out.disposition == Disposition.VALID_NOT_PAYABLE
    assert any("already known" in b for b in out.blockers)


def test_known_issue_blocks_before_reproduction_effort():
    """No reproduction is needed to exclude what the program already documents."""
    record = _record(reproduction_status="NOT_REPRODUCED", evidence_refs=[])
    apply_known_issues(record, _corpus())
    out = gate_candidate(record)
    assert out.disposition == Disposition.VALID_NOT_PAYABLE
    assert any("already known" in b for b in out.blockers)


def test_novel_candidate_is_not_marked_known():
    record = _record(vulnerability_class="sqli",
                     root_cause="sql injection in the invoice export",
                     demonstrated_impact="database read")
    match = apply_known_issues(record, _corpus())
    assert match.verdict is Verdict.NOVEL
    assert record.known_or_fixed is None
    assert record.known_issue_check["verdict"] == "NOVEL"
    assert record.duplicate_check == ""


def test_operator_duplicate_evidence_is_never_overwritten():
    record = _record(duplicate_check="checked by hand: no public report")
    apply_known_issues(record, _corpus())
    assert record.duplicate_check == "checked by hand: no public report"


def test_missing_corpus_is_reported_unverified():
    record = _record()
    match = apply_known_issues(record, None)
    assert match.verdict is Verdict.UNVERIFIED
    assert record.known_or_fixed is None
    assert record.known_issue_check["verdict"] == "UNVERIFIED"


def test_an_absent_screen_is_missing_not_novel():
    from blackheart.bounty.known_gate import known_issue_screen

    record = _record()
    verdict, reason = known_issue_screen(record)
    assert verdict == "MISSING"
    assert "preflight" in reason


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def test_cli_preflight_then_check_and_screen(tmp_path, capsys):
    from blackheart.cli import main

    doc = tmp_path / "policy.md"
    doc.write_text(POLICY)
    root = tmp_path / "corpora"

    assert main(["preflight", "--program", "Acme", "--doc", str(doc),
                 "--root", str(root)]) == 0
    out = capsys.readouterr().out
    assert "READY" in out and "Known issues excluded" in out

    assert main(["known-issues", "--program", "Acme", "--root", str(root),
                 "check", "--text", "Self-XSS on the settings page"]) == 1
    assert "KNOWN" in capsys.readouterr().out

    assert main(["known-issues", "--program", "Acme", "--root", str(root),
                 "check", "--text", "SQL injection in the export"]) == 0

    hypotheses = tmp_path / "hypotheses.txt"
    hypotheses.write_text("Self-XSS on the settings page\n"
                          "IDOR in the invoice download\n")
    assert main(["known-issues", "--program", "Acme", "--root", str(root),
                 "screen", "--file", str(hypotheses)]) == 1
    out = capsys.readouterr().out
    assert "EXCLUDE" in out and "Self-XSS" in out
    assert "IDOR" not in out


def test_cli_preflight_blocked_exits_two(tmp_path, capsys):
    from blackheart.cli import main

    assert main(["preflight", "--program", "Acme", "--root", str(tmp_path)]) == 2
    assert "BLOCKED_NO_DOCUMENTS" in capsys.readouterr().err


def test_cli_gate_reports_known_issue_payload(tmp_path, capsys):
    from blackheart.cli import main

    doc = tmp_path / "policy.md"
    doc.write_text(POLICY)
    root = tmp_path / "corpora"
    main(["preflight", "--program", "Acme", "--doc", str(doc), "--root", str(root)])

    record = tmp_path / "cand.json"
    record.write_text(json.dumps({
        "candidate_id": "CAND-1", "target": "acme", "component": "app.acme.test",
        "vulnerability_class": "rate-limit",
        "root_cause": "no rate limit on the login endpoint",
    }))
    capsys.readouterr()
    main(["bounty", "--dir", str(tmp_path / "bounty"), "gate",
          "--record", str(record), "--known-issues", "Acme",
          "--known-issues-root", str(root)])
    payload = json.loads(capsys.readouterr().out)
    assert payload["known_issues"]["verdict"] == "KNOWN"


def test_cli_gate_without_a_known_screen_fails_closed(tmp_path, capsys):
    from blackheart.cli import main

    record = tmp_path / "cand.json"
    record.write_text(json.dumps(_record().to_dict()))
    rc = main(["bounty", "--dir", str(tmp_path / "bounty"), "gate",
               "--record", str(record)])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 2
    assert payload["disposition"] == "F_NOT_ASSESSED"
    assert "known-issue" in captured.err


def test_cli_gate_without_corpus_fails_closed(tmp_path, capsys):
    from blackheart.cli import main

    record = tmp_path / "cand.json"
    record.write_text(json.dumps({"candidate_id": "C", "target": "t"}))
    assert main(["bounty", "--dir", str(tmp_path / "bounty"), "gate",
                 "--record", str(record), "--known-issues", "Nothing",
                 "--known-issues-root", str(tmp_path)]) == 2
    assert "run `blackheart preflight` first" in capsys.readouterr().err


def test_thresholds_are_ordered():
    assert known_mod.POSSIBLY_THRESHOLD < known_mod.KNOWN_THRESHOLD


# --------------------------------------------------------------------------- #
# An audit's findings are a register, and its heading is plain text
# --------------------------------------------------------------------------- #

#: The three shapes the four Squads v4 auditors print, reduced the way a PDF
#: reduction leaves them: no markdown markers, titles glued to their cells, and
#: the id either leading the row or printed inside the body.
NEODYME_AUDIT = """Security Audit - Acme Multisig v4

4 Findings

ND-SQD1-M1 - Remove Any Spending Limit
Severity Impact Affected Component Status
Medium Anyone can remove spending limits from all squads and obtain the rent.
Config Transaction Execute Resolved

ND-SQD1-I3 - TransactionMessage Not Validated
Severity Impact Affected Component Status
Info Unexecutable Proposals Transaction Validation Resolved
Users are able to create Vault Tx or Batch Tx that contain bogus messages.
"""

CERTORA_AUDIT = """Security Audit - Acme

Main Issues Discovered

SQ-001 - Unintended Signer delegation in execute_message
In the typical Solana access control model the privileges of each account are
abstracted to Signer and Writable privileges.

SQ-002 - Lack of account validation past function boundaries in realloc_if_needed
The function realloc_if_needed is responsible for reallocating the account.
"""

TOB_AUDIT = """Squads Security Assessment

Detailed Findings

1. Reliance on vulnerable dependencies
Severity: Undetermined Difficulty: Undetermined
Type: Patching Finding ID: TOB-SQUADS-1
Target:Cargo.lock

2. Attacker can front-run multisig creation transaction
Severity: High Difficulty: High
Type: Access Controls Finding ID: TOB-SQUADS-7

Exploit Scenario
1. Alice, a user of Acme, tries to create a multisig.
2. Eve creates the multisig first.
3. Alice's transaction fails.

A. Vulnerability Categories
SC001 Data Validation
SC002 Auditing and Logging
"""

#: A GitBook-published audit summary: the register is a markdown table, the ids
#: carry no hyphen (``N9``), and the heading qualifies itself ("and their
#: status"). All three defeated the extractor, which reported zero issues for a
#: page listing twenty-three -- the false clean this fixture exists to prevent.
MINARA_AUDIT = """# Security audit (SlowMist)

## Findings and their status

| No. | Finding                                                              | Severity   | Status       |
| --- | -------------------------------------------------------------------- | ---------- | ------------ |
| N9  | Purchased token did not match the token shown in the AI trade dialog | Critical   | Fixed        |
| N3  | Login verification code could be brute-forced                        | High       | Fixed        |
| N19 | Missing X-Frame-Options header                                       | Suggestion | Acknowledged |
| N23 | CORS allowed requests from any origin                                | Suggestion | Acknowledged |

## What was tested

SlowMist tested Minara from an attacker's point of view.
"""

#: A table under a findings heading whose columns carry no id: the first column
#: is prose and must not become a fenced-off "known issue".
MINARA_TABLE_NO_ID = """## Findings and their status

| Observation                                     | Severity | Status |
| ----------------------------------------------- | -------- | ------ |
| Token mismatch in the AI trade dialog           | Critical | Fixed  |
"""


def test_an_audit_register_is_read_from_its_plain_text_heading():
    issues = extract_known_issues(NEODYME_AUDIT, kind="audit")
    ids = [issue.text.split(":")[0] for issue in issues]
    assert ids == ["ND-SQD1-M1", "ND-SQD1-I3"]
    assert "Remove Any Spending Limit" in issues[0].text


def test_a_glued_title_keeps_more_than_one_word():
    """``TransactionMessage Not Validated`` must not reduce to ``Transaction``.

    A one-word identity made every candidate that mentioned "transaction" a
    restatement of this issue.
    """
    issues = extract_known_issues(NEODYME_AUDIT, kind="audit")
    needle = issues[1].match_tokens
    assert len(needle) >= 2
    assert "transactionmessage" in needle
    assert "validated" in needle


def test_a_certora_register_is_read():
    issues = extract_known_issues(CERTORA_AUDIT, kind="audit")
    assert [issue.text.split(":")[0] for issue in issues] == ["SQ-001", "SQ-002"]


def test_a_numbered_finding_is_read_and_an_exploit_scenario_is_not():
    issues = extract_known_issues(TOB_AUDIT, kind="audit")
    titles = [issue.text.split(" \u2014 ")[0] for issue in issues]
    assert any("front-run" in title for title in titles)
    # A numbered exploit step is not a finding: its next line is another step,
    # not the severity line every finding prints under its title.
    assert not any("Alice, a user" in title for title in titles)


def test_a_taxonomy_heading_does_not_open_a_corpus():
    issues = extract_known_issues(TOB_AUDIT, kind="audit")
    assert not any("SC001" in issue.text for issue in issues)


def test_a_policy_findings_heading_is_not_a_known_issue_register():
    """Only an audit is read this way; in a policy, "Findings" is not a register."""
    text = "# Policy\n\n## Findings\n\n- A reflected XSS in the search box.\n"
    assert extract_known_issues(text, kind="policy") == []


def test_a_code_range_marker_is_not_a_finding_id():
    text = "4 Findings\n\nL21C5-L37C6 Relevant Code\nimpl Config {\n"
    assert extract_known_issues(text, kind="audit") == []


def test_a_table_register_with_a_qualified_heading_is_read():
    """A GitBook findings table is a register: heading, table row, hyphen-less id.

    Three defects stacked here and each alone produced zero issues: the heading
    matcher required the line to *end* at "findings", the register is a markdown
    table, and ``N9`` has no hyphen for the id pattern. The audit listed 23
    findings and the extractor reported none, which is a false clean -- the one
    outcome a known-issue corpus must never produce.
    """
    issues = extract_known_issues(MINARA_AUDIT, kind="audit")
    assert [issue.text.split(":")[0] for issue in issues] == ["N9", "N3", "N19", "N23"]


def test_a_table_row_keeps_its_title_and_its_status():
    issues = extract_known_issues(MINARA_AUDIT, kind="audit")
    by_id = {issue.text.split(":")[0]: issue for issue in issues}
    assert "Purchased token did not match" in by_id["N9"].text
    assert by_id["N9"].status == "fixed"
    assert by_id["N23"].status == "acknowledged"


def test_a_findings_table_without_an_id_column_is_not_a_register():
    """Without an id column the first cell is prose, not an identity.

    Taking it as an id would fence off a whole row of wording and exclude a
    candidate that merely shares its words -- the opposite failure, and a worse
    one to debug.
    """
    assert extract_known_issues(MINARA_TABLE_NO_ID, kind="audit") == []


#: Exponent's own auditors, reduced exactly as the PDF reduction leaves them.
#: Measured on the real corpus: 24 published reports produced 14 known issues,
#: all from the one Certora report, because each vendor prints the register and
#: the entry in a shape the extractor did not know. OffsideLabs numbers its
#: findings as subsections ("4.1 Title") with the severity on the next line;
#: OtterSec opens with a page-numbered or em-dashed heading ("Findings 5",
#: "03 — Findings") and prints a bare id with the severity under it; Sec3 opens
#: "Findings in Detail" or a three-column "Issue Impact Status" table and
#: brackets its id ("[M-01] Title").
OFFSIDE_AUDIT = """Exponent Core Audit

Findings

4.1 IncorrectPT/SYBalanceManagementinsell_yt/buy_ytInstructions
Severity:Critical Status:Fixed
The PT/SY balance is managed incorrectly.

4.2 PotentialOverflowIssueintrade_pt::handlerSanityCheck
Severity:High Status:Fixed
The handler can overflow on a large trade.
"""

OTTERSEC_AUDIT = """Exponent Finance Audit

Findings 5

03 — Findings

Overall, we reported 22 findings.

04 — Vulnerabilities

IDID SeveritySeverity StatusStatus DescriptionDescription
OS-EXF-ADV-00
CRITICALCRITICAL RESOLVEDRESOLVED
CollectTreasuryInterest and CollectInterest do not verify that the
sy_program provided matches the expected program in the vault.

OS-EXF-ADV-01
HIGHHIGH RESOLVEDRESOLVED
SY balance fee accounting error in the vault.
"""

SEC3_DETAIL = """Sec3 Report

Findings in Detail

EXPONENT_CORE_SIMPLE
[M-01] Emission rewards accrue incorrectly in emergency mode
Identified in commit 2d6bbaf.
WithdrawYt can still be executed in emergency mode.
"""

SEC3_SUMMARY = """Sec3 Report

Result Overview

Issue Impact Status
EXPONENT_CORE_SIMPLE
[M-01]Emissionrewardsaccrueincorrectlyinemergencymode Medium Resolved
[L-01]Redundant RemoveVaultEmission action Low Acknowledged
"""


def test_a_subsection_numbered_finding_is_read():
    """OffsideLabs numbers the register "4.1", and the severity line follows."""
    issues = extract_known_issues(OFFSIDE_AUDIT, kind="audit")
    assert [issue.text.split()[0] for issue in issues] == [
        "IncorrectPT/SYBalanceManagementinsell_yt/buy_ytInstructions",
        "PotentialOverflowIssueintrade_pt::handlerSanityCheck",
    ]
    assert issues[0].status == "fixed"


def test_a_page_numbered_or_em_dashed_heading_opens_the_register():
    """OtterSec prints "Findings 5", "03 — Findings" and a bare id per entry.

    The heading had to *end* at "findings", so a page number or an em dash
    defeated it, and the id line matches neither the numbered nor the
    id-and-title shape.
    """
    issues = extract_known_issues(OTTERSEC_AUDIT, kind="audit")
    # the id leads the text as "ID: description", as every register entry does
    assert [issue.text.split()[0].rstrip(":") for issue in issues] == [
        "OS-EXF-ADV-00",
        "OS-EXF-ADV-01",
    ]
    # the cell-boundary restoration splits camel-case, so match the wording
    assert "sy_program" in issues[0].text and "Collect" in issues[0].text
    # the corpus normalises "Resolved" to its own vocabulary
    assert issues[0].status == "fixed"


def test_a_bracketed_audit_id_is_read_with_its_severity_inline():
    """Sec3 brackets the id; the summary table prints the severity on the line."""
    issues = extract_known_issues(SEC3_SUMMARY, kind="audit")
    by_id = {issue.text.split(":")[0]: issue for issue in issues}
    assert set(by_id) == {"[M-01]", "[L-01]"}
    assert by_id["[M-01]"].status == "fixed"
    assert by_id["[L-01]"].status == "acknowledged"
    # The severity label is dropped (every Medium finding would share the token);
    # the status is kept, because the corpus reports it.
    assert "Medium" not in by_id["[M-01]"].text
    assert "Resolved" in by_id["[M-01]"].text


def test_a_bracketed_id_reads_from_a_findings_in_detail_heading():
    issues = extract_known_issues(SEC3_DETAIL, kind="audit")
    assert [issue.text.split(":")[0] for issue in issues] == ["[M-01]"]
    assert "emergency mode" in issues[0].text


def test_a_severity_line_is_not_folded_into_the_entry():
    """The doubled severity cell a PDF leaves ("CRITICALCRITICAL RESOLVED") is
    metadata, not wording: folding it in would put "criticalcritical" into the
    match tokens of every entry and blur a real duplicate."""
    issues = extract_known_issues(OTTERSEC_AUDIT, kind="audit")
    assert all("CRITICALCRITICAL" not in issue.text for issue in issues)
    # the severity label itself is not wording either; the status is.
    assert all("CRITICAL" not in issue.text for issue in issues)
    assert all("RESOLVED" in issue.text for issue in issues)


def test_a_single_word_title_never_reads_as_known():
    """A one-word identity is not evidence of a duplicate.

    It used to score 1.00 against any candidate containing that word, which is
    the one direction that must never happen: a novel finding suppressed.
    """
    corpus = KnownIssueCorpus(program="acme")
    corpus.add_text("4 Findings\n\nSQ-001 - Transaction\nSeverity: Info\n",
                    kind="audit")
    assert corpus.issues
    assert corpus.match("A transaction is replayed across two chains").verdict != Verdict.KNOWN


# -- a document that is not text is refused, not "read" --------------------- #

def test_a_pdf_is_refused_rather_than_recorded_as_read(tmp_path):
    """A PDF decoded as UTF-8 would give the corpus noise and report a read."""
    from blackheart.program_intel import preflight as pf

    pdf = tmp_path / "audit.pdf"
    pdf.write_bytes(b"%PDF-1.7\n" + b"\x00\x01\x02binary body" * 50)
    doc = pf.read_document(str(pdf), kind="audit")
    assert not doc.ok
    assert "PDF" in (doc.error or "")
    assert doc.chars == 0


def test_a_binary_file_is_refused_with_its_reason(tmp_path):
    from blackheart.program_intel import preflight as pf

    blob = tmp_path / "report.bin"
    blob.write_bytes(b"\xff\xfe\x00\x00" * 500)
    doc = pf.read_document(str(blob), kind="audit")
    assert not doc.ok
    assert "not text" in (doc.error or "")


def test_a_text_response_over_http_is_read_and_a_pdf_is_refused(monkeypatch):
    """The fetched body is checked too: a URL that serves a PDF is not a read."""
    import io
    import types

    from blackheart.program_intel import preflight as pf

    class _Response(io.BytesIO):
        def __init__(self, body: bytes, content_type: str) -> None:
            super().__init__(body)
            self.headers = types.SimpleNamespace(
                get_content_charset=lambda: "utf-8",
                get_content_type=lambda: content_type,
            )

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(pf.urllib.request, "urlopen",
                        lambda request, timeout=0: _Response(b"policy text", "text/plain"))
    assert pf._fetch("https://example.test/policy", 5) == "policy text"

    monkeypatch.setattr(pf.urllib.request, "urlopen",
                        lambda request, timeout=0: _Response(b"%PDF-1.7", "application/pdf"))
    with pytest.raises(ValueError, match="PDF"):
        pf._fetch("https://example.test/audit.pdf", 5)


def test_a_preflight_with_only_an_unreadable_document_is_blocked(tmp_path):
    from blackheart.program_intel.preflight import preflight

    pdf = tmp_path / "audit.pdf"
    pdf.write_bytes(b"%PDF-1.7\n" + b"\x00" * 200)
    report = preflight("Acme", [str(pdf)], root=tmp_path / "corpus", save=False)
    assert report.state != "READY"
    assert any("PDF" in (doc.error or "") for doc in report.documents)


#: The shape Onyx publishes: an unmarked "Out of Scope:" heading, its items, and
#: then the next unmarked headings of the same page. A section opened by an
#: unmarked heading has no level, so without a boundary the examinable items were
#: followed by Disclosure Process, Eligibility and Rules of Engagement and every
#: paragraph on the page became a "known issue".
ONYX_SHAPE = """\
Out of Scope:
Vulnerabilities in third-party contracts built on top of Onyx.

Issues that require admin key ownership.

Disclosure Process
All vulnerability disclosures should be submitted to info@onyx.org promptly.

Eligibility
Requirements
"""

#: A heading that wraps across two lines. Read line by line it is neither a cue
#: nor a heading, so the register never opened and its items were lost.
WRAPPED_HEADING = """\
Out-of-scope
items include:
Vulnerabilities in third-party contracts built on top of Onyx.

Issues that require admin key ownership.
"""


def test_an_unmarked_heading_closes_the_previous_unmarked_section():
    issues = extract_known_issues(ONYX_SHAPE, kind="policy")
    texts = [issue.text for issue in issues]
    assert len(texts) == 2, texts
    assert any("third-party contracts" in t for t in texts)
    assert any("admin key ownership" in t for t in texts)
    # The prose after the next heading is not an exclusion of anything.
    assert not any("should be submitted" in t for t in texts)
    assert not any(t.strip() in {"Eligibility", "Requirements"} for t in texts)


def test_a_heading_wrapped_across_two_lines_still_opens_the_register():
    issues = extract_known_issues(WRAPPED_HEADING, kind="policy")
    texts = [issue.text for issue in issues]
    assert len(texts) == 2, texts
    assert any("third-party contracts" in t for t in texts)
    assert any("admin key ownership" in t for t in texts)


def test_a_bulletless_register_of_short_titles_keeps_every_entry():
    """A register with no prose to bound it must not close on its own entries.

    Bounding a section at the next unmarked heading is what stops a policy page's
    prose being read as exclusions, but a list of short titles looks exactly like
    a run of headings. Without this the whole list was dropped, and a documented
    exclusion then screened as novel.
    """
    text = (
        "Known issues:\n"
        "Reentrancy In Withdraw\n"
        "Unbounded Fee Setter\n"
        "Missing Access Control\n"
    )
    issues = extract_known_issues(text, kind="policy")
    assert [issue.text for issue in issues] == [
        "Reentrancy In Withdraw",
        "Unbounded Fee Setter",
        "Missing Access Control",
    ]


#: A PDF-reduced audit that numbers each finding by its own section and prints
#: its severity/status underneath, with no register heading left standing. This
#: is the shape every BlockSec report has; the extractor read it as *zero*
#: findings, which is the worst possible answer for a corpus.
BLOCKSEC_SHAPE = """\
Contents
1 Introduction 1
1.1 About Target Contracts . . . . . . . . . . . . . . . . . . . . . . . . . . . . . 1
2.1.1 Potential DoS in function batch_withdraw() . . . . . . . . . . . . . . 4
2.1.2 Lack of minimum value check in function deposit() . . . . . . . . . . 6
2.3.1 Potential centralization risk . . . . . . . . . . . . . . . . . . . . . . . . . 16

Chapter 2 Findings 4
1 Potential DoS in function batch_withdraw() DeFi Security Confirmed
2 Low Lack of minimum value check in function deposit() DeFi Security Confirmed
3 - Potential centralization risk Note -

The details are provided in the following sections.
2.1 DeFi Security
2.1.1 Potential DoS in function batch_withdraw()
Severity Low
Status Confirmed
Introduced by Version 1
Description The batch_withdraw() function is invoked by a privileged role.

2.1.2 Lack of minimum value check in function deposit()
Severity Low
Status Confirmed
Description deposit() accepts a zero amount.

2.3 Notes
2.3.1 Potential centralization risk
Introduced by Version 1
Description privileged roles can set parameters.
"""


def test_a_pdf_audit_numbered_by_section_is_read_without_a_register_heading():
    """The register heading may not survive the PDF reduction; the entries do.

    Requiring the severity/status label on the *immediately* following line is
    what separates a finding from its two lookalikes: the table of contents
    repeats the identical numbered title, and a parent section ("2.1 DeFi
    Security") is followed by its own first child instead of by metadata.
    """
    issues = extract_known_issues(BLOCKSEC_SHAPE, kind="audit")
    texts = [issue.text for issue in issues]
    assert len(texts) == 3, texts
    assert "Potential DoS in function batch_withdraw()" in texts
    assert "Lack of minimum value check in function deposit()" in texts
    assert "Potential centralization risk" in texts
    # A parent section is a container, not a finding.
    assert "DeFi Security" not in texts
    assert "Notes" not in texts
    # Nor is a page number or a dotted contents line an entry.
    assert not any("..." in t for t in texts)


def test_a_numbered_section_without_a_status_label_is_not_a_finding():
    """Precision: numbering alone never makes a line a documented issue.

    Any document with numbered sections would otherwise contribute its whole
    structure to the corpus, and a corpus of structure excludes everything.
    """
    text = (
        "2.1 DeFi Security\n"
        "2.1.1 Some Internal Helper\n"
        "Description this section explains a helper.\n"
        "2.1.2 Another Helper\n"
        "Description this section explains another helper.\n"
    )
    assert extract_known_issues(text, kind="audit") == []


def test_the_structured_form_is_read_only_for_an_audit_document():
    """In a policy, a numbered section is never a register of findings."""
    assert extract_known_issues(BLOCKSEC_SHAPE, kind="policy") == []


def test_each_document_gets_its_own_kind(tmp_path):
    """A policy and an audit are read in one call, and each must be labelled.

    One kind for every document labelled the audit "policy", so its findings were
    never extracted -- the corpus silently missed them.
    """
    policy = tmp_path / "policy.txt"
    policy.write_text(
        "## Known issues\n- Reentrancy in the withdraw path\n", encoding="utf-8")
    audit = tmp_path / "audit.txt"
    audit.write_text(BLOCKSEC_SHAPE, encoding="utf-8")

    report = preflight(
        "acme",
        [str(policy), str(audit)],
        root=str(tmp_path),
        kind=["policy", "audit"],
    )
    assert [d.kind for d in report.documents] == ["policy", "audit"]
    texts = [issue.text for issue in report.corpus.issues]
    assert "Reentrancy in the withdraw path" in texts
    assert "Potential DoS in function batch_withdraw()" in texts


def test_a_kind_count_that_does_not_match_the_documents_is_refused(tmp_path):
    policy = tmp_path / "policy.txt"
    policy.write_text("## Known issues\n- Reentrancy in the withdraw path\n",
                      encoding="utf-8")
    with pytest.raises(ValueError, match="kind"):
        preflight("acme", [str(policy)], root=str(tmp_path),
                  kind=["policy", "audit"])


def test_a_section_numbered_findings_heading_opens_the_register():
    """A vendor numbers its sections, and a number is also a list bullet.

    The opener required a line that is not a bullet, so `4. Findings` was
    swallowed and the whole report read as having no findings -- 17 of 24 real
    reports contributed nothing for this reason or a sibling of it.
    """
    text = (
        "4. Findings\n"
        "H01: Misinterpreted total_aum_diff sign in reserves check will allow\n"
        "manager to bypass reserves threshold and deploy all vault reserves\n"
        "IMPACT\nLow Medium High\nLIKELIHOOD\nLow Medium High\n"
        "SEVERITY\nHigh\nSTATUS\nResolved\n"
    )
    issues = extract_known_issues(text, kind="audit")
    assert len(issues) == 1, [i.text for i in issues]
    assert issues[0].text.startswith("H01"), issues[0].text


def test_an_id_at_the_head_of_the_title_needs_no_hyphen():
    """Adevar Labs writes `H01: Title`; the id pattern demanded a hyphen."""
    text = (
        "## Findings\n"
        "M02: Returns to reserves can be incorrectly blocked\n"
        "IMPACT\nLow Medium High\nSEVERITY\nMedium\nSTATUS\nResolved\n"
    )
    issues = extract_known_issues(text, kind="audit")
    assert len(issues) == 1, [i.text for i in issues]
    assert issues[0].text.startswith("M02"), issues[0].text


def test_an_id_above_a_wrapped_title_reads_from_its_severity_status_line():
    """Accretion Labs prints the id alone, the title wrapped, then `LOW ACKNOWLEDGED`."""
    text = (
        "Findings\n"
        "ACC-L6\n"
        "CPI pipeline reverts cause sustained\n"
        "user-instruction DoS once the ALT goes stale\n"
        "LOW ACKNOWLEDGED\n"
        "Description\n"
        "modify_market lets an admin replace the table.\n"
    )
    issues = extract_known_issues(text, kind="audit")
    assert len(issues) == 1, [i.text for i in issues]
    assert issues[0].text.startswith("ACC-L6"), issues[0].text
    assert "CPI pipeline reverts" in issues[0].text, issues[0].text


def test_a_wrapped_heading_finds_its_severity_on_a_later_line():
    """OffsideLabs wraps the heading and prints `Severity: Critical Status: Fixed`.

    The evidence was read from the first non-empty line only, which is the
    heading's own second line ("Validation"), so the finding was dropped -- the
    report's Critical went into no corpus at all.
    """
    text = (
        "Findings\n"
        "4.1 Vulnerability in Exchange Rate Calculation Due to\n"
        "Missing Account Validation\n"
        "Severity: Critical Status: Fixed\n"
        "Target: Smart Contract Category: Data Validation\n"
    )
    issues = extract_known_issues(text, kind="audit")
    assert len(issues) == 1, [i.text for i in issues]
    assert "Vulnerability" in issues[0].text, issues[0].text
