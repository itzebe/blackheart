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
