"""Acceptance bar for the program engagement workflow (``blackheart engage``)."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from blackheart.engage import (
    EngageResult,
    Program,
    disclosure_guard,
    plan,
    render_email,
    render_markdown,
    render_report,
    run,
)
from blackheart.engage.pdf import Block, PDF
from blackheart.findings import FindingRecord


def _live_truth() -> dict:
    return {
        "status": "SOURCE_VERIFIED", "address": "0x" + "1" * 40, "chain_id": 1,
        "source_status": "verified", "source_bound": True,
        "runtime_binding": {"status": "EXACT", "bound": True},
    }


def _record() -> FindingRecord:
    """A confirmed, evidence-gated record: the only verdict a report may render."""
    return FindingRecord(
        finding_id="F-1",
        title="Missing access control",
        target="demo",
        severity="high",
        status="CONFIRMED",
        evidence_ids=["ev-1"],
        verification_result="reproduced by an independent engine",
        reviewer="reviewer-model",
        review_independence="INDEPENDENT_MODEL",
        hypothesis="any unprivileged caller can invoke the function",
        consequences="loss of funds",
        root_cause_location="contracts/x.sol:42",
        vulnerable_implementation="the function has no onlyOwner",
        recommended_fix="add onlyOwner",
        reporting_channel="security@example.test",
        deployment_truth=_live_truth(),
    )


def test_plan_is_deterministic_and_complete():
    p = Program(name="demo", repo="https://example.test/r", contact="sec@example.test",
                scope="https://example.test/scope")
    a, b = plan(p), plan(p)
    assert a.digest == b.digest
    assert len(a.steps) == 9
    keys = [s.key for s in a.steps]
    assert keys[0] == "intake" and keys[-1] == "submit"
    assert "report" in keys and "candidates" in keys


def test_plan_roundtrips():
    from blackheart.engage import EngagementPlan
    p = Program(name="demo", repo="r")
    a = plan(p)
    b = EngagementPlan.from_dict(a.to_dict())
    assert b.to_dict() == a.to_dict()


def test_pdf_is_valid_and_carries_text():
    data = PDF(footer="footer", title="T", author="A").render(
        [Block("title", "Hello"), Block("body", "a body line"), Block("code", "x = 1")]
    )
    assert data.startswith(b"%PDF-1.4")
    assert data.rstrip().endswith(b"%%EOF")
    assert b"Hello" in data and b"a body line" in data


def test_a_pagebreak_starts_a_new_page_and_never_leaves_an_empty_one():
    data = PDF(footer="f", title="T").render(
        [Block("body", "first page"), Block("pagebreak"), Block("body", "second page")]
    )
    assert data.count(b"/Type /Page /Parent") == 2
    assert b"first page" in data and b"second page" in data
    lead = PDF(footer="f", title="T").render([Block("pagebreak"), Block("body", "only page")])
    assert lead.count(b"/Type /Page /Parent") == 1


def test_render_report_writes_markdown_email_pdf(tmp_path):
    paths = render_report(_record(), tmp_path, force=True)
    assert set(paths) == {"markdown", "email", "pdf"}
    md = Path(paths["markdown"]).read_text(encoding="utf-8")
    email = Path(paths["email"]).read_text(encoding="utf-8")
    pdf = Path(paths["pdf"]).read_bytes()
    assert "Missing access control" in md
    assert "Subject: [Security Report] Missing access control" in email
    assert "add onlyOwner" in md
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")


def test_render_report_refuses_a_source_only_finding(tmp_path):
    record = _record()
    record.deployment_truth = {}
    record.deployment_status = "SOURCE_ONLY"
    with pytest.raises(PermissionError, match="source-only"):
        render_report(record, tmp_path, force=True)


@pytest.mark.parametrize("verdict", ["STRONGLY_SUPPORTED", "UNCONFIRMED",
                                     "FALSE_POSITIVE", "INFORMATIONAL"])
def test_render_report_refuses_any_verdict_that_is_not_confirmed(tmp_path, verdict):
    """The triage gate is the output filter: only CONFIRMED is a finding.

    The record here carries live deployment truth, so the liveness check cannot
    be what refuses it -- the verdict is.
    """
    record = _record()
    record.status = verdict
    with pytest.raises(PermissionError, match="not CONFIRMED"):
        render_report(record, tmp_path, force=True)


def test_render_report_refuses_a_confirmed_status_without_the_evidence_gate(tmp_path):
    """A hand-edited status flag is not a confirmation."""
    record = _record()
    record.evidence_ids = []
    record.verification_result = ""
    with pytest.raises(PermissionError, match="evidence gate"):
        render_report(record, tmp_path, force=True)


def test_render_markdown_and_email_are_strings():
    r = _record()
    assert isinstance(render_markdown(r), str)
    assert isinstance(render_email(r), str)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


def test_disclosure_guard_refuses_tracked_and_allows_ignored(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    out = repo / "docs" / "live"
    ok, why = disclosure_guard(out)
    assert not ok, why
    (repo / ".gitignore").write_text("docs/\n", encoding="utf-8")
    ok, why = disclosure_guard(out)
    assert ok, why


def test_disclosure_guard_allows_outside_repository(tmp_path):
    ok, _ = disclosure_guard(tmp_path / "report")
    assert ok


def test_run_blocked_without_repo():
    result = run(Program(name="x"))
    assert isinstance(result, EngageResult)
    assert result.status == "BLOCKED"


def test_run_blocked_without_git(monkeypatch):
    monkeypatch.setattr("blackheart.engage.shutil.which", lambda _: None)
    result = run(Program(name="x", repo="https://example.test/r"))
    assert result.status == "BLOCKED"
    assert any("git" in note for note in result.notes)


def test_run_scans_a_local_repository(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "C.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract C { function f() external {} }\n", encoding="utf-8"
    )
    _git(target, "init", "-q")
    _git(target, "-c", "user.email=a@b", "-c", "user.name=a", "add", ".")
    _git(target, "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "init")
    result = run(Program(name="tiny", repo=f"file://{target}"), tmp_path / "work")
    assert result.status == "SCANNED", result.notes
    assert result.languages.get("Solidity") == 1
    assert result.surface.get("contracts") == 1
    assert result.tree_digest


def test_cli_plan_and_blocked_run(tmp_path, capsys):
    from blackheart.cli import main
    assert main(["engage", "plan", "--program", "demo"]) == 0
    assert main(["engage", "run", "--program", "demo", "--repo", ""]) == 2
    assert main(["engage", "report", "--finding", "NOPE", "--findings-dir", str(tmp_path)]) == 2
