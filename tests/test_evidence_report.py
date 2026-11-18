"""Tests for evidence store, ledger, and report honesty."""

from __future__ import annotations

from blackheart.evidence import EvidenceStore
from blackheart.ledger import EngagementLedger
from blackheart.models import Classification, Finding, GateResult, GateStatus, Severity
from blackheart.report import is_submission_ready, render_report, write_report


def test_evidence_is_content_addressed_and_immutable(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    a = store.put_text("hello world", kind="log", description="first")
    b = store.put_text("hello world", kind="log", description="second")
    assert a.evidence_id == b.evidence_id, "same content must map to the same id"
    assert store.verify_integrity()["ok"]


def test_evidence_tamper_is_detected(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    ev = store.put_text("original", kind="log", description="x")
    (store.root / ev.path).write_bytes(b"tampered")
    assert not store.verify_integrity()["ok"]


def test_evidence_never_overwrites(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    store.put_text("one", kind="log", description="x")
    store.put_text("two", kind="log", description="y")
    assert len(store.all()) == 2


def test_ledger_does_not_rerun_disproven(tmp_path):
    ledger = EngagementLedger(tmp_path / "ledger", "eng")
    ledger.add_hypothesis("h1", "first", "detail")
    ledger.add_hypothesis("h2", "second", "detail")
    ledger.set_status("h1", Classification.FALSE_POSITIVE, note="disproven")
    assert ledger.disproven_hypotheses() == {"h1"}
    assert [h["id"] for h in ledger.open_hypotheses()] == ["h2"]


def _confirmed_finding() -> Finding:
    gates = [
        GateResult(i, n, GateStatus.PASS, "ok")
        for i, n in enumerate(
            ["reachability", "control", "defense-bypass", "reproduction",
             "impact", "independent-verification", "scope"], start=1
        )
    ]
    return Finding(
        finding_id="t:1",
        title="Example finding",
        target="example",
        scope_reference="local reference target",
        classification=Classification.CONFIRMED,
        severity=Severity.HIGH.value,
        gates=gates,
        evidence_ids=["ev-1"],
    )


def test_report_marks_confirmed_and_is_submission_ready(tmp_path):
    finding = _confirmed_finding()
    assert is_submission_ready(finding)
    text = render_report(finding, remediation="use virtual shares")
    assert "CONFIRMED" in text
    path = write_report(finding, tmp_path / "reports")
    assert path.exists()


def test_report_never_presents_a_hypothesis_as_confirmed(tmp_path):
    finding = Finding(
        finding_id="t:2",
        title="Unproven hypothesis",
        target="example",
        classification=Classification.NEEDS_MORE_EVIDENCE,
    )
    assert not is_submission_ready(finding)
    text = render_report(finding)
    assert "**Classification:** NEEDS_MORE_EVIDENCE" in text
    assert "**Classification:** CONFIRMED" not in text


def test_report_renders_the_economic_account_when_priced(tmp_path):
    """A priced finding must show its value account; an unpriced one says so."""
    finding = _confirmed_finding()
    finding.economic = {
        "attacker": "attacker",
        "attacker_profit": 42,
        "victim_loss": 40,
        "protocol_loss": 2,
        "value_created": 0,
        "conservation_residual": 0,
        "repeatable": True,
        "max_extraction": 42,
        "financial_impact_established": True,
        "tracked": True,
        "notes": ["value tracked from the target's own snapshot"],
    }
    text = render_report(finding)
    assert "## Economic account" in text
    assert "Attacker profit" in text and "42" in text
    assert "value tracked from the target's own snapshot" in text

    unpriced = render_report(_confirmed_finding())
    assert "Not priced" in unpriced

