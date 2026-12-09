"""Acceptance bar for the unaided dispatcher and its verdict ladder."""

from __future__ import annotations

import json

import pytest

from blackheart.cli import main
from blackheart.pipeline import PipelineResult
from blackheart.unaided import run_unaided, verdict_for


def _result(status: str, *, gaps: int = 0, finding_id: str = "") -> PipelineResult:
    return PipelineResult(
        address="local:fixture", chain_id=0, status=status,
        finding_id=finding_id, model_coverage={"gaps": gaps})


def test_verified_is_found_but_never_payable() -> None:
    verdict = verdict_for(_result("VERIFIED", finding_id="F1"), kind="source")
    assert verdict == "FOUND"


def test_no_violation_with_gaps_is_incomplete() -> None:
    assert verdict_for(_result("NO_VIOLATION", gaps=0), kind="source") == "NO_FINDINGS"
    assert verdict_for(_result("NO_VIOLATION", gaps=3), kind="source") == "INCOMPLETE"


def test_blocked_statuses_are_blocked() -> None:
    for status in ("NOT_VERIFIED", "UNMODELLED", "BLOCKED", "ERROR", "UNFALSIFIED"):
        assert verdict_for(_result(status), kind="address") == "BLOCKED"


def test_unresolved_is_not_a_finding() -> None:
    assert verdict_for(_result("UNRESOLVED"), kind="source") == "UNRESOLVED"


def test_dispatch_source_and_address(monkeypatch) -> None:
    def fake_source(config):
        assert config.source_path == "x"
        return _result("VERIFIED", finding_id="F1")

    monkeypatch.setattr("blackheart.unaided.run_source_pipeline", fake_source)
    result = run_unaided(source="x")
    assert result.kind == "source" and result.verdict == "FOUND"
    assert result.payable is False and result.finding_id == "F1"

    def fake_address(config):
        assert config.address == "0xabc" and config.chain_id == 1
        return _result("NOT_VERIFIED")

    monkeypatch.setattr("blackheart.unaided.run_pipeline", fake_address)
    result = run_unaided(address="0xabc", chain_id=1)
    assert result.kind == "address" and result.verdict == "BLOCKED"


def test_exactly_one_target() -> None:
    with pytest.raises(ValueError):
        run_unaided()
    with pytest.raises(ValueError):
        run_unaided(source="x", address="0xabc")


def test_cli_source_fixture(capsys) -> None:
    code = main(["unaided", "--source", "tests/fixtures/solvency", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["verdict"] in {"NO_FINDINGS", "INCOMPLETE"}
    assert payload["payable"] is False
