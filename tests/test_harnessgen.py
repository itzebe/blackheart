"""Auto-generated property harnesses and the engine stage that runs them."""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.control import load_source_tree
from blackheart.engines import stage as stage_mod
from blackheart.engines.contract import (
    EngineState,
    ExecutionMetadata,
    ExecutionResult,
    Health,
)
from blackheart.engines.harnessgen import HarnessError, generate_harness, write_harness
from blackheart.engines.schema import NormalizedFinding
from blackheart.models import utcnow

HARNESS = Path(__file__).resolve().parents[1] / "harnesses" / "erc4626"


def _files() -> dict[str, str]:
    return load_source_tree(HARNESS)


def test_generates_an_erc4626_harness_from_the_fixture() -> None:
    plan = generate_harness(_files(), "VulnerableVault")
    assert plan.template == "erc4626:attacker-profit"
    assert plan.asset == "MockERC20"
    assert "echidna_no_attacker_profit" in plan.solidity
    assert "echidna_no_zero_share_deposit" in plan.solidity
    assert "action_deposit" in plan.solidity
    assert "action_donate" in plan.solidity
    assert "action_withdraw" in plan.solidity
    assert "VulnerableVaultEchidnaHarness" in plan.solidity
    # The two modelled operations are the only state-changing entries on this
    # fixture; nothing else is silently claimed as covered.
    assert plan.skipped == ()


def test_generated_project_has_the_expected_layout(tmp_path: Path) -> None:
    plan = generate_harness(_files(), "VulnerableVault")
    test = write_harness(plan, tmp_path)
    assert test.is_file()
    assert test.name == "VulnerableVaultEchidnaHarness.t.sol"
    assert (tmp_path / "foundry.toml").is_file()
    assert (tmp_path / "src" / "VulnerableVault.sol").is_file()
    assert (tmp_path / "src" / "MockERC20.sol").is_file()
    # Test sources are not copied into the generated project.
    assert not (tmp_path / "src" / "test").exists()


def test_auto_selection_chooses_a_supported_contract() -> None:
    plan = generate_harness(_files())
    assert plan.contract in {"VulnerableVault", "SafeVault"}


def test_refuses_a_surface_it_cannot_model() -> None:
    files = {"Empty.sol": "pragma solidity ^0.8.20;\ncontract Empty { function f() external {} }\n"}
    with pytest.raises(HarnessError, match="no contract could be modelled"):
        generate_harness(files)


def test_refuses_an_engine_that_does_not_consume_the_harness() -> None:
    with pytest.raises(HarnessError, match="does not consume"):
        generate_harness(_files(), "VulnerableVault", engine="halmos")


def test_stage_keeps_normalized_findings_as_dicts(monkeypatch, tmp_path: Path) -> None:
    """The stage used to drop every NormalizedFinding object, hiding engine hits."""

    class FakeAdapter:
        def verify_health(self) -> Health:
            return Health(state=EngineState.INSTALLED, version="fake", detail="ok")

        def execute_scan(self, target: str, **kw) -> ExecutionResult:
            return ExecutionResult(metadata=ExecutionMetadata(
                engine="fake", version="fake", argv=[], cwd=str(target),
                started_at=utcnow(), target=str(target),
                state=EngineState.COMPLETED))

        def normalize_findings(self, result: ExecutionResult):
            return [NormalizedFinding(
                source_engine="fake", title="a real hit", description="d",
                component="C").finalize()]

    monkeypatch.setattr(stage_mod, "get_adapter", lambda *a, **k: FakeAdapter())
    report = stage_mod.run_engine_stage(
        str(tmp_path), engines=("fake",), compatibility=object(),
        workspace=tmp_path)
    entry = report.entries[0]
    assert entry.invoked
    assert len(entry.findings) == 1
    assert isinstance(entry.findings[0], dict)
    assert entry.findings[0]["title"] == "a real hit"
