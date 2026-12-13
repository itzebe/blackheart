"""One seam between a tree and a certified round.

Every composition used to read the certifier's result its own way, which is how a
caller came to read `invariant` where the certifier emits `invariant_id` and
report an empty invariant as if the target had none. `RoundOutcome` is the one
shape, and `certify_source` is the one certification.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from blackheart.derived import (
    CONTROL_ALSO_VULNERABLE,
    INCOMPLETE,
    NO_VIOLATION,
    REPRODUCED,
    RoundOutcome,
    certify_source,
)

VULNERABLE = """
export class Token {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(from, to, amount) { this.balances[to] += amount; }
}
"""

GUARDED = """
export class Token {
  constructor() { this.balances = {}; this.total = 0; }
  transfer(from, to, amount) {
    if (this.balances[from] < amount) throw new Error("insufficient");
    this.balances[from] -= amount;
    this.balances[to] += amount;
  }
}
"""


def _tree(root, name, body, filename="token.js"):
    path = root / name
    path.mkdir(parents=True, exist_ok=True)
    (path / filename).write_text(body, encoding="utf-8")
    return str(path)


def test_the_outcome_carries_the_certifiers_verdict_verbatim(tmp_path):
    source = _tree(tmp_path, "vuln", VULNERABLE)
    control = _tree(tmp_path, "guard", GUARDED)
    outcome = certify_source(source, control_source=control, depth=2)
    assert outcome.status == REPRODUCED
    assert outcome.invariant_id == "conservation"
    assert outcome.poc_control["status"] == "CONTROL_CLEAN"
    assert outcome.source == "derived"
    assert outcome.certificate["violations"]


def test_a_twin_that_shares_the_flaw_distinguishes_nothing(tmp_path):
    source = _tree(tmp_path, "vuln", VULNERABLE)
    twin = _tree(tmp_path, "twin", VULNERABLE)
    outcome = certify_source(source, control_source=twin, depth=2)
    assert outcome.status == CONTROL_ALSO_VULNERABLE
    assert any("does not distinguish" in r for r in outcome.reasons)


def test_a_guarded_tree_with_no_control_is_not_reproduced(tmp_path):
    guarded = _tree(tmp_path, "guard", GUARDED)
    outcome = certify_source(guarded, depth=2)
    assert outcome.status in (NO_VIOLATION, INCOMPLETE)
    assert outcome.status != REPRODUCED


def test_from_pipeline_is_the_only_adapter():
    """A pipeline-shaped object is read once, and a missing field is not a crash."""
    fake = SimpleNamespace(status="INCOMPLETE", target="Bank", invariant_id="solvency",
                           reasons=["bounded"], confirmed=False, model_coverage={},
                           certificate={}, poc_control={}, belief={}, verification={},
                           deployment={}, finding_status="STRONGLY_SUPPORTED")
    outcome = RoundOutcome.from_pipeline(fake)
    assert outcome.status == "INCOMPLETE"
    assert outcome.invariant_id == "solvency"
    assert outcome.finding_status == "STRONGLY_SUPPORTED"
    assert outcome.source == "pipeline"
    assert RoundOutcome.from_pipeline(SimpleNamespace()).status == ""


def test_no_module_reads_the_pipeline_with_getattr_any_more():
    """The adapter is the one place; a caller that bypasses it is the defect back."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "blackheart"
    offenders = []
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "getattr(pipeline," in text or 'getattr(result, "invariant"' in text:
            offenders.append(str(path.relative_to(root)))
    assert offenders == [], offenders


@pytest.mark.parametrize("body", [VULNERABLE])
def test_drive_certifies_a_tree_with_a_derived_model(tmp_path, body):
    from blackheart.drive import drive

    source = _tree(tmp_path, "vuln", body)
    result = drive(source, budget=2, max_depth=2)
    assert result.language == "javascript"
    assert "derived-model certifier" in " ".join(result.trace)
    assert any("certify: REPRODUCED" in line for line in result.trace), result.trace


def test_every_result_type_carries_the_same_residual_reader():
    """hunt, crew, pipeline and engage answer "what is missing" the same way."""
    from blackheart.crew.model import CrewPlan, CrewResult
    from blackheart.engage import EngageResult, Program
    from blackheart.pipeline import PipelineResult

    pipeline = PipelineResult(address="0x0", chain_id=1, status="NO_VIOLATION",
                              target="Bank", invariant_id="conservation")
    assert pipeline.residual["kind"] == "NO_WITNESS"
    assert pipeline.to_dict()["residual"]["next_actions"]

    plan = CrewPlan(mission="m", kind="source", units=[])
    crew = CrewResult(mission="m", target="t", plan=plan, outcomes=[], verdict="NO_FINDINGS")
    assert crew.residual["kind"] == "NO_WITNESS"
    assert crew.to_dict()["residual"]["next_actions"]

    engage = EngageResult(program=Program(name="p"), status="COMPLETE",
                          tree_digest="d", languages={"Solidity": 1}, flag_count=2)
    assert engage.residual["kind"] == "NO_WITNESS"
    assert engage.to_dict()["residual"]["detail"]


def test_a_confirmed_pipeline_has_no_residual():
    from blackheart.pipeline import PipelineResult

    result = PipelineResult(address="0x0", chain_id=1, status="VERIFIED",
                            finding_status="CONFIRMED", invariant_id="solvency")
    assert result.residual == {}
