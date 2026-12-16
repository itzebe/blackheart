"""Steps 1-4 wired into the source pipeline:

  1. the run plans the stack's verified toolchain before it analyses;
  3. the run records the model-depth backlog (the statements it could not read);
  2. the plan carries the from-source compile recipe per language.
"""
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.toolchain.provision import plan_provision


def _run(**kwargs):
    base = dict(source_path="tests/fixtures/solvency", max_depth=2,
                certify_max_sequences=10_000, write_finding=False)
    base.update(kwargs)
    return run_source_pipeline(PipelineConfig(**base))


def test_source_pipeline_records_a_provision_plan():
    result = _run(provision=True)
    assert result.provision
    assert result.provision["plan"]["status"] in ("READY", "MISSING", "BLOCKED")
    assert any(s.stage == "provision" for s in result.stages)


def test_source_pipeline_records_model_gaps():
    result = _run(model_gaps=True)
    assert result.model_gaps
    assert "statement_gaps" in result.model_gaps or "error" in result.model_gaps
    assert any(s.stage == "model-gaps" for s in result.stages)


def test_provision_plan_carries_the_compile_recipe():
    plan = plan_provision("tests/fixtures/solvency", resolver=lambda b: True)
    assert any(c["language"] == "Solidity" and "forge build" in c["command"]
               for c in plan.compile)
