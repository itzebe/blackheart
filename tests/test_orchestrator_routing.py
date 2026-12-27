"""Orchestrator routing, parallel execution and health reporting.

These are additive capabilities on the existing orchestrator. The load-bearing
property is that concurrency changes *when* engines run, never *what* a result
means: a parallel run must coordinate to the same clusters, sources, chains and
notes as the sequential run. The routing tests pin that an incompatible engine is
skipped with a reason (never silently dropped) and that a probe bug cannot narrow
the surface.
"""

from __future__ import annotations

from blackheart.engines.contract import (
    Capability,
    EngineAdapter,
    EngineState,
    ExecutionMetadata,
    ExecutionResult,
    Health,
)
from blackheart.engines.orchestrator import EngineOrchestrator
from blackheart.engines.schema import NormalizedFinding
from blackheart.models import Classification


def _finding(source_engine: str, **kw) -> NormalizedFinding:
    base = dict(target_id="https://app.test", component="vault",
                description="payout debits nothing", category="accounting_error",
                source_engine=source_engine, severity="high")
    base.update(kw)
    return NormalizedFinding(**base).finalize()


class _Fake(EngineAdapter):
    """A stateless adapter that yields fixed findings; safe in a thread pool."""

    def __init__(self, workspace, name, findings, *, target_types=("solidity-project",),
                 capabilities=None, raise_types=False):
        super().__init__(workspace)
        self.name = name
        self._findings = findings
        self._types = target_types
        self._caps = capabilities or ["static-analysis"]
        self._raise_types = raise_types

    def target_types(self):
        if self._raise_types:
            raise RuntimeError("probe bug")
        return self._types

    def inspect_capabilities(self):
        return [Capability(k, k, True) for k in self._caps]

    def verify_health(self):
        return Health(EngineState.INSTALLED, version="9.9")

    def execute_scan(self, target, **options):
        return ExecutionResult(ExecutionMetadata(self.name, "9.9", [], str(self.workspace),
                                                 "t", target=target,
                                                 state=EngineState.COMPLETED))

    def normalize_findings(self, result):
        return list(self._findings)


def _adapters(tmp_path):
    a = _finding("alpha")
    b = _finding("beta")  # same root cause -> corroborates alpha
    return [
        _Fake(tmp_path, "alpha", [a]),
        _Fake(tmp_path, "beta", [b]),
    ]


def test_parallel_run_matches_sequential_run(tmp_path):
    seq = EngineOrchestrator(tmp_path, _adapters(tmp_path)).run("https://app.test")
    par = EngineOrchestrator(tmp_path, _adapters(tmp_path)).run_parallel(
        "https://app.test", workers=4)

    assert [e.engine for e in par.engines] == [e.engine for e in seq.engines]
    assert par.missing_engines == seq.missing_engines
    assert len(par.candidates) == len(seq.candidates)
    assert [c.fingerprint for c in par.clusters] == [c.fingerprint for c in seq.clusters]
    assert [c.corroborated for c in par.clusters] == [c.corroborated for c in seq.clusters]
    assert [c.sources for c in par.clusters] == [c.sources for c in seq.clusters]
    # Nothing is promoted by either path.
    assert par.confirmed == seq.confirmed == []
    assert par.clusters[0].disposition == Classification.NEEDS_MORE_EVIDENCE.value


def test_parallel_survives_one_adapter_raising(tmp_path):
    class Boom(_Fake):
        def execute_scan(self, target, **options):
            raise RuntimeError("engine crashed")

    good = _Fake(tmp_path, "good", [_finding("good")])
    boom = Boom(tmp_path, "boom", [])
    result = EngineOrchestrator(tmp_path, [good, boom]).run_parallel(
        "https://app.test", workers=2)
    states = {e.engine: e.state for e in result.engines}
    assert states["good"] == EngineState.COMPLETED.value
    assert states["boom"] == EngineState.FAILED.value
    assert any("boom" in n for n in result.notes)
    # The surviving engine's finding is still coordinated.
    assert len(result.candidates) == 1


def test_select_skips_an_incompatible_target_type_with_a_reason(tmp_path):
    sol = _Fake(tmp_path, "sol", [], target_types=("solidity-project",))
    js = _Fake(tmp_path, "js", [], target_types=("javascript-project",))
    selection = EngineOrchestrator.select([sol, js], target_types=("javascript-project",))
    assert selection.names == ["js"]
    assert [s.engine for s in selection.skipped] == ["sol"]
    assert "solidity-project" in selection.skipped[0].reason


def test_select_requires_a_capability(tmp_path):
    symbolic = _Fake(tmp_path, "sym", [], capabilities=["symbolic-execution"])
    static = _Fake(tmp_path, "stat", [], capabilities=["static-analysis"])
    selection = EngineOrchestrator.select(
        [symbolic, static], require_capability="symbolic-execution")
    assert selection.names == ["sym"]
    assert [s.engine for s in selection.skipped] == ["stat"]


def test_select_keeps_an_engine_whose_probe_raises(tmp_path):
    broken = _Fake(tmp_path, "broken", [], raise_types=True)
    selection = EngineOrchestrator.select([broken], target_types=("javascript-project",))
    # A probe error is not evidence the engine cannot run; keep it.
    assert selection.names == ["broken"]
    assert selection.skipped == []


def test_health_report_captures_a_raising_adapter(tmp_path):
    class Sick(_Fake):
        def verify_health(self):
            raise RuntimeError("health blew up")

    report = EngineOrchestrator.health_report([_Fake(tmp_path, "ok", []),
                                               Sick(tmp_path, "sick", [])])
    by_name = {row["engine"]: row for row in report}
    assert by_name["ok"]["state"] == EngineState.INSTALLED.value
    assert by_name["sick"]["state"] == EngineState.FAILED.value
    assert "health blew up" in by_name["sick"]["detail"]
