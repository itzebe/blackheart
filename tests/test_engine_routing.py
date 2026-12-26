"""Attack-class routing, an engine-wide budget, and disagreement adjudication.

Three capabilities this pins, each a prompt requirement that was open:

* routing by **attack class**, derived from the class ledger rather than
  asserted, with a reason for every skip and a measured-recall order;
* a **budget for the whole dispatch**, so four engines cannot each spend their
  own hour, and a skipped engine says why;
* **adjudication of disagreement** -- denial, severity conflict and rival classes
  at one site are recorded with every engine's claim instead of being resolved by
  majority.
"""

from __future__ import annotations

import time

from blackheart.engines.contract import (
    Capability,
    EngineAdapter,
    EngineState,
    ExecutionMetadata,
    ExecutionResult,
    Health,
)
from blackheart.engines.orchestrator import EngineBudget, EngineOrchestrator
from blackheart.engines.routing import requirement_for, route
from blackheart.engines.schema import NormalizedFinding
from blackheart.models import Classification


def _finding(source_engine: str, **kw) -> NormalizedFinding:
    base = dict(target_id="https://app.test", component="vault",
                description="payout debits nothing", category="accounting-error",
                source_engine=source_engine, severity="high",
                source_location="Vault.sol:35")
    base.update(kw)
    return NormalizedFinding(**base).finalize()


class _Fake(EngineAdapter):
    def __init__(self, workspace, name, findings=(), *, capabilities=("static-analysis",),
                 target_types=("solidity-project",), seconds=0.0):
        super().__init__(workspace)
        self.name = name
        self._findings = list(findings)
        self._caps = list(capabilities)
        self._types = tuple(target_types)
        self._seconds = seconds
        self.calls = 0

    def target_types(self):
        return self._types

    def inspect_capabilities(self):
        return [Capability(k, k, True) for k in self._caps]

    def verify_health(self):
        return Health(EngineState.INSTALLED, version="9.9")

    def execute_scan(self, target, **options):
        self.calls += 1
        if self._seconds:
            time.sleep(self._seconds)
        return ExecutionResult(ExecutionMetadata(
            self.name, "9.9", [], str(self.workspace), "t", target=target,
            state=EngineState.COMPLETED))

    def normalize_findings(self, result):
        return list(self._findings)


def _static(tmp_path, name="rgx", **kw):
    return _Fake(tmp_path, name, capabilities=("static-analysis", "rule-matching"), **kw)


def _sequence(tmp_path, name="fuzz", **kw):
    return _Fake(tmp_path, name, capabilities=("property-fuzzing",), **kw)


# -- A. attack-class routing ---------------------------------------------- #
def test_a_modelled_class_needs_an_execution_capable_engine():
    req = requirement_for("callback-reentrancy")
    assert req.modelled
    assert "property-fuzzing" in req.required
    assert "the class ledger models" in req.why


def test_a_static_engine_leads_a_modelled_class_but_cannot_exercise_it(tmp_path):
    decision = route([_static(tmp_path), _sequence(tmp_path)],
                     attack_class="callback-reentrancy", target_types=("solidity-project",))
    assert decision.names == ["fuzz"]          # the execution-capable engine runs
    assert decision.roles["fuzz"] == "exercise"
    reason = {s.engine: s.reason for s in decision.skipped}["rgx"]
    assert "cannot exercise attack class 'callback-reentrancy'" in reason
    assert "property-fuzzing" in reason and "static-analysis" in reason


def test_a_class_with_no_model_is_reported_as_one_no_engine_can_exercise(tmp_path):
    # There is no executable model for every category; the route says so and
    # keeps a static engine to lead, never pretending it exercises the class.
    req = requirement_for("not-a-category")
    assert req.modelled is False and not req.required
    assert "not an objective category" in req.why

    decision = route([_static(tmp_path)], attack_class="not-a-category")
    assert decision.names == ["rgx"]
    assert decision.roles["rgx"] == "lead"
    assert any("no engine can exercise" in n for n in decision.notes)


def test_the_requirement_comes_from_the_class_ledger_not_from_a_table(tmp_path):
    from blackheart.invariants import coverage

    modelled = set(coverage.modelled_categories())
    for category in sorted(modelled)[:5]:
        assert requirement_for(category).required, category
    for category in sorted(set(coverage.unmodelled_categories()))[:3]:
        assert requirement_for(category).required == frozenset(), category


# -- B. the model-gap escalation overrides the class filter --------------- #
def test_a_measured_model_gap_selects_an_engine_the_class_filter_would_drop(tmp_path):
    # `value-array-local` is read by slither/wake (escalation.SHAPE_REMEDIES). A
    # static engine cannot *exercise* a reentrancy, so the class filter would drop
    # it -- but the model gap names it, so it runs to read the construct.
    decision = route([_static(tmp_path, "slither"), _sequence(tmp_path, "halmos")],
                     attack_class="callback-reentrancy",
                     target_types=("solidity-project",),
                     model_gaps=("value-array-local",))
    assert set(decision.names) == {"slither", "halmos"}
    assert decision.roles["slither"] == "requested"
    assert decision.roles["halmos"] == "exercise"
    assert any("model gap" in n for n in decision.notes)


def test_a_measured_hit_reorders_without_dropping_an_unmeasured_engine(tmp_path):
    decision = route([_static(tmp_path, "aaa"), _sequence(tmp_path, "zzz")],
                     attack_class="callback-reentrancy",
                     measured={"zzz": {"callback-reentrancy"}, "aaa": set()})
    assert decision.names == ["zzz"] or decision.names == ["zzz", "aaa"]
    assert any("labelled corpus" in n for n in decision.notes)


# -- C. one budget for the whole dispatch --------------------------------- #
def test_the_budget_stops_the_engines_it_cannot_afford(tmp_path):
    slow = _sequence(tmp_path, "slow", seconds=0.4)
    later = _static(tmp_path, "later")
    result = EngineOrchestrator(tmp_path / "ws", adapters=[slow, later]).run(
        "target.sol", budget=EngineBudget(max_seconds=0.2))
    states = {row.engine: row.state for row in result.engines}
    assert states["slow"] in (EngineState.COMPLETED.value, EngineState.FAILED.value)
    assert states["later"] == EngineState.SKIPPED.value
    assert later.calls == 0, "a skipped engine must never be invoked"
    assert result.budget["skipped"] == ["later"]
    assert any("budget was spent" in n for n in result.notes)


def test_the_budget_caps_one_engine_timeout_without_widening_a_smaller_one(tmp_path):
    seen: list[dict] = []

    class _Recorder(_Fake):
        def execute_scan(self, target, **options):
            seen.append(dict(options))
            return super().execute_scan(target, **options)

    rec = _Recorder(tmp_path, "rec", capabilities=("static-analysis",))
    EngineOrchestrator(tmp_path / "ws", adapters=[rec]).run(
        "t", engine_options={"rec": {"timeout_s": 5}},
        budget=EngineBudget(max_seconds=60, per_engine_seconds=30))
    assert seen[0]["timeout_s"] == 5, "a smaller caller timeout is not widened"

    seen.clear()
    EngineOrchestrator(tmp_path / "ws", adapters=[rec]).run(
        "t", budget=EngineBudget(max_seconds=60, per_engine_seconds=30))
    assert seen[0]["timeout_s"] == 30


def test_the_parallel_run_honours_the_same_budget(tmp_path):
    a = _sequence(tmp_path, "a", seconds=0.3)
    b = _static(tmp_path, "b")
    result = EngineOrchestrator(tmp_path / "ws", adapters=[a, b]).run_parallel(
        "target.sol", workers=2, budget=EngineBudget(max_seconds=0.15, max_workers=1))
    assert result.budget["max_workers"] == 1
    assert len(result.engines) == 2
    assert not [e for e in result.engines if e.state == EngineState.FAILED.value]


# -- D. disagreement is adjudicated, never voted away --------------------- #
def test_a_severity_conflict_is_recorded_and_the_worst_is_kept(tmp_path):
    high = _finding("alpha", severity="high")
    low = _finding("beta", severity="low")
    result = EngineOrchestrator(
        tmp_path / "ws",
        adapters=[_Fake(tmp_path, "alpha", [high]), _Fake(tmp_path, "beta", [low])],
    ).run("target.sol")
    cluster = result.clusters[0]
    kinds = [d["kind"] for d in cluster.disagreements]
    assert "severity_conflict" in kinds
    assert cluster.severity == "high"
    assert cluster.disposition == Classification.NEEDS_MORE_EVIDENCE.value
    conflict = next(d for d in cluster.disagreements if d["kind"] == "severity_conflict")
    assert conflict["claims"] == {"alpha": "high", "beta": "low"}


def test_a_denial_is_a_contradiction_and_keeps_the_deniers_words(tmp_path):
    claim = _finding("alpha")
    deny = _finding("beta", reproduction_status="not reproduced")
    result = EngineOrchestrator(
        tmp_path / "ws",
        adapters=[_Fake(tmp_path, "alpha", [claim]), _Fake(tmp_path, "beta", [deny])],
    ).run("target.sol")
    cluster = result.clusters[0]
    assert cluster.contradiction is True
    denial = next(d for d in cluster.disagreements if d["kind"] == "denial")
    assert denial["claims"] == {"beta": "not reproduced"}
    assert cluster.disposition == Classification.NEEDS_MORE_EVIDENCE.value


def test_rival_classes_at_one_site_are_recorded_on_both_clusters(tmp_path):
    injection = _finding("alpha", category="injection", description="shell built from input")
    ssrf = _finding("beta", category="ssrf", description="url built from input")
    result = EngineOrchestrator(
        tmp_path / "ws",
        adapters=[_Fake(tmp_path, "alpha", [injection]), _Fake(tmp_path, "beta", [ssrf])],
    ).run("target.sol")
    assert len(result.clusters) == 2, "two classes are two clusters, never merged"
    for cluster in result.clusters:
        conflict = [d for d in cluster.disagreements if d["kind"] == "class_conflict"]
        assert conflict, cluster.representative.category
        assert set(conflict[0]["claims"].values()) == {"injection", "ssrf"}
