"""Tests for the evolving research engine (mission Parts 4, 5, 6, 7)."""

from __future__ import annotations

import json


from blackheart.evolve import (
    AdversarialResearch,
    CandidateHypothesis,
    EvolvingMemory,
    FixtureRunner,
    KnowledgeKind,
    LocalReproducer,
    ModelBenchmark,
    ResearchPipeline,
    RoutingBenchmark,
    SelfImprovementEngine,
    Verdict,
    compare,
    regression_check,
)
from blackheart.evolve.adversarial import ReproductionResult
from blackheart.evolve.improve import (
    PROTECTED_PATHS,
    RoutingImprovement,
    SPEED_VS_QUALITY_SCENARIO,
    plan_branch,
    routing_benchmark_from_scores,
)
from blackheart.llm import (
    LLMClient,
    ModelRouter,
    load_config,
)
from blackheart.llm.routing import RouteWeights
from blackheart.llm.simulate import SimulatedProvider


# --------------------------------------------------------------------------- #
# Part 5 -- evolving memory
# --------------------------------------------------------------------------- #

def test_memory_never_returns_model_hypothesis_as_durable(tmp_path):
    mem = EvolvingMemory(tmp_path, "t")
    mem.record_model_hypothesis(entry_id="H1", category="failed-attack-strategy",
                                target="T", summary="a model claim")
    mem.record_proven_fact(entry_id="F1", category="confirmed-vulnerability",
                           target="T", summary="a reproduced fact", evidence_ids=["ev-1"])
    durable = mem.durable_knowledge()
    assert {e.entry_id for e in durable} == {"F1"}
    assert not any(e.kind == KnowledgeKind.MODEL_HYPOTHESIS.value for e in durable)


def test_memory_withholds_stale_revision(tmp_path):
    mem = EvolvingMemory(tmp_path, "t")
    mem.record_proven_fact(entry_id="F1", category="confirmed-vulnerability", target="T",
                           summary="fact at r1", target_revision="r1")
    same = mem.retrieve(target="T", current_revision="r1")
    changed = mem.retrieve(target="T", current_revision="r2")
    assert len(same.entries) == 1
    assert len(changed.entries) == 0
    assert changed.withheld and "revision" in changed.withheld[0]["reason"]


def test_memory_withholds_changed_authorization(tmp_path):
    mem = EvolvingMemory(tmp_path, "t")
    mem.record_proven_fact(entry_id="F1", category="confirmed-vulnerability", target="T",
                           summary="fact", authorization_ref="scope://a")
    changed = mem.retrieve(target="T", authorization_ref="scope://b")
    assert not changed.entries
    assert changed.withheld and "authorization" in changed.withheld[0]["reason"]


def test_memory_integrity_detects_tampering(tmp_path):
    mem = EvolvingMemory(tmp_path, "t")
    mem.record_proven_fact(entry_id="F1", category="confirmed-vulnerability", target="T",
                           summary="fact")
    assert mem.verify_integrity()["ok"]
    # Tamper with the stored content.
    lines = mem.path.read_text().splitlines()
    ev = json.loads(lines[0])
    ev["content"]["summary"] = "tampered"
    mem.path.write_text(json.dumps(ev) + "\n")
    assert not mem.verify_integrity()["ok"]


def test_memory_provenance_roundtrips(tmp_path):
    mem = EvolvingMemory(tmp_path, "t")
    mem.record_model_hypothesis(entry_id="H1", category="failed-attack-strategy",
                                target="T", summary="s", provider="groq", model="m",
                                simulated=True)
    entry = mem.get("H1")
    assert entry.provenance.provider == "groq"
    assert entry.provenance.simulated is True


# --------------------------------------------------------------------------- #
# Part 6 -- model benchmark
# --------------------------------------------------------------------------- #

def test_benchmark_scores_a_strong_and_weak_runner():
    bench = ModelBenchmark()
    strong = bench.evaluate(FixtureRunner("strong", 0.99), name="strong")
    weak = bench.evaluate(FixtureRunner("weak", 0.05), name="weak")
    assert strong.hypothesis_precision > weak.hypothesis_precision
    assert strong.gate_compliance >= weak.gate_compliance
    assert strong.simulated and weak.simulated


def test_benchmark_comparison_ranks_by_quality():
    bench = ModelBenchmark()
    scores = [bench.evaluate(FixtureRunner("a", 0.9), name="a"),
              bench.evaluate(FixtureRunner("b", 0.2), name="b")]
    ranked = compare(scores)
    assert ranked[0].model == "a"


def test_regression_check_flags_a_drop():
    bench = ModelBenchmark()
    base = bench.evaluate(FixtureRunner("base", 0.95), name="base")
    worse = bench.evaluate(FixtureRunner("worse", 0.1), name="worse")
    verdict = regression_check(base, worse)
    assert verdict.regressed
    assert any("dropped" in r or "worsened" in r for r in verdict.reasons)


# --------------------------------------------------------------------------- #
# Part 4 -- adversarial pipeline
# --------------------------------------------------------------------------- #

def _scenario_client(*, verdict: str, benign: bool):
    sim = SimulatedProvider()

    def hypothesis(request, role):
        return json.dumps({"hypotheses": [{
            "id": "H1", "class": "accounting-manipulation", "component": "vault",
            "statement": "share inflation via donation", "invariant": "no value loss",
            "falsification_criteria": "no change", "impact": "loss"}]})

    def challenge(request, role):
        return json.dumps({"verdict": verdict, "reasons": ["r"],
                           "missing_prerequisites": [],
                           "benign_explanations": ["benign"] if benign else []})

    sim.register("hypothesis-generator", hypothesis)
    sim.register("false-positive-challenger", challenge)
    sim.register("source-code-investigator", lambda r, role: "notes")
    return LLMClient(load_config(environ={}), simulated_provider=sim)


class _AlwaysReproducer:
    def __init__(self, reproduced: bool):
        self._r = reproduced

    def reproduce(self, hypothesis):
        return ReproductionResult(reproduced=self._r, detail="test",
                                  command="pytest", evidence_ids=["ev-1"] if self._r else [])


class _RecordingSim:
    """A simulated provider that records the prompt it was given for a role."""

    def __init__(self):
        self.prompts: dict[str, str] = {}

    def __call__(self, request, role):
        self.prompts.setdefault(role, request.messages[-1].content)
        if role == "hypothesis-generator":
            return json.dumps({"hypotheses": [{
                "id": "H1", "class": "accounting-manipulation", "component": "vault",
                "statement": "s", "invariant": "i", "falsification_criteria": "f",
                "impact": "x"}]})
        if role == "false-positive-challenger":
            return json.dumps({"verdict": "UPHELD", "reasons": ["r"],
                               "missing_prerequisites": [], "benign_explanations": []})
        return "notes"


def test_prior_memory_is_injected_into_hypothesis_generation():
    """Part 5: relevant prior findings must reach the generator, with provenance."""
    sim = SimulatedProvider()
    recorder = _RecordingSim()
    sim.register("hypothesis-generator", lambda r, role: recorder(r, role))
    sim.register("false-positive-challenger", lambda r, role: recorder(r, role))
    sim.register("source-code-investigator", lambda r, role: "notes")
    client = LLMClient(load_config(environ={}), simulated_provider=sim)

    prior = [
        {"entry_id": "E1", "kind": "PROVEN_FACT", "summary": "oracle-free vault",
         "durable": True},
        {"entry_id": "E2", "kind": "MODEL_HYPOTHESIS", "summary": "a stale lead",
         "durable": False},
    ]
    research = AdversarialResearch(client, ModelRouter(load_config(environ={})))
    run = research.run(target="T", target_context="ctx",
                       scope_reference="s", in_scope=True,
                       authorization_gate_passed=True, duplicate_known=False,
                       prior_knowledge=prior)

    # The generator actually saw the prior knowledge, with provenance preserved.
    gen_prompt = recorder.prompts["hypothesis-generator"]
    assert "oracle-free vault" in gen_prompt
    assert "FACT" in gen_prompt and "LEAD (UNVERIFIED)" in gen_prompt
    assert run.prior_knowledge == prior


def test_adversarial_confirms_only_with_reproduction_and_verification():
    client = _scenario_client(verdict="UPHELD", benign=False)
    research = AdversarialResearch(client, ModelRouter(load_config(environ={})))
    run = research.run(target="T", target_context="ctx", target_revision="r",
                       scope_reference="s", in_scope=True,
                       authorization_gate_passed=True, duplicate_known=False,
                       reproducer=_AlwaysReproducer(True))
    assert run.verdict == Verdict.CONFIRMED.value
    assert run.simulated  # simulation is labelled


def test_adversarial_no_reproduction_cannot_confirm():
    client = _scenario_client(verdict="UPHELD", benign=False)
    research = AdversarialResearch(client, ModelRouter(load_config(environ={})))
    run = research.run(target="T", target_context="ctx", target_revision="r",
                       scope_reference="s", in_scope=True,
                       authorization_gate_passed=True, duplicate_known=False,
                       reproducer=_AlwaysReproducer(False))
    assert run.verdict == Verdict.NEEDS_MORE_EVIDENCE.value


def test_adversarial_benign_explanation_is_false_positive():
    client = _scenario_client(verdict="CHALLENGED", benign=True)
    research = AdversarialResearch(client, ModelRouter(load_config(environ={})))
    run = research.run(target="T", target_context="ctx", target_revision="r",
                       scope_reference="s", in_scope=True,
                       authorization_gate_passed=True, duplicate_known=False,
                       reproducer=_AlwaysReproducer(True))
    assert run.verdict == Verdict.FALSE_POSITIVE.value


def test_adversarial_out_of_scope_is_hard_stop():
    client = _scenario_client(verdict="UPHELD", benign=False)
    research = AdversarialResearch(client, ModelRouter(load_config(environ={})))
    run = research.run(target="T", target_context="ctx", target_revision="r",
                       scope_reference="s", in_scope=False,
                       authorization_gate_passed=False, duplicate_known=False,
                       reproducer=_AlwaysReproducer(True))
    assert run.verdict == Verdict.OUT_OF_SCOPE.value


def test_adversarial_duplicate_is_detected():
    client = _scenario_client(verdict="UPHELD", benign=False)
    research = AdversarialResearch(client, ModelRouter(load_config(environ={})))
    run = research.run(target="T", target_context="ctx", target_revision="r",
                       scope_reference="s", in_scope=True,
                       authorization_gate_passed=True, duplicate_known=True,
                       reproducer=_AlwaysReproducer(True))
    assert run.verdict == Verdict.DUPLICATE.value


# --------------------------------------------------------------------------- #
# Local reproducer (Stage D)
# --------------------------------------------------------------------------- #

def test_local_reproducer_maps_known_class(tmp_path):
    repro = LocalReproducer(runs=200, steps=8, seed=0, evidence_root=tmp_path / "ev")
    hyp = CandidateHypothesis("H1", "accounting-manipulation", "vault", "share inflation")
    result = repro.reproduce(hyp)
    assert result.reproduced
    assert result.evidence_ids


def test_local_reproducer_rejects_unmappable_class(tmp_path):
    repro = LocalReproducer(evidence_root=tmp_path / "ev")
    hyp = CandidateHypothesis("H1", "quantum-entanglement", "x", "no local target")
    result = repro.reproduce(hyp)
    assert not result.reproduced
    assert "no local target" in result.detail


# --------------------------------------------------------------------------- #
# Part 7 -- self-improvement
# --------------------------------------------------------------------------- #

def test_improvement_refuses_protected_targets():
    engine = SelfImprovementEngine()
    improvement = RoutingImprovement(
        name="bad", description="tries to weaken the verifier",
        weights=RouteWeights(), targets=("blackheart/verify",))
    assert improvement.touches_protected()
    verdict = engine.evaluate(improvement, RoutingBenchmark(
        measured=SPEED_VS_QUALITY_SCENARIO["measured"]))
    assert not verdict.accepted
    assert "REFUSED" in verdict.reasons[0]


def test_improvement_accepted_on_speed_vs_quality_scenario():
    engine = SelfImprovementEngine()
    bench = RoutingBenchmark(measured=SPEED_VS_QUALITY_SCENARIO["measured"],
                             latency=SPEED_VS_QUALITY_SCENARIO["latency"])
    improvement = engine.propose_measured_priority()
    verdict = engine.evaluate(improvement, bench)
    assert verdict.accepted
    assert verdict.after["top1_accuracy"] > verdict.before["top1_accuracy"]
    assert "test_" in verdict.regression_test


def test_branch_plan_never_pushes():
    engine = SelfImprovementEngine()
    bench = RoutingBenchmark(measured=SPEED_VS_QUALITY_SCENARIO["measured"],
                             latency=SPEED_VS_QUALITY_SCENARIO["latency"])
    improvement = engine.propose_measured_priority()
    verdict = engine.evaluate(improvement, bench)
    plan = plan_branch(improvement, verdict)
    assert plan["push"] is False
    assert plan["branch"].startswith("improve/")
    assert not any(plan["files"][0].startswith(p) for p in PROTECTED_PATHS)


# --------------------------------------------------------------------------- #
# Pipeline (Parts 3-6 wired together)
# --------------------------------------------------------------------------- #

def test_pipeline_cycle_learns_and_persists(tmp_path):
    pipe = ResearchPipeline(workdir=tmp_path)
    pipe.benchmark({"strong": FixtureRunner("strong", 0.95),
                    "weak": FixtureRunner("weak", 0.1)})
    repro = LocalReproducer(runs=200, steps=8, seed=0, evidence_root=tmp_path / "ev")
    report = pipe.cycle(target="LocalERC4626",
                        target_context="name: LocalERC4626\nnotes: share accounting",
                        target_revision="r1", authorization_ref="scope://a",
                        scope_reference="a", in_scope=True,
                        authorization_gate_passed=True, duplicate_known=False,
                        reproducer=repro)
    assert report.verdict in {v.value for v in Verdict}
    assert pipe.memory_summary()["total"] >= 1
    # Routing consulted measured performance.
    assert report.routing["hypothesis-generator"]["provider"]


def test_pipeline_measured_results_feed_routing(tmp_path):
    pipe = ResearchPipeline(workdir=tmp_path)
    pipe.benchmark({"strong": FixtureRunner("strong", 0.99)})
    assert "strong" in pipe.measured
    # The measured dict now influences a router.
    from blackheart.evolve.pipeline import _as_router_benchmarks

    assert _as_router_benchmarks(pipe.measured)["strong"]["overall"] >= 0.0


def test_routing_benchmark_from_scores_builds_roles():
    bench = ModelBenchmark()
    scores = [bench.evaluate(FixtureRunner("a", 0.9), name="a")]
    rb = routing_benchmark_from_scores(scores)
    assert "a" in rb.measured
    assert "hypothesis-generator" in rb.measured["a"]
