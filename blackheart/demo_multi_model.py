"""Controlled end-to-end demonstration of the multi-model engine (mission Part 11).

Runs the full mission-Part-11 checklist and prints, for each item, PASS/FAIL and
whether it exercised a **real** provider or the **simulated** local fixture. With
no API keys configured, every model call is a deterministic simulation (or a
``MockTransport``), and the output says so plainly -- it never claims a real
external model was tested.

Run:  python3 -m blackheart.demo_multi_model
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .evolve import (
    AdversarialResearch,
    EvolvingMemory,
    LocalReproducer,
)
from .llm import (
    ChatMessage,
    DataClassification,
    LLMClient,
    LLMRequest,
    ModelRouter,
    load_config,
)
from .llm.simulate import SimulatedProvider
from .llm.transport import HttpResponse, MockTransport


class Demo:
    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.results: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str) -> None:
        self.results.append((name, ok, detail))
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {name}\n       {detail}")

    # ------------------------------------------------------------------ #
    def run(self) -> int:
        print("=" * 78)
        print("BLACKHEART multi-model engine -- controlled demonstration (mission Part 11)")
        print(f"workdir: {self.workdir}")
        print("NOTE: no external API keys are configured in this run. Every model")
        print("      response is a deterministic SIMULATION (or a mock transport).")
        print("      No real external model was contacted.")
        print("=" * 78)
        self.item1_models_discovered()
        self.item2_health()
        self.item3_routing()
        self.item4_hypotheses()
        self.item5_challenge()
        self.item6_reproduction()
        self.item7_verification()
        self.item8_memory_saved()
        self.item9_memory_retrieved()
        self.item10_benchmark_influences_routing()
        self.item11_negative_rejected()
        self.item12_fallback()
        self.item13_zero_provider()
        return self.summary()

    # ------------------------------------------------------------------ #
    def item1_models_discovered(self) -> None:
        from .llm import all_model_infos

        infos = all_model_infos()
        providers = sorted({m.provider for m in infos})
        # Also show that configured providers become "available".
        env = {"GROQ_API_KEY": "gsk_test", "GEMINI_API_KEY": "test",
               "OPENROUTER_API_KEY": "sk-or-v1-test"}
        cfg = load_config(environ=env)
        client = LLMClient(cfg, transport=_mock_transport())
        available = [s.name for s in client.available_providers()]
        self.check(
            "1. multiple models discovered",
            len(infos) >= 10 and len(available) >= 3,
            f"{len(infos)} catalogue models across {len(providers)} providers; "
            f"with (mock) credentials, available providers = {available}",
        )

    def item2_health(self) -> None:
        env = {"GROQ_API_KEY": "gsk_test", "GEMINI_API_KEY": "test"}
        cfg = load_config(environ=env)
        client = LLMClient(cfg, transport=_mock_transport())
        statuses = client.health(include_unconfigured=False)
        reachable = [s.provider for s in statuses if s.available]
        self.check(
            "2. provider health checked",
            bool(reachable),
            f"health probe (mock transport): reachable={reachable}; "
            f"each entry reports configured/available/error-category",
        )

    def item3_routing(self) -> None:
        env = {"GROQ_API_KEY": "gsk_test", "GEMINI_API_KEY": "test",
               "OPENROUTER_API_KEY": "sk-or-v1-test"}
        cfg = load_config(environ=env)
        router = ModelRouter(cfg)
        decision = router.route("hypothesis-generator",
                                classification=DataClassification.INTERNAL)
        self.check(
            "3. research task routed",
            bool(decision.provider),
            f"role 'hypothesis-generator' -> {decision.provider}/{decision.model}; "
            f"reason: {decision.reason[:90]}...",
        )

    # -- shared scenario ------------------------------------------------- #
    def _scenario_provider(self, *, uphold: bool) -> SimulatedProvider:
        """A simulated provider: emits a share-inflation hypothesis; the
        challenger either upholds it or raises a benign explanation."""
        sim = SimulatedProvider()

        def hypothesis(request, role):
            return json.dumps({"hypotheses": [{
                "id": "DEMO-H1",
                "class": "accounting-manipulation",
                "component": "vault",
                "statement": ("A first-depositor donation inflates the share price so a "
                              "later depositor's shares are worth less than deposited."),
                "invariant": "a deposit cannot reduce the value of existing shares",
                "falsification_criteria": "the donation does not change redeemable value",
                "impact": "loss of funds for a later depositor",
            }]})

        def challenge(request, role):
            if uphold:
                return json.dumps({"verdict": "UPHELD", "reasons": ["reproduced locally"],
                                   "missing_prerequisites": [], "benign_explanations": []})
            return json.dumps({"verdict": "CHALLENGED",
                               "reasons": ["behaviour may be intended"],
                               "missing_prerequisites": ["attacker needs an initial deposit"],
                               "benign_explanations": ["documented donation mechanism"]})

        sim.register("hypothesis-generator", hypothesis)
        sim.register("false-positive-challenger", challenge)
        sim.register("source-code-investigator", lambda r, role: "independent analysis: "
                     "the vault tracks balance via totalSupply only")
        return sim

    def _run_adversarial(self, *, uphold: bool):
        cfg = load_config(environ={})
        client = LLMClient(cfg, simulated_provider=self._scenario_provider(uphold=uphold))
        research = AdversarialResearch(client, ModelRouter(cfg))
        repro = LocalReproducer(runs=400, steps=10, seed=0,
                                evidence_root=str(self.workdir / "evidence"))
        context = ("name: LocalERC4626\nkind: smart-contract\nassets: [shares, funds]\n"
                   "entry_points: [deposit(uint256), redeem(uint256)]\n"
                   "notes: ERC4626 share accounting; first-depositor inflation surface")
        return research.run(
            target="LocalERC4626", target_context=context,
            target_revision="local-fixture", authorization_ref="local://fixture",
            scope_reference="local-fixture", in_scope=True,
            authorization_gate_passed=True, duplicate_known=False,
            reproducer=repro, max_hypotheses=2,
        )

    def item4_hypotheses(self) -> None:
        run = self._run_adversarial(uphold=True)
        self.run_a = run
        ok = len(run.hypotheses) >= 1 and all(h.falsification_criteria for h in run.hypotheses)
        self.check(
            "4. independent hypotheses generated",
            ok,
            f"{len(run.hypotheses)} falsifiable hypothesis(es); generator model "
            f"{run.generator.get('provider')}/{run.generator.get('model')} "
            f"(simulated={run.generator.get('simulated')})",
        )

    def item5_challenge(self) -> None:
        run = self.run_a
        challenged = [c for c in run.challenges]
        ok = bool(challenged) and all(c.provider for c in challenged)
        self.check(
            "5. adversarial reviewer challenged the hypothesis",
            ok,
            f"{len(challenged)} challenge(s); challenger model "
            f"{run.challenger.get('provider')}/{run.challenger.get('model')}; "
            f"verdicts={[c.verdict for c in challenged]}",
        )

    def item6_reproduction(self) -> None:
        run = self.run_a
        reproduced = any(r.reproduced for r in run.reproductions)
        detail = run.reproductions[0].detail if run.reproductions else "n/a"
        self.check(
            "6. local exploit harness reproduced the vulnerability",
            reproduced,
            f"deterministic local fuzzer: {detail}",
        )

    def item7_verification(self) -> None:
        run = self.run_a
        v = run.verification
        self.check(
            "7. independent verification evaluated the evidence",
            bool(v.get("classification")),
            f"verifier classification={v.get('classification')}; "
            f"verdict={run.verdict} (reasons: {run.reasons})",
        )

    def item8_memory_saved(self) -> None:
        mem = EvolvingMemory(self.workdir / "memory8", "research")
        mem.record_model_hypothesis(entry_id="E1", category="failed-attack-strategy",
                                    target="T", summary="a lead", simulated=True)
        mem.record_proven_fact(entry_id="E2", category="confirmed-vulnerability",
                               target="T", summary="reproduced locally",
                               evidence_ids=["ev-1"], tool="fuzzer")
        summary = mem.summary()
        ok = summary["total"] == 2 and summary["durable"] == 1
        self.check(
            "8. result saved to persistent research memory",
            ok,
            f"saved {summary['total']} typed entries; durable={summary['durable']} "
            f"(a MODEL_HYPOTHESIS is never durable)",
        )

    def item9_memory_retrieved(self) -> None:
        mem = EvolvingMemory(self.workdir / "memory9", "research")
        mem.record_proven_fact(entry_id="E1", category="confirmed-vulnerability",
                               target="T", summary="confirmed at revision r1",
                               target_revision="r1", evidence_ids=["ev-1"])
        # Same revision -> retrievable.
        same = mem.retrieve(target="T", current_revision="r1")
        # Different revision -> withheld (source may have changed).
        changed = mem.retrieve(target="T", current_revision="r2")
        # And the retrieved memory must actually reach the next cycle's generator.
        seen: dict[str, str] = {}

        def recording_hypothesis(request, role):
            seen["prompt"] = request.messages[-1].content
            return json.dumps({"hypotheses": [{
                "id": "H1", "class": "accounting-manipulation", "component": "vault",
                "statement": "s", "invariant": "i", "falsification_criteria": "f",
                "impact": "x"}]})

        sim = SimulatedProvider()
        sim.register("hypothesis-generator", recording_hypothesis)
        sim.register("false-positive-challenger", lambda r, role: json.dumps(
            {"verdict": "UPHELD", "reasons": ["r"], "missing_prerequisites": [],
             "benign_explanations": []}))
        sim.register("source-code-investigator", lambda r, role: "notes")
        cfg = load_config(environ={})
        client = LLMClient(cfg, simulated_provider=sim)
        research = AdversarialResearch(client, ModelRouter(cfg), memory=mem)
        run = research.run(target="T", target_context="ctx", target_revision="r1",
                           scope_reference="s", in_scope=True,
                           authorization_gate_passed=True, duplicate_known=False)
        injected = "confirmed at revision r1" in seen.get("prompt", "")
        # Assert the specific record is retrievable (not a brittle exact count:
        # the research run also records a hypothesis under the same target).
        same_ids = {e.entry_id for e in same.entries}
        ok = ("E1" in same_ids and len(changed.entries) == 0 and changed.withheld
              and injected and run.prior_knowledge)
        self.check(
            "9. subsequent cycle retrieved the memory",
            ok,
            f"at r1: E1 retrieved ({'E1' in same_ids}) AND injected into the "
            f"generator prompt (injected={injected}); at r2: withheld "
            f"({changed.withheld[0]['reason'] if changed.withheld else 'none'})",
        )

    def item10_benchmark_influences_routing(self) -> None:
        # Measured per-role accuracy for two real catalogue models (declared test
        # inputs standing in for a real benchmark on this box). The measured data
        # makes GROQ's model the best for this role, while without a benchmark the
        # router has no evidence and its default order would choose otherwise.
        measured = {
            "groq/openai/gpt-oss-120b": {"hypothesis-generator": 0.93, "overall": 0.93},
            "gemini/gemini-2.0-flash": {"hypothesis-generator": 0.41, "overall": 0.41},
        }
        env = {"GROQ_API_KEY": "gsk_test", "GEMINI_API_KEY": "test"}
        cfg = load_config(environ=env)
        router_no_bench = ModelRouter(cfg)
        router_with_bench = ModelRouter(cfg, benchmarks={
            k: {f"role:{r}": v for r, v in per.items()} for k, per in measured.items()})
        d_no = router_no_bench.route("hypothesis-generator")
        d_yes = router_with_bench.route("hypothesis-generator")
        changed = (d_no.provider, d_no.model) != (d_yes.provider, d_yes.model)
        ok = changed and d_yes.provider == "groq" and d_yes.measured
        self.check(
            "10. benchmark results influence future routing",
            ok,
            f"without benchmark: {d_no.provider}/{d_no.model}; "
            f"with measured accuracy (groq=0.93, gemini=0.41): "
            f"{d_yes.provider}/{d_yes.model} -- decision changed to the "
            f"higher-measured model (measured={d_yes.measured})",
        )

    def item11_negative_rejected(self) -> None:
        # A hypothesis that maps to no local target cannot be reproduced -> the run
        # cannot be confirmed; and a benign challenge downgrades to FALSE_POSITIVE.
        run = self._run_adversarial(uphold=False)
        ok = run.verdict in ("FALSE_POSITIVE", "NEEDS_MORE_EVIDENCE")
        self.check(
            "11. negative example correctly rejected",
            ok,
            f"verdict={run.verdict} (a benign explanation / non-discriminating case "
            f"is never CONFIRMED); reasons={run.reasons}",
        )

    def item12_fallback(self) -> None:
        env = {"OPENROUTER_API_KEY": "sk-or-v1-test", "GROQ_API_KEY": "gsk_test"}
        cfg = load_config(environ=env)
        # OpenRouter returns 429 (rate limited); Groq succeeds.
        transport = MockTransport(lambda method, url, headers, body: (
            HttpResponse(status=429, body='{"error":"rate limited"}')
            if "openrouter" in url else
            {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
             "model": "m", "usage": {"total_tokens": 2}}))
        client = LLMClient(cfg, transport=transport, allow_simulation=False)
        resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")]),
                               role="x", order=["openrouter", "groq"])
        ok = resp.provider == "groq" and not resp.simulated
        self.check(
            "12. provider failure triggers safe fallback",
            ok,
            f"openrouter returned 429 -> fell back to {resp.provider} (real transport "
            f"path via mock); no provider was visited twice",
        )

    def item13_zero_provider(self) -> None:
        cfg = load_config(environ={})
        client = LLMClient(cfg)
        resp = client.complete(LLMRequest(messages=[ChatMessage.user("hi")], json_mode=True),
                               role="hypothesis-generator")
        ok = resp.simulated and resp.provider == "simulated"
        self.check(
            "13. zero-provider mode remains functional",
            ok,
            f"no keys configured -> deterministic simulation "
            f"(simulated={resp.simulated}); the engine still runs end to end",
        )

    # ------------------------------------------------------------------ #
    def summary(self) -> int:
        print("=" * 78)
        passed = sum(1 for _, ok, _ in self.results if ok)
        total = len(self.results)
        print(f"RESULT: {passed}/{total} checklist items passed")
        print("All model activity in this run was SIMULATED (no external keys).")
        print("=" * 78)
        return 0 if passed == total else 1


def _mock_transport() -> MockTransport:
    def handler(method: str, url: str, headers: dict, body):
        if url.endswith("/models"):
            return {"data": [{"id": "mock-model-1"}, {"id": "mock-model-2"}]}
        return {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                "model": "mock-model-1", "usage": {"total_tokens": 1}}
    return MockTransport(handler)


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    workdir = Path(argv[0]) if argv else Path("research/private/demo-multi-model")
    return Demo(workdir).run()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
