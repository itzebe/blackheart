"""A model may propose a plan; the engine grounds it or falls back."""

from __future__ import annotations

import json
from types import SimpleNamespace

from blackheart.budget import Budget
from blackheart.cli import main
from blackheart.planner import Plan, deterministic_plan, plan_next


class _Provider:
    def __init__(self, *, structured=None, text="", ok=True, simulated=False,
                 error="", provider="fake", model="fake-1"):
        self.structured = structured
        self.text = text
        self.ok = ok
        self.simulated = simulated
        self.error = error
        self.provider = provider
        self.model = model
        self.prompt_tokens = 3
        self.completion_tokens = 5
        self.calls = 0

    def complete(self, prompt, **kwargs):
        self.calls += 1
        return SimpleNamespace(
            structured=self.structured, text=self.text, ok=self.ok,
            simulated=self.simulated, error=self.error, provider=self.provider,
            model=self.model, prompt_tokens=self.prompt_tokens,
            completion_tokens=self.completion_tokens,
        )


def _step(engine="scan", objective="attack-surface discovery"):
    return {"objective": objective, "engine": engine,
            "action": "do the work", "reason": "it outranks the alternatives",
            "evidence": "a named artifact"}


def test_no_provider_is_a_deterministic_plan_not_an_error():
    plan = plan_next({"target": "vault"})
    assert plan.status == "FALLBACK"
    assert len(plan.steps) == 3
    assert plan.steps[0].engine == "scan"


def test_grounded_steps_are_accepted():
    provider = _Provider(structured={"steps": [_step()]})
    plan = plan_next({"target": "vault"}, provider=provider,
                     known_engines=("scan", "assure"))
    assert plan.status == "OK"
    assert plan.steps[0].engine == "scan"
    assert provider.calls == 1


def test_unknown_engine_is_rejected_and_falls_back():
    provider = _Provider(structured={"steps": [_step(engine="magic")]})
    plan = plan_next({"target": "vault"}, provider=provider,
                     known_engines=("scan", "assure"))
    assert plan.status == "UNGROUNDED"
    assert plan.rejected and "engine" in plan.rejected[0]["reason"]
    assert plan.steps  # the deterministic plan is still shown


def test_partial_plan_keeps_the_grounded_steps():
    provider = _Provider(structured={"steps": [_step(), _step(engine="magic")]})
    plan = plan_next({"target": "vault"}, provider=provider,
                     known_engines=("scan", "assure"))
    assert plan.status == "PARTIAL"
    assert len(plan.steps) == 1
    assert len(plan.rejected) == 1


def test_unknown_objective_is_rejected():
    provider = _Provider(structured={"steps": [_step(objective="invented")]})
    plan = plan_next({"target": "vault"}, provider=provider,
                     known_engines=("scan",),
                     known_objectives=("attack-surface discovery",))
    assert plan.status == "UNGROUNDED"


def test_malformed_answer_falls_back():
    provider = _Provider(text="not json")
    plan = plan_next({"target": "vault"}, provider=provider)
    assert plan.status == "FALLBACK"
    assert plan.steps


def test_failed_call_falls_back():
    provider = _Provider(ok=False, error="network down")
    plan = plan_next({"target": "vault"}, provider=provider)
    assert plan.status == "FALLBACK"
    assert "network down" in plan.error


def test_simulated_provider_falls_back():
    provider = _Provider(structured={"steps": [_step()]}, simulated=True)
    plan = plan_next({"target": "vault"}, provider=provider)
    assert plan.status == "FALLBACK"
    assert plan.simulated is True


def test_exhausted_budget_does_not_call_the_provider():
    provider = _Provider(structured={"steps": [_step()]})
    budget = Budget(max_tokens=1, max_turns=1)
    budget.charge_tokens(100)
    plan = plan_next({"target": "vault"}, provider=provider, budget=budget)
    assert plan.status == "FALLBACK"
    assert provider.calls == 0


def test_deterministic_plan_prefers_candidates():
    context = {"target": "vault", "candidates": [_step(engine="assure")]}
    steps = deterministic_plan(context)
    assert steps[0].engine == "assure"


def test_plan_cli_is_deterministic_by_default(capsys):
    rc = main(["plan", "--target", "vault", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["status"] == "FALLBACK"
    assert payload["steps"]
    assert payload["steps"][0]["engine"] == "scan"


def test_plan_verdict_line_never_calls_a_plan_a_finding():
    plan = Plan(status="OK", steps=deterministic_plan({}))
    assert "grounded" in plan.verdict_line().lower()


def test_a_declared_link_outranks_a_flow_and_a_claim_that_survived():
    """A composition is the only model that moves the callee's state, so it is ranked
    above a flow lead and a claim that only survived within a bound."""
    from blackheart.drive.planner import plan

    actions = plan(
        claims=[{"status": "SURVIVED", "subject": "onlyOwner", "location": "C.sol:1",
                 "hint": "authorization:"}],
        flows=[{"contract": "C", "function": "f", "guarded": False,
                "sink_kind": "call", "sink": "token.transfer", "source": "amount"}],
        compositions=[{"caller": "Attacker", "callee": "Bank", "receivers": 1}],
    )
    order = [a.kind for a in actions]
    assert order.index("protocol") < order.index("flow")
    assert order.index("protocol") < order.index("claim")
    assert actions[order.index("protocol")].target == "Attacker -> Bank"
