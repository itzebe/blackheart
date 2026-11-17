"""Mission 11 §2.2/§4.E: precondition-recovery planning (offline tests).

These pin the *decision* logic: which precondition maps to which enabling plan,
and -- crucially -- that a precondition reachable only by a privileged actor is
reported as NOT_RECOVERABLE (a boundary), never as a clean negative or as a
fabricated plan.
"""

from __future__ import annotations

import pytest

from blackheart.exploitation.recovery import (
    plan_recovery_variants,
    NOT_RECOVERABLE,
    RECOVERY_PLANNED,
    UNKNOWN_PRECONDITION,
    plan_recoveries,
    plan_recovery,
)
from blackheart.statespace.model import Actor, Operation, SystemModel


def _model(ops, actors=None):
    actors = actors or [
        Actor(name="attacker", unprivileged=True),
        Actor(name="owner", unprivileged=False),
    ]
    return SystemModel(
        target="T", actors=actors, operations=ops,
        invariants=(), transitions=(),
    )


def test_funding_recovery_prefers_unprivileged_enabler():
    m = _model([
        Operation(name="depositEther", actor_roles=(), effect="calls depositEther",
                  sensitive=True),
        Operation(name="submit", actor_roles=(), effect="mint frxETH to sender"),
        Operation(name="ownerMint", actor_roles=("owner",), effect="mint frxETH to sender"),
    ])
    plan = plan_recovery(precondition="balance/allowance", model=m,
                         failed_operation="depositEther")
    assert plan.outcome == RECOVERY_PLANNED
    assert [e["operation"] for e in plan.enabling] == ["submit"]


def test_funding_not_recoverable_when_only_privileged_mints():
    m = _model([
        Operation(name="withdraw", actor_roles=(), effect="withdraw"),
        Operation(name="ownerMint", actor_roles=("owner",), effect="mint frxETH"),
    ])
    plan = plan_recovery(precondition="balance/allowance", model=m,
                         failed_operation="withdraw")
    assert plan.outcome == NOT_RECOVERABLE
    assert not plan.enabling


def test_access_recovery_finds_nomination_bypass():
    m = _model([
        Operation(name="nominateNewOwner", actor_roles=(), effect="nominate new owner"),
        Operation(name="acceptOwnership", actor_roles=(), effect="accept ownership"),
        Operation(name="sensitiveSet", actor_roles=("owner",), effect="set"),
    ])
    plan = plan_recovery(precondition="access control", model=m,
                         failed_operation="sensitiveSet")
    assert plan.outcome == RECOVERY_PLANNED
    assert [e["operation"] for e in plan.enabling] == ["nominateNewOwner", "acceptOwnership"]


def test_access_not_recoverable_without_bypass():
    m = _model([
        Operation(name="sensitiveSet", actor_roles=("owner",), effect="set"),
        Operation(name="other", actor_roles=("owner",), effect="other"),
    ])
    plan = plan_recovery(precondition="access control", model=m,
                         failed_operation="sensitiveSet")
    assert plan.outcome == NOT_RECOVERABLE
    assert plan.needs_privilege is False  # the *plan* needs privilege; it is not offered


def test_amount_recovery_returns_parameter_fix_not_a_prefix():
    m = _model([Operation(name="deposit", actor_roles=(), effect="deposit")])
    plan = plan_recovery(precondition="amount limit", model=m,
                         failed_operation="deposit",
                         param_domains={"deposit": {"amount": [0, 1, 10]}})
    assert plan.outcome == RECOVERY_PLANNED
    assert plan.parameter_fix == {"amount": 1}
    assert plan.enabling == []


def test_unknown_precondition_is_reported_not_guessed():
    m = _model([Operation(name="x", actor_roles=(), effect="x")])
    plan = plan_recovery(precondition="weird new class", model=m)
    assert plan.outcome == UNKNOWN_PRECONDITION


def test_recovery_names_concrete_params_from_domains():
    m = _model([Operation(name="submit", actor_roles=(), effect="mint")])
    plan = plan_recovery(precondition="balance/allowance", model=m,
                         failed_operation="transfer",
                         param_domains={"submit": {"value": [1, 32 * 10**18]}},
                         amount_hint=32 * 10**18)
    assert plan.enabling[0]["params"] == {"value": 32 * 10**18}


def test_plan_recoveries_handles_attempt_dict():
    m = _model([Operation(name="submit", actor_roles=(), effect="mint")])
    plans = plan_recoveries(attempt={"precondition": "balance/allowance"}, model=m,
                            param_domains={"submit": {"value": [1]}})
    assert len(plans) == 1 and plans[0].outcome == RECOVERY_PLANNED


def test_tokenisation_does_not_confuse_pause_submits_with_funding():
    # `togglePauseSubmits` contains "submit" as a substring but its tokens are
    # {toggle, pause, submits}; it must NOT be offered as a funding recovery.
    m = _model([
        Operation(name="togglePauseSubmits", actor_roles=("attacker",),
                  effect="pause submits"),
        Operation(name="realSubmit", actor_roles=("attacker",),
                  effect="mint frxETH to the caller"),
    ])
    plan = plan_recovery(precondition="balance/allowance", model=m,
                         failed_operation="withdraw")
    assert plan.outcome == RECOVERY_PLANNED
    assert [e["operation"] for e in plan.enabling] == ["realSubmit"]


def test_variants_give_alternatives_so_a_guarded_enabler_is_not_a_dead_end():
    m = _model([
        Operation(name="submit", actor_roles=("attacker",), effect="mint to caller"),
        Operation(name="mint", actor_roles=("attacker",), effect="mint to caller"),
        Operation(name="deposit", actor_roles=("attacker",), effect="deposit"),
    ])
    plans = plan_recovery_variants(precondition="balance/allowance", model=m,
                                   failed_operation="withdraw", limit=3)
    assert len(plans) == 3
    assert {p.enabling[0]["operation"] for p in plans} == {"submit", "mint", "deposit"}


# --------------------------------------------------------------------------- #
# Loop integration: the adapt step must synthesise recovery nodes.
# --------------------------------------------------------------------------- #

class _FakeRec:
    def __init__(self) -> None:
        self.adaptations: list = []


class _FakeReport:
    budget_exhausted = False


def test_loop_adapt_creates_a_recovery_node_for_a_blocked_precondition():
    from blackheart.exploitation.graph import Attempt, AttackResearchGraph
    from blackheart.exploitation.loop import AdaptiveExploitationLoop
    from blackheart.exploitation.strategies import StrategyBudget, StrategyGenerator
    from blackheart.statespace.fixtures import make_fixture

    fixture = make_fixture("stale-authorization")
    model = fixture.model()
    gen = StrategyGenerator(model, budget=StrategyBudget(max_strategies=8))
    base = gen.generate().strategies[0]
    graph = AttackResearchGraph(target=model.target)
    graph.add_strategy(base)
    # A blocked precondition (the exact shape mission 10 mislabelled).
    graph.record_attempt(base.strategy_id, Attempt(
        attempt_id="a0", outcome="EXPLORATION_LIMITED",
        diagnosis_kind="PRECONDITION_UNSATISFIED", precondition="balance/allowance",
    ))
    loop = AdaptiveExploitationLoop(lambda: make_fixture("stale-authorization"))
    # The fixture has no unprivileged funding op, so this is a boundary, not a plan.
    adaptations = loop._adapt(graph, model, _FakeRec(), _FakeReport())
    assert any("NOT recoverable" in a or "not recoverable" in a for a in adaptations)

    # Now an access-control block: the fixture's `revoke` is owner-only, but there
    # is no unprivileged nomination, so it is also a boundary (correctly).
    graph2 = AttackResearchGraph(target=model.target)
    graph2.add_strategy(base)
    graph2.record_attempt(base.strategy_id, Attempt(
        attempt_id="a0", outcome="EXPLORATION_LIMITED",
        diagnosis_kind="PRECONDITION_UNSATISFIED", precondition="access control",
    ))
    adaptations2 = loop._adapt(graph2, model, _FakeRec(), _FakeReport())
    assert adaptations2  # it said something honest rather than looping silently


def test_loop_adapt_builds_recovery_node_when_an_enabler_exists():
    from blackheart.exploitation.graph import Attempt, AttackResearchGraph
    from blackheart.exploitation.loop import AdaptiveExploitationLoop
    from blackheart.exploitation.strategies import ResearchStrategy
    from blackheart.statespace.hypotheses import SequenceStep
    from blackheart.statespace.model import Actor, Operation, SystemModel

    model = SystemModel(
        target="T",
        actors=[Actor(name="attacker", unprivileged=True),
                Actor(name="owner", unprivileged=False)],
        operations=[
            Operation(name="submit", actor_roles=("attacker",),
                      effect="mint the asset to the caller"),
            Operation(name="moveWithheldETH", actor_roles=("attacker",),
                      effect="move withheld"),
        ],
        invariants=[], transitions=[],
    )
    # A base shape that does NOT already contain the funding op: it is blocked on
    # the balance that `submit` would create.
    base = ResearchStrategy(
        strategy_id="test:move", kind="primitive", title="move withheld",
        shape=[SequenceStep("attacker", "moveWithheldETH", {"amount": 1})],
    )
    graph = AttackResearchGraph(target=model.target)
    graph.add_strategy(base)
    graph.record_attempt(base.strategy_id, Attempt(
        attempt_id="a0", outcome="EXPLORATION_LIMITED",
        diagnosis_kind="PRECONDITION_UNSATISFIED", precondition="balance/allowance",
    ))
    loop = AdaptiveExploitationLoop(lambda: None)  # not executed in _adapt
    adaptations = loop._adapt(graph, model, _FakeRec(), _FakeReport())
    recovery_nodes = [n for n in graph.nodes.values() if n.kind == "recovery"]
    assert recovery_nodes, "a recovery node must be synthesised"
    assert any("recovery for" in a for a in adaptations)
    # The recovery node's shape is the enabling prefix + the base shape.
    node = recovery_nodes[0]
    assert node.shape[0]["operation"] == "submit"
    assert node.shape[1]["operation"] == "moveWithheldETH"


def test_recovery_is_idempotent_and_does_not_recurse():
    # A shape that already contains the enabling op must NOT be re-prefixed:
    # recover(recover(x)) -> recover(recover(recover(x))) would never terminate.
    from blackheart.exploitation.loop import _recovery_strategy
    from blackheart.exploitation.recovery import RecoveryPlan, RECOVERY_PLANNED
    from blackheart.exploitation.strategies import ResearchStrategy
    from blackheart.statespace.hypotheses import SequenceStep

    base = ResearchStrategy(
        strategy_id="test:s", kind="recovery", title="submit then move",
        shape=[SequenceStep("attacker", "submit", {"value": 1}),
               SequenceStep("attacker", "moveWithheldETH", {})],
    )
    plan = RecoveryPlan(precondition="balance/allowance", outcome=RECOVERY_PLANNED,
                        enabling=[{"actor": "attacker", "operation": "submit", "params": {}}])
    assert _recovery_strategy(plan, base) is None


def test_escalation_multiplies_the_funding_amount():
    # A ratio-based withhold means a small funding amount never satisfies the
    # precondition; the loop must escalate rather than repeat the same value.
    from blackheart.exploitation.loop import AdaptiveExploitationLoop
    from blackheart.exploitation.strategies import ResearchStrategy
    from blackheart.statespace.hypotheses import SequenceStep
    from blackheart.statespace.model import Actor, Operation, SystemModel

    model = SystemModel(
        target="T", actors=[Actor(name="attacker", unprivileged=True)],
        operations=[
            Operation(name="submit", actor_roles=("attacker",), effect="mint to caller"),
            Operation(name="depositEther", actor_roles=("attacker",), effect="deposit"),
        ],
        invariants=[], transitions=[],
    )
    node = ResearchStrategy(
        strategy_id="recover(x)", kind="recovery", title="submit then deposit",
        shape=[SequenceStep("attacker", "submit", {"value": 2 * 10**18}),
               SequenceStep("attacker", "depositEther", {"max_deposits": 1})],
    )
    loop = AdaptiveExploitationLoop(lambda: None)
    esc = loop._escalate_funding_strategy(_node_like(node), model)
    assert esc is not None
    assert esc.shape[0].params["value"] == 2 * 10**18 * 1000  # x1000
    assert esc.shape[1].params["max_deposits"] == 1          # non-funding step untouched


def test_recovery_nodes_outrank_blind_refinement_in_the_frontier():
    from blackheart.exploitation.graph import AttackResearchGraph
    from blackheart.exploitation.strategies import ResearchStrategy
    from blackheart.statespace.hypotheses import SequenceStep

    graph = AttackResearchGraph(target="T")
    seed = ResearchStrategy(strategy_id="prim", kind="primitive", title="p",
                            shape=[SequenceStep("attacker", "op", {})])
    graph.add_strategy(seed)
    recovery = ResearchStrategy(strategy_id="recover(prim)", kind="recovery", title="r",
                                shape=[SequenceStep("attacker", "fund", {}),
                                       SequenceStep("attacker", "op", {})],
                                lineage=("prim",), combinator="recovery")
    graph.add_strategy(recovery)
    ordered = graph.next_candidates()
    assert ordered[0].node_id == "recover(prim)"


class _NodeLike:
    """A minimal stand-in exposing the attributes `_escalate_funding_strategy` reads."""

    def __init__(self, strategy):
        self.node_id = strategy.strategy_id
        self.title = strategy.title
        self.categories = strategy.categories
        self.levers = strategy.levers
        self.outcomes = strategy.outcomes
        self.shape = [s.to_dict() for s in strategy.shape]


def _node_like(strategy):
    return _NodeLike(strategy)


class _FakeOp:
    def __init__(self, name, target):
        self.name = name
        self.target = target


class _FakeCase:
    def __init__(self, ops):
        self.ops = ops


class _FakeAdapter:
    def __init__(self, ops, addresses):
        self.case = _FakeCase(ops)
        self._addresses = addresses


class _FakeTarget:
    def __init__(self, adapter):
        self.adapter = adapter


def test_allowance_recovery_prefixes_approve_for_the_target_contract():
    # A failed deposit pulls funds via transferFrom; the recovery must approve the
    # *vault* (the operation's target), not the token the attacker already holds.
    from blackheart.exploitation.loop import AdaptiveExploitationLoop
    from blackheart.exploitation.strategies import ResearchStrategy
    from blackheart.statespace.hypotheses import SequenceStep
    from blackheart.statespace.model import Actor, Operation, SystemModel

    model = SystemModel(
        target="T", actors=[Actor(name="attacker", unprivileged=True)],
        operations=[
            Operation(name="approve", actor_roles=("attacker",), effect="approve spender"),
            Operation(name="deposit", actor_roles=("attacker",), effect="deposit"),
        ],
        invariants=[], transitions=[],
    )
    vault = "0xac3E018457B222d93114458476f3E3416Abbe38F"
    adapter = _FakeAdapter([_FakeOp("deposit", "sfrxeth")], {"sfrxeth": vault})
    loop = AdaptiveExploitationLoop(lambda: _FakeTarget(adapter))
    node = _node_like(ResearchStrategy(
        strategy_id="prim:deposit", kind="primitive", title="deposit",
        shape=[SequenceStep("attacker", "deposit", {"assets": 100})],
    ))
    rec = loop._allowance_recovery_strategy(node, model)
    assert rec is not None
    assert rec.shape[0].operation == "approve"
    assert rec.shape[0].params.get("spender") == vault
    assert rec.shape[1].operation == "deposit"
    # Bounded: an already-approved shape is not re-approved.
    again = _node_like(ResearchStrategy(
        strategy_id="approve-recover(prim:deposit)", kind="recovery", title="x",
        shape=[SequenceStep("attacker", "approve", {}),
               SequenceStep("attacker", "deposit", {})],
    ))
    assert loop._allowance_recovery_strategy(again, model) is None


def test_allowance_recovery_is_skipped_without_an_approve_operation():
    from blackheart.exploitation.loop import AdaptiveExploitationLoop
    from blackheart.exploitation.strategies import ResearchStrategy
    from blackheart.statespace.hypotheses import SequenceStep
    from blackheart.statespace.model import Actor, Operation, SystemModel

    model = SystemModel(
        target="T", actors=[Actor(name="attacker", unprivileged=True)],
        operations=[Operation(name="deposit", actor_roles=("attacker",), effect="deposit")],
        invariants=[], transitions=[],
    )
    loop = AdaptiveExploitationLoop(lambda: None)
    node = _node_like(ResearchStrategy(
        strategy_id="prim:deposit", kind="primitive", title="deposit",
        shape=[SequenceStep("attacker", "deposit", {})],
    ))
    assert loop._allowance_recovery_strategy(node, model) is None
