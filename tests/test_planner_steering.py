"""The actor chooses its own arguments, so a gate is not a wall.

A planner that only sweeps one parameter at a time cannot cross a conjunction:
``msg.value >= minDeposit && block.timestamp >= unlockTime`` is false with
either alone, so the deposit that funds the drain is never made and the drain
reads as unreachable. The actor also chooses *who* a deposit credits, so a
``balances[holder]`` write satisfies a ``balanceOf(msg.sender) != 0`` guard only
when ``holder`` is the actor.

Both are arguments of the operation, not privileges, which is why finding them
is sound. Each costs one evaluation, not one execution.

`SteeredVault` funds through `depositFor(address)` behind a gate whose two
arguments must move in opposite directions (a value at or above the minimum and
a clock past an unlock beyond every declared clock value), so no one-axis
sweep and no diagonal of the declared alphabet reaches it; it never debits the claim on withdrawal; `SteeredVaultGuarded` debits it and
stays clean. The same vulnerable contract with the steering removed is a miss at
the same budget, which is what proves the steering is what found it.
"""
from pathlib import Path

import blackheart.discovery.planner as planner
from blackheart.discovery.certify import certify_path
from blackheart.discovery.planner import plan_to_violation
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "steered_args"


def _target(name: str):
    path = FIXTURE / f"{name}.sol"
    surfaces = {s.name: s for s in scan_source(path.read_text(), str(path))}
    return synthesize(surfaces[name], registry=surfaces)[0]


def test_a_conjunctive_gate_is_crossed_with_the_actors_own_arguments():
    target = _target("SteeredVault")
    deposit = next(op for op in target.ops() if op.name == "depositFor")
    base = planner._goal_param_sets(deposit)[0]
    assert base["__value__"] < 100 and base["__block_timestamp__"] < 50_000_000

    steered = planner._guard_steered(target, deposit, base, "attacker", target.reset())
    crossed = [c for c in steered
               if c["__value__"] >= 100 and c["__block_timestamp__"] >= 50_000_000]
    assert crossed, steered


def test_the_plan_funds_the_actor_and_breaks_the_solvency_invariant():
    target = _target("SteeredVault")
    result = plan_to_violation(target, goals=("withdraw",), max_depth=3,
                               attempts_cap=4_000, param_cap=12)
    assert result.found, result.reason
    assert [step.action for step in result.steps] == ["depositFor", "withdraw"]
    deposit = result.steps[0]
    # The step that funds the drain is the actor's, and it satisfies the gate.
    assert deposit.params["holder"] == "attacker"
    assert deposit.params["__value__"] >= 100
    assert deposit.params["__block_timestamp__"] >= 50_000_000
    assert "solvency" in result.invariant

    certificate = certify_path(target, result.steps)
    assert certificate.proven
    assert certificate.reproducible


def test_the_guarded_twin_is_not_funded_into_a_drain():
    target = _target("SteeredVaultGuarded")
    result = plan_to_violation(target, goals=("withdraw",), max_depth=3,
                               attempts_cap=4_000, param_cap=12)
    assert not result.found, [step.action for step in result.steps]


def test_the_same_search_without_steering_misses(monkeypatch):
    """The measurement behind the rule: one-axis sweeps do not cross a gate."""
    def unsteered(target, op, params, actor, state, reads=frozenset(), cap=4):
        return [params]

    monkeypatch.setattr(planner, "_guard_steered", unsteered)
    target = _target("SteeredVault")
    result = plan_to_violation(target, goals=("withdraw",), max_depth=3,
                               attempts_cap=4_000, param_cap=12)
    assert not result.found


def test_a_write_keyed_by_a_parameter_is_keyed_by_the_actor():
    """``balances[holder] += x`` credits the actor only when ``holder`` is it."""
    target = _target("SteeredVault")
    deposit = next(op for op in target.ops() if op.name == "depositFor")
    model = target.op_model("depositFor")
    keys = planner._write_key_params(model, frozenset({"balances"}),
                                     deposit.param_domain)
    assert keys == ["holder"]


def test_a_fixed_deployment_slot_is_not_chosen_twice():
    """A deployment value is fixed by the first operation that carries it."""
    from blackheart.ingest.synthesize import _DEPLOY_CHOSEN

    frame = {"closingTime": 10, _DEPLOY_CHOSEN: ("closingTime",)}
    params = {"__deploy__closingTime": 0, "__value__": 0}
    assert planner._knobs(("bin", "<", ("id", "closingTime"), ("num", 5)),
                          params, frame) == []
    assert planner._knobs(("bin", "<", ("id", "closingTime"), ("num", 5)),
                          params, {}) == ["__deploy__closingTime"]


def test_a_state_gate_does_not_block_parameter_steering():
    """A gate on a state variable is not an argument the operation carries.

    Counting ``if (paused) revert()`` as a knob made
    ``len(values) != len(knobs)`` hold always, so steering returned nothing and
    the goal ran only at its all-minimum corner -- Bankr's ``stake`` refused on
    ``amount == 0`` for 20,000 attempts while ``amount = 1`` was in the domain.
    """
    contract = scan_source("""
pragma solidity 0.8.20;
contract Gate {
    bool public paused;
    mapping(address => uint256) public balances;
    function stake(uint256 amount) external {
        if (amount == 0) revert();
        if (paused) revert();
        balances[msg.sender] += amount;
    }
}
""", "Gate.sol")[0]
    target, _ = synthesize(contract)
    op = next(o for o in target.ops() if o.name == "stake")
    base = {name: values[0] for name, values in op.param_domain.items()}
    candidates = planner._guard_steered(
        target, op, base, "attacker", target.reset())
    assert any(c.get("amount", 0) > 0 for c in candidates), candidates


def test_the_goal_probe_tries_a_gate_consistent_argument():
    """The probe must not convict a goal at its all-minimum corner.

    ``if (amount == 0) revert()`` makes the minimum corner refuse while
    ``amount = 1`` is declared; probing only that corner reported the goal as
    unreachable and named a guard the actor's own argument satisfies.
    """
    contract = scan_source("""
pragma solidity 0.8.20;
contract Gate {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function stake(uint256 amount) external {
        if (amount == 0) revert();
        balances[msg.sender] += amount;
        totalSupply += amount;
    }
}
""", "Gate.sol")[0]
    target, _ = synthesize(contract)
    result = plan_to_violation(target, goals=("stake",), max_depth=1)
    first = result.diagnostics[0]
    assert first["accepted_first"] is True, first
    assert first["refused"] == "", first
