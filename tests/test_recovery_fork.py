"""End-to-end recovery/escalation tests against the real frxETH fork (mission §10.4-5).

These exercise the *actual* adaptive loop against production bytecode on a local
mainnet fork. They need Foundry (anvil) and a public Ethereum RPC, so they are
opt-in via ``BLACKHEART_FORK_TESTS=1`` and skip otherwise -- a skip is not a pass.

The two behaviours under test are the mission's core adaptive claim:
  * a step blocked by a documented precondition is *recovered* (an enabling
    operation is prefixed and the retry is reached), and
  * when the first recovery amount is too small (frxETH withholds a ratio of every
    submit), the loop *escalates* the amount instead of repeating the failure.
"""

import os
import shutil
from pathlib import Path

import pytest

FORK = os.environ.get("BLACKHEART_FORK_TESTS") == "1"
FRX_SRC = Path("/tmp/frxeth-public")
E18 = 10 ** 18


def _ready() -> bool:
    foundry_bin = Path("/home/openhands/.foundry/bin")
    have_tools = (shutil.which("anvil") is not None
                  or (foundry_bin / "anvil").exists())
    return have_tools and FRX_SRC.exists()


@pytest.fixture
def frx_target():
    if not FORK or not _ready():
        pytest.skip("set BLACKHEART_FORK_TESTS=1 with Foundry + /tmp/frxeth-public "
                    "to run the real-fork recovery tests (a skip is not a pass)")
    from blackheart.intelligence.fork_run import build_fork_target
    from blackheart.intelligence.model_builder import build_model
    from blackheart.intelligence.real_targets import (
        get_real_target, system_invariants, system_snapshot)
    from blackheart.intelligence.solidity import extract_from_project

    t = get_real_target("frax-frxeth", source_root=str(FRX_SRC))
    built = build_model(extract_from_project(t.source_root), t.model_contract)
    spec = t.spec(built, invariants=system_invariants(), snapshot=system_snapshot(),
                  sensitive=("submit", "depositEther", "deposit", "withdraw"))
    adapter, target = build_fork_target(spec)
    try:
        yield target
    finally:
        adapter.close()


def _statuses(target, seq):
    st = target.reset()
    for op, params in seq:
        target.step(st, op, "attacker", params)
    return [(r.get("operation"), r.get("status")) for r in target.execution_trace()]


def test_deposit_ether_is_blocked_without_a_large_enough_funding_prefix(frx_target):
    # The minter withholds a ratio of every submit, so a small submit does not
    # free the 32 ETH a validator deposit needs -- the precondition genuinely fails.
    small = _statuses(frx_target, [
        ("submit", {"value": 2 * E18}),
        ("depositEther", {"max_deposits": 1}),
    ])
    assert small[-1] == ("depositEther", "reverted")
    # A large submit frees enough ETH; the recovery prefix (2000 ETH) succeeds.
    large = _statuses(frx_target, [
        ("submit", {"value": 2000 * E18}),
        ("depositEther", {"max_deposits": 1}),
    ])
    assert large[-1] == ("depositEther", "ok"), large


def test_vault_deposit_needs_an_approve_then_succeeds(frx_target):
    # ERC4626 deposit pulls frxETH via transferFrom; without an allowance it
    # reverts, and the allowance recovery (approve the vault) makes it succeed.
    adapter = frx_target.adapter
    vault = dict(adapter._addresses)["sfrxeth"]
    attacker = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    without = _statuses(frx_target, [
        ("submit", {"value": 2000 * E18}),
        ("deposit", {"assets": 100 * E18, "receiver": attacker}),
    ])
    assert without[-1] == ("deposit", "reverted")
    with_approve = _statuses(frx_target, [
        ("submit", {"value": 2000 * E18}),
        ("approve", {"spender": vault, "amount": 2 ** 256 - 1}),
        ("deposit", {"assets": 100 * E18, "receiver": attacker}),
    ])
    assert with_approve[-1] == ("deposit", "ok"), with_approve


def test_adaptive_loop_synthesises_and_executes_recovery_nodes():
    # The full loop, on the real fork, must produce recovery nodes AND execute
    # them (the mission-10 frontier starvation would leave them UNEXPLORED).
    # The loop closes every target it is handed, so give it a fresh factory.
    if not FORK or not _ready():
        pytest.skip("set BLACKHEART_FORK_TESTS=1 with Foundry + /tmp/frxeth-public "
                    "to run the real-fork recovery tests (a skip is not a pass)")
    from blackheart.exploitation.loop import AdaptiveExploitationLoop, LoopBudget
    from blackheart.exploitation.strategies import StrategyBudget
    from blackheart.intelligence.fork_run import build_fork_target
    from blackheart.intelligence.model_builder import build_model
    from blackheart.intelligence.real_targets import (
        get_real_target, system_invariants, system_snapshot)
    from blackheart.intelligence.solidity import extract_from_project

    t = get_real_target("frax-frxeth", source_root=str(FRX_SRC))
    built = build_model(extract_from_project(t.source_root), t.model_contract)
    spec = t.spec(built, invariants=system_invariants(), snapshot=system_snapshot(),
                  sensitive=("submit", "depositEther", "deposit", "withdraw"))

    def factory():
        return build_fork_target(spec)[1]

    loop = AdaptiveExploitationLoop(
        factory, target_kind="evm",
        budget=LoopBudget(max_iterations=4, strategies_per_iteration=6, max_steps=5,
                          max_sequences_per_strategy=20, max_new_nodes_per_iteration=10),
        strategy_budget=StrategyBudget(max_strategies=6),
    )
    report = loop.run()
    nodes = report.graph["nodes"]
    recovery = [n for n in nodes if n["kind"] == "recovery"]
    assert recovery, "the loop must synthesise recovery strategies on a blocked target"
    executed = [n for n in recovery if n["status"] != "UNEXPLORED"]
    assert executed, "recovery nodes must be executed, not left on the frontier"
    # A campaign that found nothing must not claim the target is secure.
    assert report.verdict["verdict"] != "CLEAN_NEGATIVE"
