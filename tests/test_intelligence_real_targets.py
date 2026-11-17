"""Mission 10: the Frax real-target registry, the program gate, and fork runs.

Split out from ``test_intelligence_frontend.py`` because these touch the *real*
target registry and (optionally) the network. The registry/model tests are
offline; the fork campaign test needs anvil + a mainnet RPC and skips otherwise.

A skip is not a pass: the fork test asserts a *coverage-honest* outcome (the loop
ran, and if nothing was found the verdict says so rather than claiming safety).
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from blackheart.eligibility import evaluate
from blackheart.exploitation.loop import LoopBudget
from blackheart.exploitation.strategies import StrategyBudget
from blackheart.intelligence.intake import verify_deployments
from blackheart.intelligence.model_builder import build_model
from blackheart.intelligence.real_targets import (
    get_real_target,
    program_for,
    system_invariants,
    system_snapshot,
)
from blackheart.intelligence.solidity import extract_from_project, find_solc

FRAX_SOURCE = Path("/tmp/frxeth-public")


def _have_anvil() -> bool:
    return shutil.which("anvil") is not None or Path(
        "/home/openhands/.foundry/bin/anvil").exists()


def _have_network() -> bool:
    import urllib.request
    try:
        req = urllib.request.Request(
            "https://ethereum-rpc.publicnode.com",
            data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}',
            headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5).read()
        return True
    except Exception:  # noqa: BLE001
        return False


# --------------------------------------------------------------------------- #
# The registry is data; it must be internally consistent and honest
# --------------------------------------------------------------------------- #

def test_frax_registry_records_real_addresses_and_scope_sentence():
    t = get_real_target("frax-frxeth")
    assert t.chain == "ethereum"
    addrs = {c.address.lower() for c in t.contracts}
    # the three canonical mainnet addresses (checksummed in the registry)
    assert "0xbafa44efe7901e04e39dad13167d089c559c1138" in addrs  # minter
    assert "0x5e8422345238f34275888049021821e8e08caa1f" in addrs  # frxETH
    assert "0xac3e018457b222d93114458476f3e3416abbe38f" in addrs  # sfrxETH
    # the scope sentence is the authorization the whole engagement rests on
    assert "frxeth" in t.scope_sentence.lower()
    assert "deployer" in t.scope_sentence.lower()


def test_unknown_target_key_is_an_explicit_error():
    with pytest.raises(KeyError):
        get_real_target("no-such-target")


# --------------------------------------------------------------------------- #
# The program gate must fail closed on unproven facts
# --------------------------------------------------------------------------- #

def test_program_for_leaves_unproven_facts_unknown_and_blocks_the_gate():
    t = get_real_target("frax-frxeth")
    prog = program_for(t, checked_at="2026-11-17")
    # facts we can honestly read from the brief
    assert prog.program_active is True
    assert prog.zero_cost is True
    # facts the brief does not publish must NOT be assumed true
    assert prog.safe_harbor == "unknown"
    assert prog.nigerian_eligible == "unknown"
    assert prog.payout_feasible == "unknown"
    decision = evaluate(prog)
    assert decision.viable is False
    joined = " ".join(decision.blockers).lower()
    assert "safe_harbor" in joined and "payout" in joined


def test_program_for_is_deterministic_and_hashes_its_evidence():
    t = get_real_target("frax-frxeth")
    a = program_for(t, checked_at="2026-11-17")
    b = program_for(t, checked_at="2026-11-17")
    assert a.brief_sha256 == b.brief_sha256
    assert len(a.brief_sha256) == 64  # a real content hash, not a placeholder


# --------------------------------------------------------------------------- #
# Report aggregation (offline; a regression guard)
# --------------------------------------------------------------------------- #

def test_steps_executed_is_summed_from_the_graph_not_left_at_zero():
    from blackheart.intelligence.fork_run import _steps_executed
    graph = {"nodes": [
        {"attempts": [{"steps_executed": 2}, {"steps_executed": 3}]},
        {"attempts": [{"steps_executed": 5}]},
        {"attempts": []},
    ]}
    assert _steps_executed(graph) == 10
    # a node with no steps field, or a missing graph, must not raise or lie
    assert _steps_executed({"nodes": [{"attempts": [{}]}]}) == 0
    assert _steps_executed(None) == 0


def test_address_binding_tolerates_solidity_underscore_names():
    """Regression (Defect 5): bindings keyed ``recipient``/``owner`` never matched
    ABI parameters named ``_recipient``/``_owner``, so every address argument fell
    back to the zero address and every call that needs a real counterparty reverted
    before it could be tested. The lookup must normalise the leading underscore."""
    from blackheart.intelligence.fork_case import _lookup_binding

    bindings = {"recipient": ("0xAAA", "0xBBB"), "owner": ("0xCCC",)}
    assert _lookup_binding("recipient", bindings) == ("0xAAA", "0xBBB")
    assert _lookup_binding("_recipient", bindings) == ("0xAAA", "0xBBB")
    assert _lookup_binding("_owner", bindings) == ("0xCCC",)
    # an unbound parameter is None (the caller then applies the type default),
    # never a silent zero-address substitution
    assert _lookup_binding("_amount", bindings) is None
    assert _lookup_binding("anything", {}) is None


# --------------------------------------------------------------------------- #
# Model + invariants against the real source (offline; needs the source + solc)
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(find_solc() is None or not FRAX_SOURCE.exists(),
                    reason="needs solc + the fetched Frax source")
def test_model_from_real_frax_source_marks_privileged_ops():
    t = get_real_target("frax-frxeth", source_root=str(FRAX_SOURCE))
    built = build_model(extract_from_project(t.source_root), t.model_contract)
    by_name = {o.name: o for o in built.model.operations}
    # the ETH-recovery path is owner-gated in the real source
    assert "recoverEther" in by_name
    assert by_name["recoverEther"].guard_roles == ("owner",)
    # the public deposit path is not
    assert by_name["submit"].guard_roles == ()
    # the minter depends on the frxETH/sfrxETH contracts it calls into (a real
    # external dependency discovered from the AST, not a hardcoded list)
    deps = {d.lower() for d in built.model.dependencies}
    assert {"frxeth", "sfrxeth"} <= deps


@pytest.mark.skipif(find_solc() is None or not FRAX_SOURCE.exists(),
                    reason="needs solc + the fetched Frax source")
def test_vault_solvency_invariant_is_present_and_conservative():
    inv = {i[0]: i for i in system_invariants()}
    assert "INV-VAULT-SOLVENT" in inv
    _, _, predicate = inv["INV-VAULT-SOLVENT"]
    # exactly solvent -> holds
    assert predicate({"sfrx_supply": 100, "price_per_share": 10**18,
                      "vault_frxeth": 100})
    # vault short by more than a share -> does NOT hold (the check can fail)
    assert not predicate({"sfrx_supply": 100, "price_per_share": 10**18,
                          "vault_frxeth": 10})
    # missing reads -> conservative True (never a spurious violation)
    assert predicate({})


# --------------------------------------------------------------------------- #
# Deployment verification against the live chain (network-gated)
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(not _have_network(), reason="no mainnet RPC reachable")
def test_live_deployments_are_verified_by_code_presence():
    from blackheart.intelligence.intake import TargetContract, TargetDescriptor
    t = get_real_target("frax-frxeth")
    descriptor = TargetDescriptor(
        project=t.project, chain=t.chain, rpc_url=t.rpc_url,
        source_repo=t.source_repo,
        contracts=[TargetContract(key=c.key, label=c.label, address=c.address)
                   for c in t.contracts],
    )
    facts = verify_deployments(descriptor)
    assert facts and all(f.verified for f in facts), [f.to_dict() for f in facts]
    assert all(f.code_size > 0 for f in facts)


# --------------------------------------------------------------------------- #
# The end-to-end fork campaign (anvil + network-gated)
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(not _have_anvil() or not _have_network(),
                    reason="needs anvil + a mainnet RPC")
@pytest.mark.slow
def test_fork_campaign_runs_and_reports_a_coverage_honest_verdict():
    from blackheart.intelligence.fork_run import run_fork_case

    t = get_real_target("frax-frxeth", source_root=str(FRAX_SOURCE))
    built = build_model(extract_from_project(t.source_root), t.model_contract)
    spec = t.spec(built, invariants=system_invariants(),
                  snapshot=system_snapshot(),
                  sensitive=("submit", "submitAndDeposit", "depositEther"))
    report = run_fork_case(
        spec,
        budget=LoopBudget(max_iterations=1, strategies_per_iteration=4,
                          max_steps=2, max_sequences_per_strategy=8),
        strategy_budget=StrategyBudget(max_strategies=4),
    )
    assert report.executed is True, report.errors
    assert report.operations, "the fork case must expose the target's real ops"
    # Regression: steps_executed must reflect the attempts that actually ran,
    # never 0 while sequences were tried (the loop's iteration records do not
    # carry it; the graph's per-attempt records do).
    if report.sequences_tried:
        assert report.steps_executed > 0, report.to_dict()
    assert report.verdict in {"EXPLOIT_CONFIRMED", "INSUFFICIENT_EVIDENCE",
                              "CLEAN_NEGATIVE"}
    # The honesty rule: an unfound bug must never be reported as a clean target.
    if report.verified_exploits == 0:
        assert report.verdict != "CLEAN_NEGATIVE" or report.sequences_tried == 0
        assert any("not evidence" in n.lower() or "coverage" in n.lower()
                   for n in report.notes), report.notes
