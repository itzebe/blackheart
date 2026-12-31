"""The source bridge: solve a deep conservation break, then replay it concretely.

A symbolic witness is accepted only after it breaks the concrete target's own
predicate on the replayed sequence, so an approximate relation can only miss.
"""

from __future__ import annotations

import json
import subprocess
import sys

from blackheart.assurance.source_bmc import (
    SAT,
    escalate,
    symbolic_invariants,
)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

SRC = """
pragma solidity ^0.8.0;
contract DeepMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public epochs;
    function tick() external { epochs += 1; }
    function grant() external {
        require(epochs >= 12);
        balances[msg.sender] += 5;
    }
}
contract SafeMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public epochs;
    function tick() external { epochs += 1; }
    function grant() external {
        require(epochs >= 6);
        balances[msg.sender] += 5;
        totalSupply += 5;
    }
}
"""


def _target(name: str):
    contract = next(c for c in scan_source(SRC, "DeepMint.sol") if c.name == name)
    target, _report = synthesize(contract)
    return target


def _bridged(target):
    relations, unbridgeable, _scopes = symbolic_invariants(target)
    return relations, unbridgeable


def test_the_bridge_expresses_the_conservation_invariant():
    relations, _unbridgeable = _bridged(_target("DeepMint"))
    assert "conservation:balances-totalSupply" in [r.inv_id for r in relations]


def test_depth_six_cannot_reach_a_thirteen_step_break():
    result = escalate(_target("DeepMint"), depth=6)
    assert not result.found
    assert result.verdict != SAT


def test_depth_thirteen_solves_and_replays_the_break():
    result = escalate(_target("DeepMint"), depth=13)
    assert result.found, result.line()
    assert result.verdict == SAT and result.replayed
    assert result.invariant_id == "conservation:balances-totalSupply"
    steps = result.witness["steps"]
    assert len(steps) == 13, steps
    assert steps[-1]["action"] == "grant"
    assert sum(1 for s in steps if s["action"] == "tick") == 12


def test_the_guarded_twin_does_not_replay_a_break():
    result = escalate(_target("SafeMint"), depth=7)
    assert not result.found, result.line()


def _cli(tmp_path, contract, depth):
    (tmp_path / "DeepMint.sol").write_text(SRC, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "bmc",
         "--source", str(tmp_path), "--contract", contract,
         "--depth", str(depth), "--json"],
        capture_output=True, text=True, timeout=240)


def test_the_cli_solves_a_source_tree_end_to_end(tmp_path):
    proc = _cli(tmp_path, "DeepMint", 13)
    assert proc.returncode == 0, proc.stderr[-500:]
    payload = json.loads(proc.stdout)
    assert payload["verdict"] == "SAT" and payload["replayed"] is True
    assert payload["invariant_id"] == "conservation:balances-totalSupply"


def test_the_cli_exits_two_at_the_shallow_depth(tmp_path):
    proc = _cli(tmp_path, "DeepMint", 6)
    assert proc.returncode == 2, (proc.returncode, proc.stderr[-300:])
    payload = json.loads(proc.stdout)
    assert payload["verdict"] != "SAT"


class _Truncated:
    """A certificate-shaped object that says the enumeration stopped early."""

    truncated_reason = "sequence budget reached at depth 6"
    complete_to_depth = 6
    complete_for_all_depths = False
    broke = False
    violations: list = []


def test_the_pipeline_escalates_a_truncated_search_to_the_symbolic_solver():
    """A deep witness is solved from `pipeline`, not only from `assure bmc`."""
    from blackheart.pipeline import PipelineConfig, PipelineResult, _bmc_escalation

    result = PipelineResult(address="", chain_id=0)
    config = PipelineConfig(max_depth=6)
    cert = _bmc_escalation(result, _target("DeepMint"), config, _Truncated())
    assert cert is not None, result.bmc
    assert result.bmc["verdict"] == "SAT"
    violation = cert.violations[0]
    assert violation["invariant_id"] == "conservation:balances-totalSupply"
    assert len(violation["minimal_sequence"]) == 13
    assert violation["minimal_sequence"][-1]["action"] == "grant"


def test_the_pipeline_does_not_escalate_a_complete_certificate():
    """A complete certificate needs no solver, so the stage never runs."""
    from blackheart.pipeline import PipelineConfig, PipelineResult, _bmc_escalation

    class _Complete:
        truncated_reason = ""
        complete_to_depth = 6
        complete_for_all_depths = True
        broke = False
        violations: list = []

    result = PipelineResult(address="", chain_id=0)
    assert _bmc_escalation(result, _target("DeepMint"), PipelineConfig(max_depth=6),
                           _Complete()) is None
    assert result.bmc == {}


# --------------------------------------------------------------------------- #
# The widened bridge: more families, a composed target, and a sound negative
# --------------------------------------------------------------------------- #

CAP_SRC = """
pragma solidity ^0.8.0;
contract Capped {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public cap = 10;
    function mint(uint256 amount) external {
        totalSupply += amount;
        balances[msg.sender] += amount;
    }
}
"""


def _capped():
    contract = next(c for c in scan_source(CAP_SRC, "Capped.sol") if c.name == "Capped")
    return synthesize(contract)[0]


def test_the_cap_family_is_bridged_and_a_mint_past_it_is_found():
    from blackheart.assurance.source_bmc import escalate

    relations, _ = _bridged(_capped())
    assert any(r.family == "cap" for r in relations), [r.inv_id for r in relations]
    result = escalate(_capped(), depth=4)
    assert result.found, result.line()
    assert result.invariant_id.startswith("cap:")
    assert result.replayed


def test_the_bridge_namespaces_a_composed_target():
    """A composed state is per contract, so the relation's keys carry the name."""
    from blackheart.ingest.source_model import derive_model_target
    from blackheart.symbolic.expr import free_vars

    target = derive_model_target("tests/fixtures/solvency").target
    relations, unbridgeable = _bridged(target)
    by_id = {r.inv_id: r for r in relations}
    solvency = by_id.get("VulnerableBank:solvency:balanceOf-SolvencyToken")
    assert solvency is not None, (sorted(by_id), unbridgeable)
    names = free_vars(solvency.expr)
    assert "SolvencyToken.balanceOf[VulnerableBank]" in names, names
    assert "VulnerableBank.balanceOf[attacker]" in names, names


def test_an_authorization_relation_breaks_in_one_step_and_replays():
    from blackheart.ingest.source_model import derive_model_target
    from blackheart.assurance.source_bmc import escalate

    target = derive_model_target("tests/fixtures/privileged_config").target
    result = escalate(target, depth=6)
    assert result.found, result.line()
    assert result.invariant_id == "VulnerableConfig:authorization:feeBps"
    assert result.replayed and len(result.witness["steps"]) == 1
    assert result.witness["steps"][0]["action"] == "VulnerableConfig.setFeeUnsafe"


def test_the_dead_guard_does_not_spend_the_path_budget():
    """A guard that can never hold must not repeat its own subtree.

    Measured: before the implied-negation pruning this fixture (one unguarded
    setter beside a guarded one) burned a 200 000-path budget per relation and
    never reached the depth-1 witness.
    """
    import time

    from blackheart.ingest.source_model import derive_model_target
    from blackheart.assurance.source_bmc import escalate

    target = derive_model_target("tests/fixtures/privileged_config").target
    start = time.monotonic()
    result = escalate(target, depth=8)
    elapsed = time.monotonic() - start
    assert result.found, result.line()
    assert elapsed < 20.0, elapsed


def test_a_relation_no_operation_can_move_is_proved_and_named_as_bridged():
    """The owner slot no operation writes is bridged; the answer stays honest.

    The fixture's tokens also carry a conservation relation whose ledger is
    written through a key the relation cannot name (``_balances[to]``), so the
    **run** is ``TRUNCATED`` -- a partial model cannot prove a negative -- while
    the unmoved relation is still proved, which is the claim this test makes.
    """
    from blackheart.ingest.source_model import derive_model_target
    from blackheart.assurance.source_bmc import SAT, TRUNCATED, escalate

    target = derive_model_target("tests/fixtures/token").target
    result = escalate(target, depth=6)
    assert any("authorization:_owner" in inv for inv in result.bridged), result.bridged
    assert result.verdict == TRUNCATED, result.line()
    assert result.verdict != SAT
    assert result.exact is False
    assert any("cannot name" in reason for reason in result.bound.get("partial", ())), (
        result.bound)


def test_an_unbridgeable_family_is_named_never_guessed():
    """A family the bridge cannot express is named, never silently skipped.

    ``unique-binding`` used to be the example here; it is bridged now (as a set
    of goal conjunctions), so the example is a share-issuance relation -- a
    property over a *sequence*, not a state comparison, and not one this bridge
    can write as an expression.
    """
    from blackheart.ingest.source_model import derive_model_target
    from blackheart.assurance.source_bmc import UNSUPPORTED, escalate

    target = derive_model_target("tests/fixtures/share_issuance").target
    result = escalate(target, depth=6)
    assert any("round-trip:share-issuance" in inv for inv in result.unbridgeable), (
        result.unbridgeable)
    assert "conservation" in result.reason or result.verdict != UNSUPPORTED


def test_a_partial_model_never_reports_a_negative():
    """A model narrower than the target may only be truncated -- never 'safe'.

    The bank's calls are followed inline now, so the truncation names the *path
    budget* at this depth instead of the call it could not follow. Both are a
    real bound; neither is a negative.
    """
    from blackheart.ingest.source_model import derive_model_target
    from blackheart.assurance.source_bmc import TRUNCATED, escalate

    target = derive_model_target("tests/fixtures/solvency").target
    result = escalate(target, depth=6)
    assert result.verdict == TRUNCATED, result.line()
    assert "not a proof" in result.reason or "not a negative" in result.reason
    assert result.next_action


def test_an_unexplored_path_is_never_a_negative():
    """``bmc`` reported UNSAT when a path hit an unmodelled construct."""
    from blackheart.assurance.bmc import TRUNCATED, bmc
    from blackheart.symbolic.executor import SymOp
    from blackheart.symbolic.expr import Var, ge

    # A mapping write keyed by a symbolic parameter cannot be applied, so the
    # path it would have taken was never explored.
    op = SymOp("write", effects=(("assign", "slot", Var("v"), Var("key")),),
               params=("v", "key"))
    result = bmc([op], ge(Var("slot[0]"), 0),
                 domains={"v": (0, 1), "key": (0, 1)}, depth=2, max_paths=500)
    assert result.verdict == TRUNCATED, result.line()
    assert "unexplored path is not a proof" in result.reason


def test_a_guard_on_state_the_relation_does_not_name_reads_the_deployment():
    """``require(sender == owner)`` with ``owner = "admin"`` must be decided.

    Seeding only the relation's own variables left ``owner`` at 0, so the guard
    was UNKNOWN, both branches were walked and a guarded twin was reported as a
    50 000-path truncation instead of a proof.
    """
    from blackheart.assurance.source_bmc import SAT, UNSAT, escalate
    from blackheart.control import load_source_tree

    surfaces = [surface for rel, text
                in load_source_tree("tests/fixtures/privileged_config").items()
                for surface in scan_source(text, rel)]
    guarded = next(s for s in surfaces if s.name == "GuardedConfig")
    vulnerable = next(s for s in surfaces if s.name == "VulnerableConfig")
    twin = escalate(synthesize(guarded)[0], depth=6)
    assert twin.verdict == UNSAT, twin.line()
    assert twin.bound.get("paths", 0) <= 8, twin.bound
    result = escalate(synthesize(vulnerable)[0], depth=6)
    assert result.verdict == SAT and tuple(result.witness["steps"])[0]["action"] != ""
    assert len(result.witness["steps"]) == 1


def test_the_cli_names_the_contract_it_analysed(tmp_path):
    (tmp_path / "Config.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract A { address public owner = address(1); uint256 public fee; }\n"
        "contract B { address public owner = address(1); uint256 public fee; }\n",
        encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "bmc",
         "--source", str(tmp_path), "--contract", "A", "--depth", "4", "--json"],
        capture_output=True, text=True, timeout=120)
    payload = json.loads(proc.stdout)
    assert payload["contract"] == "A", payload
    # Without a named contract the whole tree is composed, and the answer names
    # the composition rather than the first contract in file order.
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "bmc",
         "--source", str(tmp_path), "--depth", "4", "--json"],
        capture_output=True, text=True, timeout=120)
    composed = json.loads(proc.stdout)
    assert composed["contract"] == tmp_path.name, composed
    assert composed["contracts"] == 2, composed


def test_a_script_fixes_the_order_and_never_applies_an_unnamed_step():
    """``script`` spends the budget on values, and never invents an operation.

    An ordered lifecycle costs ``branches ** depth`` when every operation is
    visited at every step. Pinning the order turns "which operation" into "which
    values", and an operation the script does not name is not applied at all, so
    the search answers about that order, never about the target.
    """
    from blackheart.assurance.bmc import bmc
    from blackheart.symbolic.executor import SymOp
    from blackheart.symbolic.expr import Const, Var, eq

    ops = [
        SymOp("put", effects=(("add", "bal", Const(1), None),)),
        SymOp("noop", effects=()),
    ]
    # The property is `bal == 0`, and one `put` is what breaks it.
    keep_zero = eq(Var("bal"), Const(0))

    # A script that names only the no-op never applies `put`: no witness.
    absent = bmc(ops, keep_zero, domains={}, depth=3,
                 max_paths=200, script=["noop", "noop", "noop"])
    assert absent.verdict != "SAT", absent.reason

    # The same target with `put` in the script is decided in one step, in the
    # script's own order.
    ordered = bmc(ops, keep_zero, domains={}, depth=2,
                  max_paths=200, script=["noop", "put"])
    assert ordered.verdict == "SAT", ordered.reason
    actions = [step.split("(")[0] for step in ordered.witness["sequence"]]
    assert actions == ["noop", "put"], actions
def test_the_certifier_cross_check_tells_a_narrow_model_from_a_real_negative():
    """An `UNSAT` is a claim about the *model*; the certifier enumerates the target.

    The bridge's silence is only as good as the model it searched, and the model
    is narrower (an inlined callee's unmodelled effect, a guard the bridge cannot
    read). So a break the certifier replays to the same depth withdraws the claim.
    """
    from blackheart.assurance.source_bmc import _certifier_break
    from blackheart.ingest.source_model import derive_model_target

    target = derive_model_target("tests/fixtures/solvency").target
    broken = _certifier_break(
        target, "VulnerableBank:solvency:balanceOf-SolvencyToken", 4, budget=600.0)
    assert broken == "VulnerableBank:solvency:balanceOf-SolvencyToken", broken
    safe = _certifier_break(
        target, "SafeBank:solvency:balanceOf-SolvencyToken", 4, budget=600.0)
    assert safe == "", safe


def test_the_escalation_can_take_an_order_from_a_plan():
    """`_plan_script` answers an order and names where it came from."""
    from blackheart.assurance.source_bmc import _plan_script
    from blackheart.ingest.source_model import derive_model_target

    target = derive_model_target("tests/fixtures/solvency").target
    script, source = _plan_script(target, 4)
    assert source in ("planner", "certifier", ""), source
    if source:
        assert script, source
        assert all(isinstance(name, str) and name for name in script), script
    # With no order available the answer is empty and named as empty, never a
    # fabricated sequence.
    if not source:
        assert script == []


def test_a_two_level_mapping_read_keeps_its_second_key():
    """`allowance[from][spender]` is one slot, not `allowance[from]`.

    `subst` rebuilt an ``Index`` with its first key only, so every allowance
    guard resolved to a variable that does not exist and the solver could only
    answer UNKNOWN -- which made every `transferFrom`-gated path undecidable.
    """
    from blackheart.symbolic.expr import Const, Index, Var, concretize_indices, subst

    read = Index("SolvencyToken.allowance", Var("sender"), Const("VulnerableBank"))
    resolved = concretize_indices(subst(read, {"sender": Const("attacker")}))
    assert resolved == Var("SolvencyToken.allowance[attacker][VulnerableBank]"), resolved


def test_a_sender_keyed_two_level_write_names_the_slot_it_can_hit():
    """`m[msg.sender][key]` is one concrete slot per actor, not a bare mapping.

    Read as a bare mapping name it was invisible to the slicer, so every
    `approve` variant merged into the first one and a deposit reading
    `allowance[attacker][bank]` could never be satisfied.
    """
    from blackheart.assurance.source_bmc import written_names
    from blackheart.symbolic.expr import Const, Var

    effect = ("assign", "SolvencyToken.allowance", Var("amount"),
              (Var("sender"), Const("VulnerableBank")))
    assert written_names(effect, {"SolvencyToken.allowance"},
                         ("attacker", "victim")) == {
        "SolvencyToken.allowance[attacker][VulnerableBank]",
        "SolvencyToken.allowance[victim][VulnerableBank]",
    }


def test_the_bridge_decides_the_token_flow_the_certifier_replays():
    """A three-step deposit/withdraw break is decided, not left undecided.

    The certifier replays `approve -> deposit -> withdraw`; the bridge must reach
    the same answer symbolically, and the witness must carry the *variant* it was
    decided over (`approve(spender=VulnerableBank)`) or the replay runs a
    lookalike and the break is reported as a miss.
    """
    from blackheart.assurance.source_bmc import escalate
    from blackheart.ingest.source_model import derive_model_target

    target = derive_model_target("tests/fixtures/solvency").target
    result = escalate(target, depth=3, use_plan=True)
    assert result.verdict == SAT, result.line()
    assert result.replayed
    steps = result.witness["steps"]
    assert [s["action"] for s in steps] == [
        "SolvencyToken.approve", "VulnerableBank.deposit", "VulnerableBank.withdraw"]
    assert steps[0]["params"].get("spender") == "VulnerableBank", steps[0]


def test_a_narrowed_contract_composes_once_instead_of_reading_as_empty():
    """`--contract X` where X alone derives no relation names the widening.

    A bank's solvency relation exists only in the composition (it needs the token
    link), so answering UNSUPPORTED for the single contract read as "this tree
    derives nothing". The bridge composes once on the miss and says so.
    """
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "bmc",
         "--source", "tests/fixtures/solvency", "--contract", "VulnerableBank",
         "--depth", "3", "--json"],
        capture_output=True, text=True, timeout=900)
    assert result.returncode == 0, result.stdout[-800:] + result.stderr[-800:]
    payload = json.loads(result.stdout)
    assert payload.get("composed_on_miss") is True, payload
    assert payload.get("requested_contract") == "VulnerableBank", payload
    assert payload["verdict"] == SAT, payload
    assert payload["invariant_id"].startswith("VulnerableBank:"), payload


def test_a_composed_answer_is_scoped_to_the_contract_that_was_asked_for():
    """Asking about the guarded twin must never return the target's witness.

    Composing on a miss widens the *model*; it must not widen the *answer*. A
    verdict about `VulnerableBank` reported under `--contract SafeBank` is a
    misattribution -- the reader would believe the safe twin is broken.
    """
    result = subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "bmc",
         "--source", "tests/fixtures/solvency", "--contract", "SafeBank",
         "--depth", "3", "--json"],
        capture_output=True, text=True, timeout=900)
    payload = json.loads(result.stdout)
    assert payload.get("composed_on_miss") is True, payload
    assert payload["verdict"] != SAT, payload
    assert payload["invariant_id"].startswith("SafeBank:"), payload
    assert result.returncode == 2, result.returncode


def test_a_bool_state_slot_has_the_domain_its_type_declares():
    """A relation about a flag was undecidable while the slot had no domain."""
    from blackheart.assurance.source_bmc import _state_domains
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    target, _ = synthesize(scan_source("""
pragma solidity 0.8.20;
contract Flagged {
    bool public paused;
    uint256 public x;
    function pause() external { paused = true; }
    function poke() external { x = 1; }
}
""", "Flagged.sol")[0])
    domains = _state_domains(target)
    assert domains["paused"] == (0, 1), domains
    assert "x" not in domains, domains


def test_an_internal_helper_is_spliced_into_the_symbolic_view():
    """`from_op_models` refuses an operation that makes a call; a helper is not a link."""
    from blackheart.assurance.source_bmc import _inline_internal
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    target, _ = synthesize(scan_source("""
pragma solidity 0.8.20;
contract H {
    uint256 public x;
    function _bump(uint256 a) internal { x += a; }
    function go(uint256 a) external { _bump(a); }
}
""", "H.sol")[0])
    named = [("H.go", target.op_model("go"))]
    models, inlined = _inline_internal(target, named)
    model = models[0][1]
    assert inlined == ["H.go"], inlined
    assert model.calls == (), model.calls
    assert any(getattr(e, "target", "") == "x" for e in model.effects), model.effects
