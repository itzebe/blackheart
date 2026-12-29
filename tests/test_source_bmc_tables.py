"""The symbolic bridge's tables, calls and returns.

Four defects made a whole bug family invisible to ``assure bmc``, and each is
pinned here:

* a **nested mapping write** (``allowance[owner][spender]``) kept only its first
  key, so a two-level table was written at the wrong place -- a wrong model, which
  is worse than the gap it replaced;
* a **``return``** was an unmodelled effect, so every function that returned a
  value (nearly all of them) was dropped;
* ``address(this)`` stayed a **symbolic variable**, so a write to the contract's
  own slot could not be named;
* a **modelled call** was refused outright, so a composed ``token.transfer``
  inside ``withdraw`` never moved the token and no solvency relation could break.

The two-level *relations* (``role-authorization``, ``unique-binding``) are
searched one goal at a time, because a table violation is a disjunction of cells
and the linear solver decides a conjunction.
"""

from blackheart.assurance.bmc import SAT
from blackheart.assurance.source_bmc import (TRUNCATED, UNSUPPORTED, escalate,
                                             symbolic_invariants)
import blackheart.assurance.source_bmc as source_bmc
from blackheart.ingest.source_model import derive_model_target
from blackheart.symbolic.executor import (SymOp, _apply, _apply_effect,
                                          expand_params, from_op_models)
from blackheart.symbolic.expr import Bin, Const, Var


def test_a_nested_mapping_write_names_both_keys():
    """``allowance[a][b]`` writes ``allowance[a][b]``, not ``allowance[a]``."""
    effect = ("assign", "allowance", Const(5), (Const("alice"), Const("bob")))
    state = _apply_effect({}, effect, "attacker")
    assert state == {"allowance[alice][bob]": Const(5)}


def test_a_nested_mapping_read_names_both_keys():
    op = SymOp("spend",
               effects=(("sub", "allowance", Var("amount"),
                         (Const("alice"), Const("bob"))),))
    state = _apply({"allowance[alice][bob]": Const(10)}, op, "attacker")
    assert state["allowance[alice][bob]"] == Bin("-", Const(10), Var("amount"))


def test_a_return_ends_the_operation_instead_of_unmodelling_it():
    """The effects after a ``return`` never run -- and the operation still runs."""
    op = SymOp("mint", effects=(("add", "total", Var("amount")),
                                ("halt", "", Const(1)),
                                ("add", "total", Var("amount"))))
    state = _apply({"total": Const(0)}, op, "attacker")
    assert state["total"] == Bin("+", Const(0), Var("amount"))


def test_a_two_level_role_table_is_bridged():
    """A membership table was unbridgeable; it is now a set of cell goals."""
    target = derive_model_target("tests/fixtures/roles").target
    relations, unbridgeable, _scopes = symbolic_invariants(target)
    bridged = {relation.inv_id: relation for relation in relations}
    assert any("role-authorization" in inv for inv in bridged), bridged
    assert not any("role-authorization" in inv for inv in unbridgeable)
    table = next(relation for inv, relation in bridged.items()
                 if "role-authorization" in inv)
    assert table.goals, "a table relation carries one goal per cell"
    assert table.keys


def test_a_unique_binding_is_bridged():
    """Two maps that index each other are a disjunction of clash goals."""
    target = derive_model_target("tests/fixtures/registry").target
    relations, unbridgeable, _scopes = symbolic_invariants(target)
    bridged = {relation.inv_id: relation for relation in relations}
    assert any("unique-binding" in inv for inv in bridged), bridged
    assert not any("unique-binding" in inv for inv in unbridgeable)
    relation = next(r for inv, r in bridged.items() if "unique-binding" in inv)
    assert len(relation.goals) > 1


def test_a_modelled_call_is_inlined_and_the_callee_sender_is_the_contract():
    """The bank's ``token.transfer`` debits the *bank*, and pays ``msg.sender``."""
    target = derive_model_target("tests/fixtures/solvency").target
    result = escalate(target, depth=1, max_paths=200, time_budget=30)
    assert "VulnerableBank.withdraw" in result.inlined, result.line()
    assert "VulnerableBank.deposit" in result.inlined, result.line()


def test_a_composed_solvency_relation_is_searched_not_refused():
    """It used to be UNSUPPORTED ("the layer does not follow calls")."""
    target = derive_model_target("tests/fixtures/solvency").target
    result = escalate(target, depth=1, max_paths=200, time_budget=30)
    assert result.verdict != UNSUPPORTED, result.line()
    assert any("solvency" in inv for inv in result.bridged), result.bridged


def test_the_bridge_never_claims_a_witness_it_did_not_replay():
    """A SAT is only reported with ``replayed``; a phantom is a miss."""
    target = derive_model_target("tests/fixtures/solvency").target
    result = escalate(target, depth=6, max_paths=20_000, time_budget=60)
    if result.verdict == SAT:
        assert result.replayed, result.line()
        assert result.witness and result.witness["steps"]
    else:
        assert result.verdict in (TRUNCATED, "UNKNOWN", "UNSAT"), result.line()


def _solvency_ops():
    target = derive_model_target("tests/fixtures/solvency").target
    named = source_bmc._named_op_models(target)
    scopes = source_bmc._scopes(target, named)
    models, _inlined = source_bmc._inline_calls(
        target, named, source_bmc._scoped_models(target, named, scopes), scopes)
    ops, _skipped = from_op_models(models, actors=("attacker", "victim"))
    ops, _expanded = expand_params(ops, source_bmc._address_values(target, named))
    return {op.name: op for op in ops if op.name.count(".") == 1}


def test_an_inlined_callee_credits_the_calling_contract():
    """``token.transferFrom(..., address(this), ...)`` credits the *bank*.

    The argument is the caller's ``address(this)``; leaving it symbolic made the
    deposit credit a phantom ``balanceOf[this]`` key, so the bank's token balance
    never rose and no solvency relation could break -- a false negative over the
    fixture's own bug.
    """
    deposit = _solvency_ops()["VulnerableBank.deposit"]
    credits = [(effect[0], effect[1], effect[3]) for effect in deposit.effects
               if effect[0] == "add" and effect[1] == "SolvencyToken.balanceOf"]
    assert ("add", "SolvencyToken.balanceOf", Const("VulnerableBank")) in credits, (
        credits)


def test_an_inlined_operation_keeps_the_callers_own_namespaced_writes():
    """The caller's statements come from ``ordered``, and must be prefixed.

    They were taken raw, so an inlined ``deposit`` wrote a bare ``balanceOf``
    that the composed relation never reads.
    """
    deposit = _solvency_ops()["VulnerableBank.deposit"]
    written = {effect[1] for effect in deposit.effects
               if effect[0] not in ("require", "halt")}
    assert "VulnerableBank.balanceOf" in written, written
    assert "VulnerableBank.totalAssets" in written, written
    assert "balanceOf" not in written, written
    assert "totalAssets" not in written, written
