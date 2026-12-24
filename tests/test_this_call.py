"""Acceptance bar for the ``this.f(...)`` external self-call construct.

A contract calling its own function externally (``this.credit(1)``) used to be
unclassified ``other`` -- it blinded every objective class. It is a real, common
shape (forcing an external call, invoking a public entry point from inside).

The load-bearing property is **precision**: ``this.f()`` runs ``f`` with
``msg.sender == address(this)``, never the actor. Modelling it as a plain
internal call would credit ``balances[msg.sender]`` to the actor and forge a
witness -- worse than a gap. These tests pin both halves: the construct models,
and the credit lands on the contract.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.control import load_source_tree
from blackheart.ingest.model_gap import _scan_registry
from blackheart.ingest.source_model import derive_model_target
from blackheart.ingest.synthesize import synthesize
from blackheart.invariants.engine import run_sequence
from blackheart.models import AttackStep
from blackheart.toolchain.enforce import self_test_record

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "self_call"


def _surfaces():
    return _scan_registry(load_source_tree(str(FIXTURE), suffixes=(".sol",)))


def _run(target, action: str, actor: str = "attacker") -> dict:
    return run_sequence(
        target, [AttackStep(0, actor, action)],
        compatibility=self_test_record(), repository="blackheart").state


def test_this_call_is_modelled_and_records_the_self_receiver() -> None:
    target, _report = synthesize(_surfaces()["SelfCall"])
    settle = target.op_model("settle")
    assert settle is not None and settle.modelled
    # The call is kept as a receiver-"this" call, so the executor can run the
    # callee with the contract as the sender.
    assert ("this", "credit") in [(c.receiver, c.op) for c in settle.calls]


def test_the_contract_is_the_sender_not_the_actor() -> None:
    target = derive_model_target(str(FIXTURE)).target
    state = _run(target, "SelfCall.settle")
    # ``this.credit(1)`` credits the contract's own balance, never the actor's.
    assert state["SelfCall"]["balances"] == {"this": 1}
    assert state["SelfCall"]["total"] == 1


def test_a_self_only_guard_passes_via_this_and_refuses_the_actor() -> None:
    target = derive_model_target(str(FIXTURE)).target
    # ``require(msg.sender == address(this))`` holds for the self-call...
    assert _run(target, "SelfCall.runSelfOnly")["SelfCall"]["total"] == 100
    # ...and refuses the actor calling it directly. A wrong model (actor as the
    # sender of ``this.f``) would make this assertion and the previous one agree
    # only if the guard were meaningless, so the pair pins the sender.
    assert _run(target, "SelfCall.selfOnly")["SelfCall"]["total"] == 0


def test_the_guarded_twin_refuses_the_actor() -> None:
    target = derive_model_target(str(FIXTURE)).target
    # The twin gates the wrapper that reaches the self-only action, so the
    # unprivileged actor never gets there.
    assert _run(target, "SelfCallGuarded.runSelfOnly")["SelfCallGuarded"]["total"] == 0


def test_address_this_low_level_call_still_models() -> None:
    target, _report = synthesize(_surfaces()["SelfCall"])
    assert target.op_model("raw") is not None and target.op_model("raw").modelled
    # ``address(this).call("")`` is a low-level call, not a function call, so it
    # must not be routed through the self-call path and must not move state.
    composed = derive_model_target(str(FIXTURE)).target
    assert _run(composed, "SelfCall.raw")["SelfCall"]["total"] == 0
