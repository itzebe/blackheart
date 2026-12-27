"""A guard that names a modelled view function must be *evaluated*.

The doctrine says a gate naming a call is "unknown, never false". Read as a
free input, that would make every ``require(isAllowed(msg.sender))`` guard
satisfiable by anyone -- the same fail-open as dropping the guard. It is not:
the callee's body is modelled, so the guard reads the state it names. Pinned
here because the difference is the whole difference between a guard and a
comment.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "call_gate"


def _surfaces():
    path = HERE / "CallGate.sol"
    return {c.name: c for c in scan_source(path.read_text(), str(path))}


def test_a_call_guard_is_modelled_and_refuses_an_unknown_caller():
    surfaces = _surfaces()
    target, _ = synthesize(surfaces["CallGate"], registry=surfaces)
    guarded = target.op_model("setSecret")
    assert guarded.guard_text == ("require(allow(msg.sender))",)
    assert guarded.opaques == ()
    assert target.step(target.reset(), "setSecret", "attacker", {"v": 7}) is False
    assert target.step(target.reset(), "setSecretUnsafe", "attacker", {"v": 7}) is True


def test_the_call_guard_survives_composition():
    surfaces = _surfaces()
    target, _ = build_protocol(dict(surfaces), roots=("CallGate",))
    guarded = target.op_model("CallGate.setSecret")
    assert guarded.guard_text == ("require(allow(msg.sender))",)
    assert target.step(target.reset(), "CallGate.setSecret", "attacker",
                       {"v": 7, "__reenter__": "none"}) is None


def test_a_bodyless_target_surface_is_replaced_by_a_readable_one():
    """The contract being modelled can arrive with every body empty.

    Synthesising it models no guard and no effect, which reads as a clean
    target. A modifier-borne guard survives an empty body (it is on the
    declaration), so this fixture keeps its guard *inside* the body -- the
    shape that is actually lost.
    """
    surfaces = _surfaces()
    bodyless = {name: replace(surface, functions=tuple(
        replace(func, body="") for func in surface.functions))
        for name, surface in surfaces.items()}
    target, _ = build_protocol(bodyless, declarations=dict(surfaces),
                               roots=("CallGate",))
    assert target.op_model("CallGate.setSecret").guard_text == (
        "require(allow(msg.sender))",)


def test_a_bodyless_surface_is_a_named_gap_not_a_clean_model():
    """Reading nothing must never look like reading something safe."""
    surfaces = _surfaces()
    bodyless = replace(surfaces["CallGate"], functions=tuple(
        replace(func, body="") for func in surfaces["CallGate"].functions))
    _, report = synthesize(bodyless, registry=surfaces)
    assert report.modelled_ops == ()
    assert set(report.unmodelled_ops) == {"allow", "setSecret", "setSecretUnsafe"}
    assert any("read nothing" in note for note in report.notes)
