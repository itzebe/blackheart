"""An OpenZeppelin 4.x ``onlyRole`` guard must reach the caller's guard list.

The lexer's "guard-only helper" test rejects a body containing an external call.
OZ 4 spells ``_checkRole`` as::

    if (!hasRole(role, account)) {
        revert(string(abi.encodePacked(
            "AccessControl: account ", Strings.toHexString(account), ...)));
    }

The ``Strings.toHexString`` call lives in the *revert message*, so it cannot
make the helper state-changing -- but it failed the test, so ``_checkRole`` was
never recognised, ``onlyRole`` was never lowered, and every ``onlyRole``
function in an OZ 4.x contract was modelled **unguarded**. A one-argument
overload that forwards with ``_checkRole(role, _msgSender())`` was also
unrecognised, because the forwarder pattern refused nested parentheses.

Measured on a live target: ``withdrawAdmin``, which is ``onlyRole(ADMIN)``,
appeared reachable by an unprivileged actor.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.protocol import _merge_declarations, build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

HERE = Path(__file__).parent / "fixtures" / "oz4_role_guard"


def _surfaces():
    path = HERE / "Oz4Roles.sol"
    return {c.name: c for c in scan_source(path.read_text(), str(path))}


def _model():
    surfaces = _surfaces()
    return synthesize(surfaces["Oz4Vault"], registry=surfaces)


def test_the_oz4_role_guard_is_lowered_onto_the_caller():
    target, _ = _model()
    guarded = next(m for m in target.op_models() if m.name == "setFee")
    assert guarded.modelled, guarded.unmodelled
    assert any("hasRole" in text for text in guarded.guard_text), guarded.guard_text
    unguarded = next(m for m in target.op_models() if m.name == "setFeeUnsafe")
    assert unguarded.guard_text == ()


def test_the_role_constant_resolves_so_the_guard_can_be_evaluated():
    target, _ = _model()
    assert "ADMIN" in target.seed


def test_an_unprivileged_actor_reaches_the_unguarded_twin_only():
    target, report = _model()
    assert "authorization:fee" in report.invariants
    result = certify(target, CertifyConfig(max_depth=2, max_sequences=5000))
    sequences = [[step["action"] for step in v["minimal_sequence"]]
                 for v in result.violations]
    assert ["setFeeUnsafe"] in sequences
    assert ["setFee"] not in sequences


def _bodyless(surface):
    """The same contract as a compiler AST can deliver it: every body empty."""
    return replace(surface, functions=tuple(
        replace(func, body="") for func in surface.functions))


def test_a_bodyless_compiled_base_never_shadows_one_that_has_bodies():
    surfaces = _surfaces()
    merged = _merge_declarations(
        {"AccessControl": surfaces["AccessControl"]},
        {"AccessControl": _bodyless(surfaces["AccessControl"])})
    assert any((f.body or "").strip()
               for f in merged["AccessControl"].functions)
    # A surface that does carry bodies still wins over a declaration.
    merged = _merge_declarations(
        {"AccessControl": surfaces["AccessControl"]},
        {"AccessControl": surfaces["AccessControl"]})
    assert merged["AccessControl"] is surfaces["AccessControl"]


def test_the_composition_keeps_the_guard_when_the_compiled_base_is_bodyless():
    """The live shape: the compiled ``AccessControl`` had no bodies at all.

    With it shadowing the readable declaration, ``_checkRole`` was never a
    guard-only helper, ``onlyRole`` was never lowered, and ``setFee`` came out
    unguarded -- a false ``REPRODUCED`` on an admin-only function.
    """
    surfaces = _surfaces()
    contracts = dict(surfaces)
    contracts["AccessControl"] = _bodyless(surfaces["AccessControl"])
    target, _ = build_protocol(
        contracts, declarations={"AccessControl": surfaces["AccessControl"]},
        roots=("Oz4Vault",))
    guarded = target.op_model("Oz4Vault.setFee")
    assert any("hasRole" in text for text in guarded.guard_text), guarded.guard_text

