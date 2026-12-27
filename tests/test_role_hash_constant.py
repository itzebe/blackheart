"""A role id built from ``keccak256("ADMIN")`` is a value, not a blank.

``strip_noise`` blanks a string literal's interior so structural scanning is
safe, and the blanked text is what ``state_inits`` used to hand the model. A
role id is *exactly* that literal, so ``bytes32 constant ADMIN =
keccak256("ADMIN")`` reached the model as ``keccak256("     ")`` -- a hash of
the wrong string, which the constant evaluator then dropped, leaving ``ADMIN``
unseeded. A guard reading it was unresolvable, and an ``onlyRole(ADMIN)``
function could be reached by an unprivileged actor.

Found on a live target: the composition reported
``attacker: IERC20.transfer -> PromBridge.withdrawAdmin`` as a reproduced
outflow, where ``withdrawAdmin`` is ``onlyRole(ADMIN)``.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import _evaluate_constants, synthesize

HERE = Path(__file__).parent / "fixtures" / "role_hash_guard"
ADMIN_HASH = int(
    "df8b4c520ffe197c5343c6f5aec59570151ef9a492f2c624fd45ddde6135ec42", 16)


def _surface():
    path = HERE / "RoleBridge.sol"
    return next(c for c in scan_source(path.read_text(), str(path))
                if c.kind == "contract")


def test_a_keccak256_string_constant_is_folded_to_its_real_hash():
    values, _texts, unseeded = _evaluate_constants({"ADMIN": 'keccak256("ADMIN")'})
    assert values["ADMIN"] == ADMIN_HASH
    assert unseeded == []


def test_the_literal_survives_the_noise_stripper():
    # The regression itself: a blanked literal hashed the wrong string.
    inits = dict(_surface().state_inits)
    assert inits["ADMIN"] == 'keccak256("ADMIN")'
    assert "     " not in inits["ADMIN"]


def test_the_role_constant_is_seeded_and_the_guard_names_it():
    target, report = synthesize(_surface())
    assert target.seed.get("ADMIN") == ADMIN_HASH
    assert not [n for n in report.notes if "ADMIN = " in n]
    payout = next(m for m in target.op_models() if m.name == "payout")
    assert payout.modelled, payout.unmodelled
    assert any("hasRole" in text for text in payout.guard_text), payout.guard_text


def test_an_escaped_literal_is_a_gap_rather_than_a_wrong_hash():
    # The model does not re-encode Solidity escapes, so it must not guess.
    values, texts, unseeded = _evaluate_constants(
        {"ROLE": r'keccak256("A\"B")'})
    assert "ROLE" not in values
    # recorded, never guessed: as unresolved text or as an unevaluated gap
    assert "ROLE" in texts or unseeded
