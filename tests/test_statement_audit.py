"""`spec audit`: a proof is only as good as its statement.

The bar: a falsifiable, framed statement is SOUND; a statement that compares a
thing to itself is VACUOUS; a statement no mutation of the model breaks is
MUTATION_BLIND; a statement about constants is UNFRAMED. Each is a reason to
refuse the proof that would rest on it.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.mathref import extract_function
from blackheart.mathref.model import (
    Assign, MathInvariant, MathModel, MathParam,
)
from blackheart.spec.statement import (
    MUTATION_BLIND, SOUND, UNFRAMED, VACUOUS, audit_math_statement,
    audit_target_invariant,
)

FIXTURES = Path(__file__).parent / "fixtures" / "math"
ROUNDING = MathInvariant(inv_id="rounding-z", title="z rounds up",
                         kind="rounding", expr="z", other="x / y",
                         direction="up")


def _guarded_model():
    return extract_function(str(FIXTURES / "DeployedRoundingGuarded.sol"),
                            "divUp", params={"x": (0, 1, 2), "y": (1, 2)},
                            invariants=(ROUNDING,)).model


def test_a_falsifiable_framed_statement_is_sound():
    audit = audit_math_statement(_guarded_model(), ROUNDING)
    assert audit.verdict == SOUND
    assert audit.killed >= 1
    assert "falsifiable" in audit.reason


def test_a_statement_that_compares_a_thing_to_itself_is_vacuous():
    audit = audit_math_statement(_guarded_model(), MathInvariant(
        inv_id="bound-z", title="z <= z", kind="bound", expr="z", other="z"))
    assert audit.verdict == VACUOUS


def test_a_statement_about_constants_is_unframed():
    audit = audit_math_statement(_guarded_model(), MathInvariant(
        inv_id="bound-c", title="1 <= 2", kind="bound", expr="1", other="2"))
    assert audit.verdict == UNFRAMED


def test_a_statement_no_mutation_breaks_is_mutation_blind():
    model = MathModel(
        name="constant", params=(MathParam("x", (0, 1)),), constants={},
        steps=(Assign("z", "5"),), result="z", invariants=())
    audit = audit_math_statement(model, MathInvariant(
        inv_id="bound-z", title="z <= 6", kind="bound", expr="z", other="6"))
    assert audit.verdict == MUTATION_BLIND
    assert audit.mutants >= 1 and audit.killed == 0


def test_the_audit_reads_a_real_model_and_names_what_killed_it():
    audit = audit_math_statement(_guarded_model(), ROUNDING)
    assert audit.killed_by
    assert all("@" in entry for entry in audit.killed_by)


def test_a_registered_target_invariant_is_audited_by_mutation():
    from blackheart.invariants.registry import make_target
    target = make_target("math-rounding")
    audit = audit_target_invariant(target, "round-trip-no-gain", max_depth=2)
    assert audit.verdict == SOUND
    assert audit.killed >= 1


def test_a_statement_the_mutation_set_does_not_exercise_is_blind():
    # The default mutation set is state-shaped; a value invariant on the ERC4626
    # pair is not exercised by it. The audit says so instead of calling the
    # invariant weak -- and the reason names the set, not the invariant.
    from blackheart.invariants.registry import make_target
    target = make_target("vulnerable")
    audit = audit_target_invariant(target, "no-material-attacker-profit",
                                   max_depth=2)
    assert audit.verdict == MUTATION_BLIND
    assert "selected set" in audit.reason
