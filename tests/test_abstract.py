"""The interval domain: sound, and honest about what it cannot bound."""

from __future__ import annotations


from blackheart.analysis.abstract import (
    FALSE, TRUE, UINT_MAX, Interval, abstract_eval, run_abstract,
)
from blackheart.mathref.expr import EXACT, INT, _parse
from blackheart.mathref.model import (
    Assign, Guard, MathModel, MathParam,
)


def _model(steps, params=("x", "y"), result="z", constants=None, wrap=False):
    return MathModel(
        name="fixture", params=tuple(MathParam(p, (0, 1)) for p in params),
        constants=dict(constants or {}), steps=tuple(steps), result=result,
        invariants=(), wrap=wrap)


def _eval(text, env, **kwargs):
    return abstract_eval(_parse(text), env, **kwargs)


def test_interval_arithmetic_is_exact_on_points():
    assert _eval("2 + 3", {}) == Interval.of(5)
    assert _eval("7 / 2", {}, mode=INT) == Interval.of(3)
    assert _eval("7 / 2", {}, mode=EXACT) == Interval.of(3.5)


def test_division_by_an_interval_containing_zero_is_unknown_and_named():
    from blackheart.analysis.abstract import _State
    state = _State()
    value = _eval("x / y", {"x": Interval.of(10), "y": Interval.between(0, 5)},
                  state=state)
    assert value.is_unknown
    assert any("contains zero" in goal for goal in state.goals)


def test_a_negative_operand_leaves_division_unbounded_not_guessed():
    value = _eval("x / y", {"x": Interval.between(-5, 5),
                            "y": Interval.between(1, 5)}, mode=INT)
    assert value.is_unknown


def test_overflow_is_a_revert_and_the_returning_values_are_clamped():
    from blackheart.analysis.abstract import _State
    state = _State()
    big = 1 << 255
    value = _eval("x + y", {"x": Interval.between(0, big),
                            "y": Interval.between(0, big)}, state=state)
    assert state.may_revert is True
    assert value.hi == UINT_MAX


def test_a_bitwise_operator_is_a_named_gap_not_a_guess():
    from blackheart.analysis.abstract import _State
    state = _State()
    value = _eval("x & y", {"x": Interval.of(1), "y": Interval.of(1)},
                  state=state)
    assert value.is_unknown
    assert any("operator '&'" in goal for goal in state.goals)


def test_the_hull_covers_both_arms():
    left = Interval.between(0, 10)
    right = Interval.between(5, 20)
    assert left.hull(right) == Interval.between(0, 20)
    assert Interval.empty().hull(right) == right


def test_run_abstract_bounds_a_real_ceiling():
    model = _model([
        Guard("y > 0"),
        Assign("z", "x / y + (x % y == 0 ? 0 : 1)"),
    ])
    result = run_abstract(model, {"x": (0, 100), "y": (1, 10)})
    assert result.exits >= 1
    assert result.result.lo == 0
    assert result.result.hi <= 101          # ceil(100/1) + 1 is the hull's bound
    assert not result.goals
    assert result.may_revert is False


def test_run_abstract_exact_mode_keeps_the_fraction():
    model = _model([Assign("z", "x / y")])
    result = run_abstract(model, {"x": (1, 1), "y": (2, 4)}, mode=EXACT)
    assert result.result == Interval.between("0.25", "0.5")


def test_run_abstract_reports_a_gap_in_the_model():
    model = _model([Assign("z", "x & y")])
    result = run_abstract(model, {"x": (0, 4), "y": (0, 4)})
    assert result.goals
    assert result.unmodelled is True


def test_a_definitely_false_guard_kills_the_path():
    model = _model([Guard("y > 0"), Assign("z", "x")])
    result = run_abstract(model, {"x": (0, 4), "y": (0, 0)})
    assert result.exits == 0
    assert result.result.is_empty


def test_comparisons_are_three_valued():
    from blackheart.analysis.abstract import _compare
    assert _compare("<=", Interval.between(0, 1), Interval.between(2, 3)) == TRUE
    assert _compare("<=", Interval.between(2, 3), Interval.between(0, 1)) == FALSE
    assert _compare("<=", Interval.between(0, 3), Interval.between(1, 4)) == "maybe"


def test_an_undeclared_parameter_is_named_not_silently_unbounded():
    model = _model([Assign("z", "x + q")], params=("x",))
    result = run_abstract(model, {"x": (0, 4)})
    assert any("unbound identifier q" in goal for goal in result.goals)


def test_boolean_connectives_are_decided_three_ways():
    """``&&``/``||`` must decide, and must not fall through to an unbound name."""
    from blackheart.analysis.abstract import FALSE, MAYBE, TRUE, _condition, _State
    from blackheart.mathref.expr import _parse

    state = _State()

    def decide(text: str) -> str:
        return _condition(_parse(text), {}, mode="int", constants={},
                          helpers={}, wrap=False, state=state)

    assert decide("1 < 2 && 2 < 3") == TRUE
    assert decide("1 > 2 || 2 < 3") == TRUE
    assert decide("1 > 2 && 2 > 3") == FALSE
    assert decide("x > 2 && x < 3") == MAYBE
