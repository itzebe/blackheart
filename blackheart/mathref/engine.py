"""Run a numeric model twice: its own integer arithmetic and an exact reference.

The engine's claim is narrow and checkable. For every input in a declared grid it
executes the model's steps as Solidity integers and as exact rationals, asserts
each declared invariant on both runs, and reports the *smallest* input where the
integer run breaks a property the exact run holds. It also reports how far the
integer result is from the exact one, because that number is the precision the
protocol is actually running with.

It never says "safe". A completed grid is ``NO_WITNESS`` -- "not found in this
bounded sweep" -- and a grid the budget stopped is ``INCOMPLETE``.
"""

from __future__ import annotations

from dataclasses import replace
from fractions import Fraction
from typing import Any, Optional

from .expr import (EXACT, INT, Evaluator, MathRevert, Unsupported, Unknown, _parse)
from .model import (
    ALGORITHM, BLOCKED, INCOMPLETE, INTEGER_ONLY, INTEGER_VS_EXACT, NO_WITNESS,
    UNMODELLED, WITNESS, Assign, Branch, Guard, Iterate, MathInvariant, MathModel,
    MathResult, MathWitness,
)

DEFAULT_BUDGET = 20_000
MAX_WITNESSES = 8
#: Exact rationals cannot execute an unbounded data-dependent loop; see the
#: ``Iterate`` branch in ``_run_steps`` for why this is a named limit.
EXACT_ITERATION_CAP = 16


class ModelError(Exception):
    """The model itself is wrong (an unparseable formula, an unknown identifier)."""


def _run_steps(model: MathModel, env: dict[str, Any], mode: str) -> Any:
    """Execute the steps in one mode and return the model's result value."""
    return _run_steps_with_env(model, env, mode)[0]


def _run_steps_with_env(model: MathModel, env: dict[str, Any],
                        mode: str) -> tuple[Any, dict[str, Any]]:
    """Execute the steps and return the result *and* the final local frame.

    The frame is returned because an invariant may name a local the function
    computed on the way (``ratio`` before the final shift), not only its return
    value. An invariant over a name the model never bound is unevaluable, and
    the run reports that as a blind model rather than a clean negative.
    """
    evaluator = Evaluator(mode=mode, constants=model.constants,
                          helpers=model.helpers, wrap=model.wrap,
                          signed=model.signed)
    local = dict(env)

    def value(text: str) -> Any:
        return evaluator.evaluate(_parse(text), local)

    def execute(steps) -> Any:
        for step in steps:
            if isinstance(step, Assign):
                local[step.name] = value(step.expr)
                continue
            if isinstance(step, Guard):
                holds = bool(value(step.cond))
                if step.ret:
                    if holds:
                        return value(step.ret)
                    continue
                if not holds:
                    raise MathRevert(f"guard failed: {step.cond}")
                continue
            if isinstance(step, Branch):
                if bool(value(step.cond)):
                    returned = execute(step.steps)
                    if returned is not None:
                        return returned
                    if step.ret:
                        return value(step.ret)
                elif step.otherwise:
                    returned = execute(step.otherwise)
                    if returned is not None:
                        return returned
                    if step.otherwise_ret:
                        return value(step.otherwise_ret)
                continue
            if isinstance(step, Iterate):
                # An exact rational iteration cannot decide a data-dependent
                # stop condition: Newton on sqrt(2) decreases forever, and each
                # step doubles the denominator. Sixteen exact steps is where the
                # reference stops being a reference and becomes an attempt to
                # prove irrational convergence -- so the loop is checked on the
                # integer side only beyond that, never silently.
                cap = step.max_iter if mode != EXACT else min(
                    step.max_iter, EXACT_ITERATION_CAP)
                for _ in range(cap):
                    if not step.check_after and bool(value(step.until)):
                        break
                    for assign in step.body:
                        local[assign.name] = value(assign.expr)
                    if step.check_after and bool(value(step.until)):
                        break
                else:
                    if mode == EXACT:
                        raise Unsupported(
                            f"iteration has no exact counterpart beyond "
                            f"{EXACT_ITERATION_CAP} step(s)")
                    # The loop exhausted its bound without meeting the stop
                    # condition. Integer truncation is often what makes such a
                    # loop terminate, so the integer run produced no value --
                    # counted with the reverts, never read as a result.
                    raise MathRevert(
                        f"iteration did not converge in {step.max_iter} step(s)")
                continue
            raise ModelError(f"unknown step {step!r}")
        return None

    returned = execute(model.steps)
    result = value(model.result) if returned is None else returned
    return result, local


def _check(inv: MathInvariant, int_env: dict[str, Any],
           exact_env: dict[str, Any] | None, model: MathModel
           ) -> tuple[bool | None, bool | None, str]:
    """Return (holds_in_int, holds_in_exact, detail). ``None`` = unevaluable.

    The two sides are evaluated independently: an exact reference that cannot
    express the formula must not hide an integer run that already broke the
    property.
    """
    int_eval = Evaluator(mode=INT, constants=model.constants,
                         helpers=model.helpers, wrap=model.wrap,
                         signed=model.signed)
    exact_eval = Evaluator(mode=EXACT, constants=model.constants,
                           helpers=model.helpers, wrap=model.wrap,
                           signed=model.signed)

    def read(evaluator: Evaluator, env: dict[str, Any] | None, text: str) -> Any:
        if env is None:
            raise Unsupported("no exact run")
        return evaluator.evaluate(_parse(text), env)

    def safe(evaluator: Evaluator, env: dict[str, Any] | None,
             text: str) -> Any:
        try:
            return read(evaluator, env, text)
        except (MathRevert, Unsupported, Unknown, ZeroDivisionError):
            return None

    if inv.kind == "residual":
        detail = f"|{inv.expr}| <= {inv.tol}"
        int_value = safe(int_eval, int_env, inv.expr)
        exact_value = safe(exact_eval, exact_env, inv.expr)
        int_holds = (None if int_value is None
                     else abs(Fraction(int_value)) <= inv.tol)
        exact_holds = (None if exact_value is None
                       else abs(Fraction(exact_value)) <= inv.tol)
        return int_holds, exact_holds, detail
    if inv.kind == "rounding":
        detail = f"{inv.expr} rounds {inv.direction}"
        if inv.direction not in ("up", "down"):
            raise ModelError(f"{inv.inv_id}: rounding needs up/down")
        # ``other`` names the exact-side formula when it differs from the integer
        # side (``z`` against ``x / y``); without it the same expression is
        # evaluated twice, once per arithmetic.
        int_value = safe(int_eval, int_env, inv.expr)
        exact_value = safe(exact_eval, exact_env, inv.other or inv.expr)
        if inv.other:
            detail = f"{inv.expr} rounds {inv.direction} the exact {inv.other}"
        if int_value is None or exact_value is None:
            return None, None, detail
        if inv.direction == "up":
            int_holds = Fraction(int_value) >= Fraction(exact_value)
        else:
            int_holds = Fraction(int_value) <= Fraction(exact_value)
        if inv.other:
            # The code's own expression, evaluated exactly, against the independent
            # reference: a bias written into the formula is an algorithm defect,
            # not an integer-vs-exact divergence, and the attribution says which.
            exact_self = safe(exact_eval, exact_env, inv.expr)
            if exact_self is not None:
                exact_holds = (Fraction(exact_self) >= Fraction(exact_value)
                               if inv.direction == "up"
                               else Fraction(exact_self) <= Fraction(exact_value))
                return int_holds, exact_holds, detail
        return int_holds, True, detail
    if inv.kind == "fixed-point":
        detail = f"|{inv.other} - {inv.expr}| <= {inv.tol} (one more update)"
        il = safe(int_eval, int_env, inv.expr)
        ir = safe(int_eval, int_env, inv.other)
        el = safe(exact_eval, exact_env, inv.expr)
        er = safe(exact_eval, exact_env, inv.other)
        tol = inv.tol if inv.tol else Fraction(1)
        int_holds = (None if il is None or ir is None
                     else abs(Fraction(ir) - Fraction(il)) <= tol)
        exact_holds = (None if el is None or er is None
                       else abs(Fraction(er) - Fraction(el)) <= tol)
        return int_holds, exact_holds, detail
    if inv.kind in ("no-gain", "bound"):
        detail = f"{inv.expr} <= {inv.other}"
        il = safe(int_eval, int_env, inv.expr)
        ir = safe(int_eval, int_env, inv.other)
        el = safe(exact_eval, exact_env, inv.expr)
        er = safe(exact_eval, exact_env, inv.other)
        int_holds = None if il is None or ir is None else il <= ir
        exact_holds = None if el is None or er is None else el <= er
        return int_holds, exact_holds, detail
    raise ModelError(f"{inv.inv_id}: unknown invariant kind {inv.kind!r}")


def run_math(model: MathModel, *, budget: int = DEFAULT_BUDGET,
             invariants: tuple[MathInvariant, ...] = (),
             binding: Optional[dict] = None) -> MathResult:
    """Sweep ``model`` and report a witness or an honest bounded negative.

    ``binding`` is the deployment record a witness is proven against (see
    :mod:`blackheart.mathref.binding`); it is copied onto the result, so a
    witness carries the runtime it was bound to and a run without one says so.
    """
    invariants = invariants or model.invariants
    bound = dict(binding or {})
    if not invariants:
        return MathResult(
            model=model.name, verdict=BLOCKED, checked=0, budget=budget,
            exhausted=False, unsupported=0, reverts=0, revert_divergences=0,
            max_relative_error=Fraction(0), witnesses=(),
            reason="no invariant was declared, so nothing can be asserted",
            provenance=model.provenance, binding=bound)
    grid = model.parameter_grid()
    exhausted = len(grid) > budget
    grid = grid[:budget]
    checked = unsupported = reverts = divergences = asserted = 0
    max_error = Fraction(0)
    witnesses: list[MathWitness] = []
    seen: set[tuple] = set()

    for assignment in grid:
        try:
            int_value, int_local = _run_steps_with_env(model, assignment, INT)
        except MathRevert:
            reverts += 1
            try:
                _run_steps(model, assignment, EXACT)
            except (MathRevert, Unsupported):
                pass
            else:
                # The integer run reverts where the exact one does not: a
                # strictness divergence (a DoS-shaped lead), never a value gain.
                divergences += 1
            continue
        except Unsupported:
            unsupported += 1
            continue
        except Unknown as exc:
            raise ModelError(f"unbound identifier {exc}") from exc
        try:
            exact_value, exact_local = _run_steps_with_env(
                model, assignment, EXACT)
        except Unsupported:
            unsupported += 1
            exact_value = None
            exact_local = None
        except MathRevert:
            # Exact arithmetic cannot revert on a guard the integer run passed
            # unless the guard itself is input-dependent; report it as a
            # divergence and still assert the property on the integer run.
            divergences += 1
            exact_value = None
            exact_local = None
        checked += 1
        if isinstance(int_value, int) and isinstance(exact_value, Fraction):
            error = (abs(Fraction(int_value) - exact_value)
                     / max(abs(exact_value), Fraction(1)))
            max_error = max(max_error, error)
        int_env = {**int_local, model.result: int_value}
        exact_env = (None if exact_local is None
                     else {**exact_local, model.result: exact_value})
        evaluated = False
        for inv in invariants:
            key = (inv.inv_id, tuple(sorted(assignment.items())))
            if key in seen:
                continue
            int_holds, exact_holds, detail = _check(inv, int_env, exact_env, model)
            if int_holds is not None:
                evaluated = True
            if int_holds is not False:
                continue
            seen.add(key)
            if exact_holds is True:
                attribution = INTEGER_VS_EXACT
            elif exact_holds is False:
                attribution = ALGORITHM
            else:
                attribution = INTEGER_ONLY
            # A rounding witness must quote the reference it was judged against.
            # The exact run's own result is the code's formula evaluated exactly,
            # so quoting it read as "1 against 1.000000000000000000002" -- numbers
            # that contradict the verdict beside them.
            reported: Any = exact_value
            if inv.kind == "rounding" and inv.other and exact_env is not None:
                try:
                    reported = Evaluator(
                        mode=EXACT, constants=model.constants,
                        helpers=model.helpers, wrap=model.wrap,
                        signed=model.signed).evaluate(_parse(inv.other), exact_env)
                except (MathRevert, Unsupported, Unknown, ZeroDivisionError):
                    reported = exact_value
            witnesses.append(MathWitness(
                inv_id=inv.inv_id, title=inv.title, attribution=attribution,
                params=dict(assignment), int_value=int_value,
                exact_value=(reported if reported is not None else "unavailable"),
                detail=detail))
            if len(witnesses) >= MAX_WITNESSES:
                break
        asserted += int(evaluated)
        if len(witnesses) >= MAX_WITNESSES:
            break

    if witnesses:
        return MathResult(
            model=model.name, verdict=WITNESS, checked=checked, budget=budget,
            exhausted=exhausted, unsupported=unsupported, reverts=reverts,
            revert_divergences=divergences, max_relative_error=max_error,
            witnesses=tuple(witnesses), provenance=model.provenance,
            asserted=asserted, binding=bound)
    if checked > 0 and asserted == 0:
        # The model ran, but the declared property could not be evaluated on a
        # single input (typically: the exact side needs arithmetic the reference
        # cannot express). That is not a negative; it is a blind model.
        return MathResult(
            model=model.name, verdict=UNMODELLED, checked=checked, budget=budget,
            exhausted=exhausted, unsupported=unsupported, reverts=reverts,
            revert_divergences=divergences, max_relative_error=max_error,
            witnesses=(),
            reason=(f"{checked} input(s) ran but no declared property could be "
                    f"evaluated on any of them; a property the model cannot "
                    f"evaluate is a blind model, not a clean one"),
            provenance=model.provenance, asserted=0, binding=bound)
    if checked == 0:
        reason = (f"{unsupported} input(s) used arithmetic the exact reference "
                  f"cannot express" if unsupported else
                  f"{reverts} input(s) reverted in both runs")
        return MathResult(
            model=model.name, verdict=UNMODELLED, checked=0, budget=budget,
            exhausted=exhausted, unsupported=unsupported, reverts=reverts,
            revert_divergences=divergences, max_relative_error=max_error,
            witnesses=(), reason=reason, provenance=model.provenance,
            asserted=asserted, binding=bound)
    return MathResult(
        model=model.name,
        verdict=INCOMPLETE if exhausted else NO_WITNESS,
        checked=checked, budget=budget, exhausted=exhausted,
        unsupported=unsupported, reverts=reverts,
        revert_divergences=divergences, max_relative_error=max_error,
        witnesses=(),
        reason=(f"{len(model.parameter_grid())} input(s) in the declared grid, "
                f"{budget} checked" if exhausted else ""),
        provenance=model.provenance, asserted=asserted, binding=bound)


def with_invariants(model: MathModel, invariants: tuple[MathInvariant, ...]) -> MathModel:
    return replace(model, invariants=invariants)
