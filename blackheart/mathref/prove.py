"""Prove a numeric property, or refuse to.

The sweep answers "is there an input in this grid that breaks the property".
This module answers the stronger question: **does the property hold for every
input in the declared domain?** It has two ways to say yes, and both are honest:

* **Exhaustive coverage.** When the domain is finite (the model's declared
  values) and the sweep checked *every* input, asserted the property on every
  one that returned, and skipped nothing, the answer is ``PROVEN`` -- not
  "no witness in a bounded sweep". The distinction matters: the first is a
  statement about the whole domain, the second about a sample.
* **An interval proof.** When a range domain is declared, the sound interval
  domain (``blackheart.analysis.abstract``) over-approximates every value; if it
  still closes the property, the property holds for every input in the range.
  The domain is deliberately weak on non-linear fixed-point arithmetic, so a
  failure here is ``UNPROVEN`` with the open goal printed -- never a negative.

A refutation is always a witness: the grid and the range corners are swept, and
the smallest failing input is reported with the same attribution the differential
uses.

The engine never says "safe". ``PROVEN`` is about the *model*; whether the model
is the deployed code is the deployment binding's job, and whether the property is
the right one is the statement audit's.
"""

from __future__ import annotations

from dataclasses import replace
from fractions import Fraction
from typing import Optional

from ..analysis.abstract import Interval, abstract_eval, run_abstract
from .engine import DEFAULT_BUDGET, run_math
from .expr import EXACT, INT, _parse
from .model import (
    INCOMPLETE, UNMODELLED, WITNESS, MathInvariant, MathModel, MathParam,
    MathResult,
)

#: The property holds for every input in the declared domain.
PROVEN = "PROVEN"
#: The proof did not close, and no input refuted the property. The open goal is
#: named -- this is never a negative.
UNPROVEN = "UNPROVEN"


def _proven(model: MathModel, *, checked: int, asserted: int, reverts: int,
            budget: int, invariants: tuple[MathInvariant, ...],
            binding: dict, how: str) -> MathResult:
    names = ", ".join(inv.inv_id for inv in invariants)
    return MathResult(
        model=model.name, verdict=PROVEN, checked=checked, budget=budget,
        exhausted=False, unsupported=0, reverts=reverts, revert_divergences=0,
        max_relative_error=Fraction(0), witnesses=(),
        reason=(f"{names} hold for every input in the declared domain "
                f"({how}); asserted on {asserted} of {checked} checked input(s)"),
        provenance=model.provenance, asserted=asserted, binding=dict(binding))


def _unproven(model: MathModel, *, checked: int, budget: int, reason: str,
              binding: dict, invariants: tuple[MathInvariant, ...],
              ) -> MathResult:
    names = ", ".join(inv.inv_id for inv in invariants)
    return MathResult(
        model=model.name, verdict=UNPROVEN, checked=checked, budget=budget,
        exhausted=False, unsupported=0, reverts=0, revert_divergences=0,
        max_relative_error=Fraction(0), witnesses=(),
        reason=f"{names} not proven: {reason}",
        provenance=model.provenance, asserted=0, binding=dict(binding))


def _interval_of(inv: MathInvariant, frame: dict[str, Interval],
                 model: MathModel, mode: str) -> Interval:
    from ..analysis.abstract import _State  # local: the state is per-expression
    state = _State()
    value = abstract_eval(_parse(inv.expr), frame, mode=mode,
                          constants=model.constants, helpers=model.helpers,
                          wrap=model.wrap, state=state)
    if state.goals:
        return Interval.unknown()
    return value


def _prove_by_intervals(model: MathModel, domain: dict[str, tuple],
                        invariants: tuple[MathInvariant, ...],
                        ) -> tuple[bool, str]:
    """Return (all_proven, detail). Sound: a True is a statement about the range."""
    int_run = run_abstract(model, domain, mode=INT)
    if int_run.goals:
        return False, "the model has a gap: " + "; ".join(int_run.goals)
    if int_run.exits == 0:
        return False, "no input reaches a return (every input reverts in the model)"
    exact_run = run_abstract(model, domain, mode=EXACT)
    open_goals: list[str] = []
    for inv in invariants:
        tol = Fraction(inv.tol)
        if inv.kind == "residual":
            value = _interval_of(inv, int_run.frame, model, INT)
            if value.is_unknown:
                open_goals.append(f"{inv.inv_id}: {inv.expr} is unbounded")
                continue
            if (value.lo is not None and value.lo < -tol) or (
                    value.hi is not None and value.hi > tol):
                open_goals.append(
                    f"{inv.inv_id}: {inv.expr} in {value} exceeds |{tol}|")
            continue
        if inv.kind == "rounding":
            if inv.direction not in ("up", "down"):
                return False, f"{inv.inv_id}: rounding needs up/down"
            left = _interval_of(inv, int_run.frame, model, INT)
            right = _interval_of(
                replace(inv, expr=inv.other) if inv.other else inv,
                exact_run.frame, model, EXACT)
            if left.is_unknown or right.is_unknown:
                open_goals.append(f"{inv.inv_id}: an interval is unbounded")
                continue
            if inv.direction == "up":
                if left.lo is None or right.hi is None or left.lo < right.hi:
                    open_goals.append(
                        f"{inv.inv_id}: {inv.expr} in {left} is not provably "
                        f">= the exact {right}")
            else:
                if left.hi is None or right.lo is None or left.hi > right.lo:
                    open_goals.append(
                        f"{inv.inv_id}: {inv.expr} in {left} is not provably "
                        f"<= the exact {right}")
            continue
        if inv.kind in ("no-gain", "bound"):
            left = _interval_of(inv, int_run.frame, model, INT)
            right = _interval_of(replace(inv, expr=inv.other), int_run.frame,
                                 model, INT)
            if left.is_unknown or right.is_unknown:
                open_goals.append(f"{inv.inv_id}: an interval is unbounded")
                continue
            if left.hi is None or right.lo is None or left.hi > right.lo:
                open_goals.append(
                    f"{inv.inv_id}: {inv.expr} in {left} is not provably "
                    f"<= {inv.other} in {right}")
            continue
        open_goals.append(f"{inv.inv_id}: unknown invariant kind {inv.kind!r}")
    if open_goals:
        return False, "; ".join(open_goals)
    return True, "interval proof over the declared range"


def _sample_domain(model: MathModel, domain: dict[str, tuple],
                   budget: int) -> MathModel:
    """The values the refutation sweep tries: the corners, and the declared grid."""
    params: list[MathParam] = []
    for param in model.params:
        if param.name not in domain:
            params.append(param)
            continue
        lo, hi = domain[param.name]
        lo, hi = Fraction(lo), Fraction(hi)
        candidates: set[int] = {int(lo), int(hi)}
        for extra in (0, 1, 2, lo + 1, hi - 1, (lo + hi) // 2):
            if lo <= extra <= hi:
                candidates.add(int(extra))
        for value in param.values:
            if lo <= value <= hi:
                candidates.add(int(value))
        params.append(MathParam(name=param.name,
                                values=tuple(sorted(candidates)),
                                doc=param.doc))
    return replace(model, params=tuple(params))


def prove_math(model: MathModel, *, domain: Optional[dict[str, tuple]] = None,
               budget: int = DEFAULT_BUDGET,
               invariants: tuple[MathInvariant, ...] = (),
               binding: Optional[dict] = None) -> MathResult:
    """Prove every declared property over the domain, or refute one.

    ``domain`` maps a parameter to ``(lo, hi)``. Without it the domain is the
    model's declared values, and an exhaustive, complete sweep is ``PROVEN``.
    """
    invariants = invariants or model.invariants
    bound = dict(binding or {})
    if not invariants:
        return MathResult(
            model=model.name, verdict=UNMODELLED, checked=0, budget=budget,
            exhausted=False, unsupported=0, reverts=0, revert_divergences=0,
            max_relative_error=Fraction(0), witnesses=(),
            reason="no invariant was declared, so nothing can be proven",
            provenance=model.provenance, binding=bound)
    if domain is not None:
        # A declared range is the whole domain: the sweep must never look
        # outside it, or a refutation would report an input the caller excluded.
        ok, detail = _prove_by_intervals(model, domain, invariants)
        if ok:
            return _proven(model, checked=0, asserted=0, reverts=0,
                           budget=budget, invariants=invariants, binding=bound,
                           how=detail)
        refute = run_math(_sample_domain(model, domain, budget), budget=budget,
                          invariants=invariants, binding=bound)
        if refute.verdict == WITNESS:
            return refute
        return _unproven(model, checked=refute.checked, budget=budget,
                         reason=detail, binding=bound, invariants=invariants)
    sweep = run_math(model, budget=budget, invariants=invariants, binding=bound)
    if sweep.verdict == WITNESS:
        return sweep
    if True:
        if sweep.verdict == INCOMPLETE or sweep.exhausted:
            return replace(
                sweep, verdict=INCOMPLETE,
                reason=(f"the declared domain is larger than the {budget} budget, "
                        f"so it was not covered; not proven"))
        if sweep.checked == 0:
            return _unproven(model, checked=0, budget=budget,
                             reason="the declared domain is empty",
                             binding=bound, invariants=invariants)
        skipped = sweep.checked - sweep.reverts - sweep.asserted
        if sweep.unsupported or sweep.revert_divergences or skipped:
            return _unproven(
                model, checked=sweep.checked, budget=budget,
                reason=(f"{sweep.unsupported} unsupported input(s), "
                        f"{sweep.revert_divergences} revert divergence(s), "
                        f"{skipped} input(s) where the property could not be "
                        f"asserted"), binding=bound, invariants=invariants)
        return _proven(model, checked=sweep.checked, asserted=sweep.asserted,
                       reverts=sweep.reverts, budget=budget,
                       invariants=invariants, binding=bound,
                       how="every declared input was checked")
