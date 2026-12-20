"""A sound interval domain over the numeric model's expression trees.

This is the analysis every proof-shaped verdict stands on. It over-approximates:
each variable is an interval of values, every operation returns an interval that
contains every value the operation can produce, and a property is *proved* only
when the interval computation closes it for the whole declared range.

Three rules keep it honest:

* **Sound, not precise.** A ``PROVEN`` result holds for every input in the
  range. An ``UNKNOWN`` result means the intervals did not close the property --
  never that the property is false. Imprecision is reported with the interval
  that failed, so the open goal is visible.
* **Overflow is a revert, not a wrap, unless the model says otherwise.** In the
  integer mode an operation whose interval leaves ``[0, 2**256 - 1]`` may revert
  for those inputs; the returning values are clamped and the result records that
  some inputs revert. With ``wrap`` the value can be anything in the domain.
* **Division is only bounded when it is well defined.** A divisor interval that
  contains zero leaves the quotient unbounded, and an unbounded interval is
  ``UNKNOWN`` -- the analysis never guesses.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Optional

from ..mathref.expr import EXACT, INT, Helper, _parse
from ..mathref.model import Assign, Branch, Guard, Iterate, MathModel

UINT_MAX = (1 << 256) - 1

TRUE = "true"
FALSE = "false"
MAYBE = "maybe"


@dataclass(frozen=True)
class Interval:
    """A closed interval ``[lo, hi]`` of rationals. ``None`` = unbounded.

    ``unknown()`` is the top element: no information at all. ``empty()`` is the
    bottom: no value can reach here.
    """

    lo: Optional[Fraction] = None
    hi: Optional[Fraction] = None

    @staticmethod
    def of(value: Any) -> "Interval":
        f = Fraction(value)
        return Interval(f, f)

    def __post_init__(self) -> None:
        for field_name in ("lo", "hi"):
            value = getattr(self, field_name)
            if isinstance(value, int) and not isinstance(value, bool):
                object.__setattr__(self, field_name, Fraction(value))

    @staticmethod
    def between(lo: Any, hi: Any) -> "Interval":
        return Interval(Fraction(lo), Fraction(hi))

    @staticmethod
    def unknown() -> "Interval":
        return Interval(None, None)

    @staticmethod
    def empty() -> "Interval":
        return Interval(Fraction(1), Fraction(0))

    @property
    def is_unknown(self) -> bool:
        return self.lo is None and self.hi is None

    @property
    def is_empty(self) -> bool:
        return (self.lo is not None and self.hi is not None
                and self.lo > self.hi)

    @property
    def is_point(self) -> bool:
        return self.lo is not None and self.hi is not None and self.lo == self.hi

    def __contains__(self, value: Any) -> bool:
        f = Fraction(value)
        return ((self.lo is None or self.lo <= f)
                and (self.hi is None or f <= self.hi))

    def hull(self, other: "Interval") -> "Interval":
        if self.is_empty:
            return other
        if other.is_empty:
            return self
        lo = None if self.lo is None or other.lo is None else min(self.lo, other.lo)
        hi = None if self.hi is None or other.hi is None else max(self.hi, other.hi)
        return Interval(lo, hi)

    def __str__(self) -> str:
        if self.is_empty:
            return "empty"
        if self.is_unknown:
            return "?"
        lo = "-inf" if self.lo is None else str(self.lo)
        hi = "+inf" if self.hi is None else str(self.hi)
        return f"[{lo}, {hi}]"


def _add(a: Interval, b: Interval) -> Interval:
    if a.is_empty or b.is_empty:
        return Interval.empty()
    lo = None if a.lo is None or b.lo is None else a.lo + b.lo
    hi = None if a.hi is None or b.hi is None else a.hi + b.hi
    return Interval(lo, hi)


def _neg(a: Interval) -> Interval:
    if a.is_empty:
        return a
    return Interval(None if a.hi is None else -a.hi,
                    None if a.lo is None else -a.lo)


def _sub(a: Interval, b: Interval) -> Interval:
    return _add(a, _neg(b))


def _mul(a: Interval, b: Interval) -> Interval:
    if a.is_empty or b.is_empty:
        return Interval.empty()
    if a.is_unknown or b.is_unknown:
        return Interval.unknown()
    if a.lo is None or a.hi is None or b.lo is None or b.hi is None:
        # An unbounded factor needs a sign argument this domain does not carry.
        return Interval.unknown()
    corners = [a.lo * b.lo, a.lo * b.hi, a.hi * b.lo, a.hi * b.hi]
    return Interval(min(corners), max(corners))


def _div_int(a: Interval, b: Interval) -> Interval:
    """Truncating division, bounded only for non-negative operands."""
    if a.is_empty or b.is_empty:
        return Interval.empty()
    if a.lo is None or a.hi is None or b.lo is None or b.hi is None:
        return Interval.unknown()
    if a.lo < 0 or b.lo < 1:
        # Truncation toward zero for negative operands, and a divisor interval
        # that contains zero, are both outside what this domain can bound.
        return Interval.unknown()
    return Interval(Fraction(a.lo // b.hi), Fraction(a.hi // b.lo))


def _div_exact(a: Interval, b: Interval) -> Interval:
    if a.is_empty or b.is_empty:
        return Interval.empty()
    if a.lo is None or a.hi is None or b.lo is None or b.hi is None:
        return Interval.unknown()
    if b.lo > 0:
        return Interval(a.lo / b.hi, a.hi / b.lo)
    if b.hi < 0:
        return Interval(a.hi / b.hi, a.lo / b.lo)
    return Interval.unknown()


def _mod_int(a: Interval, b: Interval) -> Interval:
    if a.is_empty or b.is_empty:
        return Interval.empty()
    if a.lo is None or a.hi is None or b.lo is None or b.hi is None:
        return Interval.unknown()
    if a.lo < 0 or b.lo < 1:
        return Interval.unknown()
    return Interval(Fraction(0), min(a.hi, b.hi - 1))


def _pow(a: Interval, exponent: int) -> Interval:
    if exponent < 0:
        return Interval.unknown()
    if a.is_unknown or a.lo is None or a.hi is None:
        return Interval.unknown()
    if a.lo < 0:
        return Interval.unknown()
    return Interval(a.lo ** exponent, a.hi ** exponent)


def _clamp_int(value: Interval, wrap: bool, state: "_State") -> Interval:
    """Apply the 256-bit domain. Returns the interval of *returning* values."""
    if value.is_empty:
        return value
    if value.lo is None or value.hi is None:
        return Interval.unknown()
    if value.lo >= 0 and value.hi <= UINT_MAX:
        return value
    state.may_revert = True
    if wrap:
        return Interval(Fraction(0), Fraction(UINT_MAX))
    lo = max(value.lo, Fraction(0))
    hi = min(value.hi, Fraction(UINT_MAX))
    if lo > hi:
        return Interval.empty()
    return Interval(lo, hi)


def _compare(op: str, a: Interval, b: Interval) -> str:
    if a.is_empty or b.is_empty:
        return FALSE
    if a.is_unknown or b.is_unknown:
        return MAYBE
    if op == "<":
        if a.hi is not None and b.lo is not None and a.hi < b.lo:
            return TRUE
        if a.lo is not None and b.hi is not None and a.lo >= b.hi:
            return FALSE
        return MAYBE
    if op == "<=":
        if a.hi is not None and b.lo is not None and a.hi <= b.lo:
            return TRUE
        if a.lo is not None and b.hi is not None and a.lo > b.hi:
            return FALSE
        return MAYBE
    if op == ">":
        return _compare("<", b, a)
    if op == ">=":
        return _compare("<=", b, a)
    if op == "==":
        if a.is_point and b.is_point:
            return TRUE if a.lo == b.lo else FALSE
        if a.hi is not None and b.lo is not None and a.hi < b.lo:
            return FALSE
        if b.hi is not None and a.lo is not None and b.hi < a.lo:
            return FALSE
        return MAYBE
    if op == "!=":
        equal = _compare("==", a, b)
        return FALSE if equal == TRUE else TRUE if equal == FALSE else MAYBE
    return MAYBE


class _State:
    """Mutable facts collected during one abstract run."""

    def __init__(self) -> None:
        self.may_revert = False
        self.undecided = 0
        self.goals: list[str] = []

    def goal(self, text: str) -> None:
        if text not in self.goals:
            self.goals.append(text)


def abstract_eval(node: tuple, env: dict[str, Interval], *,
                  mode: str = INT, constants: Optional[dict[str, int]] = None,
                  helpers: Optional[dict[str, Helper]] = None,
                  wrap: bool = False, state: Optional[_State] = None,
                  depth: int = 0) -> Interval:
    """Evaluate an expression tree to an interval that contains every value."""
    state = state or _State()
    constants = constants or {}
    helpers = helpers or {}
    if depth > 12:
        state.goal("call depth")
        return Interval.unknown()
    kind = node[0]
    if kind == "num":
        return Interval.of(node[1])
    if kind == "id":
        name = node[1]
        if name in env:
            return env[name]
        if name in constants:
            return Interval.of(constants[name])
        state.goal(f"unbound identifier {name}")
        return Interval.unknown()
    if kind == "neg":
        inner = abstract_eval(node[1], env, mode=mode, constants=constants,
                              helpers=helpers, wrap=wrap, state=state,
                              depth=depth + 1)
        value = _neg(inner)
        return value if mode == EXACT else _clamp_int(value, wrap, state)
    if kind == "not":
        return Interval.unknown()
    if kind == "ternary":
        cond = abstract_eval(node[1], env, mode=mode, constants=constants,
                             helpers=helpers, wrap=wrap, state=state,
                             depth=depth + 1)
        if cond.is_point:
            return abstract_eval(node[2] if cond.lo else node[3], env, mode=mode,
                                 constants=constants, helpers=helpers, wrap=wrap,
                                 state=state, depth=depth + 1)
        state.undecided += 1
        left = abstract_eval(node[2], env, mode=mode, constants=constants,
                             helpers=helpers, wrap=wrap, state=state,
                             depth=depth + 1)
        right = abstract_eval(node[3], env, mode=mode, constants=constants,
                              helpers=helpers, wrap=wrap, state=state,
                              depth=depth + 1)
        return left.hull(right)
    if kind == "bin":
        op = node[1]
        left = abstract_eval(node[2], env, mode=mode, constants=constants,
                             helpers=helpers, wrap=wrap, state=state,
                             depth=depth + 1)
        if op in ("&&", "||"):
            right = abstract_eval(node[3], env, mode=mode, constants=constants,
                                  helpers=helpers, wrap=wrap, state=state,
                                  depth=depth + 1)
            return Interval.unknown()
        right = abstract_eval(node[3], env, mode=mode, constants=constants,
                              helpers=helpers, wrap=wrap, state=state,
                              depth=depth + 1)
        if op in ("==", "!=", "<", "<=", ">", ">="):
            return Interval.unknown()
        if op == "+":
            value = _add(left, right)
        elif op == "-":
            value = _sub(left, right)
        elif op == "*":
            value = _mul(left, right)
        elif op == "/":
            value = _div_exact(left, right) if mode == EXACT else _div_int(left, right)
            if value.is_unknown:
                state.goal("division by an interval that contains zero")
        elif op == "%":
            value = _mod_int(left, right) if mode == INT else Interval.unknown()
            if value.is_unknown:
                state.goal("modulo outside the bounded domain")
        elif op == "**":
            exponent = right.lo if right.is_point else None
            if exponent is None or exponent.denominator != 1 or exponent < 0:
                state.goal("non-constant exponent")
                return Interval.unknown()
            value = _pow(left, int(exponent))
        elif op == "<<":
            shift_value = right.lo if right.is_point else None
            if shift_value is None or shift_value.denominator != 1 or shift_value < 0:
                state.goal("variable shift")
                return Interval.unknown()
            value = _mul(left, Interval.of(2 ** int(shift_value)))
        elif op == ">>":
            shift_value = right.lo if right.is_point else None
            if shift_value is None or shift_value.denominator != 1 or shift_value < 0:
                state.goal("variable shift")
                return Interval.unknown()
            if left.lo is None or left.hi is None or left.lo < 0:
                return Interval.unknown()
            shift = int(shift_value)
            value = Interval(Fraction(int(left.lo) >> shift),
                             Fraction(int(left.hi) >> shift))
        else:
            state.goal(f"operator {op!r} outside the interval domain")
            return Interval.unknown()
        if value.is_empty:
            state.may_revert = True
            return value
        return value if mode == EXACT else _clamp_int(value, wrap, state)
    if kind == "call":
        name, args = node[1], node[2]
        values = [abstract_eval(a, env, mode=mode, constants=constants,
                                helpers=helpers, wrap=wrap, state=state,
                                depth=depth + 1) for a in args]
        helper = helpers.get(name)
        if helper is None or not helper.body:
            state.goal(f"unmodelled call {name}")
            return Interval.unknown()
        if len(values) != len(helper.params):
            state.goal(f"{name}: arity mismatch")
            return Interval.unknown()
        inner_env: dict[str, Interval] = dict(zip(helper.params, values))
        return abstract_eval(_parse(helper.body), inner_env, mode=mode,
                             constants=constants, helpers=helpers, wrap=wrap,
                             state=state, depth=depth + 1)
    if kind == "mcall":
        receiver, method, args = node[1], node[2], node[3]
        if isinstance(receiver, tuple) and receiver[0] == "id":
            node_args = ((("id", receiver[1]),) + tuple(args))
            return abstract_eval(("call", method, node_args), env, mode=mode,
                                 constants=constants, helpers=helpers, wrap=wrap,
                                 state=state, depth=depth + 1)
        state.goal(f"call on a non-identifier receiver: {method}")
        return Interval.unknown()
    state.goal(f"expression kind {kind!r}")
    return Interval.unknown()


def _condition(node: tuple, env: dict[str, Interval], *, mode: str,
               constants: dict[str, int], helpers: dict[str, Helper],
               wrap: bool, state: _State) -> str:
    """Decide a boolean expression three ways. Comparisons stay comparisons."""
    kind = node[0]
    if kind == "bin" and node[1] in ("==", "!=", "<", "<=", ">", ">="):
        left = abstract_eval(node[2], env, mode=mode, constants=constants,
                             helpers=helpers, wrap=wrap, state=state)
        right = abstract_eval(node[3], env, mode=mode, constants=constants,
                              helpers=helpers, wrap=wrap, state=state)
        return _compare(node[1], left, right)
    if kind == "bin" and node[1] in ("&&", "||"):
        left_bool = _condition(node[2], env, mode=mode, constants=constants,
                               helpers=helpers, wrap=wrap, state=state)
        right_bool = _condition(node[3], env, mode=mode, constants=constants,
                                helpers=helpers, wrap=wrap, state=state)
        if node[1] == "&&":
            if left_bool == FALSE or right_bool == FALSE:
                return FALSE
            return TRUE if left_bool == TRUE and right_bool == TRUE else MAYBE
        if left_bool == TRUE or right_bool == TRUE:
            return TRUE
        return FALSE if left_bool == FALSE and right_bool == FALSE else MAYBE
    if kind == "not":
        inner = _condition(node[1], env, mode=mode, constants=constants,
                           helpers=helpers, wrap=wrap, state=state)
        return FALSE if inner == TRUE else TRUE if inner == FALSE else MAYBE
    value = abstract_eval(node, env, mode=mode, constants=constants,
                          helpers=helpers, wrap=wrap, state=state)
    return _compare("!=", value, Interval.of(0))


def _hull_env(a: dict[str, Interval], b: dict[str, Interval]) -> dict[str, Interval]:
    out = dict(a)
    for name, interval in b.items():
        out[name] = out[name].hull(interval) if name in out else interval
    return out


@dataclass
class AbstractResult:
    """What the interval run decided, and what it could not."""

    model: str
    domain: dict[str, Interval]
    result: Interval
    frame: dict[str, Interval]
    exits: int = 0
    may_revert: bool = False
    undecided: int = 0
    goals: tuple[str, ...] = ()
    mode: str = INT

    @property
    def unmodelled(self) -> bool:
        return bool(self.goals)

    def to_dict(self) -> dict:
        return {
            "model": self.model,
            "mode": self.mode,
            "domain": {k: str(v) for k, v in self.domain.items()},
            "result": str(self.result),
            "frame": {k: str(v) for k, v in self.frame.items()},
            "exits": self.exits,
            "may_revert": self.may_revert,
            "undecided": self.undecided,
            "goals": list(self.goals),
        }


def _exec(steps, env: dict[str, Interval], exits: list[tuple[Interval, dict]],
          *, mode: str, constants: dict[str, int],
          helpers: dict[str, Helper], wrap: bool, state: _State,
          ) -> Optional[dict[str, Interval]]:
    """Run a statement list abstractly. Returns the fall-through env, or None."""
    for step in steps:
        if isinstance(step, Assign):
            env[step.name] = abstract_eval(
                _parse(step.expr), env, mode=mode, constants=constants,
                helpers=helpers, wrap=wrap, state=state)
            continue
        if isinstance(step, Guard):
            outcome = _condition(_parse(step.cond), env, mode=mode,
                                 constants=constants, helpers=helpers,
                                 wrap=wrap, state=state)
            if step.ret:
                if outcome in (TRUE, MAYBE):
                    exits.append((abstract_eval(
                        _parse(step.ret), env, mode=mode, constants=constants,
                        helpers=helpers, wrap=wrap, state=state), dict(env)))
                if outcome == TRUE:
                    return None
                if outcome == MAYBE:
                    state.undecided += 1
                continue
            if outcome == FALSE:
                return None
            if outcome == MAYBE:
                state.undecided += 1
            continue
        if isinstance(step, Branch):
            outcome = _condition(_parse(step.cond), env, mode=mode,
                                 constants=constants, helpers=helpers,
                                 wrap=wrap, state=state)

            def arm(body, ret) -> Optional[dict[str, Interval]]:
                local = dict(env)
                fell = _exec(body, local, exits, mode=mode, constants=constants,
                             helpers=helpers, wrap=wrap, state=state)
                if fell is not None and ret:
                    exits.append((abstract_eval(
                        _parse(ret), fell, mode=mode, constants=constants,
                        helpers=helpers, wrap=wrap, state=state), dict(fell)))
                    return None
                return fell

            if outcome == TRUE:
                return arm(step.steps, step.ret)
            if outcome == FALSE:
                if not step.otherwise:
                    return env
                return arm(step.otherwise, step.otherwise_ret)
            state.undecided += 1
            left = arm(step.steps, step.ret)
            right = arm(step.otherwise, step.otherwise_ret) if step.otherwise else dict(env)
            if left is None and right is None:
                return None
            if left is None:
                return right
            if right is None:
                return left
            return _hull_env(left, right)
        if isinstance(step, Iterate):
            current = dict(env)
            joined = dict(env)
            for _ in range(step.max_iter):
                stop = _condition(_parse(step.until), current, mode=mode,
                                  constants=constants, helpers=helpers,
                                  wrap=wrap, state=state)
                if not step.check_after and stop == TRUE:
                    break
                for assign in step.body:
                    current[assign.name] = abstract_eval(
                        _parse(assign.expr), current, mode=mode,
                        constants=constants, helpers=helpers, wrap=wrap,
                        state=state)
                joined = _hull_env(joined, current)
                if step.check_after and _condition(
                        _parse(step.until), current, mode=mode,
                        constants=constants, helpers=helpers, wrap=wrap,
                        state=state) == TRUE:
                    break
            env.update(joined)
            stop = _condition(_parse(step.until), env, mode=mode,
                              constants=constants, helpers=helpers, wrap=wrap,
                              state=state)
            if stop == FALSE:
                state.goal("loop cannot meet its stop condition in the model bound")
                state.may_revert = True
                return None
            continue
        state.goal(f"unknown step {type(step).__name__}")
    return env


def run_abstract(model: MathModel, domain: Optional[dict[str, tuple]] = None,
                 *, mode: str = INT) -> AbstractResult:
    """Run ``model`` over an interval domain and return what it decided.

    ``domain`` maps a parameter to ``(lo, hi)``; a parameter it does not name is
    taken from the model's declared values (min..max), so an undeclared domain
    never silently means "any value".
    """
    state = _State()
    env: dict[str, Interval] = {}
    for param in model.params:
        if domain and param.name in domain:
            lo, hi = domain[param.name]
            env[param.name] = Interval.between(lo, hi)
        elif param.values:
            env[param.name] = Interval.between(min(param.values), max(param.values))
        else:
            env[param.name] = Interval.unknown()
            state.goal(f"no domain for parameter {param.name}")
    exits: list[tuple[Interval, dict]] = []
    fell = _exec(model.steps, dict(env), exits, mode=mode,
                 constants=model.constants, helpers=model.helpers,
                 wrap=model.wrap, state=state)
    if fell is not None:
        exits.append((abstract_eval(_parse(model.result), fell, mode=mode,
                                    constants=model.constants,
                                    helpers=model.helpers, wrap=model.wrap,
                                    state=state), dict(fell)))
    result = Interval.empty()
    frame: dict[str, Interval] = {}
    for value, exit_env in exits:
        result = result.hull(value)
        frame = _hull_env(frame, exit_env) if frame else dict(exit_env)
    return AbstractResult(model=model.name, domain=dict(env), result=result,
                          frame=frame, exits=len(exits),
                          may_revert=state.may_revert, undecided=state.undecided,
                          goals=tuple(state.goals), mode=mode)
