"""The declarative numeric model and the verdicts the differential produces."""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Optional

from .expr import Helper

# Verdict vocabulary. Every one of them is a claim about what the engine *did*.
WITNESS = "WITNESS"
NO_WITNESS = "NO_WITNESS"
INCOMPLETE = "INCOMPLETE"
UNMODELLED = "UNMODELLED"
BLOCKED = "BLOCKED"
#: The property holds for every input in the declared domain. Produced only by
#: ``mathref.prove``: exhaustive coverage of a finite domain, or a sound interval
#: proof over a declared range. Never produced by the sweep.
PROVEN = "PROVEN"
#: The proof did not close and no input refuted it. The open goal is named;
#: this is not a negative.
UNPROVEN = "UNPROVEN"

#: How a witness is attributed. ``integer-vs-exact`` is a rounding/precision
#: defect: the real-number algorithm holds and the integer implementation does
#: not. ``algorithm`` is the declared invariant broken by the algorithm itself,
#: exact or not (an under-iterated solver, a wrong closed form).
#: ``integer-only`` means the exact reference could not express the formula, so
#: the property was asserted on the integer run alone -- never silently clean.
INTEGER_VS_EXACT = "integer-vs-exact"
ALGORITHM = "algorithm"
INTEGER_ONLY = "integer-only"


@dataclass(frozen=True)
class MathParam:
    name: str
    values: tuple[int, ...]
    doc: str = ""


@dataclass(frozen=True)
class Assign:
    name: str
    expr: str


@dataclass(frozen=True)
class Iterate:
    """``while (until) { body... }``, bounded by ``max_iter``.

    ``until`` is the *stop* condition. By default it is evaluated before each
    iteration (``while (cond)``); with ``check_after`` it is evaluated after the
    body (``while (true) { ...; if (cond) break; }``). An iteration applies every
    assignment in ``body`` in order. The bound is part of the model and printed
    with the result: an iteration that did not converge is reported, never
    silently accepted.
    """

    body: tuple[Assign, ...]
    until: str
    max_iter: int = 255
    check_after: bool = False


@dataclass(frozen=True)
class Guard:
    """``require(cond)`` (revert) or ``if (cond) return ret`` (early return)."""

    cond: str
    ret: str = ""


@dataclass(frozen=True)
class Branch:
    """``if (cond) { steps... [return ret;] } [else { other... [return r;] }]``.

    The body is a full statement list, not only assignments, because the shape
    real fixed-point code uses is ``if (prod1 == 0) { require(...); assembly
    {...} return result; }``. A return inside a branch halts the function.
    ``otherwise`` is the ``else`` arm, empty when there is none.
    """

    cond: str
    steps: tuple[Any, ...]
    ret: str = ""
    otherwise: tuple[Any, ...] = ()
    otherwise_ret: str = ""


Step = Any  # Assign | Iterate | Guard | Branch


@dataclass(frozen=True)
class MathInvariant:
    """A property asserted on the integer run and on the exact run.

    kinds:
      ``residual``    -- ``|expr| <= tol`` (the solver lands on its curve)
      ``rounding``    -- ``expr`` in integers is ``>=``/``<=`` its exact value
      ``no-gain``     -- ``expr <= other`` (a round trip never returns more)
      ``bound``       -- ``expr <= other`` (a declared ceiling)
      ``fixed-point`` -- ``|other - expr| <= tol``: one more iteration of the
      solver's own update moves its result by at most ``tol``. This is the
      convergence property an iterative solver owes, derived from its loop.
    """

    inv_id: str
    title: str
    kind: str
    expr: str
    other: str = ""
    tol: Fraction = Fraction(0)
    direction: str = ""          # "up" | "down" for ``rounding``
    severity: str = "high"


@dataclass(frozen=True)
class MathModel:
    name: str
    params: tuple[MathParam, ...]
    constants: dict[str, int]
    steps: tuple[Step, ...]
    result: str
    invariants: tuple[MathInvariant, ...]
    helpers: dict[str, Helper] = field(default_factory=dict)
    provenance: str = ""
    wrap: bool = False
    #: ``int256`` two's-complement arithmetic. Set only when every integer the
    #: function touches is signed; a mixed uint/int body keeps the unsigned
    #: domain and reports the signed names it could not honour.
    signed: bool = False

    def parameter_grid(self) -> list[dict[str, int]]:
        grid: list[dict[str, int]] = [{}]
        for param in self.params:
            grid = [{**row, param.name: value}
                    for row in grid for value in param.values]
        # Smallest input first, so the reported witness is the cheapest one.
        grid.sort(key=lambda row: (sum(abs(v) for v in row.values()),
                                   tuple(row[p.name] for p in self.params)))
        return grid


@dataclass(frozen=True)
class MathWitness:
    inv_id: str
    title: str
    attribution: str
    params: dict[str, int]
    int_value: Any
    exact_value: Any
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "invariant": self.inv_id,
            "title": self.title,
            "attribution": self.attribution,
            "params": dict(self.params),
            "int_value": _render(self.int_value),
            "exact_value": _render(self.exact_value),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class MathResult:
    model: str
    verdict: str
    checked: int
    budget: int
    exhausted: bool
    unsupported: int
    reverts: int
    revert_divergences: int
    max_relative_error: Fraction
    witnesses: tuple[MathWitness, ...]
    reason: str = ""
    provenance: str = ""
    #: Inputs on which a declared property was actually evaluated. A sweep that
    #: ran the model but could assert nothing is not a clean negative, so this
    #: denominator travels with every verdict.
    asserted: int = 0
    #: The deployment binding a witness was proven against, when one was given.
    #: ``bound`` is only true for a record that proved this tree is the deployed
    #: runtime -- a record that names no deployment leaves it false.
    binding: dict = field(default_factory=dict)

    @property
    def broke(self) -> bool:
        return self.verdict == WITNESS

    @property
    def bound(self) -> bool:
        return bool(self.binding.get("bound"))

    def binding_line(self) -> str:
        if not self.binding:
            return ""
        if not self.bound:
            return f"UNBOUND -- {self.binding.get('reason', 'no binding')}"
        return (f"BOUND to {self.binding.get('address', '')} on chain "
                f"{self.binding.get('chain_id')} at block "
                f"{self.binding.get('block_number')} "
                f"(code sha256 {str(self.binding.get('code_sha256', ''))[:16]}..., "
                f"{self.binding.get('source_origin', '') or 'source'})")

    def verdict_line(self) -> str:
        line = self._verdict_line()
        binding = self.binding_line()
        return f"{line} [{binding}]" if binding else line

    def _verdict_line(self) -> str:
        if self.verdict == WITNESS:
            first = self.witnesses[0]
            params = ", ".join(f"{k}={v}" for k, v in first.params.items())
            return (
                f"WITNESS {first.inv_id} at {params}: integer "
                f"{_render(first.int_value)} vs exact {_render(first.exact_value)} "
                f"({first.attribution}) -- {first.title}")
        if self.verdict == PROVEN:
            return f"PROVEN -- {self.reason}"
        if self.verdict == UNPROVEN:
            return f"UNPROVEN -- {self.reason}"
        if self.verdict == UNMODELLED:
            return f"UNMODELLED -- {self.reason}"
        if self.verdict == BLOCKED:
            return f"BLOCKED -- {self.reason}"
        if self.verdict == INCOMPLETE:
            return (
                f"INCOMPLETE -- the sweep checked {self.checked} input(s) of its "
                f"{self.budget} budget and stopped; no witness among them is not "
                f"safe ({self.reason})")
        return (
            f"NO WITNESS in a bounded sweep of {self.checked} input(s), with the "
            f"property asserted on {self.asserted} of them; max integer-vs-exact "
            f"error {_render(self.max_relative_error)}. A bounded negative is not "
            f"a safe target")

    def to_dict(self) -> dict:
        return {
            "model": self.model,
            "verdict": self.verdict,
            "checked": self.checked,
            "budget": self.budget,
            "exhausted": self.exhausted,
            "unsupported": self.unsupported,
            "reverts": self.reverts,
            "revert_divergences": self.revert_divergences,
            "max_relative_error": _render(self.max_relative_error),
            "witnesses": [w.to_dict() for w in self.witnesses],
            "reason": self.reason,
            "provenance": self.provenance,
            "asserted": self.asserted,
            "bound": self.bound,
            "binding": dict(self.binding),
        }


def _render(value: Any) -> str:
    if isinstance(value, Fraction):
        if value.denominator == 1:
            return str(value.numerator)
        return f"{float(value):.12g}"
    return str(value)


def find_invariant(model: MathModel, inv_id: str) -> Optional[MathInvariant]:
    for inv in model.invariants:
        if inv.inv_id == inv_id:
            return inv
    return None
