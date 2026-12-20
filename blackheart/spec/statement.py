"""Audit a property *statement*, before anything is proved about it.

A proof is only as good as its statement. ``theorem safe`` proves the code
matches the statement, and if the statement is vacuous, mutation-blind or says
nothing about the thing that can be stolen, the proof is true and useless --
which is worse than a tested negative, because it looks certain.

Three checks, each with a verdict that names the defect:

* ``VACUOUS`` -- the statement compares a thing to itself (``z <= z``), or it
  holds for a reason unrelated to the code.
* ``MUTATION_BLIND`` -- no single mutation of the model's own expressions breaks
  the statement. The statement does not constrain what the code does, so proving
  it proves nothing about the code.
* ``UNFRAMED`` -- the statement mentions neither an input nor the result, so it
  is a claim about constants.

A statement that passes is ``SOUND``: it is falsifiable by a mutation of this
model and it talks about the model's inputs or output. That is not a claim the
property is the *right* one -- the attacker-framed objective is the operator's
call -- it is the minimum a proof needs to mean anything.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Optional

from ..assurance.mutation import audit_mutations
from ..mathref.engine import run_math
from ..mathref.model import (
    WITNESS, Assign, Branch, Guard, Iterate, MathInvariant, MathModel,
)

SOUND = "SOUND"
VACUOUS = "VACUOUS"
MUTATION_BLIND = "MUTATION_BLIND"
UNFRAMED = "UNFRAMED"
UNEVALUABLE = "UNEVALUABLE"

#: Textual operator swaps used to mutate a numeric model. A statement that no
#: swap can break is not constraining the arithmetic.
_SWAPS = (
    (" + ", " - "), (" - ", " + "), (" * ", " / "), (" / ", " * "),
    (" <= ", " < "), (" >= ", " > "), (" < ", " <= "), (" > ", " >= "),
)


@dataclass(frozen=True)
class StatementAudit:
    statement: str
    verdict: str
    reason: str
    mutants: int = 0
    killed: int = 0
    killed_by: tuple[str, ...] = ()

    @property
    def sound(self) -> bool:
        return self.verdict == SOUND

    def line(self) -> str:
        detail = (f" ({self.killed} of {self.mutants} mutant(s) refuted it)"
                  if self.mutants else "")
        return f"{self.verdict} {self.statement}{detail} -- {self.reason}"

    def to_dict(self) -> dict:
        return {"statement": self.statement, "verdict": self.verdict,
                "reason": self.reason, "mutants": self.mutants,
                "killed": self.killed, "killed_by": list(self.killed_by)}


def _expressions(model: MathModel) -> list[tuple[int, str, str]]:
    """Every expression-bearing slot: (step index, field, text)."""
    slots: list[tuple[int, str, str]] = []
    for index, step in enumerate(model.steps):
        if isinstance(step, Assign):
            slots.append((index, "expr", step.expr))
        elif isinstance(step, Guard):
            slots.append((index, "cond", step.cond))
            if step.ret:
                slots.append((index, "ret", step.ret))
        elif isinstance(step, Branch):
            slots.append((index, "cond", step.cond))
            if step.ret:
                slots.append((index, "ret", step.ret))
            if step.otherwise_ret:
                slots.append((index, "otherwise_ret", step.otherwise_ret))
            for offset, inner in enumerate(step.steps):
                if isinstance(inner, Assign):
                    slots.append((index, f"steps[{offset}].expr", inner.expr))
            for offset, inner in enumerate(step.otherwise):
                if isinstance(inner, Assign):
                    slots.append((index, f"otherwise[{offset}].expr", inner.expr))
        elif isinstance(step, Iterate):
            slots.append((index, "until", step.until))
            for offset, inner in enumerate(step.body):
                slots.append((index, f"body[{offset}].expr", inner.expr))
    return slots


def _top_level_split(text: str, operators: tuple[str, ...]) -> Optional[tuple[str, str]]:
    """Split on the last top-level operator, ignoring parentheses."""
    depth = 0
    for position in range(len(text) - 1, -1, -1):
        char = text[position]
        if char == ")":
            depth += 1
        elif char == "(":
            depth -= 1
        elif depth == 0 and text[position:position + 3] in operators:
            return text[:position].strip(), text[position + 3:].strip()
    return None


def _mutants(model: MathModel, index: int, field: str,
             text: str) -> list[MathModel]:
    """One mutant: a swapped operator, a dropped term, or a bumped literal.

    Dropping a term is the mutation that matters for a rounding statement: the
    guarded ceiling ``x / y + (x % y == 0 ? 0 : 1)`` becomes the floor ``x / y``,
    which is exactly the defect the statement exists to catch.
    """
    out: list[MathModel] = []
    for old, new in _SWAPS:
        if old in text:
            mutated = text.replace(old, new, 1)
            if mutated != text:
                out.append(_with_field(model, index, field, mutated))
    split = _top_level_split(text, (" + ", " - "))
    if split and split[0]:
        out.append(_with_field(model, index, field, split[0]))
    import re
    match = re.search(r"\b(\d+)\b", text)
    if match:
        value = int(match.group(1)) + 1
        mutated = text[:match.start()] + str(value) + text[match.end():]
        out.append(_with_field(model, index, field, mutated))
    return out


def _with_field(model: MathModel, index: int, field: str, text: str) -> MathModel:
    steps = list(model.steps)
    step = steps[index]
    if field == "expr":
        steps[index] = replace(step, expr=text)
    elif field == "cond":
        steps[index] = replace(step, cond=text)
    elif field == "ret":
        steps[index] = replace(step, ret=text)
    elif field == "otherwise_ret":
        steps[index] = replace(step, otherwise_ret=text)
    elif field == "until":
        steps[index] = replace(step, until=text)
    elif field.startswith("steps[") or field.startswith("otherwise[") or field.startswith("body["):
        container = field.split("[", 1)[0]
        offset = int(field.split("[", 1)[1].split("]")[0])
        body = list(getattr(step, container))
        body[offset] = replace(body[offset], expr=text)
        steps[index] = replace(step, **{container: tuple(body)})
    else:
        return model
    return replace(model, steps=tuple(steps))


def _references(model: MathModel, invariant: MathInvariant) -> bool:
    """Does the statement mention an input or the result?"""
    names = {p.name for p in model.params} | {model.result}
    import re
    words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", f"{invariant.expr} {invariant.other}"))
    return bool(words & names)


def audit_math_statement(model: MathModel, invariant: MathInvariant, *,
                         budget: int = 20_000) -> StatementAudit:
    """Audit one numeric property against the model it is stated over."""
    label = f"{invariant.inv_id}: {invariant.expr}" + (
        f" <= {invariant.other}" if invariant.other else "")
    left = " ".join(invariant.expr.split())
    right = " ".join((invariant.other or invariant.expr).split())
    if left == right:
        return StatementAudit(label, VACUOUS,
                              "the statement compares a thing to itself")
    if not _references(model, invariant):
        return StatementAudit(
            label, UNFRAMED,
            "the statement mentions neither an input nor the result, so it is a "
            "claim about constants")
    mutants = 0
    killed: list[str] = []
    for index, field, text in _expressions(model):
        for mutant in _mutants(model, index, field, text):
            mutants += 1
            outcome = run_math(mutant, budget=budget, invariants=(invariant,))
            if outcome.verdict == WITNESS:
                killed.append(f"{field}@{index}")
                break
            if mutants >= 40:
                break
        if mutants >= 40:
            break
    if not mutants:
        return StatementAudit(label, UNEVALUABLE,
                              "the model has no expression to mutate")
    if not killed:
        return StatementAudit(
            label, MUTATION_BLIND,
            f"no mutation of {mutants} expression(s) breaks the statement, so "
            f"proving it proves nothing about this code", mutants=mutants)
    return StatementAudit(
        label, SOUND,
        "the statement is falsifiable by a mutation of this model and it names "
        "an input or the result", mutants=mutants, killed=len(killed),
        killed_by=tuple(killed[:5]))


class _OnlyInvariant:
    """A target view whose invariant set is exactly one statement."""

    def __init__(self, target: Any, inv_id: str) -> None:
        self._target = target
        self._inv_id = inv_id
        self.name = f"{getattr(target, 'name', 'target')}:{inv_id}"

    def __getattr__(self, item: str) -> Any:
        return getattr(self._target, item)

    def invariants(self) -> list:
        return [inv for inv in self._target.invariants()
                if getattr(inv, "inv_id", "") == self._inv_id]

    def reset(self) -> Any:
        return self._target.reset()

    def ops(self) -> list:
        return self._target.ops()

    def step(self, state: Any, op_name: str, actor: str, params: dict) -> None:
        self._target.step(state, op_name, actor, params)

    def snapshot(self, state: Any) -> dict:
        return self._target.snapshot(state)


def audit_target_invariant(target: Any, inv_id: str, *,
                           max_depth: int = 2,
                           classes: tuple[str, ...] = ()) -> StatementAudit:
    """Audit one ``Target`` invariant: does a mutation of the target break it?

    ``classes`` selects the mutation operators (``value``, ``access-control``,
    ``oracle``, ``governance``, ``reentrancy``); the default is the generic state
    set. A ``MUTATION_BLIND`` result with the default set means *that set* does
    not exercise the statement -- a value-shaped statement needs a value-shaped
    mutation, and the reason says so rather than condemning the invariant.
    """
    view = _OnlyInvariant(target, inv_id)
    try:
        audit = audit_mutations(view, max_depth=max_depth,
                                classes=tuple(classes))
    except Exception as exc:  # noqa: BLE001 -- an audit failure is named
        return StatementAudit(inv_id, UNEVALUABLE, f"the audit failed: {exc}")
    if not audit.findings:
        return StatementAudit(inv_id, UNEVALUABLE, "no mutation could be applied")
    caught = [f for f in audit.findings if f.status == "CAUGHT"]
    if not caught:
        return StatementAudit(
            inv_id, MUTATION_BLIND,
            f"none of {len(audit.findings)} mutation(s) in the selected set was "
            f"caught by this invariant; the set does not exercise the statement, "
            f"so a proof of it would be vacuous evidence",
            mutants=len(audit.findings))
    return StatementAudit(
        inv_id, SOUND,
        "the invariant catches a mutation of this target",
        mutants=len(audit.findings), killed=len(caught),
        killed_by=tuple(f.mutation for f in caught[:5]))
