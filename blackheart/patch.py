"""Synthesise the minimal control for a certified witness, and prove it.

``blackheart/control.py`` obtains a control from *outside*: a verified
deployment or a patched commit. This module derives the smallest control the
certificate itself implies. For an ``authorization:<slot>`` violation the
operation that wrote the protected slot is guarded with ``msg.sender == <slot>``
-- the check the code was missing -- and the patch counts only when the same
witness still breaks the target and no longer breaks the patched model.

A conservation or solvency violation is **not** patchable this way: the missing
debit is a code change, not a precondition, and inventing a guard would mask the
witness instead of controlling it. The result says so (``NOT_APPLICABLE``) and
names the source-level control as the route that applies.

The patch is a *model* patch. It proves the witness is specific to a missing
authorization check; it is not a source diff, and it is never a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .ingest.synthesize import SynthesizedTarget, _Effect, _eval
from .invariants.engine import run_sequence
from .models import AttackStep
from .toolchain.enforce import CompatibilityError, CompatibilityRecord

STATUSES = ("PROVEN", "STILL_VIOLATES", "NOT_APPLICABLE", "BLOCKED")


@dataclass(frozen=True)
class Patch:
    """One derived precondition, stated in the model's own expression grammar."""

    strategy: str
    invariant: str
    operation: str
    condition: str
    guard: tuple = field(repr=False, default=())
    slot: str = ""
    detail: str = ""
    #: For a solvency control: the debit effect ``(kind, mapping, index, value)``
    #: the operation was missing (``("sub", "balanceOf", ("sender",), ("id","amount"))``).
    effect: tuple = field(repr=False, default=())
    #: The source line the control inserts, so a PoC can render it.
    statement: str = ""

    def to_dict(self) -> dict:
        return {"strategy": self.strategy, "invariant": self.invariant,
                "operation": self.operation, "condition": self.condition,
                "detail": self.detail, "statement": self.statement}


@dataclass
class PatchResult:
    status: str
    patch: Optional[Patch] = None
    invariant: str = ""
    target_violations: list[str] = field(default_factory=list)
    patched_violations: list[str] = field(default_factory=list)
    reason: str = ""

    @property
    def proven(self) -> bool:
        return self.status == "PROVEN"

    def to_dict(self) -> dict:
        return {"status": self.status,
                "patch": self.patch.to_dict() if self.patch else None,
                "invariant": self.invariant,
                "target_violations": list(self.target_violations),
                "patched_violations": list(self.patched_violations),
                "proven": self.proven, "reason": self.reason}


def witness_from_certificate(certificate: Any) -> tuple[list[AttackStep], str]:
    """The first controllable witness in a certificate, as steps and invariant.

    Two families have a mechanically derivable control: an ``authorization:<slot>``
    violation (add the caller guard) and a ``solvency:<mapping>`` violation (add
    the missing debit of the claim before the payout). A token ``conservation``
    witness is left for the source-level control.
    """
    for entry in getattr(certificate, "violations", ()):
        invariant = str(entry.get("invariant_id", ""))
        if "authorization:" not in invariant and "solvency:" not in invariant:
            continue
        steps = [AttackStep(**step) for step in entry.get("minimal_sequence", ())]
        if steps:
            return steps, invariant
    return [], ""


def synthesise_patch(target: Any, steps: list[AttackStep],
                     invariant: str) -> Optional[Patch]:
    """The control the witness shows was missing, or ``None`` when none applies.

    An ``authorization:<slot>`` witness yields the missing caller guard; a
    ``solvency:<mapping>`` witness yields the missing debit of the claim before
    the payout. Anything else is not mechanically controllable.
    """
    if not steps:
        return None
    if "authorization:" in invariant:
        return _synthesise_guard(target, steps, invariant)
    if "solvency:" in invariant:
        return _synthesise_debit(target, steps, invariant)
    return None


def _expr_text(expr: Any) -> str:
    """Render a model expression tuple as the source line a PoC would insert."""
    if isinstance(expr, tuple):
        if len(expr) == 2 and expr[0] == "id":
            return str(expr[1])
        if len(expr) == 2 and expr[0] == "num":
            return str(expr[1])
        if expr and expr[0] == "sender":
            return "msg.sender"
    return str(expr)


def _synthesise_guard(target: Any, steps: list[AttackStep],
                      invariant: str) -> Optional[Patch]:
    """The missing caller guard for an ``authorization:<slot>`` witness."""
    # ``owner`` on a single contract, ``Access:authorization:owner`` composed.
    slot = invariant.split("authorization:", 1)[1]
    for step in steps:
        model = getattr(target, "op_model", lambda _name: None)(step.action)
        if model is None:
            continue
        writes = {effect.target for effect in model.effects}
        writes |= {effect.path[0][1] for effect in model.effects
                   if effect.path and effect.path[0][0] == "member"}
        if slot not in writes:
            continue
        condition = f"msg.sender == {slot}"
        return Patch(
            strategy="authorization-guard", invariant=invariant,
            operation=step.action, condition=condition,
            # The executor's own grammar: ``("sender",)`` is the caller and a
            # comparison is a ``("bin", op, left, right)`` node. A guard it
            # cannot read makes the operation revert for everyone, which looks
            # exactly like a fixed bug, so the grammar is not guesswork.
            guard=("bin", "==", ("sender",), ("id", slot)), slot=slot,
            detail=(f"{step.actor} calls {step.action} and writes {slot} without "
                    f"an owner check; the patch requires {condition}"))
    return None


def _synthesise_debit(target: Any, steps: list[AttackStep],
                      invariant: str) -> Optional[Patch]:
    """The missing debit for a ``solvency:<mapping>`` witness.

    The claim mapping is named in the invariant (``Contract:solvency:balanceOf-
    Token``). The offending operation pays out and debits an aggregate
    (``totalAssets -= amount``) but not the per-actor claim; the control debits
    the claim for the caller by the same amount, before the funds leave.
    """
    if "solvency:" not in invariant:
        return None
    rest = invariant.split("solvency:", 1)[1]
    mapping = rest.split("-", 1)[0].strip()
    if not mapping:
        return None
    for step in reversed(steps):
        model = getattr(target, "op_model", lambda _name: None)(step.action)
        if model is None or not getattr(model, "modelled", False):
            continue
        effects = list(model.effects)
        # If the operation already debits the claim for the caller, it is not the
        # offending operation: the missing write is elsewhere.
        if any(e.kind in ("sub", "assign") and e.target == mapping for e in effects):
            continue
        # The amount is the one an existing aggregate debit uses, else the amount
        # of the payout call.
        amount = next((e.value for e in effects
                       if e.kind == "sub" and e.target != mapping and e.value), None)
        if amount is None:
            for call in model.calls:
                if call.op in ("transfer", "send", "call") and len(call.args) >= 2:
                    amount = call.args[-1]
                    break
        if amount is None:
            continue
        statement = f"{mapping}[msg.sender] -= {_expr_text(amount)};"
        return Patch(
            strategy="solvency-debit", invariant=invariant,
            operation=step.action, condition="",
            effect=("sub", mapping, ("sender",), amount), statement=statement,
            detail=(f"{step.action} pays out without debiting the claim "
                    f"{mapping}[msg.sender]; the patch debits it by the same "
                    f"amount before the payout"))
    return None


def _scope_for(target: Any, step: AttackStep) -> tuple[Any, dict]:
    """The state a step actually reads: the sub-target's, for a composition."""
    contract = step.action.rpartition(".")[0]
    sub = getattr(target, "targets", {}).get(contract) if contract else None
    owner = sub if sub is not None else target
    return owner, owner.reset()


def _guard_is_a_caller_condition(target: Any, patch: Patch,
                                 step: AttackStep) -> Optional[str]:
    """Why the guard is not a readable condition on the caller, or ``None``.

    A guard the executor cannot evaluate fails closed: the operation reverts for
    every actor and the witness vanishes. That is indistinguishable from a fix
    in the differential, so the guard must evaluate False for the witness actor
    and True once the slot holds that actor -- both, on the model's own state.
    """
    scope, state = _scope_for(target, step)
    try:
        refused = bool(_eval(patch.guard, dict(state), step.actor, step.params, {}))
        admitted_state = dict(state)
        admitted_state[patch.slot] = step.actor
        admitted = bool(_eval(patch.guard, admitted_state, step.actor,
                              step.params, {}))
    except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
        return f"the guard could not be evaluated ({exc}); an unreadable guard " \
               "reverts the operation for every actor"
    if refused:
        return ("the guard also passes for the witness actor, so it is not the "
                "missing check")
    if not admitted:
        return ("the guard refuses the slot's own holder, so it is not a "
                "caller condition")
    # And the executor must still run the operation for that holder: a guard
    # that reads correctly but leaves the call reverting for another reason
    # would make the differential pass for the wrong cause.
    op = step.action.rpartition(".")[2] or step.action
    try:
        probe = scope.with_guard(op, patch.guard, f"require({patch.condition})")
    except KeyError:
        return f"operation {op!r} is not modelled"
    probe.seed = {**getattr(probe, "seed", {}), patch.slot: step.actor}
    state = probe.reset()
    try:
        completed = probe.step(state, op, step.actor, step.params)
    except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
        return f"the patched operation raised for the slot's holder ({exc})"
    if completed is None:  # a composed target reports its outcome separately
        completed = getattr(probe, "last_outcome", "") == "COMPLETED"
    if not completed:
        return ("the patched operation does not complete for the slot's holder, "
                "so the patch is not the control")
    return None


def prove_patch(
    target: SynthesizedTarget,
    patch: Patch,
    steps: list[AttackStep],
    *,
    compatibility: Optional[CompatibilityRecord],
    repository: str = "",
    commit: str = "",
) -> PatchResult:
    """The same witness against the target and the patched copy.

    ``PROVEN`` needs the target to still violate (else the witness was not real),
    the patched model not to, the guard to be a readable condition that only the
    slot's holder passes, and the patched operation to still complete for that
    holder. A patch that leaves the witness breaking the model is
    ``STILL_VIOLATES``: the derived guard was not the missing control.
    """
    offending = next((s for s in steps if s.action == patch.operation), None)
    if offending is None:
        return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                           reason="the witness does not use the patched operation")
    if patch.strategy == "solvency-debit":
        return _prove_debit(target, patch, steps, offending,
                            compatibility=compatibility,
                            repository=repository, commit=commit)
    complaint = _guard_is_a_caller_condition(target, patch, offending)
    if complaint:
        return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                           reason=complaint)
    try:
        patched = target.with_guard(patch.operation, patch.guard,
                                    f"require({patch.condition})")
    except KeyError:
        return PatchResult("BLOCKED", patch, patch.invariant,
                           reason=f"operation {patch.operation!r} is not modelled")
    try:
        left = run_sequence(target, steps, compatibility,
                            repository=repository, commit=commit)
        right = run_sequence(patched, steps, compatibility,
                             repository=repository, commit=commit)
    except CompatibilityError as exc:
        return PatchResult("BLOCKED", patch, patch.invariant, reason=str(exc))
    if left.violated and not right.violated:
        return PatchResult("PROVEN", patch, patch.invariant,
                           list(left.violated), list(right.violated),
                           "the witness reproduces on the target and the patched "
                           "model rejects it")
    if left.violated and right.violated:
        return PatchResult("STILL_VIOLATES", patch, patch.invariant,
                           list(left.violated), list(right.violated),
                           "the witness still breaks the patched model: the "
                           "derived guard was not the missing control")
    return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                       list(left.violated), list(right.violated),
                       "the witness did not reproduce on the target")


def _claim_value(state: Any, contract: str, mapping: str, actor: str) -> Optional[int]:
    """The claim ``mapping[actor]`` in a run's final state, or ``None``."""
    scope = state
    if contract and isinstance(state, dict) and contract in state:
        scope = state[contract]
    if not isinstance(scope, dict):
        return None
    table = scope.get(mapping)
    if isinstance(table, dict):
        try:
            return int(table.get(actor, 0) or 0)
        except (TypeError, ValueError):
            return None
    return None


def _prove_debit(target: Any, patch: Patch, steps: list[AttackStep],
                 offending: AttackStep, *,
                 compatibility: Optional[CompatibilityRecord],
                 repository: str = "", commit: str = "") -> PatchResult:
    """Prove a derived debit is the missing control.

    ``PROVEN`` needs the target to still violate, the patched model not to, and
    the claim to actually *decrease* for the offending actor. A debit that
    instead makes the operation revert (checked arithmetic) would silence the
    witness without fixing anything, and the state check catches that.
    """
    try:
        effect = _Effect(*patch.effect)
    except TypeError:
        return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                           reason="the derived debit is malformed")
    try:
        patched = target.with_effect(patch.operation, effect, patch.statement)
    except KeyError:
        return PatchResult("BLOCKED", patch, patch.invariant,
                           reason=f"operation {patch.operation!r} is not modelled")
    try:
        left = run_sequence(target, steps, compatibility,
                            repository=repository, commit=commit)
        right = run_sequence(patched, steps, compatibility,
                             repository=repository, commit=commit)
    except CompatibilityError as exc:
        return PatchResult("BLOCKED", patch, patch.invariant, reason=str(exc))
    if not left.violated:
        return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                           [], list(right.violated),
                           "the witness did not reproduce on the target")
    if right.violated:
        return PatchResult("STILL_VIOLATES", patch, patch.invariant,
                           list(left.violated), list(right.violated),
                           "the witness still breaks the patched model: the "
                           "derived debit was not the missing control")
    contract = offending.action.rpartition(".")[0]
    mapping = patch.effect[1]
    before = _claim_value(left.state, contract, mapping, offending.actor)
    after = _claim_value(right.state, contract, mapping, offending.actor)
    if before is None or after is None or not after < before:
        return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                           list(left.violated), list(right.violated),
                           "the patched run did not actually debit the claim (the "
                           "operation reverted), so the debit is not the control")
    return PatchResult("PROVEN", patch, patch.invariant,
                       list(left.violated), list(right.violated),
                       "the witness reproduces on the target and the patched model "
                       "rejects it, with the claim debited for the caller")


def control_for(certificate: Any, target: Any, *,
                compatibility: Optional[CompatibilityRecord] = None,
                repository: str = "", commit: str = "") -> PatchResult:
    """From a certificate to a proven patch, or the honest reason there is none."""
    steps, invariant = witness_from_certificate(certificate)
    if not steps:
        violations = [str(v.get("invariant_id", ""))
                      for v in getattr(certificate, "violations", ())]
        reason = ("the certificate holds no authorization or solvency witness; "
                  "such a violation is a code change, so the control is the "
                  "patched source (`blackheart control`)"
                  if violations else
                  "the certificate holds no witness to control")
        return PatchResult("NOT_APPLICABLE", invariant="",
                           target_violations=violations, reason=reason)
    patch = synthesise_patch(target, steps, invariant)
    if patch is None:
        return PatchResult("NOT_APPLICABLE", invariant=invariant,
                           reason=("the witness's operations do not expose a "
                                   "derivable guard or missing debit, so no model "
                                   "control can be derived"))
    return prove_patch(target, patch, steps, compatibility=compatibility,
                       repository=repository, commit=commit)

