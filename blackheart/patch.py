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

from .ingest.synthesize import SynthesizedTarget, _eval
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

    def to_dict(self) -> dict:
        return {"strategy": self.strategy, "invariant": self.invariant,
                "operation": self.operation, "condition": self.condition,
                "detail": self.detail}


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
    """The first authorization witness in a certificate, as steps and invariant.

    Only an authorization violation has a mechanically derivable precondition;
    a conservation witness is left for the source-level control rather than
    patched with a guard that would only suppress it.
    """
    for entry in getattr(certificate, "violations", ()):
        invariant = str(entry.get("invariant_id", ""))
        if "authorization:" not in invariant:
            continue
        steps = [AttackStep(**step) for step in entry.get("minimal_sequence", ())]
        if steps:
            return steps, invariant
    return [], ""


def synthesise_patch(target: Any, steps: list[AttackStep],
                     invariant: str) -> Optional[Patch]:
    """The guard the witness shows was missing, or ``None`` when none applies."""
    if "authorization:" not in invariant or not steps:
        return None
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


def control_for(certificate: Any, target: Any, *,
                compatibility: Optional[CompatibilityRecord] = None,
                repository: str = "", commit: str = "") -> PatchResult:
    """From a certificate to a proven patch, or the honest reason there is none."""
    steps, invariant = witness_from_certificate(certificate)
    if not steps:
        violations = [str(v.get("invariant_id", ""))
                      for v in getattr(certificate, "violations", ())]
        reason = ("the certificate holds no authorization witness; a missing debit "
                  "is a code change, so the control is the patched source "
                  "(`blackheart control`)"
                  if violations else
                  "the certificate holds no witness to control")
        return PatchResult("NOT_APPLICABLE", invariant="",
                           target_violations=violations, reason=reason)
    patch = synthesise_patch(target, steps, invariant)
    if patch is None:
        return PatchResult("NOT_APPLICABLE", invariant=invariant,
                           reason=("no operation the witness used writes the "
                                   "protected slot, so no guard can be derived"))
    return prove_patch(target, patch, steps, compatibility=compatibility,
                       repository=repository, commit=commit)

