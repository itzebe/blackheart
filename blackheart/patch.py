"""Synthesise the minimal control for a certified witness, and prove it.

``blackheart/control.py`` obtains a control from *outside*: a verified
deployment or a patched commit. This module derives the smallest control the
certificate itself implies. For an ``authorization:<slot>`` violation the
operation that wrote the protected slot is guarded with ``msg.sender == <slot>``
-- the check the code was missing -- and the patch counts only when the same
witness still breaks the target and no longer breaks the patched model.

A ``solvency:<liability>-<asset>`` or ``ether:solvency:<liability>`` violation
is patched the other way round: the claim is **debited before the payout**
(checks-effects-interactions), so a re-entrant call reads the zeroed claim. The
effect is inserted in front of the operation's first external call, not in front
of the operation -- a debit before the read of ``amount`` would leave the payout
with nothing to send, which looks like a fix and is not one. A conservation
violation (an unbacked credit with no payout) is still **not** patchable: there
is no missing write the certificate implies, so it is ``NOT_APPLICABLE`` and the
source-level control is the route that applies.

The patch is a *model* patch. It proves the witness is specific to a missing
authorization check; it is not a source diff, and it is never a finding.
"""

from __future__ import annotations

import copy

import re

from dataclasses import dataclass, field
from pathlib import Path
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
    #: The bound key's identifier, for ``binding-guard`` (``owners[handle]``).
    key: str = ""
    detail: str = ""
    #: The write a ``debit-before-payout`` patch inserts, in the model's own
    #: effect form. ``None`` for a guard patch.
    effect: Optional[Any] = field(repr=False, default=None)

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
    #: The same patch rendered into the target's source, when one was written.
    source: Optional["SourcePatch"] = None

    @property
    def proven(self) -> bool:
        return self.status == "PROVEN"

    def to_dict(self) -> dict:
        payload = {"status": self.status,
                   "patch": self.patch.to_dict() if self.patch else None,
                   "invariant": self.invariant,
                   "target_violations": list(self.target_violations),
                   "patched_violations": list(self.patched_violations),
                   "proven": self.proven, "reason": self.reason}
        if self.source is not None:
            payload["source_patch"] = self.source.to_dict()
        return payload


#: The invariant families a control can be derived from. ``authorization``
#: gets a guard, ``solvency``/``ether:solvency`` get the missing debit.
PATCHABLE = ("authorization:", "solvency:", "unique-binding:",
             "role-authorization:")


def witness_from_certificate(certificate: Any) -> tuple[list[AttackStep], str]:
    """The first patchable witness in a certificate, as steps and invariant.

    A ``conservation`` witness is left for the source-level control: an
    unbacked credit implies no missing write, and patching it with a guard
    would only suppress the witness.
    """
    for entry in getattr(certificate, "violations", ()):
        invariant = str(entry.get("invariant_id", ""))
        if not any(family in invariant for family in PATCHABLE):
            continue
        steps = [AttackStep(**step) for step in entry.get("minimal_sequence", ())]
        if steps:
            return steps, invariant
    return [], ""


def synthesise_role_patch(target: Any, steps: list[AttackStep],
                          invariant: str) -> Optional[Patch]:
    """The guard an unguarded role grant is missing: the caller must hold the role.

    AccessControl's own rule is that the caller holds the role's *admin* role,
    and that mapping is a second table this witness does not show. The narrowest
    check the shape supports is "you may only grant a role you hold": it refuses
    the self-grant the witness performs, and a holder can still grant.
    """
    table = invariant.split("role-authorization:", 1)[1]
    for step in reversed(steps):
        try:
            model = target.op_model(step.action)
        except KeyError:
            continue
        for effect in model.effects:
            if (effect.target != table or effect.kind != "assign"
                    or effect.local or effect.index is None
                    or effect.index2 is None):
                continue
            if effect.index[0] != "id" or effect.index[1] not in model.params:
                # A role computed inside the body cannot be read in a guard at
                # the top of it, the same way a local key cannot.
                continue
            role = effect.index[1]
            guard = ("index", ("index", ("id", table), effect.index), ("sender",))
            return Patch(
                strategy="role-guard", invariant=invariant,
                operation=step.action,
                condition=f"{table}[{role}][msg.sender]",
                guard=guard, slot=table, key=role,
                detail=(f"{step.actor} adds a member to {table} with no role "
                        f"check; the patch requires the caller to hold the role "
                        f"it is granting"))
    return None


def synthesise_patch(target: Any, steps: list[AttackStep],
                     invariant: str) -> Optional[Patch]:
    """The control the witness shows was missing, or ``None`` when none applies."""
    if not steps:
        return None
    if "solvency:" in invariant:
        return synthesise_debit_patch(target, steps, invariant)
    if "role-authorization:" in invariant:
        return synthesise_role_patch(target, steps, invariant)
    if "unique-binding:" in invariant:
        return synthesise_binding_patch(target, steps, invariant)
    if "authorization:" not in invariant:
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


def _binding_holder(node: Any) -> str:
    """The Solidity text of the address a binding is written for."""
    if not isinstance(node, tuple):
        return ""
    if node[0] == "sender":
        return "msg.sender"
    if node[0] == "id":
        return str(node[1])
    return ""


def synthesise_binding_patch(target: Any, steps: list[AttackStep],
                             invariant: str) -> Optional[Patch]:
    """The check a two-way index was missing: refuse a key another address holds.

    ``unique-binding:<forward>-<reverse>`` says every forward binding agrees
    with its reverse. The witness binds a key that already has a holder, so the
    missing control is the one the guarded twin writes: refuse the binding when
    the reverse names a *different* address. The last witness step that writes
    the forward mapping is the one that breaks the index, and the address the
    binding is written *for* is that write's index -- ``identities[to]`` binds
    ``to``, not the caller.
    """
    body = invariant.split("unique-binding:", 1)[1]
    forward, _sep, reverse = body.partition("-")
    if not forward or not reverse:
        return None
    # The *last* step that writes the forward mapping is the one that leaves the
    # index inconsistent. Falling back to an earlier step would derive a guard
    # for an operation the witness's violation does not come from.
    binding = None
    for step in steps:
        model = getattr(target, "op_model", lambda _name: None)(step.action)
        if model is None:
            continue
        if any(effect.target == forward and not effect.local
               and effect.kind in ("assign", "delete") for effect in model.effects):
            binding = (step, model)
    if binding is None:
        return None
    step, model = binding
    for effect in model.effects:
        if (effect.target != forward or effect.kind != "assign"
                or effect.local or not effect.value or not effect.index):
            continue
        key = effect.value
        holder = _binding_holder(effect.index)
        if key[0] != "id" or not holder:
            # A computed key or an address the patch cannot name is a
            # different program, not this witness's binding.
            continue
        if key[1] not in model.params:
            # The guard runs at the top of the body, before the operation's own
            # locals are bound: a key read from ``bytes32 handle =
            # identities[msg.sender]`` would be judged as zero there and the
            # guard would pass vacuously. A local-keyed binding needs the
            # missing *write* (clear the old entry), not a guard.
            continue
        read = ("index", ("id", reverse), key)
        guard = ("bin", "||",
                 ("bin", "==", read, ("num", 0)),
                 ("bin", "==", read, effect.index))
        condition = (f"{reverse}[{key[1]}] == address(0) || "
                     f"{reverse}[{key[1]}] == {holder}")
        return Patch(
            strategy="binding-guard", invariant=invariant,
            operation=step.action, condition=condition, guard=guard,
            slot=reverse, key=key[1],
            detail=(f"{step.actor} binds {key[1]} to {holder} in {forward} "
                    f"while {reverse} names another holder; the patch refuses "
                    f"a key another address holds"))
    return None


def liability_from_invariant(invariant: str) -> str:
    """The per-actor liability a solvency invariant asserts is covered.

    ``solvency:<liability>-<asset>`` (the composed form), ``ether:solvency:<liability>``
    and ``<Contract>:solvency:<liability>-<token>`` all carry it first. A
    Solidity identifier cannot contain a hyphen, so the first one ends it.
    """
    if "solvency:" not in invariant:
        return ""
    name = invariant.split("solvency:", 1)[1].split("-", 1)[0].strip()
    return name if name.isidentifier() else ""


def _writes(model: Any, name: str) -> bool:
    """Whether an operation already writes ``name`` in its own frame."""
    for effect in model.effects:
        if effect.local:
            continue
        if effect.target == name:
            return True
        if effect.path and effect.path[0][0] == "member" and effect.path[0][1] == name:
            return True
    return False


def synthesise_debit_patch(target: Any, steps: list[AttackStep],
                           invariant: str) -> Optional[Patch]:
    """The debit the witness shows was missing, or ``None`` when none applies.

    The defect a solvency witness shows is a payout that never reduces the
    claim it pays. The patch is therefore the missing write, inserted before the
    operation's first external call: ``<liability>[msg.sender] = 0``.
    """
    liability = liability_from_invariant(invariant)
    if not liability or not steps:
        return None
    for step in reversed(steps):
        model = getattr(target, "op_model", lambda _name: None)(step.action)
        if model is None or _writes(model, liability):
            continue
        condition = f"{liability}[msg.sender] = 0"
        return Patch(
            strategy="debit-before-payout", invariant=invariant,
            operation=step.action, condition=condition, slot=liability,
            effect=_Effect(kind="assign", target=liability,
                           index=("sender",), value=("num", 0)),
            detail=(f"{step.actor} calls {step.action}, which pays without "
                    f"reducing {liability}; the patch writes {condition} before "
                    f"the payout"))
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


def _op_name(action: str) -> str:
    """The operation without its contract prefix (``A.register`` -> ``register``)."""
    return action.rpartition(".")[2] or action


def _role_is_the_missing_check(target: Any, patch: Patch,
                                steps: list[AttackStep],
                                offending: AttackStep) -> Optional[str]:
    """The guard must refuse the witness actor and still admit a holder.

    Three facts, read through the executor: the patched operation is refused for
    the actor on the state the witness reached, it still completes once that
    actor *holds* the role (so the guard is a control, not a blanket refusal),
    and the role comes from the witness's own parameter rather than a guess. A
    composed target's guard reads the sub-target's state, so the probe runs
    there rather than on the flat composition.
    """
    contract = patch.operation.rpartition(".")[0]
    sub = getattr(target, "targets", {}).get(contract) if contract else None
    scope = sub if sub is not None else target
    op = _op_name(patch.operation)
    at = scope.reset()
    for step in steps:
        if step is offending:
            break
        scope.step(at, _op_name(step.action), step.actor, dict(step.params))
    try:
        patched = scope.with_guard(op, patch.guard, f"require({patch.condition})")
    except KeyError:
        return f"operation {op!r} is not modelled"
    params = dict(offending.params)
    if patched.step(copy.deepcopy(at), op, offending.actor, params):
        return ("the guard admits the witness actor on the state the witness "
                "reached, so it is not the missing check")
    role = params.get(patch.key)
    if role is None:
        return (f"the witness names no {patch.key} parameter, so the guard "
                "cannot be evaluated for a holder")
    granted = copy.deepcopy(at)
    table = granted.setdefault(patch.slot, {})
    if not isinstance(table, dict):
        return f"{patch.slot} is not a role table on the witness's state"
    holders = table.setdefault(role, {})
    if not isinstance(holders, dict):
        return f"{patch.slot}[{role!r}] is not a role table"
    holders[offending.actor] = 1
    if not patched.step(granted, op, offending.actor, dict(params)):
        return ("the patched operation still refuses the caller once it holds "
                "the role, so the guard is a blanket refusal")
    return ""


def _binding_is_the_missing_check(target: Any, patch: Patch,
                                  steps: list[AttackStep]) -> Optional[str]:
    """Why the binding guard is not the missing check, or ``None``.

    Three facts, each run through the executor (a guard reads locals such as
    ``bytes32 handle = identities[msg.sender]`` that only exist inside the
    operation, so evaluating it outside the frame would judge a program that
    does not run): the witness's own step completes unpatched, the patched step
    is refused on the state the witness reached, and the patched step still
    completes when the key is free. A guard the executor cannot read fails
    closed, so the third fact is what separates a control from a blanket
    refusal.
    """
    op = _op_name(patch.operation)
    targets = getattr(target, "targets", None) or {}
    contract = patch.operation.rpartition(".")[0]
    scope = targets.get(contract) if contract else None
    if scope is None:
        scope = next(iter(targets.values())) if len(targets) == 1 else target
    if scope is target and targets:
        return ("the patched operation does not name a contract in this "
                "composition, so its binding cannot be read")
    state = scope.reset()
    offending: Optional[tuple[AttackStep, dict]] = None
    for step in steps:
        if _op_name(step.action) == op:
            offending = (step, copy.deepcopy(state))
        completed = scope.step(state, _op_name(step.action), step.actor,
                               step.params)
        if completed is None:
            completed = getattr(scope, "last_outcome", "") == "COMPLETED"
        if not completed:
            return (f"the witness's step {step.action} does not complete, so the "
                    "guard has no state to judge")
    if offending is None:
        return "the witness does not use the patched operation"
    step, at = offending
    try:
        probe = scope.with_guard(op, patch.guard, f"require({patch.condition})")
    except KeyError:
        return f"operation {op!r} is not modelled"

    def _completes(model: Any, state: dict) -> bool:
        result = model.step(state, op, step.actor, step.params)
        if result is None:
            return getattr(model, "last_outcome", "") == "COMPLETED"
        return bool(result)

    if not _completes(scope, copy.deepcopy(at)):
        return "the witness's own step does not complete on its own state"
    if _completes(probe, copy.deepcopy(at)):
        return ("the patched operation still completes on the state the witness "
                "reached, so the guard is not the missing check")
    if not _completes(probe, scope.reset()):
        return ("the patched operation does not complete on a free key, so the "
                "patch is a blanket refusal, not a control")
    return None


def _debit_is_the_missing_write(target: Any, patch: Patch,
                                step: AttackStep) -> Optional[str]:
    """Why the debit is not the missing write, or ``None``.

    A debit that leaves the payout unable to complete would look exactly like a
    fix in the differential, so the patched operation must still run for the
    witness actor. The operation must also not already write the liability --
    the defect is the absent write, and a copy that adds a second one is a
    different program.
    """
    scope, state = _scope_for(target, step)
    op = step.action.rpartition(".")[2] or step.action
    model = getattr(scope, "op_model", lambda _name: None)(op)
    if model is None:
        return f"operation {op!r} is not modelled"
    if _writes(model, patch.slot):
        return (f"{op} already writes {patch.slot}, so the missing write is not "
                f"what the witness shows")
    try:
        probe = scope.with_effect(op, patch.effect)
    except KeyError:
        return f"operation {op!r} is not modelled"
    # The pristine state may not be able to run the operation at all (a
    # withdrawal needs a deposit first), so the comparison is patched against
    # unpatched from the *same* state: the debit must not make completion worse.
    # Whether the witness is actually rejected is the differential's job.
    try:
        before = scope.step(dict(state), op, step.actor, step.params)
        after = probe.step(dict(state), op, step.actor, step.params)
    except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
        return f"the patched operation raised for the witness actor ({exc})"
    if after is None:  # a composed target reports its outcome separately
        after = getattr(probe, "last_outcome", "") == "COMPLETED"
    if before is None:
        before = getattr(scope, "last_outcome", "") == "COMPLETED"
    if before and not after:
        return ("the patched operation no longer completes for the witness "
                "actor, so the debit is not the missing control")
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
    if patch.strategy == "role-guard":
        complaint = _role_is_the_missing_check(target, patch, steps, offending)
        if complaint:
            return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                               reason=complaint)
    elif patch.strategy == "binding-guard":
        complaint = _binding_is_the_missing_check(target, patch, steps)
        if complaint:
            return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                               reason=complaint)
    elif patch.strategy == "debit-before-payout":
        complaint = _debit_is_the_missing_write(target, patch, offending)
        if complaint:
            return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                               reason=complaint)
    else:
        complaint = _guard_is_a_caller_condition(target, patch, offending)
        if complaint:
            return PatchResult("NOT_APPLICABLE", patch, patch.invariant,
                               reason=complaint)
    try:
        if patch.strategy == "debit-before-payout":
            patched = target.with_effect(patch.operation, patch.effect)
        else:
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
        reason = ("the certificate holds no authorization or solvency witness; a "
                  "conservation violation implies no missing write, so the "
                  "control is the patched source (`blackheart control`)"
                  if violations else
                  "the certificate holds no witness to control")
        return PatchResult("NOT_APPLICABLE", invariant="",
                           target_violations=violations, reason=reason)
    patch = synthesise_patch(target, steps, invariant)
    if patch is None:
        if "unique-binding:" in invariant:
            reason = ("the step that leaves the index inconsistent binds a key "
                      "the operation only computes (a local or a hash), so no "
                      "guard can be stated at the top of its body; the missing "
                      "control there is the write that clears the old entry")
        else:
            reason = ("no operation the witness used writes the protected slot, "
                      "so no guard can be derived")
        return PatchResult("NOT_APPLICABLE", invariant=invariant, reason=reason)
    return prove_patch(target, patch, steps, compatibility=compatibility,
                       repository=repository, commit=commit)



# --------------------------------------------------------------------------- #
# The patch as source: a control the PoC can run, not only a model it can prove
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class SourcePatch:
    """A derived control rendered into the target's own source.

    The model patch proves *that* a precondition is missing; this is the same
    precondition as a Solidity statement inserted at the top of the operation's
    body, with the file and line it landed on. A PoC can then run the witness
    against the target and against this tree, so the control is derived instead
    of supplied.
    """

    contract: str
    operation: str
    path: str
    line: int
    statement: str
    source: str = field(repr=False, default="")
    #: The contract name the control tree deploys, when one was written.
    control_contract: str = ""

    def to_dict(self) -> dict:
        payload = {"contract": self.contract, "operation": self.operation,
                   "path": self.path, "line": self.line,
                   "statement": self.statement}
        if self.control_contract:
            payload["control_contract"] = self.control_contract
        return payload

    def diff(self, original: str) -> str:
        """A unified diff of the one insertion, for the record."""
        import difflib

        return "".join(difflib.unified_diff(
            original.splitlines(keepends=True), self.source.splitlines(keepends=True),
            fromfile=f"a/{self.path}", tofile=f"b/{self.path}"))


def render_statement(patch: Patch) -> str:
    """The patch in the target's own language, from the model's own condition."""
    if patch.strategy == "debit-before-payout":
        return f"{patch.condition};"
    return f'require({patch.condition}, "blackheart control");'


def _body_open(text: str, start: int) -> int:
    """The offset just past the opening brace of the body starting at ``start``.

    A brace inside a string, a comment or a parameter default is not the body,
    so the scan tracks all three. ``-1`` when the body never opens.
    """
    i, depth_paren = start, 0
    while i < len(text):
        char = text[i]
        if char in "\"'":
            quote = char
            i += 1
            while i < len(text) and text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if text.startswith("//", i):
            newline = text.find("\n", i)
            i = len(text) if newline < 0 else newline + 1
            continue
        if text.startswith("/*", i):
            close = text.find("*/", i + 2)
            i = len(text) if close < 0 else close + 2
            continue
        if char == "(":
            depth_paren += 1
        elif char == ")":
            depth_paren = max(0, depth_paren - 1)
        elif char == "{":
            return i + 1
        elif char == ";":
            return -1
        i += 1
    return -1


def patch_source_text(text: str, operation: str, statement: str,
                      *, line: int = 0) -> tuple[str, int]:
    """Insert ``statement`` at the top of ``operation``'s body.

    ``line`` is the declaration line the surface recorded, which disambiguates an
    overloaded name. Returns the patched text and the 1-based line the statement
    landed on; raises ``ValueError`` when the body cannot be located, because a
    patch that silently lands nowhere would look like a control that changed
    nothing.
    """
    lines = text.splitlines(keepends=True)
    offsets, running = [], 0
    for line_text in lines:
        offsets.append(running)
        running += len(line_text)
    starts = range(max(0, (line or 1) - 1), len(lines)) if line else range(len(lines))
    pattern = re.compile(r"\bfunction\s+" + re.escape(operation) + r"\s*\(")
    for index in starts:
        match = pattern.search(lines[index])
        if match is None:
            continue
        opened = _body_open(text, offsets[index] + match.start())
        if opened < 0:
            continue
        indent_match = re.match(r"[ \t]*", lines[index])
        indent = (indent_match.group(0) if indent_match else "") + "    "
        insertion = f"\n{indent}{statement}"
        patched = text[:opened] + insertion + text[opened:]
        landed = text.count("\n", 0, opened) + 2
        return patched, landed
    raise ValueError(f"no function body for {operation!r} was found in the source")


#: A declaration whose name a control copy must not share with the target.
_DECLARATION = re.compile(r"\b(contract|interface|library)\s+([A-Za-z_]\w*)")
#: A comment or string literal: prose, never a declaration or a reference.
_COMMENT_OR_STRING = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', re.S)


def _rename_identifier(text: str, name: str, new: str) -> str:
    """Whole-word rename of ``name`` outside comments and string literals.

    A comment or string that happens to spell the name is prose, not a
    declaration or a reference: renaming it would corrupt the control (Rubixi's
    ``// update contract balance`` comment and ``within the contract itself``
    string are not names to rename), so the rewrite skips both and touches only
    code.
    """
    pattern = re.compile(r"\b" + re.escape(name) + r"\b")
    out, pos = [], 0
    for match in _COMMENT_OR_STRING.finditer(text):
        out.append(pattern.sub(new, text[pos:match.start()]))
        out.append(match.group(0))
        pos = match.end()
    out.append(pattern.sub(new, text[pos:]))
    return "".join(out)


def rename_declarations(text: str, suffix: str = "Control") -> tuple[str, list[str]]:
    """Suffix every contract/interface/library name in a file, and its uses.

    A derived control is the target contract with one precondition added, so it
    carries the target's name and cannot be deployed beside it. Only the real
    declarations count: a ``contract X`` inside a comment or a string literal is
    prose, not a declaration (Rubixi's ``// update contract balance`` comment and
    ``within the contract itself`` string are not names to rename), so the match
    runs on the source with comments and strings blanked, and the rewrite skips
    them too.
    """
    stripped = _COMMENT_OR_STRING.sub(" ", text)
    names = [name for _kind, name in _DECLARATION.findall(stripped)]
    if not names:
        raise ValueError("the file declares no contract to rename")
    renamed = text
    for name in sorted(set(names), key=len, reverse=True):
        renamed = _rename_identifier(renamed, name, name + suffix)
    return renamed, [name + suffix for name in names]


def write_control_tree(source_root: str | Path, relative_path: str,
                       patched_text: str, out_dir: str | Path,
                       *, suffix: str = "Control") -> Path:
    """A copy of the target's tree with the one patched file replaced.

    The control a PoC runs is the same tree with one statement added, so every
    other file is copied byte-for-byte; only ``relative_path`` differs.
    """
    from .control import load_source_tree

    root = Path(source_root).resolve()
    out = Path(out_dir)
    try:
        # ``relative_path`` is recorded relative to the tree it was read from, so
        # resolve it against the root -- not the process cwd -- before making it
        # relative again. A nested target (Rubixi at
        # ``wrong_constructor_name/Rubixi_source_code/Rubixi.sol``) otherwise fell
        # back to its basename and never matched the tree.
        rel = (root / relative_path).resolve().relative_to(root).as_posix()
    except (OSError, ValueError):
        rel = Path(relative_path).name
    control_text = patched_text
    if suffix:
        control_text, _names = rename_declarations(patched_text, suffix)
    for path, text in load_source_tree(str(root)).items():
        target = out / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(control_text if path == rel else text, encoding="utf-8")
    if not (out / rel).is_file():
        raise ValueError(f"{rel!r} is not part of the tree at {root}")
    return out


def render_control(patch: Patch, contract: Any, *, source_root: str | Path = "",
                   out_dir: str | Path = "", suffix: str = "Control") -> SourcePatch:
    """Render a proven model patch into the target contract's own source."""
    path = str(getattr(contract, "path", "") or "")
    if not path:
        raise ValueError("the contract surface records no source path")
    location = Path(path)
    if not location.is_absolute() and not location.is_file() and source_root:
        # A surface records its path relative to the tree it was read from.
        location = Path(source_root) / location
    text = location.read_text(encoding="utf-8", errors="replace")
    # A composed operation is ``Contract.function``; the body is the function.
    function_name = patch.operation.rpartition(".")[2] or patch.operation
    function = next((f for f in getattr(contract, "functions", ())
                     if f.name == function_name), None)
    line = int(getattr(function, "line", 0) or 0)
    statement = render_statement(patch)
    patched, landed = patch_source_text(text, function_name, statement, line=line)
    name = getattr(contract, "name", "")
    if out_dir:
        write_control_tree(source_root or Path(path).parent, path, patched, out_dir,
                           suffix=suffix)
    return SourcePatch(contract=name, operation=patch.operation, path=path,
                       line=landed, statement=statement, source=patched,
                       control_contract=(name + suffix if out_dir and suffix else ""))
