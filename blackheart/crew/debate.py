"""The challenge unit: one unit attacks another unit's hypothesis.

The crew already had a separate verifier, which is a *re-run under checks*. This
is the other half of an adversarial exchange: a unit whose only job is to
**falsify** a producer's claim, and whose verdicts are deliberately asymmetric.

The asymmetry is the point, and it is what keeps the debate honest:

* a challenger may **REJECT** a hypothesis on its own authority, because
  falsification needs no independence -- one real inconsistency kills a claim;
* a challenger may only **CONFIRM** when it reproduced the claim in a *distinct
  semantics family* (`semantics.distinct_semantics`), never by re-running the same
  model, because a re-run is not corroboration;
* everything else is **UNDECIDED**, which is recorded and carried forward with the
  reason. `UNDECIDED` never blocks a later verifier and never promotes anything.

Three falsification tests, each an evaluation rather than a second search:

``structure``
    does the target carry the invariant the claim names, and every operation the
    witness uses? A claim about code that is not there is not a claim about this
    target.
``privilege``
    is the sequence reachable by the adversary the claim names? A witness whose
    every step belongs to the owner is a privileged action, not an attack.
``reevaluate``
    re-execute the sequence from a fresh instance and ask the *model's own*
    invariant whether the claim still holds. A sequence that raises, or that ends
    in a state where the invariant holds, falsifies the claim. Success is only
    internal consistency -- never a confirmation of its own.

A rejection by any of the three removes the hypothesis before verification, so no
downstream unit spends effort on a claim that has already been falsified, and the
rejection is kept in the record with the step and the reason.
"""

from __future__ import annotations

from typing import Any, Optional

from .model import CrewConfig, Hypothesis, UnitOutcome, UnitRole, UnitSpec
from .units import UnitContext

CONFIRM = "CONFIRM"
REJECT = "REJECT"
UNDECIDED = "UNDECIDED"


def _adjudication(hypothesis: Hypothesis, verdict: str, reason: str, *,
                  tests: dict, evidence: tuple[str, ...] = (),
                  independent: Optional[bool] = None,
                  open_questions: tuple[str, ...] = ()) -> dict:
    return {
        "fingerprint": hypothesis.fingerprint,
        "producer_engine": hypothesis.engine,
        "invariant": hypothesis.invariant,
        "verdict": verdict,
        "reason": reason,
        "tests": tests,
        "independent": independent,
        "evidence": list(evidence),
        "open_questions": list(open_questions),
    }


def _target_for(config: CrewConfig) -> tuple[Any, str]:
    """The single target a registry challenge evaluates."""
    from ..invariants.registry import make_target

    return make_target(config.target), str(config.target)


def _targets_by_fingerprint(ctx: UnitContext,
                            producer_name: str) -> dict[str, tuple[Any, str]]:
    """The target that produced each hypothesis, keyed by its fingerprint.

    A source search certifies *per contract*, and an invariant id is namespaced
    inside the composed target (`Vault:authorization:owner`), so re-deriving one
    tree-wide model here would answer about a different target and reject a true
    claim. The challenge therefore evaluates the exact model the producer used --
    re-reading it is what makes the falsification about *that* claim.
    """
    from .model import UnitRole as _Role

    if ctx.config.kind == "registry":
        target, name = _target_for(ctx.config)
        return {"*": (target, name)}
    mapping: dict[str, tuple[Any, str]] = {}
    producer = ctx.outcomes.get(producer_name)
    model = ctx.outcomes.get("model")
    pairs = model.payload if model and model.ok else []
    targets = dict(pairs) if isinstance(pairs, list) else {}
    for item in (producer.payload if producer and isinstance(producer.payload, list) else []):
        if not isinstance(item, dict) or "certificate" not in item:
            continue
        name = str(item.get("contract", ""))
        target = item.get("target") or targets.get(name)
        if target is None:
            continue
        for violation in item["certificate"].violations:
            from .units import _hypothesis_fingerprint

            fingerprint = _hypothesis_fingerprint(str(violation["invariant_id"]),
                                                  violation["minimal_sequence"])
            mapping[fingerprint] = (target, name)
    return mapping


def _operations(target: Any) -> dict[str, Any]:
    return {op.name: op for op in target.ops()}


def _invariants(target: Any) -> dict[str, Any]:
    return {inv.inv_id: inv for inv in target.invariants()}


def challenge_hypothesis(hypothesis: Hypothesis, target: Any, *,
                         actor: str = "",
                         reproduction: Optional[dict] = None) -> dict:
    """Adjudicate one hypothesis: REJECT, CONFIRM or UNDECIDED, with the reason."""
    from ..invariants.engine import attacker_reachable
    from ..models import AttackStep

    tests: dict[str, Any] = {}
    invariants = _invariants(target)
    ops = _operations(target)

    # -- 1. structure: is the claim about code this target has? -------------- #
    missing_invariant = hypothesis.invariant not in invariants
    missing_ops = sorted({str(step.get("action", "")) for step in hypothesis.witness}
                         - set(ops))
    tests["structure"] = {"invariant_present": not missing_invariant,
                          "operations_present": not missing_ops,
                          "missing_operations": missing_ops}
    if missing_invariant:
        return _adjudication(
            hypothesis, REJECT,
            f"the target has no invariant {hypothesis.invariant!r}: the claim "
            f"names something that is not here (it has "
            f"{', '.join(sorted(invariants)) or 'none'})", tests=tests)
    if missing_ops:
        return _adjudication(
            hypothesis, REJECT,
            f"the witness uses operation(s) the target does not expose: "
            f"{', '.join(missing_ops)}", tests=tests)

    # -- 2. privilege: could this adversary have done it? ------------------- #
    try:
        steps = [AttackStep(**step) for step in hypothesis.witness]
    except (TypeError, ValueError) as exc:
        tests["privilege"] = {"evaluated": False}
        return _adjudication(
            hypothesis, REJECT,
            f"the witness is not a sequence of attack steps ({exc})", tests=tests)
    reachable = attacker_reachable(target, steps, actor or hypothesis.actor)
    tests["privilege"] = {"reachable_by_attacker": reachable,
                          "actor": actor or hypothesis.actor}
    if not reachable:
        return _adjudication(
            hypothesis, REJECT,
            "no step of the sequence is open to the adversary the claim names: "
            "this is a privileged action, not an unprivileged attack", tests=tests)

    # -- 3. reevaluate: re-execute and ask the model's own invariant -------- #
    holds, executed, failure = _reevaluate(target, steps, invariants[hypothesis.invariant])
    tests["reevaluate"] = {"steps": executed, "failure": failure,
                           "invariant_holds_afterwards": holds}
    if failure:
        return _adjudication(
            hypothesis, REJECT,
            f"the sequence does not execute: {failure}", tests=tests)
    if holds is None:
        return _adjudication(
            hypothesis, UNDECIDED,
            "the invariant could not be evaluated on the replayed state, so the "
            "claim can be neither reproduced nor refuted here", tests=tests)
    if holds:
        return _adjudication(
            hypothesis, REJECT,
            f"re-executing the sequence leaves {hypothesis.invariant!r} holding: "
            f"the claim does not reproduce on a fresh instance", tests=tests)

    # -- 4. corroboration needs a *recorded* run by a distinct semantics ----- #
    # This unit never claims a reproduction it did not see: `reproduction` is the
    # record of an actual run, produced elsewhere, and without one the honest
    # verdict is UNDECIDED. A challenge that "confirms" by re-running the same
    # model would be laundering a re-run into corroboration.
    if not reproduction:
        return _adjudication(
            hypothesis, UNDECIDED,
            "the sequence re-executes and is unprivileged, but no distinct-semantics "
            "reproduction was recorded: a re-run of the same model is not "
            "corroboration", tests=tests, independent=None,
            open_questions=(f"reproduce {hypothesis.invariant!r} with an engine "
                            f"whose semantics differ from "
                            f"{hypothesis.engine or 'the producer'}",))
    from ..semantics import distinct_semantics

    engine = str(reproduction.get("engine", ""))
    reproduced = bool(reproduction.get("reproduced", False))
    distinct = distinct_semantics(hypothesis.engine, engine) if engine else None
    tests["semantics"] = {"producer": hypothesis.engine, "challenger": engine,
                          "distinct": distinct, "reproduced": reproduced}
    if not engine or not reproduced:
        return _adjudication(
            hypothesis, REJECT,
            f"the recorded reproduction ({engine or 'no engine'}) did not reproduce "
            f"the claim", tests=tests, independent=False)
    if distinct is not True:
        return _adjudication(
            hypothesis, UNDECIDED,
            f"{engine} is not a distinct semantics from "
            f"{hypothesis.engine or 'the producer'}: calling that corroboration "
            f"would launder a re-run into independence", tests=tests, independent=False)
    return _adjudication(
        hypothesis, CONFIRM,
        f"{engine} reproduced the claim in a distinct semantics",
        tests=tests, independent=True,
        evidence=(f"engine:{engine}", *reproduction.get("evidence", ()),
                  *hypothesis.evidence))


def _reevaluate(target: Any, steps: list,
                invariant: Any) -> tuple[Optional[bool], int, str]:
    """Re-execute on a fresh instance; return (invariant holds, steps, failure).

    A step's return value is deliberately ignored: the `Target` protocol's
    ``step`` may return ``None`` (a mutating target) or a bool (a guarded one), so
    reading it as "did not apply" would reject every true witness on half the
    registry. The falsification is the *state*, not the return value.
    """
    executor = getattr(target, "step", None)
    if executor is None:
        return None, 0, ("the target cannot execute a sequence (no step executor), "
                         "so the claim is unproven here")
    try:
        state = target.reset() if hasattr(target, "reset") else {}
    except Exception as exc:  # noqa: BLE001 -- an unbuildable state is a reason
        return None, 0, f"the target's initial state could not be built: {exc}"
    executed = 0
    for index, step in enumerate(steps):
        try:
            executor(state, step.action, step.actor, dict(step.params or {}))
        except Exception as exc:  # noqa: BLE001 -- a raise is a failed step, not a pass
            return None, executed, (f"step {index + 1} ({step.action}) raised "
                                    f"{type(exc).__name__}: {exc}")
        executed += 1
    return invariant.evaluate(state), executed, ""


def run_challenge(spec: UnitSpec, ctx: UnitContext) -> UnitOutcome:
    """Adjudicate every hypothesis the named producer units raised."""
    config = ctx.config
    adjudications: list[dict] = []
    survivors: list[Hypothesis] = []
    names: set[str] = set()

    for producer_name in spec.challenged or spec.depends_on:
        producer = ctx.outcomes.get(producer_name)
        if producer is None:
            continue
        try:
            targets = _targets_by_fingerprint(ctx, producer_name)
        except Exception as exc:  # noqa: BLE001 -- an unbuildable target is the reason
            return UnitOutcome(
                unit=spec.name, role=spec.role.value, engine=spec.engine,
                status="BLOCKED", verdict="BLOCKED",
                summary=f"the challenge could not build its target: {exc}",
                depends_on=spec.depends_on)
        for hypothesis in (producer.hypotheses
                           or ((producer.hypothesis,) if producer.hypothesis else ())):
            pair = targets.get(hypothesis.fingerprint) or targets.get("*")
            if pair is None:
                verdict = _adjudication(
                    hypothesis, UNDECIDED,
                    "no target could be identified for this hypothesis, so it "
                    "cannot be falsified here (not a confirmation)",
                    tests={"located": False})
                verdict["producer"] = producer_name
                adjudications.append(verdict)
                survivors.append(hypothesis)
                continue
            target, name = pair
            names.add(name)
            verdict = challenge_hypothesis(hypothesis, target, actor=config.actor,
                                           reproduction=None)
            verdict["producer"] = producer_name
            adjudications.append(verdict)
            if verdict["verdict"] != REJECT:
                survivors.append(hypothesis)

    rejected = [a for a in adjudications if a["verdict"] == REJECT]
    confirmed = [a for a in adjudications if a["verdict"] == CONFIRM]
    undecided = [a for a in adjudications if a["verdict"] == UNDECIDED]
    if not adjudications:
        summary = "no hypothesis to challenge"
        verdict = "NOTHING_TO_CHALLENGE"
    else:
        summary = (f"{len(adjudications)} hypothesis(es): {len(rejected)} rejected, "
                   f"{len(confirmed)} confirmed by a distinct semantics, "
                   f"{len(undecided)} undecided")
        verdict = CONFIRM if confirmed else REJECT if rejected and not survivors \
            else UNDECIDED
    return UnitOutcome(
        unit=spec.name, role=spec.role.value, engine=spec.engine,
        summary=summary,
        detail={"targets": sorted(names), "adjudications": adjudications,
                "rejected": len(rejected), "confirmed": len(confirmed),
                "undecided": len(undecided)},
        verdict=verdict,
        evidence=tuple(e for a in adjudications for e in a["evidence"]),
        hypotheses=tuple(survivors),
        payload=survivors,
        depends_on=spec.depends_on)


__all__ = ["CONFIRM", "REJECT", "UNDECIDED", "challenge_hypothesis", "run_challenge"]
