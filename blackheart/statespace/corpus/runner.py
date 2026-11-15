"""Run the engine against a real corpus application and score it.

The runner wires a :class:`CorpusHttpAdapter` to the *unchanged* runtime engine
(:class:`~blackheart.statespace.runtime.base.RuntimeTarget`, ``StateSpaceExplorer``,
``IndependentSequenceVerifier``) and returns both the raw discovery result and the
scoring against the hidden ground truth.

Blind discipline: :func:`run_case` receives a :class:`CorpusAppSpec` but reads only
its *model* surface (ops, roles, invariants) for discovery. The ground truth is
consulted only afterwards, in :func:`score`, by the evaluation controller. The
discovery call itself never touches ``spec.ground_truth``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from ...invariants.engine import OpSpec
from ..explore import ExploreConfig, ExploreReport, StateSpaceExplorer
from ..hypotheses import HypothesisGenerator
from ..runtime.authz import LocalScope
from ..runtime.base import ExecutionBudget, RuntimeTarget
from .adapter import CorpusHttpAdapter
from .spec import CorpusAppSpec


class CorpusTarget(RuntimeTarget):
    """A :class:`RuntimeTarget` that exposes the corpus app's real op/param domains."""

    def __init__(self, adapter: CorpusHttpAdapter) -> None:
        super().__init__(adapter)
        self._adapter: CorpusHttpAdapter = adapter

    def ops(self) -> list[OpSpec]:
        return self._adapter.op_specs()


def corpus_scope(spec: CorpusAppSpec) -> LocalScope:
    return LocalScope(
        asset=spec.name,
        authorized=True,
        reference=f"BLACKHEART Mission 03 corpus: {spec.upstream}@{spec.pinned} "
                  f"({spec.variant}) run locally, isolated, under the operator's control",
    )


@dataclass
class CaseResult:
    app: str
    group: str
    variant: str
    executed: bool = False
    sequences_executed: int = 0
    steps_executed: int = 0
    elapsed_seconds: float = 0.0
    violations: list[dict] = field(default_factory=list)
    minimal_sequences: list[list[list[str]]] = field(default_factory=list)
    trace: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # independent verification (filled by _verify, using the unchanged verifier)
    verdicts: list[dict] = field(default_factory=list)
    verified_invariants: list[str] = field(default_factory=list)
    # scoring (filled by score(), never used by discovery)
    detected_invariants: list[str] = field(default_factory=list)
    ground_truth_invariants: list[str] = field(default_factory=list)
    true_positives: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)
    false_negatives: list[str] = field(default_factory=list)
    reproduced: bool = False
    independent_reproduction: bool = False

    def to_dict(self) -> dict:
        return {
            "app": self.app, "group": self.group, "variant": self.variant,
            "executed": self.executed,
            "sequences_executed": self.sequences_executed,
            "steps_executed": self.steps_executed,
            "elapsed_seconds": self.elapsed_seconds,
            "detected_invariants": self.detected_invariants,
            "verified_invariants": self.verified_invariants,
            "verdicts": self.verdicts,
            "ground_truth_invariants": self.ground_truth_invariants,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "reproduced": self.reproduced,
            "independent_reproduction": self.independent_reproduction,
            "minimal_sequences": self.minimal_sequences,
            "errors": self.errors,
        }


def _make_target(spec: CorpusAppSpec, *, timeout: float) -> CorpusTarget:
    """Build a loaded, freshly-reset target (one per call).

    A verifier re-run must start from the app's known initial state -- Mission 02's
    control factory got that implicitly by starting a new harness server. A corpus
    app is a long-lived process, so the equivalent is an explicit ``reset()`` after
    ``load()``; without it the re-run begins from whatever state the previous
    sequence left behind and spuriously fails to reproduce.
    """
    ad = CorpusHttpAdapter(spec, corpus_scope(spec), timeout=timeout)
    ad.load()
    ad.reset()
    return CorpusTarget(ad)


def _control_factory(control: CorpusAppSpec, *, timeout: float):
    """Build fresh corpus targets for the secure control (one per call)."""
    def factory() -> CorpusTarget:
        return _make_target(control, timeout=timeout)
    return factory


def run_case(spec: CorpusAppSpec, *, cfg: Optional[ExploreConfig] = None,
             control: Optional[CorpusAppSpec] = None,
             max_operations: int = 20_000, timeout: float = 10.0,
             verify: bool = True) -> tuple[CaseResult, list[dict]]:
    """Discover against a real corpus app, then independently verify.

    Returns (result, raw_violations). The raw violations are returned so the
    controller can independently re-execute and score them; discovery itself never
    sees the ground truth.

    When a ``control`` spec (the secure build of the same app) is supplied, each
    surviving violation is run through the *unchanged*
    :class:`~blackheart.statespace.verify.IndependentSequenceVerifier`, which
    re-executes it in a fresh instance and against the control. A sequence the
    control also "violates" (e.g. an administrator legitimately deleting an
    account) is not discriminating and is rejected -- the architectural answer to
    a coarse invariant. ``result.verdicts`` records the disposition per invariant.
    """
    cfg = cfg or ExploreConfig()
    result = CaseResult(app=spec.name, group=spec.group, variant=spec.variant)
    scope = corpus_scope(spec)
    adapter = CorpusHttpAdapter(spec, scope, timeout=timeout,
                                budget=ExecutionBudget(max_operations=max_operations))
    target = CorpusTarget(adapter)
    try:
        adapter.load()
        model = target.model()
        gen = HypothesisGenerator(model).generate()
        t0 = time.monotonic()
        explore: ExploreReport = StateSpaceExplorer(target, cfg).explore(gen.hypotheses)
        result.elapsed_seconds = round(time.monotonic() - t0, 4)
        result.executed = True
        result.sequences_executed = explore.sequences_tried
        result.steps_executed = explore.steps_evaluated
        result.violations = [v.to_dict() for v in explore.violations]
        for v in explore.violations:
            result.minimal_sequences.append([[s.actor, s.action] for s in v.minimal_sequence])
        # capture the trace of the smallest violation (re-executed from clean state)
        if explore.violations:
            from ..explore import run_sequence

            smallest = min(explore.violations, key=lambda v: len(v.minimal_sequence))
            target.reset()
            run_sequence(target, smallest.minimal_sequence)
            result.trace = target.execution_trace()
        if verify and explore.violations:
            result.verdicts, result.verified_invariants = _verify(
                spec, explore.violations, control, scope, timeout)
        else:
            result.verified_invariants = sorted({v.invariant_id for v in explore.violations})
        result.detected_invariants = result.verified_invariants
    except Exception as exc:  # noqa: BLE001 -- a failed run is data
        result.errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        adapter.close()
    return result, result.violations


def _verify(spec: CorpusAppSpec, violations: list, control: Optional[CorpusAppSpec],
            scope, timeout: float) -> tuple[list[dict], list[str]]:
    """Run the independent verifier over the discovered violations."""
    from ..verify import IndependentSequenceVerifier, VerifyConfig

    cfg = VerifyConfig(
        control_factory=_control_factory(control, timeout=timeout) if control else None,
        in_scope=scope.authorized,
        scope_reference=scope.reference,
        authorization_gate_passed=scope.authorized,
    )

    def factory() -> CorpusTarget:
        return _make_target(spec, timeout=timeout)

    verifier = IndependentSequenceVerifier(factory, cfg)
    model = factory().model()
    verdicts: list[dict] = []
    verified: set[str] = set()
    for v in violations:
        res = verifier.verify(v, model=model, preconditions_satisfiable=True)
        verdicts.append(res.to_dict())
        if res.disposition in ("INDEPENDENTLY_VERIFIED", "REPRODUCED"):
            verified.add(v.invariant_id)
    return verdicts, sorted(verified)


def score(result: CaseResult, spec: CorpusAppSpec) -> CaseResult:
    """Score a case against the hidden ground truth (controller-side only).

    A **secure** variant's ground truth is the empty set: the correct answer is to
    report nothing, so any reported invariant is a false positive and there is no
    possible false negative. A **vulnerable** variant is scored against its declared
    flaws.
    """
    if spec.variant == "secure":
        detected = set(result.detected_invariants)
        result.ground_truth_invariants = []
        result.true_positives = []
        result.false_positives = sorted(detected)
        result.false_negatives = []
        return result
    gt = {g.inv_id for g in spec.ground_truth}
    detected = set(result.detected_invariants)
    result.ground_truth_invariants = sorted(gt)
    result.true_positives = sorted(detected & gt)
    result.false_positives = sorted(detected - gt)
    result.false_negatives = sorted(gt - detected)
    return result


def reexecute_minimal(spec: CorpusAppSpec, sequence: list[list[str]], *,
                      timeout: float = 10.0) -> tuple[bool, list[dict]]:
    """Independently re-run a claimed minimal sequence from a clean state.

    Returns (still_violates_any_ground_truth, trace). This is the reproduction check
    the mission requires; it uses a fresh adapter/process/state.
    """
    from ..explore import SequenceStep, _to_attack_steps, run_sequence

    scope = corpus_scope(spec)
    adapter = CorpusHttpAdapter(spec, scope, timeout=timeout)
    target = CorpusTarget(adapter)
    try:
        adapter.load()
        op_params = {o.name: o.param_domain for o in target.ops()}
        seq_steps = [SequenceStep(a, o) for a, o in sequence]
        attack = _to_attack_steps(seq_steps, spec.name, op_params)
        _, bad = run_sequence(target, attack)
        gt = {g.inv_id for g in spec.ground_truth}
        return bool(set(bad) & gt), target.execution_trace()
    except Exception:  # noqa: BLE001
        return False, []
    finally:
        adapter.close()
