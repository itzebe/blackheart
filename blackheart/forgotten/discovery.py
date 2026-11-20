"""Forgotten-path & assumption-breaking discovery -- the composition.

This is the module that turns the four ingredients into a research operation:

    TargetSurface  --(assumptions.derive)-->  AssumptionRegistry
                   --(paths.discover)----->  ForgottenPathReport
                   --(mutations.plan)------>  MutationPlan
                   --(this module)--------->  executed, differentially analysed,
                                              certified and independently verified
                                              candidates

It introduces **no new search and no new verifier**. Every executed experiment is
driven by the existing engines -- the model-guided
:class:`~blackheart.statespace.explore.StateSpaceExplorer`, the
:class:`~blackheart.assurance.portfolio.run_portfolio` union, the
:class:`~blackheart.discovery.certify.certify_path` certifier, the
:class:`~blackheart.statespace.verify.IndependentSequenceVerifier`, and the
universal :func:`blackheart.value.analyse` accounting. The layer's contribution is
*which environment to run them in* and *whether a difference is a violation*.

The honesty rules, enforced here rather than promised:

  * A difference is never a finding. A candidate must (a) break a declared
    invariant under the mutation, (b) hold it clean, (c) be held under the same
    mutation by the guarded control, and (d) survive the independent verifier. Any
    of those failing downgrades it, and the downgrade is recorded.
  * A mutation the target cannot honour is reported NOT_APPLICABLE. It is never
    counted as "tested, no difference".
  * A clean result is "not found under the conditions we could apply", with the
    conditions listed. It is never "secure".
  * Nothing here executes against a live system: every target is a local
    ``SequenceTarget`` the caller supplied.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

from ..models import AttackStep
from .assumptions import AssumptionRegistry, derive
from .differential import Analysis, Verdict, observe, analyse_pair
from .history import DeploymentHistory
from .mutations import (
    Applicability,
    MutationPlan,
    MutatedTarget,
    PlannedExperiment,
    env_for,
    mutation,
    plan,
)
from .paths import ForgottenPathReport, discover as discover_paths
from .surface import TargetSurface, from_model

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

@dataclass
class ForgottenConfig:
    """Every budget and switch. Deterministic; no wall-clock dependence."""

    seed: int = 0
    max_steps: int = 4
    #: Search budget per experiment (kept small: the value is the *condition*, not
    #: brute force).
    sequences: int = 400
    random_runs: int = 120
    #: Combine applicable environment mutations pairwise (combination discovery).
    combine: bool = True
    #: At most this many mutations in one combination.
    max_combination: int = 2
    #: Search the full alphabet in the clean environment (the forgotten-path axis).
    forgotten_paths: bool = True
    #: Verify each candidate with the independent verifier.
    verify: bool = True
    #: Price each verified candidate with the universal value engine.
    price: bool = True
    #: Scope / authorization facts passed straight to the verifier. ``None`` means
    #: not established (the verifier records UNKNOWN, it does not assume pass).
    in_scope: Optional[bool] = None
    scope_reference: str = ""
    authorization_gate_passed: Optional[bool] = None
    #: A factory returning a *guarded* control instance for the same invariant.
    control_factory: Optional[Callable[[], Any]] = None

    def to_dict(self) -> dict:
        return {
            "seed": self.seed,
            "max_steps": self.max_steps,
            "sequences": self.sequences,
            "random_runs": self.random_runs,
            "combine": self.combine,
            "forgotten_paths": self.forgotten_paths,
            "max_combination": self.max_combination,
            "verify": self.verify,
            "price": self.price,
            "in_scope": self.in_scope,
            "scope_reference": self.scope_reference,
            "authorization_gate_passed": self.authorization_gate_passed,
            "has_control": self.control_factory is not None,
        }


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #

@dataclass
class ExperimentOutcome:
    """What one planned experiment actually did, in full."""

    experiment_id: str
    assumption_id: str
    category: str
    mutations: list[str]
    applied_env: dict = field(default_factory=dict)
    runnable: bool = False
    not_applicable: list[str] = field(default_factory=list)
    #: Every invariant the mutated run broke that the clean run did not.
    new_violations: list[str] = field(default_factory=list)
    #: Invariants that broke under the mutation but ALSO break clean -- so the
    #: mutation did not cause them (a forgotten path did). Never credited here.
    unattributed: list[str] = field(default_factory=list)
    sequences_tried: int = 0
    #: Per-invariant differential analysis (a difference is not a vulnerability).
    analyses: list[dict] = field(default_factory=list)
    #: Verified candidates (independent verifier returned INDEPENDENTLY_VERIFIED).
    verified: list[dict] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "experiment_id": self.experiment_id,
            "assumption_id": self.assumption_id,
            "category": self.category,
            "mutations": list(self.mutations),
            "applied_env": dict(self.applied_env),
            "runnable": self.runnable,
            "not_applicable": list(self.not_applicable),
            "new_violations": list(self.new_violations),
            "unattributed": list(self.unattributed),
            "sequences_tried": self.sequences_tried,
            "analyses": list(self.analyses),
            "verified": list(self.verified),
            "rejected": list(self.rejected),
            "error": self.error,
        }


@dataclass
class ForgottenReport:
    """The whole operation: the derivation, the experiments, and one honest verdict."""

    target: str
    surface: Optional[TargetSurface] = None
    registry: Optional[AssumptionRegistry] = None
    paths: Optional[ForgottenPathReport] = None
    plan: Optional[MutationPlan] = None
    history: Optional[DeploymentHistory] = None
    experiments: list[ExperimentOutcome] = field(default_factory=list)
    config: Optional[ForgottenConfig] = None

    # -- aggregates ------------------------------------------------------ #

    def verified(self) -> list[dict]:
        """Verified assumption-breaks, one entry per (invariant, path taken).

        The same invariant can be reached through a forgotten path and through an
        environment mutation; both are reported, because they are different
        discoveries, but a duplicate within one axis is collapsed.
        """
        out: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for e in self.experiments:
            for v in e.verified:
                key = (v.get("invariant_id", ""), v.get("via", e.category))
                if key in seen:
                    continue
                seen.add(key)
                out.append({**v, "via": v.get("via", e.category),
                            "mutations": list(e.mutations)})
        return out

    def candidates(self) -> list[dict]:
        """Broke a property under a mutation but not yet independently verified."""
        verified_keys = {(v.get("invariant_id", ""), v.get("via", ""))
                         for v in self.verified()}
        out: list[dict] = []
        for e in self.experiments:
            for a in e.analyses:
                if a.get("verdict") != Verdict.VIOLATES_PROPERTY.value:
                    continue
                if a.get("invariant_id") not in e.new_violations:
                    continue
                # Already promoted to VERIFIED through this same path: not a lead.
                if (a.get("invariant_id", ""), e.category) in verified_keys:
                    continue
                out.append({"experiment_id": e.experiment_id,
                            "mutations": list(e.mutations), **a})
        return out

    def benign(self) -> list[dict]:
        out: list[dict] = []
        for e in self.experiments:
            for a in e.analyses:
                if a.get("verdict") == Verdict.BENIGN.value:
                    out.append({"experiment_id": e.experiment_id, **a})
        return out

    def verdict_line(self) -> str:
        v = self.verified()
        if v:
            invs = sorted({x.get("invariant_id", "") for x in v})
            return (f"VERIFIED: {len(v)} assumption-break(s) independently reproduced, "
                    f"attacker-reachable, and held by the guarded control "
                    f"({', '.join(invs)}). Controlled local fixtures only -- a "
                    f"capability result, not a production finding.")
        c = self.candidates()
        if c:
            invs = sorted({x.get("invariant_id", "") for x in c})
            return (f"CANDIDATE ASSUMPTION-BREAKS: {len(c)} property break(s) under a "
                    f"mutation ({', '.join(invs)}), not yet independently verified "
                    f"with a discriminating control. Leads, not findings.")
        runnable = [e for e in self.experiments if e.runnable]
        if not runnable:
            return ("NOT APPLICABLE: no environment condition could be applied to this "
                    "target. This is NOT 'secure' -- it is 'the assumptions could not "
                    "be falsified with the conditions available'.")
        return (f"NOT FOUND under {len(runnable)} applicable condition(s). Bounded: does "
                f"NOT cover conditions the target cannot honour, sequences longer than "
                f"{self.config.max_steps if self.config else '?'}, or properties not "
                f"declared. Not a proof of absence.")

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "config": self.config.to_dict() if self.config else None,
            "verdict": self.verdict_line(),
            "surface": self.surface.to_dict() if self.surface else None,
            "assumptions": self.registry.to_dict() if self.registry else None,
            "paths": self.paths.to_dict() if self.paths else None,
            "plan": self.plan.to_dict() if self.plan else None,
            "history": self.history.to_dict() if self.history else None,
            "experiments": [e.to_dict() for e in self.experiments],
            "verified": self.verified(),
            "candidates": self.candidates(),
            "benign": self.benign(),
        }


# --------------------------------------------------------------------------- #
# Search under a condition
# --------------------------------------------------------------------------- #

def target_model(target: Any) -> Any:
    """The target's :class:`SystemModel`, derived when it does not carry one.

    Only the forgotten fixtures declare a model; the invariant-engine targets expose
    an executable surface (``ops()`` / ``invariants()``) and nothing else. Deriving
    from that surface is what the discovery harness already does, so this layer
    reuses it rather than requiring every target to grow a model.
    """
    fn = getattr(target, "model", None)
    if callable(fn):
        return fn()
    from ..discovery.harness import model_from_target

    return model_from_target(target)


def _search_under(target: Any, cfg: ForgottenConfig) -> tuple[list[dict], int]:
    """Run the existing model-guided explorer on ``target``; return violations + cost.

    The explorer is the existing engine, driven by hypotheses the existing
    generator derives from the target's own model. Nothing new is searched.
    """
    from ..statespace.explore import ExploreConfig, StateSpaceExplorer
    from ..statespace.hypotheses import HypothesisGenerator

    model = target_model(target)
    hyps = HypothesisGenerator(model).generate().hypotheses
    report = StateSpaceExplorer(target, ExploreConfig(
        seed=cfg.seed, max_steps=cfg.max_steps,
        variants_per_hypothesis=max(8, cfg.sequences // max(1, len(hyps) or 1)),
    )).explore(hyps)
    return [v.to_dict() for v in report.violations], report.sequences_tried


def _random_baseline(target: Any, cfg: ForgottenConfig) -> tuple[list[dict], int]:
    """The existing random fuzzer as the baseline search (fair ablation)."""
    from ..invariants.engine import FuzzConfig, StatefulFuzzer

    rep = StatefulFuzzer(target, FuzzConfig(
        runs=cfg.random_runs, steps_per_run=cfg.max_steps, seed=cfg.seed,
    )).run()
    return [f.to_dict() for f in rep.failures], rep.seeds_tried


def _invariant_statements(target: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for inv in target.invariants():
            out[inv.inv_id] = getattr(inv, "title", inv.inv_id)
    except Exception:  # noqa: BLE001
        pass
    return out


def _steps(violation: dict) -> list[AttackStep]:
    seq = violation.get("minimal_sequence") or violation.get("sequence") or []
    return [AttackStep(index=i, actor=s.get("actor", "attacker"),
                       action=s.get("action", ""), params=dict(s.get("params", {})),
                       target_contract=s.get("target_contract", ""))
            for i, s in enumerate(seq)]


# --------------------------------------------------------------------------- #
# One experiment, end to end
# --------------------------------------------------------------------------- #

def _run_experiment(
    target: Any,
    exp: PlannedExperiment,
    cfg: ForgottenConfig,
    *,
    target_factory: Callable[[], Any],
    control_factory: Optional[Callable[[], Any]],
) -> ExperimentOutcome:
    out = ExperimentOutcome(
        experiment_id=exp.experiment_id, assumption_id=exp.assumption_id,
        category=exp.category, mutations=list(exp.mutations),
    )
    env_muts = exp.applicable_env_mutations()
    out.not_applicable = [a.mutation_id for a in exp.appraisals
                          if a.applicability is Applicability.NOT_APPLICABLE]
    if not env_muts:
        out.runnable = False
        return out
    try:
        env = env_for(env_muts, target)
    except ValueError as exc:
        out.error = str(exc)
        return out
    out.applied_env = env
    out.runnable = True

    clean_obs_inv = _invariant_statements(target)

    # Search the mutated environment with the existing engine. Every run gets a
    # fresh instance: the mutation installs state on the target, so reusing one
    # instance would leak the mutated environment into the "clean" comparison.
    mutated = MutatedTarget(target_factory(), env, mutations=env_muts,
                            label="+".join(env_muts))
    violations, cost = _search_under(mutated, cfg)
    out.sequences_tried = cost

    # The reference run: what the *baseline* workflow sees. It is the documented
    # alphabet on the clean environment -- exactly the baseline -- so a break that
    # is "new" here is genuinely new relative to the pipeline being extended, and a
    # break the baseline already found is not re-claimed by this layer.
    reference, _ = _search_under(_documented_view(target_factory()), cfg)
    clean_broken = {_inv_id(v) for v in reference} - {""}
    mutated_ids = {_inv_id(v) for v in violations} - {""}
    new = sorted(mutated_ids - clean_broken)
    if not new:
        out.new_violations = []
        return out

    # Attribution: a mutation only *causes* a break if the break is absent from the
    # full alphabet in the clean environment. If the same invariant also breaks
    # clean, the mutation is not what exposed it -- a forgotten path was -- and
    # crediting the mutation would be a false attribution. Those invariants are
    # dropped here and left to the forgotten-path axis, which reports them honestly.
    full_clean, _ = _search_under(target_factory(), cfg)
    full_clean_broken = {_inv_id(v) for v in full_clean} - {""}
    unattributed = sorted(set(new) & full_clean_broken)
    out.unattributed = unattributed
    new = [inv for inv in new if inv not in full_clean_broken]
    out.new_violations = new
    if not new:
        return out

    # Prefer the attacker-reachable witness for each invariant: a violation only a
    # privileged actor can produce is not this attacker's bug, and handing it to the
    # verifier would reject a real finding for the wrong reason.
    by_inv: dict[str, dict] = {}
    for v in violations:
        inv = v["invariant_id"]
        current = by_inv.get(inv)
        if current is None or (v.get("reachable_by_attacker")
                               and not current.get("reachable_by_attacker")):
            by_inv[inv] = v

    for inv_id in new:
        v = by_inv[inv_id]
        steps = _steps(v)
        analysis = _judge(env, steps, inv_id, clean_obs_inv.get(inv_id, inv_id), cfg,
                          target_factory=target_factory,
                          control_factory=control_factory)
        out.analyses.append(analysis.to_dict())

        if analysis.verdict is not Verdict.VIOLATES_PROPERTY:
            out.rejected.append({"invariant_id": inv_id, "reason": analysis.rationale})
            continue
        if not cfg.verify:
            continue
        verified = _verify_candidate(
            env, steps, inv_id, cfg,
            target_factory=target_factory, control_factory=control_factory,
            violation=v,
        )
        if verified is not None:
            out.verified.append(verified)
        else:
            out.rejected.append({"invariant_id": inv_id,
                                 "reason": "independent verification did not confirm"})
    return out


def _judge(env: dict, steps: list[AttackStep], inv_id: str,
           statement: str, cfg: ForgottenConfig, *,
           target_factory: Callable[[], Any],
           control_factory: Optional[Callable[[], Any]]) -> Analysis:
    """The triple differential: baseline vs mutated, and the mutated control.

    "Baseline" here is the documented alphabet on the clean environment -- the
    pipeline being extended -- not the full alphabet. Otherwise a forgotten-path
    bug would look like it "already broke clean" and be discarded.

    Returns VIOLATES_PROPERTY only when the mutated run breaks the property, the
    baseline holds it, and (when a control exists) the guarded control under the
    same mutation also holds it. A control that *also* breaks it means the
    property does not discriminate -- UNRESOLVED, never a finding.
    """
    base = analyse_pair(_documented_view(target_factory()),
                        MutatedTarget(target_factory(), env), steps,
                        invariant_id=inv_id, property_statement=statement)
    if base.verdict is not Verdict.VIOLATES_PROPERTY:
        return base
    if control_factory is not None:
        try:
            cobs = observe(MutatedTarget(control_factory(), env, label="control+mutated"),
                           steps, label="control+mutated")
        except Exception as exc:  # noqa: BLE001 -- an unbuildable control is UNRESOLVED
            return Analysis(inv_id, Verdict.UNRESOLVED, base.differences, statement,
                            f"the guarded control could not be constructed: {exc}")
        if inv_id in cobs.violated:
            return Analysis(inv_id, Verdict.UNRESOLVED, base.differences, statement,
                            "the guarded control ALSO breaks the property under the same "
                            "mutation, so the property does not discriminate this bug",
                            held_clean=True, held_mutated=True)
    return base


# --------------------------------------------------------------------------- #
# The forgotten-path axis
# --------------------------------------------------------------------------- #

def _run_path_experiment(
    target: Any,
    cfg: ForgottenConfig,
    paths: ForgottenPathReport,
    *,
    target_factory: Callable[[], Any],
    control_factory: Optional[Callable[[], Any]],
) -> ExperimentOutcome:
    """Search the *full* alphabet in the clean environment.

    This is the forgotten-path axis: the same engine, the same environment, but the
    alphabet the executable target actually exposes rather than the one the docs
    describe. A break found only here is a break behind a path nobody documented.
    """
    out = ExperimentOutcome(
        experiment_id="EX-FORGOTTEN-PATHS", assumption_id="", category="forgotten-path",
        mutations=["legacy-reentry"], runnable=True, applied_env={},
    )
    full, cost = _search_under(target_factory(), cfg)
    out.sequences_tried = cost
    reference, _ = _search_under(_documented_view(target_factory()), cfg)
    baseline_ids = {_inv_id(v) for v in reference} - {""}
    by_inv: dict[str, dict] = {}
    for v in full:
        inv = _inv_id(v)
        if not inv or inv in baseline_ids:
            continue
        cur = by_inv.get(inv)
        if cur is None or (v.get("reachable_by_attacker")
                           and not cur.get("reachable_by_attacker")):
            by_inv[inv] = v
    out.new_violations = sorted(by_inv)
    if not by_inv:
        return out

    statements = _invariant_statements(target)
    for inv_id, v in sorted(by_inv.items()):
        steps = _steps(v)
        analysis = _judge({}, steps, inv_id, statements.get(inv_id, inv_id), cfg,
                          target_factory=target_factory,
                          control_factory=control_factory)
        out.analyses.append(analysis.to_dict())
        if analysis.verdict is not Verdict.VIOLATES_PROPERTY:
            out.rejected.append({"invariant_id": inv_id, "reason": analysis.rationale})
            continue
        if not cfg.verify:
            continue
        verified = _verify_candidate({}, steps, inv_id, cfg,
                                     target_factory=target_factory,
                                     control_factory=control_factory, violation=v)
        if verified is not None:
            verified["via"] = "forgotten-path"
            out.verified.append(verified)
        else:
            out.rejected.append({"invariant_id": inv_id,
                                 "reason": "independent verification did not confirm"})
    return out


def _verify_candidate(env: dict, steps: list[AttackStep], inv_id: str,
                      cfg: ForgottenConfig, *, target_factory: Callable[[], Any],
                      control_factory: Optional[Callable[[], Any]],
                      violation: dict) -> Optional[dict]:
    """Independent verification through the existing verifier, under the mutation."""
    from ..statespace.explore import Violation
    from ..statespace.verify import IndependentSequenceVerifier, VerifyConfig

    def mutated_factory() -> Any:
        return MutatedTarget(target_factory(), env, label="mutated")

    def mutated_control_factory() -> Optional[Any]:
        if control_factory is None:
            return None
        return MutatedTarget(control_factory(), env, label="control+mutated")

    # Fail closed on authorization. The base verifier treats an unestablished scope
    # as "not blocking"; this layer is stricter, because an assumption-break found
    # under a *fabricated* environment is a capability result and must never be read
    # as a finding against an asset nobody confirmed is in scope. Unset is a NO.
    vcfg = VerifyConfig(
        control_factory=mutated_control_factory if control_factory else None,
        in_scope=cfg.in_scope is True,
        scope_reference=cfg.scope_reference,
        authorization_gate_passed=cfg.authorization_gate_passed is True,
    )
    verifier = IndependentSequenceVerifier(mutated_factory, vcfg)
    viol = Violation(
        invariant_id=inv_id, sequence=steps, minimal_sequence=steps,
        seed=cfg.seed, actor_roles=sorted({s.actor for s in steps}),
        observed={}, reachable_by_attacker=bool(violation.get("reachable_by_attacker", False)),
    )
    result = verifier.verify(viol, preconditions_satisfiable=True)
    payload = {
        "invariant_id": inv_id,
        "disposition": result.disposition,
        "checks": {k: {"passed": v[0], "detail": v[1]} for k, v in result.checks.items()},
        "reasons": list(result.reasons),
        "applied_env": dict(env),
        "sequence": [s.to_dict() for s in steps],
    }
    if result.disposition != "INDEPENDENTLY_VERIFIED":
        return None
    if cfg.price:
        payload["economic"] = _price(mutated_factory(), steps, inv_id)
    return payload


def _price(target: Any, steps: list[AttackStep], inv_id: str) -> Optional[dict]:
    try:
        from ..value import analyse

        return analyse(target, steps, inv_id, getattr(target, "name", "")).to_dict()
    except Exception:  # noqa: BLE001 -- pricing is an add-on, never a verdict
        return None


# --------------------------------------------------------------------------- #
# Combinations
# --------------------------------------------------------------------------- #

def _combinations(plan_: MutationPlan, cfg: ForgottenConfig) -> list[PlannedExperiment]:
    """Pairwise combinations of applicable environment mutations.

    A combination is only formed from mutations the target can honour, and only
    when the pair is *different* from either single mutation (so it is genuinely a
    new condition, not a repeat). This is where "legacy path + stale auth" or
    "fee-on-transfer + accounting" style hypotheses come from -- but each is
    executed and judged exactly like a single experiment.
    """
    if not cfg.combine:
        return []
    applicable_env = sorted({m for e in plan_.runnable() for m in e.applicable_env_mutations()})
    if len(applicable_env) < 2:
        return []
    out: list[PlannedExperiment] = []
    import itertools

    for size in range(2, max(2, cfg.max_combination) + 1):
        for combo in itertools.combinations(applicable_env, size):
            out.append(PlannedExperiment(
                experiment_id="EX-COMBINE-" + "+".join(combo),
                assumption_id="",
                category="combination",
                mutations=list(combo),
                operations=[],
                actor="",
                reason=f"combined condition: {' + '.join(combo)}",
                appraisals=[a for e in plan_.runnable() for a in e.appraisals
                            if a.mutation_id in combo][:len(combo)],
            ))
    return out


# --------------------------------------------------------------------------- #
# The operation
# --------------------------------------------------------------------------- #

def discover(
    target: Any,
    *,
    model: Any = None,
    parsed_sources: Optional[Iterable[Any]] = None,
    abi: Optional[list[dict]] = None,
    history: Optional[DeploymentHistory] = None,
    config: Optional[ForgottenConfig] = None,
    target_factory: Optional[Callable[[], Any]] = None,
) -> ForgottenReport:
    """Run forgotten-path and assumption-breaking discovery on a local target.

    ``target`` is an executable :class:`~blackheart.statespace.model.SequenceTarget`.
    ``model`` defaults to ``target.model()``. Everything is local: no network, no
    live system.
    """
    cfg = config or ForgottenConfig()
    name = getattr(target, "name", "target")
    the_model = model if model is not None else target_model(target)

    surface = from_model(the_model, parsed_sources=parsed_sources, abi=abi,
                         deployment=history)
    registry = derive(surface)
    paths = discover_paths(surface, target=target, history=history)
    mp = plan(registry, target, surface)

    def factory() -> Any:
        if target_factory is not None:
            return target_factory()
        return type(target)()

    report = ForgottenReport(target=name, surface=surface, registry=registry,
                             paths=paths, plan=mp, history=history, config=cfg)

    # Axis 1: forgotten paths -- the full alphabet in the clean environment.
    if cfg.forgotten_paths:
        try:
            report.experiments.append(_run_path_experiment(
                target, cfg, paths, target_factory=factory,
                control_factory=cfg.control_factory,
            ))
        except Exception as exc:  # noqa: BLE001 -- one axis must not sink the run
            report.experiments.append(ExperimentOutcome(
                experiment_id="EX-FORGOTTEN-PATHS", assumption_id="",
                category="forgotten-path", mutations=["legacy-reentry"],
                error=f"{type(exc).__name__}: {exc}",
            ))

    # Axis 2: assumption breaks -- each assumption's mutations, then combinations.
    for exp in mp.runnable():
        try:
            report.experiments.append(_run_experiment(
                target, exp, cfg,
                target_factory=factory, control_factory=cfg.control_factory,
            ))
        except Exception as exc:  # noqa: BLE001 -- one experiment must not sink the run
            report.experiments.append(ExperimentOutcome(
                experiment_id=exp.experiment_id, assumption_id=exp.assumption_id,
                category=exp.category, mutations=list(exp.mutations),
                error=f"{type(exc).__name__}: {exc}",
            ))

    for combo in _combinations(mp, cfg):
        try:
            report.experiments.append(_run_experiment(
                target, combo, cfg,
                target_factory=factory, control_factory=cfg.control_factory,
            ))
        except Exception as exc:  # noqa: BLE001
            report.experiments.append(ExperimentOutcome(
                experiment_id=combo.experiment_id, assumption_id="",
                category="combination", mutations=list(combo.mutations),
                error=f"{type(exc).__name__}: {exc}",
            ))
    return report


def _inv_id(v: dict) -> str:
    """The invariant id, whichever key the producing engine used.

    The state-space engine writes ``invariant_id``; the invariant engine's
    ``InvariantFailure`` writes ``inv_id``. Both are folded here so a comparison
    across engines is apples-to-apples.
    """
    return v.get("invariant_id") or v.get("inv_id") or ""


def _documented_view(target: Any) -> Any:
    """A view of ``target`` exposing only its *documented* operations.

    This models a conventional automated testing workflow: it exercises the
    operations the project documents, not the ones the bytecode happens to still
    expose. Everything else -- state, invariants, actors -- is delegated verbatim,
    and the model's *operation list* is filtered too, because the model-guided
    explorer derives its hypotheses from the model, not from ``ops()``. Filtering
    only ``ops()`` would leave the engine still reasoning about the forgotten path.
    """
    model = target_model(target)
    documented = list(getattr(model, "authorized_entry_points", []) or [])
    if not documented:
        return target          # nothing declared: the baseline sees everything

    class _DocumentedView:
        def __init__(self, inner: Any) -> None:
            self._inner = inner
            self.name = getattr(inner, "name", "target")
            self._model = _filtered_model(inner.model(), documented)

        def model(self) -> Any:
            return self._model

        def reset(self) -> Any:
            return self._inner.reset()

        def ops(self):
            return [op for op in self._inner.ops() if op.name in documented]

        def invariants(self):
            return self._inner.invariants()

        def step(self, state: Any, op_name: str, actor: str, params: dict) -> None:
            # A documented-only harness has no way to invoke a path it does not
            # know about: refuse it rather than silently executing it. Without this
            # the differential would replay a forgotten-path witness on both sides
            # and see no difference.
            if op_name not in documented:
                return
            return self._inner.step(state, op_name, actor, params)

        def snapshot(self, state: Any) -> dict:
            return self._inner.snapshot(state)

        def state_is_isolated(self) -> bool:
            return False

    return _DocumentedView(target)


def _filtered_model(model: Any, documented: list[str]) -> Any:
    """A copy of ``model`` restricted to the documented operations."""
    import copy

    m = copy.deepcopy(model)
    m.operations = [op for op in m.operations if op.name in documented]
    m.transitions = [t for t in m.transitions
                     if not getattr(t, "operation", "") or t.operation in documented]
    m.authorized_entry_points = list(documented)
    return m


def baseline_discover(target: Any, *, config: Optional[ForgottenConfig] = None,
                      model: Any = None, documented_only: bool = True) -> dict:
    """The *baseline*: the existing pipeline, no mutation, documented paths only.

    This is what the enhanced engine is measured against, and it is modelled
    faithfully on a conventional automated workflow:

      * it runs the model-guided explorer and the random fuzzer -- the engines
        BLACKHEART already had, at the same budget;
      * it runs on the **clean** environment (no mutation), so an assumption that
        holds in that environment cannot be falsified;
      * it sees only the **documented** operations (``documented_only``), so a
        deprecated or undocumented path is structurally invisible to it.

    The two axes are separable: ``documented_only=False`` gives the
    environment-mutation-only ablation, and the enhanced run with ``combine`` off
    gives the forgotten-path-only ablation.
    """
    cfg = config or ForgottenConfig()
    name = getattr(target, "name", "target")
    view = _documented_view(target) if documented_only else target
    guided, gcost = _search_under(view, cfg)
    random_, rcost = _random_baseline(view, cfg)
    guided_ids = sorted({_inv_id(v) for v in guided} - {""})
    random_ids = sorted({_inv_id(v) for v in random_} - {""})
    found = sorted(set(guided_ids) | set(random_ids))
    return {
        "target": name,
        "documented_only": documented_only,
        "alphabet": [op.name for op in view.ops()],
        "guided_violations": guided_ids,
        "random_violations": random_ids,
        "found": found,
        "sequences_tried": gcost + rcost,
        "verdict": (f"baseline (clean environment, "
                    f"{'documented paths only' if documented_only else 'full alphabet'}) "
                    f"found {len(found)} invariant(s): {', '.join(found) or 'none'}. A "
                    f"clean environment cannot falsify an assumption that holds in it, "
                    f"and a documented alphabet cannot reach a forgotten path."),
    }
