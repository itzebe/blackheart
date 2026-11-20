"""Forgotten-path and assumption-breaking discovery.

BLACKHEART's engines search the surface they are given, in the environment they
are given. That leaves a whole class of bug structurally invisible: the bug that
lives on a path nobody documented (a deprecated setter, a legacy migration hook, a
fallback, an unlocked initializer), and the bug that only appears when the
execution environment stops being convenient (a fee-on-transfer token, a stale
oracle, a reentrant callback, a reverted external call, a boundary clock).

The mission's principle, made runnable:

    Never assume that the absence of a known attack means the absence of a
    vulnerability. Never assume that a system's intended operating conditions
    describe all of its actual security-relevant behaviour.

The layer, and what each part is for:

  * :mod:`~blackheart.forgotten.surface` -- one auditable description of what the
    target exposes, with provenance and explicit unknowns.
  * :mod:`~blackheart.forgotten.assumptions` -- derive the *implicit beliefs* the
    target's security rests on, each with an identity, evidence, a security
    invariant, a testable hypothesis and a falsification condition.
  * :mod:`~blackheart.forgotten.paths` -- enumerate the reachable-but-overlooked
    execution paths and answer: reachable? privileged? security-relevant?
  * :mod:`~blackheart.forgotten.mutations` -- the environment as an explicit,
    mutable object, with a *transparent* target wrapper so every existing engine
    runs on a mutated environment unchanged.
  * :mod:`~blackheart.forgotten.differential` -- judge a behavioural difference
    against a stated property. A difference is not a vulnerability.
  * :mod:`~blackheart.forgotten.history` -- deployment and state history as
    provenance-carrying observations, never fabricated.
  * :mod:`~blackheart.forgotten.discovery` -- the composition: derive, plan,
    execute with the existing engines, judge, verify. No new search, no new
    verifier.
  * :mod:`~blackheart.forgotten.benchmark` -- measure the capability against the
    existing pipeline, adversarially to our own claim.

The honesty contract is the whole point, so it is stated once and enforced
everywhere: an assumption is a question, a difference is a difference, and only
the existing independent verifier -- under a discriminating control, with the
asset in scope and active testing authorized -- may return
``INDEPENDENTLY_VERIFIED``.
"""

from __future__ import annotations

from .assumptions import (
    CATEGORIES,
    CATEGORY_IDS,
    Assumption,
    AssumptionRegistry,
    Experiment,
    Grounding,
    derive,
)
from .benchmark import BenchmarkReport, CaseResult, run_benchmark
from .differential import (
    Analysis,
    Difference,
    Observation,
    Verdict,
    analyse_pair,
    classify,
    diff,
    observe,
)
from .discovery import (
    ExperimentOutcome,
    ForgottenConfig,
    ForgottenReport,
    baseline_discover,
    discover,
)
from .fixtures import (
    FORGOTTEN_PAIRS,
    forgotten_names,
    guarded_name,
    make_forgotten,
)
from .history import (
    ConfigChange,
    DeploymentHistory,
    ImplementationRecord,
    Provenance,
    RoleChange,
    from_records,
)
from .mutations import (
    MUTATIONS,
    Applicability,
    Appraisal,
    Mutation,
    MutationPlan,
    MutatedTarget,
    PlannedExperiment,
    applicable,
    env_for,
    mutation,
    mutation_ids,
    mutated,
    plan,
)
from .paths import (
    PATH_KINDS,
    ForgottenPath,
    ForgottenPathReport,
    Reachability,
    Reconciliation,
    reconcile,
)
from .paths import discover as discover_forgotten_paths
from .surface import SurfaceOperation, SurfaceVariable, TargetSurface, from_model

__all__ = [
    # surface
    "TargetSurface", "SurfaceOperation", "SurfaceVariable", "from_model",
    # assumptions
    "Assumption", "AssumptionRegistry", "Experiment", "Grounding", "derive",
    "CATEGORIES", "CATEGORY_IDS",
    # paths
    "ForgottenPath", "ForgottenPathReport", "PATH_KINDS", "Reachability",
    "Reconciliation", "reconcile", "discover_forgotten_paths",
    # mutations
    "Mutation", "MUTATIONS", "Applicability", "Appraisal", "MutationPlan",
    "MutatedTarget", "PlannedExperiment", "applicable", "env_for", "mutation",
    "mutation_ids", "mutated", "plan",
    # differential
    "Analysis", "Difference", "Observation", "Verdict", "analyse_pair",
    "classify", "diff", "observe",
    # history
    "ConfigChange", "DeploymentHistory", "ImplementationRecord", "Provenance",
    "RoleChange", "from_records",
    # discovery
    "ExperimentOutcome", "ForgottenConfig", "ForgottenReport", "baseline_discover",
    "discover",
    # fixtures
    "FORGOTTEN_PAIRS", "forgotten_names", "guarded_name", "make_forgotten",
    # benchmark
    "BenchmarkReport", "CaseResult", "run_benchmark",
]
