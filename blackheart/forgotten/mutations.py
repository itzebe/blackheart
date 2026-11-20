"""The environment mutation planner: challenge the execution assumptions.

A contract is not tested in the environment it will run in. It is tested in a
convenient one: a well-behaved ERC-20, a fresh oracle, an honest callback, a
single chain, a tidy balance. The bugs that survive are the ones that only appear
when the environment stops cooperating -- a fee-on-transfer token, a stale price,
a reentrant callback, a reverted external call, a boundary timestamp.

This module makes the environment an explicit, mutable object:

    Mutation       -- one environmental condition, with its reason, the assumption
                      category it challenges, and the target capability it needs
    applicable()   -- which mutations the target can actually honour
    MutatedTarget  -- a *transparent* SequenceTarget wrapper that runs the target
                      under a set of mutations
    plan()         -- the mutations relevant to a surface, each with its reason

Two properties are load-bearing and are the difference between a research tool
and a noise generator:

  1. **A mutation is a transparent wrapper.** :class:`MutatedTarget` implements
     the same :class:`~blackheart.statespace.model.SequenceTarget` protocol as the
     target it wraps. Every existing engine -- the explorer, the certifier, the
     independent verifier, the value engine, the hunt -- runs on it unchanged, so
     a mutated run is compared to a clean run by the *same* machinery.

  2. **Not applicable is a value.** A mutation that needs a capability the target
     does not expose (a hookable oracle, a fee-charging token) is reported as
     ``NOT_APPLICABLE`` with the missing capability. It is never silently "no
     difference" -- which would read as "tested and safe", the exact false
     negative this capability exists to prevent.

A target opts into environment mutation by implementing two optional methods::

    def environment_schema(self) -> dict[str, Any]: ...   # key -> default value
    def set_environment(self, env: dict[str, Any]) -> None: ...

The mutation sets an environmental condition; the target's own logic decides what
that condition means. A target that ignores a key simply shows no difference --
which is the honest answer. A target that does not implement the protocol is
reported NOT_APPLICABLE, never "clean".

Every experiment the planner emits names the mutations, the operations and the
reason it is relevant to *this* target. Nothing is applied blindly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional

from .assumptions import AssumptionRegistry
from .surface import TargetSurface

# --------------------------------------------------------------------------- #
# The mutation catalogue
# --------------------------------------------------------------------------- #

#: How a mutation takes effect.
#: * ``environment`` -- set a key on the target's environment (needs the protocol).
#: * ``engine``      -- already exercised by the existing explorer (actor
#:                      substitution, permutation, repetition); listed for
#:                      completeness and *credited to the baseline*.
MECHANISM_ENV = "environment"
MECHANISM_ENGINE = "engine"


@dataclass(frozen=True)
class Mutation:
    """One environmental condition a target can be run under."""

    mutation_id: str
    title: str
    category: str                     # the assumption category it challenges
    mechanism: str
    description: str
    env_key: str = ""                 # for MECHANISM_ENV
    env_value: Any = None
    engine_feature: str = ""          # for MECHANISM_ENGINE

    def to_dict(self) -> dict:
        return {
            "mutation_id": self.mutation_id,
            "title": self.title,
            "category": self.category,
            "mechanism": self.mechanism,
            "description": self.description,
            "env_key": self.env_key,
            "env_value": self.env_value,
            "engine_feature": self.engine_feature,
        }


# The catalogue. Kept as data so the set is fixed, reviewable and testable.
MUTATIONS: tuple[Mutation, ...] = (
    Mutation("caller-privilege", "Different callers and privilege levels",
             "caller-identity", MECHANISM_ENGINE,
             "invoke the operation as each actor allowed to call it",
             engine_feature="actor-substitution"),
    Mutation("token-fee-on-transfer", "Fee-on-transfer token",
             "token-semantics", MECHANISM_ENV,
             "the token moves less than the reported amount",
             env_key="token_fee_bps", env_value=100),
    Mutation("token-return-false", "Token returns false without reverting",
             "token-semantics", MECHANISM_ENV,
             "a transfer returns false (or moves nothing) instead of reverting",
             env_key="token_returns_false", env_value=True),
    Mutation("token-rebasing", "Rebasing token",
             "token-semantics", MECHANISM_ENV,
             "the held balance rebases between operations",
             env_key="token_rebasing_bps", env_value=-500),
    Mutation("initial-balance", "Different starting balances",
             "balance-accounting", MECHANISM_ENV,
             "run from a different initial balance distribution",
             env_key="initial_balance_scale", env_value=0),
    Mutation("tx-ordering", "Different transaction ordering",
             "state-transition", MECHANISM_ENGINE,
             "permute the legal order of independent operations",
             engine_feature="permutation"),
    Mutation("oracle-staleness", "Oracle staleness",
             "oracle-correctness", MECHANISM_ENV,
             "the oracle answer is older than the consumer's freshness assumption",
             env_key="oracle_stale_seconds", env_value=86_400),
    Mutation("oracle-boundary", "Oracle boundary value",
             "oracle-correctness", MECHANISM_ENV,
             "the oracle answers at its maximum boundary (a pumped price, the "
             "attacker-favourable direction)",
             env_key="oracle_price_override", env_value=1_000_000_000),
    Mutation("timestamp-boundary", "Timestamp boundary",
             "time-dependence", MECHANISM_ENV,
             "place the call exactly on the deadline boundary",
             env_key="clock_offset", env_value=0),
    Mutation("block-number-boundary", "Block-number boundary",
             "time-dependence", MECHANISM_ENV,
             "place the call exactly on a block-number boundary",
             env_key="block_number_offset", env_value=0),
    Mutation("liquidity-thin", "Thin liquidity",
             "economic-liquidity", MECHANISM_ENV,
             "drive available liquidity to its minimum",
             env_key="liquidity", env_value=1),
    Mutation("implementation-swap", "Proxy implementation transition",
             "proxy-relationship", MECHANISM_ENV,
             "switch to the other implementation the proxy could delegate to",
             env_key="implementation", env_value="alt"),
    Mutation("storage-layout-shift", "Storage-layout shift",
             "proxy-relationship", MECHANISM_ENV,
             "run with the implementation's layout shifted by one slot",
             env_key="storage_layout_shift", env_value=1),
    Mutation("callback-reentry", "External callback re-entry",
             "callback-reentrancy", MECHANISM_ENV,
             "the callee re-enters the caller before it settles",
             env_key="callback_reentry", env_value=True),
    Mutation("chain-id-shift", "Different chain id",
             "execution-context", MECHANISM_ENV,
             "execute with a different chain id (domain-separation check)",
             env_key="chain_id", env_value=1),
    Mutation("external-call-revert", "External call reverts",
             "external-dependency", MECHANISM_ENV,
             "the external dependency reverts mid-operation",
             env_key="external_revert", env_value=True),
    Mutation("external-silent-failure", "External call silently fails",
             "external-dependency", MECHANISM_ENV,
             "the external dependency returns without doing anything",
             env_key="external_silent", env_value=True),
    Mutation("reinitialize", "Re-initialization",
             "initialization", MECHANISM_ENGINE,
             "call the initializer a second time",
             engine_feature="repetition"),
    Mutation("signature-replay", "Signature replay",
             "signature-validity", MECHANISM_ENGINE,
             "re-submit the same signed authorization",
             engine_feature="repetition"),
    Mutation("legacy-reentry", "Legacy path re-entry",
             "legacy-path", MECHANISM_ENGINE,
             "invoke the deprecated/undocumented path",
             engine_feature="alphabet"),
)

MUTATION_BY_ID: dict[str, Mutation] = {m.mutation_id: m for m in MUTATIONS}

#: Environment keys a target must declare (via ``environment_schema``) for an
#: environment mutation to be applicable.
ENV_KEYS: frozenset[str] = frozenset(m.env_key for m in MUTATIONS if m.env_key)


def mutation(mutation_id: str) -> Mutation:
    if mutation_id not in MUTATION_BY_ID:
        raise KeyError(f"unknown mutation: {mutation_id} "
                       f"(known: {', '.join(MUTATION_BY_ID)})")
    return MUTATION_BY_ID[mutation_id]


def mutation_ids() -> list[str]:
    return [m.mutation_id for m in MUTATIONS]


# --------------------------------------------------------------------------- #
# Applicability
# --------------------------------------------------------------------------- #

class Applicability(str, Enum):
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not-applicable"
    ALREADY_COVERED = "already-covered-by-baseline"


@dataclass
class Appraisal:
    """Whether a mutation applies to a target, and why."""

    mutation_id: str
    applicability: Applicability
    reason: str

    def to_dict(self) -> dict:
        return {
            "mutation_id": self.mutation_id,
            "applicability": self.applicability.value,
            "reason": self.reason,
        }


def _env_schema(target: Any) -> Optional[dict]:
    fn = getattr(target, "environment_schema", None)
    if not callable(fn):
        return None
    try:
        schema = fn()
    except Exception:  # noqa: BLE001 -- a broken schema means "no protocol"
        return None
    return dict(schema) if isinstance(schema, dict) else None


def applicable(mutation_id: str, target: Any) -> Appraisal:
    """Can ``target`` be run under this mutation, and is it already covered?"""
    m = mutation(mutation_id)
    if m.mechanism == MECHANISM_ENGINE:
        return Appraisal(mutation_id, Applicability.ALREADY_COVERED,
                         f"exercised by the existing explorer ({m.engine_feature}); "
                         f"credited to the baseline, not to this layer")
    schema = _env_schema(target)
    if schema is None:
        return Appraisal(mutation_id, Applicability.NOT_APPLICABLE,
                         "the target exposes no environment protocol "
                         "(environment_schema/set_environment), so the condition "
                         "cannot be applied -- this is NOT 'no difference'")
    if m.env_key not in schema:
        return Appraisal(mutation_id, Applicability.NOT_APPLICABLE,
                         f"the target does not declare environment key '{m.env_key}'")
    return Appraisal(mutation_id, Applicability.APPLICABLE,
                     f"the target honours environment key '{m.env_key}'")


# --------------------------------------------------------------------------- #
# The transparent wrapper
# --------------------------------------------------------------------------- #

class MutatedTarget:
    """Run a target under a set of environmental mutations.

    Delegates every execution method verbatim, so the engines that drive it are
    unchanged. The only addition is that :meth:`reset` installs the environment on
    the inner target first, so the target's own logic sees the mutated condition.
    """

    def __init__(self, inner: Any, env: dict[str, Any], *,
                 label: str = "", mutations: Iterable[str] = ()) -> None:
        self._inner = inner
        self._env = dict(env)
        self.name = getattr(inner, "name", "target")
        self.label = label or ("+".join(sorted(mutations)) or "clean")
        self.mutations = tuple(sorted(mutations))
        self.adapter = getattr(inner, "adapter", None)

    def _install(self) -> None:
        setter = getattr(self._inner, "set_environment", None)
        if callable(setter):
            setter(dict(self._env))

    def reset(self) -> Any:
        self._install()
        return self._inner.reset()

    def ops(self):
        return self._inner.ops()

    def invariants(self):
        return self._inner.invariants()

    def step(self, state: Any, op_name: str, actor: str, params: dict) -> None:
        return self._inner.step(state, op_name, actor, params)

    def snapshot(self, state: Any) -> dict:
        return self._inner.snapshot(state)

    def model(self):
        return self._inner.model()

    def environment_schema(self) -> dict:
        return _env_schema(self._inner) or {}

    def set_environment(self, env: dict) -> None:
        self._env.update(env)

    def state_is_isolated(self) -> bool:
        fn = getattr(self._inner, "state_is_isolated", None)
        return bool(fn()) if callable(fn) else False

    def __getattr__(self, item: str) -> Any:
        # Delegate anything else (e.g. ``close``) to the wrapped target.
        return getattr(self._inner, item)


def env_for(mutation_ids_: Iterable[str], target: Any) -> dict[str, Any]:
    """Build the environment dict for a set of applicable environment mutations.

    Only *applicable* environment mutations contribute. An engine mutation
    contributes nothing to the environment (it is an engine feature). A
    not-applicable mutation raises rather than silently contributing nothing, so a
    caller cannot believe it applied a condition it did not.
    """
    env: dict[str, Any] = {}
    for mid in mutation_ids_:
        appraisal = applicable(mid, target)
        if appraisal.applicability is Applicability.NOT_APPLICABLE:
            raise ValueError(f"mutation {mid!r} is not applicable: {appraisal.reason}")
        m = MUTATION_BY_ID[mid]
        if m.mechanism == MECHANISM_ENV:
            env[m.env_key] = m.env_value
    return env


def mutated(inner: Any, mutation_ids_: Iterable[str]) -> MutatedTarget:
    """Wrap ``inner`` under the given mutations (engine mutations are ignored)."""
    ids = list(mutation_ids_)
    return MutatedTarget(inner, env_for(ids, inner), mutations=ids)


# --------------------------------------------------------------------------- #
# The planner
# --------------------------------------------------------------------------- #

@dataclass
class PlannedExperiment:
    """A concrete experiment: which mutations, on which operations, and why."""

    experiment_id: str
    assumption_id: str
    category: str
    mutations: list[str]
    operations: list[str]
    actor: str
    reason: str
    appraisals: list[Appraisal] = field(default_factory=list)

    def applicable_env_mutations(self) -> list[str]:
        return [a.mutation_id for a in self.appraisals
                if a.applicability is Applicability.APPLICABLE]

    def is_runnable(self) -> bool:
        """At least one applicable environment mutation -- else it is the baseline."""
        return bool(self.applicable_env_mutations())

    def to_dict(self) -> dict:
        return {
            "experiment_id": self.experiment_id,
            "assumption_id": self.assumption_id,
            "category": self.category,
            "mutations": list(self.mutations),
            "operations": list(self.operations),
            "actor": self.actor,
            "reason": self.reason,
            "appraisals": [a.to_dict() for a in self.appraisals],
            "applicable_env_mutations": self.applicable_env_mutations(),
            "runnable": self.is_runnable(),
        }


@dataclass
class MutationPlan:
    target: str
    experiments: list[PlannedExperiment] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)

    def runnable(self) -> list[PlannedExperiment]:
        return [e for e in self.experiments if e.is_runnable()]

    def verdict_line(self) -> str:
        runnable = self.runnable()
        if not runnable:
            return (f"no environment mutation is applicable to {self.target}: every "
                    f"assumption here is already exercised by the baseline, or the "
                    f"target exposes no environment protocol. This is NOT a clean "
                    f"result -- it is 'no new condition could be applied'.")
        cats = sorted({e.category for e in runnable})
        return (f"{len(runnable)} runnable experiment(s) across {len(cats)} assumption "
                f"category(ies): {', '.join(cats)}. Each names why it applies.")

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "verdict": self.verdict_line(),
            "experiments": [e.to_dict() for e in self.experiments],
            "runnable": [e.to_dict() for e in self.runnable()],
            "skipped": list(self.skipped),
        }


def plan(registry: AssumptionRegistry, target: Any,
         surface: Optional[TargetSurface] = None) -> MutationPlan:
    """Turn an assumption registry into applicable, reasoned experiments.

    Each testable assumption becomes one experiment over the mutations its own
    ``experiment`` names. A mutation the target cannot honour is recorded as
    NOT_APPLICABLE with the reason -- it never disappears.
    """
    mp = MutationPlan(target=registry.target)
    for a in registry.all():
        if not a.experiment.mutations:
            mp.skipped.append({"assumption_id": a.assumption_id,
                               "reason": "no experiment mutations declared"})
            continue
        appraisals = [applicable(mid, target) for mid in a.experiment.mutations]
        mp.experiments.append(PlannedExperiment(
            experiment_id=f"EX-{a.assumption_id}",
            assumption_id=a.assumption_id,
            category=a.category,
            mutations=list(a.experiment.mutations),
            operations=list(a.experiment.operations),
            actor=a.experiment.actor,
            reason=(a.experiment.note or a.testable_hypothesis),
            appraisals=appraisals,
        ))
    return mp
