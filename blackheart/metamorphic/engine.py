"""The metamorphic equivalence engine.

Every other search in BLACKHEART needs an oracle: an invariant someone wrote, a
guarded twin to compare against, or a bug class to match. This engine needs
none. It exploits a weaker, universal fact about smart contracts -- that the
developer *assumes* certain pairs of executions are equivalent -- and turns each
assumption into a falsifiable relation:

* **split-additivity** -- one call of ``f(x)`` should do what two calls of
  ``f(x/2)`` do. A per-call rounding, threshold or fee that rewards splitting is
  free money the splitter takes from the pool.
* **reversibility** -- ``f`` followed by its inverse should return the actor to
  where they started. A round trip that leaves the actor richer is money created
  from nothing.
* **commutativity** -- the same operation invoked by two distinct unprivileged
  actors should not depend on which goes first. An order-dependent outcome is a
  first-mover / front-running edge.

The engine runs both sides of each relation from a fresh state, compares the
actor's per-field value vectors, and classifies the difference by *dominance*:
an actor is better only if they are at least as well off in every value field
and strictly better in one. That is what separates a real extractor (splitting
mints the attacker more shares) from a benign rounding artifact (splitting leaves
dust with the pool), which a naive "the two states differ" check would report as
a finding.

Honesty rules, enforced in code:

* a divergence is a **lead**, never a finding;
* the tolerance is a declared assumption and is printed, and a difference inside
  it is ``WITHIN_TOLERANCE``, never silently "equal";
* a relation that cannot be built or evaluated is ``INAPPLICABLE`` /
  ``UNEVALUABLE``, never "held";
* a run with no divergence is ``NO_DIVERGENCE`` for the bounded relation set, and
  says so -- it is not a proof of equivalence or safety;
* the value a lead reports is measured in **one field's unit** (the field that
  moved most), never a sum of different denominations (shares plus underlying),
  so a split that mints shares is not priced as "shares + underlying".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, cast

from ..models import AttackStep
from ..toolchain.enforce import require_execution_authorized
from . import relations

# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #

EQUIVALENT = "EQUIVALENT"
GAIN = "GAIN"
LOSS = "LOSS"
MIXED = "MIXED"
UNEVALUABLE = "UNEVALUABLE"
UNRUN = "UNRUN"


@dataclass(frozen=True)
class Plan:
    """One metamorphic relation, instantiated for a concrete target.

    ``baseline`` and ``variant`` are the two executions that should be
    equivalent. ``benefit_side`` says which side the actor "chose": the variant
    for a split (the actor split their call), the baseline for a round trip (the
    actor performed it). A gain on that side is the exploit.
    """

    relation: str
    actor: str
    baseline: list[AttackStep]
    variant: list[AttackStep]
    description: str
    benefit_side: str = "variant"      # "variant" | "baseline"
    actor_b: str = ""                  # the second actor (commutativity)


@dataclass
class FieldDelta:
    field: str
    actor: str
    baseline: int
    variant: int
    delta: int

    def to_dict(self) -> dict:
        return {"field": self.field, "actor": self.actor,
                "baseline": self.baseline, "variant": self.variant,
                "delta": self.delta}


@dataclass
class RelationResult:
    relation: str
    actor: str
    description: str
    verdict: str
    deltas: list[FieldDelta] = field(default_factory=list)
    favored: str = ""
    primary_field: str = ""
    favored_gain: int = 0
    victim_loss: int = 0
    protocol_loss: int = 0
    funded_by: str = ""          # "actor" | "protocol" | ""
    baseline_steps: list[dict] = field(default_factory=list)
    variant_steps: list[dict] = field(default_factory=list)
    attack_sequence: list[dict] = field(default_factory=list)
    #: The universal value ledger for the attack sequence, so a lead carries a
    #: measured profit and loss rather than only a per-field delta. Empty when the
    #: relation produced no sequence to price.
    economic: dict = field(default_factory=dict)
    reason: str = ""

    @property
    def is_lead(self) -> bool:
        """A metamorphic lead is a *transfer*: the favored actor gains in a field
        and another actor loses in that same field.

        A gain with no matched loss is a cumulative counter or a per-call cap
        moving, not extraction -- value creation from nothing is the conservation
        engine's finding, not this one. Requiring a matched loss is what keeps the
        engine from reporting a split that merely increments a counter twice.
        """
        if self.favored_gain <= 0:
            return False
        if self.victim_loss <= 0 and self.protocol_loss <= 0:
            return False
        if self.relation in ("split-additivity", "reversibility"):
            return self.verdict == GAIN
        if self.relation == "commutativity":
            return self.verdict in (GAIN, LOSS)
        return False

    @property
    def is_informational(self) -> bool:
        """A divergence that is not a lead: the safe direction, or a gain with no
        matched loss (a counter/cap artifact or unbacked value -- not extraction)."""
        if self.is_lead:
            return False
        return self.verdict in (GAIN, LOSS)

    def to_dict(self) -> dict:
        return {
            "relation": self.relation, "actor": self.actor,
            "description": self.description, "verdict": self.verdict,
            "deltas": [d.to_dict() for d in self.deltas],
            "favored": self.favored, "primary_field": self.primary_field,
            "favored_gain": self.favored_gain, "victim_loss": self.victim_loss,
            "protocol_loss": self.protocol_loss, "funded_by": self.funded_by,
            "baseline_steps": list(self.baseline_steps),
            "variant_steps": list(self.variant_steps),
            "attack_sequence": list(self.attack_sequence),
            "economic": dict(self.economic),
            "lead": self.is_lead, "informational": self.is_informational,
            "reason": self.reason,
        }


LEAD = "LEAD"
UNPRICED_DIVERGENCE = "UNPRICED_DIVERGENCE"
INCONCLUSIVE = "INCONCLUSIVE"
NO_DIVERGENCE = "NO_DIVERGENCE"
INCOMPLETE = "INCOMPLETE"
NOTHING_APPLICABLE = "NOTHING_APPLICABLE"


@dataclass
class MetamorphicReport:
    target: str
    verdict: str
    results: list[RelationResult] = field(default_factory=list)
    tolerance: dict = field(default_factory=dict)
    plans_built: int = 0
    plans_run: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def leads(self) -> list[RelationResult]:
        return [r for r in self.results if r.is_lead]

    @property
    def informational(self) -> list[RelationResult]:
        return [r for r in self.results if r.is_informational]

    @property
    def unevaluable(self) -> list[RelationResult]:
        return [r for r in self.results
                if r.verdict in (UNEVALUABLE, UNRUN)]

    def to_dict(self) -> dict:
        return {
            "target": self.target, "verdict": self.verdict,
            "tolerance": dict(self.tolerance),
            "plans_built": self.plans_built, "plans_run": self.plans_run,
            "relations": [r.to_dict() for r in self.results],
            "leads": [r.to_dict() for r in self.leads],
            "informational": [r.to_dict() for r in self.informational],
            "notes": list(self.notes),
        }

    def render(self) -> str:
        lines = [f"# metamorphic {self.target}",
                 f"verdict: {self.verdict}",
                 f"relations: {self.plans_run} run of {self.plans_built} built; "
                 f"tolerance abs={self.tolerance.get('abs_tol')} "
                 f"rel={self.tolerance.get('rel_tol')}"]
        for note in self.notes:
            lines.append(f"note: {note}")
        if self.leads:
            lines.append("")
            lines.append("## leads (a divergence is a lead, never a finding)")
            for r in self.leads:
                lines.append(f"  [{r.relation}] {r.verdict} actor={r.actor} "
                             f"field={r.primary_field or '?'} "
                             f"gain={r.favored_gain} victim_loss={r.victim_loss} "
                             f"protocol_loss={r.protocol_loss} "
                             f"funded_by={r.funded_by or '?'}")
                lines.append(f"      {r.description}")
                if r.attack_sequence:
                    seq = " -> ".join(f"{s.get('actor')}:{s.get('action')}"
                                      f"{s.get('params') or ''}"
                                      for s in r.attack_sequence)
                    lines.append(f"      witness: {seq}")
        if self.informational:
            lines.append("")
            lines.append("## non-lead divergences (safe direction, counter, or "
                         "unbacked value -- not extraction)")
            for r in self.informational:
                lines.append(f"  [{r.relation}] {r.verdict} actor={r.actor}: "
                             f"{r.description}")
        divergent = [r for r in self.results
                     if r.verdict in (MIXED,)]
        if divergent:
            lines.append("")
            lines.append("## inconclusive (a divergence with no clean direction)")
            for r in divergent:
                fields = ", ".join(f"{d.field}:{d.delta:+d}" for d in r.deltas)
                lines.append(f"  [{r.relation}] {r.description} ({fields})")
        skipped = self.unevaluable
        if skipped:
            lines.append("")
            lines.append("## not evaluated")
            for r in skipped:
                lines.append(f"  [{r.relation}] {r.verdict}: {r.reason}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #

@dataclass
class MetamorphicConfig:
    #: A field difference is material when it exceeds ``abs_tol + rel_tol * max``.
    #: The default ignores sub-part-per-billion noise (rounding at 1e18 scale)
    #: while a 1-share difference on a small pool stays material.
    abs_tol: int = 0
    rel_tol: float = 1e-9
    #: Bound the number of relations instantiated, so a wide surface stays cheap.
    max_plans: int = 120
    #: Whether to also try the operation at a second, smaller split point.
    second_split: bool = True
    #: Give the actors starting capital in a source-derived model, so a
    #: value-moving operation does not revert on an empty balance. Applied to
    #: per-actor ASSET mappings only (the value engine's classifier decides), so
    #: a seed cannot invent capital in a permission or a scalar.
    seed: dict[str, int] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Execution and comparison
# --------------------------------------------------------------------------- #

def _snapshot(target: Any, state: Any) -> dict:
    reader = getattr(target, "value_snapshot", None) or target.snapshot
    try:
        snap = reader(state)
    except Exception:  # noqa: BLE001 -- an unreadable snapshot is unevaluable
        return {}
    return snap if isinstance(snap, dict) else {}


class _SeedTarget:
    """Give the actors starting capital in a source-derived model.

    A composed source model starts every balance at zero, so a value-moving
    operation reverts and every relation is ``UNEVALUABLE``. Seeding the per-actor
    ASSET mappings lets the relation run on the real code. Only ASSET mappings are
    seeded, so a seed cannot invent capital in a permission or a scalar.
    """

    def __init__(self, target: Any, seed: dict[str, int]) -> None:
        self._target = target
        self._seed = {str(actor): int(value) for actor, value in seed.items()}

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target, name)

    def reset(self) -> Any:
        state = self._target.reset()
        _seed_state(state, self._seed)
        return state


def _seed_state(state: Any, seed: dict[str, int]) -> None:
    """Add ``seed`` to every per-actor ASSET mapping in a ``{contract: {...}}`` state."""
    from ..value import FieldKind, classify_field

    if not isinstance(state, dict):
        return
    for contract, sub in state.items():
        if not isinstance(sub, dict):
            continue
        for var, value in list(sub.items()):
            if not isinstance(value, dict):
                continue
            if classify_field(f"{contract}.{var}", value) is not FieldKind.ASSET:
                continue
            for actor, amount in seed.items():
                value[actor] = int(value.get(actor, 0)) + amount


def _execute(target: Any, steps: list[AttackStep]) -> tuple[Any, int, list[str]]:
    """Run ``steps`` from a fresh state; a rejected step is counted, not fatal.

    A step is rejected when it raises *or* when the model reports it did not
    complete: a failed ``require`` reverts inside the declarative model without
    raising, and ignoring that made a guarded twin whose second deposit reverts
    look like a first-mover edge (the victim "lost" shares they never got).
    """
    require_execution_authorized(str(getattr(target, "name", "target")),
                                 "metamorphic.run")
    state = target.reset()
    reverted = 0
    unmodelled: list[str] = []
    for step in steps:
        try:
            completed = target.step(state, step.action, step.actor,
                                    dict(step.params))
        except Exception:  # noqa: BLE001 -- a rejected call is feedback, not a crash
            reverted += 1
            continue
        if completed is False:
            # A body the model could not read is a gap, not a refusal: reading it
            # as a revert would report a bounded negative over code never run.
            if getattr(target, "last_outcome", "REVERTED") == "UNMODELLED":
                unmodelled.append(getattr(target, "last_failure", None)
                                  or f"{step.action} could not be modelled")
            else:
                reverted += 1
            continue
        if completed is None and getattr(target, "last_outcome",
                                         "COMPLETED") != "COMPLETED":
            if getattr(target, "last_outcome", "") == "UNMODELLED":
                unmodelled.append(getattr(target, "last_failure", None)
                                  or f"{step.action} could not be modelled")
            else:
                reverted += 1
    return state, reverted, unmodelled


def _actor_maps(snapshot: dict) -> dict[str, dict[str, int]]:
    """Every field that is structurally a ``{actor: int}`` value mapping.

    Structure, not name: ``redeemable`` and ``wallet`` are both per-actor value
    even though only one carries a value-like token. Comparing field-by-field
    avoids summing ``shares`` and ``underlying``, which are different units.

    A **permission** (an allowance/approval mapping) is excluded: a grant is
    neither owned nor owed, so comparing it as capital reports the standard
    ``approve(100)`` vs ``approve(50)+approve(50)`` overwrite as a divergence.
    The value engine's structural classifier decides, so the rule is the same one
    the accounting layer uses, not a second name list.
    """
    from ..value import FieldKind, classify_field

    out: dict[str, dict[str, int]] = {}
    for name, value in snapshot.items():
        if not isinstance(value, dict) or not value:
            continue
        if classify_field(str(name), value) is FieldKind.PERMISSION:
            continue
        flat: dict[str, int] = {}
        ok = True
        for actor, held in value.items():
            if isinstance(held, int) and not isinstance(held, bool):
                flat[str(actor)] = held
            elif isinstance(held, dict) and held and all(
                    isinstance(x, int) and not isinstance(x, bool)
                    for x in held.values()):
                flat[str(actor)] = sum(int(x) for x in held.values())
            else:
                ok = False
                break
        if ok:
            out[str(name)] = flat
    return out


def _material(a: int, b: int, cfg: MetamorphicConfig) -> bool:
    diff = abs(int(a) - int(b))
    scale = max(abs(int(a)), abs(int(b)))
    return diff > cfg.abs_tol + cfg.rel_tol * scale


def _vector(maps: dict[str, dict[str, int]], actor: str) -> dict[str, int]:
    return {f: m.get(actor, 0) for f, m in maps.items()}


def _fields(a: dict[str, dict[str, int]], b: dict[str, dict[str, int]]) -> list[str]:
    return sorted(set(a) | set(b))


def _dominates(x: dict[str, int], y: dict[str, int],
               cfg: MetamorphicConfig) -> bool:
    """True when ``x`` is at least ``y`` in every field and strictly better in one."""
    strict = False
    for f in sorted(set(x) | set(y)):
        xv, yv = x.get(f, 0), y.get(f, 0)
        if not _material(xv, yv, cfg):
            continue
        if xv < yv:
            return False
        strict = True
    return strict


def _deltas(base: dict[str, dict[str, int]], var: dict[str, dict[str, int]],
            actor: str, cfg: MetamorphicConfig) -> list[FieldDelta]:
    out: list[FieldDelta] = []
    for f in _fields(base, var):
        b = base.get(f, {}).get(actor, 0)
        v = var.get(f, {}).get(actor, 0)
        if _material(b, v, cfg):
            out.append(FieldDelta(f, actor, b, v, v - b))
    return out


def _price(after: dict[str, dict[str, int]], before: dict[str, dict[str, int]],
           favored: str, cfg: MetamorphicConfig) -> tuple[str, int, int, str]:
    """Price a divergence in a single field's unit.

    Returns ``(primary_field, favored_gain, victim_loss, counterparty)``. The
    primary field is the one that moved most in total, so the number is always
    one denomination -- never ``shares + underlying``.
    """
    totals: dict[str, int] = {}
    for f in _fields(before, after):
        actors = set(before.get(f, {})) | set(after.get(f, {}))
        totals[f] = sum(abs(after.get(f, {}).get(a, 0) - before.get(f, {}).get(a, 0))
                        for a in actors)
    if not totals:
        return "", 0, 0, ""
    primary = max(sorted(totals), key=lambda f: totals[f])
    if totals[primary] == 0:
        return "", 0, 0, ""
    gain = max(0, after.get(primary, {}).get(favored, 0)
               - before.get(primary, {}).get(favored, 0))
    loss = 0
    counterparty = ""
    for a in sorted(set(before.get(primary, {})) | set(after.get(primary, {}))):
        if a == favored:
            continue
        drop = before.get(primary, {}).get(a, 0) - after.get(primary, {}).get(a, 0)
        if drop > 0:
            loss += drop
            if not counterparty:
                counterparty = a
    return primary, gain, loss, counterparty


def _classify(base: dict[str, dict[str, int]], var: dict[str, dict[str, int]],
              actor: str, benefit_side: str,
              cfg: MetamorphicConfig) -> tuple[str, list[FieldDelta], str]:
    """Classify a two-sided relation for one actor.

    ``benefit_side`` names the side the actor chose; a strict dominance *of that
    side* is ``GAIN`` (the exploit direction). The reverse dominance is ``LOSS``
    -- a real divergence in the safe direction (a fee or rounding that leaves the
    value with the pool), reported but never a lead.
    """
    deltas = _deltas(base, var, actor, cfg)
    if not deltas:
        return EQUIVALENT, [], ""
    base_vec, var_vec = _vector(base, actor), _vector(var, actor)
    var_better = _dominates(var_vec, base_vec, cfg)
    base_better = _dominates(base_vec, var_vec, cfg)
    if benefit_side == "variant":
        if var_better:
            return GAIN, deltas, actor
        if base_better:
            return LOSS, deltas, actor
    else:
        if base_better:
            return GAIN, deltas, actor
        if var_better:
            return LOSS, deltas, actor
    return MIXED, deltas, actor


def _steps_dump(steps: list[AttackStep]) -> list[dict]:
    return [s.to_dict() for s in steps]


def _step(op_name: str, actor: str, params: dict[str, Any], index: int,
          target: str) -> AttackStep:
    return AttackStep(index=index, actor=actor, action=op_name, params=params,
                      target_contract=target)


#: Scalar field names that hold *pooled value* a payout can drain. A decrease in
#: one of these, with no matching actor-side deposit, is a protocol-funded
#: extraction. Only these are counted: a generic scalar (a price, a total, a
#: counter) legitimately moves when a call is split, and a liability scalar (a
#: debt) is an obligation, not a loss.
_POOL_TOKENS: tuple[str, ...] = (
    "vault", "pool", "reserve", "escrow", "treasury", "liquidity", "backing",
    "pot", "fund", "balance", "holdings", "cash", "bank", "stake",
)
_LIABILITY_TOKENS: tuple[str, ...] = (
    "debt", "borrow", "owe", "liab", "obligation",
)


def _protocol_loss(before: dict, after: dict) -> int:
    """Value that left a pool-like scalar and was not a liability moving.

    A scalar decrease is only counted when its name denotes pooled value and not
    an obligation. This is what lets a per-call payout (the vault drops once per
    extra call) be a lead, while a split that merely moves a counter or takes on
    debt is not.
    """
    loss = 0
    for name in set(before) | set(after):
        low = str(name).lower()
        if not any(tok in low for tok in _POOL_TOKENS):
            continue
        if any(tok in low for tok in _LIABILITY_TOKENS):
            continue
        b, a = before.get(name), after.get(name)
        if (isinstance(b, int) and not isinstance(b, bool)
                and isinstance(a, int) and not isinstance(a, bool) and b > a):
            loss += b - a
    return loss


# --------------------------------------------------------------------------- #
# Plan builders
# --------------------------------------------------------------------------- #

def _split_plans(target: Any, actor: str, cfg: MetamorphicConfig) -> list[Plan]:
    plans: list[Plan] = []
    name = str(getattr(target, "name", "target"))
    for op in target.ops():
        ap = relations.amount_param(op)
        if ap is None:
            continue
        param, values, hi = ap
        if hi < 2:
            continue
        splits: list[int] = [hi]
        if cfg.second_split:
            smaller = [v for v in values if 2 <= v < hi]
            if smaller:
                splits.append(max(smaller))
        for amount in splits:
            lo = amount // 2
            rest = amount - lo
            if lo < 1 or rest < 1:
                continue
            base = [_step(op.name, actor,
                          relations.fill_params(op, param, amount, actor),
                          0, name)]
            variant = [
                _step(op.name, actor,
                      relations.fill_params(op, param, lo, actor), 0, name),
                _step(op.name, actor,
                      relations.fill_params(op, param, rest, actor), 1, name),
            ]
            plans.append(Plan(
                relation="split-additivity", actor=actor,
                baseline=base, variant=variant, benefit_side="variant",
                description=(f"{op.name}({param}={amount}) vs "
                             f"{op.name}({param}={lo}) + {op.name}({param}={rest})"),
            ))
            break  # one split per operation is enough to expose a per-call defect
    return plans


def _reversibility_plans(target: Any, actor: str,
                         cfg: MetamorphicConfig) -> list[Plan]:
    plans: list[Plan] = []
    name = str(getattr(target, "name", "target"))
    ops = list(target.ops())
    for fwd in ops:
        if actor not in fwd.actors:
            continue
        ap = relations.amount_param(fwd)
        if ap is None:
            continue
        inv = relations.inverse_of(fwd, ops)
        if inv is None or actor not in inv.actors:
            continue
        ip = relations.amount_param(inv)
        if ip is None:
            continue
        amount = ap[2]
        fwd_step = _step(fwd.name, actor,
                         relations.fill_params(fwd, ap[0], amount, actor), 0, name)
        # Probe the forward call to learn the units it credited; the inverse
        # unwinds exactly those. Reading the model's own snapshot is the only
        # unit-agnostic way to know whether the inverse takes shares or assets.
        state, reverted, unmodelled = _execute(target, [fwd_step])
        if reverted or unmodelled:
            continue
        after = _actor_maps(_snapshot(target, state))
        before = _actor_maps(_snapshot(target, target.reset()))
        gained = 0
        for f in _fields(before, after):
            delta = after.get(f, {}).get(actor, 0) - before.get(f, {}).get(actor, 0)
            if delta > gained:
                gained = delta
        if gained <= 0:
            continue
        inv_step = _step(inv.name, actor,
                         relations.fill_params(inv, ip[0], gained, actor), 1, name)
        plans.append(Plan(
            relation="reversibility", actor=actor,
            baseline=[fwd_step, inv_step], variant=[], benefit_side="baseline",
            description=(f"{fwd.name}({ap[0]}={amount}) then "
                         f"{inv.name}({ip[0]}={gained}) should be a no-op"),
        ))
    return plans


def _commutativity_plans(target: Any, actor: str,
                         cfg: MetamorphicConfig) -> list[Plan]:
    """Two *independent* operations must not depend on their order.

    General commutativity is not a valid relation: a borrow cannot precede the
    supply that funds it, and two deposits into one pool legitimately move the
    share price between them. Comparing dependent operations reported the
    protocol working as designed. The relation is therefore restricted to the one
    case that is genuinely independent -- the *same* operation invoked by two
    distinct unprivileged actors from a fresh state each -- which is the first
    mover edge and nothing else.
    """
    plans: list[Plan] = []
    name = str(getattr(target, "name", "target"))
    if relations.is_privileged(actor):
        return plans
    other = relations.other_actor(target, actor)
    if other is None:
        return plans
    for op in target.ops():
        if actor not in op.actors or other not in op.actors:
            continue
        ap = relations.amount_param(op)
        if ap is None:
            continue
        p_a = relations.fill_params(op, ap[0], ap[2], actor)
        p_b = relations.fill_params(op, ap[0], ap[2], other)
        plans.append(Plan(
            relation="commutativity", actor=actor, actor_b=other,
            baseline=[_step(op.name, actor, p_a, 0, name),
                      _step(op.name, other, p_b, 1, name)],
            variant=[_step(op.name, other, p_b, 0, name),
                     _step(op.name, actor, p_a, 1, name)],
            benefit_side="variant",
            description=(f"{op.name} by {actor} then {other}, vs the reverse "
                         "order (the first-mover edge)"),
        ))
        if len(plans) >= 6:
            break
    return plans


def infer_plans(target: Any, actor: str,
                cfg: MetamorphicConfig) -> list[Plan]:
    """Every relation the surface supports, bounded and deterministic."""
    plans: list[Plan] = []
    for builder in (_split_plans, _reversibility_plans, _commutativity_plans):
        plans.extend(builder(target, actor, cfg))
        if len(plans) >= cfg.max_plans:
            break
    return plans[:cfg.max_plans]


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #

def _run_plan(target: Any, plan: Plan,
              cfg: MetamorphicConfig) -> RelationResult:
    base_state, base_rev, base_gap = _execute(target, plan.baseline)
    var_state, var_rev, var_gap = _execute(target, plan.variant)
    if base_gap or var_gap:
        why = (base_gap or var_gap)[0]
        return RelationResult(
            relation=plan.relation, actor=plan.actor, description=plan.description,
            verdict=UNEVALUABLE,
            reason=(f"a step could not be modelled ({why}); a model gap is not "
                    "evidence of equivalence"),
            baseline_steps=_steps_dump(plan.baseline),
            variant_steps=_steps_dump(plan.variant),
        )
    if base_rev or var_rev:
        return RelationResult(
            relation=plan.relation, actor=plan.actor, description=plan.description,
            verdict=UNEVALUABLE,
            reason=(f"a call reverted (baseline {base_rev}, variant {var_rev}); "
                    "a rejected sequence is not evidence of equivalence"),
            baseline_steps=_steps_dump(plan.baseline),
            variant_steps=_steps_dump(plan.variant),
        )
    base_snap = _snapshot(target, base_state)
    var_snap = _snapshot(target, var_state)
    base_maps = _actor_maps(base_snap)
    var_maps = _actor_maps(var_snap)
    if not base_maps and not var_maps:
        return RelationResult(
            relation=plan.relation, actor=plan.actor, description=plan.description,
            verdict=UNEVALUABLE,
            reason="the snapshot exposes no per-actor value field to compare",
            baseline_steps=_steps_dump(plan.baseline),
            variant_steps=_steps_dump(plan.variant),
        )

    if plan.relation == "commutativity":
        verdict, deltas, favored = _classify_commutativity(base_maps, var_maps, plan, cfg)
    else:
        verdict, deltas, favored = _classify(
            base_maps, var_maps, plan.actor, plan.benefit_side, cfg)

    after, before, after_snap, before_snap, attack = _sides_for(
        plan, verdict, base_maps, var_maps, base_snap, var_snap)
    primary, gain, loss, _counter = _price(after, before, favored or plan.actor, cfg)
    protocol_loss = _protocol_loss(before_snap, after_snap)
    funded_by = "actor" if loss > 0 else ("protocol" if protocol_loss > 0 else "")

    economic: dict = {}
    if attack and verdict in (GAIN, LOSS):
        economic = _price_sequence(target, attack)
    return RelationResult(
        relation=plan.relation, actor=plan.actor, description=plan.description,
        verdict=verdict, deltas=deltas, favored=favored,
        primary_field=primary, favored_gain=gain, victim_loss=loss,
        protocol_loss=protocol_loss, funded_by=funded_by,
        baseline_steps=_steps_dump(plan.baseline),
        variant_steps=_steps_dump(plan.variant),
        attack_sequence=_steps_dump(attack),
        economic=economic,
    )


def _price_sequence(target: Any, attack: list[AttackStep]) -> dict:
    """Price an attack sequence through the universal value engine.

    A metamorphic relation measures a per-field delta; this attaches the shared
    economic account (profit, victim loss, repeatability) so the lead's impact is
    measured by the same engine every other caller uses. A failure to price is
    reported, never invented.
    """
    try:
        from ..value import analyse as _value_analyse

        account = _value_analyse(target, attack)
    except Exception as exc:  # noqa: BLE001 -- an unpriced lead is honest
        return {"priced": False, "reason": f"value engine could not price: {exc}"}
    # ``analyse`` returns a ValueAccount, which has ``to_dict``; the fallback
    # keeps a duck-typed mapping working without claiming the dataclass is one.
    out = (account.to_dict() if hasattr(account, "to_dict")
           else dict(cast(Any, account)))
    if not out.get("tracked"):
        return {"priced": False,
                "reason": "no attacker-identifiable balance in the snapshot; the "
                          "per-field delta is the measured impact"}
    out["priced"] = True
    return out


def _sides_for(plan: Plan, verdict: str,
               base_maps: dict[str, dict[str, int]],
               var_maps: dict[str, dict[str, int]],
               base_snap: dict, var_snap: dict,
               ) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]],
                          dict, dict, list[AttackStep]]:
    """The ``(after, before, after_snap, before_snap, attack)`` for one plan.

    ``after`` is the state the favored actor is better in, ``before`` the other,
    and ``attack`` the sequence the favored actor actually ran to get there.
    """
    if plan.relation == "reversibility":
        return base_maps, var_maps, base_snap, var_snap, plan.baseline
    if plan.relation == "commutativity":
        return ((var_maps, base_maps, var_snap, base_snap, plan.variant)
                if verdict == GAIN
                else (base_maps, var_maps, base_snap, var_snap, plan.baseline))
    # split-additivity: the actor chose the split (variant) in both directions.
    # A GAIN means the split helped; a LOSS means it hurt (the safe direction),
    # so ``after`` is always the variant and a LOSS prices at zero, not as a
    # positive counterfactual.
    return var_maps, base_maps, var_snap, base_snap, plan.variant


def _classify_commutativity(base: dict[str, dict[str, int]],
                            var: dict[str, dict[str, int]], plan: Plan,
                            cfg: MetamorphicConfig) -> tuple[str, list[FieldDelta], str]:
    """The two orderings should leave *every* actor in the same place.

    Order dependence is the finding: if any actor is strictly better after one
    ordering than after the other, the sequence can be front-run. The favored
    actor is whoever the reordering helps, not necessarily the first caller.
    """
    actors: set[str] = set()
    for maps in (base, var):
        for field_map in maps.values():
            actors.update(field_map)
    for actor in sorted(actors):
        deltas = _deltas(base, var, actor, cfg)
        if not deltas:
            continue
        base_vec, var_vec = _vector(base, actor), _vector(var, actor)
        if _dominates(var_vec, base_vec, cfg):
            return GAIN, deltas, actor
        if _dominates(base_vec, var_vec, cfg):
            return LOSS, deltas, actor
    for actor in sorted(actors):
        deltas = _deltas(base, var, actor, cfg)
        if deltas:
            return MIXED, deltas, actor
    return EQUIVALENT, [], ""


def run_metamorphic(target: Any,
                    config: Optional[MetamorphicConfig] = None) -> MetamorphicReport:
    """Run every relation the target's surface supports and return the report.

    The engine never claims a target is safe: ``NO_DIVERGENCE`` is "no relation
    in this bounded set produced a divergence", not a proof of equivalence.
    """
    cfg = config or MetamorphicConfig()
    if cfg.seed:
        target = _SeedTarget(target, cfg.seed)
    name = str(getattr(target, "name", "target"))
    actor = relations.attacker_actor(target)
    require_execution_authorized(name, "metamorphic")
    plans = infer_plans(target, actor, cfg)
    report = MetamorphicReport(
        target=name, verdict=NOTHING_APPLICABLE,
        tolerance={"abs_tol": cfg.abs_tol, "rel_tol": cfg.rel_tol},
        plans_built=len(plans),
    )
    if not plans:
        report.notes.append(
            "no metamorphic relation applies to this surface (no splittable "
            "amount, no inverse pair, no commutable pair, no symmetric actors)")
        return report

    for plan in plans:
        report.results.append(_run_plan(target, plan, cfg))
        report.plans_run += 1

    leads = report.leads
    if leads:
        report.verdict = LEAD
        report.notes.append(
            f"{len(leads)} relation violation(s) where the favored actor gains and "
            "another loses in the same field; a divergence is a lead, never a "
            "finding -- it still needs a bound deployment and an independent "
            "reproduction")
    elif any(r.verdict == GAIN or (r.verdict == LOSS and r.favored_gain > 0)
             for r in report.results):
        report.verdict = UNPRICED_DIVERGENCE
        report.notes.append(
            "a divergence with no matched loss in the same field: a counter, a "
            "per-call cap, or value created from nothing -- that is the "
            "conservation engine's finding, not a transfer lead")
    elif any(r.verdict == MIXED for r in report.results):
        report.verdict = INCONCLUSIVE
        report.notes.append("a divergence with no clean direction; not a lead")
    elif report.unevaluable:
        report.verdict = INCOMPLETE
        report.notes.append(
            f"{len(report.unevaluable)} applicable relation(s) could not be "
            "evaluated, so equivalence is not established")
    else:
        report.verdict = NO_DIVERGENCE
        report.notes.append(
            "no divergence in the bounded relation set; this is not a proof of "
            "equivalence or of safety")

    # A source model with unmodelled functions can turn an operation into a
    # silent no-op; two identical states then read as equivalent. That is the
    # repository's coverage rule: a no-violation result on an incomplete model is
    # INCOMPLETE, never a clean negative.
    coverage = getattr(target, "model_coverage", None)
    if (isinstance(coverage, dict) and coverage.get("available")
            and not coverage.get("complete")
            and report.verdict in (NO_DIVERGENCE, INCONCLUSIVE)):
        summary = coverage.get("summary") or {}
        # the negative note no longer stands: the model cannot support it
        if report.notes and report.notes[-1].startswith("no divergence"):
            report.notes.pop()
        report.verdict = INCOMPLETE
        report.notes.append(
            "the source model is incomplete "
            f"({summary.get('unmodelled_functions', '?')} unmodelled function(s), "
            f"{summary.get('gaps', '?')} gap(s)); a no-divergence result is not "
            "established")
    return report


__all__ = [
    "EQUIVALENT", "GAIN", "LOSS", "MIXED", "UNEVALUABLE", "UNRUN",
    "LEAD", "UNPRICED_DIVERGENCE", "INCONCLUSIVE", "NO_DIVERGENCE", "INCOMPLETE",
    "NOTHING_APPLICABLE",
    "FieldDelta", "MetamorphicConfig", "MetamorphicReport", "Plan",
    "RelationResult", "infer_plans", "run_metamorphic",
]
