"""Generate a target's state relations from behaviour, then try to break them.

Every relation here is produced by *observing* the target, never by matching a
name in a catalogue: a pair that moves in opposite directions is a conservation
candidate, a counter that only ever rises is a monotone candidate, a field no
unprivileged probe touches is an invariance candidate. The generator therefore
proposes classes nobody has written down, because the space is the target's own
state algebra.

The search is bounded and explicit. It walks ``(operation, actor, parameter)``
transitions depth-first, de-duplicates states by snapshot, and checks every
relation on every *edge* -- a transition relation needs both endpoints, which is
why this cannot be an ``InvariantSpec`` over a single state. A miss is
``not found within budget``, and the bound travels with the verdict.
"""

from __future__ import annotations

import copy
import itertools

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Sequence

from ..invariants.engine import Target

#: Relation kinds, in generation priority order. Each is one family of property
#: an author relies on without writing it down.
KINDS = ("conservation", "supply", "ordering", "monotone", "invariance",
         "nonneg", "liveness", "funding", "coverage")

#: The modelled objective category a relation kind is an *instance* of. The map
#: is information for the operator: it says which class ledger the candidate
#: belongs to, never that the candidate is already modelled.
CATALOGUE = {
    "conservation": "accounting-manipulation",
    "ordering": "unbacked-debt",
    "monotone": "accounting-manipulation",
    "invariance": "access-control",
    "nonneg": "accounting-manipulation",
    "liveness": "denial-of-service",
    "supply": "accounting-manipulation",
    #: Structural families: derived from the code's own accounting shape, so the
    #: oracle is the shape itself and no twin or incident is required.
    "funding": "accounting-manipulation",
    "coverage": "accounting-manipulation",
}

#: The actor the whole engine reasons about. A field no probe by this actor can
#: move is an authorization candidate; if a target names no such actor the
#: ``invariance`` family is skipped rather than guessed.
UNPRIVILEGED = "attacker"

STATUSES = ("CANDIDATE", "HOLDS", "UNEQUIVOCAL")

#: Join statuses for a vulnerable/guarded pair.
PAIR_STATUSES = ("VALIDATED", "VULNERABLE_ONLY", "CONTROL_ALSO_BREAKS",
                 "CONTROL_ONLY", "NOT_FOUND")


@dataclass(frozen=True)
class Relation:
    """One generated property, named by its own shape."""

    rel_id: str
    kind: str
    fields: tuple[str, ...]
    title: str
    #: ``+1`` for a non-decreasing counter, ``-1`` for non-increasing.
    sign: int = 1
    #: ``conservation`` only: the two groups of snapshot keys whose sums are
    #: compared, so the relation reads ``sum(parts[0]) + sum(parts[1])``.
    parts: tuple[Any, ...] = ()
    #: ``invariance`` only: the actor that must not be able to move ``fields``.
    actor: str = ""
    #: True for a **structural** family: the property is derived from the code's
    #: own accounting shape (a credit ledger and the cash that funds it), not
    #: from observed behaviour, so it carries its own oracle. This is the same
    #: epistemic pattern as the source model's ``outflow`` rule: the claim comes
    #: from what the code *is*, and the search falsifies it.
    structural: bool = False

    def to_dict(self) -> dict:
        return {"rel_id": self.rel_id, "kind": self.kind,
                "fields": list(self.fields), "title": self.title,
                "sign": self.sign, "actor": self.actor,
                "parts": [list(group) for group in self.parts],
                "structural": self.structural,
                "catalogue": CATALOGUE.get(self.kind, "")}


@dataclass
class RelationVerdict:
    relation: Relation
    status: str
    sequence: tuple[tuple[str, str], ...] = ()
    #: The witness with its parameters, so it can be replayed on the real source
    #: (``sequence`` keeps only ``(op, actor)`` for rendering).
    steps: tuple[dict, ...] = ()
    before: dict = field(default_factory=dict)
    after: dict = field(default_factory=dict)
    #: True when a *declared* invariant also fails on the violating state, so the
    #: target's own model already expresses this property. False means the
    #: hand-written invariant set would have missed it.
    declared_covered: bool = False
    detail: str = ""

    @property
    def beyond_declared(self) -> bool:
        return self.status == "CANDIDATE" and not self.declared_covered

    def to_dict(self) -> dict:
        return {"relation": self.relation.to_dict(), "status": self.status,
                "sequence": [list(step) for step in self.sequence],
                "steps": [dict(step) for step in self.steps],
                "before": self.before, "after": self.after,
                "declared_covered": self.declared_covered,
                "beyond_declared": self.beyond_declared,
                "detail": self.detail}


@dataclass
class RelationReport:
    target: str
    verdicts: list[RelationVerdict] = field(default_factory=list)
    states_explored: int = 0
    max_depth: int = 0
    budget: int = 0
    truncated: bool = False
    generated: int = 0
    generation_cap: int = 0
    note: str = ""

    @property
    def candidates(self) -> list[RelationVerdict]:
        return [v for v in self.verdicts if v.status == "CANDIDATE"]

    @property
    def beyond_declared(self) -> list[RelationVerdict]:
        return [v for v in self.verdicts if v.beyond_declared]

    def to_dict(self) -> dict:
        return {"target": self.target,
                "verdicts": [v.to_dict() for v in self.verdicts],
                "states_explored": self.states_explored,
                "max_depth": self.max_depth, "budget": self.budget,
                "truncated": self.truncated,
                "generated": self.generated,
                "generation_cap": self.generation_cap,
                "candidates": [v.relation.rel_id for v in self.candidates],
                "beyond_declared": [v.relation.rel_id for v in self.beyond_declared],
                "note": self.note}


@dataclass
class PairReport:
    """A relation kept only when the vulnerable twin breaks it and the control holds."""

    kind: str
    vulnerable: str
    control: str
    verdicts: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "vulnerable": self.vulnerable,
                "control": self.control, "verdicts": list(self.verdicts)}

    @property
    def validated(self) -> list[dict]:
        return [v for v in self.verdicts if v["status"] == "VALIDATED"]

    @property
    def beyond_declared(self) -> list[dict]:
        return [v for v in self.validated if v.get("beyond_declared")]


# --------------------------------------------------------------------------- #
# Flattening
# --------------------------------------------------------------------------- #

def _flatten(snapshot: Any, prefix: str = "", depth: int = 0) -> dict[str, int]:
    """Numeric leaves of a snapshot as dotted keys.

    A composed target nests its sub-snapshots, so a shallow read would compare
    two empty dicts and call every relation satisfied.
    """
    out: dict[str, int] = {}
    if depth > 6:
        return out
    if isinstance(snapshot, dict):
        for key, value in snapshot.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                out[path] = value
            elif isinstance(value, (dict, list)):
                out.update(_flatten(value, path, depth + 1))
    elif isinstance(snapshot, list):
        for index, value in enumerate(snapshot):
            path = f"{prefix}[{index}]"
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                out[path] = value
            elif isinstance(value, (dict, list)):
                out.update(_flatten(value, path, depth + 1))
    return out


def _boundary_values(target: Target) -> tuple[int, ...]:
    """Amounts large enough to reach a boundary the declared grid does not.

    The relation search used only the first two declared values (``1``, ``2``), so
    an overdraft on a balance of 100 was unreachable. The magnitudes come from the
    target's own seeded state -- never an invented constant -- and are offered to
    numeric parameters only, so a call is tried at and just past what the state
    actually holds.
    """
    try:
        snap = _flatten(target.snapshot(target.reset()))
    except Exception:
        return ()
    magnitudes = sorted({v for v in snap.values() if isinstance(v, int) and v > 0},
                        reverse=True)
    if not magnitudes:
        return ()
    top = magnitudes[0]
    return tuple(dict.fromkeys((top, top + 1)))


#: A composed operation can declare twenty parameters; the full product
#: is materialised never, and the grid is capped here instead.
MAX_PARAM_SETS = 64


def _param_sets(op: Any, per_param: int = 2,
                extra_values: Sequence[int] = ()) -> list[dict]:
    """A small, deterministic parameter grid for the probe and the search.

    Two declared values per parameter generate relations and keep the search
    honest; ``extra_values`` (boundaries derived from the target's own state) are
    added to numeric parameters so the search can reach a value the declared grid
    never listed. The certifier's fuller alphabet is a different tool, and a
    relation this search cannot break says nothing about the values it did not try.
    """
    names, choices = _choices(op, per_param, extra_values)
    if not names:
        return [{}]
    return [dict(zip(names, combo))
            for combo in itertools.islice(itertools.product(*choices), MAX_PARAM_SETS)]


def _choices(op: Any, per_param: int = 2,
             extra_values: Sequence[int] = ()) -> tuple[list[str], list[list[Any]]]:
    names = list(op.param_domain)
    choices: list[list[Any]] = []
    for name in names:
        values = list(op.param_domain[name])
        if values and isinstance(values[0], int):
            merged = values[:per_param]
            for extra in extra_values:
                if extra not in merged:
                    merged.append(extra)
            choices.append(merged or [0])
        else:
            choices.append(values[:per_param] or [0])
    return names, choices


def _grid_capped(op: Any, per_param: int = 2,
                 extra_values: Sequence[int] = ()) -> bool:
    """True when the declared grid is larger than the search takes.

    A composed target can carry twenty parameters on one operation, and the full
    product then runs to thousands of sets -- on Across's MulticallHandler the
    materialised list raised ``MemoryError`` before the search began. The grid is
    capped deterministically, and a capped grid means the search is incomplete,
    which is reported rather than read as "no relation breaks".
    """
    _names, choices = _choices(op, per_param, extra_values)
    total = 1
    for values in choices:
        total *= max(1, len(values))
        if total > MAX_PARAM_SETS:
            return True
    return False


def _holds(rel: Relation, before: dict, after: dict, step_actor: str = "") -> bool:
    # A relation whose declared shape does not match its family cannot be
    # falsified here; the shape defect is the gap, never a silent "clean" and
    # never a crash (a supply relation rebuilt from a NatSpec claim once lost
    # its ``parts`` and took the whole search down).
    _arity = {"nonneg": 1, "monotone": 1, "invariance": 1, "ordering": 2,
              "product": 3, "power": 3, "cross": 4, "triple": 4}
    if len(rel.fields) < _arity.get(rel.kind, 0):
        return True
    if rel.kind in ("conservation", "supply") and len(rel.parts) != 2:
        return True
    if rel.kind == "nonneg":
        return after.get(rel.fields[0], 0) >= 0
    if rel.kind == "conservation":
        left, right = rel.parts
        return (sum(before.get(k, 0) for k in left) + sum(before.get(k, 0) for k in right)
                == sum(after.get(k, 0) for k in left) + sum(after.get(k, 0) for k in right))
    if rel.kind == "supply":
        ledger, totals = rel.parts
        return (sum(after.get(k, 0) for k in ledger) - sum(before.get(k, 0) for k in ledger)
                == sum(after.get(k, 0) for k in totals)
                - sum(before.get(k, 0) for k in totals))
    if rel.kind == "funding":
        # A credit ledger may only grow by value that actually arrived in the same
        # step. Nothing arrived (no cash movement at all) means the credit was
        # manufactured, which is the class no declared invariant has to name.
        if len(rel.parts) != 2:
            return True
        ledger, cash = rel.parts
        grew = sum(after.get(k, 0) for k in ledger) - sum(before.get(k, 0) for k in ledger)
        arrived = sum(after.get(k, 0) for k in cash) - sum(before.get(k, 0) for k in cash)
        return grew <= 0 or arrived > 0
    if rel.kind == "coverage":
        # A claim ledger may never exceed the cash that backs it. Only proposed
        # when a probe proved the ledger and the cash are the same unit (a credit
        # and a debit that each moved both by the same amount), so a vault whose
        # shares are not denominated in its assets is never accused.
        if len(rel.parts) != 2:
            return True
        ledger, cash = rel.parts
        return (sum(after.get(k, 0) for k in ledger)
                <= sum(after.get(k, 0) for k in cash))
    if rel.kind == "ordering":
        a, b = rel.fields
        return after.get(a, 0) <= after.get(b, 0)
    if rel.kind == "monotone":
        delta = after.get(rel.fields[0], 0) - before.get(rel.fields[0], 0)
        return delta >= 0 if rel.sign >= 0 else delta <= 0
    if rel.kind == "invariance":
        if rel.actor and step_actor != rel.actor:
            return True
        return after.get(rel.fields[0], 0) == before.get(rel.fields[0], 0)
    if rel.kind == "linear":
        # ``parts[0]`` is the coefficient tuple; ``fields`` the three leaves. The
        # relation holds when the combination is zero on the *after* state.
        coeffs = rel.parts[0] if rel.parts else ()
        return sum(c * after.get(f, 0) for c, f in zip(coeffs, rel.fields)) == 0
    if rel.kind == "ratio":
        n, d = rel.fields
        dv = after.get(d, 0)
        return dv == 0 or after.get(n, 0) == dv * (rel.parts[0] if rel.parts else 0)
    if rel.kind == "product":
        a, b, c = rel.fields
        return after.get(a, 0) * after.get(b, 0) == after.get(c, 0)
    if rel.kind == "cross":
        a, b, c, d = rel.fields
        return after.get(a, 0) * after.get(b, 0) == after.get(c, 0) * after.get(d, 0)
    if rel.kind == "triple":
        a, b, c, d = rel.fields
        return (after.get(a, 0) * after.get(b, 0) * after.get(c, 0)
                == after.get(d, 0))
    if rel.kind == "power":
        a, b, c = rel.fields
        p, q = rel.parts if rel.parts else (1, 1)
        return after.get(a, 0) ** p * after.get(b, 0) ** q == after.get(c, 0)
    return True


def _split(field: str, actors: frozenset[str]) -> tuple[str, str | None]:
    """``balances.attacker`` -> ``("balances", "attacker")``; aggregates keep ``None``.

    The state names its own actors (the engine's snapshot is per-actor), so the
    leaf/actor split is read from the key, never from a list of field names.
    """
    head, _, tail = field.rpartition(".")
    tail = tail.split("[", 1)[0]
    if head and tail in actors:
        return head, tail
    return field, None


# --------------------------------------------------------------------------- #
# Generation
# --------------------------------------------------------------------------- #

def _probe_states(target: Target) -> list[Any]:
    """The reset state and every state one operation can reach from it.

    An operation that reverts from the reset state tells you nothing about the
    field it would move -- ``withdraw`` from a zero balance never decreases
    anything -- so a probe from reset alone proposes "never decreases" for a
    balance that is exactly designed to decrease, and the pair filter then
    reports it as a validated class. Probing the *one-hop neighbourhood* is what
    makes the proposal sound: every operation is seen from every state another
    operation can produce, so both directions of a two-way quantity are observed
    before a monotone claim is made.
    """
    origins = [target.reset()]
    seen = {_key(_flatten(target.snapshot(origins[0])))}
    combos = [(op.name, actor, params) for op in target.ops()
              for actor in op.actors for params in _param_sets(op)]
    for name, actor, params in combos:
        state = target.reset()
        try:
            target.step(state, name, actor, dict(params))
        except Exception:
            continue
        key = _key(_flatten(target.snapshot(state)))
        if key in seen:
            continue
        seen.add(key)
        origins.append(state)
    return origins


def _probe(target: Target) -> tuple[dict, dict[str, list[tuple[dict, dict, str]]],
                                    list[tuple[dict, dict, str]]]:
    """Run every operation once per actor from several states and record movement.

    Returns the baseline snapshot and, per field, the probes that moved it as
    ``(before, after, actor)``. Behaviour is the only signal used: a field is a
    quantity because it moves like one.
    """
    origins = _probe_states(target)
    baseline = _flatten(target.snapshot(origins[0]))
    moved: dict[str, list[tuple[dict, dict, str]]] = {}
    probes: list[tuple[dict, dict, str]] = []
    for origin in origins:
        start = _flatten(target.snapshot(origin))
        for op in target.ops():
            for actor in op.actors:
                for params in _param_sets(op):
                    state = copy.deepcopy(origin)
                    before = start
                    try:
                        target.step(state, op.name, actor, dict(params))
                    except Exception:
                        continue
                    after = _flatten(target.snapshot(state))
                    probes.append((before, after, actor))
                    for name in set(before) | set(after):
                        if before.get(name, 0) != after.get(name, 0):
                            moved.setdefault(name, []).append((before, after, actor))
    return baseline, moved, probes


def generate_relations(target: Target, *, cap: int = 24) -> tuple[list[Relation], str]:
    """Relations the target's behaviour suggests, with a note when capped.

    Each family is proposed only when a probe *demonstrates* its shape, and the
    shape is read from the state's own structure:

    * ``nonneg``      -- a quantity that starts at or above zero;
    * ``monotone``    -- a field no probe in any direction moved backwards;
    * ``invariance``  -- actor ``A`` never moved a field that does not name ``A``;
    * ``ordering``    -- one of an actor's own quantities started at or below
      another of the same actor's;
    * ``conservation``-- two leaf families whose *actor sums* moved oppositely,
      which is how a transfer between ledgers looks.

    A per-actor ledger paired with itself is deliberately not a conservation
    candidate: moving value between two ledgers is what a transfer *is*, so the
    relation would fire on every correct contract. Only the actor-summed form is
    proposed, and that is the accounting invariant an author actually relies on.
    """
    baseline, moved, probe_log = _probe(target)
    actors = frozenset(actor for op in target.ops() for actor in op.actors)
    relations: list[Relation] = []
    seen: set[str] = set()

    def add(rel: Relation) -> None:
        if rel.rel_id not in seen:
            seen.add(rel.rel_id)
            relations.append(rel)

    numeric = [name for name, value in baseline.items() if isinstance(value, int)]
    split = {name: _split(name, actors) for name in set(numeric) | set(moved)}
    by_leaf: dict[str, list[str]] = {}
    for name, (leaf, _actor) in split.items():
        by_leaf.setdefault(leaf, []).append(name)
    # A mapping key that is not an actor (``balances.<contract>``) still belongs
    # to the ledger its head names; reading it as a family of its own invented a
    # relation between a ledger and itself.
    for leaf in list(by_leaf):
        for name, (candidate, actor) in list(split.items()):
            if actor is not None or name == leaf or not name.startswith(leaf + "."):
                continue
            if len(by_leaf[leaf]) > 1:
                by_leaf[leaf].append(name)
                by_leaf.pop(candidate, None)
                split[name] = (leaf, name[len(leaf) + 1:])

    # nonneg: every quantity starts at or above zero.
    for name in numeric:
        if baseline[name] >= 0:
            add(Relation(f"nonneg:{name}", "nonneg", (name,),
                         f"`{name}` never goes negative"))

    # monotone: an *aggregate* every probe, from every origin, moved one way only.
    # A per-actor balance is expected to rise and fall (a withdraw returns it), so
    # "never decreases" on one is not a property an author relies on -- and
    # proposing it made the majority filter flag an ordinary withdraw.
    for name, probes in moved.items():
        if split.get(name, (name, None))[1] is not None:
            continue
        deltas = [after.get(name, 0) - before.get(name, 0)
                  for before, after, _actor in probes]
        if not deltas:
            continue
        if all(delta >= 0 for delta in deltas) and any(delta > 0 for delta in deltas):
            add(Relation(f"monotone-up:{name}", "monotone", (name,),
                         f"`{name}` never decreases", sign=1))
        elif all(delta <= 0 for delta in deltas) and any(delta < 0 for delta in deltas):
            add(Relation(f"monotone-down:{name}", "monotone", (name,),
                         f"`{name}` never increases", sign=-1))

    # invariance: actor A cannot move a field that does not name A.
    for actor in sorted(actors):
        for name, field_probes in moved.items():
            leaf, owner = split.get(name, (name, None))
            if owner == actor:
                continue
            if all(step_actor != actor for _before, _after, step_actor in field_probes):
                add(Relation(f"invariance:{actor}:{name}", "invariance", (name,),
                             f"`{actor}` never changes `{name}`", actor=actor))

    # ordering: one of an actor's quantities at or below another of the same one.
    for leaf_a, leaf_b in itertools.combinations(sorted(by_leaf), 2):
        for actor in sorted(actors):
            a = f"{leaf_a}.{actor}"
            b = f"{leaf_b}.{actor}"
            if a not in baseline or b not in baseline:
                continue
            if baseline[a] == baseline[b] or baseline[a] > baseline[b]:
                continue
            if not (moved.get(a) or moved.get(b)):
                continue
            add(Relation(f"ordering:{a}<={b}", "ordering", (a, b),
                         f"`{a}` never exceeds `{b}`"))

    # conservation: a probe that moved exactly two leaf families in opposite
    # directions is a transfer between ledgers, and the accounting invariant an
    # author relies on is that the pair is conserved. A probe that also moved an
    # aggregate is deliberately not proposed: the third ledger may be exactly
    # where the value is meant to go, so the candidate would fire on correct
    # code. That is a declared limit of this family, not a silent one.
    for before, after, _actor in probe_log:
        leaf_deltas: dict[str, int] = {}
        for leaf, keys in by_leaf.items():
            delta = (sum(after.get(k, 0) for k in keys)
                     - sum(before.get(k, 0) for k in keys))
            if delta:
                leaf_deltas[leaf] = delta
        if len(leaf_deltas) != 2:
            continue
        leaf_a, leaf_b = sorted(leaf_deltas)
        if leaf_deltas[leaf_a] * leaf_deltas[leaf_b] >= 0:
            continue
        keys_a, keys_b = tuple(by_leaf[leaf_a]), tuple(by_leaf[leaf_b])
        add(Relation(f"conservation:sum({leaf_a})+sum({leaf_b})",
                     "conservation", keys_a + keys_b,
                     f"sum(`{leaf_a}`) + sum(`{leaf_b}`) is conserved",
                     parts=(keys_a, keys_b)))

    # supply: an aggregate total that moves exactly with a ledger's sum. This is
    # the most common accounting invariant in token code (`totalSupply` equals
    # the sum of balances), and it is proposed only when every probe moved the
    # two by the *same* amount -- co-movement alone is not enough to make it a
    # property, and a frozen total beside a moving ledger is the defect.
    heads = {name.rsplit(".", 1)[0] for name in split if "." in name}
    aggregates = [name for name in baseline
                  if isinstance(baseline.get(name), int)
                  and split.get(name, (name, None))[1] is None
                  and name not in heads]
    for leaf, keys in by_leaf.items():
        if not keys or any(split.get(k, (k, None))[1] is None for k in keys):
            continue
        for total in aggregates:
            matched = 0
            sound = True
            for before, after, _actor in probe_log:
                delta_leaf = (sum(after.get(k, 0) for k in keys)
                              - sum(before.get(k, 0) for k in keys))
                delta_total = after.get(total, 0) - before.get(total, 0)
                if delta_leaf and delta_total:
                    # Both moved: they must have moved by the same amount, or the
                    # total is a scaling of the ledger rather than its sum.
                    if delta_leaf != delta_total:
                        sound = False
                        break
                    matched += 1
                # One moved alone. That is precisely what the relation tests for,
                # so it is not a reason to withhold the proposal -- withholding it
                # would let the defect mask the relation (the frozen total beside
                # a moving ledger is the bug, not evidence against the property).
            if sound and matched:
                add(Relation(f"supply:sum({leaf})~{total}", "supply",
                             tuple(keys) + (total,),
                             f"`{total}` moves exactly with sum(`{leaf}`)",
                             parts=(tuple(keys), (total,))))

    # liveness: an operation that was available must stay available. The
    # relation is over the *operation*, so it cannot be generated from a probe --
    # a probe only ever sees one transition -- and it is evaluated on the search
    # graph (see ``discover``) rather than per edge.
    for op in target.ops():
        add(Relation(f"liveness:{op.name}", "liveness", (op.name,),
                     f"`{op.name}` stays available once it was available"))

    # funding (structural): a credit ledger may only grow by value that actually
    # arrived. The oracle is the code's own accounting shape -- a ledger some
    # operation credits, beside the cash that is meant to fund it -- so this
    # family needs no twin, no peer and no incident. It is the same pattern the
    # source model's ``outflow`` rule uses: the claim comes from what the code
    # is, and the search falsifies it. Narrow on purpose: only a step that grew
    # the ledger while *nothing at all* arrived is a violation, so a correct
    # contract that mints shares against assets (shares != assets) is never
    # accused.
    cash_leaves = {leaf for leaf in by_leaf
                   if leaf.endswith("__balance__") or leaf == "__balance__"}
    for leaf, keys in by_leaf.items():
        if leaf in cash_leaves or not keys:
            continue
        # A per-actor cash ledger is cash, not credit: paying a claimant grows it
        # while the contract's balance falls, which is what a payout *is*. Reading
        # it as an unfunded credit accused a correct vault on its own withdraw.
        if "__ether__" in leaf or "__balance__" in leaf:
            continue
        # A ledger is a per-key family (mapping entries), not a bare scalar.
        if all(split.get(k, (k, None))[1] is None for k in keys):
            continue
        for cash_leaf in sorted(cash_leaves):
            cash_keys = tuple(by_leaf[cash_leaf])
            # Only propose when some probe actually grew the ledger: a ledger
            # nothing credits has no funding question to ask.
            if not any(sum(after.get(k, 0) for k in keys)
                       - sum(before.get(k, 0) for k in keys) > 0
                       for before, after, _a in probe_log):
                continue
            add(Relation(f"funding:{leaf}", "funding",
                         tuple(keys) + cash_keys,
                         f"`{leaf}` grows only when the cash that funds it arrives",
                         parts=(tuple(keys), cash_keys), structural=True))

    # coverage (structural): a claim ledger may never exceed the cash backing it.
    # Proposed only when a probe *proved the unit*: one step credited the ledger
    # and moved the cash by the same amount, and another debited both by the same
    # amount. That is what separates a cash-denominated claim ledger (deposits)
    # from a ledger in a different unit (shares against assets), and it is the
    # difference between a sound family and one that accuses every vault.
    for leaf, keys in by_leaf.items():
        if leaf in cash_leaves or not keys:
            continue
        if "__ether__" in leaf or "__balance__" in leaf:
            continue
        if all(split.get(k, (k, None))[1] is None for k in keys):
            continue
        for cash_leaf in sorted(cash_leaves):
            cash_keys = tuple(by_leaf[cash_leaf])
            credited = debited = False
            for before, after, _a in probe_log:
                d_ledger = (sum(after.get(k, 0) for k in keys)
                            - sum(before.get(k, 0) for k in keys))
                d_cash = (sum(after.get(k, 0) for k in cash_keys)
                          - sum(before.get(k, 0) for k in cash_keys))
                if d_ledger and d_ledger == d_cash:
                    credited = credited or d_ledger > 0
                    debited = debited or d_ledger < 0
            if credited and debited:
                add(Relation(f"coverage:{leaf}", "coverage",
                             tuple(keys) + cash_keys,
                             f"`{leaf}` never exceeds the cash backing it",
                             parts=(tuple(keys), cash_keys), structural=True))

    note = ""
    if len(relations) > cap:
        by_kind = {kind: [r for r in relations if r.kind == kind] for kind in KINDS}
        kept: list[Relation] = []
        for kind in KINDS:
            kept.extend(by_kind[kind][:max(1, cap // len(KINDS))])
        relations = kept[:cap]
        note = (f"generated relations capped at {cap}: "
                f"{len(seen) - len(relations)} candidate(s) not searched")
    return relations, note


# --------------------------------------------------------------------------- #
# Search
# --------------------------------------------------------------------------- #

def _key(snapshot: dict) -> tuple:
    return tuple(sorted(snapshot.items()))


def _liveness(edges: Iterable[tuple[tuple, tuple, str]],
              paths: dict[tuple, tuple],
              expanded: set[tuple]) -> dict[str, tuple]:
    """Operations that were available and became permanently unavailable.

    A bounded graph property, not an edge property: the question is whether an
    operation that *did* apply somewhere can still apply anywhere reachable from
    a state it no longer applies in. ``good`` is every state from which an
    admitting state is reachable (reverse reachability), and a dead end is a
    state reachable *after* the operation worked that is not in ``good``.

    The bound is the graph, so a dead end is reported with it: "no continuation
    within the explored graph admits it again" is not "never again".

    Only an *expanded* state can be a dead end. A state the search stopped at
    (the depth or budget frontier) has no successors recorded, so reading its
    emptiness as "nothing admits the operation" would make every frontier leaf a
    false dead end -- and a truncated search is not evaluated at all.
    """
    succ: dict[tuple, set] = {}
    admitting: dict[tuple, set[str]] = {}
    for parent, child, op_name in edges:
        succ.setdefault(parent, set()).add(child)
        admitting.setdefault(parent, set()).add(op_name)

    out: dict[str, tuple] = {}
    for op_name in {name for names in admitting.values() for name in names}:
        roots = [key for key, names in admitting.items() if op_name in names]
        if not roots:
            continue
        good: set = set(roots)
        work = list(roots)
        while work:  # states that can still reach an admitting state
            key = work.pop()
            for parent in (p for p, children in succ.items() if key in children):
                if parent not in good:
                    good.add(parent)
                    work.append(parent)
        forward: set = set(roots)
        work = list(roots)
        while work:  # states reachable once the operation has worked
            key = work.pop()
            for child in succ.get(key, ()):
                if child not in forward:
                    forward.add(child)
                    work.append(child)
        dead = [key for key in forward if key not in good and key in expanded]
        if dead:
            key = min(dead, key=lambda k: len(paths.get(k, ())))
            out[op_name] = (paths.get(key, ()), key)
    return out


def _declared_covers(target: Target, state: Any) -> bool:
    """True when a *declared* invariant already fails on this state."""
    for inv in target.invariants():
        try:
            if inv.evaluate(state) is False:
                return True
        except Exception:
            continue
    return False


def _search(target: Target, relations: list[Relation], combos: list[tuple],
            max_depth: int, max_states: int) -> tuple[dict, set, dict, set, int, bool]:
    """One breadth-first-style walk over ``combos`` recording the first break each
    relation sees, with the full parameter-carrying witness (``steps``)."""
    violations: dict[str, tuple] = {}
    edges: set[tuple[tuple, tuple, str]] = set()
    paths: dict[tuple, tuple] = {}
    expanded: set[tuple] = set()
    root = target.reset()
    root_snap = _flatten(target.snapshot(root))
    paths[_key(root_snap)] = ()
    seen = {_key(root_snap)}
    frontier: list[tuple[Any, dict, tuple, tuple]] = [(root, root_snap, (), ())]
    states = 0
    while frontier and states < max_states:
        state, snap, path, full = frontier.pop()
        if len(path) >= max_depth:
            continue
        expanded.add(_key(snap))
        for op_name, actor, params in combos:
            try:
                child = copy.deepcopy(state)
                target.step(child, op_name, actor, dict(params))
            except MemoryError:
                # An exhausted heap is a bound the search hit, not a verdict:
                # a composed target's state is large and the frontier holds one
                # per explored state.
                return violations, edges, paths, expanded, states, True
            except Exception:
                continue
            after = _flatten(target.snapshot(child))
            seq = path + ((op_name, actor),)
            full_seq = full + ({"action": op_name, "actor": actor,
                                "params": dict(params)},)
            for rel in relations:
                if rel.kind == "liveness" or rel.rel_id in violations:
                    continue
                if not _holds(rel, snap, after, actor):
                    violations[rel.rel_id] = (seq, full_seq, snap, after, child)
            key = _key(after)
            edges.add((_key(snap), key, op_name))
            if key in seen:
                continue
            paths.setdefault(key, seq)
            seen.add(key)
            states += 1
            frontier.append((child, after, seq, full_seq))
    truncated = bool(frontier) and states >= max_states
    return violations, edges, paths, expanded, states, truncated


def discover(target: Target, *, max_depth: int = 3, max_states: int = 20_000,
             cap: int = 24, per_param: int = 2,
             relations: Optional[list[Relation]] = None) -> RelationReport:
    """Generate the target's relations and search for a sequence that breaks one.

    ``relations`` supplies a pre-generated set (the peer differential shares one
    union across implementations of the same interface), so every member is
    judged against the same properties. The search runs once over the declared
    parameter grid; only when that grid breaks nothing does it retry with
    boundary values read from the target's own state, so an overdraft on a
    balance of 100 is reachable without changing any existing result.
    """
    name = getattr(target, "name", "target")
    if relations is None:
        relations, note = generate_relations(target, cap=cap)
    else:
        note = ""
    report = RelationReport(target=name, max_depth=max_depth, budget=max_states,
                            generated=len(relations), generation_cap=cap, note=note)
    if not relations:
        report.note = (note + "; " if note else "") + \
            "no relation could be generated from this target's behaviour"
        return report

    ops = target.ops()
    grid_capped = any(_grid_capped(op, per_param) for op in ops)
    combos = [(op.name, actor, dict(params))
              for op in ops for actor in op.actors
              for params in _param_sets(op, per_param)]
    violations, edges, paths, expanded, states, truncated = _search(
        target, relations, combos, max_depth, max_states)
    extra = _boundary_values(target)
    if not violations and extra:
        wide = [(op.name, actor, dict(params))
                for op in ops for actor in op.actors
                for params in _param_sets(op, per_param, extra)]
        wide_result = _search(target, relations, wide, max_depth, max_states)
        if wide_result[0]:
            violations, edges, paths, expanded, states, truncated = wide_result

    report.states_explored = states
    # A capped parameter grid is a truncation of the search, not a clean sweep:
    # the liveness graph would be read from a grid the run never finished.
    report.truncated = truncated or grid_capped
    dead_ends = {} if report.truncated else _liveness(edges, paths, expanded)
    for rel in relations:
        if rel.kind == "liveness":
            dead = dead_ends.get(rel.fields[0])
            if dead is None:
                report.verdicts.append(RelationVerdict(rel, "HOLDS"))
            else:
                sequence, key = dead
                report.verdicts.append(RelationVerdict(
                    rel, "CANDIDATE", sequence=sequence,
                    detail=(f"no continuation within the explored {states}-state "
                            f"graph admits `{rel.fields[0]}` again"),
                ))
            continue
        found = violations.get(rel.rel_id)
        if found is None:
            report.verdicts.append(RelationVerdict(rel, "HOLDS"))
            continue
        seq, full_seq, before, after, state = found
        report.verdicts.append(RelationVerdict(
            rel, "CANDIDATE", sequence=seq, steps=full_seq,
            before={k: before.get(k) for k in rel.fields},
            after={k: after.get(k) for k in rel.fields},
            declared_covered=_declared_covers(target, state),
            detail=("the target's own invariant set also fails here"
                    if _declared_covers(target, state)
                    else "no declared invariant fails here: the model did not express this"),
        ))
    if report.truncated:
        report.note = (report.note + "; " if report.note else "") + \
            f"search truncated at the {max_states}-state budget; liveness not evaluated"
    return report


def _pair_members(kind_or_name: str) -> tuple[str, str]:
    """Resolve a pair by kind or by either member's name."""
    from ..invariants.registry import TARGET_SPECS, differential_pairs

    by_name = {spec.name: spec for spec in TARGET_SPECS}
    for vuln, control in differential_pairs():
        if kind_or_name in (vuln, control) or by_name[vuln].kind == kind_or_name:
            return vuln, control
    raise KeyError(f"unknown pair: {kind_or_name} "
                   f"(known kinds: {sorted({spec.kind for spec in TARGET_SPECS})})")


def discover_pair(kind_or_name: str, *, max_depth: int = 3,
                  max_states: int = 20_000, cap: int = 24) -> PairReport:
    """Run both members of a differential pair and keep the relations only one breaks."""
    from ..invariants.registry import TARGET_SPECS, differential_pairs, make_target

    by_name = {spec.name: spec for spec in TARGET_SPECS}
    match = None
    for vuln, control in differential_pairs():
        if kind_or_name in (vuln, control) or by_name[vuln].kind == kind_or_name:
            match = (vuln, control)
            break
    if match is None:
        raise KeyError(f"unknown pair: {kind_or_name} "
                       f"(known kinds: {sorted({spec.kind for spec in TARGET_SPECS})})")
    vuln_name, control_name = match
    left = discover(make_target(vuln_name), max_depth=max_depth,
                    max_states=max_states, cap=cap)
    right = discover(make_target(control_name), max_depth=max_depth,
                     max_states=max_states, cap=cap)
    control_status = {(v.relation.kind, v.relation.fields): v.status
                      for v in right.verdicts}
    report = PairReport(kind=by_name[vuln_name].kind,
                        vulnerable=vuln_name, control=control_name)
    for verdict in left.verdicts:
        key = (verdict.relation.kind, verdict.relation.fields)
        other = control_status.get(key)
        if verdict.status == "CANDIDATE" and other == "HOLDS":
            status = "VALIDATED"
        elif verdict.status == "CANDIDATE" and other == "CANDIDATE":
            status = "CONTROL_ALSO_BREAKS"
        elif verdict.status == "CANDIDATE":
            status = "VULNERABLE_ONLY"
        elif other == "CANDIDATE":
            status = "CONTROL_ONLY"
        else:
            status = "NOT_FOUND"
        entry = verdict.to_dict()
        entry["status"] = status
        entry["control_status"] = other or "NOT_GENERATED"
        report.verdicts.append(entry)
    return report


@dataclass
class PeerReport:
    """Several implementations of one interface, judged against one relation set.

    This is the oracle a write-up would otherwise supply. A relation is proposed
    from the *union* of every member's behaviour, so a field one implementation
    legitimately moves both ways is not proposed as monotone for anyone; a
    relation that holds for every member but one makes that member the odd one
    out, and no catalogue, control or disclosure is needed to say so.
    """

    kind: str
    members: list[str] = field(default_factory=list)
    relations: int = 0
    verdicts: list[dict] = field(default_factory=list)
    states: dict[str, int] = field(default_factory=dict)

    def divergent(self) -> list[dict]:
        return [v for v in self.verdicts if v["status"] == "DIVERGENT"]

    def to_dict(self) -> dict:
        return {"kind": self.kind, "members": list(self.members),
                "relations": self.relations, "states": dict(self.states),
                "verdicts": list(self.verdicts),
                "divergent": [v["relation"]["rel_id"] for v in self.divergent()]}


def discover_peers(kind: str, *, max_depth: int = 2, max_states: int = 3_000,
                   cap: int = 24) -> PeerReport:
    """Compare every implementation of ``kind`` against the union of their relations.

    A relation that every member holds but one is ``DIVERGENT`` for that member:
    the shape is named by the relation, the reference is the majority, and the
    lead exists before anybody writes it up. A relation every member holds is
    ``CONSISTENT``; one no member holds was never a property and is ``REFUTED``.
    """
    from ..invariants.registry import TARGET_SPECS, make_target

    members = [spec.name for spec in TARGET_SPECS if spec.kind == kind]
    if len(members) < 2:
        raise KeyError(f"kind {kind!r} has {len(members)} member(s): a peer "
                       "differential needs at least two implementations")
    union: dict[str, Relation] = {}
    for name in members:
        try:
            proposed, _note = generate_relations(make_target(name), cap=cap)
        except Exception:
            continue
        for relation in proposed:
            union.setdefault(relation.rel_id, relation)
    shared = list(union.values())[:cap]
    report = PeerReport(kind=kind, members=members, relations=len(shared))
    outcomes: dict[str, dict[str, dict]] = {}
    for name in members:
        try:
            found = discover(make_target(name), max_depth=max_depth,
                             max_states=max_states, relations=shared)
        except Exception as exc:
            report.states[name] = 0
            outcomes[name] = {"__error__": {"status": "ERROR", "detail": str(exc)}}
            continue
        report.states[name] = found.states_explored
        outcomes[name] = {v.relation.rel_id: v.to_dict() for v in found.verdicts}
    for relation in shared:
        statuses = {name: outcomes[name].get(relation.rel_id, {}).get("status", "UNREACHED")
                    for name in members}
        breaking = [name for name, status in statuses.items() if status == "CANDIDATE"]
        holding = [name for name, status in statuses.items() if status == "HOLDS"]
        if breaking and holding:
            status = "DIVERGENT"
        elif breaking:
            status = "REFUTED"
        else:
            status = "CONSISTENT"
        report.verdicts.append({
            "status": status,
            "relation": relation.to_dict(),
            "breaking": breaking,
            "holding": holding,
            "statuses": statuses,
            "witnesses": {name: outcomes[name].get(relation.rel_id, {}).get("sequence", [])
                          for name in breaking},
        })
    return report


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def render(report: RelationReport | PairReport | PeerReport) -> str:
    if isinstance(report, PeerReport):
        lines = [f"relations: peers of {report.kind} "
                 f"({len(report.members)} implementation(s), "
                 f"{report.relations} shared relation(s))"]
        for entry in report.verdicts:
            rel = entry["relation"]
            line = f"  {entry['status']:<11} {rel['kind']:<13} {rel['title']}"
            if entry["status"] == "DIVERGENT":
                line += f"  breaks: {', '.join(entry['breaking'])}"
                for name in entry["breaking"]:
                    seq = entry["witnesses"].get(name) or []
                    if seq:
                        line += f" [{name}: " + " -> ".join(
                            f"{actor}:{op}" for op, actor in seq) + "]"
                        break
            lines.append(line)
        lines.append(f"  {len(report.divergent())} divergent relation(s); "
                     "the reference is the majority, never a write-up; "
                     "a bounded miss is not a clean target")
        return "\n".join(lines)
    if isinstance(report, PairReport):
        lines = [f"relations: pair {report.vulnerable} / {report.control} "
                 f"({report.kind})"]
        for entry in report.verdicts:
            rel = entry["relation"]
            line = f"  {entry['status']:<20} {rel['kind']:<13} {rel['title']}"
            if entry["status"] == "VALIDATED":
                seq = " -> ".join(f"{actor}:{op}" for op, actor in entry["sequence"])
                line += f"  [{seq}]"
                if entry.get("beyond_declared"):
                    line += "  (beyond the declared invariants)"
            lines.append(line)
        lines.append(f"  {len(report.validated)} validated relation(s); "
                     f"{len(report.beyond_declared)} beyond the declared set")
        return "\n".join(lines)

    lines = [f"relations: {report.target} "
             f"(depth {report.max_depth}, {report.states_explored} state(s), "
             f"{report.generated} relation(s))"]
    for verdict in report.verdicts:
        rel = verdict.relation
        line = f"  {verdict.status:<11} {rel.kind:<13} {rel.title}"
        if verdict.status == "CANDIDATE":
            seq = " -> ".join(f"{actor}:{op}" for op, actor in verdict.sequence)
            line += f"  [{seq}]"
            if verdict.beyond_declared:
                line += "  (beyond the declared invariants)"
        lines.append(line)
    if report.note:
        lines.append(f"  note: {report.note}")
    lines.append(f"  {len(report.candidates)} candidate(s); "
                 f"{len(report.beyond_declared)} beyond the declared set; "
                 "a bounded miss is not a clean target")
    return "\n".join(lines)
