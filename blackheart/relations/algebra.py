"""Derive the target's own linear invariants and let the search falsify them.

The seven fixed relation families are a catalogue. A protocol also relies on its
own *arithmetic* -- a scalar total that equals two others (``total == pending +
settled``), a reserve that is the sum of two ledgers. Those are linear relations
the code depends on and no family names. This searches the *observed* states for
a linear combination that holds on every probe, so the target's own algebra
proposes the class, then :func:`blackheart.relations.discover.discover` breaks it.

A relation is generated from observed behaviour, never from a name, so a class
nobody wrote down is still in the space. A relation is a lead about the model,
never a finding; a bounded search that breaks nothing is "not found within
budget", never clean.
"""

from __future__ import annotations

import itertools
from typing import Any

from .discover import Relation, _probe

#: How many moving numeric fields a linear candidate may range over. A protocol's
#: arithmetic is usually over a handful of aggregates; a wider surface is capped so
#: the search stays bounded (the cap travels in the note, never silent).
MAX_FIELDS = 6
#: A real invariant holds on most observed transitions; the minority it breaks on
#: is the defect. A zero-state coincidence breaks on most, so this threshold keeps
#: it out without the defect masking the relation it exposes.
MIN_HOLD_FRACTION = 0.6
#: The coefficient pattern tried: ``(1, 1, -1)`` is ``a + b == c``, the sum a
#: ledger actually relies on. Difference relations (``a - b == c``) are deliberately
#: *not* proposed: on sparse observed states a difference coincides with a sum
#: often enough to make it noise, while a real accounting invariant is a sum.
_PATTERNS: tuple[tuple[int, int, int], ...] = ((1, 1, -1),)


def _linear_holds(coeffs: tuple[int, ...], fields: tuple[str, ...], state: dict) -> bool:
    return sum(c * int(state.get(f, 0)) for c, f in zip(coeffs, fields)) == 0


def derive_algebraic_relations(target: Any, *, cap: int = 24,
                               max_fields: int = MAX_FIELDS) -> tuple[list[Relation], str]:
    """Algebraic invariants the target's behaviour satisfies on the observed states.

    Three families, all from the model's numeric state (so universal across
    languages), each falsified by the bounded search afterwards:

    * ``linear``  -- the most-held sum ``a + b == c`` per unordered triple (the real
      invariant holds on more transitions than a zero-state coincidence);
    * ``ratio``   -- a fixed integer ratio ``n == d * k`` across every non-zero state;
    * ``product`` -- the constant product ``a * b == c`` (an AMM's ``x*y == k``) across
      every state where both reserves are non-zero.

    The minority a relation breaks on is the defect the search then confirms; a
    relation that already breaks on the observed states is not proposed (the
    coincidence filter). A relation is a lead about the model, never a finding.
    """
    baseline, _moved, probes = _probe(target)
    states = [baseline] + [after for _before, after, _actor in probes]
    numeric = [n for n, v in baseline.items() if isinstance(v, int)]
    fields = numeric[:max_fields]
    total = max(1, len(states))
    relations: list[Relation] = []
    seen: set[str] = set()

    # linear: keep the most-held sum per unordered triple.
    best: dict[frozenset, tuple[int, tuple[str, str], str]] = {}
    for a, b in itertools.permutations(fields, 2):
        parts = tuple(sorted((a, b)))
        for c in fields:
            if c in parts:
                continue
            holds = sum(1 for s in states
                        if s.get(a, 0) + s.get(b, 0) == s.get(c, 0))
            if holds < MIN_HOLD_FRACTION * total:
                continue
            key = frozenset((a, b, c))
            if key not in best or holds > best[key][0]:
                best[key] = (holds, parts, c)
    for _holds, parts, target_field in sorted(best.values(), key=lambda v: -v[0]):
        rel_id = f"linear:{parts[0]}+{parts[1]}=={target_field}"
        seen.add(rel_id)
        relations.append(Relation(
            rel_id, "linear", (parts[0], parts[1], target_field),
            f"`{parts[0]}` + `{parts[1]}` == `{target_field}`", parts=((1, 1, -1),)))

    # ratio: n == d * k for a single integer k over every non-zero observed state.
    for n, d in itertools.permutations(fields, 2):
        ks: set[int] = set()
        tested = 0
        ok = True
        for s in states:
            dv = s.get(d, 0)
            if dv == 0:
                continue
            nv = s.get(n, 0)
            if nv % dv != 0:
                ok = False
                break
            ks.add(nv // dv)
            tested += 1
        if not ok or tested < 2 or len(ks) != 1:
            continue
        k = next(iter(ks))
        if k <= 1:  # k==1 coincides with a sum; k==0 is vacuous
            continue
        if not any(s.get(n, 0) != 0 and s.get(d, 0) != 0 for s in states):
            continue
        rel_id = f"ratio:{n}=={d}*{k}"
        if rel_id in seen:
            continue
        seen.add(rel_id)
        relations.append(Relation(rel_id, "ratio", (n, d),
                                 f"`{n}` == `{d}` * {k}", parts=(k,)))

    # product: a * b == c over every observed state where both factors are non-zero.
    product_seen: set[tuple[frozenset, str]] = set()
    for a, b, c in itertools.permutations(fields, 3):
        tested = 0
        ok = True
        for s in states:
            av = s.get(a, 0)
            bv = s.get(b, 0)
            if av == 0 or bv == 0:
                continue
            tested += 1
            if av * bv != s.get(c, 0):
                ok = False
                break
        if not ok or tested == 0:
            continue
        pkey = (frozenset((a, b)), c)
        if pkey in product_seen:  # factors commute: a*b == b*a, propose once
            continue
        product_seen.add(pkey)
        parts = tuple(sorted((a, b)))
        rel_id = f"product:{parts[0]}*{parts[1]}=={c}"
        if rel_id in seen:
            continue
        seen.add(rel_id)
        relations.append(Relation(rel_id, "product", (parts[0], parts[1], c),
                                 f"`{parts[0]}` * `{parts[1]}` == `{c}`"))

    note = ""
    if len(relations) > cap:
        note = f"algebraic relations capped at {cap}: {len(relations) - cap} not searched"
        relations = relations[:cap]
    return relations, note


__all__ = ["ALGEBRAIC_KINDS", "MAX_FIELDS", "derive_algebraic_relations"]

#: The relation kinds this module produces, beyond :data:`discover.KINDS`.
ALGEBRAIC_KINDS = ("linear",)
