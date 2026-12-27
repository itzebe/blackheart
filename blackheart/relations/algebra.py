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

from .discover import Relation, _probe, _probe_states, _flatten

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


def _diverse_states(target: Any) -> list[dict]:
    """Each operation applied from reset with every parameter at its domain maximum.

    A real relation survives the large distinct values; a coincidence on the small
    [0,1,2] grid does not, so deriving strictly over these states separates them.
    """
    out: list[dict] = []
    for op in target.ops():
        names = list(op.param_domain)
        actor = next(iter(op.actors), "")
        combos: list[dict] = []
        if names:
            combos.append({n: list(op.param_domain[n])[-1] for n in names})
            # one-hot: this parameter at its maximum, the rest at 1, so an asymmetric
            # relation (x**2 * y) is separated from its mirror (x * y**2).
            for hot in names:
                combos.append({n: (list(op.param_domain[n])[-1] if n == hot else 1)
                               for n in names})
        else:
            combos.append({})
        for params in combos:
            state = target.reset()
            try:
                target.step(state, op.name, actor, dict(params))
            except Exception:
                continue
            out.append(_flatten(state))
    return out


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
    # The one-hop neighbourhood plus a *diverse* state (every op at its domain's
    # maximum): a real relation holds there, a coincidence on the small [0,1,2]
    # values breaks there, and the search is left to find the deeper break.
    strict_states = [_flatten(s) for s in _probe_states(target)]
    strict_states.extend(_diverse_states(target))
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

    # The sums already kept, so a 1:1 ratio they imply is not re-proposed.
    linear_pairs = {(target_field, frozenset(parts)) for _, parts, target_field in best.values()}

    # ratio: n == d * k for a single integer k over every non-zero observed state.
    ratio_seen: set[frozenset] = set()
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
        if k == 0:  # k==0 is vacuous
            continue
        if k == 1 and any(t == n and d in parts for t, parts in linear_pairs):
            # A 1:1 ratio `n == d` is exactly `n == d + 0`, which the sum already
            # covers when its other term is zero -- proposing it fired on guarded
            # twins. A real 1:1 rate over fields no sum relates is still proposed.
            continue
        if not any(s.get(n, 0) != 0 and s.get(d, 0) != 0 for s in states):
            continue
        ratio_key = frozenset((n, d))  # n==d*k and d==n*k are the same rate
        rel_id = f"ratio:{n}=={d}*{k}"
        if rel_id in seen or ratio_key in ratio_seen:
            continue
        ratio_seen.add(ratio_key)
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

    # cross-product (higher degree): a * b == c * d on every state where all four
    # factors are non-zero -- a V2-style x*y == k*u / reserveA*reserveB == shares*price,
    # which no linear/ratio/product relation expresses.
    cross_seen: set[tuple] = set()
    for a, b, c, d in itertools.permutations(fields, 4):
        pair1 = frozenset((a, b))
        pair2 = frozenset((c, d))
        if len(pair1) < 2 or len(pair2) < 2 or pair1 == pair2 or len(pair1 | pair2) != 4:
            continue
        tested = 0
        holds = 0
        for s in states:
            av, bv, cv, dv = s.get(a, 0), s.get(b, 0), s.get(c, 0), s.get(d, 0)
            if not (av and bv and cv and dv):
                continue
            tested += 1
            if av * bv == cv * dv:
                holds += 1
        # Majority, like the sum: the cross holds on most transitions and breaks on
        # the minority that is the defect.
        if tested == 0 or holds < MIN_HOLD_FRACTION * tested:
            continue
        p1 = tuple(sorted(pair1))
        p2 = tuple(sorted(pair2))
        ckey = tuple(sorted((p1, p2)))
        if ckey in cross_seen:  # a*b == c*d and c*d == a*b are one relation
            continue
        cross_seen.add(ckey)
        rel_id = f"cross:{p1[0]}*{p1[1]}=={p2[0]}*{p2[1]}"
        if rel_id in seen:
            continue
        seen.add(rel_id)
        relations.append(Relation(rel_id, "cross", (p1[0], p1[1], p2[0], p2[1]),
                                 f"`{p1[0]}` * `{p1[1]}` == `{p2[0]}` * `{p2[1]}`"))

    # triple product (degree 3): a * b * c == d on the one-hop + diverse states -- a
    # three-token pool's x*y*z == k, which no product/cross relation expresses.
    triple_seen: set[tuple] = set()
    for a, b, c, d in itertools.permutations(fields, 4):
        tr = frozenset((a, b, c))
        if len(tr) < 3 or d in tr:
            continue
        tested = 0
        ok = True
        for s in strict_states:
            av, bv, cv = s.get(a, 0), s.get(b, 0), s.get(c, 0)
            if not (av and bv and cv):
                continue
            tested += 1
            if av * bv * cv != s.get(d, 0):
                ok = False
                break
        if not ok or tested == 0:
            continue
        tf = tuple(sorted(tr))
        tkey = (tf, d)
        if tkey in triple_seen:
            continue
        triple_seen.add(tkey)
        rel_id = f"triple:{tf[0]}*{tf[1]}*{tf[2]}=={d}"
        if rel_id in seen:
            continue
        seen.add(rel_id)
        relations.append(Relation(rel_id, "triple", (tf[0], tf[1], tf[2], d),
                                 f"`{tf[0]}` * `{tf[1]}` * `{tf[2]}` == `{d}`"))

    # weighted power (Balancer): a**p * b**q == c for small integer exponents, a class
    # no product/cross/triple expresses (a 80/20 pool is x**4 * y == k).
    power_seen: set[tuple] = set()
    for a, b in itertools.permutations(fields, 2):
        for c in fields:
            if c in (a, b):
                continue
            for p in (1, 2, 3, 4):
                for q in (1, 2, 3, 4):
                    if (p, q) == (1, 1):  # the product already covers x*y == k
                        continue
                    tested = 0
                    ok = True
                    for s in strict_states:
                        av, bv = s.get(a, 0), s.get(b, 0)
                        if not av or not bv:
                            continue
                        tested += 1
                        if av ** p * bv ** q != s.get(c, 0):
                            ok = False
                            break
                    if not ok or tested == 0:
                        continue
                    # canonical: x**2*y and y**1*x**2 are one relation
                    wkey = (tuple(sorted(((a, p), (b, q)))), c)
                    if wkey in power_seen:
                        continue
                    power_seen.add(wkey)
                    rel_id = f"power:{a}^{p}*{b}^{q}=={c}"
                    if rel_id in seen:
                        continue
                    seen.add(rel_id)
                    relations.append(Relation(rel_id, "power", (a, b, c),
                                             f"`{a}`^{p} * `{b}`^{q} == `{c}`",
                                             parts=(p, q)))

    # A higher-degree relation supersedes a product/cross/triple over a subset of its
    # fields: a three-token pool derives x*y*z==k, not the coincidental x*y==k*z, and a
    # weighted pool derives x**2*y==k, not the coincidental x*y==k.
    def _degree(kind: str) -> int:
        return {"linear": 1, "ratio": 1, "product": 2, "cross": 2,
                "triple": 3, "power": 4}.get(kind, 1)

    kept = []
    for r in relations:
        rf = set(r.fields)
        if any(_degree(o.kind) > _degree(r.kind) and rf <= set(o.fields)
               for o in relations if o is not r):
            continue
        kept.append(r)
    relations = kept

    note = ""
    if len(relations) > cap:
        note = f"algebraic relations capped at {cap}: {len(relations) - cap} not searched"
        relations = relations[:cap]
    return relations, note


__all__ = ["ALGEBRAIC_KINDS", "MAX_FIELDS", "derive_algebraic_relations"]

#: The relation kinds this module produces, beyond :data:`discover.KINDS`.
ALGEBRAIC_KINDS = ("linear",)
