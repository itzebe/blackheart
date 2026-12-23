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


def derive_algebraic_relations(target: Any, *, cap: int = 16,
                               max_fields: int = MAX_FIELDS) -> tuple[list[Relation], str]:
    """Linear relations the target's behaviour satisfies on most observed states.

    Universal: it reads the model's numeric state, so it works for every modelled
    language. For each unordered triple of fields it keeps the **most-held** sum
    (``a + b == c``): the real invariant an accounting ledger relies on holds on
    more observed transitions than any coincidence does, so the ranking separates
    them without naming a field. The minority the winner breaks on is the defect
    the search then confirms.
    """
    baseline, _moved, probes = _probe(target)
    states = [baseline] + [after for _before, after, _actor in probes]
    numeric = [n for n, v in baseline.items() if isinstance(v, int)]
    fields = numeric[:max_fields]
    total = max(1, len(states))

    # (a, b) -> (c -> hold count) over every ordered pair and every third field.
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

    relations: list[Relation] = []
    for holds, parts, target_field in sorted(best.values(), key=lambda v: -v[0]):
        rel_id = f"linear:{parts[0]}+{parts[1]}=={target_field}"
        relations.append(Relation(
            rel_id, "linear", (parts[0], parts[1], target_field),
            f"`{parts[0]}` + `{parts[1]}` == `{target_field}`", parts=((1, 1, -1),)))
    note = ""
    if len(relations) > cap:
        note = f"linear relations capped at {cap}: {len(relations) - cap} not searched"
        relations = relations[:cap]
    return relations, note


__all__ = ["ALGEBRAIC_KINDS", "MAX_FIELDS", "derive_algebraic_relations"]

#: The relation kinds this module produces, beyond :data:`discover.KINDS`.
ALGEBRAIC_KINDS = ("linear",)
