"""Derive a target's own state algebra, then falsify it.

The known-bug catalogue is a lagging indicator: a class reaches it only after
someone writes it up. This package does not read the catalogue. It reads the
*state* of a target, generates the relations an author relies on without naming
them, and asks the bounded search to break each one:

* ``conservation`` -- two quantities that move in opposite directions sum to a
  constant (the accounting family);
* ``ordering``     -- one quantity never exceeds another (the backing family);
* ``monotone``     -- a counter only moves one way (the replay family);
* ``invariance``   -- an unprivileged actor never changes a field (the
  authorization family);
* ``nonneg``       -- a quantity never goes negative (the underflow family).

A relation is generated from observed behaviour, never from a name, so a class
nobody has written down is still in the space. A relation the target's own
declared invariants do not express, and that an unprivileged sequence breaks, is
a **class candidate**: the relation itself is the class definition.

A relation is a lead about the model, never a finding. A bounded search that
breaks nothing is ``not found within budget``, never clean.
"""

from .discover import (
    CATALOGUE,
    KINDS,
    PairReport,
    Relation,
    RelationReport,
    RelationVerdict,
    discover,
    discover_pair,
    generate_relations,
    render,
)

__all__ = [
    "investigate",
    "CATALOGUE",
    "KINDS",
    "PairReport",
    "Relation",
    "RelationReport",
    "RelationVerdict",
    "discover",
    "discover_pair",
    "generate_relations",
    "render",
]
from .unnamed import investigate, render as render_unnamed
