"""Metamorphic equivalence engine -- find value leaks without an oracle.

Every other search in BLACKHEART needs a property to break: a hand-written
invariant, a guarded twin, a bug class, a corpus case. This engine needs none of
those. It uses the developer's own unstated assumptions -- that splitting a call
does not change its outcome, that a round trip returns what it took, that two
equal independent calls do not depend on which goes first -- and falsifies each
one by comparing two executions of the *same* target.

The value is that it finds a class the invariant catalogue cannot express: a
*relative* bug. There is no single sequence that breaks a conservation law; the
defect is that one sequence is strictly better than another sequence that should
have been identical. A rounding direction, a per-call threshold and a first-mover
advantage are all that shape, and none of them is a "violated invariant" until
you compare two runs.

It is universal by construction: it reads only the ``Target`` protocol every
model implements, so the same relations run on a Solidity composition, a
Substrate pallet, an Anchor program, a JS/TS or Python token, and a Cosmos chain
model. It adds no new search -- it composes ``Target``, ``AttackStep`` and the
value engine's structural field classification.

Doctrine (printed by ``blackheart metamorphic``):

  A metamorphic divergence is a LEAD, never a finding. A bounded relation set
  that finds no divergence reports NO_DIVERGENCE -- never "equivalent", never
  "safe". A difference inside the declared tolerance is WITHIN_TOLERANCE, never
  silently equal. A relation that cannot be built or evaluated is INAPPLICABLE or
  UNEVALUABLE, never "held". The lead is priced in one field's unit, because
  summing shares and underlying is how a real drain gets reported as zero.
"""

from __future__ import annotations

from .engine import (
    EQUIVALENT,
    GAIN,
    INCOMPLETE,
    INCONCLUSIVE,
    LEAD,
    UNPRICED_DIVERGENCE,
    LOSS,
    MIXED,
    NO_DIVERGENCE,
    NOTHING_APPLICABLE,
    UNEVALUABLE,
    FieldDelta,
    MetamorphicConfig,
    MetamorphicReport,
    Plan,
    RelationResult,
    infer_plans,
    run_metamorphic,
)
from .relations import (
    INVERSE_PAIRS,
    amount_param,
    attacker_actor,
    canonical,
    fill_params,
    inverse_of,
    is_pointer,
    other_actor,
)

METAMORPHIC_DOCTRINE = (
    "Metamorphic equivalence: compare two executions that the developer assumes "
    "are equal (a split call, a round trip, a reordering, two symmetric actors) "
    "and flag the actor who ends strictly better. A divergence is a LEAD, never a "
    "finding; NO_DIVERGENCE is 'not found in this bounded relation set', never "
    "'safe'; a relation that cannot be evaluated is UNEVALUABLE, never 'held'; "
    "and the value is priced in one field's unit, never a sum of denominations."
)

__all__ = [
    "EQUIVALENT", "GAIN", "LOSS", "MIXED", "UNEVALUABLE",
    "LEAD", "UNPRICED_DIVERGENCE", "INCONCLUSIVE", "NO_DIVERGENCE", "INCOMPLETE",
    "NOTHING_APPLICABLE",
    "FieldDelta", "MetamorphicConfig", "MetamorphicReport", "Plan",
    "RelationResult", "infer_plans", "run_metamorphic",
    "INVERSE_PAIRS", "amount_param", "attacker_actor", "canonical",
    "fill_params", "inverse_of", "is_pointer", "other_actor",
    "METAMORPHIC_DOCTRINE",
]
