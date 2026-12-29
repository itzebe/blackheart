"""The brain: observe, decide which engine to run, learn from the answer, invent.

Blackheart's organs already exist -- the certifier, the planner, the relation
discoverer, the metamorphic differential, the flash-capital search, the bug
factory. What was missing was the part that *chooses*: a state of belief, a
priced decision between engines, a memory of what each engine was worth, and the
ability to propose a bug class when no invariant can express a shape.

This package adds no search of its own. It adds judgement:

* :class:`~blackheart.brain.belief.Belief` -- what the engine knows, all of it
  observed;
* :class:`~blackheart.brain.ledger.OutcomeLedger` -- what each engine has been
  worth on this shape, hash-chained;
* :func:`~blackheart.brain.deliberate.think` -- the priced choice, run to a
  positive outcome, the budget, or a refusal;
* :func:`~blackheart.brain.invent.invent` -- the class the engine cannot express
  yet, as a plan with a failing-first test.

None of them can produce a finding. A verdict is the engine's own word, and every
positive outcome names what it still needs.
"""

from .belief import Belief, BeliefUnavailable
from .deliberate import STATUSES, BrainResult, Decision, think
from .invent import InventionReport, Proposal, invent
from .ledger import Outcome, OutcomeLedger
from .options import OPTIONS, Context, Observation, Option

__all__ = [
    "Belief", "BeliefUnavailable", "BrainResult", "Context", "Decision",
    "InventionReport", "OPTIONS", "Observation", "Option", "Outcome",
    "OutcomeLedger", "Proposal", "STATUSES", "invent", "think",
]
