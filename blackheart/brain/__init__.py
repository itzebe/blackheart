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
  yet, as a plan with a failing-first test -- or the reader that already covers
  it;
* :func:`~blackheart.brain.calibrate.calibrate` -- the priors, measured on the
  repository's own pairs -- the declarative registry models *and* derived source
  pairs, so a family engine such as ``bmc`` is measurable at all;
* :func:`~blackheart.brain.inventory.inventory` -- every engine the repository
  declares in ``semantics.SEMANTICS``, classified, so the chooser cannot be
  silently blind to one;
* :func:`~blackheart.brain.invent.verify_construct` -- the other end of the
  invention loop: whether the model now reads the construct the proposal named.

None of them can produce a finding. A verdict is the engine's own word, a witness
carries the value engine's ledger (``impact``) rather than the brain's guess, and
every positive outcome names what it still needs -- including the gate that
decides eligibility, which the brain never does.
"""

from .belief import Belief, BeliefUnavailable
from .calibrate import CalibrationReport, calibrate
from .deliberate import STATUSES, BrainResult, Decision, think
from .inventory import EngineRow
from .invent import InventionReport, Proposal, Verification, invent, verify_construct
from .ledger import Outcome, OutcomeLedger
from .options import NOT_OPTIONS, OPTIONS, Context, Observation, Option

__all__ = [
    "Belief", "BeliefUnavailable", "BrainResult", "CalibrationReport", "Context",
    "Decision", "EngineRow", "InventionReport", "NOT_OPTIONS", "OPTIONS",
    "Observation", "Option", "Outcome", "OutcomeLedger", "Proposal", "STATUSES",
    "Verification", "calibrate", "invent", "think", "verify_construct",
]
