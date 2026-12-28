"""The bug factory: create bugs in an ingested tree and score the engine on them.

``blackheart bugfactory`` derives the model of a local source tree, mutates the
source once per catalogue entry (one real bug class each), and certifies every
mutant with the same engine that grades a real target. It answers a question a
recall claim cannot: *which bug classes does the engine actually catch on code
it just ingested, and which does it miss?*

It adds no search engine. A mutant the engine catches is evidence the invariant
family is sensitive to that class; a survivor is a named gap, split into a
search/oracle miss and a model miss so the right module is repaired. Nothing
here is a finding about the target, and a bounded clean is not a clean.
"""

from .catalogue import CATALOGUE, SourceMutation, by_key
from .run import (STATUSES, VERDICTS, BugFactoryReport, MutantResult, SweepReport,
                  discover_contracts, run_bug_factory, run_sweep)

__all__ = ["CATALOGUE", "STATUSES", "VERDICTS", "BugFactoryReport", "MutantResult",
           "SourceMutation", "SweepReport", "by_key", "discover_contracts",
           "run_bug_factory", "run_sweep"]
