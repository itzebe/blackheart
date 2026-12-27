"""Measured recall on code Blackheart did not write.

A benchmark case names a source tree, the contract the exploit is about, and the
shape a correct witness has. :func:`run_case` runs the ordinary source pipeline
and :func:`classify` turns its verdict into one of the outcomes below, so the
number a scorecard reports is a count of cases, not an impression.
"""

from .corpus import Case, CaseResult, Outcome, classify, load_manifest
from .fetch import fetch_case
from .run import run_all, run_case, write_scorecard

__all__ = [
    "Case",
    "CaseResult",
    "Outcome",
    "classify",
    "fetch_case",
    "load_manifest",
    "run_all",
    "run_case",
    "write_scorecard",
]
