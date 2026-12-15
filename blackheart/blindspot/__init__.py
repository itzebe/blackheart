"""Blind-region targeting: fuzz the code the source model cannot read.

A model that skips a statement is blind to every bug behind it, and a skip is
not a clean result. This layer turns each skipped region into a *target*: it
names the functions the model could not read, derives the calldata those
functions accept (selector plus construct-shaped arguments), and runs that
calldata against a target and its guarded control at the bytecode level, where
no source model is needed.

It adds no engine. The campaign is ``evm_fuzz.differential_fuzz``; the new part
is the targeting -- which functions, which arguments, and an honest status when
there is nothing to compare against.
"""

from .campaign import BlindspotResult, run_campaign
from .regions import BlindRegion, blind_regions
from .seeds import seed_calldatas, selector

__all__ = [
    "BlindRegion", "BlindspotResult", "blind_regions", "run_campaign",
    "seed_calldatas", "selector",
]
