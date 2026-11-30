"""Fork reproduction: declarative specs -> generated Foundry tests -> measured.

``blackheart repro`` runs each historical-corpus case on a real fork, generates
the Foundry test from the spec (no hand-written harness), and requires the
patched control to reject the same witness before reporting ``REPRODUCED``.
"""

from .corpus import CASES, SOURCE, case
from .from_witness import (
    assertion_from_invariant,
    calls_from_steps,
    spec_from_certificate,
    spec_from_steps,
)
from .render import render_case
from .run import (
    STATUSES,
    ReproMeasurement,
    ReproOutcome,
    load_specs,
    measure,
    run_case,
)
from .spec import Assertion, Call, Fund, ReproCase, SpecError

__all__ = [
    "CASES",
    "SOURCE",
    "STATUSES",
    "Assertion",
    "Call",
    "Fund",
    "ReproCase",
    "ReproMeasurement",
    "ReproOutcome",
    "SpecError",
    "assertion_from_invariant",
    "case",
    "calls_from_steps",
    "load_specs",
    "measure",
    "render_case",
    "run_case",
    "spec_from_certificate",
    "spec_from_steps",
]
