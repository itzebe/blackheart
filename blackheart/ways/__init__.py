"""The ways in: a universal playbook of vulnerability-discovery techniques.

BLACKHEART's job is to find ways a system breaks, not to repair it. This
package makes that job explicit and portable: for any tree -- a Solidity
protocol, a Go service, a Python ledger, a mixed repository -- it names every
discovery technique the repository owns, states which of them apply and why,
runs the ones that read source directly, and hands the rest to their command.

It adds no search engine and no model. Each technique calls a tested module and
keeps that module's own verdict; a lead is a question with a location, never a
finding, and no code is ever edited here.

    blackheart ways PATH [--json] [--only KEY] [--list]

Exit codes: 0 leads, 1 no lead inside the bound, 2 blind or incomplete coverage.
"""

from __future__ import annotations

from .model import (
    APPLIED,
    BLIND,
    DELEGATED,
    ERROR,
    INCOMPLETE,
    LEADS,
    NO_LEAD_IN_BOUND,
    NOT_APPLICABLE,
    UNAVAILABLE,
    Report,
    Technique,
    TechniqueRun,
    WayLead,
)
from .plan import Context, detect, status_for
from .registry import BY_KEY, RUNNERS, TECHNIQUES, validate
from .render import render, to_json
from .run import discover

__all__ = [
    "APPLIED",
    "BLIND",
    "BY_KEY",
    "Context",
    "DELEGATED",
    "ERROR",
    "INCOMPLETE",
    "LEADS",
    "NO_LEAD_IN_BOUND",
    "NOT_APPLICABLE",
    "RUNNERS",
    "Report",
    "TECHNIQUES",
    "Technique",
    "TechniqueRun",
    "UNAVAILABLE",
    "WayLead",
    "detect",
    "discover",
    "render",
    "status_for",
    "to_json",
    "validate",
]
