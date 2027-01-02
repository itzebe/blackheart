"""Attack what a project says about itself.

An audited protocol is a survivor of other people's assumptions, so the bug that
remains is usually not a shape nobody scanned for -- it is a **claim that is
false**. "Only the owner can move funds." "Funds can only leave through
`withdraw`." "The rate cannot be manipulated in one transaction." Those sentences
are published, they are relied on by users and auditors, and nothing in a rule
pack tests them.

This package mines them out of the code and its documents, then picks -- from the
stack it actually finds and the model it actually derives -- the instrument that
can falsify each one. The verdict is the honest one: a witness, a lead, a bounded
negative, or the reason nothing could reach it.
"""

from __future__ import annotations

from .adapt import Instrument, adapt
from .extract import CLAIM_KINDS, Claim, extract_claims
from .falsify import ClaimAudit, ClaimVerdict, audit, render

__all__ = [
    "Claim",
    "ClaimAudit",
    "ClaimVerdict",
    "CLAIM_KINDS",
    "Instrument",
    "adapt",
    "audit",
    "extract_claims",
    "render",
]
