"""Environmental-assumption falsification: poison a counterparty, re-certify, judge.

BLACKHEART models a protocol as its own code. But the code runs *inside an
environment* -- a token that delivers exactly what it is asked to move, a
counterparty that moves funds when it reports success. Those guarantees are rarely
written down, and a defect in how the code reacts to their failure is invisible to
a search that assumes them.

This layer makes the assumptions falsifiable. A **counterparty variant**
(:mod:`blackheart.assumption.variants`) is a drop-in replacement for a token
sub-target whose transfer path misbehaves while the caller's code stays exactly as
written; whether the caller trusts the requested amount or the delivered amount is
what a control can survive. :func:`screen` re-runs the existing bounded-exhaustive
certifier over the poisoned composition and reports, per assumption, whether an
invariant the target holds in its benign environment breaks -- `VALIDATED` only
when a control twin survives the same poison.

It adds no engine: it composes :mod:`blackheart.assurance.certify` and the
token-substitution. A result is a lead about the model, never a finding.

Honest limit worth stating plainly: an *external state shock* -- a rebase or a
donation written straight onto a field the certifier reads -- breaks any invariant
over that field for every implementation at the instant of the shock, so a twin
cannot discriminate it. That is why this layer poisons a **counterparty call**,
which the caller's code can react to, and not the state directly.
"""

from __future__ import annotations

from .inject import ApplicabilityError, inject_token_variants, token_names
from .screen import (
    ASSUMPTIONS,
    VERDICTS,
    AssumptionReport,
    AssumptionVerdict,
    render,
    screen,
)
from .variants import (
    VARIANTS,
    CounterpartyVariant,
    FeeToken,
    RebaseToken,
    SilentTransferToken,
)

__all__ = [
    "ASSUMPTIONS",
    "ApplicabilityError",
    "AssumptionReport",
    "AssumptionVerdict",
    "CounterpartyVariant",
    "FeeToken",
    "RebaseToken",
    "SilentTransferToken",
    "VARIANTS",
    "VERDICTS",
    "inject_token_variants",
    "render",
    "screen",
    "token_names",
]
