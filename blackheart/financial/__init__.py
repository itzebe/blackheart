"""The financial-model class: exploits that need no code bug at all.

Most contract findings are a *code* defect: a missing guard, a wrong index, a
reentrancy window. This package models the other class, the one a code review
cannot see because the code is doing exactly what its author specified:

  * ``valuation-inconsistency`` -- the protocol **pays for an asset at one
    valuation and carries it on its books at another**. Hylo (December 2025) paid
    for hyloSOL at one exchange rate and valued it on its books at another, and
    the Earn Pool depositors covered the ~13% difference. Both rates are live and
    self-consistent; nothing is stale, and no external price has to move. A
    participant buys the asset at the cheap valuation and redeems at the
    expensive one, in a loop, and every other depositor's claim is diluted.

  * ``mechanism-feedback`` -- a mechanism **trades in the same pool whose
    reserves price the asset**. Omnipair's liquidations execute into the pool
    that prices swaps, so a liquidation moves the price every LP is marked
    against. The external market price can stay exactly constant and the LP still
    loses, because the loss is attributable to the mechanism, not the market.

Both are financial engineering: a model you could write on an Excel sheet, where
a correct implementation of an incorrect model is still an exploit. The engine
breaks them the same way it breaks any other class -- a vulnerable model, a
guarded twin that differs in one method, and an invariant -- so the class is
*executable* rather than described.

What the package proves and what it does not:

  * it proves the engine can reach and price the *class* on a model of it;
  * ``stress`` prices a **declared** financial model (the Excel sheet) and says
    how much is extractable with the market price held constant;
  * ``detect`` finds the *shape* in real source and emits a lead;
  * none of these is a finding about a deployment. The gate is unchanged: a lead
    becomes a finding only through a reproduction, evidence and the program's own
    policy.

The class answers the same question every other class answers -- an ordinary,
unprivileged participant receiving more than they are entitled to, or pushing a
loss onto another user -- and it answers it with the market lever held still,
which is what makes it a *model* defect rather than a market event.
"""

from __future__ import annotations

from .detect import (FINANCIAL_PATTERNS, FinancialPattern, detect_financial_model,
                     detect_surface)
from .stress import FINANCIAL_MODELS, StressResult, stress_model
from .targets import (
    FINANCIAL_CLASSES,
    FinancialClass,
    GuardedMechanismFeedback,
    GuardedValuationInconsistency,
    MechanismFeedback,
    STRESS_MODEL_FOR,
    ValuationInconsistency,
)

__all__ = [
    "FINANCIAL_CLASSES",
    "FINANCIAL_MODELS",
    "FINANCIAL_PATTERNS",
    "FinancialClass",
    "FinancialPattern",
    "GuardedMechanismFeedback",
    "GuardedValuationInconsistency",
    "MechanismFeedback",
    "StressResult",
    "ValuationInconsistency",
    "detect_financial_model",
    "detect_surface",
    "STRESS_MODEL_FOR",
    "stress_model",
]
