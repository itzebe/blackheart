"""Price a candidate against the program's *own* published severity table.

The gate must not take an operator's word for whether a program pays a severity:
that is a fact the program published. This module reads the normalized policy and
returns one of three answers, never a guess:

* ``True``  -- the table names the severity and states a payment for it;
* ``False`` -- the table names it and says it is not paid (or it sits below the
  program's own minimum eligible severity);
* ``None``  -- the table does not settle the question (it is silent, or it
  defines the severity without a reward statement).

The impact-to-severity step stays a human judgement -- only a person can decide
that a broken invariant is a High. Severity-to-payment is mechanical, and this is
where it is made mechanical.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from ..program_intel.policy import Band, NormalizedPolicy
from . import Severity

__all__ = ["SeverityPricing", "price_severity"]

#: Phrases that mean the program does not pay this band.
_NOT_PAID = (
    "not eligible", "ineligible", "not rewarded", "no reward", "not payable",
    "not applicable", "out of scope", "not accepted", "will not be rewarded",
)

#: A stated zero amount. Matched as a whole figure: as a substring, "$0"/"0 usd"
#: also matched inside "100000 USD", so every round payout tier read as unpaid.
_ZERO_MONEY = (
    re.compile(r"\$\s*0+(?:\.0+)?(?!\d)"),
    re.compile(r"(?<![\d,.])0+(?:\.0+)?\s*(?:usd|eur|gbp|dollars)\b"),
)

#: Markers that a line states a payment.
_PAID = ("$", "usd", "eur", "gbp", "up to", "eligible", "paid", "rewarded",
         "bounty of", "payout of")

#: A bare monetary figure ("High 10000", "Critical: 50,000") is a payment even
#: without a currency word; a definition ("Critical: loss of funds") is not.
_MONEY = re.compile(r"\d{1,3}(?:,\d{3})+|\b\d{3,}\b")


@dataclass(frozen=True)
class SeverityPricing:
    """What the program's own table says about one severity."""

    severity: str
    recognised: bool
    reward_available: Optional[bool]
    payout: str = ""
    evidence: str = ""
    minimum_eligible: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "recognised": self.recognised,
            "reward_available": self.reward_available,
            "payout": self.payout,
            "evidence": self.evidence,
            "minimum_eligible": self.minimum_eligible,
            "reason": self.reason,
        }


def _by_band(mapping: dict[str, str]) -> dict[str, str]:
    return {str(k).strip().lower(): str(v).strip() for k, v in mapping.items()}


def _states_no_payment(line: str) -> bool:
    low = line.lower()
    if any(marker in low for marker in _NOT_PAID):
        return True
    return any(pattern.search(low) for pattern in _ZERO_MONEY)


def _states_payment(line: str) -> bool:
    low = line.lower()
    return any(marker in low for marker in _PAID) or bool(_MONEY.search(line))


def price_severity(policy: NormalizedPolicy, severity: str) -> SeverityPricing:
    """Read the program's table for ``severity``. Deterministic; never guesses."""
    band = Severity.coerce(severity)
    floor = policy.minimum_eligible_band()
    floor_name = "" if floor is Band.UNKNOWN else str(floor.value)
    if not band:
        stated = f"severity {severity!r} is not a bounty severity" if severity \
            else "no severity stated"
        return SeverityPricing(
            severity="", recognised=False, reward_available=None,
            minimum_eligible=floor_name,
            reason=f"{stated}, so the program's table cannot be read")

    payouts = _by_band(policy.payouts)
    definitions = _by_band(policy.severity_definitions)
    payout_line = payouts.get(band, "")
    definition = definitions.get(band, "")
    recognised = bool(payout_line or definition)

    if floor_name and Severity.rank(band) < Severity.rank(floor_name):
        return SeverityPricing(
            severity=band, recognised=True, reward_available=False,
            payout=payout_line, evidence=f"minimum eligible severity: {floor_name}",
            minimum_eligible=floor_name,
            reason=(f"the program's own minimum eligible severity is {floor_name}, "
                    f"so {band} is not payable"))

    if not recognised:
        return SeverityPricing(
            severity=band, recognised=False, reward_available=None,
            minimum_eligible=floor_name,
            reason=(f"the published table does not name {band}; the severity "
                    "cannot be treated as program-recognised"))

    for line in (payout_line, definition):
        if line and _states_no_payment(line):
            return SeverityPricing(
                severity=band, recognised=True, reward_available=False,
                payout=payout_line, evidence=line, minimum_eligible=floor_name,
                reason=f"the program's table does not pay {band}: {line}")

    paid_line = next(
        (line for line in (payout_line, definition) if line and _states_payment(line)),
        "")
    if paid_line:
        return SeverityPricing(
            severity=band, recognised=True, reward_available=True,
            payout=payout_line or paid_line, evidence=paid_line,
            minimum_eligible=floor_name,
            reason=f"the program's table pays {band}: {paid_line}")

    return SeverityPricing(
        severity=band, recognised=True, reward_available=None,
        payout=payout_line, evidence=payout_line or definition,
        minimum_eligible=floor_name,
        reason=(f"the table defines {band} but states no payment for it; "
                "reward availability stays unestablished"))
