"""Reward estimation for bug-bounty programs.

The engine is deliberately conservative:

* It never represents an estimate as a guaranteed payment.
* It fails closed: an unknown program, category, or tier yields ``UNKNOWN``, never a
  number.
* It applies a program's quality model **only** when the program's own rules define
  one. Unrelated programs are not adjusted.
* It does not invent policy. Where a rule's effective date is not corroborated by an
  official source, the date is recorded as unverified and the estimator says so
  instead of silently gating on it.

Google's published quality model, in force as of 2026-11-10:

    "we adjust the final rewards by a factor, based on the quality of the report
     [0.8x, 1x, or 1.2x (the latter capped at $5,000)]"

The cap applies to the *bonus*, not the base. Google's own worked example:
``$101,010 * 1.2 (with $5000 cap applied) = $106,010`` — i.e. base + min(base*0.2, 5000).
"""

from __future__ import annotations

import datetime as _dt
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional, Union

from . import paths

# --- quality labels ---------------------------------------------------------
LOW = "low"
GOOD = "good"
EXCEPTIONAL = "exceptional"
QUALITY_LEVELS = [LOW, GOOD, EXCEPTIONAL]

#: Sentinel returned when an estimate cannot be made. Never a number.
UNKNOWN = "UNKNOWN"

DISCLAIMER = (
    "ESTIMATE ONLY — not a guaranteed payment. The final amount is always chosen at the "
    "sole discretion of the reward panel."
)


class RewardError(ValueError):
    """Raised for a malformed reward program definition."""


# --- quality model ----------------------------------------------------------

@dataclass
class QualityModel:
    """A program's report-quality adjustment.

    ``effective_from`` is the date from which the model applies. It is only *enforced*
    when ``effective_from_verified`` is true; an unverified date is reported as a caveat
    rather than silently applied.
    """

    low: float = 0.8
    good: float = 1.0
    exceptional: float = 1.2
    exceptional_bonus_rate: float = 0.2
    exceptional_bonus_cap: float = 5000.0
    effective_from: Optional[str] = None
    effective_from_verified: bool = False
    effective_from_note: str = ""

    def factor(self, quality: str) -> float:
        q = quality.lower()
        if q == LOW:
            return self.low
        if q == GOOD:
            return self.good
        if q == EXCEPTIONAL:
            return self.exceptional
        raise RewardError(f"unknown quality level {quality!r}; expected one of {QUALITY_LEVELS}")

    def exceptional_bonus(self, base: float) -> float:
        """Bonus for an exceptional report: 20% of base, capped at the cap."""
        return min(base * self.exceptional_bonus_rate, self.exceptional_bonus_cap)

    def to_dict(self) -> dict:
        return asdict(self)


# --- program ---------------------------------------------------------------

@dataclass
class RewardProgram:
    id: str
    name: str
    platform: str = ""
    rules_url: str = ""
    rules_retrieved_at: str = ""
    rules_sha256: str = ""
    tiers: list[str] = field(default_factory=list)
    #: category id -> {tier -> amount}. An amount is a number or {"min","max"}.
    categories: dict[str, dict] = field(default_factory=dict)
    #: None means the program has no published quality model (no adjustment applied).
    quality_model: Optional[QualityModel] = None
    notes: str = ""

    def base_reward(self, category: str, tier: str) -> Union[float, dict, None]:
        cat = self.categories.get(category)
        if cat is None:
            return None
        return cat.get(tier)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "RewardProgram":
        qm = d.get("quality_model")
        d = dict(d)
        d.pop("quality_model", None)
        return cls(quality_model=QualityModel(**qm) if qm else None, **d)


# --- storage ----------------------------------------------------------------

def programs_dir() -> Path:
    d = paths.registry_dir() / "reward_programs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def load_program(program_id: str) -> Optional[RewardProgram]:
    path = programs_dir() / f"{program_id}.json"
    if not path.exists():
        return None
    return RewardProgram.from_dict(json.loads(path.read_text()))


def list_programs() -> list[str]:
    return sorted(p.stem for p in programs_dir().glob("*.json"))


# --- estimation -------------------------------------------------------------

def _midpoint(amount: Union[float, dict]) -> float:
    if isinstance(amount, dict):
        return float(amount["max"])
    return float(amount)


def estimate(
    program: Optional[RewardProgram],
    category: str,
    tier: str,
    quality: str = GOOD,
    submitted_on: Optional[str] = None,
) -> dict:
    """Estimate a reward. Fail-closed: returns ``total=UNKNOWN`` when unsure.

    Returns a dict with ``base``, ``bonus``, ``total``, ``cap_applied``, ``is_estimate``,
    ``disclaimer``, and ``notes``.
    """
    result = {
        "program": program.id if program else None,
        "category": category,
        "tier": tier,
        "quality": quality.lower(),
        "base": UNKNOWN,
        "bonus": 0.0,
        "total": UNKNOWN,
        "cap_applied": False,
        "is_estimate": True,
        "disclaimer": DISCLAIMER,
        "notes": [],
    }

    if program is None:
        result["notes"].append("unknown program; no reward estimate can be made")
        return result

    if quality.lower() not in QUALITY_LEVELS:
        result["notes"].append(f"unknown quality {quality!r}; expected {QUALITY_LEVELS}")
        return result

    raw = program.base_reward(category, tier)
    if raw is None:
        result["notes"].append(
            f"category {category!r} / tier {tier!r} is not defined for this program"
        )
        return result

    base = _midpoint(raw)
    if isinstance(raw, dict):
        result["notes"].append(
            f"category defines a range ${raw['min']:,.0f}-${raw['max']:,.0f}; "
            f"using the upper bound for the estimate"
        )
    result["base"] = base

    if program.quality_model is None:
        # No published quality model: do not invent one.
        result["total"] = base
        result["notes"].append("program has no published quality model; base reward used unchanged")
        return result

    qm = program.quality_model
    q = quality.lower()
    notes = result["notes"]

    # A dated rule is only enforced when the date is corroborated by an official source.
    gated = False
    if qm.effective_from and qm.effective_from_verified:
        when = submitted_on or _dt.date.today().isoformat()
        try:
            gated = _dt.date.fromisoformat(when) < _dt.date.fromisoformat(qm.effective_from)
        except ValueError:
            notes.append(f"unparseable submission date {when!r}; treating the model as applying")
    elif qm.effective_from and not qm.effective_from_verified:
        notes.append(
            f"the effective date {qm.effective_from} is NOT corroborated by an official "
            "announcement; the model is applied but the date is unverified"
        )
        if qm.effective_from_note:
            notes.append(qm.effective_from_note)

    if q == EXCEPTIONAL and gated:
        notes.append(
            f"report submitted before the effective date {qm.effective_from}; "
            "the exceptional adjustment does not apply"
        )
        result["total"] = base * qm.good
        return result

    if q == EXCEPTIONAL:
        bonus = qm.exceptional_bonus(base)
        result["bonus"] = bonus
        result["cap_applied"] = bonus < base * qm.exceptional_bonus_rate - 1e-9
        result["total"] = base + bonus
        if result["cap_applied"]:
            notes.append(
                f"exceptional bonus capped at ${qm.exceptional_bonus_cap:,.0f} "
                f"(uncapped would be ${base * qm.exceptional_bonus_rate:,.0f})"
            )
        return result

    factor = qm.factor(q)
    result["total"] = base * factor
    if factor < 1.0:
        notes.append(f"low-quality adjustment {factor}x applied")
    return result


def render_estimate(r: dict) -> str:
    def money(v):
        return f"${v:,.2f}" if isinstance(v, (int, float)) else str(v)

    lines = [
        f"program   : {r['program']}",
        f"category  : {r['category']}   tier: {r['tier']}   quality: {r['quality']}",
        f"base      : {money(r['base'])}",
        f"bonus     : {money(r['bonus'])}",
        f"total     : {money(r['total'])}",
        f"cap hit   : {'yes' if r['cap_applied'] else 'no'}",
        "",
        r["disclaimer"],
    ]
    for n in r["notes"]:
        lines.append(f"note: {n}")
    return "\n".join(lines)
