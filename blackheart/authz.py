"""Authorization gate.

Every active-exploitation action in BLACKHEART must pass through this module first.
The gate is deliberately *fail-closed*: anything it cannot positively verify is
treated as UNKNOWN, and UNKNOWN blocks active testing.

Classifications
---------------
    AUTHORIZED      active testing permitted under verified program rules
    PASSIVE_ONLY    passive analysis permitted, active testing not established
    UNKNOWN         authorization unresolved (the default for anything new)
    OUT_OF_SCOPE    testing prohibited or the asset is excluded

A program record must be ``active``, ``verified`` (with a dated verification), have
``safe_harbor`` confirmed, and list the asset as authorized. Company ownership is
never treated as permission to test an asset.
"""

from __future__ import annotations

import json
import datetime as _dt
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from . import paths

# --- classifications --------------------------------------------------------
AUTHORIZED = "AUTHORIZED"
PASSIVE_ONLY = "PASSIVE_ONLY"
UNKNOWN = "UNKNOWN"
OUT_OF_SCOPE = "OUT_OF_SCOPE"

CLASSIFICATIONS = [AUTHORIZED, PASSIVE_ONLY, UNKNOWN, OUT_OF_SCOPE]

#: How long a program verification stays fresh before it must be re-checked.
VERIFICATION_MAX_AGE_DAYS = 30


class AuthorizationError(RuntimeError):
    """Raised when active testing is attempted without verified authorization."""


@dataclass
class Asset:
    identifier: str
    classification: str = UNKNOWN
    kind: str = ""          # contract, domain, api, mobile, infra, repo
    note: str = ""
    scope_ref: str = ""     # where the scope statement came from

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Program:
    name: str
    platform: str = ""
    url: str = ""
    active: bool = False
    safe_harbor: bool = False
    poc_required: bool = False
    researcher_eligible: bool = False   # e.g. Nigerian individual eligibility
    payout_available: bool = False      # practical payout for a Nigerian individual
    zero_cost: bool = True              # participation possible without spending money
    testing_rules: str = ""
    verified_at: str = ""               # ISO date of the authorization check
    verification_evidence: list[str] = field(default_factory=list)
    assets: list[Asset] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Program":
        assets = [Asset(**a) for a in d.get("assets", [])]
        d = {k: v for k, v in d.items() if k != "assets"}
        return cls(assets=assets, **d)

    def asset(self, identifier: str) -> Optional[Asset]:
        for a in self.assets:
            if a.identifier == identifier:
                return a
        return None


@dataclass
class GateDecision:
    allowed: bool
    classification: str
    program: str
    asset: str
    reasons: list[str] = field(default_factory=list)
    required_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# --- program storage --------------------------------------------------------

def programs_dir() -> Path:
    d = paths.registry_dir() / "programs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_program(program: Program) -> Path:
    """Persist a program record. Callers should set ``verified_at`` to today."""
    if not program.verified_at:
        program.verified_at = _dt.date.today().isoformat()
    path = programs_dir() / f"{program.name}.json"
    path.write_text(json.dumps(program.to_dict(), indent=2) + "\n")
    return path


def load_program(name: str) -> Optional[Program]:
    path = programs_dir() / f"{name}.json"
    if not path.exists():
        return None
    return Program.from_dict(json.loads(path.read_text()))


def list_programs() -> list[str]:
    return sorted(p.stem for p in programs_dir().glob("*.json"))


def _fresh(verified_at: str, max_age_days: int = VERIFICATION_MAX_AGE_DAYS) -> tuple[bool, str]:
    if not verified_at:
        return False, "program has no dated authorization verification"
    try:
        d = _dt.date.fromisoformat(verified_at)
    except ValueError:
        return False, f"unparseable verification date: {verified_at!r}"
    age = (_dt.date.today() - d).days
    if age > max_age_days:
        return False, f"authorization verification is stale ({age} days > {max_age_days})"
    if age < 0:
        return False, "authorization verification is dated in the future"
    return True, f"authorization verified {age} day(s) ago"


def gate(program: Program, asset_id: str, action: str = "active") -> GateDecision:
    """Decide whether ``action`` is permitted against ``asset_id``.

    ``action`` is one of: ``passive``, ``active``.
    The gate is fail-closed and returns a structured decision either way.
    """
    reasons: list[str] = []
    required: list[str] = []

    asset = program.asset(asset_id)
    classification = asset.classification if asset else UNKNOWN

    # --- program-level preconditions ---------------------------------------
    if not program.active:
        reasons.append("program is not verified active")
        required.append("confirm the program is currently active")
    fresh, fresh_msg = _fresh(program.verified_at)
    reasons.append(fresh_msg)
    if not fresh:
        required.append("record a dated authorization check (blackheart authz record)")
    if not program.safe_harbor:
        reasons.append("safe harbor is not confirmed")
        required.append("confirm safe-harbor / testing rules in the official policy")
    if not program.zero_cost:
        reasons.append("participation is not confirmed to be zero-cost")
        required.append("confirm no paid step is required")
    if not program.researcher_eligible:
        reasons.append("researcher eligibility (Nigerian individual) is not confirmed")
        required.append("confirm Nigerian individual eligibility")
    if not program.payout_available:
        reasons.append("practical payout availability is not confirmed")
        required.append("confirm practical payout availability")

    # --- asset-level classification ----------------------------------------
    if asset is None:
        reasons.append(f"asset '{asset_id}' is not listed in the program scope")
        required.append("add the asset with its scope reference, or treat as UNKNOWN")
    elif classification == OUT_OF_SCOPE:
        reasons.append(f"asset '{asset_id}' is explicitly OUT_OF_SCOPE")
    elif classification == UNKNOWN:
        reasons.append(f"asset '{asset_id}' authorization is UNKNOWN")
        required.append("resolve authorization for this asset before any active test")
    elif classification == PASSIVE_ONLY and action == "active":
        reasons.append(f"asset '{asset_id}' is PASSIVE_ONLY; active testing not established")
        required.append("obtain explicit authorization for active testing of this asset")

    # --- decide -------------------------------------------------------------
    if action == "active":
        allowed = (
            program.active
            and fresh
            and program.safe_harbor
            and program.zero_cost
            and program.researcher_eligible
            and program.payout_available
            and asset is not None
            and classification == AUTHORIZED
        )
    elif action == "passive":
        allowed = (
            program.active
            and fresh
            and asset is not None
            and classification in (AUTHORIZED, PASSIVE_ONLY)
        )
    else:
        allowed = False
        reasons.append(f"unknown action {action!r}")

    if allowed:
        reasons = [f"authorized: {program.name} / {asset_id} ({classification})"]

    return GateDecision(
        allowed=allowed,
        classification=classification,
        program=program.name,
        asset=asset_id,
        reasons=reasons,
        required_actions=sorted(set(required)),
    )


def require_authorization(program: Optional[Program], asset_id: str, action: str = "active") -> GateDecision:
    """Raise :class:`AuthorizationError` unless the gate allows the action."""
    if program is None:
        raise AuthorizationError(
            f"no program record for asset '{asset_id}'; refusing to proceed. "
            "Record the program and verify authorization first."
        )
    decision = gate(program, asset_id, action=action)
    if not decision.allowed:
        raise AuthorizationError(
            f"active testing of '{asset_id}' is not authorized: "
            + "; ".join(decision.reasons)
        )
    return decision


def classify_asset(program: Program, asset_id: str) -> str:
    asset = program.asset(asset_id)
    return asset.classification if asset else UNKNOWN
