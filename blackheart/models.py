"""Shared data model for the attack lifecycle.

Every artefact the engine produces is a typed record so that it can be stored,
hashed, diffed, and independently re-checked. Records serialise to plain JSON
via ``to_dict`` / ``from_dict`` so the evidence store and ledger can persist them.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(obj: Any) -> str:
    """Deterministic JSON used for content hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def sha256_of(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #

class AssetStatus(str, Enum):
    """Result of the authorization gate for a single asset."""

    AUTHORIZED = "AUTHORIZED"
    PASSIVE_ONLY = "PASSIVE_ONLY"
    UNKNOWN = "UNKNOWN"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class Classification(str, Enum):
    """Finding quality-gate outcome (see mission section 8)."""

    CONFIRMED = "CONFIRMED"
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
    INFORMATIONAL = "INFORMATIONAL"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    DUPLICATE_OR_KNOWN = "DUPLICATE_OR_KNOWN"
    BLOCKED = "BLOCKED"


class GateStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ToolStatus(str, Enum):
    """Distinguishes the states the mission requires us to keep separate."""

    INSTALLED = "installed"            # binary present, not yet run
    VERSION_VERIFIED = "version_verified"  # --version ran and returned a version
    FUNCTIONAL = "functional"          # actually produced a correct result
    MISSING = "missing"
    UNSUPPORTED = "unsupported"        # cannot run in this environment


# --------------------------------------------------------------------------- #
# Authorization
# --------------------------------------------------------------------------- #

@dataclass
class AuthorizationRecord:
    """Dated evidence that a target was verified authorized before testing."""

    program: str
    platform: str
    target_url: str
    scope_url: str
    checked_at: str = field(default_factory=utcnow)
    program_active: Optional[bool] = None
    safe_harbor: Optional[bool] = None
    poc_required: Optional[bool] = None
    nigerian_eligible: Optional[bool] = None
    payout_feasible: Optional[bool] = None
    zero_cost: Optional[bool] = None
    assets: dict[str, str] = field(default_factory=dict)  # asset -> AssetStatus
    # Asset -> AssetStatus classification (AUTHORIZED / PASSIVE_ONLY / UNKNOWN /
    # OUT_OF_SCOPE). Kept as an explicit map so a reviewer can see *why* each
    # asset is or is not testable. ``assets`` is the legacy field; this is the
    # structured form and takes precedence when both are present.
    asset_classes: dict[str, str] = field(default_factory=dict)
    # The scope text as retrieved from the official program page, preserved
    # verbatim so a later reviewer can audit the authorization decision against
    # the exact words that were read (mission section 5: "retrieve its current
    # official scope").
    retrieved_scope: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)
    notes: str = ""
    verified: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "AuthorizationRecord":
        return cls(**d)


# --------------------------------------------------------------------------- #
# Attacker objectives
# --------------------------------------------------------------------------- #

@dataclass
class Objective:
    """An attacker goal generated before any function-level review."""

    obj_id: str
    title: str
    category: str                 # e.g. "asset-theft", "auth-bypass"
    description: str
    attacker_capabilities: list[str] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    assets_at_risk: list[str] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    trust_boundaries: list[str] = field(default_factory=list)
    expected_invariant: str = ""
    attack_sequence: list[str] = field(default_factory=list)
    safe_environment: str = ""
    priority: int = 0             # higher = attack first
    rationale: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Objective":
        return cls(**d)


@dataclass
class AttackStep:
    """A single operation in an attack chain."""

    index: int
    actor: str                    # e.g. "attacker", "victim", "keeper"
    action: str                   # e.g. "deposit", "borrow", "transfer"
    params: dict[str, Any] = field(default_factory=dict)
    target_contract: str = ""
    expected_effect: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AttackChain:
    """A multi-operation hypothesis combining several weaknesses or states."""

    chain_id: str
    title: str
    objective_id: str
    steps: list[AttackStep] = field(default_factory=list)
    invariants_targeted: list[str] = field(default_factory=list)
    contracts_involved: list[str] = field(default_factory=list)
    actors: list[str] = field(default_factory=list)
    hypothesis: str = ""
    priority: int = 0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["steps"] = [s.to_dict() for s in self.steps]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "AttackChain":
        d = dict(d)
        d["steps"] = [AttackStep(**s) for s in d.get("steps", [])]
        return cls(**d)


# --------------------------------------------------------------------------- #
# Invariants
# --------------------------------------------------------------------------- #

@dataclass
class Invariant:
    """A property that must hold across arbitrary operation sequences."""

    inv_id: str
    title: str
    statement: str                # human-readable invariant
    predicate: str = ""           # machine-checkable expression / callable name
    category: str = "accounting"
    severity_if_broken: str = Severity.HIGH.value

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class InvariantFailure:
    """A counterexample produced by the stateful fuzzer."""

    inv_id: str
    seed: int
    sequence: list[AttackStep]
    actor_roles: list[str] = field(default_factory=list)
    observed: dict[str, Any] = field(default_factory=dict)
    minimized: bool = False
    minimal_sequence: list[AttackStep] = field(default_factory=list)
    reproduction_command: str = ""
    reproducible: Optional[bool] = None
    reachable_by_attacker: Optional[bool] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["sequence"] = [s.to_dict() for s in self.sequence]
        d["minimal_sequence"] = [s.to_dict() for s in self.minimal_sequence]
        return d


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #

@dataclass
class GateResult:
    gate: int                     # 1..7
    name: str
    status: GateStatus
    detail: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class Finding:
    """A candidate vulnerability and its evidence trail."""

    finding_id: str
    title: str
    target: str
    component: str = ""
    scope_reference: str = ""
    classification: Classification = Classification.NEEDS_MORE_EVIDENCE
    severity: str = Severity.INFO.value
    category: str = ""
    prerequisites: list[str] = field(default_factory=list)
    root_cause: str = ""
    reproduction_steps: list[str] = field(default_factory=list)
    poc_path: str = ""
    expected_behavior: str = ""
    actual_behavior: str = ""
    impact: str = ""
    commands: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    gates: list[GateResult] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    verification_notes: str = ""
    created_at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["classification"] = self.classification.value
        d["gates"] = [g.to_dict() for g in self.gates]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d)
        d["classification"] = Classification(d.get("classification", "NEEDS_MORE_EVIDENCE"))
        d["gates"] = [GateResult(**{**g, "status": GateStatus(g["status"])}) for g in d.get("gates", [])]
        return cls(**d)

    def gates_pass(self) -> bool:
        """All seven gates must PASS for CONFIRMED."""
        return len(self.gates) == 7 and all(g.status == GateStatus.PASS for g in self.gates)


# --------------------------------------------------------------------------- #
# Evidence
# --------------------------------------------------------------------------- #

@dataclass
class Evidence:
    """A single immutable artefact backing a claim."""

    evidence_id: str
    kind: str                     # "command-output", "screenshot", "log", "file"
    description: str
    sha256: str = ""
    path: str = ""
    command: str = ""
    created_at: str = field(default_factory=utcnow)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Tool registry
# --------------------------------------------------------------------------- #

@dataclass
class ToolRecord:
    name: str
    status: str = ToolStatus.MISSING.value
    version: str = ""
    path: str = ""
    category: str = ""
    verify_command: str = ""
    functional_test: str = ""
    functional_evidence: str = ""
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
