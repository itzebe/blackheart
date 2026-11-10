"""Structured domain models shared between the engine and every specialist agent.

All models serialise to plain dicts so they can travel through files, the ledger,
and the evidence store without a schema library. Enumerations are plain strings to
keep the package dependency-free; the allowed values are listed as constants.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .util import content_hash, short_id, utc_now

# ---------------------------------------------------------------------------
# Enumerations (string constants)
# ---------------------------------------------------------------------------

#: Authorization classification for a target asset.
AUTHORIZED = "AUTHORIZED"
PASSIVE_ONLY = "PASSIVE_ONLY"
UNKNOWN = "UNKNOWN"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
AUTHORIZATION_STATES = (AUTHORIZED, PASSIVE_ONLY, UNKNOWN, OUT_OF_SCOPE)

#: Finding classification (finding quality gates).
CONFIRMED = "CONFIRMED"
NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
INFORMATIONAL = "INFORMATIONAL"
FALSE_POSITIVE = "FALSE_POSITIVE"
DUPLICATE_OR_KNOWN = "DUPLICATE_OR_KNOWN"
BLOCKED = "BLOCKED"
FINDING_STATES = (
    CONFIRMED,
    NEEDS_MORE_EVIDENCE,
    INFORMATIONAL,
    FALSE_POSITIVE,
    DUPLICATE_OR_KNOWN,
    OUT_OF_SCOPE,
    BLOCKED,
)

#: Severity labels used only for reporting; never inflated.
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

#: Tool verification levels (Section 4 of the mission).
TOOL_INSTALLED = "installed"
TOOL_VERSION_VERIFIED = "version_verified"
TOOL_FUNCTIONALLY_VERIFIED = "functionally_verified"
TOOL_MISSING = "missing"
TOOL_UNSUPPORTED = "unsupported"
TOOL_STATES = (
    TOOL_INSTALLED,
    TOOL_VERSION_VERIFIED,
    TOOL_FUNCTIONALLY_VERIFIED,
    TOOL_MISSING,
    TOOL_UNSUPPORTED,
)


# ---------------------------------------------------------------------------
# Program / authorization
# ---------------------------------------------------------------------------


@dataclass
class ProgramCheck:
    """One dated authorization check recorded before a campaign."""

    check_id: str
    name: str
    passed: bool
    detail: str
    evidence_url: str = ""
    checked_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScopeAsset:
    """A single asset in a bounty program's scope."""

    name: str
    asset_type: str  # e.g. "evm-contract", "web", "api", "repository"
    classification: str = UNKNOWN
    address: str = ""
    repository: str = ""
    max_bounty: str = ""
    notes: str = ""
    evidence_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BountyProgram:
    """A bounty program with its verified scope and eligibility facts."""

    program_id: str
    name: str
    platform: str
    program_url: str
    status: str = "unknown"  # active | paused | closed | unknown
    scope_url: str = ""
    #: True when the target is our own code/fixture, which we may always test locally.
    #: Self-owned targets bypass the external-bounty eligibility checks but still
    #: require an explicit AUTHORIZED classification and still forbid production harm.
    self_owned: bool = False
    in_scope: list[ScopeAsset] = field(default_factory=list)
    out_of_scope: list[ScopeAsset] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    safe_harbor: str = "unknown"
    poc_required: str = "unknown"
    kyc_required: str = "unknown"
    nigerian_eligible: str = "unknown"
    payout_feasible: str = "unknown"
    zero_cost: str = "unknown"
    last_verified: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuthorizationDecision:
    """Result of the authorization gate for a single asset or campaign."""

    asset: str
    classification: str
    allowed_actions: list[str]
    blocked_actions: list[str]
    reasons: list[str]
    program_id: str = ""
    decided_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def allows_active_testing(self) -> bool:
        return self.classification == AUTHORIZED


# ---------------------------------------------------------------------------
# Attacker objectives and attack chains
# ---------------------------------------------------------------------------


@dataclass
class AttackerObjective:
    """An attacker goal generated before reviewing individual functions."""

    objective_id: str
    title: str
    category: str
    attacker_capabilities: list[str] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    assets_at_risk: list[str] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    trust_boundaries: list[str] = field(default_factory=list)
    expected_invariant: str = ""
    attack_sequence: list[str] = field(default_factory=list)
    safe_test_environment: str = ""
    target: str = ""
    status: str = "hypothesis"
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def new(title: str, category: str, target: str = "", **kw: Any) -> "AttackerObjective":
        return AttackerObjective(
            objective_id=short_id("OBJ"),
            title=title,
            category=category,
            target=target,
            **kw,
        )


@dataclass
class AttackChain:
    """A multi-operation attack hypothesis (a test hypothesis, not a claim)."""

    chain_id: str
    title: str
    objective_id: str
    steps: list[str]
    actors: list[str] = field(default_factory=list)
    contracts: list[str] = field(default_factory=list)
    state_transitions: list[str] = field(default_factory=list)
    expected_invariant: str = ""
    impact_hypothesis: str = ""
    status: str = "hypothesis"
    target: str = ""
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def new(title: str, steps: list[str], objective_id: str = "", **kw: Any) -> "AttackChain":
        return AttackChain(
            chain_id=short_id("CHAIN"),
            title=title,
            objective_id=objective_id,
            steps=list(steps),
            **kw,
        )


# ---------------------------------------------------------------------------
# Findings and evidence
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """A candidate or confirmed security finding, with its gate evidence."""

    finding_id: str
    title: str
    target: str
    component: str = ""
    classification: str = NEEDS_MORE_EVIDENCE
    severity: str = "info"
    vulnerability_class: str = ""
    scope_reference: str = ""
    attacker_prerequisites: list[str] = field(default_factory=list)
    root_cause: str = ""
    reproduction_steps: list[str] = field(default_factory=list)
    expected_behavior: str = ""
    actual_behavior: str = ""
    impact: str = ""
    gates: dict[str, bool] = field(default_factory=dict)
    gate_notes: dict[str, str] = field(default_factory=dict)
    evidence_ids: list[str] = field(default_factory=list)
    remediation: str = ""
    limitations: list[str] = field(default_factory=list)
    hypothesis_id: str = ""
    verification: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def new(title: str, target: str, **kw: Any) -> "Finding":
        return Finding(finding_id=short_id("FIND"), title=title, target=target, **kw)

    def gate_summary(self) -> str:
        return ", ".join(f"{k}={'pass' if v else 'fail'}" for k, v in sorted(self.gates.items()))


@dataclass
class Evidence:
    """A preserved artefact: bytes on disk plus its hash and provenance."""

    evidence_id: str
    kind: str  # e.g. "invariant_counterexample", "tool_output", "authorization_check"
    path: str
    sha256: str
    description: str = ""
    finding_id: str = ""
    program_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def new(kind: str, path: str, sha256: str, **kw: Any) -> "Evidence":
        return Evidence(evidence_id=short_id("EV"), kind=kind, path=path, sha256=sha256, **kw)


# ---------------------------------------------------------------------------
# Invariant testing
# ---------------------------------------------------------------------------


@dataclass
class InvariantViolation:
    """A discovered invariant break with its reproducible seed and sequence."""

    invariant: str
    seed: int
    sequence: list[dict[str, Any]]
    message: str
    minimized_sequence: list[dict[str, Any]] = field(default_factory=list)
    reachable: str = "unknown"  # yes | no | unknown
    impact: str = ""
    reproducible: bool = False
    regression_test: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
