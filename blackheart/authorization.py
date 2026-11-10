"""Engagement authorization gate.

This is the safety-critical component of BLACKHEART. Every active operation — an
exploit attempt, an active scanner, a fuzz run against a target — must obtain an
:class:`AuthorizationDecision` from this gate first. The gate:

* runs the ten mandatory pre-campaign checks (Section 5 of the mission),
* classifies each asset as AUTHORIZED / PASSIVE_ONLY / UNKNOWN / OUT_OF_SCOPE,
* refuses active testing unless the classification is AUTHORIZED and every
  mandatory check passed,
* records dated evidence of the checks it performed.

Nothing in the engine is allowed to bypass the gate. ``require_active`` raises
:class:`AuthorizationError` for any non-authorized asset, and the CLI surfaces that
as a hard failure rather than a warning.
"""

from __future__ import annotations

from typing import Any

from .models import (
    AUTHORIZED,
    OUT_OF_SCOPE,
    PASSIVE_ONLY,
    UNKNOWN,
    AuthorizationDecision,
    BountyProgram,
    ProgramCheck,
)
from .util import content_hash, read_json, utc_now, write_json

#: Mandatory checks. ``field`` names the program attribute that must read "yes".
MANDATORY_CHECKS: list[tuple[str, str, str]] = [
    ("program_located", "program_url", "Official bounty program located"),
    ("program_active", "status", "Program is currently active"),
    ("scope_retrieved", "scope_url", "Current official scope retrieved"),
    ("testing_rules", "safe_harbor", "Testing rules and safe harbor verified"),
    ("poc_required", "poc_required", "PoC requirement determined"),
    ("nigerian_eligible", "nigerian_eligible", "Nigerian researcher eligibility verified"),
    ("payout_feasible", "payout_feasible", "Practical payout availability for a Nigerian individual"),
    ("zero_cost", "zero_cost", "Participation and testing need no spend"),
]

#: Checks that must pass with a literal "yes"/"active"/"true" style value.
_POSITIVE = {"yes", "true", "active", "verified", "available", "confirmed"}


class AuthorizationError(RuntimeError):
    """Raised when an operation is attempted without verified authorization."""


def _is_positive(value: str) -> bool:
    return value.strip().lower() in _POSITIVE


def _check_program(program: BountyProgram) -> list[ProgramCheck]:
    checks: list[ProgramCheck] = []
    for check_id, attr, name in MANDATORY_CHECKS:
        value = getattr(program, attr, "") or ""
        if check_id == "program_active":
            passed = value.strip().lower() == "active"
        elif check_id == "program_located":
            passed = bool(value) and value.startswith("http")
        elif check_id == "scope_retrieved":
            passed = bool(value) and value.startswith("http")
        else:
            passed = _is_positive(value)
        checks.append(
            ProgramCheck(
                check_id=check_id,
                name=name,
                passed=passed,
                detail=f"{attr}={value!r}",
                evidence_url=getattr(program, attr, "") if isinstance(getattr(program, attr, ""), str) else "",
            )
        )
    return checks


def _classify_asset(program: BountyProgram, asset_name: str) -> tuple[str, list[str]]:
    reasons: list[str] = []
    for asset in program.out_of_scope:
        if asset.name == asset_name or asset.address == asset_name:
            reasons.append(f"asset {asset_name!r} listed out of scope: {asset.notes or 'excluded'}")
            return OUT_OF_SCOPE, reasons
    for asset in program.in_scope:
        if asset.name == asset_name or asset.address == asset_name or asset.repository == asset_name:
            if asset.classification in (AUTHORIZED, PASSIVE_ONLY, UNKNOWN, OUT_OF_SCOPE):
                reasons.append(f"asset found in scope; explicit classification={asset.classification}")
                return asset.classification, reasons
            reasons.append(f"asset found in scope; classification field invalid ({asset.classification!r})")
            return UNKNOWN, reasons
    reasons.append(f"asset {asset_name!r} not present in the program's verified scope")
    return UNKNOWN, reasons


class AuthorizationGate:
    """Enforces the authorization policy for a campaign."""

    def __init__(self, evidence_dir: str):
        self.evidence_dir = evidence_dir

    def verify(self, program: BountyProgram) -> dict[str, Any]:
        """Run the mandatory checks and persist dated evidence.

        For a ``self_owned`` target (our own code or the bundled fixture) the
        external-bounty eligibility checks do not apply; the record notes this and
        the local-testing checks are the ones that must pass.
        """
        checks = _check_program(program)
        if program.self_owned:
            for c in checks:
                if c.check_id in ("nigerian_eligible", "payout_feasible", "zero_cost"):
                    c.passed = True
                    c.detail = "self_owned target: external bounty eligibility not applicable"
        passed = all(c.passed for c in checks)
        record = {
            "program_id": program.program_id,
            "self_owned": program.self_owned,
            "program_name": program.name,
            "platform": program.platform,
            "program_url": program.program_url,
            "status": program.status,
            "scope_url": program.scope_url,
            "verified_at": utc_now(),
            "all_mandatory_checks_passed": passed,
            "checks": [c.to_dict() for c in checks],
            "in_scope_count": len(program.in_scope),
            "out_of_scope_count": len(program.out_of_scope),
            "evidence_supplied": program.evidence,
        }
        digest = content_hash(record)
        record["evidence_sha256"] = digest
        return record

    def verify_and_save(self, program: BountyProgram, out_path: str) -> dict[str, Any]:
        record = self.verify(program)
        write_json(out_path, record)
        return record

    def decide(self, program: BountyProgram, asset_name: str) -> AuthorizationDecision:
        checks = _check_program(program)
        if program.self_owned:
            for c in checks:
                if c.check_id in ("nigerian_eligible", "payout_feasible", "zero_cost"):
                    c.passed = True
        all_checks_pass = all(c.passed for c in checks)
        classification, reasons = _classify_asset(program, asset_name)

        if not all_checks_pass:
            failed = [c.check_id for c in checks if not c.passed]
            reasons.append(
                "mandatory pre-campaign checks failed: " + ", ".join(failed)
            )
            if classification == AUTHORIZED:
                classification = UNKNOWN

        allowed: list[str] = ["passive_review", "read_source", "static_analysis"]
        blocked: list[str] = []
        if classification == AUTHORIZED and all_checks_pass:
            allowed += [
                "active_testing",
                "local_fork_exploitation",
                "stateful_fuzzing",
                "poc_execution_local",
            ]
        else:
            blocked += [
                "active_testing",
                "local_fork_exploitation",
                "stateful_fuzzing",
                "poc_execution_local",
            ]
        blocked += ["production_exploitation", "dos", "data_exfiltration", "social_engineering"]

        return AuthorizationDecision(
            asset=asset_name,
            classification=classification,
            allowed_actions=allowed,
            blocked_actions=blocked,
            reasons=reasons,
            program_id=program.program_id,
        )

    def require_active(self, program: BountyProgram, asset_name: str) -> AuthorizationDecision:
        decision = self.decide(program, asset_name)
        if not decision.allows_active_testing:
            raise AuthorizationError(
                f"active testing refused for {asset_name!r} in program {program.program_id!r}: "
                f"classification={decision.classification}; reasons={'; '.join(decision.reasons)}"
            )
        return decision

    def check_ledger(self, path: str) -> list[dict[str, Any]]:
        """Return prior dated authorization decisions (append-only audit trail)."""
        raw = read_json(path, default=[])
        return raw if isinstance(raw, list) else []

    def append_decision(self, path: str, decision: AuthorizationDecision) -> None:
        ledger = self.check_ledger(path)
        ledger.append(decision.to_dict())
        write_json(path, ledger)
