"""Version-aware policy refresh: diff two policies, re-evaluate one candidate.

The refresh never rewrites a prior decision. It normalizes the old and new
policy, diffs their modelled fields, and -- only when a candidate record is
supplied -- updates that record's policy fields and re-runs the bounty gate.
The caller decides whether to write the updated record; the old file is not
touched by this module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..bounty.gate import CandidateRecord, gate
from .normalize import PolicyNormalizer
from .policy import PolicyVersionLog


@dataclass
class RefreshResult:
    program: str
    changed: bool
    old_sha256: str
    new_sha256: str
    changes: list[dict] = field(default_factory=list)
    reassessment: Optional[dict] = None
    known_issue: Optional[dict] = None
    record: Optional[dict] = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "changed": self.changed,
            "old_sha256": self.old_sha256,
            "new_sha256": self.new_sha256,
            "changes": list(self.changes),
            "reassessment": self.reassessment,
            "known_issue": self.known_issue,
            "record": self.record,
            "notes": list(self.notes),
            "honesty": (
                "the refresh reports what the policy now says; it does not rewrite "
                "the prior decision or submit anything"
            ),
        }


def _apply_policy(record: CandidateRecord, policy) -> None:
    record.program = policy.program
    if policy.source_url:
        record.policy_url = policy.source_url
    record.policy_verified_at = policy.retrieved_at
    if policy.version:
        record.policy_revision = policy.version
    record.policy_text = policy.source_text
    record.policy_sha256 = policy.source_sha256
    record.in_scope_assets = policy.in_scope_assets()
    record.out_of_scope_assets = policy.out_of_scope_assets()
    record.exclusions = [r.class_key for r in policy.class_rules if r.eligible is False]
    record.severity_criteria = dict(policy.severity_definitions)
    record.policy_pricing = dict(policy.payouts)
    record.scope_effective_from = policy.scope_effective_from
    record.reward_conditions = "; ".join(
        f"{key}: {value}" for key, value in policy.payouts.items())
    if record.component in policy.staged_components:
        record.component_status = "staged"
    elif record.component in record.in_scope_assets:
        record.component_status = "active"


def refresh_policy(
    old_text: str,
    new_text: str,
    *,
    program: str,
    old_url: str = "",
    new_url: str = "",
    record: CandidateRecord | dict | None = None,
    known_issues: Any = None,
) -> RefreshResult:
    """Diff two policy texts and, optionally, re-evaluate a candidate record."""
    old = PolicyNormalizer().normalize(old_text, program=program, source_url=old_url)
    new = PolicyNormalizer().normalize(new_text, program=program, source_url=new_url)
    log = PolicyVersionLog(program)
    log.add(old)
    changes = log.add(new)

    result = RefreshResult(
        program=program,
        changed=bool(changes) or old.source_sha256 != new.source_sha256,
        old_sha256=old.source_sha256,
        new_sha256=new.source_sha256,
        changes=[change.to_dict() for change in changes],
    )
    if not result.changed:
        result.notes.append("policy text and modelled fields are identical")
    elif not changes:
        result.notes.append("policy text changed; no modelled field differed")
    if new.uncertainties:
        result.notes.append(
            f"{len(new.uncertainties)} uncertaint(ies) in the new policy were not guessed")

    if record is not None:
        candidate = (CandidateRecord.from_dict(record)
                     if isinstance(record, dict) else record)
        _apply_policy(candidate, new)
        if not new.source_url and candidate.policy_url:
            result.notes.append(
                "new policy supplied no source URL; the prior policy URL was preserved")
        if candidate.required_impact:
            result.notes.append(
                "required_impact was not re-derived from the normalized policy; "
                "it is left unchanged")
        if known_issues is not None:
            from ..bounty.known_gate import apply_known_issues

            result.known_issue = apply_known_issues(candidate, known_issues).to_dict()
        result.reassessment = gate(candidate).to_dict()
        result.record = candidate.to_dict()
    return result
