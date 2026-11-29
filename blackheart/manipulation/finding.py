"""Turn a manipulation plan into durable findings-repository lead records.

A lead is a hypothesis, so every record is ``UNCONFIRMED``: it carries the
mechanism, the preconditions, the probe, the evidence lines and the honest
limitation, and it can never read back as a confirmed vulnerability. The id is
content-derived, so re-recording the same lead appends a new state rather than
creating a second identity.
"""

from __future__ import annotations

import hashlib
import re

from ..findings import FindingRecord, FindingVerdict
from .plan import ManipulationPlan

_LEAD_STATUS = FindingVerdict.UNCONFIRMED.value
_PATH_LINE = re.compile(r"^(?P<path>[^:]+):(?P<line>\d+)$")


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").upper()[:40] or "LEAD"


def _lead_id(target: str, lead: dict) -> str:
    digest = hashlib.sha256(
        f"{target}|{lead.get('id', '')}|{lead.get('probe', '')}".encode()
    ).hexdigest()[:10].upper()
    return f"MLEAD-{_slug(target)}-{_slug(lead.get('id', ''))}-{digest}"


def plan_to_finding_records(plan: ManipulationPlan, *,
                            repository: str = "") -> tuple[FindingRecord, ...]:
    """One ``UNCONFIRMED`` record per lead, with its chain as a related id."""
    chains_by_step: dict[str, set[str]] = {}
    for chain in plan.chains:
        text = " -> ".join(chain["steps"])
        for step in chain["steps"]:
            chains_by_step.setdefault(step, set()).add(text)

    records: list[FindingRecord] = []
    for lead in plan.leads:
        refs = list(lead.get("evidence", []))
        root_path = root_line = ""
        if refs:
            match = _PATH_LINE.match(refs[0])
            if match:
                root_path = match.group("path")
                root_line = match.group("line")
        related = sorted(chains_by_step.get(lead.get("id", ""), set()))
        records.append(FindingRecord(
            finding_id=_lead_id(plan.target, lead),
            title=f"Manipulation lead: {lead.get('name', lead.get('id', 'lead'))}",
            target=plan.target,
            component=lead.get("family", ""),
            status=_LEAD_STATUS,
            category=lead.get("family", ""),
            severity="info",
            security_boundary="unprivileged",
            hypothesis=lead.get("mechanism", ""),
            attacker_assumptions=list(lead.get("preconditions", [])),
            attack_preconditions=list(lead.get("preconditions", [])),
            attack_sequence=related or [lead.get("id", "")],
            repro_steps=[lead["probe"]] if lead.get("probe") else [],
            expected_behavior=lead.get("impact", ""),
            source_refs=refs,
            root_cause_file=root_path,
            root_cause_location=f"{root_path}:{root_line}" if root_path else "",
            remaining_uncertainty=lead.get("limitations", ""),
            related=related,
            authorizations=[repository] if repository else [],
        ))
    return tuple(records)


def write_plan_findings(repo, plan: ManipulationPlan, *,
                        repository: str = "") -> tuple[FindingRecord, ...]:
    """Persist each lead record; returns the records actually written."""
    records = plan_to_finding_records(plan, repository=repository)
    for record in records:
        repo.add(record)
    return records
