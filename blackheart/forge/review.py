"""The commit review: what a change touched, what the certifier found, and the
residual it could not close.

This is the local form of an agentic commit review (Big Sleep's shape): read the
delta first, certify the changed surface, and end in a witness or a named
residual. It is composed from :func:`blackheart.delta_audit.delta_audit`; it adds
no engine and never upgrades a lead. A review that finds nothing is "not found
within budget", never "clean".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..delta_audit import delta_audit

#: A review is only a *finding* when a witness reproduced. A certified lead is
#: still a lead; every other status is a residual, not a clean target.
WITNESS_STATUSES = ("REPRODUCED", "CERTIFIED_LEAD")


@dataclass
class Review:
    """One commit review: the delta, the verdict and the next action."""

    target: str
    since: str = ""
    status: str = "INCOMPLETE"
    pipeline_status: str = ""
    invariant: str = ""
    changed_files: list[str] = field(default_factory=list)
    changed_functions: list[str] = field(default_factory=list)
    leads: list[dict] = field(default_factory=list)
    residual: dict | None = None
    next_actions: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def has_witness(self) -> bool:
        return self.status in WITNESS_STATUSES

    def to_dict(self) -> dict:
        return {
            "target": self.target, "since": self.since, "status": self.status,
            "pipeline_status": self.pipeline_status,
            "invariant": self.invariant,
            "changed_files": list(self.changed_files),
            "changed_functions": list(self.changed_functions),
            "leads": list(self.leads),
            "residual": self.residual,
            "next_actions": list(self.next_actions),
            "notes": list(self.notes),
            "has_witness": self.has_witness,
        }

    def render(self) -> str:
        lines = [f"# Commit review — {self.target}"]
        if self.since:
            lines.append(f"since {self.since}")
        lines.append("")
        lines.append(f"status: {self.status}")
        if self.pipeline_status:
            lines.append(f"pipeline: {self.pipeline_status}")
        if self.invariant:
            lines.append(f"invariant: {self.invariant}")
        if self.changed_files:
            lines.append("changed files: " + ", ".join(self.changed_files))
        if self.changed_functions:
            lines.append("changed functions: " + ", ".join(self.changed_functions))
        if self.leads:
            lines.append(f"leads: {len(self.leads)}")
            for lead in self.leads[:12]:
                kind = lead.get("kind") or lead.get("rule") or "lead"
                where = lead.get("location") or lead.get("file") or ""
                message = lead.get("rationale") or lead.get("evidence") or ""
                lines.append(f"- {kind} {where} {message}".rstrip())
        else:
            lines.append("leads: none")
        if self.residual:
            lines.append(
                f"residual: {self.residual.get('kind', 'unknown')} — "
                f"{self.residual.get('detail', '')}")
        if self.next_actions:
            lines.append("next:")
            for action in self.next_actions:
                lines.append(
                    f"- {action.get('action', '')} — {action.get('why', '')}"
                    f" ({action.get('cost', '')})")
        for note in self.notes:
            lines.append(f"note: {note}")
        if not self.has_witness and not self.leads:
            lines.append("")
            lines.append("not found within budget — this is not a clean target.")
        return "\n".join(lines) + "\n"


def review(
    source: str,
    *,
    since: str = "",
    contract: str = "",
    depth: int = 4,
    certify_budget: int = 200_000,
    protocol: bool = False,
    scan_leads: bool = True,
) -> Review:
    """Audit a change and return its review.

    ``since`` is the git ref the change is measured from; with no ref the audit
    is cold and says so. The verdict is ``delta_audit``'s, verbatim.
    """
    result = delta_audit(
        source, base_ref=since, contract=contract, depth=depth,
        certify_budget=certify_budget, protocol=protocol, scan_leads=scan_leads)
    delta = result.delta or {}
    pipeline = result.pipeline or {}
    return Review(
        target=result.target,
        since=since,
        status=result.status,
        pipeline_status=result.pipeline_status,
        invariant=result.invariant_id,
        changed_files=list(delta.get("files") or []),
        changed_functions=list(delta.get("functions") or []),
        leads=list(pipeline.get("leads") or []),
        residual=result.residual.to_dict() if result.residual else None,
        next_actions=[action.to_dict() for action in result.next_actions],
        notes=list(result.notes),
    )
