"""One target-agnostic loop, one honest verdict.

``unaided`` is a dispatcher, not a new engine. A local source tree runs the
source pipeline; a live address runs the attested pipeline. Both already derive
their own hypothesis. This layer only decides what the result means and refuses
to turn a witness into a payable finding.

Verdict ladder:

* ``FOUND``       a certified witness exists (never ``payable``).
* ``NO_FINDINGS`` no violation within the bound and the model is complete.
* ``INCOMPLETE``  the model has reachable gaps; not a clean result.
* ``UNRESOLVED``  a lead or an unresolved stage; not a finding.
* ``BLOCKED``     attestation, modelling or the run itself failed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .pipeline import PipelineConfig, PipelineResult, run_pipeline, run_source_pipeline

FOUND = "FOUND"
NO_FINDINGS = "NO_FINDINGS"
INCOMPLETE = "INCOMPLETE"
UNRESOLVED = "UNRESOLVED"
BLOCKED = "BLOCKED"

_BLOCKED_STATUSES = frozenset({
    "NOT_VERIFIED", "UNMODELLED", "BLOCKED", "ERROR", "UNFALSIFIED",
})


@dataclass
class UnaidedResult:
    target: str
    kind: str
    verdict: str
    status: str
    reasons: list[str] = field(default_factory=list)
    finding_id: str = ""
    model_gaps: int = 0
    payable: bool = False
    note: str = ""
    next_action: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _gap_count(coverage: object) -> int:
    """A coverage ledger may carry a list of gaps or a numeric count."""
    if not isinstance(coverage, dict):
        return 0
    gaps = coverage.get("gaps", 0)
    if isinstance(gaps, (list, tuple, set)):
        return len(gaps)
    try:
        return int(gaps or 0)
    except (TypeError, ValueError):
        return 0


def verdict_for(result: PipelineResult, *, kind: str) -> str:
    """Map a pipeline status to the one verdict a caller may gate on."""
    status = result.status
    gaps = _gap_count(result.model_coverage)
    if status in _BLOCKED_STATUSES:
        return BLOCKED
    if status in ("INCOMPLETE", "INCONCLUSIVE"):
        return INCOMPLETE
    if status == "VERIFIED":
        return FOUND
    if status == "NO_VIOLATION":
        return INCOMPLETE if gaps else NO_FINDINGS
    if status in ("UNRESOLVED", "LEADS_ONLY"):
        return UNRESOLVED
    return BLOCKED


def _next_action(verdict: str, kind: str) -> str:
    if verdict == FOUND:
        return ("run independent verification, then the bounty gate; a witness "
                "is not a payable finding")
    if verdict == BLOCKED:
        return "resolve the named blocker and rerun"
    if verdict == INCOMPLETE:
        return "close the named model gaps; a no-violation result is not clean"
    if verdict == NO_FINDINGS:
        return "no violation within the bound; this is not proof of safety"
    return "resolve the lead or bind a deployment; a lead is not a finding"


def run_unaided(*, source: str = "", address: str = "", chain_id: int = 0,
                contract: str = "", rpc: str = "", depth: int = 4,
                budget: int = 200_000, poc: bool = False) -> UnaidedResult:
    """Run exactly one target, source tree or live address, and judge it."""
    if bool(source) == bool(address):
        raise ValueError("pass exactly one of source or address")
    if source:
        result = run_source_pipeline(PipelineConfig(
            source_path=source,
            contract_name=contract,
            protocol=True,
            max_depth=depth,
            certify_max_sequences=budget,
            run_poc=poc,
            dataflow=True,
            manipulation=True,
            write_finding=False,
            write_report=False,
        ))
        target, kind = source, "source"
    else:
        result = run_pipeline(PipelineConfig(
            chain_id=chain_id,
            address=address,
            rpc=rpc,
            max_depth=depth,
            certify_max_sequences=budget,
            run_poc=poc,
            write_finding=False,
            write_report=False,
        ))
        target, kind = address, "address"

    verdict = verdict_for(result, kind=kind)
    gaps = _gap_count(result.model_coverage)
    note = {
        FOUND: "a certified witness is not a payable finding",
        NO_FINDINGS: "no violation within the bound; not proof of safety",
        INCOMPLETE: "reachable items are outside the model; the result is not clean",
        UNRESOLVED: "a lead or unresolved stage; never a finding",
        BLOCKED: "the run did not reach a model verdict",
    }[verdict]
    return UnaidedResult(
        target=target,
        kind=kind,
        verdict=verdict,
        status=result.status,
        reasons=list(result.reasons),
        finding_id=result.finding_id,
        model_gaps=gaps,
        payable=False,
        note=note,
        next_action=_next_action(verdict, kind),
    )


def render_result(result: UnaidedResult) -> str:
    lines = [
        f"{result.verdict:12} {result.target} ({result.kind})",
        f"  status: {result.status}",
        f"  payable: {result.payable}",
        f"  next: {result.next_action}",
    ]
    for reason in result.reasons:
        lines.append(f"  reason: {reason}")
    if result.model_gaps:
        lines.append(f"  model gaps: {result.model_gaps}")
    return "\n".join(lines)
