"""Grounding a finding record: every citation in it must resolve.

A finding record carries three kinds of reference an author can fabricate: a
root-cause file and location, a free-form set of ``source_refs``, and the code
it quotes as ``vulnerable_implementation``. It also cites evidence ids, which
must resolve in the content-addressed store.

:func:`ground_record` turns each of those into a claim and audits it against a
supplied source root. A code quote that is not in the file it cites is
``CONTRADICTED`` -- the one failure mode that reads like a real finding while
being invented. :func:`confirm_with_grounding` applies the same audit before a
record may become ``CONFIRMED``.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Optional

from .audit import (
    CONTRADICTED,
    GROUNDED,
    UNVERIFIABLE,
    ClaimResult,
    GroundingReport,
    audit_claims,
)
from .claims import Claim

_CITATION_RE = re.compile(
    r"^\s*`?(?P<path>[\w][\w./-]*\.(?:sol|vy|rs|go|ts|js|mjs|move|cairo|py|java|kt|"
    r"swift|php|rb|cs|fc|func|tact))`?(?::(?P<line>\d+))?")


def parse_source_ref(ref: str) -> Optional[tuple[str, Optional[int]]]:
    """``"src/Vault.sol:42 (note)"`` -> ``("src/Vault.sol", 42)``."""
    match = _CITATION_RE.match(ref or "")
    if not match:
        return None
    line = match.group("line")
    return match.group("path"), int(line) if line else None


def record_claims(record: Any) -> tuple[list[Claim], list[Claim]]:
    """Split a record's references into (verifiable, unverifiable) claims."""
    verifiable: list[Claim] = []
    unverifiable: list[Claim] = []

    root_file = (getattr(record, "root_cause_file", "") or "").strip()
    if root_file:
        verifiable.append(Claim(kind="file", path=root_file,
                                note="root_cause_file"))
    location = (getattr(record, "root_cause_location", "") or "").strip()
    if location:
        parsed = parse_source_ref(location)
        if parsed is None:
            unverifiable.append(Claim(
                kind="conclusion",
                text=f"root_cause_location {location!r} names no file",
                note="root_cause_location"))
        else:
            path, line = parsed
            verifiable.append(Claim(kind="file_line", path=path, line=line,
                                    note="root_cause_location"))

    for ref in getattr(record, "source_refs", []) or []:
        parsed = parse_source_ref(str(ref))
        if parsed is None:
            unverifiable.append(Claim(
                kind="conclusion", text=f"source ref {ref!r} names no file",
                note="source_refs"))
            continue
        path, line = parsed
        verifiable.append(Claim(kind="file_line", path=path, line=line,
                                note="source_refs"))

    implementation = (getattr(record, "vulnerable_implementation", "") or "").strip()
    if implementation:
        if root_file:
            verifiable.append(Claim(kind="quote", path=root_file,
                                    quote=implementation,
                                    note="vulnerable_implementation"))
        else:
            unverifiable.append(Claim(
                kind="conclusion",
                text="vulnerable_implementation is quoted with no root_cause_file",
                note="vulnerable_implementation"))

    for evidence_id in getattr(record, "evidence_ids", []) or []:
        verifiable.append(Claim(kind="evidence", name=str(evidence_id),
                                note="evidence_ids"))
    return verifiable, unverifiable


def ground_record(
    record: Any,
    *,
    root: str,
    findings_root: Optional[str] = None,
    evidence_root: Optional[str] = None,
) -> GroundingReport:
    """Audit every reference in ``record`` against ``root`` and its stores."""
    verifiable, unverifiable = record_claims(record)
    report = audit_claims(verifiable, root=root, findings_root=findings_root,
                          evidence_root=evidence_root)
    for claim in unverifiable:
        report.results.append(ClaimResult(claim, UNVERIFIABLE, claim.text))
    return report


def confirm_with_grounding(
    repo: Any,
    finding_id: str,
    *,
    root: str,
    evidence_exists: Callable[[str], bool],
    evidence_root: Optional[str] = None,
    require_source: bool = True,
    note: str = "",
) -> tuple[bool, str]:
    """Confirm a finding only when its references resolve *and* its evidence does.

    ``require_source=True`` refuses a record with no file reference at all: a
    confirmation that names no source is not grounded, even when its evidence
    ids happen to exist.
    """
    record = repo.get(finding_id)
    if record is None:
        return False, f"no such finding: {finding_id}"
    report = ground_record(record, root=root, evidence_root=evidence_root)
    source_kinds = {"file", "file_line", "symbol", "quote"}
    if require_source and not any(r.claim.kind in source_kinds for r in report.results):
        return False, ("grounding refused: the record names no source file and no "
                       "source ref, so no code reference in it is grounded")
    if not report.ok:
        failures = report.failures()
        reason = "; ".join(f"{r.claim.kind}: {r.detail}" for r in failures[:3])
        if not reason and report.document_errors:
            reason = report.document_errors[0]
        return False, f"grounding refused: {reason or 'nothing was verified'}"
    from ..findings import confirm_with_evidence

    return confirm_with_evidence(repo, finding_id, evidence_exists=evidence_exists,
                                 note=note)


def record_grounding_summary(report: GroundingReport) -> dict:
    """A compact summary to embed on a record or a report."""
    return {
        "status": report.status,
        "counts": report.counts,
        "grounded": report.status == GROUNDED,
        "contradicted": report.status == CONTRADICTED,
        "failures": [
            {"kind": r.claim.kind, "detail": r.detail}
            for r in report.failures()
        ],
    }
