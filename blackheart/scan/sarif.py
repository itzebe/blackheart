"""SARIF 2.1.0 export for scan leads.

A scan lead is not a finding, and the SARIF says so: every result carries
``properties.lead: true`` and ``properties.triage`` with the static disposition.
The result ``level`` is a presentation hint derived from the severity hint, not
a verdict.

This is deliberately separate from the findings repository's SARIF export: that
one round-trips evidence-gated findings, this one carries breadth leads so a CI
job can annotate a pull request without pretending a regex is a finding.
"""

from __future__ import annotations

from .model import ScanReport

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _blind_spots(report: ScanReport) -> dict:
    """The scan's blind-spot ledger, carried into the CI artifact."""
    from ..limits import for_scan

    return for_scan(report).to_dict()


def to_sarif(report: ScanReport) -> dict:
    """Render a scan report as a SARIF 2.1.0 log."""
    rules: list[dict] = []
    seen: set[str] = set()
    for flag in report.flags:
        if flag.rule in seen:
            continue
        seen.add(flag.rule)
        rules.append(
            {
                "id": flag.rule,
                "name": flag.rule,
                "shortDescription": {"text": flag.rationale or flag.rule},
                "properties": {
                    "category": flag.category,
                    "severityHint": flag.severity_hint,
                    "lead": True,
                },
            }
        )

    triage_by = {(t.rule, t.path, t.line): t for t in report.triage}
    results: list[dict] = []
    for flag in report.flags:
        t = triage_by.get((flag.rule, flag.path, flag.line))
        results.append(
            {
                "ruleId": flag.rule,
                "level": _LEVEL.get(flag.severity_hint, "warning"),
                "message": {
                    "text": f"{flag.rationale} {flag.question}".strip()
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": flag.path},
                            "region": {"startLine": flag.line},
                        }
                    }
                ],
                "properties": {
                    "category": flag.category,
                    "severityHint": flag.severity_hint,
                    "lead": True,
                    "triage": t.disposition if t else "UNKNOWN",
                    "evidence": flag.evidence,
                    "honesty": "A flag is a lead, never a finding.",
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "blackheart-scan",
                        "informationUri": "https://github.com/itzebe/blackheart",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "verdict": report.verdict,
                    "root": report.root,
                    "suppressed": [s.as_dict() for s in report.suppressed],
                    "suppressed_count": len(report.suppressed),
                    "blind_spots": _blind_spots(report),
                },
            }
        ],
    }
