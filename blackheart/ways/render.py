"""Render the playbook as text or JSON."""

from __future__ import annotations

import json

from .model import DELEGATED, ERROR, NOT_APPLICABLE, SKIPPED, UNAVAILABLE, Report
from .registry import BY_KEY

_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2)


def render(report: Report) -> str:
    lines = [f"# The ways in -- {report.root}", ""]
    if report.languages:
        language_list = ", ".join(
            f"{name} ({report.tiers.get(name) or 'unknown tier'})"
            for name in report.languages
        )
        lines.append(f"languages: {language_list}")
    else:
        lines.append("languages: none detected")
    counts = report.counts()
    summary = ", ".join(f"{status} {count}" for status, count in sorted(counts.items()))
    lines.append(f"verdict: {report.verdict}"
                 f"{'' if report.complete else ' (incomplete coverage)'}")
    lines.append(f"techniques: {summary}")
    total, sites = len(report.leads), report.sites
    lines.append(
        f"leads: {total}"
        + (f" ({sites} distinct site{'s' if sites != 1 else ''})"
           if sites != total else "")
        + f"   digest: {report.digest[:16]}")
    lines.append("")
    lines.append("| technique | status | leads | what it looks for |")
    lines.append("| --- | --- | ---: | --- |")
    for run in report.runs:
        technique = BY_KEY[run.technique]
        lines.append(
            f"| {technique.name} (`{run.technique}`) | {run.status} | "
            f"{len(run.leads)} | {technique.discovers} |"
        )
    lines.append("")

    leads = sorted(report.leads, key=lambda lead: (_ORDER.get(lead.severity, 9),
                                                   lead.technique, lead.location))
    if leads:
        lines.append("## Leads (questions, not findings)")
        lines.append("")
        for lead in leads:
            lines.append(f"- [{lead.severity}] **{lead.title}** -- {lead.location}")
            lines.append(f"  - technique: `{lead.technique}`, class: `{lead.category}`")
            if lead.reachability:
                lines.append(f"  - reachability: {lead.reachability}")
            lines.append(f"  - evidence: {lead.evidence}")
            if lead.delta:
                lines.append("  - on the changed surface since --since")
            lines.append(f"  - question: {lead.question}")
        lines.append("")

    # A technique's own note is its verdict line and its denominator ("47,524
    # sequences", "compared 40 units in 12 files"). A clean run used to lose it,
    # which is a coverage claim without the number behind it.
    described = [
        run for run in report.runs
        if run.reason and run.status not in (DELEGATED, NOT_APPLICABLE, UNAVAILABLE)
        and not run.incomplete
    ]
    if described:
        lines.append("## What each technique read")
        lines.append("")
        for run in described:
            lines.append(f"- `{run.technique}`: {run.reason}")
        lines.append("")

    delegated = [run for run in report.runs if run.status == DELEGATED]
    if delegated:
        lines.append("## Deeper ways in, named not run")
        lines.append("")
        for run in delegated:
            technique = BY_KEY[run.technique]
            lines.append(f"- **{technique.name}** -- `{run.reason.removeprefix('run: ')}`")
            lines.append(f"  - {technique.discovers}")
            lines.append(f"  - limit: {technique.limitation}")
        lines.append("")

    not_run = [run for run in report.runs
               if run.status in (NOT_APPLICABLE, UNAVAILABLE, SKIPPED)]
    if not_run:
        lines.append("## Not run, and why")
        lines.append("")
        for run in not_run:
            technique = BY_KEY[run.technique]
            lines.append(f"- `{run.technique}` ({run.status}): "
                         f"{run.reason or 'no reason recorded'}")
            if run.status == UNAVAILABLE:
                lines.append(f"  - limit: {technique.limitation}")
        lines.append("")

    blocked = [run for run in report.runs if run.status == ERROR or run.incomplete]
    if blocked:
        lines.append("## Incomplete coverage")
        lines.append("")
        for run in blocked:
            detail = run.reason or "its own bound truncated the search"
            lines.append(f"- `{run.technique}`: {detail}")
        lines.append("")

    if report.notes:
        lines.append("## Notes")
        lines.append("")
        lines.extend(f"- {note}" for note in report.notes)
        lines.append("")

    lines.append(
        "A technique is a way of looking, never a fix. Nothing here edits code. "
        "NO_LEAD_IN_BOUND is a bounded negative, not a clean tree; BLIND means no "
        "technique could read the tree at all."
    )
    return "\n".join(lines)
