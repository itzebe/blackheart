"""Feed a program's known-issue corpus into the bounty gate.

The gate already treats ``known_or_fixed`` as fatal: a candidate carrying it is
``VALID_NOT_PAYABLE`` before any other question is asked. This module is the only
place that sets it from the program's *own documents*, so the exclusion is
reproducible and cites the issue it matched.

Two rules keep it honest:

  * a ``POSSIBLY_KNOWN`` match records the evidence in ``duplicate_check`` but
    does **not** set ``known_or_fixed`` -- "close to something known" is a reason
    to read, not a verdict;
  * an operator's own ``duplicate_check`` text is never overwritten.
"""

from __future__ import annotations

from typing import Any, Optional

from ..program_intel.known import KnownIssueCorpus, KnownMatch, Verdict

__all__ = ["candidate_text", "apply_known_issues"]


def candidate_text(record: Any) -> str:
    """The parts of a candidate a known issue could restate."""
    fields = (
        getattr(record, "candidate_id", ""),
        getattr(record, "component", ""),
        getattr(record, "target", ""),
        getattr(record, "vulnerability_class", ""),
        getattr(record, "root_cause", ""),
        getattr(record, "demonstrated_impact", ""),
        getattr(record, "required_impact", ""),
    )
    return " ".join(str(f) for f in fields if f)


def apply_known_issues(record: Any, corpus: Optional[KnownIssueCorpus]) -> KnownMatch:
    """Screen ``record`` against the corpus and fill the gate's two fields.

    Returns the match so a caller can report it. A ``None`` corpus is reported as
    ``UNVERIFIED``: the program's documents were not read, and that is stated
    rather than treated as "novel".
    """
    if corpus is None:
        return KnownMatch(
            verdict=Verdict.UNVERIFIED,
            reason="no known-issue corpus supplied; the program's documents were not read",
        )

    match = corpus.match(
        candidate_text(record),
        category=str(getattr(record, "vulnerability_class", "") or ""),
        asset=str(getattr(record, "component", "") or getattr(record, "target", "") or ""),
    )

    if match.verdict is Verdict.KNOWN:
        record.known_or_fixed = True
        if not getattr(record, "duplicate_check", ""):
            record.duplicate_check = (
                f"documented known issue {match.issue.issue_id if match.issue else ''}"
                f" ({match.score:.2f}): {match.issue.text if match.issue else ''}"
                f"{' — ' + match.issue.source_url if match.issue and match.issue.source_url else ''}"
            )
    elif match.verdict is Verdict.POSSIBLY_KNOWN:
        if not getattr(record, "duplicate_check", ""):
            record.duplicate_check = (
                f"possible known issue ({match.score:.2f}), needs review before work: "
                f"{match.reason}"
            )
    return match
