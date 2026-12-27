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

from ..models import utcnow
from ..program_intel.known import (KnownIssueCorpus, KnownMatch, Verdict,
                                   root_cause_signature)

__all__ = ["candidate_text", "apply_known_issues", "known_issue_screen"]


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
        match = KnownMatch(
            verdict=Verdict.UNVERIFIED,
            reason="no known-issue corpus supplied; the program's documents were not read",
        )
        record.known_issue_check = match.to_dict()
        return match

    text = candidate_text(record)
    category = str(getattr(record, "vulnerability_class", "") or "")
    component = str(getattr(record, "component", "")
                    or getattr(record, "target", "") or "")
    invariant = str(getattr(record, "invariant_id", "")
                    or getattr(record, "root_cause", "") or "")

    # Prefer the structured root-cause screen: it needs the same class plus the
    # same component or invariant, so a shared generic word cannot exclude a
    # candidate. Fall back to token matching only when no structured field exists.
    signature = root_cause_signature(text, category=category,
                                     component=component, invariant=invariant)
    token_match = corpus.match(text, category=category, asset=component)
    if signature.empty:
        match = token_match
    else:
        root_match = corpus.match_root_cause(signature)
        issue = root_match.issue
        same_class = bool(issue and signature.category
                          and issue.category == signature.category)
        if (root_match.verdict is Verdict.POSSIBLY_KNOWN
                and token_match.verdict is Verdict.KNOWN and same_class):
            # The structured key names the host, not the endpoint. A real phrase
            # match inside the same class is the endpoint the issue names, so the
            # token verdict is the more precise one here.
            match = token_match
        else:
            match = root_match

    record.known_issue_check = match.to_dict()
    if match.verdict is Verdict.KNOWN:
        record.known_or_fixed = True
        if not getattr(record, "duplicate_check", ""):
            record.duplicate_check = (
                f"documented known issue {match.issue.issue_id if match.issue else ''}"
                f" ({match.score:.2f}): {match.issue.text if match.issue else ''}"
                f"{' — ' + match.issue.source_url if match.issue and match.issue.source_url else ''}"
            )
            record.duplicate_check_at = utcnow()
            record.duplicate_check_source = "known-issue-corpus"
    elif match.verdict is Verdict.POSSIBLY_KNOWN:
        if not getattr(record, "duplicate_check", ""):
            record.duplicate_check = (
                f"possible known issue ({match.score:.2f}), needs review before work: "
                f"{match.reason}"
            )
            record.duplicate_check_at = utcnow()
            record.duplicate_check_source = "known-issue-corpus"
    return match


def known_issue_screen(record: Any) -> tuple[str, str]:
    """The recorded known-issue verdict, normalised for the gate.

    Returns ``(verdict, reason)`` where verdict is one of ``NOVEL``, ``KNOWN``,
    ``POSSIBLY_KNOWN``, ``UNVERIFIED`` or ``MISSING``. Only ``NOVEL`` -- the
    program's own documents were read and no documented issue matched -- may
    support a payable determination. ``UNVERIFIED`` and ``MISSING`` are not
    "novel", and ``POSSIBLY_KNOWN`` needs a human read before work continues.
    """
    check = dict(getattr(record, "known_issue_check", {}) or {})
    raw_verdict = check.get("verdict")
    verdict = str(getattr(raw_verdict, "value", raw_verdict) or "").strip().upper()
    reason = str(check.get("reason") or "")
    if verdict == Verdict.NOVEL.value:
        return "NOVEL", reason or "screened against the program's known issues; no match"
    if verdict == Verdict.KNOWN.value:
        return "KNOWN", reason or "a documented known issue matches this candidate"
    if verdict == Verdict.POSSIBLY_KNOWN.value:
        return "POSSIBLY_KNOWN", ("possible known issue: " + reason
                                  if reason else
                                  "a possible known issue needs a human read")
    if verdict == Verdict.UNVERIFIED.value:
        return "UNVERIFIED", reason or (
            "the program's known-issue corpus was not read or is empty")
    return "MISSING", (
        "no known-issue screen is recorded; run `blackheart preflight --program "
        "<program> --doc <url|file> ...` and `blackheart known-issues screen`")
