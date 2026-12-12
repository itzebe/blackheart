"""Wire the You.com duplicate check into the bounty gate's candidate record.

A search result is a lead, not a verdict. This helper runs
:func:`blackheart.intelligence.check_duplicate` over a candidate and records the
evidence in ``duplicate_check``. It sets ``known_or_fixed`` only when the caller
explicitly opts in (``assume_known``), because "a search found something similar"
is not the same as "the program already knows about this".

The gate remains the authority: this module only *fills* two of its fields and
never decides a disposition.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Optional

from ..bounty.gate import duplicate_check_established, duplicate_check_unchecked
from ..intelligence import check_duplicate
from ..intelligence.cache import QueryCache
from ..intelligence.dedupe import DedupeResult
from ..models import utcnow


def candidate_view(record: Any) -> SimpleNamespace:
    """A finding-shaped view of a ``CandidateRecord`` for the dedupe scorer."""
    return SimpleNamespace(
        finding_id=str(getattr(record, "candidate_id", "") or "candidate"),
        title=str(getattr(record, "candidate_id", "") or ""),
        component=str(getattr(record, "component", "") or ""),
        target=str(getattr(record, "target", "") or ""),
        category=str(getattr(record, "vulnerability_class", "") or ""),
        root_cause=str(getattr(record, "root_cause", "") or ""),
        vulnerable_implementation=str(getattr(record, "demonstrated_impact", "") or ""),
        why_controls_failed="",
    )


def dedupe_candidate(record: Any, *, searcher: Any = None,
                     cache: Optional[QueryCache] = None,
                     allow_fallback: bool = True,
                     assume_known: bool = False,
                     count: int = 8) -> DedupeResult:
    """Run the duplicate check and record its evidence on ``record``.

    ``duplicate_check`` is filled when the record states no check, or when the
    one it states is *not* an established check (unchecked, unknown, thin-only or
    stale) -- a completed search may replace a failed attempt, because otherwise
    an earlier outage would block every later successful check. A completed check
    (an operator's own evidence, or a strong-match URL) is never overwritten.
    ``known_or_fixed`` is set only with ``assume_known=True`` and only when a
    strong match exists.
    """
    result = check_duplicate(candidate_view(record), searcher=searcher,
                             cache=cache, count=count,
                             allow_fallback=allow_fallback)
    existing = str(getattr(record, "duplicate_check", "") or "")
    established = duplicate_check_established(existing)[0] if existing else False
    # A failed attempt is recorded as such (replacing an earlier failed attempt),
    # and a completed search replaces a failed or stale one. A completed check is
    # never overwritten -- not even by an outage.
    if (duplicate_check_unchecked(existing) or (result.searched and not established)):
        record.duplicate_check = result.gate_hints()["duplicate_check"]
        record.duplicate_check_at = utcnow()
        record.duplicate_check_source = "search"
    if assume_known and getattr(record, "known_or_fixed", None) is None \
            and result.duplicate:
        record.known_or_fixed = True
    return result
