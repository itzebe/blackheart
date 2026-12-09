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
                     allow_fallback: bool = False,
                     assume_known: bool = False,
                     count: int = 8) -> DedupeResult:
    """Run the duplicate check and record its evidence on ``record``.

    ``duplicate_check`` is filled only when the record does not already state a
    check (an operator's own evidence is never overwritten). ``known_or_fixed``
    is set only with ``assume_known=True`` and only when a strong match exists.
    """
    result = check_duplicate(candidate_view(record), searcher=searcher,
                             cache=cache, count=count,
                             allow_fallback=allow_fallback)
    if not getattr(record, "duplicate_check", ""):
        record.duplicate_check = result.gate_hints()["duplicate_check"]
        record.duplicate_check_at = utcnow()
        record.duplicate_check_source = "search"
    if assume_known and getattr(record, "known_or_fixed", None) is None \
            and result.duplicate:
        record.known_or_fixed = True
    return result
