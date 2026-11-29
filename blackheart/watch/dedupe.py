"""Known-issue lookup for a watch target (You.com duplicate check).

When a watched target changes, the question is not only "what moved" but "has
this already been reported?". This maps a :class:`~blackheart.watch.registry.Target`
onto the dedupe scorer and returns the same honest statuses
(``LIKELY_DUPLICATE`` / ``KNOWN_FIXED`` / ``RELATED`` / ``NO_MATCH`` /
``UNKNOWN``). A result is a lead, never a verdict.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Optional

from ..intelligence import check_duplicate
from ..intelligence.dedupe import DedupeResult


def target_view(target: Any) -> SimpleNamespace:
    """A finding-shaped view of a watch target for the dedupe scorer."""
    repo = target.repos[0].repo if getattr(target, "repos", ()) else ""
    contract = target.contracts[0].address if getattr(target, "contracts", ()) else ""
    focus = " ".join(getattr(target, "focus", ()) or ())
    return SimpleNamespace(
        finding_id=str(getattr(target, "slug", "") or "target"),
        title=f"{getattr(target, 'name', '')} {focus}".strip(),
        component=repo or contract,
        target=str(getattr(target, "name", "") or ""),
        category=focus,
        root_cause=str(getattr(target, "notes", "") or ""),
        vulnerable_implementation="",
        why_controls_failed="",
    )


def dedupe_target(target: Any, *, searcher: Any = None,
                  cache: Optional[Any] = None,
                  allow_fallback: bool = False,
                  count: int = 8) -> DedupeResult:
    return check_duplicate(target_view(target), searcher=searcher, cache=cache,
                           count=count, allow_fallback=allow_fallback)
