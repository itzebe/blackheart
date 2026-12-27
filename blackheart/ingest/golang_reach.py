"""Go adapter over the universal reachability engine (``blackheart.reachability``).

Kept as a thin, backwards-compatible shim so ``evaluate_go`` and callers that name
``GoReachIndex`` / the label constants keep working. The algorithm and vocabulary
live in one place now: :mod:`blackheart.reachability`.
"""

from __future__ import annotations

from ..reachability import (  # noqa: F401 - re-exported for callers
    BOUNDED,
    CLIENT_SDK,
    DB_INTERNAL,
    NO_ENTRY,
    REACHABILITY_RANK,
    REMOTE,
    UNKNOWN,
    Callable,
    ReachGraph,
    callables_from_go,
    classify as _classify,
)


class GoReachIndex:
    """Reverse call index over a recovered Go surface, classified by the core engine."""

    def __init__(self, report) -> None:
        self._callables = callables_from_go(report)
        self._graph = ReachGraph(self._callables)
        self._by_key = {c.key(): c for c in self._callables}
        self._by_path_name: dict[tuple, Callable] = {}
        for c in self._callables:
            self._by_path_name.setdefault((c.path, c.name), c)

    def _view(self, func) -> Callable | None:
        c = self._by_key.get((func.path, func.line, func.name, func.receiver))
        if c is None:
            c = self._by_path_name.get((func.path, func.name))
        return c

    def reachable_from_entry(self, func, *, max_depth: int = 10) -> bool:
        c = self._view(func)
        return bool(c is not None and self._graph.reachable_from_entry(c, max_depth=max_depth))

    def classify(self, func) -> str:
        c = self._view(func)
        return _classify(c, self._graph) if c is not None else UNKNOWN
