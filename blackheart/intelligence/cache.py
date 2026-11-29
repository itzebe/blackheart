"""Content-addressed cache for external search results.

The operator's complaint is duplicate work: the same query run twice returns the
same pages and costs the same money. This cache keys a search by
``(query, count, provider order, allow_fallback)`` and stores the serialised
:class:`~blackheart.intelligence.youcom.IntelResult`, so a repeated lookup is
served locally and a provider is never asked the same question twice within the
TTL.

The cache is deliberately dumb: it stores what the provider returned (including
a failure) and never invents a result. A missing, corrupt, or expired entry is a
miss, and the caller goes to the network exactly as before.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Optional

from .youcom import IntelResult, Source

#: A day is long enough to collapse a hunt's repeated queries and short enough
#: that a stale advisory does not outlive its usefulness.
DEFAULT_TTL = 24 * 3600


def default_cache_dir() -> Path:
    """The per-user cache location (``$XDG_CACHE_HOME/blackheart/search``)."""
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "blackheart" / "search"


def result_from_dict(payload: dict) -> IntelResult:
    """Rebuild an :class:`IntelResult` from ``to_dict()`` (sources included)."""
    result = IntelResult(
        operation=payload.get("operation", "search"),
        ok=bool(payload.get("ok", False)),
        error=payload.get("error", ""),
        error_kind=payload.get("error_kind", ""),
        text=payload.get("text", ""),
        content_type=payload.get("content_type", ""),
        warnings=list(payload.get("warnings", [])),
        paid=bool(payload.get("paid", False)),
        latency_ms=float(payload.get("latency_ms", 0.0) or 0.0),
        raw_status=int(payload.get("raw_status", 0) or 0),
        query=payload.get("query", ""),
        provider=payload.get("provider", ""),
    )
    result.sources = [
        Source(
            url=str(s.get("url", "")),
            title=str(s.get("title", "")),
            snippets=list(s.get("snippets", [])),
            description=str(s.get("description", "")),
            page_age=str(s.get("page_age", "")),
            provider=str(s.get("provider", "")),
        )
        for s in payload.get("sources", [])
    ]
    return result


class QueryCache:
    """A small on-disk cache of search results, keyed by the exact request."""

    def __init__(self, root: str | os.PathLike, *, ttl: int = DEFAULT_TTL,
                 clock=time.time) -> None:
        self.root = Path(root)
        self.ttl = int(ttl)
        self._clock = clock
        self.root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def key(query: str, *, count: int, order: tuple[str, ...],
            allow_fallback: bool) -> str:
        raw = json.dumps(
            {"q": query, "count": int(count), "order": list(order),
             "fallback": bool(allow_fallback)},
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _path(self, key: str) -> Path:
        return self.root / key[:2] / f"{key}.json"

    def get(self, key: str) -> Optional[IntelResult]:
        path = self._path(key)
        if not path.exists():
            return None
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            stored_at = float(record.get("stored_at", 0))
            payload = record["result"]
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if self._clock() - stored_at > self.ttl:
            return None
        return result_from_dict(payload)

    def put(self, key: str, result: IntelResult) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"stored_at": self._clock(), "result": result.to_dict()}),
            encoding="utf-8",
        )
        os.replace(tmp, path)

    def stats(self) -> dict:
        """Count entries, for an operator who wants to know the cache is real."""
        count = sum(1 for _ in self.root.rglob("*.json"))
        return {"root": str(self.root), "entries": count, "ttl_seconds": self.ttl}
