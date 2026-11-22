"""A durable, deduplicated corpus for long-running research.

Search results are only useful if the next run can see them. This store keeps
one hash-chained record per input identity, so a repeated input is returned
instead of recomputed, and the corpus can be integrity-checked like every other
BLACKHEART ledger. It is deliberately a store, not a search engine: callers
decide what an entry means.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .chainedlog import ChainedLog


def input_key(payload: Any) -> str:
    """A stable identity for an input, independent of dict ordering."""
    text = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class CorpusEntry:
    key: str
    verdict: str
    payload: dict
    new: bool = True

    def to_dict(self) -> dict:
        return {"key": self.key, "verdict": self.verdict, "payload": self.payload,
                "new": self.new}


class CorpusStore:
    """Append-only corpus keyed by the hash of its input."""

    def __init__(self, path: str | Path) -> None:
        self.log = ChainedLog(path)

    def add(self, payload: Any, *, verdict: str, result: Optional[dict] = None) -> CorpusEntry:
        key = input_key(payload)
        with self.log.transaction():
            existing = self.log.get(key)
            if existing is not None:
                return CorpusEntry(key, str(existing.get("verdict", "")),
                                   dict(existing.get("result") or {}), new=False)
            content = {"verdict": verdict, "result": dict(result or {}),
                       "input": payload}
            self.log.append(key, content)
        return CorpusEntry(key, verdict, dict(result or {}), new=True)

    def get(self, payload: Any) -> Optional[CorpusEntry]:
        key = input_key(payload)
        found = self.log.get(key)
        if found is None:
            return None
        return CorpusEntry(key, str(found.get("verdict", "")),
                           dict(found.get("result") or {}), new=False)

    def all(self) -> list[CorpusEntry]:
        return [CorpusEntry(key, str(content.get("verdict", "")),
                            dict(content.get("result") or {}), new=False)
                for key, content in sorted(self.log.state().items())]

    def verify_integrity(self) -> dict:
        return self.log.verify_integrity()
