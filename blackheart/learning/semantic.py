"""Semantic recall over findings and research records (stdlib BM25).

Keyword memory fails the way keyword search always fails: it finds a finding only
when the operator remembers the exact word. This index ranks documents by BM25
over a small, dependency-free tokeniser, so "reentrancy in the withdraw path"
retrieves a record filed as "recursive external call before balance update".

It is retrieval, not reasoning: a hit is a lead to read, never a verdict, and a
miss says nothing about whether the record exists.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

_WORD = re.compile(r"[a-z0-9_]+")
STOPWORDS = frozenset(
    "a an and are as at be by for from has have in is it its of on or that the "
    "this to was were will with".split()
)

#: Fields joined into a document's searchable text, in a stable order.
TEXT_FIELDS = (
    "title", "summary", "category", "vulnerability_class", "component", "target",
    "status", "severity", "root_cause", "root_cause_file", "root_cause_location",
    "vulnerable_implementation", "design_mistake", "why_controls_failed",
    "hypothesis", "consequences", "impact", "actual_outcome", "expected_impact",
    "false_positive_reason", "attack_sequence", "attack_scenarios",
)


def tokenize(text: str) -> list[str]:
    return [t for t in _WORD.findall(str(text).lower())
            if len(t) > 1 and t not in STOPWORDS]


def record_text(mapping: dict) -> str:
    """Flatten the useful fields of a finding/research record into one document."""
    parts: list[str] = []
    for key in TEXT_FIELDS:
        value = mapping.get(key)
        if isinstance(value, (list, tuple)):
            value = " ".join(str(v) for v in value)
        if value:
            parts.append(str(value))
    return " ".join(parts)


@dataclass(frozen=True)
class SearchHit:
    doc_id: str
    score: float
    text: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"doc_id": self.doc_id, "score": round(self.score, 6),
                "text": self.text, "metadata": dict(self.metadata)}


class BM25Index:
    """A small in-memory BM25 index; JSONL is the durable form."""

    def __init__(self, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self._docs: dict[str, dict] = {}
        self._df: Counter = Counter()
        self._total_len = 0

    def __len__(self) -> int:
        return len(self._docs)

    def add(self, doc_id: str, text: str, metadata: Optional[dict] = None) -> None:
        doc_id = str(doc_id)
        tokens = tokenize(text)
        old = self._docs.get(doc_id)
        if old is not None:
            self._total_len -= len(old["tokens"])
            for term in set(old["tokens"]):
                self._df[term] -= 1
        self._docs[doc_id] = {"text": str(text), "tokens": tokens,
                              "metadata": dict(metadata or {})}
        self._total_len += len(tokens)
        for term in set(tokens):
            self._df[term] += 1

    def add_many(self, docs: Iterable[dict]) -> int:
        added = 0
        for doc in docs:
            self.add(doc["doc_id"], doc.get("text", ""), doc.get("metadata"))
            added += 1
        return added

    def search(self, query: str, k: int = 5) -> list[SearchHit]:
        terms = tokenize(query)
        if not terms or not self._docs:
            return []
        n = len(self._docs)
        avgdl = (self._total_len / n) if n else 0.0
        hits: list[SearchHit] = []
        for doc_id, doc in self._docs.items():
            tokens = doc["tokens"]
            if not tokens:
                continue
            tf = Counter(tokens)
            dl = len(tokens)
            score = 0.0
            for term in terms:
                freq = tf.get(term, 0)
                if not freq:
                    continue
                df = self._df.get(term, 0)
                idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
                denom = freq + self.k1 * (1 - self.b + self.b * dl / (avgdl or 1.0))
                score += idf * (freq * (self.k1 + 1)) / (denom or 1.0)
            if score > 0:
                hits.append(SearchHit(doc_id, score, doc["text"], doc["metadata"]))
        hits.sort(key=lambda h: (-h.score, h.doc_id))
        return hits[:max(1, int(k))]

    def documents(self) -> list[dict]:
        return [{"doc_id": doc_id, "text": doc["text"],
                 "metadata": dict(doc["metadata"])}
                for doc_id, doc in self._docs.items()]

    def save(self, path: str | Path) -> Path:
        path = Path(path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            for doc in self.documents():
                fh.write(json.dumps(doc, default=str) + "\n")
        return path

    @classmethod
    def load(cls, path: str | Path) -> "BM25Index":
        index = cls()
        p = Path(path).expanduser()
        if not p.exists():
            return index
        with p.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    doc = json.loads(line)
                except ValueError:
                    continue
                if isinstance(doc, dict) and doc.get("doc_id"):
                    index.add(str(doc["doc_id"]), doc.get("text", ""),
                              doc.get("metadata") or {})
        return index


class SemanticMemory:
    """A BM25 index over findings/research records, optionally persisted."""

    def __init__(self, path: Optional[str | Path] = None) -> None:
        self.path = Path(path).expanduser() if path else None
        self.index = BM25Index.load(self.path) if self.path else BM25Index()

    def add(self, doc_id: str, text: str, metadata: Optional[dict] = None) -> None:
        self.index.add(doc_id, text, metadata)

    def index_records(self, records: Iterable[Any], *, kind: str = "finding") -> int:
        added = 0
        for i, record in enumerate(records):
            mapping = _as_mapping(record)
            text = record_text(mapping)
            if not text.strip():
                continue
            doc_id = str(mapping.get("finding_id") or mapping.get("id")
                         or mapping.get("record_id") or f"{kind}-{i}")
            metadata = {
                "kind": kind,
                "target": str(mapping.get("target", "")),
                "status": str(mapping.get("status", "")),
                "category": str(mapping.get("category")
                                or mapping.get("vulnerability_class", "")),
            }
            self.index.add(doc_id, text, metadata)
            added += 1
        return added

    def search(self, query: str, k: int = 5) -> list[SearchHit]:
        return self.index.search(query, k)

    def save(self, path: Optional[str | Path] = None) -> Optional[Path]:
        target = Path(path).expanduser() if path else self.path
        if target is None:
            return None
        return self.index.save(target)


def _as_mapping(record: Any) -> dict:
    if isinstance(record, dict):
        return record
    to_dict = getattr(record, "to_dict", None)
    if callable(to_dict):
        try:
            value = to_dict()
            if isinstance(value, dict):
                return value
        except Exception:  # noqa: BLE001 -- fall through to attribute view
            pass
    return dict(vars(record)) if hasattr(record, "__dict__") else {}
