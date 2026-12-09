"""A local, append-only draft store for opportunity replies.

A draft is a local artifact: nothing here sends, queues, schedules or
authenticates an email. The store is a JSONL file the operator chooses, and a
re-saved draft with the same content id is deduplicated so a retry does not
create a second copy. An email never authorizes anything; a draft is not a
submission and carries no authority.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..models import utcnow


@dataclass
class Draft:
    """One local reply draft, content-addressed so a retry is idempotent."""

    to: str
    subject: str
    body: str
    opportunity_id: str = ""
    created_at: str = ""
    draft_id: str = ""
    status: str = "DRAFT"

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = utcnow()
        if not self.draft_id:
            material = "\n".join((self.to, self.subject, self.body, self.opportunity_id))
            self.draft_id = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, payload: dict) -> "Draft":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in payload.items() if k in known})


class DraftStore:
    """An append-only JSONL draft store; no network path exists here."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()

    def _load(self) -> list[Draft]:
        if not self.path.exists():
            return []
        drafts: list[Draft] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                drafts.append(Draft.from_dict(json.loads(line)))
            except (ValueError, TypeError):
                continue
        return drafts

    def save(self, draft: Draft) -> Draft:
        """Append ``draft`` unless its content id is already stored."""
        for existing in self._load():
            if existing.draft_id == draft.draft_id:
                return existing
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(draft.to_dict(), sort_keys=True) + "\n")
        return draft

    def list(self) -> list[Draft]:
        return self._load()

    def get(self, draft_id: str) -> Optional[Draft]:
        return next((d for d in self._load() if d.draft_id == draft_id), None)
