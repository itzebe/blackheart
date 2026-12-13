"""The durable tactic corpus: what BLACKHEART has learned, and what it may use.

The corpus is a JSON file of :class:`~blackheart.tactics.model.Tactic` records,
merged by **content fingerprint** so re-ingesting the same write-up adds nothing,
and a re-worded one with the same mechanism stays one tactic. It records where
every tactic came from, so the corpus can be rebuilt from public sources at any
time and a reader can check any entry.

It is also where the corpus is honest about itself: ``gaps()`` names the tactics
that are not usable and why, and ``summary()`` reports the usable count. A corpus
of zero usable tactics says so; it never reports success.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .model import PROPOSED, RETIRED, Tactic, UNMAPPED, USABLE

#: Where the corpus lives by default. ``BLACKHEART_TACTICS`` overrides it, so a
#: run can keep its learned corpus beside its evidence instead of in the home
#: directory.
DEFAULT_CORPUS = "~/.blackheart/tactics/corpus.json"
VERSION = 1


def default_corpus_path() -> Path:
    override = os.environ.get("BLACKHEART_TACTICS", "")
    return Path(override or DEFAULT_CORPUS).expanduser()


@dataclass(frozen=True)
class MergeReport:
    added: tuple[str, ...] = ()
    updated: tuple[str, ...] = ()
    unchanged: int = 0
    #: Ids of learned tactics whose category has no executable model.
    unmapped: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "added": list(self.added),
            "updated": list(self.updated),
            "unchanged": self.unchanged,
            "unmapped": list(self.unmapped),
        }

    def line(self) -> str:
        return (f"{len(self.added)} added, {len(self.updated)} updated, "
                f"{self.unchanged} unchanged, {len(self.unmapped)} unmapped")


@dataclass
class TacticCorpus:
    """The learned tactics, addressed by content fingerprint."""

    path: Path = field(default_factory=default_corpus_path)
    tactics: list[Tactic] = field(default_factory=list)
    updated_at: str = ""

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, path: Optional[os.PathLike | str] = None) -> "TacticCorpus":
        resolved = Path(path).expanduser() if path else default_corpus_path()
        if not resolved.exists():
            return cls(path=resolved)
        try:
            payload = json.loads(resolved.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # A corrupt corpus is empty, not silently trusted.
            return cls(path=resolved)
        tactics = []
        for row in payload.get("tactics", []):
            try:
                tactics.append(Tactic.from_dict(row))
            except ValueError:
                continue
        return cls(path=resolved, tactics=tactics,
                   updated_at=str(payload.get("updated_at", "")))

    def save(self) -> Path:
        from datetime import datetime, timezone

        self.updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": VERSION,
            "updated_at": self.updated_at,
            "tactics": [t.to_dict() for t in sorted(self.tactics, key=lambda t: t.id)],
        }
        self.path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return self.path

    # ----------------------------------------------------------------- merge
    def _fingerprints(self) -> dict[str, Tactic]:
        return {t.fingerprint: t for t in self.tactics}

    def merge(self, tactics: Iterable[Tactic]) -> MergeReport:
        """Fold new tactics in, keyed by content fingerprint.

        Same fingerprint -> unchanged (the first provenance is kept: the earliest
        public source that said it). Same id, different fingerprint -> the new one
        is kept under a disambiguated id, so a genuinely different mechanism with
        the same name is not silently overwritten.
        """
        by_print = self._fingerprints()
        by_id = {t.id: t for t in self.tactics}
        added: list[str] = []
        updated: list[str] = []
        unchanged = 0
        for tactic in tactics:
            if tactic.fingerprint in by_print:
                unchanged += 1
                continue
            chosen = tactic
            if tactic.id in by_id and by_id[tactic.id].fingerprint != tactic.fingerprint:
                chosen = _renamed(tactic, tactic.fingerprint[:6])
            self.tactics.append(chosen)
            by_print[chosen.fingerprint] = chosen
            by_id[chosen.id] = chosen
            (updated if chosen.status != tactic.status else added).append(chosen.id)
        unmapped = tuple(t.id for t in self.tactics if t.status == UNMAPPED)
        return MergeReport(tuple(added), tuple(updated), unchanged, unmapped)

    def retire(self, tactic_id: str) -> bool:
        for index, tactic in enumerate(self.tactics):
            if tactic.id == tactic_id:
                payload = tactic.to_dict()
                payload["status"] = RETIRED
                self.tactics[index] = Tactic.from_dict(payload)
                return True
        return False

    # ----------------------------------------------------------------- views
    def usable(self) -> tuple[Tactic, ...]:
        return tuple(t for t in self.tactics if t.usable)

    def by_status(self, status: str) -> tuple[Tactic, ...]:
        return tuple(t for t in self.tactics if t.status == status)

    def gaps(self) -> tuple[dict, ...]:
        """Every tactic that cannot be used, with the reason it cannot."""
        out: list[dict] = []
        for tactic in self.tactics:
            if tactic.status == USABLE and tactic.usable:
                continue
            reason = {
                UNMAPPED: "no modelled objective category for this mechanism",
                PROPOSED: "formulated, not yet backed by a signal and a probe",
                RETIRED: "withdrawn",
            }.get(tactic.status, "not usable")
            out.append({"id": tactic.id, "status": tactic.status, "reason": reason})
        return tuple(out)

    def summary(self) -> dict:
        families: dict[str, int] = {}
        categories: dict[str, int] = {}
        for tactic in self.tactics:
            families[tactic.family] = families.get(tactic.family, 0) + 1
            if tactic.category:
                categories[tactic.category] = categories.get(tactic.category, 0) + 1
        return {
            "path": str(self.path),
            "total": len(self.tactics),
            "usable": len(self.usable()),
            "by_status": {s: len(self.by_status(s))
                          for s in (USABLE, PROPOSED, UNMAPPED, RETIRED)},
            "by_family": dict(sorted(families.items())),
            "by_category": dict(sorted(categories.items())),
            "gaps": len(self.gaps()),
            "updated_at": self.updated_at,
        }


def _renamed(tactic: Tactic, suffix: str) -> Tactic:
    payload = tactic.to_dict()
    payload["id"] = f"{tactic.id}-{suffix}"
    return Tactic.from_dict(payload)
