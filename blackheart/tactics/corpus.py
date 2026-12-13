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

from typing import Protocol

from .model import PROPOSED, RETIRED, Tactic, UNMAPPED, USABLE


class ObservedPairLike(Protocol):
    """What :meth:`TacticCorpus.observe` needs from an observation."""

    key: str
    first: str
    second: str
    document: str
    source: str

#: Where the corpus lives by default. ``BLACKHEART_TACTICS`` overrides it, so a
#: run can keep its learned corpus beside its evidence instead of in the home
#: directory.
DEFAULT_CORPUS = "~/.blackheart/tactics/corpus.json"
VERSION = 2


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
    """The learned tactics, addressed by content fingerprint.

    ``edges`` is what the corpus has *observed* about how classes chain: a
    directed pair of modelled classes named in the same public document, with the
    number of distinct documents that support it. Composition reads it, so a new
    chain is learned from evidence rather than asserted.
    """

    path: Path = field(default_factory=default_corpus_path)
    tactics: list[Tactic] = field(default_factory=list)
    edges: dict[str, dict] = field(default_factory=dict)
    #: Reproductions the engine observed: code -> the invariant it broke.
    executions: list[dict] = field(default_factory=list)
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
        edges = {str(k): dict(v) for k, v in (payload.get("edges") or {}).items()
                 if isinstance(v, dict) and v.get("first") and v.get("second")}
        executions = [dict(row) for row in (payload.get("executions") or [])
                      if isinstance(row, dict) and row.get("target")]
        return cls(path=resolved, tactics=tactics, edges=edges,
                   executions=executions,
                   updated_at=str(payload.get("updated_at", "")))

    def save(self) -> Path:
        from datetime import datetime, timezone

        self.updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": VERSION,
            "updated_at": self.updated_at,
            "tactics": [t.to_dict() for t in sorted(self.tactics, key=lambda t: t.id)],
            "edges": {k: self.edges[k] for k in sorted(self.edges)},
            "executions": list(self.executions),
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

    # ------------------------------------------------------------- observe
    def record_execution(self, *, target: str, invariant: str, operation: str = "",
                         depth: int = 0, control: str = "") -> bool:
        """Record one reproduction the engine observed, in code's own terms.

        This is the code -> exploit-step datum the corpus lacked: a named target,
        the operation the witness ran, the invariant it broke and whether a guarded
        twin rejected the same sequence. It is deduplicated by
        ``(target, invariant, operation)`` so a re-run is not new evidence.
        """
        identity = (target, invariant, operation)
        for row in self.executions:
            if (row.get("target"), row.get("invariant"),
                    row.get("operation")) == identity:
                return False
        self.executions.append({"target": target, "invariant": invariant,
                                "operation": operation, "depth": int(depth),
                                "control": control})
        self.executions = self.executions[-200:]
        return True

    def observe_execution(self, first: str, second: str, *, target: str,
                          invariant: str = "", witness: int = 0) -> bool:
        """Record a chain the *engine* proved, not one a document named.

        A document says two classes can chain; a reproduced round says they did,
        on a specific target, against a specific invariant. The support counts
        distinct executions (target + invariant), so re-running the same target
        cannot inflate it, and one executed chain outranks any number of documents
        because it is code, not prose. Returns True when the edge changed.
        """
        if not first or not second or first == second:
            return False
        key = f"{first}|{second}"
        execution = {"target": target, "invariant": invariant, "witness": int(witness)}
        edge = self.edges.get(key)
        if edge is None:
            self.edges[key] = {
                "first": first, "second": second, "origin": "executed",
                "support": 1, "executions": [execution], "documents": [],
            }
            return True
        executions = edge.setdefault("executions", [])
        identity = (execution["target"], execution["invariant"])
        if any((e.get("target"), e.get("invariant")) == identity for e in executions):
            return False
        executions.append(execution)
        edge["executions"] = executions[:20]
        edge["support"] = len({(e.get("target"), e.get("invariant")) for e in executions})
        edge["origin"] = "executed"
        return True

    def observe(self, pairs: Iterable["ObservedPairLike"]) -> int:
        """Record directed class pairs, counting distinct documents as support.

        A pair seen in one document has support 1; a second, different document
        raises it. The same document counted twice does not, so re-ingesting an
        unchanged feed cannot inflate a chain into existence.
        """
        changed = 0
        for pair in pairs:
            key = pair.key
            edge = self.edges.get(key)
            if edge is None:
                self.edges[key] = {
                    "first": pair.first, "second": pair.second, "origin": "declared",
                    "support": 1, "documents": [pair.document][:20],
                    "source": pair.source,
                }
                changed += 1
                continue
            if pair.document in edge.get("documents", []):
                continue
            edge.setdefault("documents", []).append(pair.document)
            edge["documents"] = edge["documents"][:20]
            edge["support"] = int(edge.get("support", 1)) + 1
            changed += 1
        return changed

    def observed_edges(self, *, min_support: int = 2) -> dict[str, dict]:
        """The document edges at least ``min_support`` distinct documents agree on."""
        return {k: v for k, v in self.edges.items()
                if v.get("origin", "declared") != "executed"
                and int(v.get("support", 0)) >= min_support}

    def executed_edges(self) -> dict[str, dict]:
        """The edges the engine reproduced on real code (one execution is enough)."""
        return {k: v for k, v in self.edges.items()
                if v.get("origin") == "executed"}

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
            "edges": len(self.edges),
            "edges_supported": len(self.observed_edges()),
            "edges_executed": len(self.executed_edges()),
            "executions": len(self.executions),
            "updated_at": self.updated_at,
        }


def _renamed(tactic: Tactic, suffix: str) -> Tactic:
    payload = tactic.to_dict()
    payload["id"] = f"{tactic.id}-{suffix}"
    return Tactic.from_dict(payload)
