"""Typed, provenance-carrying, evolving research memory (mission Part 5).

An append-only JSONL store of :class:`KnowledgeEntry` records. The current view is
derived by replaying the log, so a status change is a new event and history is
never lost -- consistent with the rest of BLACKHEART.

Retrieval answers the question a new investigation asks: *have we seen this, what
happened, and does the old answer still apply?* The critical guard is
:meth:`EvolvingMemory.retrieve`, which:

  * never returns a MODEL_HYPOTHESIS as durable knowledge;
  * withholds an entry whose ``target_revision`` differs from the present
    revision (the source may have changed);
  * withholds an entry whose ``authorization_ref`` no longer matches (a scope may
    have been revoked);
  * records the withheld entries and the reason, so the withholding is visible
    rather than silent.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

from ..models import sha256_of, utcnow


class KnowledgeKind(str, Enum):
    """The epistemic level of a record. Ordering is by strength."""

    MODEL_HYPOTHESIS = "MODEL_HYPOTHESIS"
    EXPERIMENTAL_OBSERVATION = "EXPERIMENTAL_OBSERVATION"
    PROVEN_FACT = "PROVEN_FACT"
    INDEPENDENTLY_VERIFIED = "INDEPENDENTLY_VERIFIED"

    @property
    def durable(self) -> bool:
        """Only proven facts and independently verified conclusions are knowledge."""
        return self in (KnowledgeKind.PROVEN_FACT, KnowledgeKind.INDEPENDENTLY_VERIFIED)

    @property
    def rank(self) -> int:
        return {
            "MODEL_HYPOTHESIS": 0,
            "EXPERIMENTAL_OBSERVATION": 1,
            "PROVEN_FACT": 2,
            "INDEPENDENTLY_VERIFIED": 3,
        }[self.value]

    @classmethod
    def coerce(cls, value: "KnowledgeKind | str") -> "KnowledgeKind":
        if isinstance(value, KnowledgeKind):
            return value
        return cls(value)


# The knowledge categories the mission enumerates.
CATEGORIES = (
    "successful-attack-strategy",
    "failed-attack-strategy",
    "false-positive",
    "duplicate-finding",
    "confirmed-vulnerability",
    "protocol-weakness",
    "parser-serialization-pattern",
    "security-invariant",
    "exploit-prerequisite",
    "tool-effectiveness",
    "model-performance",
    "provider-reliability",
    "research-cost",
    "verification-outcome",
)


@dataclass
class KnowledgeProvenance:
    """Where a record came from -- required for every entry."""

    source: str = ""                 # "harness" | "fuzzer" | "model" | "verifier" | "human"
    provider: str = ""               # model provider, when source == "model"
    model: str = ""                  # model id, when source == "model"
    role: str = ""                   # research role, when source == "model"
    simulated: bool = False          # True when a model result was simulated
    tool: str = ""                   # tool that produced an observation
    command: str = ""                # reproducibility command
    evidence_ids: list[str] = field(default_factory=list)
    verification_ref: str = ""       # evidence id of the independent verification

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class KnowledgeEntry:
    """One typed, provenance-carrying memory record."""

    entry_id: str
    kind: str                        # KnowledgeKind value
    category: str                    # one of CATEGORIES
    target: str
    target_revision: str = ""        # commit/tag/deployment this applies to
    authorization_ref: str = ""      # scope record id / official scope URL
    vulnerability_class: str = ""
    summary: str = ""                # the claim / observation, in one line
    detail: str = ""
    invariant: str = ""
    confidence: str = "low"          # low | medium | high
    provenance: KnowledgeProvenance = field(default_factory=KnowledgeProvenance)
    evidence_refs: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utcnow)
    updated_at: str = field(default_factory=utcnow)

    # -- serialisation ---------------------------------------------------- #
    def to_dict(self) -> dict:
        d = asdict(self)
        d["provenance"] = self.provenance.to_dict()
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "KnowledgeEntry":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        data = {k: v for k, v in d.items() if k in known}
        prov = d.get("provenance") or {}
        data["provenance"] = KnowledgeProvenance(**{
            k: v for k, v in prov.items()
            if k in KnowledgeProvenance.__dataclass_fields__  # type: ignore[attr-defined]
        })
        return cls(**data)

    # -- invariants ------------------------------------------------------- #
    def is_durable(self) -> bool:
        return KnowledgeKind.coerce(self.kind).durable

    def content_hash(self) -> str:
        return sha256_of(self.to_dict())


@dataclass
class RetrievalResult:
    """The outcome of a retrieval, including what was withheld and why."""

    entries: list[KnowledgeEntry] = field(default_factory=list)
    withheld: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "entries": [e.to_dict() for e in self.entries],
            "withheld": self.withheld,
        }


class EvolvingMemory:
    """Append-only, replayable, typed knowledge store."""

    def __init__(self, root: str | Path, engagement: str = "research") -> None:
        self.root = Path(root)
        self.engagement = engagement
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / f"{engagement}-knowledge.jsonl"

    # ------------------------------------------------------------------ #
    # Writing
    # ------------------------------------------------------------------ #
    def _append(self, event: dict) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": utcnow(), **event}, default=str) + "\n")

    def record(self, entry: KnowledgeEntry) -> KnowledgeEntry:
        entry.updated_at = utcnow()
        self._append({"type": "entry", "id": entry.entry_id,
                      "content": entry.to_dict(), "content_sha256": entry.content_hash()})
        return entry

    def record_status(self, entry_id: str, kind: KnowledgeKind | str, note: str = "") -> None:
        value = kind.value if isinstance(kind, KnowledgeKind) else kind
        self._append({"type": "status", "id": entry_id, "kind": value, "note": note})

    # Convenience constructors -- the common provenance shapes.
    def record_model_hypothesis(self, *, entry_id: str, category: str, target: str,
                                summary: str, provider: str = "", model: str = "",
                                role: str = "", simulated: bool = False,
                                target_revision: str = "", authorization_ref: str = "",
                                vulnerability_class: str = "", detail: str = "",
                                tags: Optional[list[str]] = None) -> KnowledgeEntry:
        return self.record(KnowledgeEntry(
            entry_id=entry_id, kind=KnowledgeKind.MODEL_HYPOTHESIS.value,
            category=category, target=target, target_revision=target_revision,
            authorization_ref=authorization_ref, vulnerability_class=vulnerability_class,
            summary=summary, detail=detail, confidence="low",
            provenance=KnowledgeProvenance(source="model", provider=provider, model=model,
                                           role=role, simulated=simulated),
            tags=tags or [],
        ))

    def record_observation(self, *, entry_id: str, category: str, target: str,
                           summary: str, tool: str = "", command: str = "",
                           evidence_ids: Optional[list[str]] = None,
                           target_revision: str = "", vulnerability_class: str = "",
                           authorization_ref: str = "", invariant: str = "",
                           confidence: str = "medium", detail: str = "") -> KnowledgeEntry:
        return self.record(KnowledgeEntry(
            entry_id=entry_id, kind=KnowledgeKind.EXPERIMENTAL_OBSERVATION.value,
            category=category, target=target, target_revision=target_revision,
            authorization_ref=authorization_ref,
            vulnerability_class=vulnerability_class, summary=summary, detail=detail,
            invariant=invariant, confidence=confidence,
            provenance=KnowledgeProvenance(source="harness", tool=tool, command=command,
                                           evidence_ids=evidence_ids or []),
            evidence_refs=evidence_ids or [],
        ))

    def record_proven_fact(self, *, entry_id: str, category: str, target: str,
                           summary: str, evidence_ids: Optional[list[str]] = None,
                           tool: str = "", command: str = "", invariant: str = "",
                           target_revision: str = "", vulnerability_class: str = "",
                           authorization_ref: str = "", confidence: str = "high",
                           detail: str = "") -> KnowledgeEntry:
        return self.record(KnowledgeEntry(
            entry_id=entry_id, kind=KnowledgeKind.PROVEN_FACT.value,
            category=category, target=target, target_revision=target_revision,
            authorization_ref=authorization_ref,
            vulnerability_class=vulnerability_class, summary=summary, detail=detail,
            invariant=invariant, confidence=confidence,
            provenance=KnowledgeProvenance(source="harness", tool=tool, command=command,
                                           evidence_ids=evidence_ids or []),
            evidence_refs=evidence_ids or [],
        ))

    def record_verified(self, *, entry_id: str, category: str, target: str,
                        summary: str, verification_ref: str = "",
                        evidence_ids: Optional[list[str]] = None,
                        target_revision: str = "", vulnerability_class: str = "",
                        authorization_ref: str = "", confidence: str = "high",
                        detail: str = "") -> KnowledgeEntry:
        return self.record(KnowledgeEntry(
            entry_id=entry_id, kind=KnowledgeKind.INDEPENDENTLY_VERIFIED.value,
            category=category, target=target, target_revision=target_revision,
            authorization_ref=authorization_ref,
            vulnerability_class=vulnerability_class, summary=summary, detail=detail,
            confidence=confidence,
            provenance=KnowledgeProvenance(source="verifier",
                                           verification_ref=verification_ref,
                                           evidence_ids=evidence_ids or []),
            evidence_refs=evidence_ids or [],
        ))

    # ------------------------------------------------------------------ #
    # Reading
    # ------------------------------------------------------------------ #
    def _events(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines()
                if l.strip()]

    def all(self) -> list[KnowledgeEntry]:
        state: dict[str, KnowledgeEntry] = {}
        for ev in self._events():
            if ev.get("type") == "entry" and ev.get("content"):
                e = KnowledgeEntry.from_dict(ev["content"])
                state[e.entry_id] = e
            elif ev.get("type") == "status" and ev.get("id") in state:
                state[ev["id"]].kind = ev["kind"]
        return list(state.values())

    def get(self, entry_id: str) -> Optional[KnowledgeEntry]:
        return next((e for e in self.all() if e.entry_id == entry_id), None)

    def by_kind(self, kind: KnowledgeKind | str) -> list[KnowledgeEntry]:
        value = kind.value if isinstance(kind, KnowledgeKind) else kind
        return [e for e in self.all() if e.kind == value]

    def durable_knowledge(self) -> list[KnowledgeEntry]:
        """Only PROVEN_FACT / INDEPENDENTLY_VERIFIED entries -- never a model claim."""
        return [e for e in self.all() if e.is_durable()]

    # ------------------------------------------------------------------ #
    # Retrieval with staleness / authorization guards
    # ------------------------------------------------------------------ #
    def retrieve(
        self,
        *,
        target: str = "",
        vulnerability_class: str = "",
        category: str = "",
        text: str = "",
        current_revision: Optional[str] = None,
        authorization_ref: Optional[str] = None,
        durable_only: bool = False,
        limit: int = 25,
    ) -> RetrievalResult:
        """Retrieve relevant entries, withholding stale/unauthorized ones.

        ``current_revision`` and ``authorization_ref`` are the *present* context.
        When supplied, an entry whose recorded revision/authorization differs is
        withheld (with a reason), so an old memory cannot override current source
        or a revoked scope. An entry with no recorded revision/authorization is
        not withheld on that axis (it makes no claim about a revision).
        """
        needle = text.lower().strip()
        result = RetrievalResult()
        for e in self.all():
            if target and e.target != target:
                continue
            if vulnerability_class and e.vulnerability_class != vulnerability_class:
                continue
            if category and e.category != category:
                continue
            if durable_only and not e.is_durable():
                continue
            if needle:
                hay = " ".join([e.summary, e.detail, e.invariant, " ".join(e.tags)]).lower()
                if needle not in hay:
                    continue
            if current_revision is not None and e.target_revision and \
                    e.target_revision != current_revision:
                result.withheld.append({
                    "entry_id": e.entry_id, "reason": "target revision changed",
                    "recorded": e.target_revision, "current": current_revision,
                })
                continue
            if authorization_ref is not None and e.authorization_ref and \
                    e.authorization_ref != authorization_ref:
                result.withheld.append({
                    "entry_id": e.entry_id, "reason": "authorization context changed",
                    "recorded": e.authorization_ref, "current": authorization_ref,
                })
                continue
            result.entries.append(e)
        result.entries.sort(key=lambda e: (-KnowledgeKind.coerce(e.kind).rank, e.updated_at),
                            reverse=False)
        result.entries.sort(key=lambda e: (-KnowledgeKind.coerce(e.kind).rank, e.created_at))
        result.entries = result.entries[:limit]
        return result

    def lessons_for(self, *, target: str = "", vulnerability_class: str = "",
                    include_model_leads: bool = True) -> list[str]:
        """Reusable lessons, clearly separating durable knowledge from leads."""
        out: list[str] = []
        for e in self.all():
            if target and e.target != target:
                continue
            if vulnerability_class and e.vulnerability_class != vulnerability_class:
                continue
            if e.is_durable():
                out.append(f"[{e.kind}] {e.summary}")
            elif include_model_leads and e.kind == KnowledgeKind.MODEL_HYPOTHESIS.value:
                out.append(f"[LEAD-ONLY, unverified] {e.summary}")
        seen: set[str] = set()
        uniq: list[str] = []
        for line in out:
            if line not in seen:
                seen.add(line)
                uniq.append(line)
        return uniq

    def disproven_signatures(self) -> set[tuple[str, str]]:
        """(target, class) pairs recorded as false positives or failed strategies."""
        out: set[tuple[str, str]] = set()
        for e in self.all():
            if e.category in ("false-positive", "failed-attack-strategy") and e.vulnerability_class:
                out.add((e.target, e.vulnerability_class))
        return out

    # ------------------------------------------------------------------ #
    # Integrity / reporting
    # ------------------------------------------------------------------ #
    def verify_integrity(self) -> dict:
        checked = 0
        bad: list[str] = []
        for ev in self._events():
            if ev.get("type") == "entry" and ev.get("content"):
                checked += 1
                e = KnowledgeEntry.from_dict(ev["content"])
                if ev.get("content_sha256") and ev["content_sha256"] != e.content_hash():
                    bad.append(e.entry_id)
        return {"checked": checked, "mismatched": bad, "ok": not bad}

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        cats: dict[str, int] = {}
        for e in self.all():
            counts[e.kind] = counts.get(e.kind, 0) + 1
            cats[e.category] = cats.get(e.category, 0) + 1
        return {
            "total": len(self.all()),
            "durable": len(self.durable_knowledge()),
            "by_kind": counts,
            "by_category": cats,
        }

    def export_markdown(self) -> str:
        lines = [f"# Evolving research memory: {self.engagement}", ""]
        order = [
            KnowledgeKind.INDEPENDENTLY_VERIFIED, KnowledgeKind.PROVEN_FACT,
            KnowledgeKind.EXPERIMENTAL_OBSERVATION, KnowledgeKind.MODEL_HYPOTHESIS,
        ]
        for kind in order:
            entries = self.by_kind(kind)
            lines.append(f"## {kind.value} ({len(entries)})")
            if kind == KnowledgeKind.MODEL_HYPOTHESIS:
                lines.append("_Leads only -- never security knowledge until verified._")
            if not entries:
                lines.append("_none_")
            for e in entries:
                lines.append(f"- **{e.entry_id}** [{e.category}] {e.target}"
                             f"{'@' + e.target_revision if e.target_revision else ''}: {e.summary}")
            lines.append("")
        return "\n".join(lines)
