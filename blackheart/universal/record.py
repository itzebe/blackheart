"""The immutable engagement record: what a programme says, where it was read, and
how sure we are.

A mission begins with a set of documents a programme publishes: a policy page, a
scope table, a repository, a list of contract addresses, a reward table, a
submission process. Those documents are the *only* authority for what may be
tested and what may be paid. This module turns them into one frozen record that

* keeps every source with its retrieval time and content hash,
* keeps a per-fact confidence and the source it came from,
* records what could **not** be established as an uncertainty instead of
  inventing it, and
* is versioned and hash-chained, so a change is a new version that names the old
  one rather than an edit that erases history.

Two rules are load-bearing and are enforced here rather than by a caller's good
behaviour:

1. **Never invent scope or permission.** A field that no document established is
   ``None``/empty and appears in :attr:`EngagementRecord.uncertainties`. An
   authorization map only ever carries statuses that were read; an asset nobody
   listed is absent, and absence is *not* authorization (the gate in
   :mod:`blackheart.authz` already treats an unlisted asset as out of scope).
2. **A record is immutable.** :meth:`EngagementRecord.evolve` returns a new
   version whose ``previous_digest`` is the old record's digest, and whose
   ``changes`` name exactly what moved. The digest is computed over the
   canonical JSON of the record body, so it can be checked by a third party.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from ..jsonio import dumps as _json_dumps
from ..models import utcnow

__all__ = [
    "AUTHORIZATION_STATUSES",
    "Confidence",
    "EngagementRecord",
    "ScopeItem",
    "SourceRef",
    "merge_scope",
]

#: The statuses an asset may carry in the authorization map. Only ``AUTHORIZED``
#: lets the central gate run active testing; every other value is a reason not to.
AUTHORIZATION_STATUSES: tuple[str, ...] = (
    "AUTHORIZED",
    "PASSIVE_ONLY",
    "OUT_OF_SCOPE",
    "UNKNOWN",
)


class Confidence:
    """How well a fact is established, as a number the operator can audit.

    The scale is deliberately coarse and named, because a false precision is
    worse than an honest band:

    ``STATED`` (1.0)      the document says it in so many words
    ``DERIVED`` (0.8)     read unambiguously from a structured field (a repo URL)
    ``INFERRED`` (0.5)    a pattern matched, a human should confirm
    ``UNCERTAIN`` (0.2)   a hint only; never used as authority
    """

    STATED = 1.0
    DERIVED = 0.8
    INFERRED = 0.5
    UNCERTAIN = 0.2

    NAMES: dict[float, str] = {
        1.0: "STATED", 0.8: "DERIVED", 0.5: "INFERRED", 0.2: "UNCERTAIN",
    }

    @classmethod
    def name(cls, value: float) -> str:
        return cls.NAMES.get(round(float(value), 1), f"{value:.2f}")


@dataclass(frozen=True)
class SourceRef:
    """One document the record was built from, with its provenance."""

    kind: str            # policy-url | repository | archive | contract-address | document | operator
    value: str
    retrieved_at: str = field(default_factory=utcnow)
    sha256: str = ""
    status: str = "read"  # read | unavailable | error | declared
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "value": self.value,
            "retrieved_at": self.retrieved_at, "sha256": self.sha256,
            "status": self.status, "note": self.note,
        }


@dataclass(frozen=True)
class ScopeItem:
    """One asset, whether it is in scope, and how sure we are."""

    asset: str
    kind: str = "component"   # repository | address | url | component | archive
    in_scope: bool = True
    confidence: float = Confidence.INFERRED
    source: str = ""
    notes: str = ""

    @property
    def confidence_name(self) -> str:
        return Confidence.name(self.confidence)

    def to_dict(self) -> dict:
        return {
            "asset": self.asset, "kind": self.kind, "in_scope": self.in_scope,
            "confidence": self.confidence, "confidence_name": self.confidence_name,
            "source": self.source, "notes": self.notes,
        }


def _canonical(body: dict) -> str:
    """A byte-stable serialisation: sorted keys, no incidental whitespace.

    The digest must survive a JSON round trip, and the store writes records with
    ``sort_keys=True``. Hashing an order-dependent serialisation made every
    persisted record fail its own verification the moment it was re-read.
    """
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)


def _digest(body: dict) -> str:
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EngagementRecord:
    """A frozen, hash-chained statement of one programme engagement."""

    engagement_id: str
    program: str
    platform: str = ""
    version: int = 1
    created_at: str = field(default_factory=utcnow)
    updated_at: str = field(default_factory=utcnow)
    sources: tuple[SourceRef, ...] = ()
    scope: tuple[ScopeItem, ...] = ()
    exclusions: tuple[str, ...] = ()
    restrictions: tuple[str, ...] = ()
    rewards: dict = field(default_factory=dict)
    submission: dict = field(default_factory=dict)
    #: asset -> one of AUTHORIZATION_STATUSES. Absence means "not established".
    authorization: dict = field(default_factory=dict)
    #: Structured programme facts that are not scope (severity table, known
    #: issues, effective dates). Kept as the normaliser produced them.
    facts: dict = field(default_factory=dict)
    uncertainties: tuple[str, ...] = ()
    changes: tuple[str, ...] = ()
    previous_digest: str = ""
    digest: str = ""

    # ------------------------------------------------------------------ #
    # Derived views
    # ------------------------------------------------------------------ #

    @property
    def in_scope_assets(self) -> tuple[str, ...]:
        return tuple(i.asset for i in self.scope if i.in_scope)

    @property
    def repositories(self) -> tuple[str, ...]:
        return tuple(i.asset for i in self.scope
                     if i.in_scope and i.kind in ("repository", "archive"))

    @property
    def addresses(self) -> tuple[str, ...]:
        return tuple(i.asset for i in self.scope
                     if i.in_scope and i.kind == "address")

    @property
    def authorized_assets(self) -> tuple[str, ...]:
        return tuple(a for a, s in self.authorization.items() if s == "AUTHORIZED")

    def body(self) -> dict:
        """The canonical body the digest covers (everything but the digest)."""
        return {
            "engagement_id": self.engagement_id,
            "program": self.program,
            "platform": self.platform,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "sources": [s.to_dict() for s in self.sources],
            "scope": [i.to_dict() for i in self.scope],
            "exclusions": list(self.exclusions),
            "restrictions": list(self.restrictions),
            "rewards": dict(self.rewards),
            "submission": dict(self.submission),
            "authorization": dict(self.authorization),
            "facts": dict(self.facts),
            "uncertainties": list(self.uncertainties),
            "changes": list(self.changes),
            "previous_digest": self.previous_digest,
        }

    def content(self) -> dict:
        """The *content* the digest covers: the body without observation times.

        When we looked is not what we found. Hashing ``retrieved_at``/``created_at``
        made every re-ingest of an unchanged policy a different record, so change
        detection could never say "nothing changed" and a content-addressed id
        was not content-addressed at all.
        """
        body = self.body()
        body.pop("created_at", None)
        body.pop("updated_at", None)
        body["sources"] = [{k: v for k, v in src.items() if k != "retrieved_at"}
                           for src in body["sources"]]
        return body

    def seal(self) -> "EngagementRecord":
        """Return this record with its digest filled in (idempotent)."""
        return replace(self, digest=_digest(self.content()))

    def verify(self) -> bool:
        """True when the stored digest matches the content it claims to cover.

        ``seal`` hashes :meth:`content` -- the body without the observation
        times -- so verification must hash the same thing. Hashing the body here
        made ``verify()`` **false for every sealed record**, which in turn made
        ``evolve()`` refuse every change: the digest is content-addressed on
        purpose, and the check has to agree with it.
        """
        return bool(self.digest) and self.digest == _digest(self.content())

    # ------------------------------------------------------------------ #
    # Versioning
    # ------------------------------------------------------------------ #

    def evolve(self, **changes: Any) -> "EngagementRecord":
        """Return a new version with ``changes`` applied, chained to this one.

        The diff is computed from the two canonical bodies, so ``changes`` names
        the fields that actually moved (a field set to the same value is not a
        change). The new record is sealed, so its digest covers its own body.
        """
        if not self.verify():
            raise ValueError(
                "refusing to evolve an engagement record whose digest does not "
                "match its body; re-read the sources and rebuild the record"
            )
        unknown = set(changes) - set(self.body())
        if unknown:
            raise TypeError(f"unknown engagement field(s): {', '.join(sorted(unknown))}")
        new = replace(self, **changes, version=self.version + 1,
                      updated_at=utcnow(), previous_digest=self.digest)
        before, after = self.body(), new.body()
        moved = tuple(sorted(k for k in after
                             if k not in {"version", "updated_at", "changes",
                                          "previous_digest"}
                             and before.get(k) != after.get(k)))
        new = replace(new, changes=moved)
        return new.seal()

    # ------------------------------------------------------------------ #
    # Serialisation
    # ------------------------------------------------------------------ #

    def to_dict(self) -> dict:
        d = self.body()
        d["digest"] = self.digest
        d["verified"] = self.verify()
        d["in_scope_assets"] = list(self.in_scope_assets)
        d["authorized_assets"] = list(self.authorized_assets)
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "EngagementRecord":
        scope = tuple(
            ScopeItem(
                asset=i["asset"], kind=i.get("kind", "component"),
                in_scope=bool(i.get("in_scope", True)),
                confidence=float(i.get("confidence", Confidence.INFERRED)),
                source=i.get("source", ""), notes=i.get("notes", ""),
            )
            for i in data.get("scope", ())
        )
        sources = tuple(
            SourceRef(
                kind=s["kind"], value=s["value"],
                retrieved_at=s.get("retrieved_at", utcnow()),
                sha256=s.get("sha256", ""), status=s.get("status", "read"),
                note=s.get("note", ""),
            )
            for s in data.get("sources", ())
        )
        return cls(
            engagement_id=data["engagement_id"], program=data["program"],
            platform=data.get("platform", ""), version=int(data.get("version", 1)),
            created_at=data.get("created_at", utcnow()),
            updated_at=data.get("updated_at", utcnow()),
            sources=sources, scope=scope,
            exclusions=tuple(data.get("exclusions", ())),
            restrictions=tuple(data.get("restrictions", ())),
            rewards=dict(data.get("rewards", {})),
            submission=dict(data.get("submission", {})),
            authorization=dict(data.get("authorization", {})),
            facts=dict(data.get("facts", {})),
            uncertainties=tuple(data.get("uncertainties", ())),
            changes=tuple(data.get("changes", ())),
            previous_digest=data.get("previous_digest", ""),
            digest=data.get("digest", ""),
        )

    def diff(self, other: "EngagementRecord") -> tuple[str, ...]:
        """The fields that differ between two records (newest wins)."""
        a, b = self.body(), other.body()
        return tuple(sorted(k for k in b
                            if k not in {"version", "updated_at", "changes",
                                         "previous_digest"}
                            and a.get(k) != b.get(k)))


def merge_scope(items: Iterable[ScopeItem]) -> tuple[ScopeItem, ...]:
    """Deduplicate scope by asset, keeping the most confident, in-scope entry.

    Two documents can list the same asset (a scope table and a repository list).
    The in-scope entry with the highest confidence wins; a tie keeps the first,
    so the order is deterministic.
    """
    best: dict[str, ScopeItem] = {}
    for item in items:
        current = best.get(item.asset)
        if current is None:
            best[item.asset] = item
            continue
        if _scope_rank(item) > _scope_rank(current):
            best[item.asset] = item
    return tuple(best.values())


def _scope_rank(item: ScopeItem) -> tuple:
    """How much an entry tells us, best last.

    A *readable* classification outranks a bare component: a policy line that
    names a URL is a component, and the operator's own repository list names the
    same URL as a repository. Keeping the component dropped the repository and
    turned a readable target into ``NO_SOURCE``.
    """
    actionable = {"repository": 2, "archive": 2, "address": 2}.get(item.kind, 0)
    return (item.in_scope, actionable, item.confidence)
