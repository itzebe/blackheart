"""A learned attack tactic: a mechanism, the signals that carry it, and its provenance.

A tactic is *learned*, not invented by the engine: it comes from a public,
retrievable document (a registry entry, a disclosure write-up, an audit report)
or from a composition the engine recorded. It is never a finding and never an
engine of its own.

Three rules make the corpus safe to grow:

* **Provenance or nothing.** A tactic without a source, a retrieval time and a
  content hash is refused at construction; a corpus entry nobody can re-fetch is
  a rumour.
* **A category or no probe.** The executable model behind a tactic is the
  objective category it maps to (``invariants.coverage`` holds one
  vulnerable/guarded pair per modelled category). A tactic whose category is
  unknown stays ``UNMAPPED`` and is never usable -- learning must not invent an
  engine.
* **Signals carry a match.** A generic word never carries a tactic; at least one
  distinctive signal must appear in the target.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable, Optional

#: A tactic with a mapped category and at least one signal can be matched and
#: probed. ``PROPOSED`` is a lead the engine formulated itself; ``UNMAPPED`` is a
#: learned mechanism with no modelled class behind it; ``RETIRED`` was withdrawn.
USABLE = "USABLE"
PROPOSED = "PROPOSED"
UNMAPPED = "UNMAPPED"
RETIRED = "RETIRED"
STATUSES = (USABLE, PROPOSED, UNMAPPED, RETIRED)

FAMILIES = (
    "fund_release",
    "accounting",
    "authorization",
    "market",
    "state_machine",
)

TACTIC_DOCTRINE = (
    "A tactic is a lead, never a finding: it says what to look for and how to "
    "test it, and only a certified witness -- reproduced on the target and "
    "rejected by the guarded control -- becomes evidence. A tactic whose "
    "objective category has no executable model is UNMAPPED and unusable, so "
    "learning widens recall without inventing an engine. A tactic nobody can "
    "re-fetch (no source, no retrieval time, no content hash) is refused."
)

_SLUG = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    return _SLUG.sub("-", text.strip().lower()).strip("-")[:60] or "tactic"


@dataclass(frozen=True)
class Provenance:
    """Where a tactic came from, and the exact bytes it came from."""

    source: str
    url: str = ""
    sha256: str = ""
    retrieved_at: str = ""
    commit: str = ""

    def __post_init__(self) -> None:
        if not self.source.strip():
            raise ValueError("a tactic needs a source; an unattributed tactic is a rumour")

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "url": self.url,
            "sha256": self.sha256,
            "retrieved_at": self.retrieved_at,
            "commit": self.commit,
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "Provenance":
        return cls(
            source=str(payload.get("source", "")),
            url=str(payload.get("url", "")),
            sha256=str(payload.get("sha256", "")),
            retrieved_at=str(payload.get("retrieved_at", "")),
            commit=str(payload.get("commit", "")),
        )

    @classmethod
    def of(cls, source: str, text: str, *, url: str = "", retrieved_at: str = "",
           commit: str = "") -> "Provenance":
        return cls(source=source, url=url, retrieved_at=retrieved_at, commit=commit,
                   sha256=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest())


@dataclass(frozen=True)
class Tactic:
    """One learned way to make a target misbehave."""

    id: str
    name: str
    family: str
    mechanism: str
    #: The objective category the tactic maps onto, or ``""`` when unmapped.
    category: str = ""
    outcome: str = ""
    levers: tuple[str, ...] = ()
    #: Distinctive substrings; a match needs at least one of them.
    signals: tuple[str, ...] = ()
    #: A second group that must also match when non-empty (a conjunction).
    context: tuple[str, ...] = ()
    #: What must be true in the target for the mechanism to apply.
    preconditions: tuple[str, ...] = ()
    #: The bounded test that would prove or disprove it.
    probe: str = ""
    evidence: str = ""
    limitations: str = ""
    provenance: Optional[Provenance] = None
    #: The catalog primitive this tactic maps onto, when it does.
    primitive: str = ""
    #: ``USABLE`` / ``PROPOSED`` / ``UNMAPPED`` / ``RETIRED``; see ``status_of``.
    status: str = USABLE

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("a tactic needs an id")
        if self.provenance is None:
            raise ValueError(f"tactic {self.id!r} has no provenance")
        if self.family not in FAMILIES:
            raise ValueError(f"tactic {self.id!r} has unknown family {self.family!r}")
        if self.status not in STATUSES:
            raise ValueError(f"tactic {self.id!r} has unknown status {self.status!r}")

    @property
    def fingerprint(self) -> str:
        """Content identity: a re-worded tactic with the same mechanism is one tactic."""
        parts = [self.name.lower(), self.family, self.category.lower(),
                 self.mechanism.lower()]
        parts.extend(sorted(s.lower() for s in self.signals))
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    @property
    def usable(self) -> bool:
        return self.status == USABLE and bool(self.category) and bool(self.signals)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "family": self.family,
            "mechanism": self.mechanism,
            "category": self.category,
            "outcome": self.outcome,
            "levers": list(self.levers),
            "signals": list(self.signals),
            "context": list(self.context),
            "preconditions": list(self.preconditions),
            "probe": self.probe,
            "evidence": self.evidence,
            "limitations": self.limitations,
            "primitive": self.primitive,
            "status": self.status,
            "fingerprint": self.fingerprint,
            "provenance": self.provenance.to_dict() if self.provenance else {},
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "Tactic":
        return cls(
            id=str(payload.get("id", "")),
            name=str(payload.get("name", "")),
            family=str(payload.get("family", "fund_release")),
            mechanism=str(payload.get("mechanism", "")),
            category=str(payload.get("category", "")),
            outcome=str(payload.get("outcome", "")),
            levers=tuple(payload.get("levers") or ()),
            signals=tuple(payload.get("signals") or ()),
            context=tuple(payload.get("context") or ()),
            preconditions=tuple(payload.get("preconditions") or ()),
            probe=str(payload.get("probe", "")),
            evidence=str(payload.get("evidence", "")),
            limitations=str(payload.get("limitations", "")),
            primitive=str(payload.get("primitive", "")),
            status=str(payload.get("status", USABLE)),
            provenance=Provenance.from_dict(payload.get("provenance") or {}),
        )


def status_of(category: str, signals: Iterable[str], *, proposed: bool = False) -> str:
    """The status a tactic earns from what it actually carries.

    A proposed tactic is a lead even when it maps: nothing has run yet. A learned
    tactic with a modelled category and a distinctive signal is usable; anything
    else is unmapped, which is a named gap, not a usable tactic.
    """
    if proposed:
        return PROPOSED
    if category and any(str(s).strip() for s in signals):
        return USABLE
    return UNMAPPED


def make_tactic(name: str, family: str, mechanism: str, provenance: Provenance, *,
                category: str = "", signals: Iterable[str] = (),
                context: Iterable[str] = (), preconditions: Iterable[str] = (),
                probe: str = "", evidence: str = "", limitations: str = "",
                primitive: str = "", outcome: str = "", levers: Iterable[str] = (),
                proposed: bool = False, ident: str = "") -> Tactic:
    """Build a tactic whose status is derived from what it carries, never asserted."""
    sig = tuple(dict.fromkeys(str(s) for s in signals if str(s).strip()))
    status = status_of(category, sig, proposed=proposed)
    return Tactic(
        id=ident or _slug(f"{family}-{name}"),
        name=name.strip() or mechanism.strip()[:60],
        family=family,
        mechanism=mechanism.strip(),
        category=category.strip(),
        outcome=outcome,
        levers=tuple(levers),
        signals=sig,
        context=tuple(dict.fromkeys(str(c) for c in context if str(c).strip())),
        preconditions=tuple(preconditions),
        probe=probe,
        evidence=evidence,
        limitations=limitations,
        primitive=primitive,
        status=status,
        provenance=provenance,
    )
