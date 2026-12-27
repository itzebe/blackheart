"""Read the author's own prose as a reference, and hold the code to it.

A NatSpec sentence is a claim the author made about the contract: "the sum of
balances is conserved", "only the owner may pause", "``totalAssets`` never
decreases". None of it is in the invariant set, because nobody transcribed it.
That makes it the cheapest reference available and the one that needs no
disclosure, no twin and no peer: if the code breaks its own documentation, the
defect is real by the author's own words.

The extraction is deliberately literal. A sentence becomes a claim only when it
carries a modal verb *and* a keyword from one of the relation families; its
fields are backticked or camel/snake identifiers that the model actually has. A
sentence that matches no family is reported ``UNMAPPED`` with its text and line,
never guessed at -- that is the model backlog, in the author's own vocabulary.
"""

from __future__ import annotations

import re

from dataclasses import dataclass
from typing import Iterable

#: A claim has to be a *claim*: prose without a modal is description, not intent.
_MODALS = re.compile(r"\b(must|never|always|shall|only|cannot|can't|should)\b", re.I)

#: family -> the words that name it. Ordered by specificity, first match wins.
_FAMILIES: tuple[tuple[str, re.Pattern], ...] = (
    ("liveness", re.compile(r"\b(revert|unavailable|available|blocked|frozen|"
                            r"cannot be (?:called|used)|stays? (?:open|usable))\b", re.I)),
    ("invariance", re.compile(r"\b(only the (?:owner|admin|governance|guardian)|"
                              r"owner|admin|authori[sz]ed|permission)\b", re.I)),
    ("conservation", re.compile(r"\b(conserved|conserves|sum of|total of|balances? "
                                r"(?:equal|match)|supply equals)\b", re.I)),
    ("monotone", re.compile(r"\b(never decreases?[ds]?|never increases?[ds]?|"
                            r"only (?:increases?[ds]?|decreases?[ds]?|grows?)|"
                            r"monotonic|non-?decreasing)\b", re.I)),
    ("ordering", re.compile(r"\b(never exceeds?|at most|at least|not (?:exceed|greater)|"
                            r"greater than or equal|capped at)\b", re.I)),
    ("nonneg", re.compile(r"\b(never negative|non-?negative|underflow|below zero)\b", re.I)),
)

_IDENTIFIER = re.compile(r"`([A-Za-z_][A-Za-z0-9_.\[\]]*)`|\b([a-z][A-Za-z0-9]*"
                         r"(?:_[A-Za-z0-9]+)+)\b")
_COMMENT = re.compile(r"^\s*(?:///|/\*\*|\*)\s?(.*)$")


@dataclass
class IntentClaim:
    """One sentence of prose about what the code must do."""

    text: str
    file: str
    line: int
    family: str = ""            # "" means UNMAPPED
    fields: tuple[str, ...] = ()
    detail: str = ""

    @property
    def mapped(self) -> bool:
        return bool(self.family)

    def to_dict(self) -> dict:
        return {"text": self.text, "file": self.file, "line": self.line,
                "family": self.family or "UNMAPPED", "fields": list(self.fields),
                "detail": self.detail}


def _classify(text: str) -> str:
    for family, pattern in _FAMILIES:
        if pattern.search(text):
            return family
    return ""


def _fields(text: str) -> tuple[str, ...]:
    names = []
    for ticked, bare in _IDENTIFIER.findall(text):
        name = ticked or bare
        if name and name not in names:
            names.append(name)
    return tuple(names)


def extract_intent(path: str) -> list[IntentClaim]:
    """Every prose sentence that makes a claim, mapped to a family or not."""
    from ..control import load_source_tree

    try:
        files = load_source_tree(path)
    except Exception:
        return []
    claims: list[IntentClaim] = []
    for relative, source in files.items():
        if not relative.endswith((".sol", ".vy")):
            continue
        buffer: list[str] = []
        start_line = 0
        for number, raw in enumerate(source.splitlines(), start=1):
            match = _COMMENT.match(raw)
            if not match:
                if buffer:
                    claims.extend(_claims_from(" ".join(buffer), relative, start_line))
                    buffer = []
                continue
            body = match.group(1).strip()
            # ``@notice The sum is conserved`` is a claim *on the tag's line*; the
            # tag is a label, not a reason to discard the sentence beside it.
            body = re.sub(r"^@\w+\s*", "", body).strip()
            if not body:
                if buffer:
                    claims.extend(_claims_from(" ".join(buffer), relative, start_line))
                    buffer = []
                continue
            if not buffer:
                start_line = number
            buffer.append(body)
        if buffer:
            claims.extend(_claims_from(" ".join(buffer), relative, start_line))
    return claims


def _claims_from(block: str, file: str, line: int) -> list[IntentClaim]:
    claims: list[IntentClaim] = []
    for sentence in re.split(r"(?<=[.!?])\s+", block):
        sentence = sentence.strip()
        if not sentence:
            continue
        family = _classify(sentence)
        # "The sum of all balances is conserved" makes a claim with no modal at
        # all; the family keyword is itself the assertion.
        if not family and not _MODALS.search(sentence):
            continue
        claims.append(IntentClaim(
            text=sentence, file=file, line=line, family=family,
            fields=_fields(sentence),
            detail="" if family else "no relation family matches this sentence",
        ))
    return claims


def declared_relations(claims: Iterable[IntentClaim], present: Iterable[str],
                       relations: Iterable, *, cap: int = 8) -> list:
    """Claims that are testable against this model, as relations.

    A claim becomes a relation only when its family is one the engine can check
    and it can be tied to fields the model actually has. When the sentence names
    no field (``the sum of all balances is conserved``), it is attached to the
    model's own relation of that family -- the claim is about that relation, and
    saying so is more honest than discarding the author's only sentence about it.
    """
    from .discover import Relation

    present_set = set(present)
    generated = list(relations)
    out = []
    for claim in claims:
        if not claim.mapped:
            continue
        family_relations = [r for r in generated if r.kind == claim.family]
        if not family_relations and claim.family == "conservation":
            # "the sum of all balances is conserved" is the ledger/total relation
            # when the model expresses it as a supply relation; the words differ,
            # the property does not.
            family_relations = [r for r in generated if r.kind == "supply"]
            claim = type(claim)(text=claim.text, file=claim.file, line=claim.line,
                                family="supply", fields=claim.fields,
                                detail=claim.detail)
        if not family_relations:
            continue
        adopted = family_relations[0]
        fields = tuple(f for f in claim.fields if f in present_set)
        needed = 2 if claim.family in ("conservation", "ordering") else 1
        if claim.family in ("conservation", "supply") or len(fields) < needed:
            # The engine's own relation defines the testable shape (the ``parts``
            # a conservation/supply relation sums over); the author's sentence
            # carries words, not that split. A claim-shaped supply relation with
            # no ``parts`` used to crash the search -- a defect, not a verdict.
            fields = tuple(adopted.fields)
            parts = getattr(adopted, "parts", ())
        else:
            fields = fields[:needed]
            parts = ()
        rel_id = f"declared:{claim.file}:{claim.line}:{claim.family}"
        out.append(Relation(rel_id, claim.family, tuple(fields), claim.text,
                            sign=getattr(adopted, "sign", 0), parts=parts,
                            actor=getattr(adopted, "actor", "")))
        if len(out) >= cap:
            break
    return out
