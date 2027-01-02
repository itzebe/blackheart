"""Mine the claims a project makes about its own safety.

A claim is a sentence that asserts something *cannot* happen -- "only the owner
can", "funds can only leave through", "the rate cannot be manipulated", "audited
and safe". A bare description is not a claim and is never mined, because a claim
that states nothing cannot be falsified and testing it would be theatre.

The vocabulary is deliberately small and the classification is by *what would
have to be true*, not by the words alone: a sentence naming an authority subject
with a modal is an authorization claim, one naming a total is a supply claim, and
so on. A sentence with a modal that names nothing recognisable is kept as
``UNCLASSIFIED`` rather than dropped -- an unread claim is reported, never
silently skipped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

#: The words that make a sentence a claim rather than a description.
MODALS = (
    "only", "cannot", "can not", "can't", "never", "always", "guarantee",
    "guaranteed", "guarantees", "safe", "safely", "trusted", "trustless",
    "immutable", "atomic", "impossible", "prevent", "prevents", "ensure",
    "ensures", "ensured", "must", "will not", "may not", "no one", "nobody",
    "unauthorised", "unauthorized", "audited", "assume", "assumes", "assumption",
    # How an author states an *ordering* or *independence* claim: "the order of
    # deposits does not matter", "the result does not depend on which call goes
    # first". Without these the canonical phrasing of a sequence claim was not
    # mined at all.
    "does not matter", "does not depend", "do not depend", "independent of",
    "unaffected by", "regardless of",
)

#: Claim kinds, each one a statement shape an instrument can falsify.
CLAIM_KINDS = (
    "AUTHORIZATION",   # only X may do Y / funds move only through Z
    "CONSERVATION",    # the books balance / nothing is created or destroyed
    "SUPPLY",          # the supply is capped / never exceeds backing
    "NO_REENTRANCY",   # re-entering cannot change the outcome
    "ORACLE",          # the price cannot be moved / is trusted
    "ROUNDING",        # the conversion rounds in the protocol's favour
    "ORDERING",        # order of calls does not matter / cannot be front-run
    "UNIQUENESS",      # one handle, one owner / no duplicate binding
    "BOUNDS",          # a value must stay inside a stated bound
    "MONOTONE",        # a value only ever moves one way
    "EMPTY",           # a value must stay empty / always zero
    "UPGRADE",         # the implementation cannot change / only the owner upgrades
    "UNCLASSIFIED",
)

_AUTHORITY = (
    "owner", "admin", "governance", "governor", "role", "operator", "keeper",
    "guardian", "authorised", "authorized", "privileged", "signer", "multisig",
    "controller", "curator", "manager", "only",
)
_VALUE = (
    "funds", "balance", "ether", "token", "asset", "collateral", "deposit",
    "withdraw", "transfer", "payout", "liquidity", "reserve", "treasury",
)
_SUPPLY = ("supply", "total", "cap", "mint", "backing", "issued", "shares")
_ORACLE = ("price", "oracle", "rate", "quote", "twap", "feed", "exchange")
_ROUNDING = ("round", "rounding", "precision", "truncat", "decimal", "wei")
_ORDER = ("order", "front-run", "frontrun", "sandwich", "sequence", "atomic",
          "same transaction", "mev")
_UNIQUE = ("unique", "duplicate", "one-to-one", "replay", "nonce", "reuse")
_UPGRADE = ("upgrade", "implementation", "proxy", "delegatecall", "beacon")
_REENTRY = ("reenter", "re-enter", "reentr", "re-entr", "recursi",
            "re-cursi", "callbak", "call-bak")
#: A value that only moves one way: "never decremented", "only increases".
_MONOTONE = ("never decrement", "never decremented", "is never decremented",
             "never decreases", "never decrease", "can never decrease",
             "cannot decrease", "never goes down", "never reduced",
             "only ever increase", "only increases", "only grows",
             "monoton", "strictly increasing", "is never reduced",
             "never decreases below")

#: A value that must stay empty: the inverse boundary.
_EMPTY = ("must be empty", "is always empty", "must be cleared", "is cleared",
          "is always zero", "must be zero", "must remain empty", "is never set",
          "is never written", "always empty")
#: Permission, in the phrasing a reviewer uses: "you may not", "cannot be called".
_PERMISSION = ("may not", "cannot be called", "can't be called", "no one can",
               "nobody can", "must not be callable", "only be called by")

#: A bound on a value: "must be non-zero", "must be at least X".
_BOUNDS = ("non-zero", "nonzero", "non zero", "must not be zero",
           "cannot be zero", "can never be zero", "never be zero",
           "must be positive", "cannot be negative", "must be at least",
           "must be greater than", "must be no less than", "must exceed",
           "must be at most", "must not exceed", "must be less than",
           "must be within", "must be >= ", "must be > ", "must be <= ",
           "must be < ", "must be >=", "must be >")
#: An identifier that names a declared value, not a prose word: a backticked token
#: or a camel/snake name. `minimum` in prose is not a slot; `minimumAmount` is.
_SLOT = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*)`|(?<![\w.])([a-z][a-z0-9]*[A-Z][A-Za-z0-9_]*|[a-z][a-z0-9]*_[A-Za-z0-9_]+)")


def _slot_subject(sentence: str) -> tuple[str, ...]:
    """The value a bound is stated about, as the source spells it."""
    found: list[str] = []
    for match in _SLOT.finditer(sentence):
        token = match.group(1) or match.group(2) or ""
        if token and token not in found:
            found.append(token)
    return tuple(found[:3])

_SENTENCE = re.compile(r"[^.!?\n]{12,400}[.!?]?")
_COMMENT = re.compile(r"^\s*(?:///|//!|//|#|\*|/\*\*?)")


@dataclass(frozen=True)
class Claim:
    """One thing the project says cannot happen."""

    text: str
    file: str
    line: int
    kind: str
    subject: tuple[str, ...] = ()
    #: The verbatim line(s) the claim came from -- evidence, not paraphrase.
    quote: str = ""
    source: str = "code"          # code | docs

    def __str__(self) -> str:
        return f"{self.kind} {self.file}:{self.line} {self.text.strip()[:88]}"


def _kind_of(sentence: str) -> tuple[str, tuple[str, ...]]:
    low = sentence.casefold()
    subject = tuple(sorted({word for word in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}",
                                                         sentence)
                            if word.casefold() in
                            (_AUTHORITY + _VALUE + _SUPPLY + _ORACLE + _ROUNDING
                             + _ORDER + _UNIQUE + _UPGRADE + _REENTRY)}))
    if any(word in low for word in _REENTRY):
        return "NO_REENTRANCY", subject
    if any(word in low for word in _UPGRADE):
        return "UPGRADE", subject
    if any(word in low for word in _UNIQUE):
        return "UNIQUENESS", subject
    if any(word in low for word in _ROUNDING):
        return "ROUNDING", subject
    if any(word in low for word in _ORACLE):
        return "ORACLE", subject
    if any(word in low for word in _ORDER):
        return "ORDERING", subject
    # A permission claim is an authorization claim, whatever its nouns: "you may
    # not vouch for archived profiles" is about who may act, and the authorization
    # instruments are the ones that can break it.
    if any(phrase in low for phrase in _PERMISSION):
        return "AUTHORIZATION", subject
    # A direction is checked before the supply vocabulary: "totalMinted only
    # increases" reads as a supply claim, and no cap/conservation instrument can
    # settle a direction. The direction word is the more specific signal.
    if any(phrase in low for phrase in _MONOTONE):
        return "MONOTONE", _slot_subject(sentence)
    if any(word in low for word in _SUPPLY):
        return "SUPPLY", subject
    if any(word in low for word in _AUTHORITY) and any(w in low for w in _VALUE):
        return "AUTHORIZATION", subject
    if any(word in low for word in ("balance", "conserv", "created", "destroyed",
                                    "accounted", "solven")):
        return "CONSERVATION", subject
    if any(word in low for word in _AUTHORITY):
        return "AUTHORIZATION", subject
    # A bound and a direction are checked last, so neither re-labels a claim
    # another instrument already speaks to. Both name a value, and the value the
    # source spells is the subject.
    if any(phrase in low for phrase in _EMPTY):
        return "EMPTY", _slot_subject(sentence)
    if any(phrase in low for phrase in _BOUNDS):
        return "BOUNDS", _slot_subject(sentence)
    return "UNCLASSIFIED", subject


def _is_claim(sentence: str) -> bool:
    low = sentence.casefold()
    words = [w for w in re.findall(r"[A-Za-z][A-Za-z'\-]*", sentence)]
    # A heading ("--- Immutable parameters ---") carries a modal word and states
    # nothing; a claim needs enough words to assert something.
    if len(words) < 4:
        return False
    return any(modal in low for modal in MODALS)


_DECLARED = re.compile(
    r"^\s*(?:uint\d*|int\d*|address|bool|bytes\d*|string)\s+"
    r"(?:public\s+|internal\s+|private\s+)?(?:immutable\s+|constant\s+)?"
    r"([A-Za-z_][A-Za-z0-9_]*)")


def _annotated_value(source: str, end_line: int) -> str:
    """The value a doc block annotates: the declaration on the next code line."""
    lines = source.splitlines()
    for number in range(end_line, min(end_line + 3, len(lines))):
        match = _DECLARED.match(lines[number])
        if match:
            return match.group(1)
    return ""


def _claims_from_text(text: str, *, file: str, first_line: int,
                      source: str, annotated: str = "") -> list[Claim]:
    claims: list[Claim] = []
    for match in _SENTENCE.finditer(text):
        sentence = match.group(0)
        if not _is_claim(sentence):
            continue
        kind, subject = _kind_of(sentence)
        if kind in {"BOUNDS", "MONOTONE", "EMPTY"} and not subject and annotated:
            # `Must be non-zero (zero would brick the contract).` names no value;
            # the value is the one the block annotates. Without this the claim is
            # untestable on the very sentence that states the bound.
            subject = (annotated,)
        line = first_line + text[:match.start()].count("\n")
        claims.append(Claim(text=" ".join(sentence.split()), file=file, line=line,
                            kind=kind, subject=subject, quote=sentence.strip(),
                            source=source))
    return claims


def _comment_blocks(source: str) -> Iterable[tuple[str, int, int]]:
    """Contiguous runs of comment lines: (text, first line, last line).

    The last line is what lets a claim that names no value bind to the declaration
    its block annotates.
    """
    run: list[str] = []
    start = 0
    for number, line in enumerate(source.splitlines(), start=1):
        if _COMMENT.match(line):
            if not run:
                start = number
            run.append(_COMMENT.sub("", line).strip())
        else:
            if run:
                yield " ".join(part for part in run if part), start, number - 1
                run = []
    if run:
        yield " ".join(part for part in run if part), start, len(source.splitlines())


_SOURCE_SUFFIXES = (".sol", ".vy", ".rs", ".go", ".move", ".cairo", ".js", ".ts")
_DOC_SUFFIXES = (".md", ".txt", ".rst")


def extract_claims(root: str | Path, *, docs: Iterable[str | Path] = ()
                   ) -> list[Claim]:
    """Every falsifiable claim the tree and its documents make.

    Code comments first (a NatSpec ``@dev`` block is where an author states what
    they believe), then the documents -- a security section, an audit response, a
    README that says "audited".
    """
    root_path = Path(root)
    claims: list[Claim] = []
    paths = [root_path] if root_path.is_file() else sorted(root_path.rglob("*"))
    for path in paths:
        if not path.is_file():
            continue
        suffix = path.suffix.casefold()
        if suffix not in _SOURCE_SUFFIXES and suffix not in _DOC_SUFFIXES:
            continue
        if any(part in {".git", "node_modules", "lib", "vendor", "out", "cache"}
               for part in path.parts):
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        relative = str(path.relative_to(root_path.parent)
                       if root_path.is_file() else path.relative_to(root_path))
        if suffix in _DOC_SUFFIXES:
            claims.extend(_claims_from_text(text, file=relative, first_line=1,
                                            source="docs"))
            continue
        for block, start, end in _comment_blocks(text):
            claims.extend(_claims_from_text(block, file=relative, first_line=start,
                                            source="code",
                                            annotated=_annotated_value(text, end)))
    for extra in docs:
        path = Path(extra)
        if not path.is_file():
            continue
        claims.extend(_claims_from_text(path.read_text(errors="ignore"),
                                        file=str(path), first_line=1,
                                        source="docs"))
    return claims
