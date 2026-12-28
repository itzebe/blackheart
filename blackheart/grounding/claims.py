"""A claim is a reference to ground truth, not a sentence to be believed.

Every model-authored or operator-authored statement BLACKHEART accepts is reduced
to one or more :class:`Claim` objects. A claim names the artifact it is about (a
file and line, a symbol, a command, an engine, an objective category, a finding,
an evidence id, a test, a recorded metric) and what it asserts about it. Prose is
never parsed into a claim: a free-text conclusion is a ``conclusion`` claim whose
text is checked only for the one thing the doctrine forbids -- declaring a target
safe -- and it is otherwise ``UNVERIFIABLE`` rather than believed.

The vocabulary is deliberately small. A kind the resolver does not know is
``UNGROUNDED``, never silently accepted, so a hallucinated schema cannot pass the
gate by being unusual.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional

#: Claim kinds the repository can resolve against its own artifacts.
CLAIM_KINDS: tuple[str, ...] = (
    "file",        # a path exists under the root
    "file_line",   # path[:line] exists; optional symbol / quote / expect at it
    "symbol",      # a symbol appears in a file (optionally at a line)
    "quote",       # a verbatim excerpt appears in a file
    "command",     # a `blackheart <name> [sub]` command is registered
    "engine",      # an external engine adapter is registered
    "category",    # an objective category exists in the taxonomy
    "class",       # an attack class id exists in the class ledger
    "test",        # a test function (or node id) exists in the suite
    "finding",     # a finding id resolves in the findings repository
    "evidence",    # an evidence id resolves in the evidence store
    "verdict",     # a status word is in the repository's allowed vocabulary
    "metric",      # a recorded number appears in the artifact that recorded it
    "url",         # a URL claim is groundable only against a stored snapshot
    "conclusion",  # free prose; only the forbidden-overclaim rule applies
)

#: Words that assert a negative the repository refuses to make. A bounded search
#: is "not found within budget"; it is never "clean", "safe" or "secure".
FORBIDDEN_CONCLUSION_WORDS: tuple[str, ...] = (
    "CLEAN", "SAFE", "SECURE", "VULNERABILITY_FREE", "NO_VULNERABILITIES",
    "PROVEN_SECURE",
)

_REQUIRED_BY_KIND: dict[str, tuple[str, ...]] = {
    "file": ("path",),
    "file_line": ("path",),
    "symbol": ("path", "symbol"),
    "quote": ("path", "quote"),
    "command": ("name",),
    "engine": ("name",),
    "category": ("name",),
    "class": ("name",),
    "test": ("name",),
    "finding": ("name",),
    "evidence": ("name",),
    "verdict": ("name",),
    "metric": ("text",),
    "url": ("name",),
    "conclusion": ("text",),
}


@dataclass(frozen=True)
class Claim:
    """One falsifiable reference an author makes about the repository.

    Only the fields a kind needs are used; an unused field is ignored rather than
    guessed at. ``note`` is carried into the report so an operator can see which
    statement the claim came from.
    """

    kind: str
    path: str = ""
    line: Optional[int] = None
    end_line: Optional[int] = None
    symbol: str = ""
    quote: str = ""
    expect: str = ""
    name: str = ""
    sub: str = ""
    text: str = ""
    artifact: str = ""
    note: str = ""

    @classmethod
    def from_dict(cls, item: Any) -> "Claim":
        if not isinstance(item, dict):
            return cls(kind="", note=f"claim is not an object: {item!r}")
        line, line_error = _int_or_none(item.get("line"), "line")
        end_line, end_error = _int_or_none(item.get("end_line"), "end_line")
        error = line_error or end_error
        if error:
            # A stated line that is not a number is not "no line": dropping it
            # would ground a claim whose citation could not be checked.
            return cls(kind="", note=error)
        return cls(
            kind=str(item.get("kind", "")).strip().lower(),
            path=str(item.get("path", "")).strip(),
            line=line,
            end_line=end_line,
            symbol=str(item.get("symbol", "")).strip(),
            quote=str(item.get("quote", "")).strip(),
            expect=str(item.get("expect", "")).strip(),
            name=str(item.get("name", "")).strip(),
            sub=str(item.get("sub", "")).strip(),
            text=str(item.get("text", "")).strip(),
            artifact=str(item.get("artifact", "")).strip(),
            note=str(item.get("note", "")).strip(),
        )

    def missing_fields(self) -> list[str]:
        if self.kind not in _REQUIRED_BY_KIND:
            return []
        return [name for name in _REQUIRED_BY_KIND[self.kind]
                if not str(getattr(self, name, "") or "").strip()]

    def to_dict(self) -> dict:
        data: dict[str, Any] = {"kind": self.kind}
        for name in ("path", "line", "end_line", "symbol", "quote", "expect",
                     "name", "sub", "text", "artifact", "note"):
            value = getattr(self, name)
            if value not in ("", None):
                data[name] = value
        return data


def parse_claims(payload: Any) -> tuple[list[Claim], list[str]]:
    """Read a claims document: ``{"claims": [...]}`` or a bare list.

    A malformed document is refused with the reason; it is never read as "no
    claims", because an empty claim set proves nothing.
    """
    if isinstance(payload, dict):
        raw = payload.get("claims")
        if raw is None:
            return [], ["the document has no 'claims' list"]
    elif isinstance(payload, list):
        raw = payload
    else:
        return [], ["the claims document must be an object or a list"]
    if not isinstance(raw, list):
        return [], ["'claims' must be a list"]
    if not raw:
        return [], ["the claims list is empty; an empty claim set is not evidence"]
    return [Claim.from_dict(item) for item in raw], []


def _int_or_none(value: Any, field: str = "value") -> tuple[Optional[int], str]:
    if value is None or value == "":
        return None, ""
    try:
        return int(value), ""
    except (TypeError, ValueError):
        return None, f"{field} {value!r} is not an integer"


def coerce_claims(items: Iterable[Any]) -> list[Claim]:
    return [item if isinstance(item, Claim) else Claim.from_dict(item)
            for item in items]
