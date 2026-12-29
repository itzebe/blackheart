"""Shared value types for the external-intelligence layer.

These are provider-neutral: a result from GitHub, NVD, Stack Exchange, Hacker
News, DuckDuckGo or Wikipedia is the same :class:`IntelResult`, and every source
carries the provider that supplied it. They live here rather than in a provider
module so no provider is privileged by owning the data model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..mindset import ATTACKER_QUESTION, LEVERS, OUTCOMES

#: Generic credential shapes scrubbed from error messages. A provider may also
#: pass its exact key so the value is removed even if it matches no pattern.
_KEY_PATTERN = re.compile(
    r"\b(?:ydc-[A-Za-z0-9_\-]{8,}|sk-[A-Za-z0-9_\-]{8,}|"
    r"gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{8,})\b"
)


def redact_secrets(text: str, *, api_key: str = "") -> str:
    """Scrub a credential (the exact value when known, and any known shape)."""
    if not text:
        return text
    if api_key:
        text = text.replace(api_key, "<redacted>")
    return _KEY_PATTERN.sub("<redacted>", text)


class ErrorKind:
    """Why a request failed, as a value a caller can branch on.

    Unavailable credentials, invalid credentials, missing scope, rate limits,
    network errors and service errors are distinguishable, so a caller that
    wants to fall back (or not) knows *which* failure it hit.
    """

    MISSING_KEY = "missing_key"                # no key configured at all
    INVALID_KEY = "invalid_key"                # HTTP 401
    INSUFFICIENT_SCOPE = "insufficient_scope"  # HTTP 403
    PAYMENT_REQUIRED = "payment_required"      # HTTP 402
    RATE_LIMITED = "rate_limited"              # HTTP 429
    INVALID_REQUEST = "invalid_request"        # HTTP 400/422
    SERVER_ERROR = "server_error"              # HTTP 5xx (after retries)
    NETWORK = "network"                        # timeout / DNS / connection reset
    UNKNOWN = "unknown"


def kind_for_status(status: int) -> str:
    """Map an HTTP status to an :class:`ErrorKind`."""
    if status == 401:
        return ErrorKind.INVALID_KEY
    if status == 403:
        return ErrorKind.INSUFFICIENT_SCOPE
    if status == 402:
        return ErrorKind.PAYMENT_REQUIRED
    if status == 429:
        return ErrorKind.RATE_LIMITED
    if status in (400, 422):
        return ErrorKind.INVALID_REQUEST
    if 500 <= status < 600:
        return ErrorKind.SERVER_ERROR
    return ErrorKind.UNKNOWN


@dataclass
class Source:
    """One external source (a search result or a research citation).

    ``provider`` records *which* provider supplied this source, so an agent can
    attribute a claim to its origin and a merged multi-provider result set keeps
    each source's provenance intact.
    """

    url: str
    title: str = ""
    snippets: list[str] = field(default_factory=list)
    description: str = ""
    page_age: str = ""
    provider: str = ""

    def to_dict(self) -> dict:
        return {"url": self.url, "title": self.title,
                "snippets": list(self.snippets),
                "description": self.description, "page_age": self.page_age,
                "provider": self.provider}


@dataclass
class Document:
    """A fetched page's content."""

    url: str
    title: str = ""
    markdown: str = ""
    html: str = ""

    def to_dict(self) -> dict:
        return {"url": self.url, "title": self.title,
                "markdown": self.markdown, "html": self.html}


@dataclass
class IntelResult:
    """The honest result of one intelligence operation.

    ``ok`` is the single success flag. ``sources``/``documents``/``text`` carry
    whatever the service returned; ``warnings`` carries the service's own
    warnings verbatim.
    """

    operation: str                    # search | contents | research | health
    ok: bool = False
    error: str = ""
    error_kind: str = ""              # an ErrorKind value, when the call failed
    text: str = ""                    # a synthesised answer, when present
    content_type: str = ""            # text | object
    sources: list[Source] = field(default_factory=list)
    documents: list[Document] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    paid: bool = False
    latency_ms: float = 0.0
    raw_status: int = 0
    query: str = ""
    provider: str = ""                # which provider answered (provenance)

    def to_dict(self) -> dict:
        return {
            "operation": self.operation, "ok": self.ok, "error": self.error,
            "error_kind": self.error_kind,
            "text": self.text, "content_type": self.content_type,
            "sources": [s.to_dict() for s in self.sources],
            "documents": [d.to_dict() for d in self.documents],
            "warnings": list(self.warnings), "paid": self.paid,
            "latency_ms": round(self.latency_ms, 1), "raw_status": self.raw_status,
            "query": self.query, "provider": self.provider,
        }


def frame_question() -> dict:
    """The attacker lens, attached to every intelligence result."""
    return {
        "question": ATTACKER_QUESTION,
        "outcomes": list(OUTCOMES),
        "levers": list(LEVERS),
    }
