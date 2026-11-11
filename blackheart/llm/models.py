"""Typed model for the provider-independent LLM layer (mission Part 2).

Everything the layer moves between components is a typed record so it can be
stored, hashed, audited, and re-checked: a :class:`ChatMessage` in, an
:class:`LLMResponse` out, an :class:`LLMError` when a call fails, and a
:class:`ModelInfo` describing what a provider actually offers.

The vocabulary here is deliberately small and provider-neutral. A provider
adapter translates between these types and one vendor's wire format; nothing
else in BLACKHEART talks to a vendor directly.

Security posture (mission Part 9): a :class:`DataClassification` is attached to
every request so the client can refuse to transmit private material to an
external provider, and every :class:`LLMResponse` is marked ``simulated`` when it
did not come from a real network call, so a demonstration can never be mistaken
for a real model result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Role(str, Enum):
    """The research roles the router assigns work to (mission Part 3)."""

    ARCHITECTURE_ANALYST = "architecture-analyst"
    THREAT_MODEL_ANALYST = "threat-model-analyst"
    HYPOTHESIS_GENERATOR = "hypothesis-generator"
    SOURCE_INVESTIGATOR = "source-code-investigator"
    EXPLOIT_ASSISTANT = "exploit-development-assistant"
    SMART_CONTRACT_AUDITOR = "smart-contract-auditor"
    PROTOCOL_SECURITY_ANALYST = "protocol-security-analyst"
    ADVERSARIAL_REVIEWER = "independent-adversarial-reviewer"
    FALSE_POSITIVE_CHALLENGER = "false-positive-challenger"
    NOVELTY_RESEARCHER = "novelty-researcher"
    EVIDENCE_REVIEWER = "evidence-and-report-reviewer"

    @classmethod
    def coerce(cls, value: "Role | str") -> "Role":
        if isinstance(value, Role):
            return value
        return cls(value)


# --------------------------------------------------------------------------- #
# Data classification / privacy (mission Part 9)
# --------------------------------------------------------------------------- #

class DataClassification(str, Enum):
    """How sensitive the payload is before it may leave the machine.

    Ordering matters: ``PUBLIC < INTERNAL < PRIVATE``. A provider policy names
    the maximum classification it will accept, and the client refuses anything
    above it.
    """

    PUBLIC = "public"        # already-public material (docs, public source)
    INTERNAL = "internal"    # non-public but non-secret (unpublished source)
    PRIVATE = "private"      # evidence, target-confidential data, secrets

    @property
    def rank(self) -> int:
        return {"public": 0, "internal": 1, "private": 2}[self.value]

    @classmethod
    def coerce(cls, value: "DataClassification | str") -> "DataClassification":
        if isinstance(value, DataClassification):
            return value
        return cls(value)


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #

class ErrorCategory(str, Enum):
    """Classified failure so the router can decide what to do (mission Part 2).

    ``retryable`` is a property of the *category*, not of a single call: a rate
    limit or a timeout may be retried (or the call moved to another provider); an
    auth failure or a bad request may not.
    """

    AUTH = "auth"                    # missing/invalid credential
    RATE_LIMIT = "rate-limit"        # quota exhausted, try later / elsewhere
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"      # connection refused, DNS, 5xx
    BAD_REQUEST = "bad-request"      # malformed request the provider rejected
    CONTEXT_LENGTH = "context-length"  # prompt exceeds the model window
    PAYMENT_REQUIRED = "payment-required"  # provider asks for a paid plan
    PRIVACY_BLOCKED = "privacy-blocked"    # local-only / policy refused to send
    UNKNOWN = "unknown"

    @property
    def retryable(self) -> bool:
        return self in {
            ErrorCategory.RATE_LIMIT,
            ErrorCategory.TIMEOUT,
            ErrorCategory.UNAVAILABLE,
        }


class LLMError(Exception):
    """A classified provider failure.

    Carries the category, whether a retry could help, the provider, and a short
    human message. It never carries a credential: adapters are required to pass a
    message that has already been scrubbed (see ``blackheart.llm.redaction``).
    """

    def __init__(
        self,
        category: ErrorCategory | str,
        message: str,
        *,
        provider: str = "",
        model: str = "",
        status: Optional[int] = None,
    ) -> None:
        self.category = (
            category if isinstance(category, ErrorCategory) else ErrorCategory(category)
        )
        self.provider = provider
        self.model = model
        self.status = status
        super().__init__(f"[{self.category.value}] {provider}: {message}")

    @property
    def retryable(self) -> bool:
        return self.category.retryable

    def to_dict(self) -> dict:
        return {
            "category": self.category.value,
            "retryable": self.retryable,
            "provider": self.provider,
            "model": self.model,
            "status": self.status,
            "message": str(self),
        }


def classify_http_status(status: int, body: str = "") -> ErrorCategory:
    """Map an HTTP status (and body hint) to an error category.

    Providers disagree on the exact code for a quota problem (429 vs 402 vs 403
    with a specific body), so the body is inspected as a tie-breaker.
    """
    low = body.lower()
    if status in (401, 403):
        if "quota" in low or "rate" in low or "credit" in low or "limit" in low:
            return ErrorCategory.RATE_LIMIT
        return ErrorCategory.AUTH
    if status == 429:
        return ErrorCategory.RATE_LIMIT
    if status == 402:
        return ErrorCategory.PAYMENT_REQUIRED
    if status in (408, 504):
        return ErrorCategory.TIMEOUT
    if status in (400, 404, 422):
        if "context" in low and ("length" in low or "window" in low or "token" in low):
            return ErrorCategory.CONTEXT_LENGTH
        return ErrorCategory.BAD_REQUEST
    if status >= 500:
        return ErrorCategory.UNAVAILABLE
    return ErrorCategory.UNKNOWN


# --------------------------------------------------------------------------- #
# Messages / requests / responses
# --------------------------------------------------------------------------- #

@dataclass
class ChatMessage:
    role: str                     # system | user | assistant | tool
    content: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    tool_call_id: str = ""
    name: str = ""

    def to_dict(self) -> dict:
        d: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            d["tool_calls"] = self.tool_calls
        if self.tool_call_id:
            d["tool_call_id"] = self.tool_call_id
        if self.name:
            d["name"] = self.name
        return d

    @classmethod
    def system(cls, content: str) -> "ChatMessage":
        return cls("system", content)

    @classmethod
    def user(cls, content: str) -> "ChatMessage":
        return cls("user", content)

    @classmethod
    def assistant(cls, content: str) -> "ChatMessage":
        return cls("assistant", content)


@dataclass
class LLMRequest:
    """A provider-neutral completion request.

    ``model`` may be left empty; the router fills it in. ``response_format`` is
    ``"json"`` to ask for structured output (the client validates it, the
    provider only suggests it). ``classification`` drives the privacy decision.
    """

    messages: list[ChatMessage]
    model: str = ""
    temperature: float = 0.2
    max_tokens: int = 1024
    json_mode: bool = False
    tools: Optional[list[dict]] = None
    tool_choice: str = "auto"
    timeout: float = 60.0
    classification: DataClassification = DataClassification.INTERNAL
    stream: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def prompt_text(self) -> str:
        return "\n".join(m.content for m in self.messages if m.content)

    def to_dict(self) -> dict:
        return {
            "model": self.model,
            "messages": [m.to_dict() for m in self.messages],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "json_mode": self.json_mode,
            "timeout": self.timeout,
            "classification": self.classification.value,
            "stream": self.stream,
        }


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0

    def to_dict(self) -> dict:
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
        }


@dataclass
class LLMResponse:
    """The result of one completion.

    ``simulated`` is the honesty flag the mission demands: True means the content
    came from a deterministic local fixture, not a real provider call. A caller
    must never report a simulated response as a real model result.
    """

    content: str
    provider: str = ""
    model: str = ""
    usage: Usage = field(default_factory=Usage)
    latency_s: float = 0.0
    parsed: Optional[dict] = None
    tool_calls: list[dict] = field(default_factory=list)
    finish_reason: str = ""
    simulated: bool = False
    attempts: int = 1
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "model": self.model,
            "content": self.content,
            "usage": self.usage.to_dict(),
            "latency_s": round(self.latency_s, 4),
            "tool_calls": self.tool_calls,
            "finish_reason": self.finish_reason,
            "simulated": self.simulated,
            "attempts": self.attempts,
        }


# --------------------------------------------------------------------------- #
# Model catalogue entry
# --------------------------------------------------------------------------- #

@dataclass
class ModelInfo:
    """What a provider offers for one model, verified from official docs.

    ``free`` records whether this model is usable on a genuinely free tier;
    ``cost_note`` states the limit honestly (never "unlimited"). ``prior_quality``
    is a routing hint used *before* any benchmark exists; measured performance
    supersedes it (mission Part 6: do not claim a model is better without
    benchmark evidence).
    """

    provider: str
    model_id: str
    display: str = ""
    context_window: int = 8192
    supports_json: bool = True
    supports_tools: bool = False
    supports_streaming: bool = True
    free: bool = True
    cost_note: str = ""
    roles: tuple[str, ...] = ()
    prior_quality: float = 0.5
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "model_id": self.model_id,
            "display": self.display or self.model_id,
            "context_window": self.context_window,
            "supports_json": self.supports_json,
            "supports_tools": self.supports_tools,
            "supports_streaming": self.supports_streaming,
            "free": self.free,
            "cost_note": self.cost_note,
            "roles": list(self.roles),
            "prior_quality": round(self.prior_quality, 3),
            "notes": self.notes,
        }


@dataclass
class HealthStatus:
    provider: str
    available: bool
    configured: bool
    detail: str = ""
    latency_s: Optional[float] = None
    error_category: str = ""
    simulated: bool = False

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "available": self.available,
            "configured": self.configured,
            "detail": self.detail,
            "latency_s": None if self.latency_s is None else round(self.latency_s, 4),
            "error_category": self.error_category,
            "simulated": self.simulated,
        }
