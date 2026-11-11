"""Provider-independent multi-model layer (mission Parts 2, 3, 8, 9).

Public surface:

  * :func:`build_client` -- construct a configured :class:`LLMClient`.
  * :class:`LLMClient` -- the single completion entry point (privacy gate,
    retries, fallback, accounting).
  * :class:`ModelRouter` -- role-aware model selection with measured performance.
  * :data:`PROVIDERS` -- the verified provider catalogue.
  * :class:`DataClassification` / :func:`redact` -- the privacy primitives.

Nothing in this package sends a credential anywhere except to the provider that
owns it, and nothing sends a private payload to an external provider without an
explicit policy that allows it.
"""

from __future__ import annotations

from .accounting import AuditLog, Budget, BudgetTracker, UsageEvent, UsageLedger
from .client import LLMClient, RoutingDecision
from .config import LLMConfig, load_config, validate_config
from .models import (
    ChatMessage,
    DataClassification,
    ErrorCategory,
    HealthStatus,
    LLMError,
    LLMRequest,
    LLMResponse,
    ModelInfo,
    Role,
    Usage,
)
from .providers import PROVIDERS, ProviderSpec, all_model_infos, get_provider
from .redaction import assert_no_secrets, looks_like_secret, redact
from .routing import ROLE_REQUIREMENTS, ModelRouter, RouteWeights
from .simulate import SimulatedProvider

__all__ = [
    "LLMClient", "RoutingDecision", "ModelRouter", "RouteWeights",
    "ROLE_REQUIREMENTS", "LLMConfig", "load_config", "validate_config",
    "PROVIDERS", "ProviderSpec", "get_provider", "all_model_infos",
    "ChatMessage", "DataClassification", "ErrorCategory", "HealthStatus",
    "LLMError", "LLMRequest", "LLMResponse", "ModelInfo", "Role", "Usage",
    "UsageLedger", "UsageEvent", "Budget", "BudgetTracker", "AuditLog",
    "SimulatedProvider", "redact", "looks_like_secret", "assert_no_secrets",
]
