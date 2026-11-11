"""Configuration and environment validation (mission Part 8).

Everything the layer needs comes from the environment or from explicit arguments;
nothing is read from a tracked file that could contain a credential. The rules:

  * Secrets live only in environment variables (or an operator-provided mapping),
    never in a committed file. This module reads them but never prints or returns
    them in a log; ``redacted_summary`` is what a command displays.
  * A provider being absent is normal, not an error. The layer must stay useful
    with zero external providers.
  * Model names are configurable per provider (``BLACKHEART_<PROVIDER>_MODELS``,
    comma-separated) so a model id that disappears never breaks the layer.
  * Mode is explicit: ``single`` (default), ``multi`` (routing across providers),
    or ``local`` (only local providers). ``local_only`` forbids all egress.

Suggested template (do NOT commit values):

    BLACKHEART_LLM_MODE=multi
    BLACKHEART_LLM_LOCAL_ONLY=false
    OPENROUTER_API_KEY=
    GROQ_API_KEY=
    ... (one *_API_KEY per provider you configure)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping, Optional

from .providers import PROVIDERS, ProviderSpec

VALID_MODES = ("single", "multi", "local")


@dataclass
class LLMConfig:
    """Resolved configuration for the LLM layer."""

    mode: str = "single"
    local_only: bool = False
    environ: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    # provider -> explicit base URL override
    base_urls: dict[str, str] = field(default_factory=dict)
    # provider -> comma-separated model override, already split
    model_overrides: dict[str, list[str]] = field(default_factory=dict)
    # provider -> account id (Cloudflare)
    account_ids: dict[str, str] = field(default_factory=dict)
    # provider -> privacy ceiling: max classification this provider may receive
    privacy_ceiling: dict[str, str] = field(default_factory=dict)
    # extra literal secrets to scrub from logs/previews
    extra_secrets: tuple[str, ...] = ()
    request_timeout: float = 60.0
    max_retries: int = 2
    retry_backoff_s: float = 1.0

    # ------------------------------------------------------------------ #
    def api_key(self, spec: ProviderSpec) -> str:
        if spec.env_key is None:
            return ""
        return (self.environ.get(spec.env_key, "") or "").strip()

    def is_configured(self, spec: ProviderSpec) -> bool:
        if spec.requires_account_id and not self.account_id(spec):
            return False
        if spec.env_key is None:
            return True
        return bool(self.api_key(spec))

    def account_id(self, spec: ProviderSpec) -> str:
        return self.account_ids.get(spec.name) or (
            self.environ.get("CLOUDFLARE_ACCOUNT_ID", "") or ""
        ).strip()

    def base_url(self, spec: ProviderSpec) -> str:
        return self.base_urls.get(spec.name) or (
            self.environ.get(f"BLACKHEART_{spec.name.upper()}_BASE_URL", "") or ""
        ).strip()

    def models_for(self, spec: ProviderSpec) -> list[str]:
        override = self.model_overrides.get(spec.name)
        if override:
            return override
        env = (self.environ.get(f"BLACKHEART_{spec.name.upper()}_MODELS", "") or "").strip()
        if env:
            return [m.strip() for m in env.split(",") if m.strip()]
        return [m.model_id for m in spec.default_models]

    def ceiling_for(self, spec: ProviderSpec) -> str:
        default = (
            self.environ.get("BLACKHEART_LLM_DEFAULT_CEILING", "") or "internal"
        ).strip().lower() or "internal"
        return self.privacy_ceiling.get(spec.name, (
            self.environ.get(f"BLACKHEART_{spec.name.upper()}_PRIVACY", "") or default
        )).strip().lower() or default

    def external_providers_allowed(self) -> bool:
        return not self.local_only and self.mode != "local"

    def local_enabled(self) -> bool:
        """True when a local inference server is explicitly configured.

        A local provider is not assumed to exist: routing to it must be a
        deliberate choice (a base URL, or ``BLACKHEART_LOCAL_ENABLED=true``, or
        local/local_only mode). Otherwise the zero-provider path uses the
        deterministic simulation instead of dialling a server that is not there.
        """
        if self.base_urls.get("local"):
            return True
        if (self.environ.get("BLACKHEART_LOCAL_BASE_URL", "") or "").strip():
            return True
        if (self.environ.get("BLACKHEART_LOCAL_ENABLED", "") or "").strip().lower() in (
            "1", "true", "yes", "on",
        ):
            return True
        # Only an explicit local *mode* implies a server; local_only merely forbids
        # egress and must not, on its own, assume a local server is running.
        return self.mode == "local"

    # ------------------------------------------------------------------ #
    def redacted_summary(self) -> dict:
        """A display-safe view: booleans, never key values."""
        providers = []
        for spec in PROVIDERS:
            providers.append({
                "provider": spec.name,
                "configured": self.is_configured(spec),
                "requires_key": spec.env_key is not None,
                "env_key": spec.env_key or "(none)",
                "free": spec.free,
                "models": self.models_for(spec),
                "privacy_ceiling": self.ceiling_for(spec),
            })
        return {
            "mode": self.mode,
            "local_only": self.local_only,
            "request_timeout": self.request_timeout,
            "max_retries": self.max_retries,
            "configured_count": sum(1 for p in providers if p["configured"]),
            "providers": providers,
        }


def load_config(environ: Optional[Mapping[str, str]] = None, **overrides) -> LLMConfig:
    """Build an :class:`LLMConfig` from the environment plus keyword overrides."""
    env = dict(environ if environ is not None else os.environ)
    mode = (env.get("BLACKHEART_LLM_MODE", "single") or "single").strip().lower()
    if mode not in VALID_MODES:
        # An unknown mode is a configuration error the operator must see, but the
        # layer stays safe: fall back to the most restrictive valid mode.
        mode = "local"
    local_only = (env.get("BLACKHEART_LLM_LOCAL_ONLY", "false") or "").strip().lower() in (
        "1", "true", "yes", "on",
    )
    cfg = LLMConfig(mode=mode, local_only=local_only, environ=env)
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg


def validate_config(cfg: LLMConfig) -> list[str]:
    """Return human-readable configuration warnings (never raises, never leaks).

    Warnings are non-fatal: the layer is designed to run with any subset of
    providers configured.
    """
    warnings: list[str] = []
    external = [s for s in PROVIDERS if s.env_key is not None]
    if cfg.mode == "multi" and not any(cfg.is_configured(s) for s in external):
        warnings.append(
            "mode=multi but no external provider credentials are configured; the "
            "layer will run in zero-provider mode (local fixtures only)."
        )
    if cfg.local_only:
        warnings.append("local_only=true: no request will be sent to any external provider.")
    for spec in PROVIDERS:
        if spec.requires_account_id and cfg.api_key(spec) and not cfg.account_id(spec):
            warnings.append(
                f"{spec.name}: credential is set but CLOUDFLARE_ACCOUNT_ID is missing."
            )
    return warnings
