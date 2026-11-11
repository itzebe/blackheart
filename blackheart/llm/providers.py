"""Provider catalogue (mission Part 2, Part 8).

One :class:`ProviderSpec` per candidate provider, describing exactly what is
needed to talk to it and -- honestly -- what its free access actually allows.

The free-tier notes below were verified against the providers' own official
documentation in November 2026. Free tiers change without notice; nothing here
claims a quota is unlimited, and every quota is advisory metadata the router
uses, not an enforced contract. Model ids are *defaults* and are configurable via
``BLACKHEART_<PROVIDER>_MODELS`` (see :mod:`blackheart.llm.config`); a model name
that disappears from a provider must never break the layer.

Security: a spec names the environment variable that holds the credential and the
endpoint to send it to. No credential value is ever stored here.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import ModelInfo


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    base_url: str
    env_key: str | None = None          # None => no credential required
    docs_url: str = ""
    # OpenAI-compatible chat-completions surface. All listed providers expose one
    # (native or compatibility endpoint); the adapter is still per-provider so a
    # divergence is fixed in one place.
    chat_path: str = "/chat/completions"
    models_path: str = "/models"
    requires_account_id: bool = False   # Cloudflare interpolates {account_id}
    extra_headers: tuple[tuple[str, str], ...] = ()
    default_models: tuple[ModelInfo, ...] = ()
    free: bool = True
    free_tier: str = ""                 # honest, dated description of free access
    models_discoverable: bool = False   # provider exposes GET /models
    notes: str = ""

    def configured_env(self, environ) -> bool:
        return self.env_key is None or bool(environ.get(self.env_key, "").strip())


def _m(provider: str, model_id: str, **kw) -> ModelInfo:
    return ModelInfo(provider=provider, model_id=model_id, **kw)


# --------------------------------------------------------------------------- #
# The catalogue
# --------------------------------------------------------------------------- #
#
# ``free_tier`` strings are quoted/paraphrased from the provider's own docs and
# are the evidence for the "free-first" claim. Where a provider's free access is
# limited or unclear it is marked so rather than assumed free.

PROVIDERS: tuple[ProviderSpec, ...] = (
    ProviderSpec(
        name="openrouter",
        base_url="https://openrouter.ai/api/v1",
        env_key="OPENROUTER_API_KEY",
        docs_url="https://openrouter.ai/docs/api-reference/limits",
        free_tier=(
            "Free ':free' models exist. Free-model requests per UTC day are tiered "
            "by lifetime credits purchased (<10 -> 50/day, >=10 -> 1000/day) and "
            "default to ~20 requests/minute. Not unlimited; the daily counter and "
            "ceiling are returned by GET /api/v1/key (free_model_daily_requests)."
        ),
        models_discoverable=True,
        extra_headers=(("HTTP-Referer", "https://github.com/itzebe/blackheart"),
                       ("X-Title", "BLACKHEART")),
        default_models=(
            _m("openrouter", "meta-llama/llama-3.3-70b-instruct:free",
               context_window=131072, supports_tools=True, roles=("hypothesis-generator",),
               cost_note="free model; ~20 RPM, daily cap tiered by credits"),
            _m("openrouter", "deepseek/deepseek-chat-v3-0324:free",
               context_window=163840, supports_tools=True, roles=("source-code-investigator",),
               cost_note="free model; ~20 RPM, daily cap tiered by credits"),
        ),
        notes="Aggregator; the ':free' suffix selects the free variant. Model ids move.",
    ),
    ProviderSpec(
        name="groq",
        base_url="https://api.groq.com/openai/v1",
        env_key="GROQ_API_KEY",
        docs_url="https://console.groq.com/docs/rate-limits",
        free_tier=(
            "Free plan, per-model limits (RPM/RPD/TPM/TPD). e.g. openai/gpt-oss-120b: "
            "30 RPM, 1,000 RPD, 8K TPM, 200K TPD; llama-3.1-8b-instant: 30 RPM, "
            "14.4K RPD. Not unlimited; limits are per model."
        ),
        models_discoverable=True,
        default_models=(
            _m("groq", "openai/gpt-oss-120b", context_window=131072, supports_tools=True,
               roles=("hypothesis-generator",), cost_note="30 RPM / 1,000 RPD free"),
            _m("groq", "llama-3.1-8b-instant", context_window=131072, supports_tools=True,
               roles=("false-positive-challenger",), prior_quality=0.45,
               cost_note="30 RPM / 14.4K RPD free (small, fast)"),
        ),
        notes="Very fast inference; good for independent second opinions.",
    ),
    ProviderSpec(
        name="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        env_key="GEMINI_API_KEY",
        docs_url="https://ai.google.dev/gemini-api/docs/rate-limits",
        free_tier=(
            "Free tier exists with per-model RPM/RPD limits; usage is used to "
            "improve Google products unless on a paid tier. Not unlimited."
        ),
        default_models=(
            _m("gemini", "gemini-2.0-flash", context_window=1048576, supports_tools=True,
               roles=("architecture-analyst",), cost_note="free tier; per-model RPM/RPD"),
            _m("gemini", "gemini-2.5-flash", context_window=1048576, supports_tools=True,
               roles=("protocol-security-analyst",), cost_note="free tier; per-model RPM/RPD"),
        ),
        notes="Uses the OpenAI-compatible endpoint; very large context window.",
    ),
    ProviderSpec(
        name="nvidia",
        base_url="https://integrate.api.nvidia.com/v1",
        env_key="NVIDIA_NIM_API_KEY",
        docs_url="https://build.nvidia.com",
        free_tier=(
            "Personal accounts receive a limited pool of inference credits via "
            "build.nvidia.com (documented as 1,000 credits for personal use). Not "
            "unlimited; enterprise accounts differ."
        ),
        models_discoverable=True,
        default_models=(
            _m("nvidia", "meta/llama-3.3-70b-instruct", context_window=131072,
               supports_tools=True, roles=("smart-contract-auditor",),
               cost_note="free credit pool (personal accounts)"),
        ),
        notes="NVIDIA NIM; credit pool rather than a per-day quota.",
    ),
    ProviderSpec(
        name="sambanova",
        base_url="https://api.sambanova.ai/v1",
        env_key="SAMBANOVA_API_KEY",
        docs_url="https://docs.sambanova.ai",
        free_tier=(
            "Developer free tier with rate limits; the exact numbers change and "
            "should be re-checked on the provider's rate-limit page. Not unlimited."
        ),
        default_models=(
            _m("sambanova", "Meta-Llama-3.3-70B-Instruct", context_window=131072,
               supports_tools=True, roles=("protocol-security-analyst",),
               cost_note="developer free tier (rate-limited)"),
        ),
        notes="Free tier availability verified from the docs index; limits change.",
    ),
    ProviderSpec(
        name="zai",
        base_url="https://api.z.ai/api/paas/v4",
        env_key="ZAI_API_KEY",
        docs_url="https://docs.z.ai",
        free_tier=(
            "Some GLM models are marked 'Limited-time Free' on the pricing page; "
            "availability and limits change. Not unlimited."
        ),
        default_models=(
            _m("zai", "glm-4.5-flash", context_window=131072, supports_tools=True,
               roles=("hypothesis-generator",), cost_note="limited-time free model"),
        ),
        notes="Z.ai GLM models; free tier is promotional and may end.",
    ),
    ProviderSpec(
        name="cloudflare",
        base_url="https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1",
        env_key="CLOUDFLARE_API_TOKEN",
        requires_account_id=True,
        docs_url="https://developers.cloudflare.com/workers-ai/platform/pricing/",
        free_tier=(
            "Workers AI free allocation: 10,000 Neurons per day at no charge; more "
            "requires the Workers Paid plan. Not unlimited."
        ),
        default_models=(
            _m("cloudflare", "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
               context_window=131072, roles=("source-code-investigator",),
               cost_note="counts against 10,000 Neurons/day free allocation"),
        ),
        notes="Requires CLOUDFLARE_ACCOUNT_ID in addition to the token.",
    ),
    ProviderSpec(
        name="mistral",
        base_url="https://api.mistral.ai/v1",
        env_key="MISTRAL_API_KEY",
        docs_url="https://docs.mistral.ai",
        free_tier=(
            "Free 'Experiment' tier with rate limits; production keys are paid. "
            "Not unlimited."
        ),
        default_models=(
            _m("mistral", "mistral-small-latest", context_window=131072,
               supports_tools=True, roles=("threat-model-analyst",),
               cost_note="free experiment tier (rate-limited)"),
        ),
        notes="Mistral La Plateforme; free tier limits change.",
    ),
    ProviderSpec(
        name="cohere",
        base_url="https://api.cohere.ai/compatibility/v1",
        env_key="COHERE_API_KEY",
        docs_url="https://docs.cohere.com/docs/rate-limits",
        free_tier=(
            "Trial keys are free but limited in usage; production keys are paid. "
            "Not unlimited."
        ),
        default_models=(
            _m("cohere", "command-r-plus-08-2024", context_window=131072,
               roles=("evidence-and-report-reviewer",),
               cost_note="trial key: free but limited"),
        ),
        notes="Uses Cohere's OpenAI-compatibility endpoint.",
    ),
    ProviderSpec(
        name="llm7",
        base_url="https://api.llm7.io/v1",
        env_key="LLM7_API_KEY",
        docs_url="https://llm7.io",
        free_tier=(
            "Aggregator advertising free/cheap access; an API key may be optional "
            "for some endpoints. Free limits are not clearly published - treat as "
            "unverified until checked."
        ),
        default_models=(
            _m("llm7", "gpt-4o-mini", context_window=131072, supports_tools=True,
               roles=("false-positive-challenger",), cost_note="free tier unclear - verify"),
        ),
        notes="Free-tier terms unverified; adapter is OpenAI-compatible.",
    ),
    ProviderSpec(
        name="cerebras",
        base_url="https://api.cerebras.ai/v1",
        env_key="CEREBRAS_API_KEY",
        docs_url="https://inference-docs.cerebras.ai/support/rate-limits",
        free_tier=(
            "Free Trial tier, per-model limits, e.g. gpt-oss-120b: 5 RPM, 30K "
            "uncached TPM, 1M TPH/TPD. Not unlimited."
        ),
        default_models=(
            _m("cerebras", "gpt-oss-120b", context_window=131072, supports_tools=True,
               roles=("hypothesis-generator",), cost_note="free trial: 5 RPM / 1M TPD"),
        ),
        notes="Very high throughput; free trial limits are per model.",
    ),
    ProviderSpec(
        name="kilo",
        base_url="https://api.kilo.ai/api/openrouter",
        env_key="KILO_API_KEY",
        docs_url="https://kilo.ai/docs",
        free_tier=(
            "Kilo is primarily an IDE/gateway; a public OpenAI-compatible endpoint "
            "and its free limits are NOT documented clearly. Base URL is "
            "configurable (KILO_BASE_URL). Treat free access as unverified."
        ),
        free=False,
        default_models=(
            _m("kilo", "openrouter/auto", context_window=131072, free=False,
               cost_note="unverified - do not assume free"),
        ),
        notes="Included for completeness; disabled unless explicitly configured.",
    ),
    ProviderSpec(
        name="together",
        base_url="https://api.together.xyz/v1",
        env_key="TOGETHER_API_KEY",
        docs_url="https://docs.together.ai/docs/rate-limits",
        free_tier=(
            "Together historically offers a small free credit for new accounts and "
            "some free models; most usage is paid. Not unlimited. Treat as "
            "credit-limited, not free-tier."
        ),
        free=False,
        default_models=(
            _m("together", "meta-llama/Llama-3.3-70B-Instruct-Turbo",
               context_window=131072, supports_tools=True, free=False,
               cost_note="credit-limited, generally paid"),
        ),
        notes="Free access unverified; disabled unless explicitly configured.",
    ),
    # ------------------------------------------------------------------- #
    # Zero-provider backbone (mission Part 8: useful with no external keys).
    # ------------------------------------------------------------------- #
    ProviderSpec(
        name="local",
        base_url="http://127.0.0.1:11434/v1",
        env_key=None,
        docs_url="https://github.com/ollama/ollama",
        free_tier="Runs locally (Ollama/llama.cpp/vLLM); no quota, no network egress.",
        default_models=(
            _m("local", "llama3.1", context_window=131072, supports_tools=True,
               roles=("source-code-investigator",), cost_note="local, no quota"),
        ),
        notes="Set BLACKHEART_LOCAL_BASE_URL for a non-default local server.",
    ),
)

PROVIDERS_BY_NAME: dict[str, ProviderSpec] = {p.name: p for p in PROVIDERS}


def get_provider(name: str) -> ProviderSpec:
    try:
        return PROVIDERS_BY_NAME[name]
    except KeyError:
        raise KeyError(
            f"unknown provider {name!r}; known: {', '.join(sorted(PROVIDERS_BY_NAME))}"
        ) from None


def all_model_infos() -> list[ModelInfo]:
    out: list[ModelInfo] = []
    for spec in PROVIDERS:
        out.extend(spec.default_models)
    return out
