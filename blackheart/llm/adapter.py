"""Provider adapters (mission Part 2).

One adapter class turns a provider-neutral :class:`~blackheart.llm.models.LLMRequest`
into a vendor call and the vendor's reply back into an
:class:`~blackheart.llm.models.LLMResponse`. Every candidate provider in
:mod:`blackheart.llm.providers` exposes an OpenAI-compatible chat-completions
surface (native or compatibility), so one adapter covers them; the few genuine
divergences (a required account id in the URL, a provider-specific header) are
handled by overridable hooks rather than by forking the class.

The adapter never retries and never logs a credential. Retry/backoff is the
client's job; the adapter's job is to make exactly one call and classify exactly
one outcome.
"""

from __future__ import annotations

import time
from typing import Optional

from .models import (
    ChatMessage,
    HealthStatus,
    LLMError,
    LLMRequest,
    LLMResponse,
    Usage,
    classify_http_status,
)
from .providers import ProviderSpec
from .transport import HttpResponse, Transport, TransportError, UrllibTransport


class ProviderAdapter:
    """Base adapter implementing the OpenAI-compatible chat-completions flow."""

    def __init__(
        self,
        spec: ProviderSpec,
        *,
        api_key: str = "",
        transport: Optional[Transport] = None,
        base_url: str = "",
        account_id: str = "",
        timeout: float = 60.0,
    ) -> None:
        self.spec = spec
        self.api_key = api_key
        self.transport = transport or UrllibTransport()
        self.base_url = (base_url or spec.base_url).rstrip("/")
        self.account_id = account_id
        self.default_timeout = timeout

    # ------------------------------------------------------------------ #
    # URL / headers
    # ------------------------------------------------------------------ #
    def _url(self, path: str) -> str:
        base = self.base_url
        if "{account_id}" in base:
            base = base.replace("{account_id}", self.account_id)
        return base + path

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        for k, v in self.spec.extra_headers:
            headers[k] = v
        return headers

    def _body(self, request: LLMRequest) -> dict:
        body: dict = {
            "model": request.model,
            "messages": [m.to_dict() for m in request.messages],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "stream": False,
        }
        if request.json_mode:
            body["response_format"] = {"type": "json_object"}
        if request.tools:
            body["tools"] = request.tools
            body["tool_choice"] = request.tool_choice
        return body

    # ------------------------------------------------------------------ #
    # Completion
    # ------------------------------------------------------------------ #
    def complete(self, request: LLMRequest) -> LLMResponse:
        url = self._url(self.spec.chat_path)
        started = time.perf_counter()
        try:
            resp = self.transport.request(
                "POST", url, headers=self._headers(), body=self._body(request),
                timeout=request.timeout or self.default_timeout,
            )
        except TransportError as exc:
            raise LLMError(
                exc.kind if exc.kind in ("timeout", "unavailable") else "unavailable",
                str(exc), provider=self.spec.name, model=request.model,
            ) from exc
        latency = time.perf_counter() - started

        if resp.status >= 400:
            raise LLMError(
                classify_http_status(resp.status, resp.body),
                _short(resp.body), provider=self.spec.name, model=request.model,
                status=resp.status,
            )
        return self._parse(resp, request, latency)

    def _parse(self, resp: HttpResponse, request: LLMRequest, latency: float) -> LLMResponse:
        data = resp.json()
        # A 2xx body that is not a JSON object cannot be an OpenAI-shaped reply.
        # ``resp.json()`` yields a list/int/str for such bodies and ``{}`` for a
        # malformed one; both are provider anomalies, not a usable completion, so
        # classify them rather than letting an AttributeError escape.
        if not isinstance(data, dict):
            raise LLMError("bad-request",
                           "provider returned a non-object JSON body "
                           f"({type(data).__name__})",
                           provider=self.spec.name, model=request.model, status=resp.status)
        if not data:
            raise LLMError("bad-request", "provider returned an empty/non-JSON body",
                           provider=self.spec.name, model=request.model, status=resp.status)
        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise LLMError("bad-request", "provider returned no usable choices",
                           provider=self.spec.name, model=request.model, status=resp.status)
        message = choices[0].get("message", {}) or {}
        content = message.get("content") or ""
        tool_calls = message.get("tool_calls") or []
        # An empty completion with no tool call is not a usable answer: surface it
        # as a classified error so the caller can fall back or retry rather than
        # treating an empty string as a model conclusion.
        if not content and not tool_calls:
            raise LLMError("bad-request", "provider returned an empty completion",
                           provider=self.spec.name, model=request.model, status=resp.status)
        usage_raw = data.get("usage", {}) or {}
        usage = Usage(
            prompt_tokens=int(usage_raw.get("prompt_tokens", 0) or 0),
            completion_tokens=int(usage_raw.get("completion_tokens", 0) or 0),
            total_tokens=int(usage_raw.get("total_tokens", 0) or 0),
        )
        parsed = None
        if request.json_mode and content:
            from .jsonutil import try_parse_json
            parsed = try_parse_json(content)
        return LLMResponse(
            content=content,
            provider=self.spec.name,
            model=data.get("model") or request.model,
            usage=usage,
            latency_s=latency,
            parsed=parsed,
            tool_calls=tool_calls,
            finish_reason=choices[0].get("finish_reason", ""),
            raw={k: data.get(k) for k in ("id", "object", "created") if k in data},
        )

    # ------------------------------------------------------------------ #
    # Model discovery / health
    # ------------------------------------------------------------------ #
    def list_models(self) -> list[str]:
        """Return model ids from the provider's own ``/models`` endpoint.

        Raises :class:`LLMError` on failure; providers that do not expose the
        endpoint are marked ``models_discoverable=False`` and callers should use
        the configured catalogue instead.
        """
        if not self.spec.models_discoverable:
            raise LLMError("bad-request", "provider does not expose a /models endpoint",
                           provider=self.spec.name)
        url = self._url(self.spec.models_path)
        try:
            resp = self.transport.request("GET", url, headers=self._headers(),
                                          timeout=self.default_timeout)
        except TransportError as exc:
            raise LLMError(exc.kind, str(exc), provider=self.spec.name) from exc
        if resp.status >= 400:
            raise LLMError(classify_http_status(resp.status, resp.body),
                           _short(resp.body), provider=self.spec.name, status=resp.status)
        data = resp.json()
        entries = data.get("data", data if isinstance(data, list) else [])
        return [e.get("id", "") for e in entries if isinstance(e, dict) and e.get("id")]

    def health(self, *, model: str = "") -> HealthStatus:
        """Cheap liveness probe. Never raises; reports configured/available."""
        if not self.api_key and self.spec.env_key is not None:
            return HealthStatus(self.spec.name, available=False, configured=False,
                                detail=f"no credential ({self.spec.env_key} unset)")
        if self.spec.requires_account_id and not self.account_id:
            return HealthStatus(self.spec.name, available=False, configured=True,
                                detail="CLOUDFLARE_ACCOUNT_ID unset")
        started = time.perf_counter()
        try:
            if self.spec.models_discoverable:
                self.list_models()
            else:
                self.complete(LLMRequest(
                    messages=[ChatMessage.user("ping")], model=model or self._default_model(),
                    max_tokens=1, timeout=min(self.default_timeout, 15.0),
                ))
            return HealthStatus(self.spec.name, available=True, configured=True,
                                detail="reachable", latency_s=time.perf_counter() - started)
        except LLMError as exc:
            return HealthStatus(self.spec.name, available=False, configured=True,
                                detail=str(exc), error_category=exc.category.value,
                                latency_s=time.perf_counter() - started)
        except Exception as exc:  # pragma: no cover - defensive
            return HealthStatus(self.spec.name, available=False, configured=True,
                                detail=f"{type(exc).__name__}: {exc}")

    def _default_model(self) -> str:
        return self.spec.default_models[0].model_id if self.spec.default_models else ""


def _short(body: str, limit: int = 300) -> str:
    """A short, non-leaking excerpt of an error body.

    Provider error bodies can echo the request; the excerpt is truncated and
    scrubbed of anything that looks like a credential before it is stored.
    """
    from .redaction import redact

    text = (body or "").strip().replace("\n", " ")
    return redact(text[:limit])


def build_adapter(
    spec: ProviderSpec,
    *,
    api_key: str = "",
    transport: Optional[Transport] = None,
    base_url: str = "",
    account_id: str = "",
    timeout: float = 60.0,
) -> ProviderAdapter:
    """Factory. All catalogue providers use the OpenAI-compatible adapter."""
    return ProviderAdapter(
        spec, api_key=api_key, transport=transport, base_url=base_url,
        account_id=account_id, timeout=timeout,
    )
