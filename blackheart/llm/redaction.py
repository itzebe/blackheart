"""Redaction and secret-leak prevention (mission Part 9).

Two jobs:

  * :func:`redact` scrubs a payload of credentials and private-key material before
    it can leave the machine or be written to a log. It is intentionally
    conservative: when in doubt it redacts.
  * :func:`assert_no_secrets` is the last line of defence before an external
    request or a log write -- it raises if anything still looks like a secret.

The patterns cover the credential shapes this toolkit actually handles (bearer
tokens, common API-key prefixes, PEM private keys, AWS keys, JWTs) plus any value
of a configured provider environment variable. Redaction never touches the real
environment; it only rewrites the string being transmitted.
"""

from __future__ import annotations

import re
from typing import Iterable, Optional

# Ordered most-specific first so a JWT is not half-eaten by a generic rule.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", re.S)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("openrouter-key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}\b")),
    ("groq-key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("huggingface", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("bearer", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}")),
    ("auth-header", re.compile(
        r"(?i)\b(?:authorization|x-api-key|api[_-]?key|access[_-]?token|secret)\b"
        r"\s*[:=]\s*[\"']?[A-Za-z0-9._\-]{8,}[\"']?")),
    ("long-hex", re.compile(r"\b[0-9a-fA-F]{64,}\b")),
)

_REDACTED = "[REDACTED:{kind}]"

# Names of environment variables whose *values* must always be scrubbed, so even
# an unknown-shaped credential is caught once it is registered.
DEFAULT_SECRET_ENV = (
    "OPENROUTER_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY", "NVIDIA_NIM_API_KEY",
    "SAMBANOVA_API_KEY", "ZAI_API_KEY", "CLOUDFLARE_API_TOKEN", "MISTRAL_API_KEY",
    "COHERE_API_KEY", "LLM7_API_KEY", "CEREBRAS_API_KEY", "KILO_API_KEY",
    "TOGETHER_API_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN",
)


def redact(text: str, extra_secrets: Iterable[str] = (), environ=None) -> str:
    """Return ``text`` with credentials replaced by ``[REDACTED:...]`` markers.

    ``extra_secrets`` are literal values (e.g. from the caller's own config) that
    must be removed verbatim. ``environ`` (defaults to ``os.environ``) supplies the
    values of known provider variables so an unusual credential shape is still
    caught.
    """
    if not text:
        return text
    import os

    env = environ if environ is not None else os.environ
    out = text
    # Explicit secret values first (longest first, to avoid partial overlaps).
    literals = [s for s in extra_secrets if s and len(s) >= 6]
    for name in DEFAULT_SECRET_ENV:
        val = env.get(name) if hasattr(env, "get") else None
        if val and len(val) >= 6:
            literals.append(val)
    for secret in sorted(set(literals), key=len, reverse=True):
        out = out.replace(secret, _REDACTED.format(kind="value"))
    for kind, pat in _PATTERNS:
        out = pat.sub(_REDACTED.format(kind=kind), out)
    return out


class SecretLeakError(RuntimeError):
    """Raised when a payload still looks like it contains a credential."""


def looks_like_secret(text: str, environ=None) -> Optional[str]:
    """Return the name of the first pattern that matches, else None."""
    if not text:
        return None
    import os

    env = environ if environ is not None else os.environ
    for name in DEFAULT_SECRET_ENV:
        val = env.get(name) if hasattr(env, "get") else None
        if val and len(val) >= 6 and val in text:
            return f"env:{name}"
    for kind, pat in _PATTERNS:
        if pat.search(text):
            return kind
    return None


def assert_no_secrets(text: str, *, context: str = "payload", environ=None) -> None:
    """Raise :class:`SecretLeakError` if ``text`` still looks like it has a secret.

    Call this immediately before an external request and before writing a log
    line, so a leak is a hard failure rather than a silent one.
    """
    hit = looks_like_secret(text, environ=environ)
    if hit:
        raise SecretLeakError(
            f"{context} still matches secret pattern '{hit}'; refusing to transmit. "
            "Redact it before sending."
        )
