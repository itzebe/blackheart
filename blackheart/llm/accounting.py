"""Token/request accounting, budgets, and the external-request audit log.

Three responsibilities (mission Parts 2, 6, 8, 9):

  * :class:`UsageLedger` -- an append-only JSONL record of every request: which
    provider/model/role, tokens, latency, whether it succeeded, whether it was
    simulated. It is the evidence behind "measured" routing and the source of the
    usage report. It never stores a prompt, a response, or a credential.
  * :class:`Budget` -- per-provider request/token ceilings with a conservative
    default, so the layer cannot silently exhaust a free tier. A budget is a
    guard, not a promise about the provider's own quota.
  * :class:`AuditLog` -- a scrubbed record of every *external* request decision
    (sent, blocked by privacy, blocked by budget) for the privacy audit trail.

All three are append-only and replayable, consistent with the rest of BLACKHEART.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..models import utcnow
from .redaction import redact


@dataclass
class UsageEvent:
    provider: str
    model: str
    role: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_s: float = 0.0
    ok: bool = True
    simulated: bool = False
    error_category: str = ""
    attempts: int = 1
    classification: str = ""
    at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        return {
            "at": self.at, "provider": self.provider, "model": self.model,
            "role": self.role, "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens, "total_tokens": self.total_tokens,
            "latency_s": round(self.latency_s, 4), "ok": self.ok,
            "simulated": self.simulated, "error_category": self.error_category,
            "attempts": self.attempts, "classification": self.classification,
        }


class UsageLedger:
    """Append-only usage log with derived per-provider/model aggregates."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: UsageEvent) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event.to_dict(), default=str) + "\n")

    def events(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out

    def reset(self) -> None:
        if self.path.exists():
            self.path.unlink()

    def summary(self) -> dict:
        events = self.events()
        by_provider: dict[str, dict] = {}
        for e in events:
            p = by_provider.setdefault(e["provider"], {
                "requests": 0, "ok": 0, "failed": 0, "simulated": 0,
                "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
                "latency_s": 0.0, "errors": {},
            })
            p["requests"] += 1
            p["ok" if e.get("ok") else "failed"] += 1
            p["simulated"] += int(bool(e.get("simulated")))
            for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
                p[k] += int(e.get(k, 0) or 0)
            p["latency_s"] += float(e.get("latency_s", 0.0) or 0.0)
            if e.get("error_category"):
                p["errors"][e["error_category"]] = p["errors"].get(e["error_category"], 0) + 1
        for p in by_provider.values():
            p["latency_s"] = round(p["latency_s"], 4)
        return {
            "total_requests": len(events),
            "real_requests": sum(1 for e in events if not e.get("simulated")),
            "simulated_requests": sum(1 for e in events if e.get("simulated")),
            "providers": by_provider,
        }


class BudgetExceeded(RuntimeError):
    """Raised when a provider's configured request/token budget is exhausted."""


@dataclass
class Budget:
    """Per-provider request/token ceilings.

    Defaults are conservative and *below* the typical free tier, because a
    provider's documented quota is an upper bound we should not approach by
    accident. ``None`` disables a ceiling (use only for a local provider).
    """

    max_requests: Optional[int] = 100
    max_tokens: Optional[int] = 500_000

    def to_dict(self) -> dict:
        return {"max_requests": self.max_requests, "max_tokens": self.max_tokens}


class BudgetTracker:
    """Tracks spend against budgets, reading the usage ledger for the current run."""

    def __init__(self, budgets: Optional[dict[str, Budget]] = None,
                 default: Optional[Budget] = None) -> None:
        self.budgets = budgets or {}
        self.default = default if default is not None else Budget()
        self.requests: dict[str, int] = {}
        self.tokens: dict[str, int] = {}

    def budget_for(self, provider: str) -> Budget:
        return self.budgets.get(provider, self.default)

    def check(self, provider: str) -> None:
        b = self.budget_for(provider)
        if b.max_requests is not None and self.requests.get(provider, 0) >= b.max_requests:
            raise BudgetExceeded(
                f"request budget for {provider} exhausted "
                f"({self.requests.get(provider, 0)}/{b.max_requests})"
            )
        if b.max_tokens is not None and self.tokens.get(provider, 0) >= b.max_tokens:
            raise BudgetExceeded(
                f"token budget for {provider} exhausted "
                f"({self.tokens.get(provider, 0)}/{b.max_tokens})"
            )

    def charge(self, provider: str, total_tokens: int = 0) -> None:
        self.requests[provider] = self.requests.get(provider, 0) + 1
        self.tokens[provider] = self.tokens.get(provider, 0) + int(total_tokens or 0)

    def usage(self) -> dict:
        return {
            p: {"requests": self.requests.get(p, 0), "tokens": self.tokens.get(p, 0),
                "budget": self.budget_for(p).to_dict()}
            for p in sorted(set(self.budgets) | set(self.requests))
        }


class AuditLog:
    """Scrubbed record of every external-request decision (mission Part 9).

    One line per decision, containing the provider, the classification of the
    payload, whether it was sent, and (for a refusal) the reason. It stores a
    short scrubbed preview of the prompt, never the full text and never a secret.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        provider: str,
        model: str,
        role: str,
        classification: str,
        sent: bool,
        reason: str = "",
        preview: str = "",
    ) -> None:
        entry = {
            "at": utcnow(),
            "provider": provider,
            "model": model,
            "role": role,
            "classification": classification,
            "sent": sent,
            "reason": reason,
            "preview": redact((preview or "")[:200]),
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")

    def events(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]
