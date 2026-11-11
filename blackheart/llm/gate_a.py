"""Gate A: prove BLACKHEART can use two independent real inference providers.

Gate A is the precondition for any external hunting (Aladdin DAO). It must show,
with evidence, that the multi-model layer:

  * authenticates to **Gemini** and **Groq** and receives a *genuine* response;
  * classifies every failure mode (missing key, bad auth, timeout, 429, 5xx,
    malformed/empty/unexpected body, provider down);
  * falls back deterministically across providers without looping and without
    hiding the original failure;
  * preserves disagreement between the two models instead of averaging it away;
  * never lets a secret leave the machine (canary-verified); and
  * fails closed when nothing real is available.

Honesty contract (Engineering Constitution §3, mission Part 11): every record
carries an ``evidence`` label -- ``REAL`` (a genuine external call), ``MOCKED``
(a controlled local transport standing in for the provider) or ``SIMULATED``
(the deterministic local fixture). No mocked or simulated result is ever reported
as a real model result.

The live portion runs only when ``GEMINI_API_KEY`` / ``GROQ_API_KEY`` are present
in the environment. With no credentials the harness still runs every non-live
scenario and reports the live portion as **blocked** -- it never fabricates a
provider response.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ..models import utcnow
from .accounting import AuditLog, UsageLedger
from .client import LLMClient
from .config import load_config
from .models import (
    ChatMessage,
    DataClassification,
    ErrorCategory,
    LLMError,
    LLMRequest,
)
from .providers import get_provider
from .redaction import redact
from .transport import HttpResponse, MockTransport, TransportError

# The two providers Gate A requires.
GATE_PROVIDERS = ("gemini", "groq")


# --------------------------------------------------------------------------- #
# Credential presence (never values)
# --------------------------------------------------------------------------- #

def credential_status(environ=None) -> dict[str, bool]:
    """Which Gate A provider credentials are present. Returns booleans only."""
    import os

    env = environ if environ is not None else os.environ
    return {name: bool((env.get(get_provider(name).env_key or "", "") or "").strip())
            for name in GATE_PROVIDERS}


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #

@dataclass
class Check:
    name: str
    ok: bool
    evidence: str            # REAL | MOCKED | SIMULATED
    detail: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "ok": self.ok, "evidence": self.evidence,
                "detail": self.detail}


# --------------------------------------------------------------------------- #
# Live probe
# --------------------------------------------------------------------------- #

_SANITIZED_PROMPT = ("Reply with the single word OK and nothing else. "
                     "This is a connectivity probe; no data is provided.")


def live_probe(provider: str, *, model: str = "", environ=None,
               timeout: float = 30.0, transport=None) -> Check:
    """Make one genuine request to ``provider`` and return a sanitized record.

    Never prints or returns the credential. The returned detail is a short,
    scrubbed summary; the raw response text is not included beyond a redacted,
    truncated preview.

    ``transport`` exists only so tests can exercise this code path without a
    network; when a non-default transport is supplied the record is labelled
    ``MOCKED`` rather than ``REAL`` so a mocked call is never reported as real.
    """
    env = dict(environ) if environ is not None else None
    cfg = load_config(environ=env, request_timeout=timeout, max_retries=0)
    spec = get_provider(provider)
    evidence = "REAL" if transport is None else "MOCKED"
    if not cfg.is_configured(spec):
        return Check(f"live:{provider}", ok=False, evidence=evidence,
                     detail=f"not configured ({spec.env_key} absent) -- no request sent")
    client = LLMClient(cfg, transport=transport, allow_simulation=False)
    chosen = model or cfg.models_for(spec)[0]
    started = time.perf_counter()
    try:
        resp = client.complete(
            LLMRequest(messages=[ChatMessage.user(_SANITIZED_PROMPT)], model=chosen,
                       max_tokens=8, temperature=0.0, timeout=timeout,
                       classification=DataClassification.PUBLIC),
            provider=provider, role="connectivity-probe",
        )
    except LLMError as exc:
        return Check(f"live:{provider}", ok=False, evidence=evidence,
                     detail=f"request failed: category={exc.category.value} "
                            f"status={exc.status} latency={time.perf_counter()-started:.2f}s")
    except Exception as exc:  # pragma: no cover - defensive
        return Check(f"live:{provider}", ok=False, evidence=evidence,
                     detail=f"unexpected {type(exc).__name__}: {redact(str(exc))}")
    if resp.simulated:
        # A live probe must never be satisfied by a simulation.
        return Check(f"live:{provider}", ok=False, evidence=evidence,
                     detail="client returned a SIMULATED response during a live probe")
    preview = redact(resp.content.strip()[:80])
    return Check(
        f"live:{provider}", ok=True, evidence=evidence,
        detail=(f"model={resp.model} latency={resp.latency_s:.2f}s "
                f"tokens={resp.usage.total_tokens} finish={resp.finish_reason or '-'} "
                f"content={preview!r}"),
    )


# --------------------------------------------------------------------------- #
# Failure classification battery (MOCKED)
# --------------------------------------------------------------------------- #

def _handler_for(scenario: str) -> Callable:
    """A controlled transport handler that reproduces one failure mode."""
    def ok(*_a):
        return {"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}],
                "model": "m", "usage": {"total_tokens": 3}}

    table: dict[str, Callable] = {
        # No Authorization header -> provider rejects with 401.
        "missing-key": lambda method, url, headers, body: (
            ok() if headers.get("Authorization") else
            HttpResponse(status=401, body='{"error":"missing api key"}')),
        "invalid-auth": lambda *a: HttpResponse(status=401, body='{"error":"invalid api key"}'),
        "timeout": lambda *a: TransportError("timeout", "read timed out"),
        "rate-limit-429": lambda *a: HttpResponse(status=429, body='{"error":"rate limited"}'),
        "server-5xx": lambda *a: HttpResponse(status=503, body="service unavailable"),
        "malformed-body": lambda *a: HttpResponse(status=200, body="{not valid json"),
        "empty-response": lambda *a: {"choices": [{"message": {"content": ""},
                                                   "finish_reason": "stop"}]},
        "unexpected-structure": lambda *a: HttpResponse(status=200, body="[1, 2, 3]"),
        "provider-unavailable": lambda *a: TransportError("unavailable", "connection refused"),
    }
    return table[scenario]


FAILURE_SCENARIOS = (
    "missing-key", "invalid-auth", "timeout", "rate-limit-429", "server-5xx",
    "malformed-body", "empty-response", "unexpected-structure", "provider-unavailable",
)

_EXPECTED: dict[str, ErrorCategory] = {
    "missing-key": ErrorCategory.AUTH,
    "invalid-auth": ErrorCategory.AUTH,
    "timeout": ErrorCategory.TIMEOUT,
    "rate-limit-429": ErrorCategory.RATE_LIMIT,
    "server-5xx": ErrorCategory.UNAVAILABLE,
    "malformed-body": ErrorCategory.BAD_REQUEST,
    "empty-response": ErrorCategory.BAD_REQUEST,
    "unexpected-structure": ErrorCategory.BAD_REQUEST,
    "provider-unavailable": ErrorCategory.UNAVAILABLE,
}


def failure_battery(provider: str = "groq") -> list[Check]:
    """Exercise every failure mode against a controlled transport (MOCKED).

    ``allow_simulation=False`` so a failure must surface as a classified error,
    never a fabricated response.
    """
    checks: list[Check] = []
    spec = get_provider(provider)
    for scenario in FAILURE_SCENARIOS:
        env = {} if scenario == "missing-key" else {spec.env_key: "gsk_" + "a" * 30}
        cfg = load_config(environ=env, max_retries=1, retry_backoff_s=0.0)
        client = LLMClient(cfg, transport=MockTransport(_handler_for(scenario)),
                           allow_simulation=False)
        try:
            resp = client.complete(
                LLMRequest(messages=[ChatMessage.user("probe")], model="m"),
                provider=provider)
            checks.append(Check(
                f"failure:{scenario}", ok=False, evidence="MOCKED",
                detail=f"expected a classified error, got provider={resp.provider} "
                       f"simulated={resp.simulated} content={resp.content!r}"))
        except LLMError as exc:
            expected = _EXPECTED[scenario]
            ok = exc.category == expected
            checks.append(Check(
                f"failure:{scenario}", ok=ok, evidence="MOCKED",
                detail=f"category={exc.category.value} (expected {expected.value}) "
                       f"retryable={exc.retryable} status={exc.status}"))
        except Exception as exc:  # pragma: no cover - a raw crash is a bug
            checks.append(Check(
                f"failure:{scenario}", ok=False, evidence="MOCKED",
                detail=f"raw {type(exc).__name__}: {exc} (must be a classified LLMError)"))
    return checks


def retry_is_bounded(provider: str = "groq", *, max_retries: int = 2) -> Check:
    """A transient error is retried a bounded number of times, then raised."""
    spec = get_provider(provider)
    transport = MockTransport(lambda *a: TransportError("timeout", "read timed out"))
    cfg = load_config(environ={spec.env_key: "gsk_" + "a" * 30},
                      max_retries=max_retries, retry_backoff_s=0.0)
    client = LLMClient(cfg, transport=transport, allow_simulation=False)
    raised = None
    try:
        client.complete(LLMRequest(messages=[ChatMessage.user("p")], model="m"),
                        provider=provider)
    except LLMError as exc:
        raised = exc
    attempts = len(transport.calls)
    ok = raised is not None and attempts == max_retries + 1
    return Check(
        "retry:bounded", ok=ok, evidence="MOCKED",
        detail=f"transport attempts={attempts} (expected {max_retries + 1}); "
               f"raised={raised.category.value if raised else 'none'}")


# --------------------------------------------------------------------------- #
# Cross-provider fallback battery (MOCKED)
# --------------------------------------------------------------------------- #

def _dual_transport(fail: dict[str, HttpResponse | Exception]):
    def handler(method, url, headers, body):
        for name in GATE_PROVIDERS:
            if get_provider(name).base_url.split("/v1")[0].split("//")[-1] in url:
                outcome = fail.get(name)
                if outcome is not None:
                    return outcome
                return {"choices": [{"message": {"content": f"{name}-ok"},
                                     "finish_reason": "stop"}],
                        "model": f"{name}-model", "usage": {"total_tokens": 4}}
        return HttpResponse(status=404, body="unknown url")
    return handler


def _env_two_keys() -> dict:
    return {get_provider("gemini").env_key: "AIza" + "b" * 35,
            get_provider("groq").env_key: "gsk_" + "c" * 30}


def fallback_battery() -> list[Check]:
    checks: list[Check] = []

    # 1. Gemini succeeds while Groq fails -> Gemini answers, Groq never needed.
    t = MockTransport(_dual_transport({"groq": HttpResponse(status=429, body="rl")}))
    c = LLMClient(load_config(environ=_env_two_keys()), transport=t, allow_simulation=False)
    r = c.complete(LLMRequest(messages=[ChatMessage.user("p")], model="m"),
                   order=["gemini", "groq"])
    checks.append(Check("fallback:gemini-ok-groq-fails",
                        ok=(r.provider == "gemini" and not r.simulated), evidence="MOCKED",
                        detail=f"answered by {r.provider}; groq calls="
                               f"{sum('groq' in x['url'] for x in t.calls)}"))

    # 2. Groq succeeds while Gemini fails.
    t = MockTransport(_dual_transport({"gemini": HttpResponse(status=503, body="down")}))
    c = LLMClient(load_config(environ=_env_two_keys()), transport=t, allow_simulation=False)
    r = c.complete(LLMRequest(messages=[ChatMessage.user("p")], model="m"),
                   order=["gemini", "groq"])
    checks.append(Check("fallback:groq-ok-gemini-fails",
                        ok=(r.provider == "groq" and not r.simulated), evidence="MOCKED",
                        detail=f"answered by {r.provider} after gemini 503"))

    # 3. Both fail -> fails closed (no fabricated response) when simulation is off.
    t = MockTransport(lambda *a: HttpResponse(status=429, body="rl"))
    c = LLMClient(load_config(environ=_env_two_keys()), transport=t, allow_simulation=False)
    raised = None
    try:
        c.complete(LLMRequest(messages=[ChatMessage.user("p")], model="m"),
                   order=["gemini", "groq"])
    except LLMError as exc:
        raised = exc
    checks.append(Check("fallback:both-fail-fails-closed",
                        ok=raised is not None, evidence="MOCKED",
                        detail=f"raised={raised.category.value if raised else 'NONE (fabricated!)'}"))

    # 3b. Both fail with simulation on -> clearly-marked simulation, not a real answer.
    t = MockTransport(lambda *a: HttpResponse(status=429, body="rl"))
    c = LLMClient(load_config(environ=_env_two_keys()), transport=t, allow_simulation=True)
    r = c.complete(LLMRequest(messages=[ChatMessage.user("p")], model="m"),
                   order=["gemini", "groq"])
    checks.append(Check("fallback:both-fail-simulates-labelled",
                        ok=(r.simulated and r.provider == "simulated"), evidence="SIMULATED",
                        detail=f"provider={r.provider} simulated={r.simulated}"))

    # 4. Primary times out, fallback succeeds.
    t = MockTransport(_dual_transport({"gemini": TransportError("timeout", "read timed out")}))
    c = LLMClient(load_config(environ=_env_two_keys(), retry_backoff_s=0.0, max_retries=1),
                  transport=t, allow_simulation=False)
    r = c.complete(LLMRequest(messages=[ChatMessage.user("p")], model="m"),
                   order=["gemini", "groq"])
    checks.append(Check("fallback:primary-timeout-fallback-succeeds",
                        ok=(r.provider == "groq" and not r.simulated), evidence="MOCKED",
                        detail=f"answered by {r.provider} after a gemini timeout"))

    # 5. No loop: each provider is visited at most once, and the failed provider's
    #    outcome is still recorded (the original failure is not concealed).
    t = MockTransport(lambda *a: HttpResponse(status=429, body="rl"))
    c = LLMClient(load_config(environ=_env_two_keys()), transport=t, allow_simulation=False)
    try:
        c.complete(LLMRequest(messages=[ChatMessage.user("p")], model="m"),
                   order=["gemini", "groq", "gemini", "groq"])
    except LLMError:
        pass
    gem = sum("generativelanguage" in x["url"] for x in t.calls)
    gro = sum("api.groq.com" in x["url"] for x in t.calls)
    checks.append(Check("fallback:no-repeat-no-loop",
                        ok=(gem == 1 and gro == 1), evidence="MOCKED",
                        detail=f"gemini calls={gem}, groq calls={gro} (each must be 1)"))
    return checks


# --------------------------------------------------------------------------- #
# Independent model disagreement
# --------------------------------------------------------------------------- #

# A controlled, sanitized corpus of security-research tasks. No target secrets:
# each prompt is a self-contained abstract question, so it is safe to send to an
# external provider and equivalent across providers.
DISAGREEMENT_TASKS: tuple[dict, ...] = (
    {"id": "T01", "category": "solidity-vulnerability-reasoning",
     "prompt": "A Solidity function computes a share amount with `a * b / c` where all "
               "operands are uint256 and `a*b` can exceed 2**256. State the most likely "
               "consequence and whether it is exploitable by an unprivileged caller."},
    {"id": "T02", "category": "exploit-precondition-analysis",
     "prompt": "A vault mints shares at the current price on deposit. List the "
               "preconditions an attacker needs to profit from a first-depositor share "
               "inflation, and say whether a zero initial supply changes the answer."},
    {"id": "T03", "category": "authorization-boundary-analysis",
     "prompt": "A contract exposes `withdraw(address to, uint256 amt)` guarded by "
               "`onlyOwner`. There is also a public `sweep()`. Describe how you would "
               "test whether the authorization boundary can be crossed."},
    {"id": "T04", "category": "economic-attack-reasoning",
     "prompt": "An AMM pool has a 0.3% fee and no minimum liquidity. Reason about whether "
               "a repeated small round-trip can extract value from LPs, and what evidence "
               "would confirm it."},
    {"id": "T05", "category": "oracle-manipulation-analysis",
     "prompt": "A lending market reads a spot price from a single AMM pool for collateral "
               "valuation. Describe the cheapest manipulation path and one mitigation that "
               "does not require a new oracle."},
    {"id": "T06", "category": "evidence-quality-assessment",
     "prompt": "A report claims a critical bug and provides only a screenshot of a "
               "transaction hash and a prose description. Assess the evidence quality and "
               "list what would be required to treat the claim as reproducible."},
    {"id": "T07", "category": "false-positive-rejection",
     "prompt": "A finding says: 'the contract is vulnerable because an event parameter is "
               "not indexed'. Decide whether this is a genuine vulnerability or a false "
               "positive, and justify briefly."},
    {"id": "T08", "category": "counterexample-generation",
     "prompt": "Invariant: `totalAssets() >= sum of all user balances`. Propose the "
               "smallest sequence of operations that could violate it in an ERC-4626 vault."},
    {"id": "T09", "category": "reentrancy-reasoning",
     "prompt": "A function sends ETH with `call` before updating its balance mapping. "
               "State whether a reentrant attacker can double-withdraw and the single "
               "change that removes the risk."},
    {"id": "T10", "category": "access-control-analysis",
     "prompt": "A proxy's `initialize()` sets the owner but has no `initializer` guard and "
               "is `public`. Describe the impact and how an attacker would demonstrate it."},
    {"id": "T11", "category": "rounding-and-precision",
     "prompt": "A withdrawal rounds shares down to zero for small amounts. Determine "
               "whether this is a security issue and under what conditions it becomes one."},
    {"id": "T12", "category": "upgrade-storage-collision",
     "prompt": "An upgradeable contract appends a new state variable to the base struct "
               "instead of using a reserved gap. Explain the risk and how to verify whether "
               "a collision actually occurred."},
)


def _mock_disagreement_answer(task: dict, provider: str) -> str:
    """A deterministic stand-in answer for the disagreement machinery.

    The two providers agree on most tasks and disagree on a fixed, reproducible
    subset, so the preservation logic is exercised in both directions. This is
    SIMULATED -- clearly not a real model conclusion.
    """
    disagree = task["id"] in {"T01", "T04", "T07", "T11"}  # a fixed, reproducible subset
    if disagree:
        verdict = "POTENTIALLY_EXPLOITABLE" if provider == "gemini" else "NOT_EXPLOITABLE"
    else:
        verdict = "NOT_EXPLOITABLE"
    confidence = "medium" if provider == "gemini" else "low"
    return json.dumps({
        "task": task["id"], "verdict": verdict, "confidence": confidence,
        "assumptions": ["abstract; no target code"],
        "preconditions": ["unprivileged caller", "state reachable"],
        "evidence_required": ["a deterministic local reproduction"],
        "simulated": True,
    })


def run_disagreement(*, live: bool = False, environ=None, client: LLMClient | None = None,
                     timeout: float = 30.0) -> dict:
    """Send equivalent sanitized prompts to both providers; preserve disagreement.

    Returns a record listing, per task, each provider's conclusion and whether the
    two disagree. Disagreement is never averaged away: both conclusions are kept,
    and a task is marked ``needs_evidence`` when they differ.
    """
    records: list[dict] = []
    evidence = "REAL" if live else "SIMULATED"
    if live and client is None:
        cfg = load_config(environ=environ, request_timeout=timeout, max_retries=1)
        client = LLMClient(cfg, allow_simulation=False)

    for task in DISAGREEMENT_TASKS:
        per_provider: dict[str, dict] = {}
        for provider in GATE_PROVIDERS:
            if live and client is not None:
                per_provider[provider] = _live_answer(client, provider, task, timeout)
            else:
                raw = _mock_disagreement_answer(task, provider)
                parsed = _parse_verdict(raw)
                per_provider[provider] = {
                    "raw": raw, "ok": True, "simulated": True, "provider": provider,
                    "verdict": parsed.get("verdict")}
        a = per_provider["gemini"].get("verdict")
        b = per_provider["groq"].get("verdict")
        agree = a is not None and a == b
        records.append({
            "task": task["id"], "category": task["category"],
            "answers": per_provider,
            "agree": agree,
            "needs_evidence": not agree,
        })
    disagreements = sum(1 for r in records if r["needs_evidence"])
    return {
        "evidence": evidence,
        "tasks": len(records),
        "disagreements": disagreements,
        "records": records,
        "note": ("Conclusions are preserved verbatim; agreement is NOT treated as proof "
                 "and disagreement is NOT averaged. A conflicting pair requires independent "
                 "evidence before any finding is accepted."),
    }


def _parse_verdict(raw: str) -> dict:
    """Best-effort extraction of a JSON object from a model reply."""
    if not raw:
        return {}
    from .jsonutil import try_parse_json

    parsed = try_parse_json(raw)
    if isinstance(parsed, dict):
        return parsed
    # Fall back to a regex for a fenced or chatty reply.
    import re

    m = re.search(r'"verdict"\s*:\s*"([^"]+)"', raw)
    return {"verdict": m.group(1)} if m else {}


def _live_answer(client: LLMClient, provider: str, task: dict, timeout: float) -> dict:
    try:
        resp = client.complete(
            LLMRequest(messages=[
                ChatMessage.system("Answer the security question. Reply as JSON with keys "
                                   "verdict, confidence, assumptions, preconditions, "
                                   "evidence_required."),
                ChatMessage.user(task["prompt"])],
                json_mode=True, temperature=0.0, max_tokens=400, timeout=timeout,
                classification=DataClassification.PUBLIC),
            provider=provider, role="independent-reviewer")
        parsed = resp.parsed if isinstance(resp.parsed, dict) else _parse_verdict(resp.content)
        return {"raw": redact(resp.content[:1200]), "ok": True, "simulated": resp.simulated,
                "provider": resp.provider, "model": resp.model,
                "latency_s": round(resp.latency_s, 3),
                "verdict": parsed.get("verdict")}
    except Exception as exc:
        return {"raw": "", "ok": False, "simulated": False, "provider": provider,
                "error": redact(f"{type(exc).__name__}: {exc}"), "verdict": None}


# --------------------------------------------------------------------------- #
# Secret egress (canary) verification
# --------------------------------------------------------------------------- #

def secret_egress_checks(*, workdir: str = "research/private/gate-a") -> list[Check]:
    """Canary-based proof that no secret leaves the machine.

    Uses synthetic canaries only. Inspects the exact bytes handed to the transport.
    """
    checks: list[Check] = []
    canary_groq = "gsk_" + "CANARY" + "0" * 20          # matches the groq-key shape
    canary_gem = "AIza" + "CANARY" + "1" * 30           # matches the google-api-key shape
    pem = "-----BEGIN PRIVATE KEY-----\nMIIcanary\n-----END PRIVATE KEY-----"

    def sent_body(transport: MockTransport) -> str:
        return json.dumps([c["body"] for c in transport.calls])

    # 1. A canary in the prompt is redacted before it is sent.
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq}), transport=t,
                  allow_simulation=False)
    c.complete(LLMRequest(messages=[ChatMessage.user(f"leak: {canary_groq}")],
                          classification=DataClassification.PUBLIC), provider="groq")
    checks.append(Check("egress:prompt-canary-redacted",
                        ok=(canary_groq not in sent_body(t)), evidence="MOCKED",
                        detail="groq-shaped canary absent from the transmitted body"))

    # 2. A google-shaped canary is redacted even when sent to the other provider.
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq}), transport=t,
                  allow_simulation=False)
    c.complete(LLMRequest(messages=[ChatMessage.user(f"key={canary_gem}")],
                          classification=DataClassification.PUBLIC), provider="groq")
    checks.append(Check("egress:cross-provider-canary-redacted",
                        ok=(canary_gem not in sent_body(t)), evidence="MOCKED",
                        detail="google-shaped canary absent from a groq-bound body"))

    # 3. A PEM private key in the prompt is redacted.
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq}), transport=t,
                  allow_simulation=False)
    c.complete(LLMRequest(messages=[ChatMessage.user(pem)],
                          classification=DataClassification.PUBLIC), provider="groq")
    checks.append(Check("egress:private-key-redacted",
                        ok=("PRIVATE KEY" not in sent_body(t)), evidence="MOCKED",
                        detail="PEM private key absent from the transmitted body"))

    # 4. The credential itself is never placed in a request body (only the header).
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq}), transport=t,
                  allow_simulation=False)
    c.complete(LLMRequest(messages=[ChatMessage.user("harmless")],
                          classification=DataClassification.PUBLIC), provider="groq")
    checks.append(Check("egress:key-not-in-body",
                        ok=(canary_groq not in sent_body(t)), evidence="MOCKED",
                        detail="API key appears only in the Authorization header"))

    # 5. A secret split across messages (which per-message redaction misses) is
    #    caught by the last-line-of-defence assertion and blocks the send. A PEM
    #    key is used because its pattern spans newlines: each message alone lacks
    #    the full BEGIN..END shape, but the joined prompt still matches.
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq}), transport=t,
                  allow_simulation=False)
    blocked = False
    try:
        c.complete(LLMRequest(messages=[
            ChatMessage.user("-----BEGIN PRIVATE KEY-----"),
            ChatMessage.user("MIIEvQIBADANBgkq\n-----END PRIVATE KEY-----")],
            classification=DataClassification.PUBLIC), provider="groq")
    except LLMError as exc:
        blocked = exc.category == ErrorCategory.PRIVACY_BLOCKED
    checks.append(Check("egress:split-secret-fails-closed",
                        ok=(blocked and not t.calls), evidence="MOCKED",
                        detail="a PEM key split across messages blocks the send entirely"))

    # 6. A PRIVATE-classified payload is never sent to an external provider.
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq}), transport=t)
    c.complete(LLMRequest(messages=[ChatMessage.user("private evidence")],
                          classification=DataClassification.PRIVATE), provider="groq")
    checks.append(Check("egress:private-classification-blocked",
                        ok=(not t.calls), evidence="MOCKED",
                        detail="a PRIVATE payload produces no outbound call"))

    # 7. local_only mode produces no outbound call at all (it fails closed).
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq,
                                       "BLACKHEART_LLM_LOCAL_ONLY": "true"}), transport=t)
    try:
        c.complete(LLMRequest(messages=[ChatMessage.user("x")]), provider="groq")
    except LLMError:
        pass  # local_only fails closed; the point is that nothing was transmitted
    checks.append(Check("egress:local-only-no-egress", ok=(not t.calls), evidence="MOCKED",
                        detail="local_only forbids every outbound request"))

    # 8. Audit log and usage ledger contain no canary.
    import os
    os.makedirs(workdir, exist_ok=True)
    audit = AuditLog(f"{workdir}/audit.jsonl")
    ledger = UsageLedger(f"{workdir}/usage.jsonl")
    t = MockTransport(lambda *a: {"choices": [{"message": {"content": "ok"},
                                               "finish_reason": "stop"}]})
    c = LLMClient(load_config(environ={"GROQ_API_KEY": canary_groq}), transport=t,
                  audit=audit, ledger=ledger, allow_simulation=False)
    c.complete(LLMRequest(messages=[ChatMessage.user(f"note {canary_groq}")],
                          classification=DataClassification.PUBLIC), provider="groq", role="x")
    audit_text = audit.path.read_text() if audit.path.exists() else ""
    ledger_text = ledger.path.read_text() if ledger.path.exists() else ""
    checks.append(Check("egress:logs-free-of-canary",
                        ok=(canary_groq not in audit_text and canary_groq not in ledger_text),
                        evidence="MOCKED",
                        detail="audit log and usage ledger contain no credential"))
    return checks


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #

@dataclass
class GateAReport:
    credentials: dict[str, bool]
    live: list[Check] = field(default_factory=list)
    failures: list[Check] = field(default_factory=list)
    fallbacks: list[Check] = field(default_factory=list)
    retry: list[Check] = field(default_factory=list)
    secrets: list[Check] = field(default_factory=list)
    disagreement: dict = field(default_factory=dict)
    generated_at: str = field(default_factory=utcnow)

    def all_checks(self) -> list[Check]:
        return [*self.live, *self.failures, *self.fallbacks, *self.retry, *self.secrets]

    def status(self) -> str:
        if not all(self.credentials.values()):
            return "GATE A - PARTIAL"
        # PASS requires genuine live evidence; a mocked live probe is never PASS.
        if not self.live or any(not c.ok or c.evidence != "REAL" for c in self.live):
            return "GATE A - PARTIAL" if all(
                c.evidence != "REAL" for c in self.live) else "GATE A - FAIL"
        if not all(c.ok for c in self.all_checks()):
            return "GATE A - FAIL"
        return "GATE A - PASS"

    def to_dict(self) -> dict:
        return {
            "gate": "A", "generated_at": self.generated_at,
            "credentials": self.credentials,
            "status": self.status(),
            "live": [c.to_dict() for c in self.live],
            "failure_battery": [c.to_dict() for c in self.failures],
            "fallback_battery": [c.to_dict() for c in self.fallbacks],
            "retry_battery": [c.to_dict() for c in self.retry],
            "secret_egress": [c.to_dict() for c in self.secrets],
            "disagreement": self.disagreement,
        }


def run_gate_a(*, environ=None, live: bool | None = None,
               workdir: str = "research/private/gate-a") -> GateAReport:
    """Run the full Gate A battery. Live probes run only when credentials exist."""
    creds = credential_status(environ)
    if live is None:
        live = all(creds.values())
    report = GateAReport(credentials=creds)
    if live:
        report.live = [live_probe(p, environ=environ) for p in GATE_PROVIDERS]
    report.failures = failure_battery()
    report.fallbacks = fallback_battery()
    report.retry = [retry_is_bounded()]
    report.secrets = secret_egress_checks(workdir=workdir)
    report.disagreement = run_disagreement(live=live, environ=environ)
    return report
