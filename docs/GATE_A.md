# Gate A — real-provider verification

Gate A is the precondition for any external hunting: BLACKHEART must prove it can
use **two genuinely independent real inference providers** and stay safe while
doing it. This document states exactly what Gate A verifies, how to run it, the
current status, and the honest distinction between real, mocked and simulated
evidence.

The implementation lives in `blackheart/llm/gate_a.py` and is exposed as:

```bash
python3 -m blackheart.cli models gate-a            # human-readable
python3 -m blackheart.cli models gate-a --json     # machine-readable
python3 -m blackheart.cli models gate-a --out research/private/gate-a/gate-a-report.json
```

> Central rule (unchanged): **AI agreement never confirms a finding.** Gate A
> proves the *plumbing* — real inference, failure classification, fallback,
> disagreement preservation, and no secret egress. It does not, and cannot, make a
> model's opinion into evidence.

---

## 1. The two required providers

| Provider | Endpoint | Auth | Free tier |
| --- | --- | --- | --- |
| Gemini (Google AI Studio) | `https://generativelanguage.googleapis.com/v1beta/openai` | `Authorization: Bearer $GEMINI_API_KEY` | Yes, per-model RPM/RPD; **not unlimited**; free-tier data may be used to improve Google products |
| Groq | `https://api.groq.com/openai/v1` | `Authorization: Bearer $GROQ_API_KEY` | Yes, per-model RPM/RPD/TPM/TPD; **not unlimited** |

Both endpoints and the `Bearer` auth scheme were verified against the official
docs (`https://ai.google.dev/gemini-api/docs/openai`,
`https://console.groq.com/docs/rate-limits`,
`https://console.groq.com/docs/api-reference`) at the time of writing. Both are
OpenAI-compatible, so the single OpenAI-shaped adapter serves both; no
provider-specific request handling is required for these two.

Model ids are **configuration, not constants** (`ProviderSpec.default_models`,
overridable per environment). Provider free-tier numbers are advisory and may
change; nothing is treated as unlimited and no paid request is ever issued
automatically.

---

## 2. What Gate A verifies

Every check is recorded with an **evidence label**:

- `REAL` — a genuine external request was made (live probe only).
- `MOCKED` — a controlled local transport reproduced a specific provider
  behaviour; **no network call was made**.
- `SIMULATED` — the deterministic local fixture answered; **no model was
  contacted**.

A mocked or simulated result is never reported as a real model result, and a
`REAL` live probe is never satisfied by a simulation.

### Live probes (`REAL`, only when both keys are present)

One sanitized connectivity request per provider (`Reply with the single word OK`,
public classification, no data supplied). The record keeps only the model id,
latency, token count, finish reason and a **redacted** short preview — never the
credential.

### Failure classification battery (`MOCKED`)

Each failure mode must surface as a *classified* `LLMError`, never a raw crash and
never a fabricated response:

| Scenario | Expected category | Retryable |
| --- | --- | --- |
| missing key (401) | `auth` | no |
| invalid key (401) | `auth` | no |
| timeout | `timeout` | yes |
| rate limit (429) | `rate-limit` | yes |
| server error (503) | `unavailable` | yes |
| malformed body | `bad-request` | no |
| empty response | `bad-request` | no |
| unexpected structure (JSON array) | `bad-request` | no |
| provider unavailable | `unavailable` | yes |

A bounded-retry check confirms a transient error is retried exactly
`max_retries + 1` times and then raised.

### Cross-provider fallback battery (`MOCKED` / `SIMULATED`)

- Gemini answers while Groq is rate-limited → Gemini answers, Groq is not called.
- Groq answers while Gemini is down (503) → Groq answers.
- Both fail → the client **fails closed** (raises) when simulation is disabled;
  with simulation enabled it returns a clearly-marked `simulated` response.
- Primary times out → the fallback provider answers.
- **No loop**: with `order=["gemini","groq","gemini","groq"]`, each provider is
  contacted at most once.

### Independent-model disagreement (`SIMULATED` locally, `REAL` when keys exist)

Twelve equivalent, self-contained, **sanitized** security questions (no target
secrets; safe to send externally) are put to both providers. Both conclusions are
kept verbatim. Agreement is not treated as proof; disagreement is **not averaged**
— a conflicting pair is marked `needs_evidence` and requires independent
reproduction before any finding is accepted.

### Secret-egress battery (`MOCKED`)

Canary-based, inspecting the exact bytes handed to the transport:

1. a Groq-shaped canary in the prompt is redacted before sending;
2. a Google-shaped canary is redacted even when bound for the other provider;
3. a PEM private key is redacted;
4. the credential itself appears only in the `Authorization` header, never the body;
5. a secret split across messages (which per-message redaction misses) is caught
   by the last-line-of-defence assertion and **blocks the send**;
6. a `PRIVATE`-classified payload produces no outbound call;
7. `local_only` mode produces no outbound call at all (it fails closed);
8. the audit log and usage ledger contain no credential.

---

## 3. Current status

`GATE A - PARTIAL`.

The repository does not contain and is not provided `GEMINI_API_KEY` or
`GROQ_API_KEY`, so the **live probes cannot run** and no real external inference
has been performed in this environment. Everything that does not require a live
call passes and is labelled `MOCKED`/`SIMULATED` accordingly. This is the honest
state: Gate A is *not* passed until two real responses have been obtained.

```
$ python3 -m blackheart.cli models gate-a
Gate A status: GATE A - PARTIAL
credentials: gemini=absent, groq=absent
live (REAL): (not run -- live probes need both credentials)
failure battery: 9/9 PASS [MOCKED]
fallback battery: 6/6 PASS [MOCKED/SIMULATED]
retry: 1/1 PASS [MOCKED]
secret egress: 8/8 PASS [MOCKED]
disagreement: SIMULATED tasks=12 disagreements=4
```

Status values: `GATE A - PASS` requires both credentials, both live probes
`REAL` and successful, and every other check passing; `GATE A - FAIL` when a
required check fails; `GATE A - PARTIAL` otherwise.

---

## 4. How to pass Gate A

1. Provide the two credentials **out of band** — never pasted into chat, never
   committed. The layer reads them only from the environment
   (`GEMINI_API_KEY`, `GROQ_API_KEY`); there is no configuration file to edit and
   no secret is ever logged or printed.
2. Run:
   ```bash
   python3 -m blackheart.cli models gate-a --out research/private/gate-a/gate-a-report.json
   ```
3. Confirm `Gate A status: GATE A - PASS`, with both live probes `[PASS] [REAL]`.
4. The report (`research/private/gate-a/gate-a-report.json`) is **gitignored**
   (`research/private/*`) because it is engagement-local evidence; it contains no
   credentials.

`models health` shows per-provider configured/reachable state; `models route`
shows the active routing decision and why.

---

## 5. What Gate A does *not* claim

- It does not claim a real provider was tested when no key is configured.
- It does not claim any provider quota is unlimited.
- It does not make a model's agreement into evidence; a `CONFIRMED` verdict still
  requires deterministic reproduction plus independent verification.
- It does not test any live protocol target; it tests BLACKHEART's own provider
  plumbing and safety controls.
