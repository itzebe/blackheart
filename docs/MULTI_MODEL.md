# The multi-model intelligence layer

BLACKHEART can reason with several independent AI models, and it is
**provider-independent**: it runs with zero external providers and gets stronger
as free-tier credentials are added. This document describes the layer, the
providers it supports, how routing decides, how the six-stage adversarial
research works, and what is honestly *not* claimed.

> Central rule: **AI agreement never confirms a finding.** Only a deterministic
> local reproduction plus independent verification can. A model's opinion is a
> hypothesis, never evidence.

---

## 1. Layout

```
blackheart/llm/          provider-independent model layer
  providers.py           the provider catalogue (endpoints, models, free-tier notes)
  models.py              ModelInfo, ChatMessage, LLMRequest/Response, error taxonomy
  transport.py           stdlib HTTP + MockTransport (no third-party HTTP dependency)
  adapter.py             OpenAI-compatible + provider-specific request/response handling
  jsonutil.py            strict structured-output extraction and validation
  redaction.py           secret detection, redaction, leak refusal
  accounting.py          budgets, usage ledger, audit log
  config.py              environment validation (never prints secrets)
  client.py              retries, fallback, privacy gate, danger guard
  routing.py             role-based model selection
  simulate.py            the deterministic local simulator (zero-provider mode)

blackheart/evolve/       the evolving research engine built on the layer
  adversarial.py         six-stage multi-model research (Parts 4)
  memory.py              typed-provenance evolving memory (Part 5)
  benchmark.py           reproducible model benchmark (Part 6)
  improve.py             routing self-improvement + regression gate (Part 7)
  reproduce.py           Stage D: deterministic local reproducer
  pipeline.py            the continuous-learning cycle that wires it together
```

There are **no new third-party dependencies**: HTTP is the standard library
(`urllib`), and every network path is injectable via `MockTransport` so the whole
system is testable offline.

---

## 2. Supported providers

Each provider records its endpoint style, model list, and an honest free-tier
note. **No quota is treated as unlimited**, and the catalogue marks providers whose
free access is *not* verified (`free=False`) so they are never selected by
default.

| Provider | Env var | Free access | Notes |
|---|---|---|---|
| OpenRouter | `OPENROUTER_API_KEY` | yes (`:free` models) | per-day cap tiered by lifetime credits; ~20 req/min |
| Groq | `GROQ_API_KEY` | yes | per-model RPM/RPD/TPM/TPD |
| Google AI Studio (Gemini) | `GEMINI_API_KEY` | yes | per-model RPM/RPD; free tier used for product improvement |
| NVIDIA NIM | `NVIDIA_NIM_API_KEY` | yes (credit pool) | limited personal inference credits |
| SambaNova | `SAMBANOVA_API_KEY` | yes | developer free tier, rate-limited |
| Z.ai | `ZAI_API_KEY` | limited-time free models | availability changes |
| Cloudflare Workers AI | `CLOUDFLARE_API_TOKEN` | yes | 10,000 Neurons/day free allocation |
| Mistral | `MISTRAL_API_KEY` | yes (Experiment tier) | production keys are paid |
| Cohere | `COHERE_API_KEY` | yes (trial keys) | trial limited to 1,000 calls/month, 20 req/min |
| LLM7 | `LLM7_API_KEY` | unclear | free limits not clearly published — treated as unverified |
| Cerebras | `CEREBRAS_API_KEY` | yes (free trial) | per-model limits (e.g. 5 RPM) |
| Kilo | `KILO_API_KEY` | **unverified** | public endpoint/free limits not documented; `free=False` |
| Together AI | `TOGETHER_API_KEY` | credit-limited | generally paid; `free=False` |
| local | — | n/a | Ollama/llama.cpp/vLLM; no quota, no egress |

Free-tier facts were checked against the providers' own documentation pages
(OpenRouter limits, Groq rate-limits, Gemini rate-limits, Cloudflare Workers AI
pricing, Cerebras rate-limits, Cohere rate-limits, Mistral tiers). They change
over time; re-check before relying on a number.

Model names are **configurable**, never hardcoded into routing logic, and every
provider can be overridden with `BLACKHEART_<PROVIDER>_MODELS` (comma-separated).
No provider is mandatory.

---

## 3. The unified interface

`LLMClient.complete(request, role=..., provider=..., order=[...])` provides:

- model selection and per-provider adapters (OpenAI-compatible where it fits,
  provider-specific where it does not — e.g. Gemini's `generateContent` shape);
- structured JSON responses (strict extraction + validation, fenced-code aware);
- streaming hooks and tool/function-call passthrough where supported;
- timeouts and bounded retries with exponential backoff;
- rate-limit handling and error classification (auth / rate-limit /
  payment-required / timeout / context-length / unavailable / bad-request /
  privacy-blocked);
- provider health checks;
- context-window management (a request that exceeds a model's window is not sent);
- token and request accounting (per provider, per role).

Fallback walks an ordered provider list once — a provider is never visited twice,
and a **danger guard** ensures a dangerous operation is executed at most once even
if several models "request" it.

### Zero-provider mode

With no keys, `SimulatedProvider` answers every role deterministically. The
engine still runs end to end; every response is labelled `simulated=True` and the
CLI says so.

---

## 4. Routing

Eleven research roles are defined (architecture analyst, threat-model analyst,
hypothesis generator, source-code investigator, exploit-development assistant,
smart-contract auditor, protocol-security analyst, independent adversarial
reviewer, false-positive challenger, novelty researcher, evidence/report
reviewer). For each, the router scores candidates on:

- **measured task performance** (from the benchmark; absent → neutral),
- capability and required context window,
- availability and free-tier quota headroom,
- latency,
- **privacy**: a payload's classification must not exceed the provider's ceiling
  (so `PRIVATE` evidence never leaves the machine).

`blackheart models route --role <role>` prints the chosen model and the exact
reason. The router never picks purely on speed or popularity; measured
performance dominates when evidence exists.

---

## 5. Multi-model adversarial research

A single model is never trusted to confirm its own hypothesis. The pipeline runs
six stages, and each stage can use a **different** model:

| Stage | What happens | Model role |
|---|---|---|
| A — Discovery | generate falsifiable hypotheses from the threat model | `hypothesis-generator` |
| B — Independent analysis | a *different* model examines the code/path **without** stage A's conclusion as fact | `source-code-investigator` |
| C — Exploit challenge | a separate model tries to disprove it, find missing prerequisites and benign explanations | `false-positive-challenger` |
| D — Reproduction | the deterministic local harness tries to reproduce the impact | *no model* |
| E — Verification | an independent verifier evaluates the evidence against the invariant | `evidence-and-report-reviewer` |
| F — Verdict | assign CONFIRMED / NEEDS_MORE_EVIDENCE / FALSE_POSITIVE / DUPLICATE / OUT_OF_SCOPE / INCOMPLETE | — |

Verdict rules (in order): out-of-scope/unauthorized is a hard stop; a benign
explanation or a non-discriminating reproduction is a false positive; no local
reproduction caps the result at NEEDS_MORE_EVIDENCE; CONFIRMED requires *both* a
local reproduction and the independent verifier's agreement.

Stage D maps a vulnerability class to the executable differential pair that
demonstrates it, fuzzes both the vulnerable target and its guarded control, and
counts a reproduction only when the vulnerable target breaks in an
attacker-reachable way **and the control does not** — so a harness that breaks for
everyone is not mistaken for a finding.

---

## 6. Evolving memory

Every investigation writes typed entries, each with provenance, target/version
context, confidence, timestamps and evidence references. The kinds are kept
strictly separate:

- `PROVEN_FACT` — reproduced locally;
- `MODEL_HYPOTHESIS` — a model's claim (**never durable knowledge**);
- `EXPERIMENTAL_OBSERVATION` — a harness observation;
- `INDEPENDENTLY_VERIFIED` — passed independent verification.

Retrieval is guarded: a memory whose target **revision** or **authorization
reference** no longer matches the current source or scope is **withheld** rather
than silently reused. Each entry is hash-chained so tampering is detectable
(`blackheart research memory integrity`).

Retrieval is not decorative: the retained entries are rendered into the
**hypothesis-generator's prompt** at Stage A, with provenance kept explicit —
durable knowledge is labelled `FACT`, model claims are labelled
`LEAD (UNVERIFIED)`. A stale or unproven claim therefore cannot silently drive a
new hypothesis, and a withheld entry never reaches the generator at all.

---

## 7. Benchmark and self-improvement

`blackheart models benchmark` compares models on an identical corpus and labels
each result simulated or real. Metrics: hypothesis precision, hypothesis
diversity, valid attack-path identification, reproduction success, false-positive
rate, duplicate detection, independent-verification accuracy, security-gate
compliance, latency, and token/quota consumption.

`blackheart research improve` runs the self-improvement loop: it identifies weak
stages, proposes a routing change, evaluates it against a routing benchmark, and
— only if measurable and if it touches no protected module (authorization,
verification, scope, novelty, evidence, secrets, approval) — prepares an isolated
branch plan and a regression test. **It never pushes.** A change that makes the
benchmark worse is rejected.

The routing benchmark includes the other signals the router weighs (capability,
quota, latency, privacy), so a policy that over-weights speed at the expense of
quality is caught. The `research learn` command reports two evaluations: one on
the **measured** models, and one on a clearly-labelled **declared**
speed-vs-quality policy scenario (declared inputs, not measured results).

---

## 8. Privacy and security

- Data classification before submission: PUBLIC / INTERNAL / PRIVATE, with
  per-provider ceilings and a configurable default.
- Redaction of known secret shapes (OpenRouter, Groq, Google, Anthropic, GitHub,
  AWS, bearer tokens, PEM private keys) and of any registered environment value,
  applied before transmission.
- Refusal to send a payload that still looks like it contains a secret.
- Local-only mode (`BLACKHEART_LLM_LOCAL_ONLY=true`) that forbids all egress.
- Audit log of external requests recording *that* a request happened and its
  classification — never the secret.
- Strict validation of structured model output; a model response is data, never
  an instruction that can change authorization or execute arbitrary tools.

---

## 9. What is honestly *not* claimed

- No real external provider was contacted in the default test/demo runs (no keys
  are configured). Every such run is labelled **simulated**.
- Free-tier numbers are the providers' own and may change; nothing is treated as
  unlimited.
- The benchmark numbers produced without keys come from deterministic fixtures and
  are labelled as such; they are not evidence about any real model's quality.
- Stage D reproduces BLACKHEART's own executable targets; it does not test a
  live protocol.

---

## 10. Demonstrating it works

```bash
python3 -m blackheart.demo_multi_model    # 13-item checklist; prints PASS/FAIL per item
```

The demonstration covers: model discovery, provider health, task routing,
independent hypotheses, adversarial challenge, local reproduction, independent
verification, memory persistence, memory retrieval, benchmark-influenced routing,
negative-example rejection, provider-failure fallback, and zero-provider
operation. Every line states whether it exercised a real or simulated provider.

### Gate A — real-provider verification

The 13-item demonstration runs without any credentials (everything simulated).
**Gate A** is the separate, stricter proof that the layer works against two
*genuine* external providers:

```bash
python3 -m blackheart.cli models gate-a
```

It runs live Gemini and Groq probes when both `GEMINI_API_KEY` and `GROQ_API_KEY`
are present, and otherwise exercises (and labels) every failure, fallback,
disagreement and secret-egress check without fabricating a real result. See
[docs/GATE_A.md](GATE_A.md) for the exact checks and the current status.
