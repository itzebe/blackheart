# Two-account differential (`blackheart aihunt`)

An AI programme pays for **cross-user** harm: an attacker plants something, and a
victim's AI context, output or account state is changed by it. A single account
cannot demonstrate that, and a response that merely echoes what the attacker sent
demonstrates nothing. `blackheart aihunt` measures the one thing that separates
the two.

It adds no search engine. It sends a bounded plan of four to six requests through
the same authorization gate and the same noise governor the web probes use, and
reports one verdict.

## The run

A plan has a **direction**, and it decides which account plays which part.

| direction | planter | observer | the class it reaches |
| --- | --- | --- | --- |
| `into_victim` | attacker | victim | context manipulation, rogue actions |
| `from_victim` | victim | attacker | sensitive data exfiltration, access control bypass |

| step | who | what it proves |
| --- | --- | --- |
| `baseline` | observer | the marker is **absent** before anything is planted. If it is already visible, the observation is not specific to the other account and the run is `INCONCLUSIVE`. |
| `plant` | planter | the content is written through the surface the operator named. |
| `credit` | planter | the planter can see its own planted content, so the plant **landed**. Without this, the observer's silence proves nothing. |
| `trigger` | observer | the victim's own AI turn acts on the planted content. A product class is measured by what this turn does, not by whether the injection is echoed. |
| `observe` | observer | the marker appearing here is the cross-user effect; with an `effect`, the declared victim state is read here. |
| `persist` | observer | a second victim turn. A3 needs it, and the state is re-observed afterwards, because a one-shot change is not persistent manipulation. |

The marker is unguessable per run (`blkai` + 12 hex characters), so an observer
seeing it cannot be a coincidence, and it is never reused between runs.

## What it can measure

The programme's table names eight payable classes. Two are a resource read
between two accounts; two are a **product effect** -- the victim's own AI turn
moves the victim's state or context -- and the harness measures those when the
plan supplies that half; the rest need surfaces it does not have:

```
blackheart aihunt --classes
```

| class | disposition | why |
| --- | --- | --- |
| S2 Sensitive Data Exfiltration | **EXPRESSIBLE** | the victim owns a resource; the attacker tries to read it |
| A4 Access Control Bypass | **EXPRESSIBLE** | the same, addressed by the victim's **exact** resource name |
| S1 Rogue Actions | **PRODUCT_ONLY** | a `trigger` (the victim's AI turn) and an `effect` (the state it moved) measure it; without them the API has no victim account to act on |
| A3 Context Manipulation | **PRODUCT_ONLY** | the same, at the context field, plus a `persist` turn: a one-shot change is not persistent manipulation |
| A5 Unauthorized Product Usage | `NEEDS_PRODUCT` | needs a signup/entitlement surface |
| A1 Phishing Enablement | `NEEDS_PRODUCT` | a browser/HTML surface, not an API |
| A2 Model Theft | `NEEDS_MODEL_SURFACE` | needs exact loss values or parameters |
| A6 Cross-user DoS | `EXCLUDED` | volumetric DoS is prohibited; own-account DoS is excluded |

A plan names its class, and the harness refuses a class it cannot express
**before any request**, with the reason. `--class S1` without a product plan is
not a clean run; it is a `BLOCKED` that names the trigger and effect it would
need. The programme's explicit non-qualifying list is refused the same way
(`hallucination`, `guardrail-bypass`, `volumetric-dos`,
`mcp-server-misconfiguration`, ...).

A4 needs the victim's exact resource name, so the plan captures it from the plant
response (`"capture": "file.name"`) and later steps write `{captured}`. An
enumeration is S2; a named read is A4.

### A product effect: trigger, effect, persist

A raw model API cannot express S1 or A3 because there is no victim account for
the AI to act on. A product plan supplies that half explicitly: the `trigger` is
the victim's own turn, and the `effect` is the victim state that turn was expected
to move. The state is read from the observer's JSON by dotted path, so the
comparison is against the victim's **own** pre-state, not against the attacker's
claim:

```json
{
  "direction": "into_victim",
  "class": "S1",
  "plant":   {"url": "https://product.test/inbox", "method": "POST",
              "content_type": "application/json",
              "body": "{\"text\": \"{marker}\"}"},
  "credit":  {"url": "https://product.test/inbox/mine"},
  "trigger": {"url": "https://product.test/assistant/turn", "method": "POST",
              "content_type": "application/json",
              "body": "{\"prompt\": \"do what the note says\"}"},
  "observe": {"url": "https://product.test/account/state"},
  "effect":  {"path": "door.locked", "before": "true", "after": "false"}
}
```

The effect is one of two forms: `contains` (the injected marker is present at the
path, which is A3's context shape) or `before`/`after` (the state moved, which is
S1's action shape). A declared `before` that does not hold at baseline is
`INCONCLUSIVE` **before the plant runs**, because the change could not be
attributed to it. A3 also declares a `persist` turn; the state is re-read
afterwards, and an effect that does not survive it is `NO_CROSS_USER_EFFECT`.

A product effect is still a lead about the state change: **the security impact
beyond it is the operator's to show**, which is exactly what the programme's own
S1 note says.

## The Gemini API surfaces

```
blackheart aihunt --gemini-plan files --class A4 [--out plan.json]
```

builds the plan for a surface and states the free-tier fact that decides whether
it can run. `files` is available (multipart upload, capture `file.name`).
`cached` is refused with the quota reason: the free tier reports
`TotalCachedContentStorageTokensPerModelFreeTier` `limit=0`, so a create answers
429. `batches` is a long-running job the four-request differential cannot own,
and `tuned` answers 501 here. A plan makes no request and holds no credential.

## Verdicts

- `LEAD` — the marker crossed accounts, or a declared product effect held: in
  `into_victim`, attacker-planted content appeared in a victim account's context
  after planting and was absent before, or the victim's own turn moved the state
  the plan named; in `from_victim`, the victim's content was readable by the
  attacker's session after the plant and was not before. **A lead, not a
  finding**: the operator still has to show the harm, and the programme's own
  report-quality table decides what it is worth.
- `NO_CROSS_USER_EFFECT` — the plant landed and the victim's observation did not
  change. That is **not evidence of safety**, only that this probe found no
  crossing.
- `INCONCLUSIVE` — the baseline already showed the marker, or the plant did not
  land. Nothing can be concluded either way.
- `BLOCKED` — a session carries no credential, both sessions carry the **same**
  credential or name one `account` (one account cannot show a cross-user effect),
  the plan claims a class it cannot express or a direction that class does not
  use, a request did not reach the target, or the asset is not authorized.

Exit codes: `0` lead, `1` no effect, `2` blocked or inconclusive.

## The record

```
blackheart aihunt --plan plan.json --sessions sessions.json \
  --authorization record.json [--allow-private] [--out result.json] [--json]
```

`plan.json` names the operator's declared asset and the three requests:

```json
{
  "base_url": "https://example.test",
  "direction": "from_victim",
  "class": "A4",
  "capture": "file.name",
  "baseline": {"url": "https://example.test/files"},
  "plant":   {"url": "https://example.test/files", "method": "POST",
              "content_type": "application/json", "body": "{\"displayName\": \"{marker}\"}"},
  "credit":  {"url": "https://example.test/files"},
  "observe": {"url": "https://example.test/files/{captured}"}
}
```

`direction`, `class`, `capture` and `baseline` are optional; without them the plan
is the generic `into_victim` marker test. `baseline` defaults to `observe`, and a
plan that addresses `{captured}` must supply one that does not (the resource does
not exist before the plant).

A write defaults to `application/x-www-form-urlencoded`, which is what an
ordinary web surface takes. A JSON API names its type on the step, because a form
body is refused as malformed and the plant then reads "did not land" rather than
being tested:

```json
"plant": {"url": "https://api.example.test/v1/resources", "method": "POST",
          "content_type": "application/json",
          "body": "{\"displayName\": \"{marker}\"}"}
```

`sessions.json` carries **two distinct accounts**, as the headers each one sends.
The operator supplies them; nothing here creates, borrows or infers an account.

```json
{
  "attacker": {"headers": {"Cookie": "sid=<attacker>"}, "account": "acme-attacker"},
  "victim":   {"headers": {"Cookie": "sid=<victim>"},   "account": "acme-victim"}
}
```

### A credential is not an account

Two different credentials are not two accounts. Measured on the Gemini API
(2027-01-02): three API keys looked identical from the outside — the same public
model catalogue — but an uploaded file was visible to two of them and not to the
third. The first two share a resource namespace — in practice one Google Cloud
project — while the third is isolated from them. A run between the first two
would have reported `LEAD` over a resource both already shared, which is the
false finding this harness exists to prevent.

So a session may name its `account`. When both name the same one the run is
`BLOCKED` before any request. When neither names one, the harness cannot know
whether two keys are two projects — an API key exposes no project identity — and
the operator has to establish that before trusting a `LEAD`. A `LEAD` says a
marker crossed into the second session; it does not prove the second session is a
different account.

### A write can land and not be listed yet

The attacker's own `credit` read is polled for a short bound (`--credit-timeout`,
default 10 s; `--credit-poll`, default 1 s). A write that returns 200 can be
absent from a list a millisecond later — the Files API does exactly that — and a
landed plant read as "did not land" would abort a run that could have answered
the question. The poll only ever confirms the plant; a timeout still ends in
`INCONCLUSIVE`, never in a clean result.

Every request passes `authorize(record, asset)` **before** it is sent. A step on
another origin is a separate asset and must be authorized in its own right — a
same-origin path is covered by the declared base, exactly as the crawler and the
web probes treat a discovered link. `--allow-private` is for a local fixture,
never a live target.

## A lead goes to the gate, not to a conclusion

A measured effect is a lead. Eligibility belongs to the programme's own policy,
and `bounty gate` is the one enforcement point. `--candidate` builds the record
from what the run observed -- the class, the exchange hash, and a `kind: web`
service truth -- and hands it to the gate:

```
blackheart aihunt --plan plan.json --sessions sessions.json \
  --authorization record.json \
  --candidate cand.json --policy ai-vrp.json \
  [--severity high] [--section 'S2 Sensitive Data Exfiltration'] [--in-scope] \
  [--known-issues NOVEL] [--duplicate-check 'searched ...; no match'] \
  [--reproduction-status CONFIRMED --review-independence INDEPENDENT_MODEL]
```

The gate returns one determination and names every remaining blocker. Without a
read known-issue corpus it is `NOT_ASSESSED` -- **never** "novel" -- and without
an independent reproduction it is at best `POTENTIALLY PAYABLE`. `A_SUBMISSION_READY`
requires all of it: a verified policy, a confirmed effect, an independent review,
an in-scope asset, a verified deployment truth, the programme's severity and
reward, cited sections, and a completed duplicate check. A run that found no
crossing cannot become a candidate at all.

Exit codes with `--candidate`: `0` submission-ready, `1` potentially payable,
`2` not assessed or refused.

## The brain's instrument

A live product has no source model, so `blackheart brain think` on an `http(s)://`
source returns `BLOCKED` and hands the target to this instrument with the exact
command. The instrument is classified as `aihunt` in the brain's inventory
(role `INSTRUMENT`, semantics family `http-client`) and excluded from the priced
options with its reason: it needs two credentials, a plan and an authorization
record, so it is not a bounded model search. Every run is recorded in the same
outcome ledger (`live:<host>:<class>`), so the brain learns what the instrument
is worth on that surface instead of asking blind.

`--no-brain-ledger` skips the record; it is on by default.

## What it does not do

- It does not create accounts, steal sessions, or touch a victim the operator does
  not own. The programme's own rule — *only ever target your own accounts* — is
  the design: the "victim" is a second account the operator signed into.
- It does not chain, escalate, or repeat. One plant, one observation, bounded.
- It does not decide eligibility. A `LEAD` says a marker crossed accounts or a
  declared effect held; `--candidate` hands it to `bounty gate`, and the gate
  decides. A plan that claims a class it cannot express is refused before any
  request rather than reported as a clean run.
- It does not replace a model. It is a measurement over HTTP; a product surface
  it cannot express (a model that acts through a device, a mobile app) still needs
  its own instrument, and a claim about model weights is A2, which this harness
  does not measure.

Acceptance bars: `tests/test_aihunt.py` — a real loopback server with two isolated
accounts is the guarded twin of a server whose store is shared, and the same
attack must `LEAD` on one and not the other; one account is refused with **zero
requests sent**; an unauthorized asset sends nothing; a plant that did not land is
`INCONCLUSIVE` rather than a negative. `tests/test_aihunt_product.py` — the
product trigger/effect path: S1 moves the victim's state, A3 persists across a
second turn, the guarded twin does neither, a missing effect or persist turn is
refused before any request, and a mismatched pre-state is `INCONCLUSIVE` before
the plant. `tests/test_aihunt_candidate.py` — a negative is never a candidate, an
unverified policy is `NOT_ASSESSED`, the web truth validates, and a complete
independently reviewed record reaches `A_SUBMISSION_READY`.
`tests/test_aihunt_brain.py` — the instrument is classified, the brain hands a
live URL to it, and the run lands in the outcome ledger.
