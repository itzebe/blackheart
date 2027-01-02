# Two-account differential (`blackheart aihunt`)

An AI programme pays for **cross-user** harm: an attacker plants something, and a
victim's AI context, output or account state is changed by it. A single account
cannot demonstrate that, and a response that merely echoes what the attacker sent
demonstrates nothing. `blackheart aihunt` measures the one thing that separates
the two.

It adds no search engine. It sends four requests through the same authorization
gate and the same noise governor the web probes use, and reports one verdict.

## The run

| step | who | what it proves |
| --- | --- | --- |
| `baseline` | victim | the marker is **absent** before anything is planted. If it is already visible, the observation is not victim-specific and the run is `INCONCLUSIVE`. |
| `plant` | attacker | the content is written through the surface the operator named. |
| `credit` | attacker | the attacker can see its own planted content, so the plant **landed**. Without this, the victim's silence proves nothing. |
| `observe` | victim | the marker appearing here is the cross-user effect. |

The marker is unguessable per run (`blkai` + 12 hex characters), so a victim
seeing it cannot be a coincidence, and it is never reused between runs.

## Verdicts

- `LEAD` — attacker-planted content appeared in a victim account's context after
  planting and was absent before. **A lead, not a finding**: the operator still
  has to show the harm, and the programme's own report-quality table decides what
  it is worth.
- `NO_CROSS_USER_EFFECT` — the plant landed and the victim's observation did not
  change. That is **not evidence of safety**, only that this probe found no
  crossing.
- `INCONCLUSIVE` — the baseline already showed the marker, or the plant did not
  land. Nothing can be concluded either way.
- `BLOCKED` — a session carries no credential, both sessions carry the **same**
  credential (one account cannot show a cross-user effect), a request did not
  reach the target, or the asset is not authorized.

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
  "plant":   {"url": "https://example.test/notes", "method": "POST", "body": "note={marker}"},
  "observe": {"url": "https://example.test/notes"},
  "credit":  {"url": "https://example.test/notes"}
}
```

`sessions.json` carries **two distinct accounts**, as the headers each one sends.
The operator supplies them; nothing here creates, borrows or infers an account.

```json
{
  "attacker": {"headers": {"Cookie": "sid=<attacker>"}},
  "victim":   {"headers": {"Cookie": "sid=<victim>"}}
}
```

Every request passes `authorize(record, asset)` **before** it is sent. A step on
another origin is a separate asset and must be authorized in its own right — a
same-origin path is covered by the declared base, exactly as the crawler and the
web probes treat a discovered link. `--allow-private` is for a local fixture,
never a live target.

## What it does not do

- It does not create accounts, steal sessions, or touch a victim the operator does
  not own. The programme's own rule — *only ever target your own accounts* — is
  the design: the "victim" is a second account the operator signed into.
- It does not chain, escalate, or repeat. One plant, one observation, bounded.
- It does not classify the harm. A `LEAD` says a marker crossed accounts; whether
  that is Rogue Actions, Sensitive Data Exfiltration or Context Manipulation is
  the operator's assessment against the programme's own categories.
- It does not replace a model. It is a measurement over HTTP, and a surface it
  cannot express (a model that acts through a device, a mobile app) is out of its
  reach.

Acceptance bar: `tests/test_aihunt.py` — a real loopback server with two isolated
accounts is the guarded twin of a server whose store is shared, and the same
attack must `LEAD` on one and not the other; one account is refused with **zero
requests sent**; an unauthorized asset sends nothing; a plant that did not land is
`INCONCLUSIVE` rather than a negative.

## Surfaces, and the class each one claims

One plan can measure several *surfaces*: each names the place an attacker could
plant something, and the programme category the measurement would serve.

```json
{
  "base_url": "https://api.example.com",
  "surfaces": [
    {"name": "cached-content", "claim": "S2",
     "plant":  {"url": "https://api.example.com/v1/items", "method": "POST",
                "content_type": "application/json",
                "body": "{\"name\": \"{marker}\"}"},
     "credit": {"url": "https://api.example.com/v1/items"},
     "observe":{"url": "https://api.example.com/v1/items"}},
    {"name": "listing", "claim": "A3", "observe": {"url": "https://api.example.com/v1/items"}}
  ]
}
```

`blackheart aihunt --plan FILE --surfaces --sessions FILE --authorization RECORD
[--surface NAME[,NAME]] [--policy-ref ai-vrp:<sha-prefix>]`

Four rules are load-bearing.

- **The claim is screened before a request is sent.** `blackheart/aihunt/classes.py`
  holds the programme's own categories (`S1`, `S2`, `A1`–`A6`) and its own
  ineligible list, in the page's words: a jailbreak in the attacker's own session,
  an alignment bypass, preamble extraction with no sensitive data, arbitrary code
  in a sandbox, a model output with no path to user harm, an MCP server the victim
  configured, and a volumetric test (the programme's cross-user DoS category
  requires *a limited set of requests*). A surface claiming one of those is
  `BLOCKED` and **no request is made** — measuring an ineligible class cannot
  pay, however clean the measurement is. An unrecognised claim is refused too,
  rather than assumed eligible.
- **A surface with no plant cannot claim a crossing.** It is `OBSERVE_ONLY`:
  nothing attacker-owned was placed, so the observation measures nothing about
  isolation. It never borrows the verdict of a surface that can.
- **The asset is the origin.** A surface's steps are authorised against
  `base_url` (or the observe step's origin), the same rule the web probes apply
  to a discovered link; a step on another host is a separate asset and needs its
  own authorisation.
- **One lead is enough; none is not safety.** A sweep reports `LEAD` if any
  surface crossed, otherwise `INCONCLUSIVE` (something could not be measured) or
  `NO_CROSS_USER_EFFECT` — which means "this probe found no crossing", never
  "isolated".

A live run also needs the *programme* to be readable: a client-rendered rules page
is read through a browser (`blackheart vrp --kind ai --fetch-policy ai-vrp
--render`), and the snapshot reference it prints is what `--policy-ref` records
beside the result, so a claim can be audited against the rules that were read.

## The handle read, and the tenancy trap

A listing can be scoped while the object itself is not, so the shape that asks the
object-level question is a **handle read**: the attacker plants a resource and the
plant's own reply names it (`"capture": "file.name"`); the attacker reads it back
(the control that the handle is real) and the victim reads the *same handle*.

```json
{"name": "files-handle", "claim": "S2", "capture": "file.name",
 "plant":  {"url": "https://api.example.com/upload/files", "method": "POST",
            "content_type": "multipart/related; boundary=b",
            "headers": {"X-Goog-Upload-Protocol": "multipart"},
            "body": "--b\r\n…{\"file\": {\"display_name\": \"{marker}\"}}…{marker}…--b--\r\n"},
 "credit": {"url": "https://api.example.com/v1beta/{resource}"},
 "observe":{"url": "https://api.example.com/v1beta/{resource}"}}
```

There is deliberately **no baseline** here: the resource does not exist before the
plant, so "the victim saw nothing before" is impossible to observe. The controls
are that the handle came from the plant's own reply (never a guess) and that the
attacker's own read of it succeeds.

**The tenancy trap is the one that matters.** Two API keys of **one project** share
that project's resources by design, and from inside the API a shared project and a
broken object-level check look *identical*. So a readable handle is only a `LEAD`
when the operator asserts the credentials are different projects:

```json
{"attacker": {"headers": {"x-goog-api-key": "…"}},
 "victim":   {"headers": {"x-goog-api-key": "…"}},
 "distinct_projects": true}
```

Absent, the verdict is `AMBIGUOUS` — the observation is recorded with its evidence,
the crossing is **not** claimed, and the remedy is named. Declared `false`, the
verdict is also `AMBIGUOUS`, because a share inside one project is expected. This
guard exists because a live run produced exactly that ambiguity and a harness that
had called it a `LEAD` would have manufactured a finding out of its own setup.

Measured on the authorised asset (2027-01-02, `ai-vrp:7af9938ae957e887`):

    files-handle     S2  AMBIGUOUS     the second credential read the attacker's resource,
                                        but whether these are two accounts or two keys of
                                        ONE project is unknown …
    cached-content   S2  INCONCLUSIVE  the attacker cannot see its own planted content …
    tuned-models     A2  OBSERVE_ONLY  no plant step is declared …

Two facts about the surface were learned the hard way and are worth keeping: the
free tier advertises a **0-token cached-content quota** (`429 … limit=0`), so a
cache can never be planted there; and `files.list` returned **zero files for the
key that had just uploaded one**, so enumeration cannot carry a cross-account test
on this API — the handle read is the only shape that can.
