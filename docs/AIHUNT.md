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
