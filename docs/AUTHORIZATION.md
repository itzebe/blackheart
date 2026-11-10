# The authorization gate

The authorization gate is the safety-critical component of BLACKHEART. No active operation
runs without an `AuthorizationDecision` from it. The gate is enforced in the library
(`blackheart.authorization.AuthorizationGate`) and surfaced on the CLI, where a refusal is a
non-zero exit, not a warning.

## Mandatory pre-campaign checks

Before any active testing, every one of these must pass for the program:

| Check | Source field | Meaning |
| --- | --- | --- |
| `program_located` | `program_url` | The official bounty program was located |
| `program_active` | `status` | The program is currently `active` |
| `scope_retrieved` | `scope_url` | The current official scope was retrieved |
| `testing_rules` | `safe_harbor` | Testing rules and safe harbor verified |
| `poc_required` | `poc_required` | Whether a PoC is required is determined |
| `nigerian_eligible` | `nigerian_eligible` | Researcher eligibility verified |
| `payout_feasible` | `payout_feasible` | Practical payout availability verified |
| `zero_cost` | `zero_cost` | Participation and testing need no spend |

If any mandatory check fails, an `AUTHORIZED` asset is **downgraded to `UNKNOWN`** and active
testing is refused. This is deliberate fail-closed behaviour.

## Asset classification

| Classification | Active testing |
| --- | --- |
| `AUTHORIZED` | Permitted, when all mandatory checks pass |
| `PASSIVE_ONLY` | Refused — passive review, source reading, static analysis only |
| `UNKNOWN` | Refused — authorization unresolved |
| `OUT_OF_SCOPE` | Refused — asset excluded by the program |

Only `AUTHORIZED` assets may enter active exploitation.

## Actions that are always blocked

Regardless of classification, these are blocked unconditionally:
`production_exploitation`, `dos`, `data_exfiltration`, `social_engineering`.

## Self-owned targets

For a program marked `self_owned: true` (your own code, or the bundled fixture), the
external-bounty eligibility checks do not apply and are recorded as such. The local-testing
checks still apply, and the asset must still be classified `AUTHORIZED`. This lets the
engine verify itself without touching any external target.

## Program documents

Programs live as JSON under `blackheart/data/programs/`. A minimal program:

```json
{
  "program_id": "example",
  "name": "Example program",
  "platform": "external",
  "program_url": "https://example.org/security",
  "status": "active",
  "scope_url": "https://example.org/security/scope",
  "self_owned": false,
  "in_scope": [
    {"name": "vault", "asset_type": "evm", "classification": "AUTHORIZED",
     "notes": "In scope.", "evidence_url": "https://example.org/security/scope"}
  ],
  "out_of_scope": [],
  "rules": [],
  "safe_harbor": "yes",
  "poc_required": "yes",
  "kyc_required": "no",
  "nigerian_eligible": "yes",
  "payout_feasible": "yes",
  "zero_cost": "yes",
  "last_verified": "2026-11-10",
  "evidence": [{"kind": "scope", "url": "https://example.org/security/scope", "note": "Official scope page."}]
}
```

Every field defaults to `"unknown"` if omitted, and the gate refuses active testing while a
mandatory field is unknown. The registry never invents facts — a program document is the
record of a *verified* scope, and the verification date must be current.

## Dated evidence

`authorize` writes a record containing every check, its result, the evidence URL, and a
SHA-256 over the record. The CLI appends each decision to an append-only ledger under the
engagement directory, so the audit trail is preserved across sessions and never overwritten.

## Regression tests

`tests/test_cli_gate.py` exercises the gate through the real CLI entry point:

- a self-owned fixture authorizes active testing;
- an `UNKNOWN` asset is refused and `hunt` exits non-zero;
- an `OUT_OF_SCOPE` asset is refused even when the program is active;
- production/dos/exfiltration/social-engineering are always blocked;
- a missing safe harbor blocks an otherwise-authorized asset.
