# Security and authorization

## The boundaries, and the code that enforces them

| Boundary | Enforcement |
|---|---|
| **Authorization first** | `ingest_bundle` derives `authorized_assets` only from a policy line or an explicit operator declaration. No authorization → `in_scope=False` → no finding can leave the run as anything but a lead. |
| **Scope** | `run._excluded_contract` compares the finding's component against the policy's exclusions; a match is a `LEAD` with `BLOCKED -- TARGET OUT OF SCOPE`. The engagement's own finding store is also downgraded, so a `CONFIRMED` record cannot survive an exclusion. |
| **Programme exclusions** | an exclusion outranks an in-scope line for the same asset (`ingest_bundle`), and a single identifier under "Out of scope" is an asset, not a bug class (`program_intel.normalize`). |
| **Read-only source review** | the layer clones read-only and never writes to a target tree; `materialize` copies a local tree into the engagement directory. |
| **No external action** | there is no code path in `blackheart/universal/` that sends a transaction, submits a report, or contacts a programme. `poc run` executes locally (forge/anvil, a local fork); `hunt`/`pipeline` are local. |
| **Installs are opt-in** | `--install-tools` is the operator's consent; recipes are pinned and free; `install.sh`/remote pipes need `BLACKHEART_ALLOW_REMOTE_INSTALLER=1`; a failed install rolls back. |
| **Isolation** | one engagement = one directory (`<base>/<id>/`), one lock file with the holder's pid and start time, one findings/evidence store under it. |
| **Concurrency** | `_acquire_lock` uses `O_CREAT|O_EXCL`; a lock left by a dead pid is recovered with that fact recorded (`test_a_lock_left_by_a_dead_process_is_recovered`). |
| **No secrets in artefacts** | the engagement record stores URLs, digests and timestamps; no environment variable is read into a report. Credentials are only ever used through the repository's existing resolvers, which do not echo them. |
| **No fabricated activity** | a phase is `COMPLETED`/`SKIPPED`/`FAILED` only when it actually ran; a skipped phase names the reason; `universal status` prints what is on disk, not what is "in progress". |

## Measured — **implemented, tested**

```
$ python3 -m blackheart universal run --bundle .../evm_novel.json --source .../RewardLedger.sol ...
engagement novel-reward-ledger: LEAD
  blockers: ["BLOCKED -- TARGET OUT OF SCOPE: RewardLedger is excluded by the
              programme's own policy, so its witness is a lead and must not be
              reported as a finding"]
```

```
$ python3 -m pytest tests/test_universal.py -q -m "not slow" -k "scope or excluded or lock or separate"
6 passed
```

`test_two_engagements_keep_separate_state` and `test_one_engagement_is_one_live_run`
pin isolation and the lock; `test_a_component_name_under_out_of_scope_is_an_excluded_asset`
and `test_a_policy_exclusion_wins_over_an_in_scope_line` pin the policy reading.

## What the layer deliberately does not do

- It does not run a scan against a live endpoint, a mainnet contract, or a
  programme's infrastructure. The only "live" work is a local fork of a pinned
  block, which is read-only.
- It does not submit, publish or email anything. `engage report` and
  `bounty gate` remain the operator's explicit step.
- It does not use paid services or API keys. Every tool it can install is free
  and open source; every fetch is keyless (Sourcify, GitHub, the programme's own
  policy URL).

## Partial

- **Rate limiting.** The layer makes no live requests beyond policy/source
  fetches, so the noise governor is not exercised here; when a live probe is used
  (`web-probe`, `svm probe`) it goes through the existing gate, not this layer.
- **Credential isolation per engagement.** There is no per-engagement secret
  vault: the process's environment is shared. Two simultaneous engagements cannot
  see each other's *state*, but they share the operator's credentials. For
  read-only work that is the intended model; for a future write-capable step it
  would need a per-engagement scope.

## Record integrity and per-function scope — implemented (2026-12-26)

* **The engagement record is content-addressed and now actually verifies.**
  `EngagementRecord.verify()` had hashed the record *body* while `seal()` hashed
  its *content* (which excludes the observation timestamps), so no sealed record
  could ever verify and `evolve()` refused every change. It now hashes the
  content, and the digest is computed over a **canonical** serialisation (sorted
  keys, compact separators) because the store writes with `sort_keys=True`:
  without that, a written record failed its own verification on re-read.
  `tests/test_universal_persist.py` pins both the round trip and the sorted round
  trip, and `universal verify` reports `VERIFIED`/`FAILED` per record.
* **A per-function exclusion is honoured.** An exclusion that names
  `Contract.function` (or `Module::function`) refuses only a witness that calls
  that function; a contract-level exclusion refuses every witness there. The
  rule is `UniversalRunner._excluded_asset`, and a witness that would land on an
  excluded function is reported as a lead with the blocker, never a finding.
* **A vacuous verification is refused.** `universal verify` on an empty store is
  `FAILED — no chain to verify`, not `VERIFIED`.

## Not implemented

- **A signed engagement record.** The record is content-addressed and timestamped,
  but not signed; `blackheart artifact sign` (ML-DSA) exists and is not applied
  here. An imported store is therefore integrity-checked, not authenticated.
