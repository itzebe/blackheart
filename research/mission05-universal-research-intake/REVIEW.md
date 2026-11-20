# Mission 5 — independent-review record

**Review type: SAME-MODEL ADVERSARIAL REVIEW (not an independent-model review).**

| Field | Value |
|---|---|
| Reviewer independence | `SAME_MODEL` |
| Reviewer | the primary model, reviewing its own change in a fresh context |
| Independent-model review | **not performed — no verified reviewer credential exists** |
| Reviewer model availability | `available: false` (`blackheart models reviewer`) |
| Release gates | `doctor`, `coverage`, `differential`, full `pytest` — all run with every provider key stripped |

This record is deliberately not dressed up. A same-model review catches a large
class of defects — an SSRF gate that checks one host and fetches another, an
allowlist that permits `python3 -c`, an outage laundered into a "clean" verdict — but
it cannot substitute for a genuinely independent reviewer. It is recorded as what it
is, and `FindingRecord.missing_confirmation_fields` refuses to let it back a
`CONFIRMED` finding. No finding in this mission claims otherwise.

## What was reviewed

The full release diff of Mission 5 (`git diff main...HEAD`), 34 files, ~7,600 added
lines: four new engine packages, the CLI wiring, six new test files, and the docs.

## Confirmed defects found and fixed

Every defect below was **reproduced against the real code** before the fix and
re-reproduced after it. Each has a regression test.

### 1. SSRF / scope bypass in the HTTP backend — `environments/http_service.py`

The central authorization gate approved `request.asset_id`, but the request was
issued to `params["url"]`. A probe authorized for `https://app.example.com` fetched
`http://127.0.0.1:9/…` — the authorized asset became a stepping stone to an
unauthorized host.

**Fix:** bind the fetched host to the authorized asset's host and fail closed.
**Test:** `test_http_backend_refuses_to_fetch_a_host_other_than_the_authorized_asset`.

### 2. Arbitrary command execution in the local backend — `environments/local_source.py`

The allowlist matched a bare `("python3",)` prefix, so `["python3", "-c", "…"]`
matched and ran any code the hypothesis supplied. Reproduced: `print('RCE')` executed.

**Fix:** drop the bare-interpreter prefixes and refuse code-injection flags
(`-c`, `--eval`, `-e`, `--exec`, `--command`) anywhere in argv.
**Test:** `test_local_backend_refuses_an_interpreter_code_injection_flag`.

### 3. Secret inheritance in the local backend — `environments/local_source.py`

`subprocess.run(..., env=dict(os.environ))` handed the whole environment — API keys,
tokens, cloud credentials — to the target's own code. Reproduced: a subprocess read a
planted `BH_FAKE_SECRET` straight out of its environment.

**Fix:** pass an allowlist of only the variables a build/test needs.
**Test:** `test_local_backend_withholds_inherited_secrets_from_the_subprocess`.

### 4. A crashing backend aborted the whole run — `coverage_engine/controller.py`

One exception from a probe propagated out of `run()`, discarding every result
gathered so far.

**Fix:** catch per-probe, record a `BACKEND_ERROR` failure kind (new), and continue.
**Tests:** `test_a_raising_probe_does_not_abort_the_run`,
`test_a_backend_error_is_recorded_and_never_reads_as_disproof`.

### 5. An outage laundered into a clean verdict — `coverage_engine/{controller,record}.py`

With a larger budget, backend errors exhausted each class's strategy space and the
ledger marked those classes `TESTED_NO_ISSUE_FOUND`, summarising the run as
`NO_FINDINGS_WITHIN_BUDGET` — claiming six classes were searched when the backend
never ran. This is the exact dishonesty the coverage ledger exists to prevent.

**Fix:** count `backend_faults` per class; a class that exhausted its space only
through faults becomes `BLOCKED`, and the run stays `INCOMPLETE`.
**Test:** `test_exhausting_strategies_through_backend_faults_never_reads_as_clean`.

### 6. A lowered severity floor reported no reassessment — `program_intel/policy.py`

`minimum-severity` changes carried only the classes named in the new version. With no
declared class rules, `reassessment_required` was `False` — for a change that makes
every class newly eligible. Removed class rules were never diffed at all.

**Fix:** add `PolicyChange.program_wide`, set it for floor changes, honour it in
`affected_research`, and diff class removals.
**Tests:** `test_a_lowered_severity_floor_requires_program_wide_reassessment`,
`test_a_removed_class_rule_is_reported_as_a_change`.

### 7. Inline heading values were silently discarded — `program_intel/normalize.py`

`In scope: api.example.com` was matched as a *heading* and the whole line dropped. An
entire policy written in that common style parsed to nothing, with no uncertainty
recorded — a silent, total loss of scope data.

**Fix:** split a heading line into `(section, inline_content)` and absorb the content
under the new section; a word that merely starts with a cue (`Scoped to …`) is not a
heading.
**Tests:** `test_inline_heading_values_are_parsed_not_discarded`,
`test_a_word_that_merely_starts_with_a_cue_is_not_a_heading`.

### 8. Three taxonomy links pointed at unmodelled categories — `coverage_engine/taxonomy.py`

`proxy-initializer`, `supply-chain` and `mcp-cross-tenant-disclosure` were named as
`objective_category` links, but the registry models none of them — so a plan would
select a class and find no executable pair. Seven modelled categories
(`asset-theft`, `oracle-manipulation`, `liquidation-bypass`, `slippage-manipulation`,
`silent-transfer-failure`, `storage-collision`, `cors-credential-leak`) had no
taxonomy entry at all, making them dead coverage no plan could select.

**Fix:** clear the three broken links, add the seven missing classes, and enforce both
directions as an invariant test.
**Tests:** `test_every_taxonomy_model_link_resolves_to_a_modelled_category`,
`test_every_modelled_category_is_reachable_from_the_taxonomy`.

## Examined and found sound

- **The central authorization gate** (`environments/adapter.py`) — runs before the
  capability check and before `_execute`; a subclass overriding `execute` is refused at
  construction. Adding a backend cannot add a bypass.
- **The email trust boundary** (`mail_intel/trust.py`, `intake.py`) — a message
  produces an opportunity *candidate*; delivery still passes `TriggerReceiver`, whose
  own gate resolves scope against BLACKHEART's records. A claim never authorizes.
- **Gmail read-only containment** — only `gmail.readonly` is accepted; a broader scope
  refuses construction; no write method exists on the client; links are recorded and
  never followed.
- **ReDoS** — 80 kB adversarial inputs (long words, dot runs, whitespace, long URLs)
  through the email and policy parsers: worst case 0.033 s. No catastrophic backtracking.
- **Evidence tier integrity** — a simulation observation can never report
  `can_support_finding()`; the tier is copied from capabilities, never from the caller.
- **The reviewer-optional architecture** — `blackheart models reviewer` reports
  `available: false, independence: SAME_MODEL` honestly; the release gates run with
  every provider key stripped; `FindingRecord` refuses `CONFIRMED` on a same-model
  review. The pinned-model leak fix `6680e1a` is an ancestor of this branch.

## What this review could not settle

- **No independent-model review was performed.** No verified reviewer credential
  exists and none was requested. A second model's eyes on the four new engines would
  still be worth having; that gap is real and is not papered over here.
- The HTTP backend's host binding compares hostnames, not resolved IPs. A DNS name
  that resolves to an internal address is not blocked. This is a known limit of the
  adapter, recorded as a limitation rather than claimed as covered.
- The local backend's allowlist is a defence-in-depth control over a *target the
  operator already trusts enough to run tests against*. It reduces blast radius; it
  is not a sandbox. A malicious repository's own test suite still runs with the
  permissions of the invoking user.
