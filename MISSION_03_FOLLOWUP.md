# Mission 03 — follow-up (round 3)

This branch closes the parts of `MISSION_03_REMAINING_GAPS.md §H` that were still
open after round 2, and fixes the CI gate that round 2 left red. It is **not** a
restatement of round 2's work: where upstream landed the same fix while this
branch was in review, upstream's implementation was taken and mine dropped, and
this file says which is which.

## H3 — a renamed control was never renamed, so a *vulnerable* twin could pass

`hunt --control-contract` accepted a renamed twin but did nothing with it, and a
composed Solidity model namespaces its sub-targets **and its invariant ids** by
contract name. A `SafeToken`-namespaced control therefore declared no `Token:…`
invariant, and the verifier read the *absent* invariant as "the secure control
holds the invariant". Measured on a **copy of the vulnerable body, merely renamed**
(`test_the_old_behaviour_reports_a_renamed_copy_as_verified` in the branch's
before/after script):

```
VERIFIED: 5 candidate(s) … independently reproduced, attacker-reachable, and controlled
control_integrity: {'passed': True,
                    'detail': 'secure control holds the invariant (PoC discriminates)'}
```

That is a false pass in the one direction a control must never fail, so the gap
was worse than "a missing flag".

Fixes:

- `source_model.derive_model_target(..., rename_to=)` renames the selected contract
  inside the composition, after the surface is recovered (the surface's own name is
  what the caller asked for). The single-target models deliberately ignore it: their
  invariant ids carry no contract prefix (`conservation`, not `Bank:conservation`),
  so a differently-named twin is already replayable.
- `hunt` renames a control the operator **names** (`--control-contract`) and one it
  **infers**: `find_control_contract(target_source, control_source, vulnerable)`
  identifies the twin by interface overlap plus the guarded-name hint and reports
  `FOUND` / `NOT_FOUND` / `AMBIGUOUS` / `IDENTICAL`. An unlabelled sibling stays
  `AMBIGUOUS` and refuses with the `--control-contract` remedy — never a guess.
- `derived.certify_source` renames too, so its "breaks the same invariant" text is
  true rather than accidental.

After: the vulnerable twin is `CERTIFIED LEAD` with `passed: False`, the safe twin
is `VERIFIED`, and both hold with or without `--control-contract`.

## H4 — `--control-address` "needs a matching invariant prefix": measured, not a defect

A control deployed at an address is synthesised from that address alone, so its
invariant ids are bare (Solidity) or method-keyed (JS). A differently-named
implementation therefore replays the witness step for step and is compared on the
same id without being renamed. Pinned for Solidity
(`tests/test_pipeline.py::test_a_deployed_control_with_a_different_name_is_compared_on_the_same_id`)
and for a JS model
(`tests/test_derived.py::test_a_single_target_model_needs_no_rename_because_its_ids_carry_no_prefix`).
No code change: a test, because adding a rename would have been a fix for a defect
that did not exist.

## R3-1 — `main`'s CI was red at `mypy` while its test suite was green

Found from `gh pr checks` on this branch. Four errors, one class of mistake: an
annotation that was not the shape the code and its callers use.

- `semgrep.py`, `codeql.py`: `normalize_findings` returns `NormalizedFinding`
  objects; `EngineAdapter` said `list[dict]`. Every adapter returns objects and both
  callers need objects (the orchestrator re-stamps `target_id`, the stage renders
  `to_dict`), so the **base annotation was the stale part**. Fixed there, with
  `stage.py`'s duck-typed seam typed `list[Any]` so a third-party adapter handing
  back dicts is still accepted. Pinned by
  `tests/test_engines.py::test_the_adapter_contract_speaks_the_schema_every_adapter_returns`.
- `codeql.py`: `_collect` narrowed the shared Solidity signature; widened to it
  (it reads its own SARIF path, and now says so).
- `toolchain/lockfile.py`: a deadline read from an env override was typed `object`;
  the outcome dict is typed `dict[str, Any]` at its source.

`python -m mypy blackheart` → **Success: no issues found in 708 source files**
(4 errors before); `ruff check blackheart` clean.

## Landed upstream in round 2 — taken, not duplicated

Two of §H's rows were closed by round 2 (`0b86bfb`) while this branch was in
review. Upstream's implementation is the one that ships:

| Row | Upstream (`0b86bfb` and before) | This branch |
|---|---|---|
| auto-install not single-flight | `toolchain/lockfile.py` — `single_flight`, a per-tool lock plus one `apt.lock`, `InstallLockTimeout`, re-resolve inside the lock | a simpler process-wide `install_lock` was written and then **dropped**; this branch documents upstream's design in `AGENTS.md` and `docs/SECURITY_TOOL_COMPATIBILITY.md` |
| `engines run --options` file-only | `cli._engine_options` accepts inline JSON or a path, with named errors (R2-10) | an equivalent helper was written and **dropped**; one example of the semgrep form is kept in `docs/ENGINES.md` |

CodeQL also landed upstream, which changes the SARIF row's premise (below).

## Still open

- **SARIF `codeFlows` / `relatedLocations`** — still unimplemented, but no longer
  because "no multi-location engine exists": round 2 integrated CodeQL. The
  normalised finding is a single location, so the fields would still describe
  nothing. Implement them **with** the CodeQL adapter as the producer.
- The external-engine rows unchanged by this branch (`cargo-fuzz` needs nightly;
  `strix`/`pentagi`/`shannon` need a provider key) remain report-as-MISSING.

## R4-2 — `toolchain-install` was red on `main`, and the two layers disagreed

The job's final step asserts "`tools verify` reports zero missing" and it had
stopped being true when round 2 registered CodeQL: `install.sh` printed the
licence gate and `engines doctor` treated the tool as non-fatal, while
`tools verify` failed closed on it, so a **correctly configured** host failed CI.

`tools verify` now reports a tool named in `tools.LICENCE_GATED_INSTALL` as
**licence-gated (declared)** with the exact manual step, and does not fail on it;
every other absent tool still exits 1, and `tools verify --strict` refuses the
exemption. The CI step keeps its fail-closed assertion (and now also prints the
exemption, so it can never be silent). Acceptance bar:
`tests/test_cli_tools.py` (three cases: declared passes, `--strict` fails, an
ordinary absent tool beside it still fails and is the only one named).

## Verification

On the rebased branch (upstream round 2 included):

```
python3 -m mypy blackheart                 # Success: no issues found in 712 source files
python3 -m ruff check blackheart           # All checks passed
python3 -m pytest tests/test_derived.py tests/test_hunt_source.py tests/test_pipeline.py \
    tests/test_engines.py tests/test_install_lock.py tests/test_auto_ensure.py \
    tests/test_engines_cli.py tests/test_codeql_adapter.py tests/test_semgrep_adapter.py \
    tests/test_solidity_engines.py tests/test_engine_workspace.py tests/test_harnessgen.py \
    tests/test_solc_install.py tests/test_toolchain.py tests/test_engine_enforcement.py \
    tests/test_engine_integration_verification.py tests/test_semantic_index.py \
    tests/test_engine_bench.py tests/test_engine_routing.py tests/test_hunt.py \
    tests/test_pipeline_source.py tests/test_drive.py tests/test_languages.py
    # 540 passed, 4 skipped
```

The full suite is the PR's `ci/test` job (this host has no forge/solc/anvil, so a
local whole-suite run skips more than CI does).
