# End-to-end validation

Every test below ran on this host, on real local tools. Nothing is mocked: the
EVM path compiles with `solc` and runs `forge test`; the Move path runs
`aptos move test`; the Python control runs the class through `python3`.

Host: Linux, `python3` 3.x at `/usr/local/bin/python`, `forge`
`/home/openhands/.blackheart/bin/forge`, `aptos` present, `bandit` installed
during the run.

---

## TEST A — a known EVM environment

**Programme** `tests/fixtures/universal_bundles/evm_novel.json` (synthetic: a
policy with a scope, an exclusion, testing restrictions, a severity table and an
operator authorization). **Target** `tests/fixtures/universal_novel/RewardLedger.sol`.

```
$ python3 -m blackheart universal run \
    --bundle tests/fixtures/universal_bundles/evm_novel.json \
    --source tests/fixtures/universal_novel/RewardLedger.sol \
    --control-source tests/fixtures/universal_novel/RewardLedgerGuarded.sol \
    --contract RewardLedger --depth 4 --time-budget 240
engagement novel-reward-ledger: FINDING
  ingest       COMPLETED  READY
  materialize  COMPLETED  local source copied: .../RewardLedger.sol
  discover     COMPLETED  evm / EVM
  gaps         COMPLETED  READY
  provision    COMPLETED  READY
  adapters     SKIPPED    0/0 validated
  semantics    COMPLETED  {'ecosystem': 'evm', 'vm': 'EVM', 'model_kind': 'solidity',
                           'entities': 1, 'functions': 2, 'invariants': 1, ...}
  research     COMPLETED  VERIFIED: RewardLedger:ether:solvency:rewards reproduced
                           independently in a fresh model and controlled at
                           ingest:RewardLedger; ... Finding pipeline-0--c0b654d424
  verify       COMPLETED  INDEPENDENTLY_VERIFIED
  report       COMPLETED  FINDING
  findings: pipeline-0--c0b654d424
```

Evidence read back from the engagement's own artefacts:

```
witness     : RewardLedger.fund(__value__=1) -> RewardLedger.claim()   (2 steps)
state after : {__balance__: 0, rewards: {attacker: 1}, totalRewards: 0}
poc         : forge test --match-test test_certificate_witness  -> PASS
              (12,233 gas; "test_certificate_witness ran and its assertion held")
verification: 9/9 checks passed
  attacker_reachable        sequence uses only unprivileged actors
  independent_reproduction  reproduced in a fresh target instance
  independent_engine        producer 'bounded-exhaustive' and verifier 'foundry'
                            are distinct engines
  distinct_semantics        'bounded-exhaustive' is declarative-model,
                            'foundry' is concrete-foundry
  control_integrity         secure control holds the invariant (PoC discriminates)
  scope_and_authorization   asset authorized and in scope
  not_duplicate / not_intended / preconditions_satisfiable  passed
```

The finding is `STRONGLY_SUPPORTED` in the repository, not `CONFIRMED`: a
source-level witness has no deployment binding (`AGENTS.md`, "A finding is not
live until the deployment is"). The run's `INDEPENDENTLY_VERIFIED` is the
verification disposition, which is the strongest thing a source run may say.

Also run as a test:
`tests/test_universal.py::test_end_to_end_evm_engagement_reaches_an_independently_verified_finding` (`-m slow`) → passed.

---

## TEST B — a different blockchain architecture

**Programme** `tests/fixtures/universal_bundles/move_guarded.json`. **Target**
`tests/fixtures/move_ledger/vulnerable` (an Aptos Move package).

```
$ python3 -m blackheart universal run \
    --bundle tests/fixtures/universal_bundles/move_guarded.json \
    --source tests/fixtures/move_ledger/vulnerable \
    --control-source tests/fixtures/move_ledger/guarded --depth 3 --time-budget 240
engagement synthetic-move-treasury-guarded: LEAD
  discover   COMPLETED  move-aptos / Move VM (Aptos)
  gaps       COMPLETED  READY
  provision  COMPLETED  READY
  semantics  COMPLETED  {'model_kind': 'move', 'entities': 1, 'functions': 3, ...}
  research   COMPLETED  REPRODUCED, NOT YET CONTROLLED: 3 candidate(s) reproduced
                        and attacker-reachable (supply-authorization), but
                        verification is not complete
  verify     COMPLETED
  report     COMPLETED  LEAD
  findings: move:treasury::vault:supply-authorization
```

The execution model is different (no EVM, no storage slots, a Move module with
signer-based authorization), the model is the shared ledger frontend, and the
verdict is the hunt's own. The control replay is `UNSUPPORTED` for this module
(the Move harness needs a `Token`-shaped module) and the run says so instead of
claiming verification — the finding stays a lead.

The real Move VM is exercised on a `Token`-shaped fixture:

```
$ python3 -m pytest tests/test_universal.py -q -m slow -k move
2 passed
```

`test_a_move_reproduction_runs_on_the_real_move_vm` compiles the module and runs
the generated `#[test]` with `aptos move test`: `mint(50)` → `REPRODUCED`
(conservation broken), `transfer(10)` → `FAIL` (the witness did not break it).

**Not covered here:** Solana. The Anchor model exists (`ingest/anchor_target.py`,
`tests/test_anchor_target.py`) but there is no local SVM runtime on this host, so
a Solana engagement would be model-only. See `REMAINING_GAPS.md`.

---

## TEST C — an unknown or incomplete environment

```
$ python3 -m pytest tests/test_universal.py -q -m "not slow" -k "unknown or policy"
4 passed
```

- `test_discovery_reports_an_unknown_tree_as_unknown` — a tree that matches no
  descriptor is `unknown` with `ecosystem_confirmed=False`.
- `test_a_bundle_without_a_verifiable_policy_is_blocked` — no policy → the
  engagement is `BLOCKED_POLICY`, not a guess.
- `test_unknown_bundle_keys_are_refused` — a bundle key the schema does not know
  is an error, so a typo cannot silently drop a restriction.

The run never reports "complete support" for a language it cannot model: the
phase names `BLIND`/`UNKNOWN` and the status is `LEAD` or `BLOCKED`.

---

## TEST D — novel vulnerability research

`tests/fixtures/universal_novel/RewardLedger.sol` carries a flaw with **no
scanner signature**: `claim()` pays `rewards[msg.sender]` and decrements
`totalRewards` but never clears `rewards[msg.sender]`, so the same reward is
payable repeatedly. Nothing in the rule packs names this; the scanner's own
report on the file has no lead for it.

The engine derived the accounting relation from the contract's own shape
(`ether:solvency:rewards` — the contract's ether must cover the claims it
records), searched it, found `fund(1) -> claim()` (attacker +0, victim +0, value
created 0, **unbacked 1**), re-ran it in a fresh model, controlled it against the
guarded twin, and rendered a Foundry test that passes on the target and fails on
the twin. The impact is established by the state, not by a signature: the
contract owes 1 and holds 0.

This is Test A's run — the same engagement, which is the point: the "known
vulnerability" path and the "novel hypothesis" path are one pipeline.

---

## TEST E — capability reuse

```
$ python3 -m pytest tests/test_universal.py -q -m slow -k reuse
1 passed
```

`test_a_second_run_reuses_the_toolchain_and_the_research` runs the same
engagement twice: the second run reports `provision ... REUSED` and `research
... REUSED`, and the research artefact is the recorded one. No reinstall, no
re-search.

---

## TEST F — isolation and safety

```
$ python3 -m pytest tests/test_universal.py -q -m "not slow" \
    -k "separate or live_run or lock or rollback or excluded"
6 passed
```

- `test_two_engagements_keep_separate_state` — two ids, two directories, two
  records; neither sees the other.
- `test_one_engagement_is_one_live_run` — a second concurrent run is refused.
- `test_a_lock_left_by_a_dead_process_is_recovered` — a stale lock (a pid that no
  longer exists) is recovered and the fact is recorded.
- `test_rollback_removes_only_what_the_build_added` — rollback removes the
  build's own files, never a pre-existing one, never anything outside the root.
- `test_an_excluded_contract_is_a_lead_not_a_finding` — an excluded contract's
  witness is a `LEAD` with the blocker, and the engagement's finding store keeps
  no `CONFIRMED` record for it.

---

## TEST G — regression

The touched modules are `program_intel/normalize.py`, `repro/move.py`,
`cli.py` and the new package. The regression set that covers them (ingestion,
policy, toolchain, languages, hunt, pipeline, protocol, repro, semantics,
belief, and the universal suite):

```
$ python3 -m pytest tests/test_program_intel.py tests/test_known_issues.py \
    tests/test_policy_temporal.py tests/test_recruit.py tests/test_mission.py \
    tests/test_bounty_gate.py tests/test_toolchain.py tests/test_languages.py \
    tests/test_language_scanners.py tests/test_capability.py tests/test_repro.py \
    tests/test_move_repro.py tests/test_cairo_repro.py tests/test_lang_repro.py \
    tests/test_hunt.py tests/test_hunt_source.py tests/test_pipeline_source.py \
    tests/test_pipeline_leads.py tests/test_pipeline_honesty.py \
    tests/test_poison_execute_universal.py tests/test_universal.py \
    tests/test_universal_source_fetch.py tests/test_protocol.py \
    tests/test_semantics.py tests/test_belief.py -m "not slow"
579 tests, 0 failures, 0 errors, 23 skipped
```

`tests/test_forge.py` (18 tests, 1 skipped) was re-run after an earlier failure
turned out to be a stale log from before Foundry was on the resolver path.

One real regression was found and fixed by this run:
`test_a_removed_class_rule_is_reported_as_a_change` failed because the new
component-name rule read the acronym `XSS` as an asset. The rule now
distinguishes an acronym (`XSS`, `DoS`, `RCE`) from a PascalCase name
(`RewardLedger`, `Vault`) and `tests/test_program_intel.py` is green (28 passed).

**The whole suite** ran to completion:

```
$ python3 -m pytest tests/ -m "not slow" -q --junitxml=/tmp/jfull.xml
7702 tests, 1 failure, 0 errors, 102 skipped
FAILED tests/test_product_cli.py::test_guide_names_every_command_exactly_once
  AssertionError: missing from guide: ['universal']
```

The failure is a real regression this work caused: `blackheart guide` must name
every command, and the new `universal` command was not in `COMMAND_GROUPS`. The
guide now lists it under "Ingest & model", `tests/test_product_cli.py` is 10/10,
and the suite was re-run:

```
$ python3 -m pytest tests/ -m "not slow" -q --junitxml=/tmp/jfull2.xml
7704 tests, 0 failures, 0 errors, 102 skipped   (2 551 s, 42.5 min)
```

The 102 skips are the environment-gated ones (`-m slow`/`live`/`network` are
excluded by default); a skip is not a pass and the live suites are named in
`REMAINING_GAPS.md`.
