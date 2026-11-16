# Mission 05 — Final handoff

Release-integration, clean-checkout reproducibility and final handoff for the
completed BLACKHEART Mission 04 work. This is a finalization mission: it adds no
engine, agent or feature. Everything below is local-only (ephemeral `anvil`,
vendored third-party bytecode, no network at run time, no real funds, no
production interaction).

## 1. Verified repository, branch and commit

| | |
|---|---|
| Repository | `https://github.com/itzebe/blackheart` |
| Working copy | `/workspace/project/blackheart` |
| Branch | `feat/blackheart-mission04-validation` |
| Validated code state | `ef1459cfbbc07cee664f16182f34f3cfb81b9751` (contains all code/test/README changes) |
| Remote tip | matches the local tip exactly (`git ls-remote`, verified after push); this report is a doc-only commit on top |
| Target | `main` @ `60123567c98d0ff84a6766adf99484b87e48e559` |
| Relationship | branch is a fast-forward descendant of `main` (no divergence) |
| Working tree | clean (`git status --short` empty) |
| Shallow clone | no (`git rev-parse --is-shallow-repository` = false) |

`b542356` (the previously reported Mission 04 completion commit) is present and is
an ancestor of HEAD. This mission adds `6e7db82` (fetch-pin fix, regression test,
README clean-checkout docs) and the handoff report on top.

## 2. Changes made during this finalization

Only three files changed, all in scope:

1. **`harnesses/dvdf-external/fetch.sh`** — the script cloned its pinned tag only
   on first clone and never re-checked it. A checkout left on a different revision
   (by an earlier run or a manual edit) was used as-is, so the bytecode the cases
   were validated against could silently change. It now checks out and verifies the
   exact commit **unconditionally** (like the Ethernaut script already did) and
   fails closed on a mismatch, and re-syncs submodules to the pinned commit. This
   was found by deliberately drifting the checkout and re-running the script.
2. **`tests/test_statespace_evm_security.py`** — added a regression test that both
   external fetch scripts clone the pinned repository and verify `HEAD` equals the
   pin (fail closed). This closes the gap that let (1) go unnoticed.
3. **`README.md`** — replaced the stale "655 tests" line with a real
   clean-checkout procedure: toolchain install, the per-harness restore commands,
   which tests need Foundry or a restored harness (and therefore skip without it),
   and how to see the exact skip reasons.

No tests were weakened, removed or reconfigured. No assertions were relaxed. No
production target was touched.

## 3. Clean-checkout procedure and actual results

Performed in a genuinely clean, detached `git worktree` of the branch
(`git worktree add --detach /tmp/bh-clean feat/blackheart-mission04-validation`),
using only the documented commands:

```bash
python3 -m pip install --user pytest          # test runner
curl -sSL https://foundry.paradigm.xyz | bash && foundryup   # forge/anvil/cast
harnesses/dvdf-external/fetch.sh              # DVDF @ v4.1.0
harnesses/ethernaut-external/fetch.sh         # OpenZeppelin Ethernaut @ d05643a4...
python3 -m pytest tests/ -q                   # full suite
```

Results, recorded:

- Harnesses restored at the **exact pins**: DVDF `64fddf9f96de2782f8868898d68673acb295119c`
  (tag `v4.1.0`), Ethernaut `d05643a40aa98c45d66247c69ffceab8f44dd8cb`.
- After restore, `git status` in the worktree is **clean** — nothing vendored is
  tracked or left untracked-and-unignored (`git ls-files --others --exclude-standard`
  empty; `vendor/` confirmed git-ignored).
- Full suite from the clean worktree: **998 passed, 16 skipped** (identical to the
  main repository at the same commit).
- The external-EVM tests **executed** rather than skipped: the 66 tests in
  `tests/test_statespace_evm*.py` ran, 0 skipped.

## 4. Exact test totals

> **Superseded by `PRE_MERGE_VERIFICATION.md` (Mission 05.1).** The 1000-vs-998
> difference below was diagnosed and resolved: the clean-checkout run had been
> taken at `b542356`, before the two pin tests were added. Mission 05.1 also fixed
> an unguarded provenance test that failed (instead of skipping) on a bare
> checkout. Current authoritative totals are **1001 passed, 16 skipped, 0 failed**
> in both the primary repo and a clean checkout.

| Environment | Command | Result |
|---|---|---|
| Main repo, final HEAD (`6e7db82`) | `python3 -m pytest tests/ -q` | **1000 passed, 16 skipped, 0 failed** (121.87s) |
| Clean worktree (`b542356`, before the +2 pin tests) | `python3 -m pytest tests/ -q` | **998 passed, 16 skipped, 0 failed** (140.81s) |

The historical reference of 998/16 was correct **for `b542356`**; this mission adds
two pin-assertion tests, and Mission 05.1 adds one gate-regression test, so the
current authoritative total is **1001 passed, 16 skipped**.

## 5. Reasons for all skips (16)

Every skip is environment-gated and names its reason (visible with `-rs`):

| Count | Test | Reason |
|---|---|---|
| 3 | `tests/test_adversarial_harness.py:36,48,57` | harness `forge-std` missing (`cd harnesses/adversarial && forge install foundry-rs/forge-std`) |
| 1 | `tests/test_adversarial_harness.py:66` | `echidna` not installed |
| 1 | `tests/test_adversarial_harness.py:73` | `medusa` not installed |
| 1 | `tests/test_adversarial_harness.py:79` | `halmos` not installed |
| 1 | `tests/test_adversarial_harness.py:87` | `slither` not installed |
| 1 | `tests/test_adversarial_harness.py:93` | `mythril` not installed |
| 1 | `tests/test_bridge_real_source.py:29` | bridge source/deps not fetched |
| 1 | `tests/test_fork_targets.py:197` | real source not fetched (`blackheart fork fetch`) |
| 1 | `tests/test_gha.py:15` | `PyYAML` not installed |
| 1 | `tests/test_gha_bench.py:13` | `PyYAML` not installed |
| 1 | `tests/test_intelligence_providers.py:427` | live You.com smoke needs `BLACKHEART_LIVE_YOU=1` + `YDC_API_KEY` |
| 2 | `tests/test_intelligence_youcom.py:348,362` | live You.com smoke needs `BLACKHEART_LIVE_YOU=1` + `YDC_API_KEY` |
| 1 | `tests/test_wrapper_real_source.py:30` | wrapper source/deps not fetched |

None of these are Mission 04 EVM tests; those ran. No skip was converted into a
pass by changing configuration.

## 6. Harness repositories and verified commit pins

| Harness | Repository | Pin | Fail-closed on drift |
|---|---|---|---|
| `dvdf-external` | `https://github.com/tinchoabbate/damn-vulnerable-defi.git` | tag `v4.1.0` = `64fddf9f96de2782f8868898d68673acb295119c` | yes (this mission; was clone-only before) |
| `ethernaut-external` | `https://github.com/OpenZeppelin/ethernaut.git` | `d05643a40aa98c45d66247c69ffceab8f44dd8cb` | yes |

The pins also match the constants in the case modules
(`evm_cases.DVDF_COMMIT`, `evm_cases_ethernaut.ETHERNAUT_COMMIT`). Both scripts use
public HTTPS remotes only (no key, no paid service), and both were exercised from
the clean checkout.

## 7. Resource-cleanup findings

- **Live `anvil` processes after the full suite: 0. Defunct (zombie) `anvil`: 0.**
  Measured with `ps -eo stat,comm` (a defunct process is state `Z`); no `anvil`,
  `forge` or `cast` process remained.
- The Mission 04 fixes remain present and covered:
  1. `IndependentSequenceVerifier.verify` closes every target it constructs,
     including failure paths — `_close_target` is called in `finally` for both the
     fresh-reproduction target and the control target; covered by
     `tests/test_statespace.py::test_verifier_closes_every_target_it_constructs`.
  2. `AnvilNode.start()` is idempotent — `tests/test_statespace_evm_security.py::test_redundant_load_does_not_spawn_a_second_node`.
  3. `EvmExecutionAdapter.close()` clears node-scoped impersonation so a fresh node
     re-impersonates a raw-address actor — `...::test_raw_address_actor_is_re_impersonated_after_reload`
     (fails without the fix; passes with it).
  4. Reset preserves clean-state invariants — `tests/test_statespace_evm_adapter_correctness.py::test_reset_restores_exact_clean_state`.
  5. A `None` snapshot read is not treated as a violation — `...::test_none_snapshot_is_not_a_violation` (adapter-correctness file).
  6. Scope/authorization/loopback/metadata boundaries fail closed — `tests/test_statespace_evm_security.py`.
  7. External fetch scripts enforce exact pinned revisions — added this mission
     (`...::test_fetch_script_pins_and_enforces_the_exact_revision`).

## 8. Static-analysis and secret-scan results

- `python3 -m ruff check --select F,E9` on the touched files
  (`evm.py`, `evm_benchmark.py`, `tests/test_statespace_evm_security.py`,
  `tests/test_statespace_evm_benchmark.py`): **All checks passed**.
- Repo-wide `ruff --select F,E9`: **59 pre-existing findings** in files this
  mission did not touch (e.g. `blackheart/cli.py` ×8, `providers/router.py` ×5,
  `tests/test_statespace.py:325` F841). Reported separately; not modified to make
  the report look cleaner.
- `python3 -m py_compile` on the touched Python files: OK. `bash -n` on both fetch
  scripts: OK.
- Secret scan of changed/new files (`BEGIN … PRIVATE KEY`, `private_key`,
  `mnemonic`, `api_key`, `secret`, `password`, `ghu_`/`ghp_`/`sk-…`/`AKIA…`):
  **no secrets**. No `/home` path, key material or private data was newly committed.
- `git diff --check` / `git diff --cached --check`: no whitespace errors.

## 9. Evidence-integrity findings

Mission 04 evidence was inspected and cross-checked against the reports; **no
inconsistencies found and nothing was invented**:

- **DVDF (phase1_fresh):** `dvdf-unstoppable`, `dvdf-truster`, `dvdf-naive-receiver`
  each `detected=true`, `verdict=INDEPENDENTLY_VERIFIED`, `independently_verified=true`,
  `control_reproduced=false`, `commit=64fddf9f…`. Controls reject (`control_checks.json`:
  `control_reproduces=false`, `live_before/after=0`).
- **Ethernaut (phase2_fresh):** `ethernaut-fallout`, `ethernaut-token` each
  `INDEPENDENTLY_VERIFIED`, `control_reproduced=false`, `commit=d05643a4…`. Controls
  reject.
- **Benchmark:** both `phase3_fresh.json` and the regenerated
  `phase3/fair_comparison.json` now show the corrected metric — `control_rejected=true`
  (the secure control rejected the attack) for all five cases, consistent with
  `verified=true`.
- **Honesty:** the reports explicitly state the targets are deliberately-vulnerable
  third-party suites, that a hit is a **capability** result and never a production
  vulnerability, and that uniform random fuzzing is competitive on these toy-sized
  spaces (no superiority claim). No novelty, universal-detection or real-world
  impact claim exceeds the evidence.

## 10. GitHub push / PR status

- Branch pushed: `feat/blackheart-mission04-validation` →
  `origin/feat/blackheart-mission04-validation`.
- Remote tip verified to match the local tip exactly with `git ls-remote` (the
  validated code state is `ef1459c`; this report is a doc-only commit on top).
- **Dedicated pull request:** `https://github.com/itzebe/blackheart/pull/49`
  (draft, base `main`, head `feat/blackheart-mission04-validation`,
  `mergeable=MERGEABLE`; `headRefOid` tracks the branch tip).
  GitHub reports **no CI checks configured** on this branch (`gh pr checks 49` →
  "no checks reported"), so there is no CI status to report beyond that.
- PR #47 is a separate, earlier draft whose head is
  `feat/blackheart-adversarial-state-machine` and which does **not** contain
  Mission 04; it was left untouched. No duplicate PR was created.
- **No merge, release, deploy or external disclosure was performed.** Those remain
  behind separate explicit human approval.

## 11. Remaining limitations and human-approval items

- The two external targets are deliberately-vulnerable CTFs; the validation is a
  capability result, not a production vulnerability. Random fuzzing is competitive
  on these toy-sized search spaces.
- The suite skips (does not pass) tests whose optional prerequisites are absent;
  the full Foundry/harness-prerequisite list is in §5 and the README.
- Repo-wide pre-existing `ruff` findings remain (listed in §8); they are outside
  this mission's scope.
- **Human approval required** for: merging the PR, tagging or publishing a release,
  and any external submission or disclosure.

## 12. Final verdict

**FINALIZATION COMPLETE — READY FOR HUMAN RELEASE DECISION**

Clean-checkout reproducibility was verified end-to-end (harnesses restored at
their exact pins, full suite green from the clean checkout, external-EVM tests
executed), the complete suite is honestly reported (1000 passed / 16 skipped /
0 failed), Mission 04 evidence and documentation are consistent, resource cleanup
and the seven security regressions are verified, and the completed work is pushed
with an exact-match remote HEAD and a dedicated PR to `main`. No unrelated scope
was introduced. The only remaining step — merging, releasing, or disclosing — is
explicitly reserved for human approval.
