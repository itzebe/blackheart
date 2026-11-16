# Pre-merge verification (Mission 05.1)

Independent verification of PR #49 before a human merge decision. This mission
resolved the reported test-total discrepancy, re-validated the exact PR head from a
clean checkout, found and fixed one latent test-hygiene defect, and documented the
CI limitation. Verification-only scope; no engine, feature or target was changed.

## 1. Verified repository, branch, PR and commits

| | |
|---|---|
| Repository | `https://github.com/itzebe/blackheart` (remote `origin`, verified `git remote -v`) |
| Authenticated as | `itzebe` (`gh auth status`, HTTPS) |
| Working copy | `/workspace/project/blackheart`; working tree clean; not a shallow clone |
| Branch | `feat/blackheart-mission04-validation` |
| Reported validated commit | `ef1459c` (Mission 05 final report commit) |
| Reported branch tip | `d67058c` |
| **Code-fix commit (this mission)** | `e3a29f606b15fac0b1b9d53cdac819dfbfc4edf6` |
| **Validated code state** | `e3a29f6` — all test/fix changes; later commits in this mission are documentation only |
| Branch tip | see `git ls-remote origin refs/heads/feat/blackheart-mission04-validation` (this report's own commits advance it) |
| Target | `main` @ `60123567c98d0ff84a6766adf99484b87e48e559` — **unchanged** (verified `git ls-remote origin refs/heads/main`) |
| Fast-forward | yes — `git merge-base HEAD origin/main` == `origin/main`; 0 commits behind |
| Commits ahead of `main` | 12 before this mission; +2 mission commits (1 code/test, 1 docs) |

**PR #49:** state `OPEN`, draft, base `main`, head `feat/blackheart-mission04-validation`,
`mergeable=MERGEABLE`, `mergeStateStatus=CLEAN`, no review decision yet, **no CI
checks** (§6). It contains the Mission 04 work (commit
`b542356` and earlier) plus the Mission 05 work (`6e7db82`, `ef1459c`, doc commits).

**PR #47:** untouched — state `OPEN`, draft, head `feat/blackheart-adversarial-state-machine`
@ `f24d754c5bdef685f8d9ee583e37397cb0d69edd`. That head is an **ancestor** of our
branch (`git merge-base --is-ancestor f24d754 HEAD` → true), so our branch is
strictly ahead; PR #47 is not superseded by this branch's content.

## 2. Exact explanation for the two-test discrepancy

**Resolved and demonstrated (not guessed).**

The two environments were never comparable at face value: the "clean checkout"
figure (998) was taken at commit **`b542356`**, while the "primary repository"
figure (1000) was taken later. Proven by collection diff:

| Commit | Node IDs collected (`--collect-only`) |
|---|---|
| `b542356` | **1012** |
| HEAD (`d67058c`/`e3a29f6`) | **1014** (1015 after this mission's +1 gate test) |

`diff` of the two collected node-ID lists is **exactly two lines**, both the new
pin test:

```
tests/test_statespace_evm_security.py::test_fetch_script_pins_and_enforces_the_exact_revision[dvdf-external-…-64fddf9f…]
tests/test_statespace_evm_security.py::test_fetch_script_pins_and_enforces_the_exact_revision[ethernaut-external-…-d05643a4…]
```

Those two tests were added in `6e7db82`, **after** the clean-checkout run at
`b542356`. Therefore `998 (clean @ b542356) + 2 (new pin tests) = 1000 (primary @
later commit)` — the arithmetic reconciles exactly. **This is a stale-reference
artifact of comparing two different commits, not a defect.**

A second, genuine defect was found while reproducing both environments (see §9):
in a **bare** checkout (external harness not built) the test suite **failed** rather
than skipping, because one provenance test lacked a harness guard. That produced a
`1 failed` result on a bare checkout — an important, previously unreported finding.

### Collection vs execution accounting (reconciled)

- `pytest --collect-only` lists **1015** node IDs at the fixed HEAD, but the run's
  `<testsuite tests="…">` reports **1017**. The 2-test gap is the two modules that
  are **skipped at import** (`tests/test_gha.py`, `tests/test_gha_bench.py`, both
  `pytest.importorskip("yaml")`, and `PyYAML` is not installed): import-skipped
  modules appear in the run's count but not in `--collect-only` output.
- Identity check: `1015 collected + 2 import-skipped = 1017 = 1001 passed + 16 skipped`. ✓

## 3. Environment comparison

Both environments were run with the **same** interpreter, dependency versions, OS
and command:

| | |
|---|---|
| Python | 3.13.15 (`/usr/local/bin/python3`) |
| pytest | 9.2.0 |
| OS | Debian GNU/Linux 13 (trixie), Linux 6.8.0 x86_64 |
| Foundry | 1.9.0 (`forge`/`anvil`/`cast` at `/home/openhands/.foundry/bin`) |
| Command | `python3 -m pytest tests/ -o addopts="" -p no:cacheprovider -q` |

`pyproject.toml` configures `testpaths=["tests"]`, `addopts="-q"`, one marker
(`slow`). No `conftest`-level deselection, no `-m` filter, no environment variable
affects collection of the differing tests. The only environment-dependent factor is
the presence of the git-ignored external harnesses (`harnesses/*/vendor/`), which
gates node-backed rows via the `dvdf_ready`/`ethernaut_ready` fixtures.

## 4. Clean-checkout test results

Fresh disposable worktree at the exact PR head, documented `fetch.sh` only:

| Step | Result |
|---|---|
| `git worktree add --detach /tmp/bh-clean2 e3a29f6` | HEAD = `e3a29f6…`; `vendor/` absent |
| **Bare** run (no harness) | **975 passed, 42 skipped, 0 failed** (was `1 failed` before the §9 fix) |
| `harnesses/dvdf-external/fetch.sh` | ready, pin `v4.1.0` |
| `harnesses/ethernaut-external/fetch.sh` | ready, pin `d05643a4…` |
| Worktree after restore | **clean**; `git ls-files --others --exclude-standard` empty |
| External-EVM subset | **69 passed, 0 skipped** (execute, not skip) |
| **Full suite (harnesses restored)** | **1001 passed, 16 skipped, 0 failed** |

Primary repository at the same head: **1001 passed, 16 skipped, 0 failed**. The two
now produce **identical** JUnit summaries: `tests="1017" skipped="16" failures="0" errors="0"`.

All 16 skips are environment-gated and name their reason (`-rs`), e.g. `harness
forge-std missing`, `echidna not installed`, `could not import 'yaml'`, `set
BLACKHEART_LIVE_YOU=1 and YDC_API_KEY …`. None is a Mission 04/05 EVM test; those ran.

## 5. Exact harness revisions

| Harness | Repository | Expected | Observed (`git rev-parse HEAD`) |
|---|---|---|---|
| DVDF | `github.com/tinchoabbate/damn-vulnerable-defi` | `64fddf9f96de2782f8868898d68673acb295119c` (tag `v4.1.0`) | **match** |
| Ethernaut | `github.com/OpenZeppelin/ethernaut` | `d05643a40aa98c45d66247c69ffceab8f44dd8cb` | **match** |

Both scripts check out and verify the exact commit and fail closed on drift (DVDF
hardened in Mission 05; a regression test asserts both).

## 6. CI status and limitations

- `gh pr checks 49` → **"no checks reported"**. `gh api repos/itzebe/blackheart`
  shows the `main` default branch; the repo has **no `.github/workflows/` at all**.
- `git log --all -- .github/workflows` → **empty**: this repository has **never**
  contained a CI workflow. The absence is an **existing configuration limitation**,
  not a regression introduced by this branch, and not a failing check.
- **Local verification is complete and reproducible** (§4). **GitHub-hosted CI
  verification does not exist**, so none is claimed.
- Recommendation (smallest justified action, **not performed here**): if hosted CI is
  wanted, add a single minimal workflow that runs `pip install -e . pytest` and
  `python3 -m pytest tests/` on `ubuntu-latest` — it needs **no secrets, no paid
  runners, no external services**, and the external-EVM tests will simply skip
  without Foundry. This is a **separate, human-approved** decision; no workflow was
  added because it is outside this verification-only mission and the standing
  instruction is to add no expansive CI architecture and no echo-only checks.

## 7. Regression-test results (7 required areas)

| # | Property | Test | Result |
|---|---|---|---|
| 1 | Verifier closes every target it constructs | `test_statespace.py::test_verifier_closes_every_target_it_constructs` | pass |
| 2 | Anvil startup is idempotent | `test_statespace_evm_security.py::test_redundant_load_does_not_spawn_a_second_node` | pass |
| 3 | Close clears impersonation state | `test_statespace_evm_security.py::test_raw_address_actor_is_re_impersonated_after_reload` | pass |
| 4 | Snapshot/reset invariants preserved | `test_statespace_evm_adapter_correctness.py::test_reset_restores_exact_clean_state` (×5) | pass |
| 5 | Missing snapshot reads handled | `test_statespace_evm_adapter_correctness.py::test_invariant_holds_on_missing_reads` (×5) | pass |
| 6 | Fetch scripts enforce exact pins | `test_statespace_evm_security.py::test_fetch_script_pins_and_enforces_the_exact_revision` (×2) | pass |
| 7 | Scope/authz/trust boundaries fail closed | `test_statespace_evm_security.py::test_scope_*`, `test_lo…` (×7) | pass |

The combined regression subset: **44 passed, 0 failed**.

## 8. Resource-cleanup results

Measured with `ps -eo stat,comm` (a defunct/zombie process is state `Z`):

| Point | Live `anvil` | Defunct `anvil` |
|---|---|---|
| Before the regression subset | 0 | 0 |
| After the regression subset | 0 | 0 |
| After the full suite (primary repo) | 0 | 0 |
| After the full suite (clean checkout) | 0 | 0 |

No `anvil`, `forge` or `cast` process remains. The temporary worktrees
(`/tmp/bh-clean2`, `/tmp/bh-b542356`, `/tmp/bh-bare-head`) were removed and
`git worktree prune` run.

## 9. Correction made and its regression test

**Defect (real, latent):** `tests/test_statespace_evm_benchmark.py::test_native_test_note_is_provenance_only`
had **no harness guard**. `native_test_result()` returns a *diagnostic* dict (not
`None`) when the upstream tree is absent — `{"note": "upstream tree not present: … (run
the harness fetch)"}` — so the assertion `"provenance" in res["note"]` **failed** on a
bare checkout, contradicting the module's own docstring ("node-backed rows skip when
the harness is not built"). Effect: a clean checkout showed `1 failed, 972 passed,
41 skipped` where the primary repo showed a pass — exactly the kind of divergence this
mission was asked to investigate.

**Smallest necessary correction (commit `e3a29f6`):** the test now takes the
`dvdf_ready`/`ethernaut_ready` fixtures, asserts the provenance note only for mapped
cases whose harness is built, and skips when none is available. No other test or
configuration was changed; no assertion was weakened for a case that can run.

**Causal regression test:** `test_mapped_case_gate_tracks_harness_readiness` locks the
readiness gate (`_mapped_harness_ready`) so a bare checkout skips rather than fails,
including the cross-target case (a ready DVDF harness must not make an Ethernaut row
assertable, and vice versa).

Verified both directions: bare checkout → **skip** (no fail); harness present →
**pass with the assertion exercised** (confirmed `PASSED`, not `SKIPPED`).

## 10. Remaining risks and limitations

- Both external targets are **deliberately vulnerable** third-party CTFs. A hit is a
  **capability** result — the unchanged engine works on unfamiliar external bytecode —
  **not** a production vulnerability and never a disclosure. Uniform random fuzzing is
  competitive on these toy-sized spaces; no superiority is claimed.
- **No GitHub-hosted CI exists** (§6); verification is local and reproducible only.
- 16 tests skip without their optional prerequisites (Foundry sub-tooling, unfetched
  optional harnesses, `PyYAML`, live You.com key); a skip is not a pass.
- 59 pre-existing repo-wide `ruff --select F,E9` findings remain in untouched files
  (not the project's quality bar); the touched file is clean.
- Merging, releasing, and any external disclosure remain **human-approval** items.

## 11. Readiness verdict

**VERIFIED — READY WITH DOCUMENTED CI LIMITATION.**

The two-test discrepancy has an evidence-supported explanation (a stale-reference
comparison across two commits: `998 + 2 new pin tests = 1000`), the exact code
commit `e3a29f6` was independently validated from a clean checkout with harnesses
restored at their exact pins (primary repo and clean checkout now identical: **1001
passed, 16 skipped, 0 failed**; JUnit `tests=1017 skipped=16 failures=0 errors=0`),
the one latent defect found was fixed with a causal regression test, all seven
regression areas pass, and no `anvil` process leaks. The only outstanding item is
the **absence of hosted CI**, which is an existing repository configuration
limitation, not a failure — hence "READY WITH DOCUMENTED CI LIMITATION" rather than
an unqualified ready. No merge, release or disclosure was performed.
