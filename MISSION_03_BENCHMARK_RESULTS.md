# MISSION 03 — BENCHMARK RESULTS (raw, this host, 2026-12-25)

Everything below was executed on this machine. Commands and raw outputs are
reproducible; nothing is estimated. Where a metric was not instrumented it says
so rather than carrying a number.

Host: Python 3.13.15, pytest 9.2.0. Tool versions: semgrep 1.189.0, slither
0.11.3, solc 0.8.26 (repo-pinned, SHA-256 verified by
`toolchain.solc_install`).

---

## B1. Semgrep adapter — Python fixture, through the gated orchestrator

Target: `/tmp/sgrepo2/vuln.py`

```python
import subprocess
def run(u):
    subprocess.call(u, shell=True)
```

Invocation (Python API, inside `authorized_execution(self_test_record(), …)`):

```python
adapters = [get_adapter("semgrep", "/tmp/bh-e2e", config={"config": "p/python"})]
orch = EngineOrchestrator("/tmp/bh-e2e", adapters)
res = orch.run_parallel("/tmp/sgrepo2", workers=2)
```

Raw output:

```
engines: [('semgrep', 'COMPLETED', 1)]
candidates: 1 clusters: 1
 cluster CL-D091E8AC84 high command-injection vuln.py:3 corroborated= False
confirmed: []
```

- Engine state `COMPLETED`; 1 finding; severity `high`; category
  `command-injection`; location `external:vuln.py:3`; **not** confirmed.

## B2. Semgrep CLI behaviour (exit codes and packs)

| Invocation | Exit | Parsed results |
|---|---|---|
| clean file, `--config p/default` | 0 | 0 |
| file with a finding, `--config p/python` | 1 | ≥1 |
| missing directory | 2 | — (failure, not clean) |
| `/tmp/solrepo/contracts`, `--config p/solidity` | 0 | 0 |
| `/tmp/solrepo/contracts`, `--config p/smart-contracts` | 1 | 1 |

The adapter reads only SARIF; exit 1 is *findings*, ≥2 is *failure*. The
`p/solidity` pack yielding 0 is recorded as "no lead for that config", never as
"safe".

## B3. Slither adapter — Solidity reentrancy fixture

Target: `/tmp/solrepo/contracts/Bank.sol` (`withdraw` calls `msg.sender.call`
before zeroing `balances`), `pragma ^0.8.0`.

Raw output (sequential `orch.run`):

```
engine slither COMPLETED findings 3 detail exit 255 (findings reported)
candidates 3
  slither reentrancy high contracts/Bank.sol:6
  slither static-analysis info contracts/Bank.sol:2
  slither static-analysis info contracts/Bank.sol:6
```

- `reentrancy` detected at `external:contracts/Bank.sol:6` (the `withdraw` function).
- Slither exits 255 when findings are reported; the adapter classifies that as
  findings, not failure (state `COMPLETED`).
- The host's `solc 0.9.0` does **not** satisfy `^0.8.0`; the run used the repo's
  own `solc 0.8.26` (installed by `ensure_solc("0.8.26")`). This is the
  compatibility behaviour working, not a workaround.

## B4. Two-engine orchestrated run (cross-engine corroboration)

Slither + Semgrep (`p/smart-contracts`) on the same Solidity tree,
`run_parallel(workers=2)`:

```
engine slither COMPLETED findings 3
engine semgrep COMPLETED findings 1
candidates 4 clusters 4
  CL-BF81AABF02 severity=high cat=reentrancy loc=contracts/Bank.sol:6 sources=['slither'] corroborated=False
  CL-FAB8174F8D severity=info cat=static-analysis loc=contracts/Bank.sol:2 sources=['slither'] corroborated=False
  CL-7AC2E485BB severity=info cat=static-analysis loc=contracts/Bank.sol:6 sources=['slither'] corroborated=False
  CL-54AC9E9894 severity=low cat=static-analysis loc=contracts/Bank.sol:9 sources=['semgrep'] corroborated=False
chains []
confirmed []
```

Interpretation (honest):

- **4 candidates → 4 clusters**: the orchestrator did **not** merge distinct
  defects (no false dedup), and did **not** invent a chain.
- **0 corroborated**: on this fixture the two engines flagged *different*
  defects (Slither: reentrancy; Semgrep: a low rule at line 9). That is the
  correct outcome — corroboration requires the *same* root cause, which is
  exercised separately by the two-engine unit tests (`test_engines.py`).
- **0 confirmed**: neither engine can confirm anything; confirmation needs the
  verification gate + a named reviewer.

## B5. Metrics required by Phase 6

| Metric | Result on this benchmark | Note |
|---|---|---|
| Precision | 1/1 Semgrep Python; Slither's reentrancy is a true positive on a planted fixture | small fixtures, not a population estimate |
| Recall | 1/1 planted Python bug; 1/1 planted Solidity reentrancy | declared fixtures only |
| Safe-control accuracy | **not measured here**; the repository's 165-pair differential corpus is the control suite (`docs/SELF_EVALUATION.md`) | |
| Unique discoveries per engine | Semgrep 1 unique (line 9), Slither 3 unique, 0 shared | B4 |
| Duplicate rate | 0/4 clusters duplicated | B4 |
| Time to first valid exploit | **N/A** — static engines produce no exploit; the repo's fork PoC median is documented `<1 s` in `AGENTS.md` | |
| Execution coverage | adapter states COMPLETED for both; model coverage is a separate ledger (`closure coverage`) | |
| Model completeness | unchanged by this mission; `model-gaps` remains the measure | |
| Independent reproduction rate | not applicable to static output; `verify`/`semantics` own it | |
| Resource consumption | semgrep/slither ran to completion under the default 900 s adapter timeout; per-run wall time was **not instrumented** in this mission | |

## B6. What is NOT a benchmark result

- The two fixtures are minimal and written for this mission; they prove the
  adapters **execute and normalise**, not that BLACKHEART finds bugs unaided.
- No result here was tuned against a held-out set, and none is presented as
  unseen validation. The repository's own benchmark is
  `blackheart benchmark` over `benchmarks/historical/manifest.json`; it was not
  re-run in this mission.

## B7. End-to-end runs on repository fixtures (not a recall estimate)

These are execution proofs, not precision/recall measurements: they show the
whole chain runs on real tools and real code, with the honest verdict attached.

| Command | Result |
|---|---|
| `engines run --target /tmp/sgrepo2 --engines semgrep --options {"semgrep":{"config":"p/python"}}` | `COMPLETED`, `findings=1`, `candidates=1 clusters=1 confirmed=0` |
| `engines run --target harnesses/dvdf/src --engines slither` | `COMPLETED`, `findings=23`, `candidates=23 clusters=19 confirmed=0` |
| `pipeline --source tests/fixtures/solvency --contract VulnerableBank --control-source CONTROL.sol` | `CERTIFIED` → `poc PASS` + `poc-control FAIL` → `REPRODUCED` (scope/authorization undeclared, so **not** CONFIRMED) |
| `hunt --source tests/fixtures/solvency --control-source TWIN.sol --control-contract SafeBank --depth 4` | `candidates=3 certified=3 verified=0 reproduced=3` → `REPRODUCED, NOT YET CONTROLLED` (independent-engine provenance and scope/authorization named as the gaps) |
| `pursue --source tests/fixtures/solvency --rounds 2` | `CERTIFIED_LEAD`, residual `NO_DEPLOYMENT`, ranked next actions |

What this does **not** say: nothing here was scored against a held-out set, and
no number in this document is presented as unseen validation. The repository's
recall instrument remains `blackheart benchmark` over
`benchmarks/historical/manifest.json`.

---

## Round 2 (2026-12-26): CodeQL, measured rather than asserted

Configuration: CodeQL CLI **2.27.7**, `codeql/python-queries` **1.9.2**,
`--build-mode` not used (Python needs none), default suite
`codeql-suites/python-security-extended.qls` (172 queries),
`--format=sarif-latest`, adapter `blackheart/engines/codeql.py`, compatibility
authority `toolchain.enforce.self_test_record()` bound to
`repository="blackheart"`.

| Run | Target | Language | State | Seconds | Findings | Severity split |
|---|---|---|---|---|---|---|
| A | `/tmp/cql_target` (2-line Flask fixture, one real defect) | python | `COMPLETED` | 20.6 | 2 | 1 high (`py/file-not-closed`, `CWE-772`, `external:app.py:6`), 1 low (`py/unused-import`) |
| B | `/tmp/cql_target2` (clean fixture) | python | `COMPLETED` | ~17 | 0 | — |
| C | `blackheart/` (this package, 700+ files) | python | `COMPLETED` | 449.1 | **220** | 19 high / 53 medium / 148 low |
| D | CLI `engines run --target /tmp/cql_target --engines codeql --options '{"codeql":{"license":"open-source"}}'` | python | `COMPLETED` | ~25 | 2 | `candidates=2 clusters=2 confirmed=0` |
| E | same target, no licence declared | python | `UNSUPPORTED` | 0.0 | 0 | nothing extracted, nothing executed |

Run C is the honest scale check, and its top rules are CodeQL's own:
`py/empty-except` (38), `py/implicit-string-concatenation-in-list` (34),
`py/ineffectual-statement` (28), `py/unused-global-variable` (24),
`py/cyclic-import` (19), `py/unused-local-variable` (14),
`py/repeated-import` (11), `py/uninitialized-local-variable` (7). Every one of
the 220 came back with `reproduction_status="not_attempted"`: 220 leads, **0**
confirmations, which is the behaviour the orchestrator is supposed to have.

Category mapping (shared `engines/sarif_rules.py`): 209 `static-analysis`
(rule names a class the table does not), 7 `uninitialized-state`, 2
`information-disclosure`, 1 `ssrf`, 1 `injection`. A rule name the table does not
know is left as `static-analysis` rather than guessed into a class — the same
rule Semgrep follows.

### Unique contribution (what CodeQL adds that the existing engines do not)

| Signal | Found by CodeQL | Found by Semgrep default pack | Found by BLACKHEART's own model |
|---|---|---|---|
| `py/uninitialized-local-variable` (7) | yes (semantic dataflow) | no | no (Python model is a ledger model, not a linter) |
| `py/cyclic-import` / `py/ineffectual-statement` | yes | no | no |
| Solidity state-machine invariants | no (not routed at Solidity) | partial (rules) | **yes** (certifier) |

That is the corroboration claim this mission can defend: CodeQL contributes
**interprocedural Python-level dataflow categories** the rule packs and the
ledger model do not express. It is not a second opinion on the same finding.

### Reproducibility

```
codeql version                                  # 2.27.7
codeql pack list                                 # codeql/python-queries 1.9.2
pytest tests/test_codeql_live.py -m live         # 1 passed in 20.59s
pytest tests/test_codeql_adapter.py              # 13 passed
```

No benchmark case was tuned to make these numbers appear, and none of the
CodeQL runs is used as a recall figure for the *pipeline*: `blackheart benchmark`
over `benchmarks/historical/manifest.json` remains the recall instrument, and its
numbers are unchanged by this round (no pipeline path changed).

---

## Round 3 — per-engine measurement (`engines bench`, 2026-12-26)

`blackheart benchmark` measures the pipeline against historical incidents. This
measures the **individual adapters**, which is a different and smaller question,
over a labelled corpus with patched controls:

```
blackheart engines bench --self-test --repository blackheart \
  --engines slither,semgrep,codeql --codeql-license open-source \
  --out /tmp/bench-final.json
```

| Metric | Value |
|---|---|
| cases | 4 (2 vulnerable + 2 patched controls) |
| engines | slither 0.11.3, semgrep 1.189.0, codeql 2.27.7 |
| raw findings / clusters | 10 / 6 |
| duplicate rate | 0.400 |
| safe-control accuracy | 1.000 (no engine reported the labelled class on either twin) |
| recall | slither 1/1, semgrep 1/1, codeql 1/1 |
| false positives | 0 for all three |
| wrong-class reports (`noise`) | slither 4 (`solc-version`, `low-level-calls`), semgrep 0, codeql 0 |
| unique clusters per engine | slither 3 (its informational reports), semgrep 0, codeql 0 |
| seconds executed | slither 3.69, semgrep 26.56, codeql 45.17 |
| time to first valid finding | recorded per engine in the JSON (`first_hit_seconds`) |

### Case detail (measured, not assumed)

| Case | Class | slither | semgrep | codeql |
|---|---|---|---|---|
| `python-command-injection` | command-injection | not applicable (no Python) | 3 raw → 1 cluster, `command-injection` high | 1, `py/command-line-injection` high |
| `python-command-injection-control` | — | n/a | 0 | 0 |
| `solidity-reentrancy` | reentrancy | `reentrancy-eth` high + `reentrancy-benign` low | 0 of that class | not applicable (no Solidity) |
| `solidity-reentrancy-control` | — | 0 of that class (2 informational) | 0 of that class | n/a |

Two facts worth naming rather than smoothing over:

* **semgrep's `p/smart-contracts` pack does not detect the reentrancy.** Measured
  directly earlier in the mission: 3 `static-analysis` low findings on the
  vulnerable bank, none of them reentrancy, and the same on the patched twin. The
  manifest therefore declares slither — not semgrep — as the engine expected on
  that case; semgrep's Solidity silence is a measured capability limit, recorded
  here rather than hidden by an expectation the engine cannot meet.
* **`unique 3` is not independent discovery.** Those clusters are slither's own
  informational findings on the two Solidity trees. The metric measures what an
  engine adds to the cluster set, and here what it adds is noise — which is why
  `noise` is reported beside `unique` and neither is ever promoted.

### What this is not

Four cases written in this repository, chosen to make each adapter's contribution
visible. It cannot estimate recall on unseen third-party code; the historical
benchmark (`blackheart benchmark`, `benchmarks/historical`) is the population
measure and it measures the pipeline. Configurations, versions and the stored
result (`/tmp/bench-final.json`, shape documented in `engines/bench.py`) are the
raw data for this table.

---

## Round 5 — the corpus widened to four dimensions (2026-12-26)

**This is in-repo data, written for this repository.** It measures whether each
engine and check executes, discriminates its labelled case and stays clean on the
control. It is not a recall estimate on unseen third-party code, and the round-2/3
note above still governs how it may be read.

```
python3 -m blackheart engines bench --self-test --repository blackheart \
  --engines slither,semgrep,codeql,halmos --codeql-license open-source \
  --workdir /tmp/bench-workdir --out research/private/engines/bench-v2.json
```

Corpus `blackheart-in-repo-engine-bench-v2`; manifested at
`benchmarks/engines/manifest.json`; **raw output committed** at
`benchmarks/engines/results/2026-12-26-bench-v2.json` (the corpus is in-repo
fixtures, so the JSON carries nothing private: no absolute paths, no target data),
and copied to the ignored `research/private/engines/bench-v2.json`. Wall clock
129.93 s.

| engine | version | expected | hits | recall | false pos | unique | seconds |
|---|---|---|---|---|---|---|---|
| slither | 0.11.3 | 2 | 2 | 1.0 | 0 | 9 | 7.4 |
| semgrep | 1.189.0 | 1 | 1 | 1.0 | 0 | 0 | 51.1 |
| codeql | 2.27.7 | 1 | 1 | 1.0 | 0 | 0 | 48.2 |
| halmos | 0.3.3 | 1 | 1 | 1.0 | 0 | 1 | 3.84 |
| evm-fuzz (runner) | — | 1 | 1 | 1.0 | 0 | 1 | 0.01 |
| reverse (runner) | — | 1 | 1 | 1.0 | 0 | 1 | 0.07 |
| market-sandbox (runner) | — | 1 | 1 | 1.0 | 0 | 1 | 0.03 |

Totals: **13 cases, 6 controls, 6 controls clean (safe-control accuracy 1.0), 20 raw
findings in 16 clusters, duplicate rate 0.2.** `unique` counts cases an engine was
the only engine to report, which is why a runner's own dimension scores 1: no other
engine runs on runtime code or on a priced scenario at all.

What each dimension actually measured:

| dimension | case | what the engine said |
|---|---|---|
| source, single contract | `solidity-reentrancy` | Slither `reentrancy-eth` on the vulnerable withdraw; control clean |
| source, python | `python-command-injection` | Semgrep + CodeQL both `command-injection`; control clean |
| **cross-contract** | `solidity-cross-contract-delegatecall` | Slither `controlled-delegatecall` on the vault whose strategy anyone may replace; patched (immutable strategy, interface call) clean |
| **symbolic** | `solidity-symbolic-limit-off-by-one` | Halmos `[FAIL] check_never_over_cap` with counterexample `0x65` (101) on the vulnerable limiter; `[PASS]` (2 paths) on the patched one |
| **bytecode-only differential** | `evm-bytecode-divergence` | `differential_fuzz` found a divergence on `withdraw(101)` between the two runtimes; the identical-bytes control found none |
| **bytecode-only recovery** | `reverse-bytecode-only` | `reverse` recovered 3 dispatch entries from code alone, no source and no RPC |
| **economic** | `market-erc4626-first-depositor-donation` | `PROFITABLE`, net +1e19 (the victim's whole deposit); the mature-vault control `UNPROFITABLE`, net −1e19 |

### Measurement notes (kept, not smoothed)

- **Halmos cannot deploy a second contract** through forge-std's `deployCode`, so
  the symbolic case carries its property on the same contract as the target
  (`LimiterCheck`). The earlier external-harness shape is `BLOCKED`, which is the
  adapter's honest state and is pinned by the existing test.
- **A stale `out/` directory makes Halmos test the old file.** The fixture trees
  are kept free of build output; the first attempt measured the *previous*
  revision's bytecode and reported the wrong verdict until `out/` was removed.
- **The economic control is the venue's starting supply**, not a second contract
  implementation. The sandbox models the attack class, not a patched vault, and the
  manifest says so in the case note.
- **Slither reports 12 informational findings across its two cases** (noise,
  carried in the `noise` column), which is why its unique count is 9 rather than 2:
  the extra rows are real Slither results on the benchmark trees, not duplicates of
  the labelled class.

### Round-4 answer to "time to first valid exploit"

Per-engine `first_hit_seconds` is recorded for each hit. It is **not** a
time-to-exploit metric: the corpus inputs are the labelled case, so a low number
says the adapter and the engine are fast, not that a search found a bug quickly.
The search-side numbers live in `docs/SELF_EVALUATION.md` and the `blackheart
benchmark` historical corpus.
