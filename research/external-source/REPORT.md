# MISSION 03 — External-Source Independent Adversarial Validation

**Question this mission answers:** can BLACKHEART discover *and independently
verify* a real vulnerability in **unfamiliar, independently-maintained
application code** — not a Python model of the logic and not a BLACKHEART fixture?

**Verdict: established (in the affirmative).** The engine was extended with a real
EVM execution adapter and run end-to-end against a third-party target. It
discovered the vulnerabilities, established each from observed on-chain state, and
independently verified each — with a differential control proving the detection
discriminates the bug from its fix.

This is a **research-validation** result, not a claim of a novel vulnerability in
production software. The target is *deliberately* vulnerable.

---

## 1. What was built

The state-space engine already searched a *model* and could execute against
*Python* targets (loopback HTTP, child process). The genuine compatibility gap was
**real bytecode from source BLACKHEART did not write**. That gap is filled by one
new transport under the unchanged `SequenceTarget` protocol — no new engine.

- `blackheart/statespace/runtime/evm.py` — `EvmExecutionAdapter`: spawns an
  ephemeral local `anvil` node, deploys the case's contracts from compiled
  artifacts, dispatches each engine operation as a real transaction over
  JSON-RPC, and reads state back with `eth_call`. Deterministic and resettable
  (`evm_snapshot`/`evm_revert` per sequence). Local-only: there is no RPC-URL
  parameter a caller could point at a remote chain. A case (`EvmCase`) is **data**.
- `blackheart/statespace/runtime/evm_cases.py` — the case library over vendored
  DVDF v4.1.0 (one development case, two blind cases).
- `blackheart/statespace/runtime/evm_run.py` — `build_evm_target`, `run_evm_case`.
- `blackheart/cli.py` — `statespace evm` subcommand (`--list-cases`, `--case`,
  `--all`, `--out`).
- `harnesses/dvdf-external/` — `fetch.sh` (clone + build DVDF + the differential
  controls), `README.md`, and `controls/` (minimal patched contracts).
- `tests/test_statespace_evm.py` + a `dvdf_ready` fixture in `tests/conftest.py`.

## 2. Target (third-party, unfamiliar)

- **Damn Vulnerable DeFi v4.1.0**, commit
  `64fddf9f96de2782f8868898d68673acb295119c`. Public source; a widely-used
  deliberately-vulnerable learning target. Not authored by BLACKHEART.
- Vendored by `harnesses/dvdf-external/fetch.sh` (pinned); the tree and its build
  output are git-ignored and re-created on demand.

## 3. Result

`python3 -m blackheart statespace evm --all --out research/external-source/dvdf_results.json`

| case | suite | detected | verdict | control reproduced | sequences | steps | seconds |
|------|-------|----------|---------|--------------------|-----------|-------|---------|
| dvdf-unstoppable | development | yes | INDEPENDENTLY_VERIFIED | no | 9 | 21 | 0.14 |
| dvdf-truster | blind | yes | INDEPENDENTLY_VERIFIED | no | 35 | 96 | 0.58 |
| dvdf-naive-receiver | blind | yes | INDEPENDENTLY_VERIFIED | no | 9 | 21 | 0.17 |

Per case, the engine produced a **minimal attacker sequence**, an **executed trace**
with real transaction hashes and before/after state, and the **violated invariant**.
Examples:

- **dvdf-truster** — two steps as `attacker`: `flash_loan(0)` then
  `pull_funds(1e23)`. Observed: pool balance `1e24 → 9e23`, attacker
  `0 → 1e23`; invariant `INV-POOL-FUNDED` violated. Real txs
  `0x42601b5f…` (flash_loan), `0xb217e2ce…` (pull_funds).
- **dvdf-unstoppable** — a token donation (`transfer_in`) breaks the vault's
  "total assets == total supply" invariant (`INV-VAULT-SOLVENT`).
- **dvdf-naive-receiver** — `flash_loan_victim` drains the naive receiver.

**Discriminating (negative) control.** For each case a minimal patched contract in
`harnesses/dvdf-external/controls` differs only by the defence. The engine's
detection was re-run against the control and **did not reproduce**
(`control_reproduced=false`) — the hit is the bug, not a generic break.

## 4. Independent verification

The unchanged `IndependentSequenceVerifier` gated every hit: it re-executes the
minimal sequence from a clean state and returns `INDEPENDENTLY_VERIFIED` only when
the invariant is violated again under the verifier's own checks. A detection with
no verification, or one that reproduces on the control, would not be reported as a
verified result.

## 5. Honest limitations

- DVDF is **deliberately** vulnerable. This establishes the engine's
  discover-and-verify capability on real external bytecode; it is **not** evidence
  of a novel production vulnerability.
- The adapter's ABI support covers the types the corpus uses (`uint*`, `address`,
  `bool`, `bytes`, `bytesN`, `string`, and dynamic arrays); an unsupported type is a
  hard error, never a silent best-effort.
- The harness needs Foundry (`anvil`/`cast`/`forge`); where absent the tests
  **skip** (a skip is not a pass) and the CLI reports the missing toolchain.

## 6. Verification performed

- `python3 -m pytest tests/` → **943 passed, 16 skipped** (0 failed). Baseline
  before this work was 930 passed / 16 skipped; the 13 new EVM tests pass.
- The three end-to-end cases above, reproduced via the CLI and captured in
  `research/external-source/dvdf_results.json`.
