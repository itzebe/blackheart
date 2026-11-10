# Toolchain

Every tool in the registry is free and open source and needs no paid key. The registry
is the single source of truth (`blackheart/toolchain.py`); `blackheart tools registry`
prints it as JSON and `blackheart-select --describe "<target>"` picks the relevant
subset.

## States

A tool is reported in exactly one state — installation is never assumed from the
presence of a binary:

| state | meaning |
|---|---|
| `functionally-verified` | the binary ran a real workload successfully |
| `version-verified` | the binary reported a version but the functional probe was not run |
| `installed` | found on PATH, version probe failed |
| `missing` | not found on PATH |
| `unsupported` | present but cannot run in this environment |

`blackheart tools check` reports version; `--deep` runs the functional command.
`selftest/functional_verify.sh` goes further and asserts each analysis tool finds a
planted defect in a fixture.

## Registry by category

- **smart-contract**: forge, cast, anvil, solc, solc-select, slither, echidna, medusa,
  halmos, aderyn, myth.
- **web-api**: semgrep, nuclei, httpx (as `httpx-pd`), subfinder, katana, ffuf, zap.
- **network**: nmap.
- **supply-chain**: gitleaks, trivy.
- **infra**: checkov.
- **reverse-engineer**: rizin (optional).
- **base**: python3, pipx, git, curl, jq, uv, go, cargo, node.

## Functional verification fixtures

| tool | fixture | expected signal |
|---|---|---|
| slither | `selftest/fixtures/reentrant-bank` | `reentrancy-eth` detector fires |
| aderyn | `selftest/fixtures/reentrant-bank` | report produced |
| forge | `selftest/fixtures/reentrant-bank` | reentrancy PoC drains the bank |
| echidna | `selftest/fixtures/invariant-vault` | `echidna_solvent` fails with a sequence |
| medusa | `selftest/fixtures/invariant-vault` | property fails with a call sequence |
| halmos | `selftest/fixtures/invariant-vault` | symbolic counterexample found |
| myth | `selftest/fixtures/reentrant-bank` | reports the reentrancy |
| semgrep | generated | local rule fires on a sink |
| gitleaks | generated | planted secret detected |
| checkov | generated | IaC scan runs |
| trivy | generated | filesystem scan runs |

The fixtures are intentionally vulnerable and exist only to prove the tooling works.
They are never deployed.
