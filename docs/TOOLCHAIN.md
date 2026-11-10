# Toolchain

`registry/tool-registry.json` is the single source of truth. `install.sh` installs by
`install_via`; `blackheart tools check` reports status; `blackheart tools verify` runs a
functional test per tool.

## How a tool is verified

Presence of an executable is **not** verification. `selftest/functional_verify.sh` exercises
each tool against a real fixture and asserts on real output:

- **forge** builds the fixture and runs a reentrancy PoC (`forge test`).
- **anvil + cast** start a local chain and read a block.
- **slither / aderyn** must flag the fixture's reentrancy.
- **echidna** must falsify a deliberately broken property.
- **halmos** must symbolically verify a plain contract.
- **nmap** scans localhost; **httpx** probes a local target; **nuclei** loads templates.
- **gitleaks** must detect a planted secret; **trivy** scans a directory; **rizin** opens a file.

## Install methods

| `install_via` | Used for | Mechanism |
|---------------|----------|-----------|
| `foundry-release` | forge, cast, anvil | prebuilt `foundry_<pin>_linux_amd64.tar.gz` |
| `github-release` | aderyn, echidna, medusa, nuclei, httpx, subfinder, katana, gitleaks, trivy, osv-scanner, rizin, ffuf, zap | prebuilt asset matched by name for the detected OS/arch |
| `pip` | slither, halmos, semgrep, mythril, wake, checkov, solc-select | isolated venv at `~/.blackheart/venv` |
| `apt` | nmap | system package (optional, needs sudo) |

## Compatibility limitations

- **Aderyn** needs a Foundry project (it fails on a bare `.sol` file).
- **Halmos** rejects forge-std cheatcodes such as `deployCode`; use plain contracts for
  symbolic checks.
- **Echidna/Medusa** need a compiled project with a property/invariant interface.
- **Wake** (`eth-wake`) needs the `solc` it manages; install solc via `solc-select`.
- **Mythril** is legacy and slow; treat as optional.
- **OWASP ZAP** needs a JVM; installed only with `--all` where `java` exists.
- **ItyFuzz** has no stable Linux release asset; install manually if required
  (`cargo install --git https://github.com/fuzzland/ityfuzz`).

## Adding a tool

Add an entry to `registry/tool-registry.json` with `name`, `category`, `required`,
`install_via`, `pin`, `version_cmd`, `functional_test`, and (for releases) `repo` + `asset`.
No script change is needed: the installer and CLI both read the registry.
