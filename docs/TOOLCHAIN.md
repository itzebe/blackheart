# Toolchain

BLACKHEART keeps five states strictly distinct, because "a binary exists" is not
"the tool works":

| State | Meaning |
|---|---|
| `installed` | binary present, not yet executed |
| `version_verified` | `--version` ran and returned a version |
| `functional` | the tool actually produced a correct result on a real input |
| `missing` | not present and not installable here |
| `unsupported` | cannot run in this environment |

`python3 -m blackheart tools verify --out registry.json` runs both a version
probe and a functional probe for every tool and writes the registry. A tool is
only reported `functional` when its functional command succeeded **and** its
output contained the expected marker.

## Install

```bash
./install.sh --core    # python package + Foundry only
./install.sh           # everything below
./install.sh --verify  # verify only, no installs
```

The installer is idempotent and non-fatal per tool. Anything it cannot install is
reported, never silently substituted. It uses only free/open sources and never
requires a paid key.

## Tools

| Tool | Category | Install path |
|---|---|---|
| forge / cast / anvil | EVM build, test, chain | foundryup |
| slither | Solidity static analysis | pip |
| echidna | property-based contract fuzzer | prebuilt release |
| medusa | stateful contract fuzzer | prebuilt release |
| halmos | symbolic EVM execution | pip |
| aderyn | Rust Solidity analyzer | prebuilt release |
| mythril | symbolic EVM (isolated venv — pins old `eth-*`) | pip in venv |
| semgrep | multi-language SAST | pip |
| nmap | network/service discovery | apt |
| nuclei | template-based scanner | go install |
| httpx | HTTP probing | go install |
| subfinder | subdomain discovery | go install |
| katana | web crawler | go install |
| solc / solc-select | Solidity compiler + version manager | pip |

## Notes

- **Mythril** needs an isolated venv because it pins old `eth-*` versions that
  conflict with the global site-packages. The registry resolves it via
  `BLACKHEART_MYTHRIL_VENV` (default `~/.blackheart/venvs/mythril`).
- **Go tools** require a Go toolchain; if absent they are reported `missing`
  rather than faked.
- **nmap** needs `sudo apt`; without passwordless apt it is reported `missing`.
- Versions are pinned in `install.sh` and `blackheart/tools/__init__.py` where
  practical.
- Nothing here needs an API key or a paid tier. Nuclei templates and katana
  crawling are used only against authorized targets.
