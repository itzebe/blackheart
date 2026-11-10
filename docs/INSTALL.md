# Installation

BLACKHEART is designed to be installed and verified in any OpenHands sandbox with
network access. Everything it needs is free and open source; nothing requires a paid
account, key, or subscription.

## One command

```bash
git clone https://github.com/itzebe/blackheart && cd blackheart
./install/install.sh
```

`install/install.sh` is **idempotent** — re-running it only installs what is missing —
and it ends by verifying every tool with a functional workload (`blackheart tools check
--deep`). Flags:

| flag | effect |
|---|---|
| `--tools-only` | install the toolchain, skip OpenHands extension wiring |
| `--plugin-only` | wire skills/agents only |
| `--verify-only` | verify what is already installed |

The installer logs to `.blackheart-state/logs/install.log`.

## What it installs

- **Foundry** (`forge`, `cast`, `anvil`) via `foundryup`.
- **Go** (pinned) and Go tools: `medusa`, `nuclei`, `httpx` (as `httpx-pd`),
  `subfinder`, `katana`, `ffuf`, `gitleaks`.
- **Release binaries**: `echidna`, `aderyn`, `trivy`, OWASP `ZAP`.
- **Python tools**: `slither`, `halmos`, `semgrep`, `mythril`, `checkov`, `solc-select`,
  `pipx`.
- **solc** via `solc-select`, plus a `~/.solcx` seed so `myth analyze` works offline.

## PATH

The installer links everything into `~/.local/bin` (plus `~/.foundry/bin`,
`~/.local/go/bin`). Add them to your shell:

```bash
export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$HOME/.local/go/bin:$PATH"
```

## Verify

```bash
blackheart tools check --deep        # every tool runs a real workload
bash selftest/functional_verify.sh   # each tool must find a planted defect
python3 -m pytest tests/ -v          # engine regression tests
bash selftest/acceptance.sh          # end-to-end acceptance
```

`functional_verify.sh` is the honest test: a tool is only "functionally verified" when
it produces the expected security signal against a known-broken fixture, not merely
when its binary exists. Run `--no-fuzz` to skip the slow stateful fuzzers.

## OpenHands wiring

The installer copies agents into `~/.agents/agents/` and skills into
`~/.openhands/skills/`, which makes them available in every workspace in the sandbox.
`selftest/discovery.py` asks the running agent-server what it actually exposes and
asserts all 6 skills and 12 agents are visible; it skips cleanly if no server is up.

## Gotchas learned in practice

- **`httpx` collision** — the Python `httpx` library ships a binary named `httpx` that
  shadows ProjectDiscovery's prober. BLACKHEART installs the prober as `httpx-pd`.
- **mythril needs `setuptools<81`** — its `eth` dependency imports `pkg_resources`,
  removed in newer setuptools. The installer pins it and seeds `~/.solcx`.
- **halmos + Foundry 1.x** — dynamic test linking replaces `new` with a `deployCode`
  cheatcode halmos rejects. Set `dynamic_test_linking = false` in the fixture's
  `foundry.toml`. halmos also needs a plain contract (no `forge-std` import) and a
  `receive()` on the test contract when a target sends ether back.
- **aderyn** needs a Foundry project, not a bare `.sol` file.
- **rizin** is not packaged on Debian 13; the registry marks it optional.
