# Portability and the verified toolchain

BLACKHEART is built to run in independent OpenHands sandboxes. Everything it needs is free
and open source; no paid account, subscription, or API key is used.

## Install anywhere

```bash
git clone https://github.com/itzebe/blackheart && cd blackheart
./install.sh
```

`install.sh`:

1. installs Foundry (`forge`, `cast`, `anvil`) via the official installer;
2. installs `slither`, `semgrep`, `solc-select`, `halmos`, `mythril` via `pip --user`;
3. installs `echidna`, `medusa`, `aderyn`, `nuclei`, `httpx`, `subfinder`, `katana` from
   pinned GitHub release binaries;
4. installs `nmap` via `apt-get`;
5. installs `solc 0.8.26` via `solc-select`;
6. bootstraps `forge-std` (pinned clone) for the Foundry harness;
7. **functionally verifies** every tool — running it and checking its real output, not just
   checking that a binary exists;
8. wires the skills and agents into the project (or `--user`).

`./install.sh --verify` performs step 7 alone and writes
`research/public/toolchain/verified-tools.json`.

## Tool states

The verifier distinguishes five states and never reports installation success merely because
a binary exists:

- `functionally_verified` — the binary runs and its output matches the expected marker
- `version_verified` — the binary runs and prints a version, but no functional marker was set
- `installed` — the binary exists but did not run cleanly
- `missing` — the binary is not on `PATH`
- `unsupported` — the tool is paid or otherwise excluded by the zero-cost rule

## Verified toolchain (this environment)

18 tools functionally verified (each executed with its verification command and its output
matched the expected marker; presence alone is not accepted):

| Tool | Category | Version |
| --- | --- | --- |
| forge / cast / anvil | EVM | 1.9.0 |
| solc | EVM | 0.8.26 |
| solc-select | EVM | 0.8.26 (current) |
| slither | static | 0.11.6 |
| semgrep | static | 1.185.0 |
| aderyn | static | 0.6.8 |
| echidna | fuzz | 2.4.0 |
| medusa | fuzz | 1.5.1 |
| halmos | symbolic | 0.3.3 |
| mythril | symbolic | 0.24.8 |
| nmap | network | 7.95 |
| nuclei | web | 3.11.1 |
| httpx | web | 1.12.0 |
| subfinder | recon | 2.17.0 |
| katana | recon | 1.8.0 |
| owasp-zap | web | 2.17.0 |

`owasp-zap` needs a JRE; `install.sh` installs `default-jre-headless` when a JRE is absent,
downloads the pinned `ZAP_2.17.0_Linux.tar.gz`, and links `zap.sh` into `~/.local/bin`.
It is optional for the demonstrated EVM workflow but is verified when present.

## Portability test

Portability was verified by copying the public tree (excluding `.git`, build output, and
`research/private/`) into a fresh directory and running the full workflow there:

- `python3 -m unittest discover -s tests -t .` → 63 tests, OK
- `python3 -m blackheart.cli tools` → 18 functionally verified
- `authorize` → allowed; `objectives` → 15; `hunt` → 5 violations, minimised to 3 ops
- `scripts/bootstrap-foundry.sh` → `forge-std` cloned at a pinned revision
- `forge test` in the copied harness → exploit PoC passes, fixed-vault invariant passes,
  vulnerable-vault invariant fails with a shrunk counterexample

The portability test does **not** claim a machine with no tools installed will work without
running `install.sh`; it verifies that the public tree plus the installer is sufficient and
that no path depends on this specific sandbox.

## Notes and gotchas

- Pip scripts install to `~/.local/bin`, which is not always on `PATH`. Add
  `~/.local/bin` and `~/.foundry/bin` to `PATH`.
- `mythril`'s `eth` dependency imports `pkg_resources`, removed in `setuptools>=81`.
  `install.sh` pins `setuptools<81` for that reason.
- `echidna` and the ProjectDiscovery tools are installed as pinned release binaries; a
  network failure during installation is reported and the tool is left `missing` rather than
  silently substituted.
- `forge-std` is not vendored. Run `scripts/bootstrap-foundry.sh` (or `install.sh`) once
  after cloning.
