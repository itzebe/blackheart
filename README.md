# BLACKHEART

A portable, reusable **OpenHands security-research toolkit**: seven reusable skills, eleven
specialist sub-agents, a functionally-verified open-source toolchain, an authorization policy,
and a CLI — packaged so any OpenHands sandbox can become a coordinated security-research team.

> Built for legitimate, authorized security research and bug-bounty work only.
> Read [`policy/AUTHORIZATION_POLICY.md`](policy/AUTHORIZATION_POLICY.md) before using it.

---

## Install

```bash
git clone https://github.com/itzebe/blackheart.git
cd blackheart
./install.sh
source ~/.bashrc        # or open a new shell
blackheart doctor
```

`install.sh` is idempotent. It:

1. copies the toolkit payload to `~/.blackheart` (default; override with `BLACKHEART_HOME`),
2. symlinks the skills into `~/.openhands/skills/` and the agents into `~/.openhands/agents/`
   so **every** OpenHands workspace discovers them,
3. installs the `blackheart` CLI and adds `~/.blackheart/bin` to your shell profile,
4. installs and **functionally verifies** the security toolchain.

Options: `--project` (install into this repo's `.openhands/` instead of `$HOME`),
`--no-tools` (skills/agents/CLI only), `--tools-only`, `--link` (use the repo in place), `--yes`.

Update with `./update.sh`. Remove with `./uninstall.sh` (only removes BLACKHEART-managed files;
see [`docs/INSTALL.md`](docs/INSTALL.md)).

---

## What you get

### Skills (`skills/*/SKILL.md`)

| Skill | Purpose |
|-------|---------|
| `blackheart` | Master skill: rules, the operating loop, discovery, evidence standard, delegation. |
| `offensive-smart-contract-research` | EVM/Solidity hunting: access control, reentrancy, signatures, accounting, oracles, invariants, Foundry PoCs. |
| `web-security-research` | Auth/authz bypass, IDOR, business logic, CSRF, SSRF, injection, file handling. |
| `api-security-research` | BOLA/BFLA, auth weaknesses, mass assignment, races, replay, rate limits. |
| `mobile-security-research` | Insecure storage, session flaws, weak crypto, deep links, WebView, TLS. |
| `infrastructure-cloud-security-research` | Exposure, config, IAM, containers, dependencies. |
| `vulnerability-verification-and-reporting` | Adversarial verification and the 15-section report format. |

### Agents (`agents/*.md`) — 11 specialists

`blackheart-recon` · `blackheart-smart-contract` · `blackheart-web` · `blackheart-api` ·
`blackheart-mobile` · `blackheart-infra` · `blackheart-exploit-dev` · `blackheart-stateful` ·
`blackheart-economic` · `blackheart-reverse-engineer` · `blackheart-verifier`

Each has a role, responsibilities, required tools, methodology, expected outputs, verification
criteria, authorization restrictions, and evidence-based handoff rules. `blackheart-verifier`
is the gate: nothing becomes a report until it independently reproduces the finding.

### Toolchain (`registry/tool-registry.json`)

Foundry (forge/cast/anvil) · Slither · Aderyn · Echidna · Medusa · Halmos · Mythril · Wake ·
solc-select · Semgrep · Nmap · Nuclei · httpx · subfinder · katana · gitleaks · trivy ·
checkov · osv-scanner · rizin · ffuf · OWASP ZAP. The registry is the single source of truth:
`blackheart tools check` reports installed/version, `blackheart tools verify` runs a functional
test per tool. See [`docs/TOOLCHAIN.md`](docs/TOOLCHAIN.md).

### CLI

```bash
blackheart doctor              # environment, paths, skills/agents discoverability
blackheart tools check         # tool status + versions
blackheart tools verify        # functional self-test of the toolchain
blackheart tools list          # registry contents
blackheart new <engagement>    # scaffold a private engagement (authorization gate + dirs)
blackheart report <eng> <slug> # scaffold a 15-section report
blackheart status              # toolkit + ledger summary
```

---

## The rules (non-negotiable)

1. **No money.** Free/open-source only. Never spend without explicit user approval.
2. **Authorization first.** Only assets in a current official brief, with the gate completed
   and evidence recorded. Never assume a domain is authorized.
3. **No destructive testing.** No DoS, no real funds, no production state changes, no
   credential theft, no social engineering.
4. **No real user data.** Never access, retain, or expose others' private data.
5. **No submission without approval.** Prepare reports; the user submits.
6. **Never fabricate.** No invented findings, outputs, screenshots, hashes, or rewards.

Full policy: [`policy/AUTHORIZATION_POLICY.md`](policy/AUTHORIZATION_POLICY.md).

---

## Repository layout

```
blackheart/
├── install.sh / uninstall.sh / update.sh   # lifecycle
├── bin/blackheart                          # CLI
├── scripts/                                # lib.sh + install-tools.sh
├── skills/            (7)                  # reusable skills
├── agents/            (11)                 # specialist sub-agents
├── policy/                                 # authorization policy
├── registry/                               # tool registry (source of truth)
├── config/                                 # env + tool config templates
├── selftest/                               # functional + acceptance tests, config validator
├── tests/fixtures/evm/                     # vulnerable Foundry fixture (reentrancy)
├── research/ledger/                        # sanitized research ledger (committed)
├── research/private/                       # engagement evidence (git-ignored)
└── docs/                                   # install, toolchain, architecture, portability
```

## Verify

```bash
python3 selftest/validate_config.py     # skills/agents structure
bash selftest/functional_verify.sh      # per-tool functional checks
bash selftest/acceptance.sh             # Part C acceptance criteria
```

## License

MIT — see [`LICENSE`](LICENSE).
