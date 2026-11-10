# Portability

BLACKHEART must work in any OpenHands environment and must never depend on a specific sandbox,
conversation, fixed home directory, or machine.

## Design rules

- **No sandbox/conversation IDs anywhere.** Nothing references a sandbox or conversation.
- **No fixed home path.** `BLACKHEART_HOME` defaults to `~/.blackheart` and is overridable.
- **Self-contained payload.** Skills, agents, policy, registry, docs and scripts live in the
  repository and are copied into `BLACKHEART_HOME` at install time.
- **Discovery by convention.** Skills and agents are placed in the OpenHands discovery
  directories; no registration API is required.
- **Recoverable state.** The sanitized ledger is committed. Private evidence is not, by design.

## Recovering a lost environment

```bash
git clone https://github.com/itzebe/blackheart.git
cd blackheart
./install.sh
blackheart doctor
```

This rebuilds skills, agents, CLI and toolchain. Research continuity comes from the committed
ledger plus whatever private evidence was backed up separately.

## Installing under a different prefix

```bash
BLACKHEART_HOME=/opt/blackheart ./install.sh
```

`bin/blackheart` and `scripts/lib.sh` resolve `lib.sh` and the registry from
`BLACKHEART_HOME` first, then from the repository, so a repo checkout works even before install.

## Verifying portability

1. Install in a fresh shell/container: `./install.sh`.
2. `blackheart doctor` — paths, discovery dirs, skills/agents counts.
3. `blackheart tools check` and `blackheart tools verify`.
4. `bash selftest/acceptance.sh`.
5. Optionally `./uninstall.sh --dry-run` then `./uninstall.sh` and confirm only managed files
   were touched.

## What is intentionally not portable

- Installed system packages (`nmap` via apt) belong to the host, not BLACKHEART.
- Private evidence is deliberately not stored in the public repository.
- Any network-egress restrictions of a given environment apply (tools that download templates
  or corpora need egress).
