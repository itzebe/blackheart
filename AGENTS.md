# AGENTS.md — working in the BLACKHEART repository

## What this project is

BLACKHEART is a portable OpenHands security-research extension. It contains an attacker-driven
engine (Python, standard library only), specialist sub-agents (Markdown), skills (Markdown),
and a verified toolchain installer. It is used to attempt to *prove* exploitable weaknesses in
**authorized** targets.

## Hard rules for any agent working here

- **Never** run active exploitation against a target that has not passed the authorization gate
  (`blackheart/authz.py`). Passive/unknown assets must be classified before any active test.
- **Never** perform destructive, DoS, credential-theft, or social-engineering testing.
- **Never** commit private evidence, credentials, keys, or tokens. `engagements/**` and
  `evidence/` are git-ignored by design; keep it that way.
- **Never** fabricate findings, outputs, hashes, or evidence. A failing test is a hypothesis,
  not a vulnerability, until it passes every gate in `blackheart/findings.py`.
- Report uncertainty honestly. Say what was verified and what was not.

## Commands

```bash
python3 -m pytest tests/ -v        # regression tests (stdlib only)
blackheart doctor                  # environment report
blackheart tools check             # tool verification table
blackheart new <engagement>        # scaffold a new engagement
bash selftest/functional_verify.sh # functionally verify installed tools
```

## Conventions

- Engine code is **standard-library only** (no third-party runtime imports) so it runs anywhere.
- All paths resolve through `blackheart/paths.py`; never hardcode absolute paths.
- Findings flow: `candidate -> gated -> independently verified -> confirmed`. Severity is never
  inflated to raise a bounty.
- Commit messages: imperative, scoped to one concern.

## Testing

Run `python3 -m pytest tests/ -v` before every commit. The authorization gate has dedicated
regression tests (`tests/test_authz.py`) that must keep passing.
