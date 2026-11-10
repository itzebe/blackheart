# BLACKHEART — adversarial exploit engine

A portable, attacker-driven security-research capability for OpenHands. BLACKHEART does
not stop at inspecting code or summarising possible weaknesses. It generates attacker
objectives, builds multi-step attack chains, executes them in isolated environments,
searches for stateful invariant violations, minimises and reproduces failures, and has an
independent agent try to **disprove** every candidate finding before it can be called
confirmed.

> Don't just identify what might be vulnerable. Attempt to prove how an attacker could break it.

Everything here is free and open source. No paid service, key, or subscription is required.

## What it is made of

| Layer | Contents | Entry point |
|---|---|---|
| **Engine** | Standard-library Python package | `blackheart/` |
| **CLI** | `blackheart`, `blackheart-select` | `bin/` |
| **Skills** | 6 OpenHands skills | `skills/` |
| **Agents** | 12 specialist sub-agents | `agents/` |
| **Toolchain** | 30+ verified free tools | `install/install.sh` |
| **Acceptance** | Real end-to-end checks | `selftest/acceptance.sh` |

## The attack loop

1. **Authorization gate** — classify every asset; only `AUTHORIZED` enters active testing.
2. **Attacker objectives** — `blackheart objectives "<target>"`, tailored to real entry points.
3. **Attack surface** — entry points and trust boundaries.
4. **Attack chains** — `blackheart chains`, then compose real sequences.
5. **Adversarial tests** — Foundry PoCs, malicious mocks, reentrancy/signature/access probes.
6. **Stateful fuzzing** — search for invariant violations; save the seed, minimise, reproduce.
7. **Economic analysis** — quantify profit after costs.
8. **Independent verification** — a separate agent tries to disprove the finding.
9. **Report** — a submission-ready report a human can approve. BLACKHEART never submits.

## The 12 specialist agents

`blackheart-attacker-strategy`, `blackheart-surface`, `blackheart-smart-contract`,
`blackheart-stateful-fuzz`, `blackheart-web-exploit`, `blackheart-api-exploit`,
`blackheart-infrastructure`, `blackheart-mobile`, `blackheart-economic`,
`blackheart-chain`, `blackheart-verifier`, `blackheart-report`.

Agents exchange structured findings. None of them invents its own authorization: every
active step passes through the gate in `blackheart/authz.py`.

## Quick start

```bash
git clone https://github.com/itzebe/blackheart && cd blackheart
./install/install.sh                 # install + functionally verify the free toolchain
python3 -m pytest tests/ -v          # engine regression tests (stdlib only)
bash selftest/acceptance.sh          # end-to-end acceptance tests
bash selftest/functional_verify.sh   # prove each tool finds a planted defect
```

```bash
blackheart doctor                    # environment + toolchain readiness
blackheart authz check <program> <asset>   # fail-closed authorization decision
blackheart objectives "an ERC4626 vault"   # attacker objectives (JSON with --json)
blackheart chains                    # ranked attack-chain hypotheses
blackheart new <engagement>          # scaffold an engagement
blackheart report <eng> finding.json # submission report (CONFIRMED findings only)
```

## Non-negotiable rules

- Only test targets with **current, verified authorization**. The gate is fail-closed.
- Never destructive testing, DoS, credential theft, social engineering, or real user funds.
- Never invent vulnerabilities, outputs, hashes, or evidence. A failing test is a hypothesis.
- Never submit a report or contact a program owner. Prepare; a human decides.
- Never spend money or require a paid service.

See `AGENTS.md` for the rules that bind any agent working in this repository, and
`docs/` for architecture, installation, portability, and toolchain detail.

## License

MIT — see `LICENSE`.
