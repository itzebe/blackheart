# BLACKHEART

A portable, attacker-driven security research and exploit-verification toolkit.

BLACKHEART does not stop at static analysis or a list of theoretical weaknesses. It
generates attacker objectives, builds multi-step attack chains, breaks security invariants
with stateful fuzzing, minimises and reproduces counterexamples, has an independent agent
try to disprove each finding, and produces a submission-ready report only for findings that
survive every gate.

## What is here

| Path | Purpose |
| --- | --- |
| `blackheart/` | The engine (Python): authorization gate, objectives, chains, surface scanner, stateful fuzzer, verifier, report generator, toolchain verifier |
| `blackheart/harness/foundry/` | A real Foundry adversarial harness (vulnerable + fixed vault, exploit PoC, invariant tests, Echidna properties) |
| `skills/` | Five OpenHands skills: `blackheart`, `blackheart-attack-objectives`, `blackheart-stateful-fuzzing`, `blackheart-independent-verification`, `blackheart-bounty-report` |
| `agents/` | Twelve specialist sub-agents (strategy, surface, smart contract, stateful fuzzing, web, API, infrastructure, mobile, economic, chain, verification, report) |
| `install.sh` | Portable installer: tools + skills + agents |
| `scripts/bootstrap-foundry.sh` | Reproducible pinned clone of `forge-std` for the harness |
| `tests/` | 63 unit + integration tests, including authorization-gate and verify/report regression tests |
| `docs/` | Usage, architecture, portability, the authorization model, and the engagement log |

## Quick start

```bash
git clone https://github.com/itzebe/blackheart
cd blackheart
./install.sh                     # install + functionally verify the toolchain, wire skills/agents
export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$PATH"
python3 -m unittest discover -s tests -t .
```

The installer installs only free and open-source tools. No paid account, subscription, or API
key is required. See `docs/PORTABILITY.md` for the verified toolchain.

## The loop, in commands

```bash
# 1. Authorization gate — fails closed for anything not AUTHORIZED.
python3 -m blackheart.cli authorize fixture-vault

# 2. Attacker objectives (generated before reading individual functions).
python3 -m blackheart.cli objectives fixture-vault --solidity blackheart/harness/foundry/src/Vault.sol

# 3. Attack chains — multi-operation hypotheses.
python3 -m blackheart.cli chains fixture-vault

# 4. Stateful invariant breaking: fuzz, minimise, reproduce, classify.
python3 -m blackheart.cli hunt fixture-vault --runs 1000 --steps 30
python3 -m blackheart.cli hunt fixture-vault --runs 1000 --steps 30 --fixed   # differential control

# 5. Independent verification of a candidate finding.
python3 -m blackheart.cli verify finding.json --gates gates.json

# 6. Submission-ready report (only for CONFIRMED findings).
python3 -m blackheart.cli report finding.json --out research/private/reports

# Toolchain and ledger.
python3 -m blackheart.cli tools
python3 -m blackheart.cli ledger fixture-vault
```

## A real counterexample, found by the engine

The bundled fixture is an ERC-4626-style wrapper vault with a genuine, reachable defect
(donation share-price inflation). The stateful fuzzer finds it without being told what to
look for:

```
$ python3 -m blackheart.cli hunt fixture-vault --runs 400 --steps 25
violations_found: 5
invariant: principal_preserved
raw len: 16 -> minimized len: 3
minimized: donate(victim, 889) -> deposit(attacker, 459) -> deposit(victim, 897)
reproducible: True
impact: victim contributed 897 but can redeem 896 (loss 1)
reachable: yes: permissionless ops; donation-then-deposit inflation shape observed
```

The fixed vault survives the identical campaign (`--fixed`, 1000 runs: 0 violations). The
same defect is independently reproduced by the hand-written Foundry PoC and by Echidna.
A fuzz counterexample is **not** a vulnerability by itself — it becomes a candidate only
after minimisation, deterministic reproduction, reachability, and impact, and it becomes
`CONFIRMED` only after the independent verifier fails to refute it.

## Safety

The authorization gate is the safety-critical component. Active testing is permitted only
for assets classified `AUTHORIZED` under a program whose mandatory pre-campaign checks all
pass. Everything else is passive-only or blocked. Production exploitation, denial of
service, data exfiltration, and social engineering are blocked unconditionally. See
`docs/AUTHORIZATION.md`.

Private engagement evidence lives under `research/private/` and is never committed.

## Engagements run with BLACKHEART

BLACKHEART is built to be used, not just described. The first engagement target was the
in-scope Twyne `aave-v3-aToken-wrapper` (Immunefi, active, `maxBounty=$50,000`, `kyc=false`,
PoC required, local-fork-only testing). The priority research question was the Aave
aToken/wrapper-share accounting model.

Result: **no confirmed vulnerability.** Three stateful invariants (shares backed by assets,
sum-of-redeemable bounded by holdings, totalAssets equals supply x Aave rate) held across a
randomised campaign of deposit / depositATokens / redeem / redeemATokens / skim / accrue /
donate operations. Targeted probes falsified donation share-price inflation and interleaved
actor dilution. The wrapper derives its exchange rate from `POOL.getReserveNormalizedIncome`,
never from its own balances, so donation-style attacks do not apply.

One latent robustness gap was recorded honestly: `rebalanceATokens_CV(shares)` does not bound
`shares` by the caller's own wrapper-share balance. It is **not reachable** by an attacker —
only a governance-registered collateral vault may call it, and the production
`AaveV3CollateralVault` always passes its own tracked value — so the finding is classified
`FALSE_POSITIVE`, not a vulnerability. Full evidence and the reasoning are in
`docs/ENGAGEMENTS.md` (private artifacts stay under `research/private/twyne/`).

The authorization gate correctly refuses active testing for Twyne until the researcher's
eligibility and payout feasibility checks are confirmed, even though the program is active
and the asset is in scope.

## Documentation

- `docs/USAGE.md` — full workflow, skill/agent invocation, worked example
- `docs/ARCHITECTURE.md` — components and data flow
- `docs/AUTHORIZATION.md` — the gate, classifications, and how to add a program
- `docs/PORTABILITY.md` — verified toolchain and cross-sandbox portability evidence
- `docs/ENGAGEMENTS.md` — engagement log, including the Twyne aToken-wrapper investigation
