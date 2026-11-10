# Usage

This is the end-to-end workflow. The worked example uses the bundled self-owned fixture
(`fixture-vault`), which is the only target that can be attacked without external
authorization.

## 0. Install

```bash
git clone https://github.com/itzebe/blackheart
cd blackheart
./install.sh
export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$PATH"
```

`install.sh` installs the toolchain, functionally verifies it, bootstraps the Foundry
harness dependency, and wires the skills and agents into `.agents/` and `.openhands/`.
Useful flags:

- `./install.sh --tools-only` — toolchain only
- `./install.sh --no-tools` — wire skills/agents only
- `./install.sh --user` — install into `~/.agents` and `~/.openhands`
- `./install.sh --verify` — verify the toolchain and print the report; install nothing

## 1. Invoke a skill or agent

Skills live in `skills/<name>/SKILL.md` and agents in `agents/<name>.md`. After `install.sh`,
OpenHands discovers them from `.agents/skills/` and `.agents/agents/`. In a conversation,
invoke the master skill to start a campaign:

```
Use the blackheart skill to run an authorization-gated campaign against fixture-vault.
```

The specialist agents are invoked by name: `attacker-strategy`, `attack-surface`,
`smart-contract-exploit`, `stateful-fuzzing`, `web-exploit`, `api-exploit`,
`infrastructure-exploit`, `mobile-security`, `economic-attack`, `exploit-chain`,
`independent-verification`, `evidence-bounty-report`.

## 2. Authorization gate (always first)

```bash
python3 -m blackheart.cli authorize fixture-vault
```

```
allowed: True
checks: [ {program_located: passed}, {program_active: passed}, ... ]
```

A refusal exits non-zero:

```bash
$ python3 -m blackheart.cli authorize some-external-program
AUTHORIZATION REFUSED: active testing refused for 'mystery-contract' ...
$ echo $?
2
```

## 3. Attacker objectives and attack chains

```bash
python3 -m blackheart.cli objectives fixture-vault \
  --solidity blackheart/harness/foundry/src/Vault.sol
python3 -m blackheart.cli chains fixture-vault
```

Objectives are structured records, each with attacker capabilities, preconditions, assets at
risk, entry points, trust boundaries, the expected invariant, a candidate sequence, and a
safe test environment. Chains are multi-operation hypotheses bound to objectives.

## 4. Attack surface

```bash
python3 -m blackheart.cli surface --solidity blackheart/harness/foundry/src/Vault.sol
```

Emits entry points (name, contract, visibility, modifiers, value transfer, external call,
attacker-controlled parameters), trust boundaries, and privileged roles.

## 5. Stateful invariant breaking

```bash
python3 -m blackheart.cli hunt fixture-vault --runs 1000 --steps 30
python3 -m blackheart.cli hunt fixture-vault --runs 1000 --steps 30 --fixed   # differential control
```

The hunt fuzzes random operation sequences, minimises any violating sequence, reproduces it
deterministically from the saved seed, classifies reachability, and emits a regression test.

## 6. Foundry adversarial harness

```bash
cd blackheart/harness/foundry
forge test -vv                                   # exploit PoC + invariant tests
forge test --match-contract VaultExploitTest -vv # the donation-inflation PoC
echidna src/VaultEchidna.sol --contract VaultEchidna --config echidna.yaml
```

Expected: the exploit PoC passes, the fixed-vault invariant passes, the vulnerable-vault
invariant fails with a shrunk counterexample, and Echidna reports the same defect.

## 7. Independent verification

```bash
python3 -m blackheart.cli verify finding.json --gates gates.json
```

Runs the seven quality gates and the eight independent challenges. Any refutation forces
`FALSE_POSITIVE`.

## 8. Report (confirmed findings only)

```bash
python3 -m blackheart.cli report finding.json --out research/private/reports
```

The generator refuses to emit a report for a finding that is not `CONFIRMED`, and refuses if
any referenced evidence artifact fails its recorded SHA-256. Reports are **not** submitted
automatically.

## 9. Toolchain and ledger

```bash
python3 -m blackheart.cli tools                 # verify the toolchain
python3 -m blackheart.cli ledger fixture-vault  # campaign summary
```

## Adding a new program

Copy `blackheart/data/programs/fixture-vault.json`, replace the facts with a *verified*
scope, set `self_owned: false`, and set each mandatory eligibility field honestly. Omit a
field you have not verified — it defaults to `"unknown"` and the gate will refuse active
testing until it is resolved. See `docs/AUTHORIZATION.md`.
