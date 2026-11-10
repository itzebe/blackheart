---
name: offensive-smart-contract-research
description: Offensive smart-contract security research for EVM/Solidity targets. Use when auditing Solidity/Vyper contracts, hunting access-control, reentrancy, signature, accounting, oracle, upgrade or invariant bugs, writing Foundry PoCs, running Slither/Echidna/Medusa/Halmos/Aderyn, or building a mainnet-fork exploit. Covers scope handling, threat modelling, hypotheses, and evidence standards.
paths:
  - "**/*.sol"
  - "**/foundry.toml"
  - "**/hardhat.config.*"
  - "**/contracts/**"
---

# Offensive Smart-Contract Research

Read `skills/blackheart` (rules) and `policy/AUTHORIZATION_POLICY.md` (gate) first. Nothing here
overrides those.

## Scope

A contract is in scope only at the **chain + address** named in the program brief, and at the
version pinned there (tag/commit). Reading public source is fine; executing against a live
deployment requires the gate to be satisfied. **All exploitation is done on a local fork or a
fresh local chain — never against mainnet.**

## 1. Recon

```bash
# Source (prefer verified source at the exact address/version)
cast code <address> --rpc-url <rpc>            # runtime bytecode
forge inspect <Contract> abi                    # from the repo at the pinned commit
# Fork the target locally
anvil --fork-url <rpc> --fork-block-number <N> --port 8545
```

Map: entry points (external/public), privileged roles (owner/admin/guardian), upgrade mechanism
(proxy pattern, admin), oracles and external calls, token/asset flows, and all state that can
be moved or locked.

## 2. Threat model — write it down before testing

For each entry point record: caller, preconditions, state touched, value at risk, and the
**security property** that must hold (e.g. "only the owner can change the fee", "sum of shares
equals sum of assets", "a signature is valid once per nonce"). A property that can be stated is
a property that can be falsified.

## 3. High-value bug classes

Access control · signature verification (EIP-712/1271, `ecrecover` malleability, domain
separation, chainId/replay) · nonce/replay · authorization bypass · accounting inconsistencies
(shares↔assets, fee-on-transfer, rebasing) · integer/precision (rounding direction, division
before multiply, decimals) · reentrancy (incl. read-only and cross-function) · state-transition
violations · settlement/withdrawal logic · cross-contract trust assumptions · oracle
manipulation (spot vs TWAP, stale/zero answers) · economic attacks (sandwich, donation, first
depositor inflation) · upgrade/initialization flaws (uninitialized proxy, re-init, storage
collision) · incorrect invariant enforcement.

## 4. Tooling

| Tool | Use | Command |
|------|-----|---------|
| forge | build + tests + PoC | `forge test -vvv` |
| cast | on-chain read/sim | `cast call …`, `cast storage …` |
| anvil | local fork | `anvil --fork-url …` |
| slither | static analysis | `slither . --config-file …` |
| aderyn | Rust static analysis | `aderyn .` |
| echidna | property fuzzing | `echidna . --contract C --config e.yaml` |
| medusa | parallel fuzzing | `medusa fuzz` |
| halmos | symbolic (plain contracts) | `halmos --contract C` |
| wake | static + fuzz (Python) | `wake test` |

## 5. PoC discipline (Foundry)

```solidity
function testExploit() public {
    // 1. set up the exact pinned state (fork block / deployed fixture)
    // 2. perform the minimal attacker actions
    // 3. assert the violated property and the concrete impact
    assertGt(attackerProfit, 0, "impact not demonstrated");
}
```

Rules: one hypothesis per test; assert the **impact**, not just the revert; include the
before/after numbers in the output (`-vvvv`); no cheatcodes that fake the outcome. If the
exploit needs a fork, pin the block number in the report.

## 6. Fuzzing / invariant testing

Define invariants that must always hold and let the fuzzer try to break them:

```solidity
function invariant_totalAssetsGeTotalShares() public { assertGe(totalAssets, totalShares); }
```

Halmos rejects forge-std cheatcodes like `deployCode` — use plain contracts for symbolic runs.
Record the exact seed/sequence that produced a counterexample; that sequence is your evidence.

## 7. Evidence to keep

Repo commit + contract address + chain + fork block; the failing test file; raw `forge test`
output; the invariant or property violated; the pre/post balances; and a plain-language impact
statement. Hand to `blackheart-verifier` before writing a report.
