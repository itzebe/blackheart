# Hyperliquid Arbitrum bridge harness

Adversarial and property tests for the **real, in-scope** Hyperliquid Arbitrum USDC
bridge (`Bridge2.sol`), compiled verbatim from the fetched source.

- Target repo: `https://github.com/hyperliquid-dex/contracts`
- Pinned revision: `d7e66aa751ffbd19bfd2b90fd5d9a3d8f32d99ee`
- Deployed (legacy Arbitrum bridge): `0x2df1c51e09aecf9cacb7bc98cb1742757f163df7`

## Scope / safety

All tests run in a **local** EVM (chain_id 1337, so the contract's own `block.number`
hook is used). Nothing is broadcast. The optional `fork` profile builds a **local**
read-only Arbitrum fork to confirm the deployed bytecode matches the audited source —
it never sends a transaction.

## Run

```bash
./fetch.sh            # vendors the bridge source + pinned deps (git-ignored, idempotent)
forge test            # adversarial + invariant suites against the real source
forge test --match-contract Bridge2Test        # 15 adversarial tests
forge test --match-contract Bridge2Invariants  # stateful solvency invariants
# deeper fuzz:
FOUNDRY_INVARIANT_RUNS=1000 FOUNDRY_INVARIANT_DEPTH=200 forge test --match-contract Bridge2Invariants
```

`fetch.sh` pins: Hyperliquid contracts `d7e66aa…`, OpenZeppelin `v4.9.6`,
nitro-contracts `v1.2.1`, forge-std `v1.9.6`.

## Layout

```
fetch.sh                 vendor the target source + pinned deps
foundry.toml             src = vendor/src (the real Bridge2.sol), chain_id 1337
remappings.txt           @openzeppelin/…, @arbitrum/nitro-contracts/…
test/MockUSDC.sol        minimal EIP-2612 USDC (only mock in the harness)
test/Bridge2.t.sol       15 adversarial tests (forgery, replay, authz, dispute, permit)
test/Bridge2Invariants.t.sol  stateful handler + solvency invariants
```

## Result

See `../../research/private/hyperliquid/RESEARCH_LEDGER.md`. Current outcome: **FALSIFIED**
— 15/15 adversarial tests pass and 2/2 stateful invariants hold over ~4096 randomized
calls; no exploitable weakness was demonstrated in the audited revision.
