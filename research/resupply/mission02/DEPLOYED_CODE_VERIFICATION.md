# DEPLOYED_CODE_VERIFICATION.md

Independent verification that the **deployed** protocol contains the fixes for Finding A and
Finding B, using verified contract source (Sourcify), archive-RPC state, and on-chain events.
All addresses are Ethereum mainnet (chainid 1). Captured 2026-11-18.

---

## 1. Finding A — LiquidationHandler

| Property | Value |
|---|---|
| Registry | `0x10101010E0C3171D894B71B3400668aF311e7D94` (`liquidationHandler()`) |
| Pre-fix handler | `0x88888888c227c36401493Ed9F3e3Dcc3800B2634` |
| Pre-fix `liquidateIncentive()` | `25000000000000000000` (25e18, flat) |
| Fixed handler | `0x63AF37417932581722c7cEeD80Cc803F018949bb` |
| Fixed handler codesize / keccak | `5610` bytes / `0xa46fba5d65eab4b5d91b64940e727fe2bda3597943afb254a3ec2bc897723793` |
| `liquidateIncentiveShareBps()` | `5000` |
| `maxLiquidateIncentive()` | `25000000000000000000` |
| First block where registry returns the fixed handler | `26298727` → **2026-10-29 13:34:23 UTC** |
| Sourcify | `match`; source byte-identical to `origin/main:src/protocol/LiquidationHandler.sol` |

**Interpretation.** The fixed handler computes the liquidator incentive as a *share of the realized
liquidation fee* capped at `maxLiquidateIncentive`. On a bad-debt (zero-fee) liquidation the share is
zero, so no incentive is paid — exactly the behaviour the researcher's remediation PoC observed in
Mission 01. The fix is live on mainnet since 2026-10-29.

## 2. Finding B — RedemptionOperator

| Property | Value |
|---|---|
| Proxy | `0x3F7C15d053Ab332D194D0040815E466d34387E40` (EIP1967Proxy, Sourcify-verified; codesize 89) |
| Impl slot `0x3608…382bbc` (current) | `0x6B7Cde3f1BCeD8E4Cb7150Ba47e20BE71436d8a4` |

### 2.1 Implementation history (verified by binary search on the impl slot)

| Period (blocks) | Implementation | Codesize | keccak(runtime) | Fix-B selectors |
|---|---|---|---|---|
| ≤ 25500000 … | `0x67ba21ea5f989a45311fe21e6ebc75f3f39c6f69` | 13206 | — | none |
| from 25752493 (2026-08-14 09:51:35) | `0x127a94cb41be37e0678029be66c72d38c93a8d2b` | 17570 | `0x292fb61e…1173a2` | none |
| **from 25765504 (2026-08-16 05:24:11)** | **`0x6B7Cde3f…`** | **18258** | **`0x35b5cb78…8e97ff`** | **`convexBooster()`, `totalCollateral()`, `poolInfo(uint256)`** |

The transition at block 25765504 is emitted as the ERC-1967 `Upgraded(address)` event
(`topic0 0xbc7cd75a…`) from the proxy, in tx
`0x86d0ad91245be27579ca487ea888e4b059a444def42971418057c912b7243c25` (Safe
`0xFE11a5…` `execTransaction`, status `1`). The previous transition to `0x127a94cb…` was tx
`0x831b6a8c497082902cafa4126b02ebb895a468ddaa161ba3848e36dfcefa1a41`.

### 2.2 Source verification

- Sourcify reports `0x6B7Cde3f…` as verified with `match`, name `RedemptionOperator`.
- `diff evidence/deployed_operator_impl_RedemptionOperator.sol evidence/fixB_branch_RedemptionOperator.sol`
  → **0 lines** (byte-identical to fix branch `56f62a8`).
- Against the pinned HEAD `bd47cb72`, the deployed source **differs** at the keeper quote:
  deployed uses `_maxRedeemableCollateral(pairAddress, pair)` (reads `convexBooster.poolInfo(pid)`
  → gauge, then `maxRedeem(gauge)`, bounded by `totalCollateral()`), whereas HEAD still uses
  `IERC4626(pair.collateral()).maxRedeem(pairAddress)`.
- `convexBooster()` returns `0xF403C135812408BFbE8713b5A23a04b3D48AAE31` (Convex Booster).

**Interpretation.** The deployed RedemptionOperator already handles Convex-staked collateral, so the
keeper's crvUSD route is functional on the live protocol. The buggy `maxRedeem(pair)` form exists
only in the pinned source snapshot. Fix live since 2026-08-16.

## 3. What is verified vs inferred

- **Verified facts:** addresses, codesizes, runtime keccak, selector presence, storage-slot values,
  event topic0, tx hashes/status/sender, block timestamps, Sourcify `match`, and the byte-identity of
  the deployed impl source to the fix branch.
- **Reasonable inferences:** the Safe `execTransaction` sender is the team's operations multisig
  (the upgrades are coordinated with the team's same-day commits and target the team's proxy).
- **Unresolved:** the *precise date the team first discussed* Finding A/B internally before the fix
  commits. The fix commits are the earliest *public* evidence and are sufficient for the verdict.
