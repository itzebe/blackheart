# OLYMPUS-V3-01 — Verified attack surface

Repo: `OlympusDAO/olympus-v3`, branch `develop`, commit `19ce2deea233f5521f674ae7e0028986c285bba9`
(2026-11-16, "Merge pull request #358 … deps/security-doctor"). Working tree clean except
`soldeer.lock` (dependency install artifact; no source modified).

Bounty: Immunefi, max $3,333,333, live since 2022-01-06, last updated 2026-11-20. PoC required.
Free to submit (Immunefi).

## Deployment identity (verified, not assumed)

| Contract | Deployed (Ethereum) | Verification |
|---|---|---|
| MonoCooler | `0xdb591Ea2e5Db886dA872654D58f6cc584b68e7cC` | Sourcify `match`; deployed source **byte-identical** to repo `src/policies/cooler/MonoCooler.sol` |
| DepositRedemptionVault | verified via Sourcify | `match`; deployed source differs from repo only by an unused import (`SafeCast`) being live |
| CoolerLtvOracle | `0x9ee9f0c2e91E4f6B195B988a9e6e19efcf91e8dc` | Sourcify `match`; source diff = unused-import lines only |

Deployed compiler profile: solc `0.8.15+commit.e14f2714`, optimizer `runs=10000`, `evmVersion=london`.
The repo builds `0.8.36`/`prague`, which fully explains the ~4 KB runtime bytecode delta
(local 19318 B vs chain 23316 B for MonoCooler). The delta is a compiler artifact, **not** a
logic divergence — confirmed by the Sourcify source match.

## Verified dependency / trust map

```
User ──► ConvertibleDepositAuctioneer ──► ConvertibleDepositFacility ──► DepositManager ──► BaseAssetManager ──► ERC4626 vault
                │                              │                            │
                │                              └──► OlympusDepositPositionManager (NFT position claim)
                │                              └──► ReceiptTokenManager (ERC6909 + wrapped ERC20 claim)
                │
                └──► LimitOrders ──► sUSDS/USDS

User ──► DepositRedemptionVault ──► DepositFacility.handleCommit / handleBorrow
                                 └──► ReceiptTokenManager (pulls receipt tokens as collateral)

User ──► MonoCooler ──► CoolerLtvOracle (OLTV/LLTV)
                    ──► CoolerTreasuryBorrower ──► TRSRY ──► sUSDS
                    ──► DLGTE (OlympusGovDelegation) ──► DelegateEscrow (holds gOHM)
```

## Trust boundaries and privilege gates (verified in source)

- **Value-moving externals are all `permissioned` / role-gated.** `DepositManager.withdraw`,
  `claimYield`, `borrowingWithdraw` require `ROLE_DEPOSIT_OPERATOR`; `setRemainingDeposit`
  requires `permissioned` **and** `onlyPositionOperator`; `ReceiptTokenManager.createToken`
  uses `msg.sender` as owner and `mint`/`burn` are `onlyOwner`; `DelegateEscrow` partitions
  `delegations[caller][onBehalfOf]` so only the delegating caller can rescind.
- **Debt custody** is isolated in `CoolerTreasuryBorrower` (`COOLER_ROLE`), storing USDS as
  sUSDS at rest in TRSRY.
- **API surface:** the Olympus indexer OpenAPI (`/tmp/indexer-openapi.json`, 79 paths) exposes
  **GET only**, no `securitySchemes`, no user-owned objects. No IDOR / object-level-auth surface.
- **No `delegatecall`, `selfdestruct`, or `assembly`** in any in-scope contract.

## Invariants identified

1. `_validateOperatorSolvency`: `operatorLiabilities <= depositedSharesInAssets + borrowedAmount`
   after every withdraw / yield claim. Enforced at `DepositManager.sol:353`.
2. `_validateOriginationLtv(newLtv <= maxOriginationLtv)` after every borrow and collateral
   withdrawal (`MonoCooler.sol`).
3. `_maxDebt` rounds **down** (`mulWadDown`) — conservative.
4. `_withdrawAsset` uses `convertToShares` (rounds down) so the vault stays solvent.
5. Position `remainingDeposit` decrement is atomic with receipt-token pull in `startRedemption`.
