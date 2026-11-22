# FRAX-02 — Frax v3 (frxUSD / sfrxUSD / AMOs)

Status: **WORKING — first pass, no finding yet.**

Channel: same as FRAX-01 (private gist + anonymous contact, no platform, no fee, no
KYC). Scope: all smart contracts deployed by the Frax Deployer. Bounty: lower of
10 % of the exploit or $10 m in FRAX + FXS.

Why this surface: FRAX-01 closed with no finding on Fraxlend, whose money sits on
the *older* of two live builds and whose newest features are switched off. The
newest and largest code in the scope is Frax v3 — frxUSD, sfrxUSD and the AMOs —
and it is where unprivileged value movement is most likely to still exist.

## Surface map (read this pass)

| contract | live address | compiler | note |
|---|---|---|---|
| `FraxAMOMinter` | `0xcf37B62109b537fa0Cb9A90Af4CA72f6fb85E241` | 0.8.6 | mints FRAX/FXS for AMOs; the highest blast radius in the protocol |
| `sfrxUSD` (proxy) | `0xcf62f905562626cfcdd2261162a51fd02fc9c5b6` | — | TransparentUpgradeableProxy |
| `SfrxUSD` (impl) | `0xAad4A1D92053a62cE7a787641d8b4E5883e96700` | 0.8.30 | `SfrxUSD3` → `SfrxUSD2` → `LinearRewardsErc4626_2` |
| AMO addresses (constants.ts snapshot) | aave `0x66635DC1…`, curve `0x72170Cdc…`, convex `0x49ee7527…`, cvx locker `0x7038C406…` | — | may be V2-era; verify live before use |

## What was checked, and what held

**AMOMinter mint/burn.** `mintFraxForAMO` and `mintFxsForAMO` are
`onlyByOwnGov validAMO`; `burnFraxFromAMO`/`burnFxsFromAMO` are `validAMO(msg.sender)`.
`onlyByOwnGov` is `msg.sender == timelock || msg.sender == owner`, and `validAMO`
requires the address to be in the `amos` mapping, which only governance writes via
`addAMO`. There is no unprivileged mint path. Caps (`frax_mint_cap`,
`fxs_mint_cap`, `collat_borrow_cap`, `min_cr`) are all governance-settable and all
checked before any mint.

**AMO-wide access-control sweep.** Every `external`/`public` function in the
`Misc_AMOs` tree was parsed for a missing access modifier. One hit:
`TokenTrackerV2.refreshCR()`, which only copies `IFRAX.global_collateral_ratio()`
into a local `stored_cr` that nothing outside the contract reads. Harmless.

**sfrxUSD pricing.** This is the vault whose `pricePerShare()` is the *sole* input to
`SfrxUsdPriceOracle`, which in turn values collateral for the 95 %-LTV Fraxlend pair
`ffrxUSD(sfrxUSD)-69` (the seam-2 target from FRAX-01). The chain is:

```
pricePerShare() = pricePerShareStored · e^(pricePerShareIncPerSecond · (now − lastSync))
totalAssets()   = pricePerShare() · totalSupply / 1e18
```

- `setAllPricingParams`, `setPricePerShareStored`, `setPricePerShareIncPerSecond` are
  all `_requireSenderIsTimelock()`.
- `sync()` is public but writes `pricePerShareStored = _previewPricePerShare(now)`,
  which is exactly the value it already reports — idempotent, no manipulation.
- `deposit`, `mint`, `withdraw`, `redeem`, `depositWithSignature` all
  `revert MintRedeemsDisabled()`; `preview*` and `max*` return 0. The vault cannot be
  entered or exited through ERC4626.
- Minting is `minter_mint`, `onlyMinters`, and minters are added by the timelock.
- `burn(uint256)` is public and unguarded, but it burns the caller's own shares and
  reduces `totalAssets` by the same value. It destroys value for the burner; it does
  not move any to them, and it does not touch `pricePerShare`, which is what the
  oracle reads.

So the seam-2 oracle input is **governance-controlled and deterministic**. That is a
centralisation statement, not an exploit: the timelock can set any price it likes, and
nothing an unprivileged attacker does changes it.

## Next

1. The AMO implementations themselves — `CurveAMO`, `AaveAMO`, `ConvexAMO`,
   `CvxLockerAMO` — where external calls to third-party protocols create the kind of
   boundary FRAX-01 lacked. Verify the live addresses first; `constants.ts` is a
   snapshot and lists superseded deployments.
2. The frxUSD token and its `EIP3009Module` / `PermitModule` / `SignatureModule`
   (signature paths are a classic unprivileged surface).
3. The v3 RWA and AMO contracts named in the docs but not yet enumerated.
