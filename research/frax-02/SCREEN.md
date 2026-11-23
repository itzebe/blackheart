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

## Second pass — the three named items, all worked

### 1. AMOs

**Live addresses verified:** `AaveAMO` `0x66635DC1…` (verified, 0.8.6), `curve_amo`
`0x72170Cdc…` (TransparentUpgradeableProxy), `convex_amo` `0x49ee7527…` (proxy),
`cvx_locker_amo` `0x7038C406…` (`BasicCvxHolder`, 0.8.7). The proxy AMOs need their
implementation read; `constants.ts` lists `curve_amo_impl` `0xC3204838…` and
`convex_amo` impl `0x49f77ddd…` as candidates, unverified against live storage.

**`BasicCvxHolder` read in full (4 061 bytes).** Every value-moving function
(`lock`, `processExpiredLocks`, `processRewards`, `withdrawCvxCrv`, `withdrawTo`,
`execute`) carries `require(msg.sender == operator, "!auth")` *inside the body*, so a
modifier-only sweep flags them as open and they are not. The one function with no
guard at all is `setApprovals()`, which only sets max allowances to three hard-coded
Convex addresses — idempotent, no attacker-chosen target, no value moved.

**Full-tree sweep, corrected for inline guards.** Parsed every state-changing
`external`/`public` function across all 45 non-interface files in the AMO tree and
dropped those with either a modifier or `msg.sender` in the first 400 bytes of the
body. Fifteen remain, every one accounted for:

| hit | why it is not a bug |
|---|---|
| `FraxPool.mint1t1FRAX`, `mintAlgorithmicFRAX`, `mintFractionalFRAX`, `redeem*`, `recollateralizeFRAX`, `buyBackFXS` | Frax v1 pool; permissionless mint/redeem *is* the design, gated by `notMintPaused`/`notRedeemPaused` |
| `refreshCR`, `refreshDrift`, `refreshCollateralRatio` | recompute a stored value from an existing on-chain getter; deterministic, idempotent |
| `TestDriftingReserves.mint`, `.refreshDrift` | test contract |
| `FraxAMOMinter.syncDollarBalances` | see below |

**`syncDollarBalances()` is public and writes the AMO value aggregates.** It loops
over the governance-approved `amos_array`, calls each AMO's `dollarBalances()` view,
and stores the totals. It is deterministic (the same block gives the same answer), it
cannot add an AMO, and minting is separately gated, so calling it cannot create
capacity. One integrity nit: `uint256(int256(frax_val_e18) + correction_offsets…)`
wraps to a huge number if an AMO plus its governance-set offset goes negative. That
corrupts the stored aggregate, not any cap check, and needs a governance-added AMO to
report the negative value.

### 2. frxUSD signature modules

**Typehashes verified against the canonical EIP-3009 strings** (keccak computed with
`blackheart.deployed.keccak256`):

```
MATCH  0x7c7c6cdb…  TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)
MATCH  0xd099cc98…  ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)
MATCH  0x158b0a9e…  CancelAuthorization(address authorizer,bytes32 nonce)
```

**Domain separator** is solmate's `computeDomainSeparator()` — includes
`block.chainid` and `address(this)`. `SfrxUSD3` correctly overrides
`DOMAIN_SEPARATOR()` to recompute it rather than use solmate's
`INITIAL_DOMAIN_SEPARATOR`, which would have been baked with the *implementation*
address at implementation-deploy time and broken every signature through the proxy.
That override is the right call and is easy to get wrong.

**Nonce handling** matches OZ: `__useNonce` returns `nonces[owner]++` inside the hash,
so a failed verification reverts the increment with the rest of the transaction.
`transferWithAuthorization` marks the nonce used *before* `__transfer` (CEI), and
`receiveWithAuthorization` adds the `to == msg.sender` check that blocks front-running.
`from = address(0)` underflows on `balanceOf[0] -= amount`; `from = address(this)`
needs a signature the vault cannot produce.

No defect found in this path.

### 3. RWA contracts

The RWAs page is **policy, not code**: it names FinresPBC (FIP-277) as the off-chain
custodian and states that RWA partners must report custody, broker, banking and trust
arrangements monthly. It contains **no contract addresses**. Whatever on-chain
representation exists is reached through the AMO/stablecoin contracts already covered;
there is no separate RWA contract set to enumerate from the documentation.

## State after the second pass

No finding. Three of the four planned areas are closed. The one genuinely unexplored
surface is the **logic behind the two proxy AMOs** (`curve_amo`, `convex_amo`) and the
**legacy `FraxPool`** if it still holds collateral — those are the only places where an
external call with attacker-shaped input could still exist.
