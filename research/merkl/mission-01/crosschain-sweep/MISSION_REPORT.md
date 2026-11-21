# MERKL-CROSSCHAIN-SWEEP-01 — Token-wrapper sweep beyond the original 7 chains

**Mission:** MERKL-01 (follow-up) · **Date:** 2026-11-19/20 · **Verdict: NO QUALIFYING FINDING**

Read-only `eth_call` / `eth_getLogs` / public Merkl API throughout. Nothing was broadcast,
signed, or submitted. No third-party data was modified.

---

## 1. Why this sweep existed

The prior MERKL-01 mission (commit `cd98806`, branch `feat/blackheart-sky-agent-stack-01`)
audited Merkl but enumerated token wrappers on only **7 chains**. Merkl's API advertises
**72 chains**. Token wrappers are the one component whose address set cannot be derived from
source — each wrapper is a separately deployed proxy — so a 7-of-72 sweep leaves a genuine
blind spot. This follow-up closes it.

## 2. Method

1. Enumerated all chains from `GET /v4/chains` → **72 chains**.
2. Enumerated every token per chain from `GET /v4/tokens?chainId=X&page=N&items=100`
   → **24,212 tokens**; 86 non-EVM/malformed entries filtered → **24,126** valid EVM addresses.
3. Resolved a working RPC per chain: **59 of 72 swept**. The 13 not swept are Stellar and Sui
   (non-EVM), nine chains with no reachable public RPC (Polygon zkEVM, Skale, Corn, Fluent,
   Citrea, Ethereal, Gensyn, Nibiru, Blast), and Kaia + XDC whose public RPC rejected Multicall3.
4. Swept `isTokenWrapper()` (`0x2587c501`) over every token with **Multicall3 `aggregate3`**
   (`0xca11bde05977b3631167028862be2a173976ca11`), 250 calls per batch, retry with backoff.
   Ethereum needed 50-call chunks (6,088 tokens); a 250-target batch was rejected mid-run, so
   the chain was re-swept separately rather than accepted as zero.
5. For every hit: resolved the EIP-1967 implementation slot, fingerprinted the **implementation**
   (not the proxy), and computed solvency authoritatively.

### A measurement trap that had to be fixed twice

Two false starts, both caught before any conclusion:

- **Rate-limit false negatives.** `eth.drpc.org` returns HTTP 429 on large batches. The first
  sweep swallowed the exception and reported **0 wrappers on Ethereum** — where three were
  already known. Fixed with retry/backoff and hard failure on an exhausted batch.
- **Proxy-vs-implementation reads.** The wrappers are 170-byte ERC-1967 proxies. Probing the
  proxy address for `holder()` / `claimFeeRate()` reads the proxy, not the logic. Every
  fingerprint was re-run against the resolved implementation.

## 3. Result — 14 live wrappers across 7 chains

| Chain | Address | Symbol | Generation | Solvent |
|---|---|---|---|---|
| Ethereum | `0x8A5A5DE9…A8EC` | mtwCARROT | deprecated pull | ✅ |
| Ethereum | `0xf58C9E2e…5820` | mtwSOON | deprecated pull | ✅ (0 supply) |
| Ethereum | `0x6a9F585e…7385` | mtwaglaMerkl | deprecated pull | ✅ exact |
| Ethereum | `0xf16373CC…B0Db` | Vested EDEN | deprecated pull | ✅ exact |
| Ethereum | `0xd34f3e52…3eB5` | mtwRDNT | deprecated pull | ✅ (0 supply) |
| Arbitrum | `0x0f11c614…Cd03` | mtwaglaMerkl | deprecated pull | ✅ exact |
| Arbitrum | `0xAa25D254…1277` | mtwRDNT | deprecated pull | ✅ |
| Base | `0xaBc44F17…9d71` | mtwRDNT | deprecated pull | ✅ |
| Sonic | `0x25ea45D2…39a5` | wSWPx | deprecated pull | ✅ surplus |
| Monad | `0x33E366be…ea98` | Locked APR | deprecated pull | ✅ exact |
| Monad | `0x9B16e658…8b86` | APR | deprecated pull | ✅ exact |
| BNB | `0x1C6F6e2b…4442` | mtwRDNT | deprecated pull | ✅ |
| BNB | `0x147f4163…c52D` | ATWO | deprecated pull | ✅ (0 supply) |
| Robinhood | `0x721f512f…Ecb1` | mdwUSDe | deprecated pull | ✅ (0 supply) |

**Nine of these were not covered by the prior mission** (Sonic, Monad ×2, BNB ×2, Robinhood,
plus the three additional Ethereum wrappers mtwCARROT / mtwSOON / mtwRDNT).

### The new claim-fee code is not deployed

`PublicWrapperBase.sol` and `ClaimFeeTokenWrapperImmutable.sol` exist on Merkl's `main`
(`cdce25d`) and are the only post-audit wrapper logic. They are **not deployed**: not one of the
14 live implementations answers `claimFeeRate()` (`0xcc8efb36`) or `claimFeeRecipient()`
(`0x7c5e62d0`). The tempting "claim-fee" surface is therefore out of scope by non-deployment.

## 4. Solvency — authoritative, not API-derived

The prior mission retracted a finding (F05) for reconciling balances against the API's
`claimed` field, which is stale. This sweep used the method that F05 established: read on-chain
`claimed(user, token).amount` for **every** owed recipient and compare the true residual
obligation against the Distributor's balance.

Totals: 3,599 + 8,000 + 8,000 + 2,687 + 724 + 268 + 228 + 131 + 11 recipients screened.

Across the **14 live wrappers**:

- **9 are funded to the exact wei** — mtwaglaMerkl (ETH), Vested EDEN, mtwaglaMerkl (Arb),
  Locked APR, APR, plus the four with no outstanding obligation (mtwSOON, mtwRDNT on ETH,
  ATWO, mdwUSDe), where obligation and balance are both zero.
- **5 hold a surplus** — mtwCARROT, mtwRDNT (Arb), mtwRDNT (Base), mtwRDNT (BNB), wSWPx.
- **0 shortfalls.**

## 5. The one lead, and why it was refuted

`wSWPx` (Sonic) holds **0 SWPx** against 224,129e18 wrapper supply — a superficially alarming
100 % under-collateralisation. It was refuted on three independent grounds:

1. **It is a pull wrapper, not a vault.** This generation (`PullTokenWrapperTransfer`) transfers
   the underlying from its *own* balance in `_beforeTokenTransfer`; a zero balance is only a
   problem if a claim actually needs to move underlying.
2. **The authoritative obligation is a surplus.** On-chain `claimed()` for all 3,599 recipients:
   owed **221,704.30e18** vs **224,129.30e18** held → **surplus 2,425e18**. Nothing is unfunded.
3. **The claim path does not need it.** The last Distributor→user wSWPx transfer succeeded at
   block **74,032,547**, at a block where the wrapper already held **0 SWPx**. Holding zero
   underlying is demonstrably not a blocker for this variant.

A simulation that "proved" claims revert was discarded: a **1-wei** transfer reverts on every
wrapper, including fully-funded ones, so the revert was an artefact of simulating
`transfer()` directly from the Distributor (the real path is `_claim` → `safeTransfer` →
hook), not evidence of insolvency. **A control that fails on the healthy case invalidates the
test, not the target.**

## 6. Access control — no bypass

Every privileged entrypoint was probed from an unprivileged EOA against all live
implementations: `mint`, `burn`, `setMinter`, `setHolder`, `toggleAllowance`, `recover`,
`recoverETH`, `setAmountToTransfer`, `setClaimFeeRate`, `setClaimFeeRecipient`, `upgradeTo`,
`upgradeToAndCall`. **All revert.** The only attacker-callable function is `setFeeRecipient()`,
which is permissionless by design and merely re-reads `feeRecipient` from
`DistributionCreator` — it grants no capability.

`setAmountToTransfer(uint256)` is self-service only (`amountToTransfer[msg.sender]`) and can
only *reduce* what the caller receives, so it cannot be used against a third party.

## 7. False positives removed

- `0xBB9bc244D798123fDe783fCc1C72d3Bb8C189413` — **The DAO**. Returns `1` for *every* selector
  probed, so `isTokenWrapper()` "matched". Not a Merkl wrapper; excluded by requiring
  `token()`/`distributor()` to resolve to the canonical Merkl Distributor.

## 8. Verdict

**NO QUALIFYING FINDING.** The 14 live wrappers are all fully funded, all access control holds,
and the only new wrapper code is undeployed. This is a *completeness* result: the blind spot is
now closed, and the answer is negative.

## 9. Residual limits (stated honestly)

- 13 of 72 chains could not be swept: Stellar/Sui (non-EVM, no wrapper model); Polygon zkEVM,
  Skale, Corn, Fluent, Citrea, Ethereal, Gensyn, Nibiru, Blast (no reachable public RPC); Kaia
  and XDC (public RPC rejected Multicall3). A wrapper on those chains would not appear here.
- Token enumeration trusts Merkl's `/v4/tokens` registry; a wrapper absent from that registry
  would be missed.
- `eth_getLogs` is unsupported on most of these RPCs; the Sonic history was walked in 49,000-block
  windows on `sonic-rpc.publicnode.com` only.

## 10. Evidence

`evidence/` — `wrapper_hits_all.json`, `eth_wrappers.json`, `wrapper_failures.json`,
`impl_fingerprints.json`, `solvency_rest.json`, `wswpx_final.json`,
`wswpx_transfer_digest.json`, `priv_probe.json`, `all_solv.txt`, `fast_solv.txt`.
Checksums in `../integrity/SHA256SUMS.txt`.
