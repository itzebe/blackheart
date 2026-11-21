# MERKL-RESTRICTION-API-01 — Campaign restrictions, API integrity, claim state

**Mission:** MERKL-01 (follow-up 2) · **Date:** 2026-11-21 · **Verdict: NO QUALIFYING FINDING**

Read-only. Unauthenticated public API GETs and `eth_call` only. No writes, no broadcast, no
third-party data modified, no other user's account touched.

---

## 1. Why this pass existed

Merkl pays **Low and Medium**, and Medium explicitly includes *"bypass of campaign restrictions
(blacklists, whitelists)"* and *"incorrect data with financial implications"*. The prior two
passes covered contracts and wrappers; the reward engine and API had only been spot-checked.
This pass attacked those two categories directly, with attribution, on live data.

## 2. Method

- Enumerated **11,819 live campaigns** from `GET /v4/campaigns`, parsed `params.blacklist` and
  `params.whitelist` → **2,052 campaigns use a blacklist, 147 use a whitelist**.
- For each candidate, resolved the **per-campaign attribution** of rewards via
  `GET /v4/users/<addr>/rewards?chainId=N`, matching `breakdowns[].campaignId` (the campaign
  keccak hash) rather than aggregating by reward token. This is the step that prevents the
  F05 error: a token-level total says nothing about *which* campaign paid it.
- Verified Merkle proofs by re-implementing the Distributor's exact algorithm
  (`leaf = keccak256(abi.encode(user, token, amount))`, sorted-pair hashing) and comparing
  against both the API's advertised root and the on-chain `getMerkleRoot()`.
- Compared the API's `claimed` field against on-chain `claimed(user,token).amount`.
- Checked for claims permanently blocked by the `amount - claimed` underflow.

## 3. Results

### 3.1 Merkle proofs verify — 32/32

Re-implemented the contract's proof walk and checked every sampled proof against the on-chain
root. **32/32 verified.** The API's advertised `root` also equals the on-chain
`getMerkleRoot()` exactly (verified on Ethereum `0x20e53977…` and Arbitrum `0x64259146…`).
The claim machinery is internally consistent.

### 3.2 API `claimed` matches on-chain — 24/24

After correcting my own decoder (see §5), **24/24** users matched the on-chain
`claimed(user,token).amount` exactly. No incorrect data with financial implications.

### 3.3 No claim blocked by underflow — 62 sampled, 0 blocked

`Distributor._claim` computes `uint256 toSend = amount - claimed[user][token].amount;` under
Solidity `^0.8.17`, so a tree whose amount falls *below* an already-claimed amount reverts with
`Panic(0x11)` and the user cannot claim at all. Across 62 real users on four high-volume
USDC/USDT pools, `claimed > amount` **never** occurred.

### 3.4 Blacklist enforced — refuted

Campaign `7772424586270261909` (BWLK/UniswapV4, Ethereum) blacklists
`0xd69e65facfF6c6389a794893293179bBE007E63e`, who holds **488.83 BWLK** unclaimed. That looked
like a bypass. It is not:

- The reward's `breakdowns[].campaignId` hash `0xa61805d5…` matches that campaign exactly, so the
  attribution is real — but the amount is **frozen**, not accruing: `delta = 0` across repeated
  samples, and the amount equals what was earned in the **1.78 days** before the blacklist was
  applied (`params.lastOverrideTimestamp = 1785411503`).
- The arithmetic that first looked impossible (488 BWLK in a 1.78-day window when the campaign
  now pays 28.32 BWLK/day) is explained by `distributionMethod: DUTCH_AUCTION` with
  `hasOverrides: true` — the early daily rate was ~275 BWLK/day. Legitimate.

### 3.5 Whitelist "bypass" — all 32 candidates explained by forwarding

32 non-whitelisted addresses appeared to receive rewards from whitelist-only campaigns. Every one
is explained by **reward forwarding**, which is documented behaviour:

- **11** carry the whitelisted address directly in `breakdowns[].reason`
  (e.g. `…_MorphoVaultV2_ERC20_0xE15fcC81118895b67b6647BBd393182dF44E11E0`).
- The remaining **21** are behind whitelisted **Morpho vaults / GMX GLV vaults**. On-chain
  verification: all 13 whitelist entries of campaign `13863108575269652228` are the *same*
  6,547-byte vault contract, and the "unexplained" earner holds **20,846 GLV shares** in one of
  them (`balanceOf` = `20846541729501325576123`). Users behind a whitelisted forwarder earn by
  design.

Docs confirm the model: *"If you blacklist a forwarder, all users behind it become ineligible"*
— eligibility flows through the forwarder.

### 3.6 No private-campaign disclosure

Scanned the public `/campaigns` list across ~120 pages: **0** campaigns with `isPrivate: true`
exposed. Tested 60 campaign hashes harvested from real users' reward breakdowns against
`GET /campaigns/<hash>` unauthenticated: **0** private campaigns disclosed. The documented
wallet-signature gate holds.

## 4. Controls that passed

| Claim under test | Result |
|---|---|
| Merkle proofs verify against on-chain root | **32/32 pass** |
| API `claimed` == on-chain `claimed` | **24/24 pass** |
| No `claimed > amount` claim lock | **62 checked, 0 blocked** |
| Blacklist stops accrual | **pass** (frozen, not growing) |
| Whitelist bypass without a forwarder | **0 found** |
| Private campaign hidden from unauthenticated API | **pass** (0/60 disclosed) |

## 5. Two decoder errors I made and corrected

Recorded because both are the same failure mode that produced the retracted **F05**, and both
would have manufactured a false finding:

1. **`claimed()` returns three words.** `Claim` is `(uint208 amount, uint48 timestamp,
   bytes32 root)`, so the struct getter returns word0 = amount. I initially shifted `word0 >> 48`
   as if it were packed, which produced 20/24 "mismatches" that were purely my bug. Corrected
   decoder → **24/24 match**.
2. **A 3-minute `delta = 0` proves nothing.** `getEpochDuration()` is **3600 s**; the tree only
   updates hourly. Any accrual test must span more than one epoch.

## 6. Residual limits (stated honestly)

- 62 users sampled for the underflow check, not all users. Absence of a blocked claim in the
  sample is not proof that none exists anywhere.
- Whitelist analysis covered 8 campaigns in depth; 147 exist.
- `isPrivate` was checked on the list endpoint and by hash; the authenticated view was not
  exercised (no Merkl account, and creating one is out of scope for this mission).
- Explorer APIs (Blockscout/Etherscan) were Cloudflare-blocked, so the GMX GLV vault's source
  was identified by code size and `balanceOf` behaviour rather than verified source.

## 7. Evidence

`evidence/` — `restriction_campaigns.json`, `wl_violations.json`, `wl_verdict.json`,
`private_leaks.json`, `proof_failures.json` (empty), `blocked_claims.json` (empty), plus run logs
`proofs.txt`, `claimed2.txt`, `blocked.txt`, `wl_test.txt`, `falsify.txt`, `final.txt` and the
scripts that produced them. Checksums in `../integrity/SHA256SUMS.txt`.
