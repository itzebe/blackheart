# FRACTAL BITCOIN — MISSION REPORT (FIP-101 / FIP-102 attack surface)

Date: 2026-11-28 · Operator-authorized research under `fractalbitcoin.io/bounty`
Status: **NO PAYABLE (CRITICAL/HIGH) VULNERABILITY FOUND IN THE OPEN-SOURCE SURFACE**
Evidence class: source review + one local build/test harness + read-only public API.
No production exploitation, no DoS testing, no third-party testing, no key material touched.

---

## 1. Program terms (as retrieved)

Source: `https://fractalbitcoin.io/bounty` and `/bounty/program` (fetched 2026-11-28).
Administrator: **Affine Limited** (Cayman Is.; HKIAC arbitration, HK seat).

Categories and reward ranges (all denominated in **FB**):

| Category | Range |
|---|---|
| Security Risks (Protocol / Network / Mining) — Critical | 20,000–100,000 FB |
| — High | 5,000–20,000 FB |
| — Medium | 1,000–5,000 FB |
| — Low | 200–1,000 FB |
| Ecosystem & App Warning (e.g. InSwap, Farming) | 500–10,000 FB; up to 25,000 FB if exceptional |
| Improvement Suggestions | discretionary, no range |

- Critical may reference **up to 10% of demonstrable funds at risk**, still capped at 100,000 FB.
- FB reference price at time of writing: **$0.2251** (CoinGecko `fractal-bitcoin`). So the Critical
  band is ≈ **$4.5k–$22.5k**.
- Submission channel: **private email only** (`security@…`, obfuscated on the page); 24h ack,
  3 business days triage, 7 business days status, 30–90 days resolution.
- Explicitly in scope: consensus/block/transaction validity errors, **proof/staking/penalty/reward logic
  failures**, **indexing errors that change asset state or settlement**, key/signature/access-control
  bypass, and **service disruption reproducible at low cost**.
- Explicitly prohibited: DoS, touching other people's assets, phishing, public disclosure,
  transport of key material. Good-faith research is treated as authorized.

## 2. What Fractal is, and what is actually live

Fractal is a Bitcoin Core 29.x fork (merged-mined + permissionless chains, 30 s aggregate block time,
combined into three block types). The two most recent hard forks matter most:

- **FIP-101 (active from height 1,500,000)** — adds a third block type, the *Indexer block*
  (chain id `0x2026`), paid 1/3 of emission via a Schnorr-authorized "cold/hot wallet" scheme
  instead of PoW, plus a Taproot non-custodial staking scheme and an off-chain reward settlement
  service (`index-staking.fractalbitcoin.io`).
- **FIP-102 (active from height 2,100,000)** — halving to 6.25 FB/block and re-allocation of
  emission (Bitcoin-mainnet distribution is still future; FIP-103, target Q1 2027).

Live state read from the public API (`GET /api/indexer/status`, `GET /api/indexers?start=0&limit=40`,
2026-11-28):

```
latest_block_height            2,333,484      (FIP-101 and FIP-102 both active)
stake_reward_sync_height       2,313,324      (≈20,160-block / 7-day settlement lag)
latest_allocated_reward_amount 625,003,761 sat (6.25 FB — FIP-102 schedule confirmed on-chain)
total_indexers                 31 (9 active)
total_staked                   12,659,711 FB  (≈ $2.85M)
total_rewards (allocated)       2,847,683 FB  (≈ $641k)
total_claimed_rewards          2,112,990 FB
total_coinbase_rewards         3,295,651 FB  → custodian float ≈ 1,182,660 FB (≈ $266k)
```

Components in scope and their exposure:

| Component | Repo | Language | Reachable by unprivileged actor? |
|---|---|---|---|
| Node consensus (`fractald`) | `fractal-bitcoin/fractal` @8c22167 | C++ | yes (p2p/mempool), but must forge consensus |
| Stake indexer / reward accounting | `fractal-bitcoin/stake-indexer` @HEAD | Go | yes (mempool inscriptions, public API) |
| BRC-20 indexer + MuHash state | `fractal-bitcoin/fractal-indexer` | Go | yes (public query API) |
| Staking frontend + settlement API | `index-staking.fractalbitcoin.io` | closed | yes, but *custodial* decisions are server-side |
| Emergency unstake tool | `fractal-bitcoin/unstake-tool` | TS | user-run, client-side |
| Proof publisher | `fractal-bitcoin/fractal-proof-publisher` | Go | operator-run |
| Deploy stack | `fractal-bitcoin/fractal-indexer-deploy` | shell/compose | operator-run |

## 3. Method

1. Policy and FIP review (`fips/` in `fractal-bitcoin/fips`, plus `docs.fractalbitcoin.io`).
2. Source review of the node's indexer-block consensus path, subsidy/halving, and coinbase checks.
3. Source review of the staking script, stake binding, proof validity, reward math, claim
   recognition and commission authorization.
4. Build + test the Go service locally (`go1.25.3`, `go build ./...`, `go test ./...` — all packages
   pass) and run adversarial harnesses of my own:
   - fuzz `ExtractPkScriptForNFTJubilee` — **1,788,937 execs, 91 s, no panic**;
   - scaling audit of the same parser on adversarial 8 KB → 512 KB scripts — **linear**, worst case
     5 ms at 512 KB (no algorithmic DoS).
   (Harness files were removed afterwards; both repos left clean.)
5. Read-only public-API recon: indexer list, indexer detail, protocol status. No write endpoint was
   exercised. `/api/reward/claim` was **not** probed for auth bypass — that is a live financial
   endpoint and out of good-faith bounds without a concrete prior.

## 4. What I verified (and therefore what is *not* broken)

### 4.1 Indexer-block consensus (node) — no forgery or inflation path found

Verified against `node/src/validation.cpp`, `node/src/pow.cpp`, `node/src/primitives/indexer.cpp`,
`node/src/rpc/indexer_miner.cpp`, `node/src/node/miner.cpp`:

- Context-free phase (`CheckProofOfWork`, validation.cpp:1963) checks, in this order: proof present →
  auth not expired (`blockTime <= nAuthTimestamp`) → cursor ∈ `[start,end]` → PoW
  `SHA256d(hotPubKey‖80-byte header) < target(nBits)` → cold Schnorr over
  `SHA256(hotPubKey‖ts‖start‖end)` → hot Schnorr over `block.GetHash()`.
- `nBits` is **not** attacker-chosen: `ContextualCheckBlockHeader` (validation.cpp:4244) enforces
  `block.nBits == GetNextWorkRequired(...)`, and `GetNextWorkRequired` returns
  `powLimit.GetCompact()` for any `IsIndexer()` block (`pow.cpp:171`). Mainnet `powLimit` is
  `00000000ffff…` (≈2⁻³² work per block), matching the design.
- Activation gate (1,500,000), no-two-consecutive-indexer-blocks, and the `I > max(L,A)` quantity
  constraint are all present and computed from the activation ancestor, so there is no unsigned
  underflow (auxpow and indexer counters are both activation-relative).
- Coinbase inflation is bounded by the stock Bitcoin rule
  (`validation.cpp:2759`, `coinbase value > fees + GetBlockSubsidy → bad-cb-amount`).
- `GetBlockSubsidy` (`validation.cpp:2049`) plus `nSubsidyHalvingInterval = 2,100,000`
  (`chainparams.cpp:89`) reproduce the FIP-102 table exactly (25 → 6.25 at 2.1M, 3.125 at 4.2M).
  `MAX_MONEY = 210,000,000 FB` (`consensus/amount.h:26`) is consistent with 105M premine + 105M
  mined.
- The cold key is a single hard-coded x-only key per network (`chainparams.cpp:133/269/602`) and the
  mining RPC never signs on the node (`indexer_miner.cpp:178` takes the serialized proof), so the
  node holds no signing key.

**Honest limit:** this is a targeted review of the Fractal-specific delta, not a proof of safety over
all of Bitcoin Core 29.x.

### 4.2 Staking script (non-custodial principal) — sound

`stake_address.go:108` builds a P2TR output with the BIP-341 NUMS internal key
(`50929b74…803ac0`) — unspendable key path — and a single tapleaf:

```
PUSH(indexerID) OP_DROP PUSH(addressTypeCode) OP_DROP PUSH(x_only_user_pubkey) OP_CHECKSIG
```

So the principal is spendable **only** by the staker's key, with no operator co-signature and no
timelock. That matches "users may exit without operator cooperation", and it means a malicious
operator cannot touch principal.

### 4.3 Fake-stake and stake-and-run — both blocked

- `validateStakeTxWithPayload` (`handler_fastpath.go:65`) re-derives the stake address from
  `(indexerID, actorPubKey, addressType)` — the pubkey coming from the *tapscript*, not from
  attacker-supplied CSV fields — and requires the first non-OP_RETURN output to pay **exactly** that
  address (`:116`–`:120`). A 1-sat "stake" to an arbitrary address is rejected.
- Stake weight is the **live balance** of the stake address, updated per block by address deltas
  (`state_bindings.go:94`), not the inscribed amount; a staker who spends the principal loses the
  weight in the same block, so stake-and-run earns nothing.

### 4.4 Claim recognition — cannot be spoofed

`buildStakeClaimedReward` (`handler_protocol.go:114`) only records a claim if the transaction spends
an input from the configured payout-sender allowlist (`claim_input_addresses.go:73`), i.e. only the
operator's own payout wallet can mint claim records. The bare-multisig branch requires *every* key to
be allowlisted before collapsing to one address — the usual multisig-prefix trick is closed off.

### 4.5 Registration / commission authorization — capped and owner-bound

- Commission is capped at **15 %** (`handler_protocol.go:18`, enforced at registration
  `business_invalid_flags.go:186` and on change `:58`), changes are delayed 7 days and single-flight.
- A registration is only applied when `BizInvalidFlags == 0` (`entry/fast/block.go`), and invalid
  registrations are kept as evidence but never inserted.
- One indexer per owner address (confirmed + in-block dedupe).
- Ratio changes require the inscription's tapscript address to equal the registration owner.

### 4.6 Parser robustness

1.79 M fuzz executions against the inscription decoder produced no panic, and the decoder scales
linearly to 512 KB inputs. The large `nft_parsing_test.go` corpus is not decoration — the code
holds up.

## 5. Findings

Severity is *my* assessment under the program's own definitions, not a claim of payment.

### F1 — Indexer identity is a reorg-mutable `height:txidx` primary key · Low · needs mining
`BuildIndexerID(height, txIdx)` namespaces an indexer by block position, and the register row is
`INSERT … ON CONFLICT (indexer_id) DO UPDATE SET name, reward_address, user_address, index_ratio, …`
(`pg/stake_indexer_registers.go:50`). A reorg that replaces the block at that height (any transaction
at the same in-block index) **rebinds the indexer's owner address, reward address and commission**.
Prerequisites: winning a competing block at that height — i.e. a miner, not an unprivileged actor.
Impact ceiling: an indexer's commission (≤15 % of its stakers' share) and its identity/branding.
Not exploitable by the unprivileged actor this mission is written for; recorded because it is a
deterministic identity flaw, not a race.

### F2 — Indexer names are not unique; the live registry already contains impostor-shaped entries · Low
Names are validated for charset/length only (`fip101_parser.go:481`); uniqueness is enforced on the
*owner address*, never on the name. Live evidence from `/api/indexers` (2026-11-28):

```
1842346:1  "UTXO PIZZA"   2,425,860.9 FB staked     ← genuine
1840797:7  "UTXO PIZZA"           0.0 FB staked     ← duplicate name
1926228:8  "Solo256"              0.0 FB
1926310:1  "solo256.com"          0.0 FB
1836602:1 / 1836635:3 "TEST_102"; 1839271:1 / 1839290:1 "TEST_103"
```

Because commission is user-selectable up to 15 % and the principal stays non-custodial, the worst
case is a victim who stakes to the wrong listing and loses **up to 15 % of yield** (never principal).
This is phishing-grade, requires user interaction, and is best reported as a Security-Risk Low or an
Improvement Suggestion with a concrete UI fix (reject duplicate names, or show the indexer id and
age/uptime next to the name).

### F3 — The FIP-101 "proof" is a public derivation, so it does not prove indexing · Low / design
`computeStakeProofHash(indexerID, blockHash, stateHash)` = `SHA256("indexerID:blockHash:stateHash")`
(`pg/stake_proofs.go:341`), where `blockHash` is the public block hash and `stateHash` is the
canonical BRC-20 state hash served by the state API (`stateapi/client.go`,
`GET /brc20/statehash?start&end`). No signature, no work, no secret is involved. Consequence: an
allowlisted indexer can satisfy every proof for every height while running no indexer at all, and is
paid a stake-proportional share of the whole index-mining pool (6.25 FB per indexer block ≈
6,000 FB/day across the network at 960 index blocks/day). This does not over-pay relative to honest
indexers (shares are stake-proportional), so it is **not a theft primitive**; it is the reason the
"data availability" pillar of FIP-101 is enforced only by the allowlist. Reported as a design gap.

### F4 — The reward pool is custodial and its backing is unenforced · Medium (trust model)
`createindexerblock "address"` (`rpc/mining.cpp:1208`) lets the authorized indexer choose **any**
coinbase payout address (`miner.cpp:164`), and nothing in consensus requires it to be the protocol
cold wallet; the stake indexer allocates the *nominal* `CoinbaseReward` by value only, with no check
of the coinbase destination. The official doc states the opposite expectation ("Block rewards are
first sent to a cold wallet address, then allocated … after a settlement window"). So the shared pool
that pays stakers (~1.18 M FB, ≈$266k, currently exceeding the 0.73 M FB outstanding liability by
≈0.45 M FB) is funded by the *voluntary* behaviour of 31 authorized indexers. One defecting indexer
keeps its 6.25 FB coinbase while its stakers are still paid from the pool — an unfunded liability of
6.25 FB per block it produces (network-wide index emission is 960×6.25 ≈ 6,000 FB/day). Prerequisite: possession of a
cold-key authorization, i.e. a privileged position. Recorded as a custody/centralization finding of
the same family as an admin-key issue, **not** as an unprivileged exploit; the program's own
severity language ("provide system-level control") may or may not cover it.

### F5 — Emergency-unstake tool can derive the wrong stake address · Low (exit guarantee)
`unstake-tool/src/lib/fip101.ts:41` derives the address-type code from the **currently connected
wallet address** (`getAddressTypeCode`), while the stake address embeds the code used at stake time.
Consequences: (a) a user who reconnects with a different address type for the same key derives a
different P2TR output and is told "No spendable FIP-101 principal UTXO was found"; (b) for a
P2WPKH/P2PKH account the code depends on key parity, and a wallet that returns a 32-byte x-only key
forces "even", which can mis-derive the code. The tool verifies the UTXO's script against the derived
output, so this fails closed — no funds are at risk, but the "exit without operator cooperation"
guarantee silently depends on reconnecting the identical wallet/account. Not reproduced against a
live wallet (no UniSat here); recorded as a code-level defect of the fallback path.

### F6 — Cursor is grindable and the header does not commit to the proof · Informational
`GetCursor` takes bytes 0–1 of the previous block hash (`primitives/indexer.cpp:12`), and the block
producer controls that hash through its nonce; and `CBlockHeader::GetHash()` covers only the 80-byte
header, so the 168-byte `CIndexerProof` is authenticated by signatures alone. Neither yields an
exploit at realistic cost (steering the cursor requires re-mining a legacy/auxpow block at full
difficulty), but both weaken the design claims ("natural randomness", "work bound to a hot wallet")
and are worth stating so nobody re-derives them as a bug later.

## 6. What I did *not* establish

- I did not audit all of Bitcoin Core 29.x — only the Fractal delta around indexer blocks, halving,
  and the indexer RPC.
- I did not test the closed-source staking settlement API for auth bypass (`/api/reward/claim`,
  `/api/tx/build`, `/api/tx/push`). The client contract is: challenge → signature over the challenge
  by the claiming address → server decides `claimedReward`. That is the right shape; confirming it
  requires either authorized black-box testing of a live financial endpoint or the server source.
- I did not attempt a reorg, a swap/InSwap review, or any multi-node network test.
- `maxCommissionRatio` and other limits are read from the shipped config; a production deployment may
  override them (config is operator-controlled, `conf/config.yaml`).

## 7. If this continues — ranked next steps

1. **Settlement API** (`index-staking.fractalbitcoin.io/api`): the only place a bug becomes user money.
   Look for challenge reuse/TTL, `sigType` confusion (BIP322 vs ECDSA vs Schnorr), address↔pubkey
   binding (does the server re-derive the address from the submitted pubkey, and does it compare
   *case-insensitively* for bech32?), and whether `pending_allocated_rewards` is inside the claimable
   figure. Requires a written go-ahead for black-box testing of a live payout endpoint.
2. **InSwap / Farming** (explicitly named by the program): off-chain order matching with on-chain
   settlement is the classic place for fill/replay/partial-order bugs. 500–25,000 FB bracket.
3. **BRC-20 index state divergence**: build two indexer instances from `fractal-indexer` at the same
   height and diff `/brc20/statehash`. Any divergence is an "incorrect asset state" report. The MuHash
   implementation itself is sound (3072-bit prime, ChaCha20 expansion, LE serialisation, zero-skip,
   `Finalize` = SHA256(384-byte LE quotient)) — the risk is in *serialisation ambiguity* of the
   balance record, not the accumulator.
4. **Proof publisher**: it holds a signing key and broadcasts `prove` inscriptions; a fee/UTXO race or
   key-handling defect there is operator-money but high-value.
5. Full node fuzz of the indexer-proof deserialiser (`CBlockHeader`/`CIndexerProof`) for
   consensus-level DoS or a deserialisation disagreement between `GetSerializeSize` and the reader.

## 8. Anti-claims

- No production write endpoint was exercised; no transaction was broadcast.
- No DoS testing; the only load was a local Go fuzz run against my own copy.
- No third-party system was touched.
- No key material, seed phrase, or private data was accessed, copied, or transmitted.
- Both target repos are left clean (`git status` empty); all harnesses deleted.


---

# 9. Settlement-API pass (authorized follow-up, 2026-11-28)

Operator approved black-box testing of the closed service. Ground rules I set myself and kept:
**only my own freshly generated keys**, **no third-party address**, **no signature ever produced for an
address I do not control**, **no `/tx/push`**, no sustained polling (≈30 requests total, spaced).

## 9.1 Safe harness

Two secp256k1 keypairs generated locally (`btcec` from the module cache already used to build the Go
service). Addresses (P2WPKH and P2TR key-path), a Bitcoin-message signer (sha256d of
`varstr("Bitcoin Signed Message:\n")‖varstr(msg)`, compact ECDSA), a Schnorr signer, and the canonical
`DeriveStakeAddress` from the open-source indexer compiled locally for comparison.

## 9.2 Verified sound: three-way stake-address agreement

`POST /api/tx/stake-address {address,indexerId,pubKey}` against indexer `1761438:1`:

| input | server | open-source `DeriveStakeAddress` | client TS |
|---|---|---|---|
| `bc1q…sv0n` + compressed `020a92f2…` | `bc1pdqddk9088qna9e3uldhex0qrrlds2gkz8p5hz3x4t9t2czw0m5qsudnpye` | identical (type 2) | same algorithm |
| `bc1p…h8tx` + x-only `0a92f281…` | `bc1p5r5070nc322prc6gm2am0gxr5xhh823g676lnhyn6074my2rfg3qswxrp0` | identical (type 8) | same algorithm |

Three independent implementations agree, and the server uses the **same** derivation the accounting
system uses — the property that would break every stake if it failed.

## 9.3 Verified behaviour: challenge design, and the claim endpoint's ordering

`POST /api/reward/claim/challenge {address,claimScene}` returns
`{challengeId (uuid v4), message, sigType, expiresAt}` where the signed message is:

```
stake-service claim reward authorization
address:<bech32>
claim_scene:<stake|indexer|early_supporter_reward|…>
challenge_id:<uuid>
nonce:<32 hex>
issued_at:<unix>
expire_at:<unix>          (900 s TTL)
```

The address, scene, nonce, id and both timestamps are inside the signed message, so a signature cannot be
moved to another address or scene without breaking it. `sigType` is `ecdsa` for P2WPKH and
`bip322`/`schnorr` for taproot, matching the client.

**The claim endpoint checks the claimable balance before it verifies the signature.** A valid signature, a
corrupted signature and a re-used challenge all return the identical
`{"code":1001,"msg":"no claimable reward"}` for a zero-balance address. That is good practice (no signature
oracle, no challenge-state leak) but it also means **the authorization logic cannot be black-box validated
without a funded address**, and buying/staking FB to obtain one was out of scope for this pass. Recorded
honestly as an unresolved surface, not as a clean result.

## 9.4 Live chain: the 1:1:1 structure is real, and the pool is one receive-only address

From `https://mempool.fractalbitcoin.io` (public mempool.space instance, read-only):

- Window `2,333,498–2,333,512` (15 blocks): **5 indexer** (`v=0x20260100`), **5 permissionless**
  (`v=0x20240100`), **5 merged-mined** (parent-chain ids `0x21664000`, `0x20034000`, `0x22e6c000`,
  `0x2b55e000`, `0x2565a000`). The documented 1:1:1 split is what the chain actually produces.
- **10/10 sampled indexer coinbases** across two windows 10,000 blocks apart (2,322,986–2,323,000 and
  2,333,498–2,333,512) pay **one** address:
  `bc1p6v2zecpyasmrl6vxd5srf3h46k6z4kcv4ddhcqsm4w0fj65r5u3qqlx3au`, 6.25 FB each
  (625,000,000–625,022,666 sat incl. fees) plus an `OP_RETURN`.
- That treasury address is **not** the cold authorizing key. Taproot(RIP-tweak) of
  `da8d7239…6b83` is `bc1pc9vj576f59nc2tgfzdc9l4gzq56nsla3sljj0l28sqzrrhfyj02s2k37r4`. The
  authorizer and the money are separate keys — a genuine separation of duties.
- The treasury **never spends**: explorer `spent_txo_sum = 0`, `funded_txo_sum = 45,409,940,867,082 sat`
  (454,099.41 FB), `tx_count = 123,180`; the five most recent transactions are all receipts and the UTXO
  endpoint returns 500 (too many outputs).
- Yet the service reports **2,112,990 FB already claimed**. Payouts therefore come from a **different**
  wallet than the coinbase treasury. The published model ("block rewards are sent to a cold wallet, then
  allocated to operators and stakers") describes accumulation, not the payout path I can observe.

## 9.5 New observations from this pass

### F7 — `Access-Control-Allow-Origin: *` on the payout API · Low (hardening)
Preflight for `/api/reward/claim` from `Origin: https://evil.example` returns
`204` with `access-control-allow-origin: *`, `access-control-allow-headers: *`,
`access-control-allow-methods: GET, POST, OPTIONS`. Nothing here is cookie-authenticated and the claim
message is address-bound, so a hostile page cannot claim a victim's rewards *to itself*; the exposure is
that any page can drive the challenge/claim protocol against a visitor's wallet (griefing, and a
signature-request surface an attacker can place in front of a user). Restrict the origin allowlist.

### F8 — Reward payouts are not funded by the index-mining coinbases · Medium (transparency/solvency)
The coinbase treasury is receive-only (454,099 FB accumulated, zero spend), while the service reports
2,112,990 FB claimed and 734,693 FB outstanding. Whatever funds the payouts is not the address the blocks
pay. Two readings: (a) the protocol fronts payouts from treasury/premine capital and the coinbases are
accumulated separately, or (b) there are additional funding addresses not published. Either way the
outstanding liability is **not** backed by the visible coinbase flow, and the "index mining funds itself"
claim is not demonstrable from chain data. I could not prove insolvency — I could not identify the payout
wallet from public data without a full address-graph walk, and I did not attempt one on third-party
addresses.

## 9.6 Limits of this pass

- No funded address: claim authz, payout destination, double-claim protection and amount correctness are
  **unverified**. That is the single biggest remaining blind spot.
- No PSBT: `/tx/build` refuses an unfunded `fromAddress` (`{"code":1006,"msg":"no available utxo"}`), so the
  "does the server build a PSBT that pays the right address" check could not be run. It needs one UTXO.
- Explorer aggregates are third-party figures; I cite them as such.

## 9.7 Correction to a claim made in the briefing

In the verbal briefing I said `isRewardBlockVersion` (`hexVersion[5] == '1'`) "hardcodes the
base-version byte, so an indexer using different versionbits stops being counted". Live chain data
refutes that: indexer blocks carry `nVersion = 0x20260100`, so `hexVersion` is `"20260100"` and index 5
is the `1` of the **auxpow flag byte `0x0100`**, which `SetAuxpowVersion()` always sets. Any base
version works. The check is sound, not fragile. Nothing else in the briefing depended on it.

---

# 10. FRACTAL-06 — the index-mining "proof" is a public hash (High)

Found by following what the reward engine actually *verifies*, rather than what the FIP says it verifies. No
mainnet action, no funds, no node.

## 10.1 What is verified

`computeStakeProofHash` (`internal/component/pg/stake_proofs.go:341`):

```
prove_data_hash == sha256( lower(indexer_id) + ":" + lower(block_hash) + ":" + lower(state_hash) )
```

All three inputs are public. `indexer_id` is **chosen by the prover**. `block_hash` is on every node and
explorer. `state_hash` is the brc20 state commitment the service itself fetches from the state API.

`handleProofTx` → `buildStakeProofAtHeight` stores a proof if, and only if: the indexer id parses,
`isIndexerRegistered(indexerID)` is true, `prove_height != 0`, and `prove_hash != ""`. There is **no
signature, no payer check, and no producer check**. The `prove` op itself carries no signature field
(`FIP_101_PROVE_STAKE` is a 6-field CSV: tag, index, tick, indexer_id, prove_height, prove_hash).

`resolveRewardStakePercentByIndexer` (`handler_reward.go:375`) then takes **every** indexer with a valid
proof for that height (the only filter is the optional `indexer_allowlist_windows`, which in the shipped
config covers just 1,764,000–1,844,640). The block reward is split across all of them by effective stake.

The node *does* enforce cold-authorised production — `CIndexerProof` in the 168-byte header carries
`hotPubKey`, `nAuthTimestamp`, `nRangeStart/End`, `coldSignature`, `hotSignature`, and
`CheckProofOfWork` verifies both signatures (FIP-101 technical notes, step 6–7). **The reward engine never
reads that proof.** Handing the block reward to "whoever inscribed the right hash" and paying the producer
are two different things.

## 10.2 Proof against the real code (no chain, no DB, no keys)

`research/fractal/poc/FRACTAL-06_proof_forgery_test.go` calls the shipped validator with a proof for a real
block, forged under a fabricated indexer id:

```
forged prove_data_hash = 261e6e214a54852fad8bab35b59c8248f911c1e50e492f2f1bc046c204783b7a (no private key used)
ACCEPTED indexer=2999999:7 txid=attacker-proof status=1
ACCEPTED indexer=1761438:1 txid=producer-proof status=1
PASS
```

## 10.3 The live ledger already behaves this way

`/api/indexers/by-id/<id>` reports, for four different indexers, the number of reward blocks they hold
valid proofs for:

| indexer | stake % | valid proofs | reward blocks covered | pass rate | allocated |
|---|---|---|---|---|---|
| 1761438:1 | 61.58 | 188,453.9 | 189,659 | 0.9936 | 1,854,288 FB |
| 1842346:1 | 19.16 | 162,592.4 | 163,376 | 0.9952 | 568,572 FB |
| 1851552:554 | 15.61 | 154,626.6 | 167,954 | 0.9206 | 198,475 FB |
| 1989483:11 | 1.75 | 113,661.1 | 114,320 | 0.9942 | 17,271 FB |

Exactly **one** indexer produces each indexer block, and there have been ~189.8k of them since 1,764,000.
Those four indexers alone account for 635,309 proof–block pairs over ~189.8k blocks: **on average ~3.35 indexers
claim every block.** The ledger's allocation shares track *stake* (69.3 / 21.3 / 7.4 % vs 61.6 / 19.2 /
15.6 % stake), not production. The Emission is being paid as a stake-weighted yield.

## 10.4 Impact

- An indexer that never produces a block earns the same stake-weighted return as the one that produces all
  of them. Production buys nothing.
- The producer of block B is diluted to its stake share of B's reward, since non-producers also prove B.
- ~6,000 FB/day (≈$1,350/day at $0.225) is allocated this way; 2.67M FB has been allocated in total.
- The 1:1:1 consensus change exists to fund indexing infrastructure; the reward path does not pay for it.

Not a direct theft of user funds, so payability is uncertain — but it is the core mechanism the FIP
introduces, it is systematic, and it is provable without touching mainnet.

**Fix:** bind the proof to production — include the header's `CIndexerProof` (or the producing indexer id)
in the accepted preimage, verify the cold signature over `(hotPubKey, nAuthTimestamp, nRangeStart, nRangeEnd)`,
and require `indexer_id == producing indexer` for that height.

**Regression bar:** a proof inscribed by a non-producing indexer for a real block must be rejected.

## 11. Round 5 — leads closed, and the FRACTAL-06 fix verified

### 11.1 Closed: the node's indexer authorization is sound (refutes F2)

`primitives/pureheader.h:138` — `IsIndexer()` is only `VERSION_AUXPOW` +
`INDEXER_CHAIN_ID`, a *classification*, not an authorization. The authorization is
in `validation.cpp:1963-2003` (`CheckProofOfWork`, indexer branch): proof presence,
`blockTime <= nAuthTimestamp`, `cursor ∈ [nRangeStart, nRangeEnd]`, PoW over
`H(hotPubKey || header)`, **cold Schnorr over `(hotPubKey, nAuthTimestamp,
nRangeStart, nRangeEnd)` against `params.indexerParams.coldPubKey`**, and hot Schnorr
over the block hash. A forged inscription cannot produce an indexer block. F2 is
refuted; do not re-open it without new evidence.

`primitives/indexer.cpp:8` — `GetCursor` reads `prevBlockHash.begin()[0..1]`, i.e.
the last two hex chars of the displayed hash (internal little-endian), and the FIP
text says `prevBlockHash[0] | prevBlockHash[1] << 8`. Consistent; no endianness bug.

### 11.2 Closed: stake weight cannot be inflated from the inscription

- `exec/manager/state_bindings.go:83` — the stake weight is the **stake address's
  ledger balance** (`constant.GetSnapshotBalanceKey`), then `StageStakeBalanceDeltas`
  applies real per-block deltas. The inscription's declared amount
  (`stakeOut.Satoshi` in `handler_fastpath.go:129`) is captured and never used for
  weight. Declaring a large stake therefore buys nothing.
- `parser/protocol/stake_address.go:113` — `DeriveStakeAddress` builds a taproot
  output keyed by a **NUMS internal key** (`50929b74…3ac0`, the BIP-341
  nothing-up-my-sleeve point) with leaf `<indexerID> OP_DROP <code> OP_DROP
  <userXOnly> OP_CHECKSIG`. The key path is unspendable by construction; ownership
  is required because only the user's key satisfies the leaf.
  `handler_fastpath.go:120` re-derives the address and compares it with the stake
  output, so an attacker cannot bind an address they do not control. (Rich-address
  binding for commission theft is therefore not reachable.)

### 11.3 Closed: the remaining money paths

- **Commission cap** — `isValidCommissionRatio` ≤ `maxCommissionRatio` is enforced
  at registration (`handler_protocol.go:206`) *and* on update
  (`business_invalid_flags.go:58,186`); `ParseRatio` clamps to [0,1]. No fee-cap
  bypass at registration.
- **Legacy claim attribution** — `legacy_indexer_claim_rewards.go:22` keys the fix
  on a static **txid → indexer id** map, not on a height range or a pattern, so a
  new claim cannot be re-attributed to manufacture a double claim.
- **Early-supporter campaign** — `stake_allocated_reward.go:245` deletes only
  `height = EarlySupporterRewardAllocationHeight AND reward_type IN
  (early_supporter_stake, early_supporter_indexer)`, so a campaign replace cannot
  wipe ordinary stake rewards. (Residual: the `(height,indexer_id,stake_address)`
  unique key ignores `reward_type`, so a campaign row for the same triple would
  overwrite a stake row's type — configuration-dependent, operator-triggered,
  not attacker-reachable.)
- **No inflation for non-indexer blocks** — `handleBlockReward` requires
  `isRewardBlockVersion` (`0x2026_1xxx`, `handler_reward.go:575`) and a non-zero
  `block.CoinbaseReward`, so legacy/auxpow blocks cannot mint ledger rewards.

### 11.4 FRACTAL-06 fix, verified

`FRACTAL-06-fix.patch` applies cleanly (`git apply --check` ok), builds, and the
regression test passes: only the block's producer is paid, and an unresolved
producer is a hard error (fail closed). Before the patch the same block's reward is
accepted from a non-producer. Evidence and the caller obligation:
`research/fractal/FRACTAL-06-verification.md`.

### 11.5 What is left, and why it is not reachable from here

The only untested surface left is the **closed** claim/profile API. Both write
endpoints are signature-gated in the client (`POST /indexers/{id}/profile-config`
sends `sign_message` + wallet signature over a string containing `IndexerID`,
`OperatorAddress`, URLs, timestamp and nonce; the claim path needs a real
signed-and-broadcast tx). Proving a server-side gap — e.g. the server verifying the
signature over `sign_message` but writing the JSON body's `official_url`, which
would let anyone rewrite an indexer's links from a publicly visible signature —
requires either a controlled indexer id with funds or a write against a third party.
Both are outside this engagement's constraints, so that hypothesis stays
**unproven and untested**. Do not report it as a finding.

### 11.6 Verdict on this round

No new vulnerability. One lead (F2, node-level indexer forgery) is **refuted**, five
money-path hypotheses are **closed by code**, and FRACTAL-06 is now backed by a
working patch and a regression test rather than a suggestion.
