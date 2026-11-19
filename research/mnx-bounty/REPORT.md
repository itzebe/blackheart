# MNX — the 2026-11-11 platform-wide upgrade removed the on-chain uniform clearing price invariant

**Target** MNX (`mnx.fi`), MegaETH mainnet, chain ID 4326
**Bounty** `bounty@mnx.fi` — USD-denominated, paid in USDC
**Reported** 2026-11-19
**Method** Read-only. `eth_getCode` / `eth_getStorageAt` / `eth_getLogs` against
`https://mainnet.megaeth.com/rpc`, a local Foundry build of the published source
(`mnx-markets/contracts`, solc 0.8.26, `cancun`, `viaIR`, 1,000,000 runs), and MNX's own
`scripts/verify-mainnet.py`. No transactions sent. No keys used.

---

## 1. The finding in one paragraph

MNX publishes a settlement guarantee: *"Orders collected in each window execute at a single
uniform clearing price."* The contracts enforced that guarantee on-chain. In
`Perpetual.trade()` every fill in a regular batch is required to match the batch's first fill
price:

```solidity
// contracts/Perpetual.sol, trade() batch loop  (published source)
if (isRegularTrade) {
  if (!hasClearingPrice) {
    hasClearingPrice = true;
    clearingPrice = tradeResult.price;
  } else {
    require(tradeResult.price == clearingPrice, 'P39');
  }
}
```

On **2026-11-11 at 23:31 UTC**, MNX upgraded all 68 market `Perpetual` proxies in a single
transaction to a new implementation, `0x53b72b412923879878c9fe27458c98f3a0e95275`. That
implementation **does not contain the `P39` check** — neither the revert string nor the
comparison that produces it. The published source still contains it. MNX's own verifier, run as
its README documents, reports `Perpetual 68x NO MATCH`.

The check that was removed is the **only** on-chain enforcement of the uniform clearing price
anywhere in the codebase. `clearingPrice` has exactly one consumer in the whole tree — this
`require` — and MNX's own source comment names the rule:

```solidity
// First regular fill's price, then the price every later regular fill in
// this batch must match ('P39' — the uniform clearing price invariant).
```

The order structs repeat it: `uint128 price; // Batch clearing price (same for all trades)`
(`Perpetual.sol:437`).

## 2. The evidence chain

### 2.1 The published source builds with `P39`; the deployment has no trace of it

The implementation serving all 68 markets is `0x53b72b41…` (82,850 bytes). Built from the
published tree, `Perpetual` is 83,104 bytes and contains the `P39` revert string.

| | runtime bytes | `P39` occurrences | `P38` | `P40` |
| --- | --- | --- | --- | --- |
| Published-source build | 83,104 | **1** | 1 | 1 |
| Deployed `0x53b72b41…` | 82,850 | **0** | 1 | 1 |

`P38` and `P40` are adjacent revert codes with byte-identical encoding and are each present
exactly once in the deployed code. The absence of `P39` is therefore specific — not a
disassembly, encoding, or metadata artifact. Raw byte search for `0x503339` in the deployed
runtime returns 0.

### 2.2 The comparison itself is gone, not merely its message

`P39` is emitted by `EQ` → `JUMPI` → `REVERT`. Counting masked-equality check sites
(`PUSH16 0xffff…ffff` … `EQ` … `JUMPI`), and how many of them terminate in a revert:

| build | mask sites | revert-terminated |
| --- | --- | --- |
| published source | 17 | 2 |
| rebuild with `require` made messageless | 18 | 2 |
| **deployed** | **16** | **1** |

The deployed code has the *fewest* sites of the three and only **one** revert-terminated site.
If the invariant survived as a messageless `require`, the deployed build would show 18/2, as my
messageless rebuild does; it does not. The single surviving revert-terminated site is
byte-identical (modulo jump destinations) in all three builds, and is the Solidity 0.8.26
arithmetic-panic path (`PUSH32 0x6dfcc650…` = `Panic(uint256)`), not a price check.

So the deployed code does not perform the price comparison at all. This rules out the innocent
reading that the check survives without its revert string.

### 2.3 It was present in every previous implementation, and removed in one coordinated upgrade

Reading the `Upgraded(address)` events of the market proxies gives the full history. Every
`Perpetual` implementation deployed between 2026-07-22 and 2026-10-29 contains `P39`:

| Deployment | Implementation | Size | `P39` |
| --- | --- | --- | --- |
| 2026-07-22 | `0xa0edf0c6…` | 39,504 | present |
| 2026-07-29 | `0x113770c3…` / `0xd0b99ffa…` | 57,572 | present |
| 2026-08-02 | `0x97fd4622…` | 70,749 | present |
| 2026-08-06 | `0x38567764…`, `0x68d3c33e…` | 75,560 / 76,219 | present |
| 2026-08-10 | `0x57a3586a…` | 81,166 | present |
| 2026-09-14 | `0x45b0a3b9…` | 82,592 | present |
| 2026-10-01 / 10-16 / 10-29 | `0x8b8ce3ce…`, `0xb4071275…`, `0x4ae352d4…` | 83,104 | present |
| **2026-11-11 23:31** | **`0x53b72b41…`** | **82,850** | **absent** |

The 2026-11-11 upgrade is a single transaction
(`0xe73a8634f4c2fc6c4f2dc06b870541f3b9e2756c9e44f5b181c624bf838c1a38`, from
`0xeb2aec30…` to `0x3ca014d3…`) that upgrades every market. It is a deliberate coordinated
release, not a compromise or a one-off mistake in one market.

The immediately preceding implementation, `0xb4071275…`, **matches the published source under
the repository's own comparison** — metadata trailer stripped and immutable values masked, which
is exactly the definition `scripts/verify-mainnet.py` uses; its `matches()` returns `True`. The
only differing bytes are 60 immutable-value slots (spread across the code, not one contiguous
block), which is exactly what `matches()` masks. The 2026-11-11 implementation does not match
under any normalization.

So this is not "the source was always ahead of the deployment": on 2026-10-16 source and
deployment agreed exactly, and the `P39` check was live on-chain. It was then removed.

**The size delta does *not* fully close, and I say so rather than dress it up.** Measured by
rebuilding the published source:

| build | runtime bytes |
| --- | --- |
| published source as-is | 83,104 |
| published source with the `P39` `require` deleted | 82,397 |
| published source with the `require` made messageless | 82,751 |
| **deployed** | **82,850** |

The deployed build is **453 bytes larger** than "published minus `P39`", and **99 bytes larger**
than the messageless variant. So the deployed build is *not* simply the published source with
this one check removed: **at least one further source difference exists that I have not
identified.** Decompiling the whole contract is out of scope for what I am claiming, and I will
not pretend the arithmetic balances when it does not.

What I can state precisely:

- The deployed build exposes one selector the Oct-16 build does not, `0x2c498b71`. Its handler
  reads no storage and writes none — it returns the constant `2` — so it is benign, and it is
  not the explanation for the size difference in either direction.
- Everything above (revert-code set difference, the site counts, the upgrade history, the
  Oct-16 build matching the source) is measured, not inferred, and is unaffected by this gap.
  The gap strengthens rather than weakens the central point: the deployment diverges from the
  published source by more than one removed check.

### 2.4 No market is exempt

Resolving each market's ERC-1967 implementation slot yields two distinct addresses
(`0x53b72b41…` for 67 markets, `0xa9af5b1b…` for ANT). The two are **byte-identical**
(`sha256 8ecd4ed5b51e6fcaeab50ca80e27e6cdcd0f8bca7a20c1ac9d65649ed0d4f748`). Both lack `P39`.
ANT, created 2026-11-19, was deployed directly to this implementation and never had the check.

### 2.5 MNX's own tooling reports the mismatch

`python3 scripts/verify-mainnet.py`, run exactly as the repository README documents, at block
32,309,714:

```
IsolatedTrader   68x  NO MATCH
Perpetual        68x  NO MATCH
...
287 of 423 contracts match
```

Every other contract class matches. The divergence is confined to the settlement engine.

## 3. Why it matters

`tradeResult.price` is `tradeData.fill.price`, taken from the settlement operator's calldata.
`IsolatedTrader.trade` verifies the user's signature against the order's own limit price, then
substitutes the fill price; `Evaluator.verifyMinMaxPriceChecks` bounds it only by the market's
static `minPrice`/`maxPrice`, and `verifyMarketTakeBoundChecks` bounds it against the oracle.
Nothing constrains one fill's price **relative to another fill in the same batch** — that was
`P39`'s entire job.

With `P39` removed, a batch may settle its fills at different prices. The single-price auction
then rests entirely on the off-chain matcher behaving correctly, with no on-chain backstop and
no way for a user to detect a violation from the contract's behaviour.

## 4. Severity — what I claim and what I do not

**I do not claim Critical.** Critical requires *"direct loss or theft of user, protocol, or
liquidity-vault principal"* under the deployed configuration. I have **not** demonstrated fund
loss, and I will not pretend otherwise.

The blocker is real and I state it plainly: `trade()` is gated on
`settlementOperators[msgSender()]` (`P10`/`P11`), and `setSettlementOperator` is `onlyOwner`.
An unprivileged account cannot submit a batch. To convert the missing check into a loss, the
settlement operator must submit mismatched per-fill prices — by compromise, by an off-chain
matcher defect, or by an operator acting against users. I have shown none of those.

**What is demonstrated** is a production integrity failure. MNX's policy has a
"Production deployment" category:

> *"MNX-controlled build workflows, deployment configuration, and release credentials for the
> private `mnx-markets/exchange` repository where an exploit can change the listed production
> services or in-scope contract implementations."*

Read precisely, that clause is about the **private** `exchange` repository's build and release
path, and the `Perpetual` implementation is an in-scope contract that this path deployed. I
therefore claim the deployment-integrity angle is in scope, and I do not stretch the clause to
mean more than it says. On top of it there is a broken public guarantee:

1. MNX states the deployment reproduces the published source. It does not, for the two contracts
   that settle every trade.
2. MNX states each batch executes at a single uniform clearing price. The contract no longer
   enforces it.
3. The removal was a deliberate, platform-wide release, so it is not a build accident.

The material consequence is that MNX's audit and its published source no longer describe the
code that custodies user collateral and settles every trade. Any party relying on the published
source — including the auditors, whose review was *"a differential review, limited to changes
introduced in the audit commit"* (commit 8f4cebe4) — is reviewing logic that is not deployed.

### 4.1 Novelty against MNX's published known-issues commitment

MNX publishes a salted commitment list of known issues
(`docs.mnx.fi/security/known-issues-hashes.json`): 92 current and 17 historical entries, each a
SHA-256 over `<salt>|<id>|<first-known>|<reach>|<root-cause>`. The list is **`updatedAt`
2026-10-29** — thirteen days *before* the 2026-11-11 upgrade that removed `P39`. It therefore
cannot have disclosed this finding, and no entry's plaintext surface (where published) relates to
clearing price, batch uniformity, or deployment reproduction.

## 5. What MNX should check

- Whether removing `P39` was intended. If it was, the source, README, bounty policy and
  verifier must be updated, and the uniform-price guarantee must be restated as an off-chain
  property with no on-chain enforcement.
- If it was not intended, the deployed build is not the build MNX believes it shipped, and the
  release process that produced it on 2026-11-11 needs review.
- Whether the off-chain matcher can produce, or be made to produce, a batch whose fills differ
  in price. With `P39` live this was harmless; without it, it settles.

## 6. Reproduction

Read-only, no keys.

```sh
git clone --recurse-submodules https://github.com/mnx-markets/contracts && cd contracts
forge build
FOUNDRY_PROFILE=forwarder forge build contracts/MinimalForwarder.sol
FOUNDRY_PROFILE=deployed-2026-08-06 forge build
FOUNDRY_PROFILE=deployed-2026-07-18 forge build
python3 scripts/verify-mainnet.py     # Perpetual 68x NO MATCH, IsolatedTrader 68x NO MATCH
```

```sh
R=https://mainnet.megaeth.com/rpc
# deployed (all 68 markets) — 'P39' absent, 'P38'/'P40' present as controls
cast code 0x53b72b412923879878c9fe27458c98f3a0e95275 --rpc-url $R | grep -c 0x503339   # 0
cast code 0x53b72b412923879878c9fe27458c98f3a0e95275 --rpc-url $R | grep -c 0x503338   # 1
# the immediately preceding implementation — 'P39' present
cast code 0xb4071275fe217914b6bbe9a18a2004feb004a011 --rpc-url $R | grep -c 0x503339   # 1
```

## 7. Evidence files

| File | Contents |
| --- | --- |
| `evidence/01-perpetual-bytecode-diff.txt` | Deployed vs build: hashes, sizes, revert-code set difference, raw byte counts |
| `evidence/02-verify-mainnet.txt` | Full output of MNX's own verifier (`Perpetual`/`IsolatedTrader` NO MATCH) |
| `evidence/03-all-markets-p39-absent.txt` | Per-market implementation resolution; `P39` absent in all 68 |
| `evidence/04-policy-and-scope.txt` | The reproduction claim quoted verbatim, with retrieval hash |
| `evidence/05-upgrade-history-p39-removed.txt` | Full `Upgraded` event history: every prior impl has `P39`, the 2026-11-11 impl does not |
| `evidence/06-published-uniform-price-guarantee.txt` | MNX's published single-uniform-clearing-price statement |
| `evidence/07-known-issues-commitment.txt` | The known-issues commitment list, dated before the upgrade (novelty) |

## 8. Honest limitations

- **No fund loss demonstrated.** `trade()` is operator-gated; I did not and will not test
  against production settlement.
- I did not decompile the deployed `Perpetual` in full. I established the presence/absence of
  this specific invariant's revert string, its comparison sites, and the upgrade history. The
  size arithmetic shows the deployed build is **453 bytes larger** than "published minus `P39`",
  so **other semantic differences certainly exist** and I have not enumerated them. That is
  itself part of the finding: the deployment is not a faithful build of the published source.
- `IsolatedTrader` is also `NO MATCH` for all 68 markets, but its divergence is **not** a
  removed check: its full string set (73) and selector set (35) are identical to the build's.
  I am not claiming a defect there.
- The proxy admin (`0x1549d8f8…`) is not a stock Gnosis Safe — `getThreshold()`/`getOwners()`
  revert — so I could not read its signer policy. I did not attempt to. Whether one key or
  several authorised the 2026-11-11 upgrade is unknown to me.
- I could not read historical state at MNX's documented verification block (29,066,074); the
  public RPC does not serve archive state. The 2026-10-16 conclusion rests on the implementation
  address recorded in the `Upgraded` event and its code, not on archive reads.
