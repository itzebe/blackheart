# MNX bounty — mission report (2026-11-19)

**Verdict: NO PAYABLE FINDING.** No unprivileged, fund-loss vulnerability was
found that is both *novel* and *reachable on the live deployment*. This report
records what was verified so the conclusion can be audited, and so a future
session does not repeat the same dead ends.

Target: MNX (mnx.fi), MegaETH mainnet, chain ID 4326.
Source: `mnx-markets/contracts`, single squashed commit `5401316` (2026-10-13).
Bounty: critical = 10% of funds hit, min $25K, max $100K; paid in USDC.

---

## 1. The rule that decided most leads

The Centennial audit (June 23 – July 23 2026, scope `contracts/**/*.sol`)
publishes **2 High, 24 Medium, 35 Low and 21 Informational** findings (82 total) across essentially the whole
contract tree. Bounty policy states plainly:

> "Findings expressly identified in the Centennial Systems smart contract audit
> are known issues and are ineligible for a reward. The audit's scope alone does
> not exclude an otherwise novel vulnerability."

So a lead is only eligible if it is a **new root cause**, not a variant, a
sharper example, or a "still partially unfixed" note. This is what killed the
strongest structural lead below.

### The lead that had to be abandoned

`settleDelistClaims(address[])` is permissionless and locks
`delistClaimRatioE18` from `registeredDelistClaimTotalE18Raw`. My hypothesis was
that a first caller submitting a *subset* could lock the denominator on that
subset and take ~100% while later claimants absorbed the shortfall.

That is audit finding **6.2.16** almost word for word — "Insolvent delist
settlement is first-come-first-served" — and the audit's own closing status line
reads: *"Partially fixed: registered claims are pro-rata and underflow is
resolved, but omitted claimants can still receive zero; no-registration
settlements remain sequential."* An unchanged, still-applicable audit finding is
ineligible. Abandoned.

Also independently moot: no live market runs the new delist code. The only
`delisted=true` market (`0xef95e96b…`) runs the **pre-upgrade** implementation
`0xa56d1bca…`, whose `delistEpoch()` reverts — so `_delistClaimsActive()` is
false and the ratio mechanism can never engage there. Its perp bank balance is 0.

## 2. What was actually verified about the deployment

Live Perpetual implementation `0x53b72b41…`, installed at block 31642862
(2026-11-11 23:31 UTC). The repository snapshot is **older than the deployment**,
which is the opposite of the usual failure mode and matters:

| build | bytes | P-codes | has P39 |
|---|---|---|---|
| previous impl `0xc2ba32f3…` (block 29736404) | 83104 | 94 | **yes** |
| live impl `0x53b72b41…` | 82850 | 93 | **no** |
| repo HEAD build | 83104 | 94 | yes |

P39 is the *only* error code absent from the live build. So the 2026-11-11
upgrade genuinely **removed the uniform-clearing-price check** for regular trade
batches.

**This is not a vulnerability, and was not reported as one.** Each order's own
signed limit is still enforced in `IsolatedTrader._verifyOrderFills`
(`fill.price <= order.price` for a buy, `>=` for a sell), and a signed zero-price
market order is bounded against the oracle by
`Evaluator.verifyMarketTakeBoundChecks`. P39 was a redundant intra-batch
consistency assertion layered on top of those; removing it does not let any
order fill outside its own signed terms. Calling it a critical would have been
dressing a non-issue as a finding.

Other bytecode checks:

- `MarginBank` (33205), `AccountManager` (12957), `Guardian` (6362),
  `MarginMath` (2628): code-only identical to repo.
- `LiquidityVault` (36230): identical except immutable address placeholders.
- `IsolatedTrader` live vs repo: **identical error-string set (19/19)**;
  selector sets identical. The one extra live selector, `0x2c498b71`, is a
  version getter returning constant `2` on every market — no security surface.
- `PythAnchoredOracle` and the binary oracles: signed-payload verification,
  freshness, non-future-dating and strict payload-timestamp advance all present;
  binary updates bounded complement-symmetrically by `riskFractionE18`.

## 3. Live state (read-only, verified on-chain)

- **MarginBank `0xfDd08288…` is solvent**: `totalBankLiabilities` 1.600993e24 ≤
  token `balanceOf` 1.600997e24. `isWithdrawalAllowed()` = true.
- External deposit cap = `uint128 max`, i.e. the cap is not what closes the
  vault; it is closed operationally. Withdrawal delay 3600 s, execution window
  172800 s, fee 1e17 raw with a configured fee recipient.
- 7 binary markets; oracle risk fraction 0.33 (DPREZ 0.057); `imr` 1e18 except
  DPREZ 0.25e18; `binaryFullCollateralBoundsEligible` consistent with `imr`.

## 4. The unprivileged attack surface, enumerated

Every `external`/`public` function in `Perpetual` was listed and classified by
modifier. Only these lack a privileged gate:

| entry point | why it is not exploitable |
|---|---|
| `trade` | submitted by a settlement operator; every fill is signature-, limit-, grid-, cap- and oracle-bound; `_verifyAccountState` re-checks post-state |
| `flagBankrupt` / `clearBankruptFlag` | read live equity; write only when the predicate genuinely holds — a false claim is a no-op, not a lever |
| `settleFundingForAccounts` | applies a permissionless index; deliberately skips writing no-op settlements, so it cannot mint slots or move value |
| `updateGlobalIndex` | monotonic index advance only |
| `completeBackstopInheritance` | gated `require(msg.sender == address(this))` (P49) |
| `invalidateMarginNoncesUpTo` | `msgSender()` only — can only advance the caller's own minimum |
| `settleDelistClaims` / `closePosition` | dormant (see §1) and already audited (6.2.16) |
| deposits | pull-only; `_recordExternalDeposit` caps and `_requireSufficientCollateral` runs |
| views | no state change |

Withdrawal paths were read end to end: `_requestWithdrawFromBank` →
`executeWithdrawFromBank` re-checks balance inside `_executeWithdrawal`;
`withdrawFromBankWithAuth` enforces `_nonce == nextWithdrawalNonce[owner]` and
`owner == signer`. No replay, no cross-account credit, no balance inflation.

## 5. Honest limitations

- The deployed implementation is **not** the repo snapshot, and its source is
  not published (Sourcify returns `match: null`). My reading of the live build
  is behavioural: selector sets, error-string sets, and byte diff locality. I
  verified the *delta* is small and that the price-safety checks remain; I did
  not decompile the whole live contract.
- No Foundry PoC was written, because no candidate survived to the point where a
  PoC would prove anything payable. Writing one for P39 would have demonstrated
  a non-vulnerability.
- This is a negative result over the time spent, not a proof of absence. The
  operator-gated paths (`trade` construction, oracle publication) were not
  exercised adversarially beyond reading, and that is where any remaining risk
  most plausibly sits.

## 6. Bottom line

Nothing here is worth sending to `bounty@mnx.fi`. The audit covers the
contract tree densely, the one structural race I found is that audit's own
finding 6.2.16, the deployed-vs-source delta is a removed redundant assertion
rather than a removed safety check, and the unprivileged surface is narrow and
correctly guarded. Sending the P39 delta as a critical would be exactly the
kind of guess dressed as a finding that this operation exists to refuse.

## 7. Second pass ("push harder"): every money-movement primitive re-attacked

After the first negative result I re-attacked the value-moving surface directly
rather than re-reading the audit. Live state was measured, not assumed. **No new
payable finding.** What follows is what was actually tested, and how each lead
died.

### 7.1 Delist-claim ratio front-run — the strongest remaining idea, and it is dormant

`registerDelistClaims` has **no caller check at all**: anyone may register
claims for any account. `_lockDelistClaimRatioIfNeeded` then fixes one payout
ratio from whoever registers *first* (`delistClaimRatioE18 = pot / claimsTotal`,
capped at 1e18, locked once, no recompute). That is the shape of a real
first-mover dilution: register a small claim, lock a ratio before honest
claimants are counted, and let the late majority absorb the shortfall.

Two independent reasons it is not a payable report. **First, it is not novel:**
this is audit finding **6.2.16** almost word for word ("Insolvent delist
settlement can be front-run by registration order"), marked partially fixed, and
the policy excludes known audit findings.

**Second, it cannot be reached.** Measured across **all 68 live markets**
(`delistEpoch()`, `delisted()`): every one returns `delistEpoch = 0`,
`delisted = false`. `_delistClaimsActive()` is `delistEpoch != 0`, so the whole
mechanism is shut on every market. Registration additionally requires
`afterDelisting` and reverts `P92`. The one `delisted = true` market
(`0xef95e96b…`) runs a **different, older implementation** (`0xa56d1bca…`, read
from the ERC-1967 slot) whose `delistEpoch()` **reverts** — the claim epoch does
not exist there, and its bank balance is `0`.

So the lead is real in the abstract and unreachable in the deployment. It
becomes live only if a market is delisted under the current implementation.
That is the one place I would look first on any future delisting.

### 7.2 Vault share-price / donation inflation — closed by how NAV is read

`LiquidityVault.deposit()` prices shares off `navBefore` and `executeWithdrawal`
pays `shares * totalNAV() / totalShares`, so NAV manipulation would be a drain.
`totalNAV()` sums `getAccountBankBalance(...)` — the **accounted** mapping
`bankBalances[account]`, not `token.balanceOf`. A direct token donation moves
the raw balance and leaves every accounted balance untouched, so it cannot
inflate NAV. Confirmed against `_executeWithdrawal`, which debits
`bankBalances[_owner]` and transfers exactly `amount - fee`.

Deposits are also shut to outsiders regardless: live
`vaultDepositWhitelistEnabled = true` on the backstop vault
(`0x18FEC719…`, read from the market's `backstopVault()`), and
`_recordVaultDeposit` enforces `vaultDepositWhitelist[depositor]`.

### 7.3 Withdrawal accounting — conserves exactly

`withdrawFromBankWithAuth` is `withdrawalRelayers[msg.sender]`-gated, binds the
nonce into the EIP-712 digest, requires `_nonce == nextWithdrawalNonce[_owner]`,
requires `signer == _owner`, and advances the nonce before transferring.
`_executeWithdrawal` requires `_feeAmount < _amount` and
`bankBalances[_owner] >= _amount`, debits `_amount`, decreases liabilities by
`_amount`, and pays `amountOut + fee == _amount`. No path mints, double-pays, or
leaves liabilities above backing. `_quoteRelayedWithdrawal` is a flat fee with
`amountOut = 0` correctly rejected.

### 7.4 Oracles — the earlier "unprivileged `setPrice`" reading was my error

My first-pass function scan listed `setPrice` as unprivileged; that was a
scanner artifact, not a real gap. Both writers are updater-gated:
`ImmutableBackendPriceOracle.setPrice` and
`ImmutableBinaryBackendPriceOracle.setPrice` require
`updaters[_msgSender()]`, and `PythAnchoredOracle.submitSecondaryPrice` requires
`updaters[_msgSender()]`. I also misread `addresses()` on the first attempt —
`0xE546…` is `marginMath`, not the oracle; the live oracle is `0x09a2…`
(`PythAnchoredOracle`, 19034 bytes, `maxUpdateBps = 250`, `maxStaleness = 900`,
`minUpdateInterval = 45`, `secondaryBandBps = 2000`).

The residual, and it is **operator-trust rather than a contract bug**: the
secondary HL price is explicitly not cryptographically verified. It is bounded
only by ±2000 bps of a freshly-proven Pyth close and then stepped by
`_boundToMaxUpdate`. A compromised updater key is a price-input risk, not an
unprivileged one. `OracleFactory.deployBackendPriceOracle` is permissionless,
but a deployed oracle is inert until the owner installs it via
`Perpetual.setOracle` (`onlyOwner` + `_requireFactoryOracle`), so factory access
grants nothing.

### 7.5 Permissionless settlement and index refresh — idempotent

`GlobalIndexUpdater.updateGlobalIndexes` only forwards `updateGlobalIndex()` to
markets; `Perpetual.updateGlobalIndex` and `_computeFundingIndex` no-op on zero
elapsed time, so it cannot be spam-accelerated. `_settlePendingFunding` returns
`applied = false` when `oldIndexValue == newIndexValue` or `qPos == 0` and
otherwise writes the new index, so repeated `settleFundingForAccounts` calls
cannot double-apply a funding delta. Flat accounts are deliberately not
re-baselined, so no one can create packed-account slots for arbitrary addresses.

### 7.6 Remaining gates re-confirmed

`IsolatedADL.trade` requires `_msgSender() == perpetual`.
`closePosition` is `onlyValidCaller(_account)` (self-service only; a caller
cannot close another account). `cancelOrder` requires
`msgSender() == order.maker`; `cancelOrderByHash` is
`onlyCancellationOperator`. The live `trustedForwarder` is a real 3757-byte
`MNXMinimalForwarder` (not an EOA) whose `execute` requires
`relayers[msg.sender]`, so the `msgSender()` calldata-suffix trust is not
reachable by an arbitrary caller.

### 7.7 What this pass did not settle

The second pass re-confirmed a narrow, well-guarded unprivileged surface; it
does not prove absence. The genuinely under-tested region remains the
**operator-gated** code: `trade` batch construction and the ADL planner. Both
are trusted-role paths, so a flaw there needs either a compromised operator key
or an operator-delegated entrypoint I did not find — and neither is an
unprivileged attack, which is what this mission is scoped to. Still no evidence
that would justify an email to `bounty@mnx.fi`.
