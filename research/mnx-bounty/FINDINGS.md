# MNX bounty mission — findings

Target: MNX (mnx.fi), derivatives exchange on MegaETH mainnet (chain 4326).
Scope: unauthorized account access, signature replay, under-collateralization,
oracle manipulation, vault theft, delist-accounting bugs.
Bounty: bounty@mnx.fi, USDC. Critical = 10% of funds hit (min $25K). Medium/Low cut 2026-09-25.

**Verdict: NO PAYABLE FINDING.** No unprivileged fund-loss path proven.

## Contracts reviewed in full
Perpetual (all money paths), MarginBank, IsolatedTrader, IsolatedADL, Evaluator,
LiquidityVault, AccountManager, SignatureVerifier, PythAnchoredOracle,
ImmutableBinaryBackendPriceOracle, PositionBalanceMath, BaseMath, PackedStateLib.

## Method
Targeted code review of every money-moving path, plus three property
simulations (600,000-trial binary margin-removal gate, 400,000-trial binary
short removal, 200,000-trial delist ratio conservation), plus on-chain state
verification of all 68 markets, plus the project's own
`scripts/verify-mainnet.py` deployment check after a forced clean rebuild.

## Live deployment state (verified on-chain, chain 4326)
- 68 markets. All perps point at the same runtime code: 67 proxies delegate to
  `0x53b72b41…5275`, one (ANT, market 86) delegates to `0xa9af5b1b…6be0` — the
  two addresses hold **byte-identical** code (verified), so there is one Perpetual
  implementation, deployed twice. All traders `0xa9c8010b…cd6f`.
- 7 binary_future markets (ANTHTOP26, DISTILL, DPREZ, PNP27, RSI, SSITOP, TAKEOFF)
  with binary_take_risk_fraction 0.05–0.33 and binary_oracle_risk_fraction 0.057–0.33.
- `bankruptcyGateDisabled` = false on all 68; `bankruptFlaggedCount` = 0 everywhere.
- Delisting mechanism dormant: `delisted()` = false and `delistEpoch()` = 0 on all
  68 markets, both calls **succeed** (0 reverts, 0 errors) — the state is a real
  zero, not a failed read.

## T8 — binary max-loss collateral floor vs getMaxRemoveableMargin (RESOLVED, no finding)
`_removeMarginFromSettledAccount` overrides the generic margin math for binary
shorts with `_getBinaryShortMaxRemovableMargin` = `floor * mro` (a *fraction* of
the floor, tighter than the generic path). The post-removal
`_verifyMarginRatioForAccount` then applies Case 0 (`curMR >= IMR` early return),
Case II (`curMR >= oldMR`), Case III/IV. 600,000-trial simulation of the exact
gate: every apparent "floor breach" was a legitimate Case 0 early return on a
properly leveraged position, never a floor violation on a max-loss-collateralized
one. The earlier generic-formula BREACH was an artifact of using
`IMarginMath.getMaxRemoveableMargin`, which Perpetual overrides for binary shorts.

## Deployment integrity — REPRODUCIBILITY GAP (not a payable finding)

Ran the project's own acceptance script `scripts/verify-mainnet.py` after a
`forge build --force` and all four profiles (`default`, `forwarder`,
`deployed-2026-08-06`, `deployed-2026-07-18`):

    python3 scripts/verify-mainnet.py
    -> 287 of 423 contracts match
    -> Perpetual     68x  NO MATCH   (all 68 markets)
    -> IsolatedTrader 68x NO MATCH   (all 68 markets)

Every other contract matches its published source exactly, including
MarginBank, LiquidityVault, AccountManager, Evaluator, IsolatedADL,
FundingOracle, MarginMath, Guardian, OracleFactory and all three oracle
implementations. So the two most critical contracts — the ones that hold and
move the money — are the only two that do not reproduce from the published repo.

What the divergence actually is (measured, not guessed):
- Live Perpetual keeps 92 of the 93 `P*` revert codes in the source. The single
  absent code is **P39**, the uniform-clearing-price invariant at
  `Perpetual.sol:1243`.
- Live Perpetual exposes one selector the source does not: `0x2c498b71`. Probed
  on a live market proxy it is a pure constant getter returning `2` (no storage
  read, no write, `cast estimate` succeeds from a random EOA). Not a privileged
  or state-mutating entrypoint.
- Live IsolatedTrader: selector set is *identical* to the current source build
  (38 selectors). The 2026-08-06 build has only 37, so live is newer than that
  snapshot and carries the binary fee/rounding work. Byte-level differences are
  confined to the immutable/library-link and metadata ranges plus optimizer
  scheduling, i.e. a different build of essentially the same source.

Why the P39 gap is not exploitable by the attacker in scope:
`trade()` is gated by `require(settlementOperators[sender], 'P10')`
(`Perpetual.sol:1150`). Without P39 a settlement operator could clear one batch
at more than one price. That requires the privileged operator key, which is
outside the unprivileged attacker model, and every individual fill still passes
`verifyMarketTakeBoundChecks` against the oracle (Evaluator.sol:437/533), so no
fill can be priced outside its band regardless. Reported to the team as a
reproducibility and defence-in-depth note; explicitly NOT claimed as a
vulnerability.

## T3 — delist ratio lock on partial population (RESOLVED, no finding)

Concern: `_lockDelistClaimRatioIfNeeded()` runs from the permissionless
`settleDelistClaims`, so the first caller after the delay could lock the ratio
on a partially-populated denominator. Registration then closes (P88 requires
`!delistClaimRatioLocked`), so later claimants fall to the straggler path.

Not exploitable, for three independent reasons:
1. The lock is benign by construction. `_delistClaimRatioFor` clamps at 1e18, so
   a ratio can never exceed 1; a registered claimant is paid
   `claim * ratio <= claim`, i.e. never more than its own snapshot.
2. `_lockDelistClaimRatioIfNeeded` writes `feePoolAccruedAmt` down to
   `retainedFeeE18Raw`, so the registered payouts are always backed by
   collateral the ratio was derived from. A straggler is additionally capped by
   the audit-#41 reservation `floor(outstanding * ratio)`, so it cannot take
   collateral owed to unsettled registered claimants.
3. The mechanism is DORMANT on-chain. Verified across all 68 markets:
   `delisted()` = false and `delistEpoch()` = 0 everywhere (0/68, 0/68), and both
   calls succeed rather than reverting, so the zeros are real state. With no
   epoch, `_delistClaimsActive()` is false and both registration and locking are
   skipped entirely.

Even in a live delisting the worst a first-mover gains is its own pro-rata
share slightly earlier; it cannot extract value belonging to another account.

## T4 — same-side merge leaving `merged.mro` at the child's value (RESOLVED, no finding)

Concern: in `_mergeInheritedPosition`, the same-side branch never assigns
`merged.mro`, so it keeps `childPosition.mro`; a higher-leverage vault child
could supposedly absorb a lower-leverage distressed position at a favourable
ratio.

Not exploitable. Equity is conserved by construction:
`merged.margin = totalEquity - _positionPnl(merged, price)`, where
`totalEquity = _positionEquity(child) + _positionEquity(inherited)`. Therefore
`_positionEquity(merged) = merged.margin + pnl(merged) = totalEquity` exactly —
the merged account's equity equals the sum of the two accounts' equity no matter
what `mro` is. `mro` is a *policy* value (the leverage/IMR tier applied to
subsequent opens and to margin-ratio gating), not a term in equity, so leaving
it at the child's value cannot create or destroy value. The backstop merge is
also gated on `requiredMargin >= 0` (P43) and uint128 range (P44).

## Other surfaces (reviewed, no finding)
- MarginBank: `transferMarginToAccount` is `onlyBankOPerators`; direct withdrawal
  is owner-gated with timelock + expiry; relayed withdrawal binds destination into
  the EIP-712 signature and checks `msg.sender` (not msgSender) against the
  relayer allowlist; `_requireSufficientCollateral` holds
  `token.balanceOf >= totalBankLiabilities` on every liability increase.
- LiquidityVault: `totalNAV` reads on-chain bank balances + per-market equity;
  `deposit` prices shares off `totalNAV()` with no donation-inflatable term;
  collateral constrained to 18 decimals.
- PythAnchoredOracle: writes are signed-target, `maxUpdateBps`-rate-limited,
  one-per-block, min-interval, freshness-checked; updater set is owner-managed.
  Not attacker-drivable.
- Signatures: EIP-712 domain bound to `address(this)` + chainid + per-contract
  name/version; margin nonces are per-account consumed-once; `_isValidAccountSigner`
  requires a live market permission.
- Order fills: `_fillQuantity` accumulates and enforces `<= order.quantity`, so a
  signed order cannot be double-filled inside one batch.
- `trade()`: single trader per batch, settlement-operator gated (`P10`),
  witnessed-bankruptcy gate (P87), post-fill `_verifyAccountState`. Uniform
  clearing price (P39) is present in source but NOT live — see the deployment
  section; it is bounded by the operator gate and per-fill take bounds.

## Honest limitations
- Not a formal proof; sampling + targeted reasoning, not exhaustive enumeration.
- Live build not byte-identical to published source (see above) — residual
  uncertainty is confined to code that is not on any fund-loss path I could reach.
- Off-chain matching engine is out of scope and unreviewed; only on-chain
  settlement was assessed.
