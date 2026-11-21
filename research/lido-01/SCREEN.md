# LIDO-01 — screening the Lido V3 vault stack (and a look at Across)

**Date:** 2026-11-21 · **Status:** `SCREENED — NO QUALIFYING LEAD YET`
**Target:** `lidofinance/core` @ `2bd5322` (the commit whose `VaultHub` was proved
byte-identical to the deployed implementation on 2026-11-21, see
`research/bounty-monitor/evidence/2026-11-21-lido-deployed-vs-repo.md`).
**Channel:** Immunefi, Lido — live, maximum bounty **$2,000,000**, PoC required,
page last updated 2026-11-20. Nothing was submitted; no participation gate was
crossed.

## Why this target, and not another

| candidate | live | source verified | value at stake | why not |
|---|---|---|---|---|
| Uniswap v4 | yes | yes | very high | three audits + formal verification; the cheapest bug class is already dead |
| Across Spoke | yes | yes | mid | screened too, below; new code but bridge accounting is heavily reviewed |
| Safe | yes | yes | mid | program **closed** (register) |
| Layer3 | yes | yes | low | HackenProof — the operator excludes that platform |
| **Lido V3 vaults** | yes | **yes, proved** | **very high** | new code (2025-26), accounting-heavy, $2M program |

Lido V3 is the only live, permitted target here where the *newest* value-moving
code sits, and the bug class that pays is accounting — the one this repository
models best.

## What was screened, and what it cost to read

`contracts/0.8.25/vaults` — VaultHub, StakingVault, LazyOracle, OperatorGrid,
VaultFactory, Permissions/Dashboard, PredepositGuarantee: 17 files, 18 contracts,
340 functions.

| | leads |
|---|---:|
| first pass | **48** |
| after fixing three rule defects (below) | **20** |
| of those, read and cleared | 13 |
| still open | 7, all recognisable at a glance |

## The three rule defects the screen exposed (fixed, tested)

1. **`unguarded-state-changer` was blind to a guard one call away.** Lido splits
   every money path: `withdraw` → `_withdraw` (in `Permissions.sol`) which carries
   `onlyRoleMemberOrAdmin(WITHDRAW_ROLE)`. The rule read the wrapper's body only,
   so **34 of 48 leads were the rule's own blindness** — including `mintShares`,
   `mintStETH`, `mintWstETH`, `withdraw`, `burn*`, `rebalanceVault*`, i.e. exactly
   the functions a reader must trust.
2. **`unguarded-initializer` did not follow `super._initialize(...)`.** It called
   `Dashboard.initialize` unguarded; the one-shot guard is on
   `Permissions._initialize` (`internal initializer`).
3. **Two hops were invisible.** `mintStETH` → `_mintSharesWithinMintingCapacity`
   → `_mintShares` (guarded) needed a closure, not a single hop.

All three now resolve through a tree-wide, transitive guard set restricted to
internal helpers, plus OZ's `grantRole`/`revokeRole` verbs. 34 → 7 leads on the
same tree; 4 new tests in `tests/test_ingest.py`, each with its unguarded control.

## Money paths read and cleared (do not re-read these)

- `Dashboard.withdraw/mintShares/mintStETH/mintWstETH/burn*/rebalanceVault*` —
  every one reaches `onlyRoleMemberOrAdmin(...)` in `Permissions`.
- `Dashboard.fund` → `_fund` (`FUND_ROLE`); `fundable` only funds `msg.value`.
- `VaultHub.withdraw/rebalance/mintShares/burnShares` — `_checkConnectionAndOwner`.
- `VaultHub.decreaseInternalizedBadDebt` — `accounting` only.
- `VaultHub.forceRebalance` / `settleLidoFees` — permissionless by design, bounded
  by `_obligationsShares` and the fresh-report requirement.
- `VaultHub.collectERC20FromVault`, `proveUnknownValidatorToPDG` —
  `_checkConnectionAndOwner`.
- `LazyOracle.updateReportData` — `accountingOracle` only. `updateVaultData` —
  permissionless, but the leaf is a double-keccak of the full tuple and the proof
  is verified against the oracle-set root; `removeVaultQuarantine` — vaultHub only.
- `StakingVault.triggerValidatorWithdrawals/ejectValidators` — `onlyOwner` /
  node-operator; the caller-supplied refund recipient only receives **the caller's
  own overpaid fee** (`msg.value - totalFee`), not protocol funds.
- Minting capacity vs health: `capacity = V - max(ceil(V·rr/10000), minReserve)`
  and `locked(L) = L + ceil(L·rr/(10000-rr))` are algebraically the same curve
  (`capacity·10000/(10000-rr) == V` at `L = 0`), and
  `remainingMintingCapacityShares` subtracts the existing liability, so a vault
  cannot mint past its own reserve by re-minting.

## The 7 remaining leads, and why they are not bugs

`StakingVault.acceptOwnership` / `transferOwnership` (OZ Ownable2Step overrides;
the check is inside the base call), `Dashboard.transferVaultOwnership`
(confirmation-gated), `Dashboard.recoverFeeLeftover` (permissionless, pays
`feeRecipient` only), `PredepositGuarantee.proveWCAndActivate` /
`activateValidator` / `proveInvalidValidatorWC` (permissionless proof submission is
the design).

## Across Spoke, same screen

14 files, 23 contracts, 126 functions, 19 leads. `speedUpDeposit` /
`speedUpV3Deposit` are depositor-signature gated and the hashstruct binds
`chainId()`, so a cross-chain replay of a speed-up fails; the EIP-712 domain
deliberately omits `verifyingContract` (Across's cross-chain domain) but every
hashstruct carries the chain id. `requestSlowFill`, `depositV3*` are permissionless
by design. Nothing opened.

## Verdict

`SCREENED — NO QUALIFYING LEAD YET.` This is a screen, not an audit: 340
functions were scanned, the money paths were read, and the two classes that pay
most in a vault system (minting capacity and report application) were checked by
hand and found consistent. Cross-contract sequencing across
`VaultHub ↔ OperatorGrid ↔ LazyOracle ↔ PDG` is **not** covered by anything above,
and that is where the next attempt should start.
