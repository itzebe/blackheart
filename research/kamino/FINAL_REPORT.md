# Kamino Finance - mission report (negative result)

Status: **no payable vulnerability found**. This report records what was examined, what was executed,
what holds, and what remains untested. It is a negative result and does not claim the protocol is secure -
it claims that the surfaces below are sound under the stated invariants and budgets.

## Target and scope

- **Programme:** Kamino Finance on Immunefi. Critical severity max **$1.5M** (10% of funds at risk, floor $150k).
- **In scope (public repositories):**
  - `klend` (kamino-lending) - lending market, obligations, reserves, liquidation, e-mode.
  - `kvault` (kamino-vault) - ERC4626-style vaults (the largest TVL surface).
  - `scope` - oracle aggregation (TWAP, price chains, cToken rate).
  - `kfarms` (kamino-farms) - reward farms.
- **Threat model:** an ordinary, unprivileged attacker - no admin key, no trusted-peer position, no
  privileged role. An attack that requires any of these is out of this attacker's reach and was not pursued
  as a finding.

## Method

1. **Static audit** of the four programmes: for each surface, build the invariant model, walk sequences,
   writers and readers, and check rounding direction and gating. Per-surface notes: `RECON.md`.
2. **Executed harness**: a Rust property/fuzz harness that calls the **real** functions (not a re-model) with
   fuzzed and sequenced inputs, built against each repository's pinned `Cargo.lock`. This converts the static
   reasoning into executed evidence.

Both matter: the static pass found no bug and named the invariants; the harness proved those invariants over
1.38M executed cases. A lead that only survived static review was not called a finding.

## Executed evidence (the harness)

Location: `research/kamino/harness/` (test files + README with exact reproduction steps). Toolchain: rust
1.100.1; builds: kfarms 1m23s, kvault 2m07s, klend 2m02s.

| Programme | What is driven | Cases | Result |
|---|---|---|---|
| KFarms | `convert_amount_to_stake` / `convert_stake_to_amount` round-trip | 500,000 | no profit |
| KFarms | top-level `stake`: retroactive reward (differential), emission cap, pre-stake reward, warmup activation | 4 state tests | all hold |
| KVault | `get_shares_to_mint` / deposit / withdraw value round-trip | 300,000 | no profit |
| KVault | `calculate_shares_to_burn` | 300,000 | never under-burns |
| KVault | full `withdraw` path (real `VaultState`/`Reserve`), conservation | 200,000 | no over-payment; conserved within 1 dust |
| KLend | e-mode debt tracker across borrow/repay/new-deposit/full-withdraw | 80,000 ops (10k seqs x 8) | no desync |

All six suites are reproduced from a clean `git checkout` by appending the saved test file and running
`cargo test --lib` (see `research/kamino/harness/README.md`).

## Invariants proven under execution

- **Vault share price:** `floor(aum * shares / total_shares)`; deposit->withdraw never returns more than was
  deposited; the first depositor gets 1:1.
- **Vault withdrawal:** a withdrawer never receives more than their fair share, never burns more shares than
  requested, and the vault's after-state (`token_available + invested`) equals `aum_before - received` within
  one unit of dust - the dust the vault keeps, never the withdrawer. The single unit is provable:
  `disinvest = floor(d*X/C)` while the remaining cTokens are valued as the exact fraction `(C-d)*X/C`, so the
  vault retains `frac(d*X/C) < 1`.
- **Farm rewards:** a second stake earns no retroactive reward (a re-staker has exactly the same pending as a
  one-time staker at the same instant); emitted rewards never exceed `rewards_available`; nothing accrues at
  or before the stake instant; a pending stake activates exactly at `t0 + deposit_warmup_period`.
- **E-mode debt tracker:** after every borrow / repay / new-deposit / full-withdraw, each active deposit's
  tracker equals the true e-mode debt, each active collateral reserve's counter equals that debt, and a
  withdrawn collateral's counter is 0 - including the liquidation-style repay-then-full-withdraw double
  decrement, with no `saturating_sub` under-count.

## Leads examined and dismissed (not payable)

- **Scope `jupiter_lp` stale-AUM timestamp** (`// TODO: find a way to get the last update time`): the price
  comes from the pool's stored `aum_usd` but is stamped with the current slot. A documented limitation, not a
  proven payable bug: it needs JLP as KLend collateral priced by this oracle plus a price move that outpaces
  Jupiter's AUM update, and the live reserve/oracle configuration could not be verified from here.
- **Rollover unconstrained `payer`**: a third party can pay rent for a rollover ticket; no fund movement or
  privilege, benign.
- **E-mode shared deposit-cap griefing**: possible in principle, but bounded (an elevation group admits at most
  six collateral reserves; impact is temporarily blocked collateral, recoverable, not theft or frozen funds).
- **Liquidation, KVault AUM, Scope TWAP, KFarms debt sync**: each was walked sequence-by-sequence and each
  boundary is correctly guarded (see `RECON.md` and commits `f896cbd`, `ff1eb5d`, `febf0bc`, `60b429a`).

## Honest limits (what the harness does not cover)

- **KLend e-mode group switching** (`reset_elevation_group_debts` on leaving a group) is reasoned but not
  fuzzed.
- The withdraw fuzz uses a **single-reserve vault with zero penalty and zero fees**; multi-reserve splits and
  nonzero-fee/penalty paths are not fuzzed. Farm tests use one reward token and a Proportional constant curve;
  `unstake` and early-withdrawal penalties are not fuzzed.
- **Live deployment configuration** (which reserves/oracles are actually wired, real cap values) was not
  verified on-chain; a misconfiguration would not be visible to this harness.
- Cross-program composition beyond the unit-level functions tested is not covered.

These are named gaps, not clean bill-of-health statements. A result not covered here is "not tested", never
"secure".

## Conclusion

No payable vulnerability was found in the examined surfaces, and the money paths - the vault's deposit, share
price, burn and withdraw; the farm's share conversion, reward accrual and activation; and the lending e-mode
debt accounting - are sound under 1.38M executed cases and 13 deterministic state tests. The remaining
surfaces are named above and untested, not cleared.

Engagement commits: `1486c0e` (pivot/recon) ... `f687730` (farm fuzz). Harness and reproduction steps:
`research/kamino/harness/`.
