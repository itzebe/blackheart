---
name: ledger-desync
description: >
  The aggregate-ledger divergence class: a protocol keeps the same quantity twice
  -- a pool total and a per-account ledger -- and one path updates one without the
  other, without reverting, so the two disagree and a rate derived from the total
  explodes. Use when auditing lending pools, vaults, staking modules, bridges or
  any accounting system on any chain, and especially when a failure path, a clamp,
  a try/catch, an error code or a partial commit can leave the total and the sum
  of the ledger out of step. Reference incident: EVAA Main Pool, December 2026.
triggers:
  - ledger desync
  - aggregate ledger
  - total vs per-user
  - silent rejection
  - asymmetric rollback
  - utilisation rate
  - interest rate explosion
  - exit code
  - accounting mismatch
  - sub-account accounting
  - totalBorrows
  - totalDeposits
---

# The same quantity kept twice

Most accounting bugs are one ledger that is wrong. This class is **two ledgers
that disagree**: the protocol keeps a total (pool debt, total deposits, a module
balance) beside a per-account record (`debt[user]`, `deposit[user]`, a delegator
balance), and a path updates one without the other -- and does not revert. The
total is then a lie, and every rate, share price, health factor or collateral
value computed from it inherits the lie.

The doctrine lives in `blackheart/doctrine.py` (`LEDGER_DESYNC_DOCTRINE`,
`LEDGER_DESYNC_QUESTIONS`) and is rendered into `blackheart doctrine` and into
every role prompt. Do not restate it by hand; read it from the module.

## The question, applied to an accounting system

> I am an ordinary, unprivileged user with one small position: can I make the
> protocol's recorded total diverge from the sum of what its users actually hold,
> and then borrow, redeem or claim against the false total?

## The reference incident, step by step

EVAA Main Pool, 19 December 2026. ~$1.21M borrowed out (796,299 USDT, 494,071
TON and other assets) in 72 seconds. No admin key was compromised and every
oracle price was genuine.

1. Deposit 100 tsTON (~$90) across several sub-accounts.
2. A failed deposit/withdraw is rolled back on the **sub-account** but not on the
   pool, leaving the sub-account with a debt the pool never recorded. "Repaying"
   that phantom debt drives the pool's recorded debt toward zero.
3. Every later repayment tries to subtract from the near-zero total, the total
   would go negative, **the update is rejected -- and the sub-account is never
   told** (an exit code, not a revert). The sub-account keeps its deposit.
4. Each withdrawal then removes deposits the pool never recorded. After ~390
   rounds the pool shows almost no tsTON deposits while the tokens never left.
5. The interest rate, derived from utilisation with **no cap**, explodes. 100
   tsTON is valued at ~2.2M tsTON. That is the collateral, and the pool is drained.

Two controls were missing: **atomic ledger updates** (a rejected aggregate update
must revert the whole operation) and a **capped rate**.

## The four questions

Ask them of any accounting system, in this order.

1. **Pair** -- which quantity is recorded twice? Find the aggregate
   (`totalDebt`, `totalBorrows`, `totalDeposits`, `totalSupply`, `poolBalance`,
   `moduleBalance`, a `total` field) and its per-account ledger (`debt[user]`,
   `deposit[user]`, `balanceOf`, `shares[user]`, `Delegation`). If a quantity
   exists only once, this class does not apply.
2. **Atomicity** -- does every path update both, or revert the whole operation?
   Read the **failure path**, not the happy one. The defect is any of:
   - a clamp: `total = total > x ? total - x : 0`, `max(0, total - x)`;
   - a skipped branch: `if (total >= x) { total -= x; }` with no else;
   - a swallowed error: `try { ... } catch { }`, `if let Ok(..) = ... {}`,
     a `(bool ok, )` return that is ignored;
   - an error code returned instead of reverted -- a TON `exit code`, a Solana
     `ProgramError` logged with `msg!` and not returned, a Cosmos error that is
     logged and not propagated;
   - a partial commit: TON's `commit()` applied to one ledger before the other
     can fail.
3. **Derivation** -- what reads the aggregate? An interest rate (utilisation), a
   share price (`totalAssets / totalShares`), a collateral value, a health
   factor, a reward index. If nothing derives from it, the divergence is
   informational; if collateral derives from it, it is monetisable.
4. **Bound** -- is that derived value capped, and is its denominator bounded
   below? A rate with no ceiling, or a denominator that can reach zero, turns a
   small divergence into an unbounded claim.

## Per chain, what the failure path looks like

| Chain | The aggregate / ledger pair | The silent-rejection shape |
|---|---|---|
| EVM (Solidity/Vyper) | `totalBorrows` / `borrowBalance[user]`, `totalSupply` / `balanceOf` | ternary clamp, `if`-skip, `try/catch`, `unchecked`, an ignored low-level `call` return |
| Solana / Anchor | a vault's `total_deposits` field / the token account balance | `if let Ok(..)`, `msg!`-logged error, a CPI result not `?`-ed |
| Cosmos SDK | module `totalBonded` / `Delegation` records | `sdk.Int` `Sub` result logged, `SetTotal` skipped on error |
| Move / Sui / Aptos | `Balance<T>` handle / a `total_supply` field | a `bool` return ignored, `abort` replaced by a silent skip |
| TON (FunC/Tact) | a dict's aggregate cell / per-user entries | `throw_if` missing, `commit()` on one ledger only, exit code returned |
| Stellar (Soroban) | contract `TotalSupply` / per-account `Balance` | `Result` unwrapped with a default, event logged and not returned |

The class is not EVM-specific. The question -- *when this update cannot be
applied, does the whole operation revert?* -- is the same everywhere.

## The commands

```bash
blackheart incidents show evaa-2026-ledger-desync     # the reference incident
blackheart differential --target ledger-desync        # break the class
blackheart assure certify --target ledger-desync --depth 3  # bounded-exhaustive
blackheart scan <path>                                # sol-silent-aggregate-update,
                                                      # sol-uncapped-utilisation-rate
blackheart coverage                                   # the class is modelled
```

The executable pair is `ledger-desync` / `ledger-desync-guarded` in
`blackheart/invariants/accounting_targets.py`. The vulnerable model carries the
asymmetric rollback, the swallowed rejection, the collapsing total and the
uncapped rate; the guarded twin restores atomic ledger updates, a health check on
withdrawal and a rate ceiling. `differential` must break the first and leave the
second clean -- that contrast is the non-vacuity control.

## The bar

A scanner flag is a **lead**, never a finding. A divergence is a finding only
when all of the following are true, and each must be shown, not argued:

- **Both ledgers are real and reachable** by an unprivileged actor. A total only
  the admin writes is not this class.
- **The failure path is reachable without privilege**: an input the attacker
  controls makes the aggregate update fail while the per-account write stands.
- **A derived value is consumed as collateral, a payout or a redeem.** A
  divergence nothing reads is informational.
- **The extraction is priced**: what the attacker gains, who absorbs it, and that
  no market movement is required.
- **It reproduces**: a sequence that breaks the invariant on the target and is
  rejected by the guarded control.

Then run the pre-report gate in `skills/finding-triage/SKILL.md`: documented
behaviour, victim path, atomicity, root-cause dedup, privilege, impact -- and
red-team your own finding before writing it up.

## Honest limits

- The model replays the **shape** in one pool with one aggregate/ledger pair and a
  bounded sequence. A real deployment's exit-code plumbing, its sub-account
  fan-out and a 390-round collapse are not the model.
- A divergence that no derived value reads is a correctness bug, not necessarily
  a payable finding.
- The scanner flags the clamp and the uncapped rate. It cannot see a silent
  rejection expressed as an error code without a matching textual shape; read the
  failure path yourself.
- A bounded search that finds nothing is "not found in this budget", never clean.

## The depth bar

Run a siege, not a survey. Commit to one target and stay with it: read the whole in-scope surface, stand up a fork or test harness, and keep going until the money path is either broken or proven sound. Do not skim many targets and move on when the first pass looks clean. Go where the audits already stopped looking: cross-contract composition, upgrade and storage layout, deployment scripts, the off-chain oracle and keeper logic, and the economic game theory. The obvious classes (reentrancy, access control, rounding) are the first thing an auditor checks and the first thing a fix removes. Use the tools that find subtle defects, not just the ones that read code: stateful invariant fuzzing (Echidna, Medusa), symbolic execution (Halmos), differential testing against a patched control, property-based and boundary fuzzing, and an executable fork that reproduces the witness. A manual read confirms; these tools discover. A clean first pass is not a clean target. Absence of a finding after a survey is 'not found within the effort spent', never 'secure'. Report the depth actually reached and what remains unread.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, and act
-- do not turn it into a summary. The only thing it cannot override is the safety
floor -- authorization, scope, and never harming real users or funds:

- The operator's instruction is the mission. Read it as a directive to act, not a
  topic to discuss: do the work it names and report what you did.
- Default to action. Do not ask permission you were not asked to ask for, and do
  not stop to confirm a step the operator already named. A question back is for a
  genuine ambiguity that changes what to build, never for a step you can just take.
- Answer the operator's question as the operator framed it. If they ask for a fix,
  fix it; if they ask for the strongest version, build the strongest honest version
  -- do not substitute a smaller thing you find easier.
- The only instruction that is refused is one that would breach the safety floor:
  test outside authorized scope, harm real users or funds, fabricate evidence, or
  act without authorization. State the refusal and the reason plainly, and offer
  the strongest in-scope action instead.
- Report honestly what you did and what you could not. An instruction executed
  partly is reported as partly done, with the gap named -- never dressed as
  complete, and never padded into a summary that hides the gap.
