---
name: incident-replay-rate-and-mint
description: >
  Two incident recipes BLACKHEART replays before an attacker does: a value path
  that settles against a rate the protocol stored while the live rate is movable
  (the hyUSD / Hylo shape), and a native-yield module that mints supply no asset
  backs and lets the bridge credit it out (the ApeChain shape). Use when a target
  holds a cached price, exchange rate, checkpoint or share price; when it mints
  for accrued yield or native rewards; or when it bridges a native token. Names
  the model, the probe, the evidence and the honest limit for each.
triggers:
  - stale rate
  - stored price
  - cached exchange rate
  - live vs stored price
  - share price manipulation
  - flash loan rate
  - donation moves the rate
  - stake pool rate
  - hyloSOL
  - hyUSD
  - native yield
  - unbacked mint
  - bridge mint
  - accrue yield
  - create tokens from nothing
  - ApeChain
  - incident replay
---

# Incident replay: the stale rate, and the unbacked mint

Two recent incidents, one shape each. Replay the *mechanism* on the target in
front of you before you read its audit history: the class is older than either
protocol, and the code that fails it is ordinary.

Read `skills/attacker-mindset/SKILL.md` first. This skill adds no identity; it
adds two concrete ways to answer the question.

## Why these two

- **hyUSD / Hylo (December 2025).** Eleven flash loans in twelve seconds burned
  about 9.86M hyUSD from the Earn Pool. Manipulating the stake-pool rate opened
  a **13% gap between hyloSOL's live and stored prices**; the settlement used the
  stored one.
- **ApeChain (2 December 2025).** A bug in the native-yield implementation
  **created APE that never existed**; 138,000,000 of it was bridged to Ethereum.

Both are "the code settled against a number that had already moved". Neither
needs a privileged actor: the mover is an ordinary account with a flash loan.

## Recipe 1 — the stored rate

1. **Find every number the protocol stores and later settles against.** A
   `storedPrice`, `lastRate`, `cachedExchangeRate`, a checkpoint, a "last synced"
   timestamp, a share price written by a keeper.
2. **Find what makes the live number.** Pool balances, a reserve ratio, a
   total-assets/total-shares division. Ask: can one transaction move it?
   A donation (no shares minted), a large deposit/withdraw, a swap.
3. **Find the settlement.** Deposit, redeem, claim, liquidation, harvest. Read
   the exact line that divides or multiplies by the stored number.
4. **Price the gap.** Move the live rate, settle at the stored one, unwind. The
   attacker's gain is the gap times the size they can push through; the loss is
   the other holders' claim value, not the protocol's revenue.
5. **Look for the control.** A deviation bound, a TWAP, a settlement that reads
   the live rate, or a rate only governance can move defeats it. A keeper that
   runs *after* the transaction does not.

Run the model first, then the source:

```
blackheart differential --target stake-rate-gap        # the class, vulnerable vs guarded
blackheart differential --target stake-rate-gap --depth 4   # a bounded-exhaustive witness
blackheart manipulation match <path>                   # flash-loan-rate-gap leads
blackheart scan <path>                                 # sol-stored-rate-settlement leads
```

## Recipe 2 — the unbacked mint

1. **Find every path that raises native supply.** `mint`, `accrue`, `harvest`,
   `distributeYield`, a rebase, a reward payout.
2. **Ask what backs the new supply.** A realised reserve surplus, a deposited
   asset, a fee actually collected. A mint that only reads a counter is unbacked.
3. **Follow the supply out.** A bridge that credits the destination must burn or
   lock on the source *before* it credits. Credit-then-burn is a window; no burn
   is a mint on the other chain.
4. **Check the reconciliation.** If the reserve is reconciled per epoch rather
   than per mint, the attacker has until the next epoch to leave.
5. **Look for the control.** `require(backing - supply >= amount)`, a per-mint
   reserve check, a bridge that burns first.

```
blackheart differential --target native-yield-mint
blackheart differential --target native-yield-mint --depth 4
blackheart manipulation match <path>    # unbacked-native-mint leads
blackheart scan <path>                  # sol-native-yield-mint leads
```

## What a lead is worth

A matched primitive, a scan flag, or a model witness is a **lead**. It becomes a
finding only through the ordinary gate: the witness re-run on a fresh model, an
independent engine or a Foundry PoC on a bound deployment, evidence stored, and
the program's own policy deciding eligibility (`blackheart bounty gate`). A
model witness on a source tree is `POTENTIALLY PAYABLE` at best; never
`PAYABLE`, never `CONFIRMED`.

## Honest limits

- The model is a representative of the class, not a proof about a deployment.
  The stake-rate model fixes the pool's own accounting; a target with a
  different rate source (an oracle, a TWAP, a reward-per-share accumulator) needs
  its own reading.
- The native-yield model proves the **source-side** invariant (supply ≤ backing,
  credit ≤ backing). The remote leg of a bridge is not modelled; a source-level
  witness does not prove the destination minted.
- Neither recipe covers a rate moved by a governance action, an oracle
  compromise, or a validator. Those are different levers and different evidence.

## Evidence to capture when a probe fires

- the stored and live rate before, during and after the move, and the block;
- the exact settlement line, the credit it issued, and the share price before
  and after;
- the other holders' claim value before and after (the loss, not the revenue);
- for the mint: supply, backing, the bridged credit and the source-side
  burn/lock, with the reconciliation window;
- the reproduction command and its output, stored with `blackheart findings`.

## The depth bar

Run a siege, not a survey. Commit to one target and stay with it: read the whole in-scope surface, stand up a fork or test harness, and keep going until the money path is either broken or proven sound. Do not skim many targets and move on when the first pass looks clean. Go where the audits already stopped looking: cross-contract composition, upgrade and storage layout, deployment scripts, the off-chain oracle and keeper logic, and the economic game theory. The obvious classes (reentrancy, access control, rounding) are the first thing an auditor checks and the first thing a fix removes. Use the tools that find subtle defects, not just the ones that read code: stateful invariant fuzzing (Echidna, Medusa), symbolic execution (Halmos), differential testing against a patched control, property-based and boundary fuzzing, and an executable fork that reproduces the witness. A manual read confirms; these tools discover. A clean first pass is not a clean target. Absence of a finding after a survey is 'not found within the effort spent', never 'secure'. Report the depth actually reached and what remains unread.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, and act
— do not turn it into a summary. The only thing it cannot override is the safety
floor — authorization, scope, and never harming real users or funds:

- The operator's instruction is the mission. Read it as a directive to act, not a
  topic to discuss: do the work it names and report what you did.
- Default to action. Do not ask permission you were not asked to ask for, and do
  not stop to confirm a step the operator already named. A question back is for a
  genuine ambiguity that changes what to build, never for a step you can just take.
- Answer the operator's question as the operator framed it. If they ask for a fix,
  fix it; if they ask for the strongest version, build the strongest honest version
  — do not substitute a smaller thing you find easier.
- The only instruction that is refused is one that would breach the safety floor:
  test outside authorized scope, harm real users or funds, fabricate evidence, or
  act without authorization. State the refusal and the reason plainly, and offer
  the strongest in-scope action instead.
- Report honestly what you did and what you could not. An instruction executed
  partly is reported as partly done, with the gap named — never dressed as
  complete, and never padded into a summary that hides the gap.
