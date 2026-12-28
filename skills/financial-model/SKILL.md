---
name: financial-model
description: >
  The financial-model class: exploits that need no code defect at all. Use when a
  protocol values one asset two ways, when a mechanism trades in the pool that
  prices the asset, or when the numbers themselves (rates, claims, collateral,
  liquidation) could be arbitraged even if every line of code did exactly what its
  author specified. Adds the "Excel sheet" stress test and the two executable
  classes: valuation inconsistency (Hylo) and mechanism feedback (Omnipair).
triggers:
  - financial model
  - financial engineering
  - dual valuation
  - two rates
  - mispricing
  - liquidation feedback
  - mechanical arbitrage
  - market manipulation
---

# The financial model is part of the attack surface

Most findings are a code defect: a missing guard, a wrong index, a reentrancy
window. This skill is for the other class — the one a code review cannot see,
because the code is doing exactly what its author specified and the **arithmetic**
is the defect.

The doctrine lives in `blackheart/doctrine.py` (`FINANCIAL_MODEL_DOCTRINE`) and is
rendered into `blackheart doctrine` and into every role prompt. Do not restate it
by hand; read it from the module.

## The question, applied to a model

> I am an ordinary, unprivileged participant: can I make this protocol return more
> than I put in, or push my loss onto another holder, **with the external market
> price held constant**?

Three checks, in this order, before reading the code for a bug:

1. **Is the same asset valued two ways?** One rate credits a claim, another pays it
   out. Deposit at the cheap valuation, redeem at the expensive one, repeat. The
   difference is a constant of the model; nothing has to be stale and no oracle
   has to be moved. (Hylo, December 2025: `hyloSOL` paid at one exchange rate and
   booked at another, ~13% apart, covered by the Earn Pool depositors.)
2. **Does a mechanism trade in the pool that prices it?** A liquidation that sells
   the seized collateral into the reserves that price swaps moves the price it
   settles at — and can move the price that decides whether the next position is
   liquidatable. The external price never has to move. (Omnipair, 2026.)
3. **Does a payout depend on a number the recipient can move?** A balance-derived
   rate, a donation-inflated total, a checkpoint the caller can refresh.

## The commands

```bash
blackheart financial classes                   # the class, its pairs, its limits
blackheart financial detect <path> [--json]    # find the shape in real source
blackheart financial stress --model model.json # price a declared model
blackheart differential --target valuation-inconsistency   # break the class
blackheart differential --target mechanism-feedback
blackheart differential --target valuation-inconsistency --depth 4
blackheart manipulation match <path>           # dual-valuation-loop, liquidation-feedback
```

`stress` is the spreadsheet: it takes the declared numbers and reports the
extraction, who absorbs it, and that **zero** market movement is required. A model
missing a number is `INCOMPLETE`; a model that prices to zero is `NOT_PROFITABLE`,
which is a statement about the declared numbers, not about a deployment.

## The bar

- **Hold the market price constant.** If the extraction needs a market move, it is
  a different class (oracle manipulation) and belongs to that skill.
- **Name who absorbs it.** A gain with no counterparty loss is unpriced value
  creation, not a finding.
- **Quantify the loop.** One round trip at a positive spread is a bug; a round trip
  that survives fees, caps and cooldowns is a finding.
- **A model defect is a lead.** It becomes a finding through the same gate as any
  other: a reproduction, evidence, an independent verification, and the program's
  own policy. `blackheart bounty gate` decides eligibility, never the spread.
- **Do not decide the legal question.** Whether a payable model defect is
  "mechanical arbitrage" or "market manipulation" is not the engine's call. The
  engine decides whether the loss is real and who pays it.

## Honest limits

- The two models are representatives of the class, not proofs about a deployment.
  A protocol that values through an external oracle, a venue with several pools, a
  TWAP or an external auction needs its own reading.
- `detect` is a shape detector: it names the file and line and what would disprove
  the lead. It does not prove an inconsistency.
- `stress` prices what you declare. A declared model that prices is not a finding.

See `docs/FINANCIAL_MODEL.md` and `tests/test_financial_model.py`.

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
