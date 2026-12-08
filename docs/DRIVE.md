# `blackheart drive` — the self-directed loop

`blackheart drive <path>` is the operator loop that **decides the next thing to
look at itself**. The operator's only job is independent review. It adds **no new
engine**: every phase calls a tested module and every action names the engine that
runs it and the reason it outranks the others.

```bash
blackheart drive path/to/src            # observe, certify, interrogate, ideate, plan, act
blackheart drive path/to/src --poc      # also render and run a PoC for a witness
blackheart drive path/to/src --iterate 3  # keep going deeper on open leads
blackheart drive path/to/src --json     # the same run as data
blackheart drive --tx 0x… --rpc URL     # replay one transaction read-only
blackheart drive --decompiled file.txt  # surface a closed component (bodies unmodelled)
```

## The phases

1. **observe** — detect the language and recover the surface. Solidity and
   Vyper both produce the same `ContractSurface`; a Substrate pallet with a
   `Total`/`Balances` shape is modelled as a `PalletTarget`; an Anchor program
   is modelled as a `SolanaTarget` (its `#[derive(Accounts)]` fields are checked
   for an unbound `mut` account, and its instructions for a CPI with no
   program-id check (resolved through helper calls across modules); lamport
   arithmetic is unmodelled and named).
   All are certified by the same engine. An Anchor program with no accounts
   struct is `BLIND` and points at `blackheart svm study` (a study, never a
   certifier). A language the certifier cannot model is reported `BLIND`
   ("seen, not modelled"), never "clean".
2. **certify** — for Solidity, run `run_source_pipeline` (scan → synthesise →
   bounded-exhaustive certify → value → verify). A negative is `NO_VIOLATION`
   *within the bound*, never a proof of safety.
3. **interrogate** — derive the claims the code makes and try to falsify each.
4. **ideate** — match the manipulation catalog and compose chains; trace
   unprivileged dataflow to a sensitive sink.
5. **plan** — rank the next actions, strongest first. The bands are named
   constants in `blackheart/drive/planner.py`:
   witness (100) > falsified claim (85) > composition (80) > unguarded flow
   (75) > chain (65) > survived claim (55) > primitive (45) > unguarded
   value-moving function (35) > unguarded arithmetic/external-call function (30) >
   untested claim (25).

   A **composition** action exists when a contract holds a state variable whose
   declared type is another contract in the same tree. A single-contract model
   cannot move that contract's state, so the coverage ledger reports the call as
   `LINKED`, not modelled; the composition is the only model that can. The drive
   composes the caller with its link closure (`build_protocol(..., roots=(caller,))`),
   certifies every invariant of the composition, and reports the counterexample
   (`FOUND`), a `BOUNDED` negative, or the gap that stopped the composition. It is
   never a clean result over a model that never left the caller.
6. **act** — execute the top `--budget` actions. A `BLOCKED` action is a
   routing decision (the model has nothing to certify for that claim), not an
   investigation, so it does not spend the budget: a handful of unroutable
   claims cannot starve the actions that can produce a finding. A claim, flow or
   function is **certified**: the driver synthesises the contract's model and runs the
   bounded-exhaustive certifier on the action's own invariant family
   (`authorization:` or `conservation:`). A counterexample is `FOUND` with its
   exact step sequence; a clean search is `BOUNDED` (never `CLEAN`); a witness
   that does not touch the action's function is `UNRELATED`; a lead with no
   executable invariant (a primitive or chain) is `BLOCKED` with the reason
   (a fork probe is needed). **No lead is merely printed.**

   With `--iterate N` the driver keeps going: a lead that was `BOUNDED` at
   depth *d* is re-run at depth *d+1* in the next round, until every lead is
   `FOUND`, `UNRELATED` or `BLOCKED`, or the round cap is reached.

   Every counterexample is reported (not only the first), and each `FOUND`
   witness is written to the evidence store as a durable artifact; a Rust
   pallet witness also gets a runnable model-level repro script and a rendered
   `cargo test` harness; `blackheart cargo-repro --witness FILE` runs it for
   real when cargo is installed (`UNAVAILABLE` otherwise), and CI runs it in a
   real Rust job. Every `FOUND` step carries the universal value ledger, and the
   run is priced as one campaign (distinct attacks, max multiplicity, total
   attacker profit, max extraction), where ordering and multiplicity are priced,
   not collapsed.
7. **report** — an operator log (what was examined, why, the result) and a
   concrete **next** action. It never asks the operator what to do next.

## Why this is not a scanner

A scanner lists suspects and stops. `drive` does not: every planned action is
run, and every run produces a verdict — a witness, a bounded negative, an
unrelated witness, or a blocked probe with its reason. The verdicts are the
product, not a count of "findings".

## What it will not do

- It never upgrades a lead to a finding. A `LEAD` is a lead; only a reproduced,
  evidence-backed witness is `FOUND`.
- It never claims a bounded search is safe.
- It never invents an engine verdict. The `act` step records what the engine
  actually returned.

## Acceptance bar

`tests/test_drive.py`: the planner orders a witness above a claim above a flow and
is deterministic; the driver reproduces a witness on a vulnerable contract and
reports a bounded negative on a safe one; a blind language is named; and the
driver returns a concrete next action without prompting.
