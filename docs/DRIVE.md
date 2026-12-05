# `blackheart drive` — the self-directed loop

`blackheart drive <path>` is the operator loop that **decides the next thing to
look at itself**. The operator's only job is independent review. It adds **no new
engine**: every phase calls a tested module and every action names the engine that
runs it and the reason it outranks the others.

```bash
blackheart drive path/to/src            # observe, certify, interrogate, ideate, plan, act
blackheart drive path/to/src --poc      # also render and run a PoC for a witness
blackheart drive path/to/src --json     # the same run as data
```

## The phases

1. **observe** — detect the language and recover the surface. A language the
   certifier cannot model is reported `BLIND` ("seen, not modelled"), never
   "clean".
2. **certify** — for Solidity, run `run_source_pipeline` (scan → synthesise →
   bounded-exhaustive certify → value → verify). A negative is `NO_VIOLATION`
   *within the bound*, never a proof of safety.
3. **interrogate** — derive the claims the code makes and try to falsify each.
4. **ideate** — match the manipulation catalog and compose chains; trace
   unprivileged dataflow to a sensitive sink.
5. **plan** — rank the next actions, strongest first. The bands are named
   constants in `blackheart/drive/planner.py`:
   witness (100) > falsified claim (85) > unguarded flow (75) > chain (65) >
   survived claim (55) > primitive (45) > unguarded value-moving function (35) >
   unguarded arithmetic/external-call function (30) > untested claim (25).
6. **act** — execute the top `--budget` actions and record each outcome.
7. **report** — an operator log (what was examined, why, the result) and a
   concrete **next** action. It never asks the operator what to do next.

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
