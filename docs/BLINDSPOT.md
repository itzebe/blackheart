# Blind regions — fuzzing the code the model cannot read

`blackheart blindspot --source PATH [--contract NAME] [--target-code CODE]
[--control-code CODE] [--budget N] [--seed N] [--json]` turns every function the
source model could not read into a **target**.

A model that skips a statement is blind to every bug behind it. `model-gaps` names
the construct and `coverage` refuses to call the run clean — both are honest, and
neither finds anything. This layer closes that loop without inventing a model: it
executes the skipped function at the **bytecode** level, where no source model is
needed, and compares the target against its guarded control.

## What it does

1. **Names the blind regions.** Every function with an unmodelled statement (or a
   body the parser rejected outright) becomes a `BlindRegion` with its contract,
   function, constructs and the statements that defeated the model. Only entry
   points (`external`/`public`) are targeted: an internal helper is reached
   through the external function that calls it, which the ledger already marks
   unmodelled, so seeding calldata for the helper itself would be noise.
2. **Derives the calldata.** The selector comes from the function's canonical
   signature (`uint[] calldata xs` -> `uint256[]` -> `keccak256(sig)[:4]`), and the
   arguments come from the construct: an array length for a loop over a parameter
   array, arbitrary words for assembly, boundary values for everything else. A
   parameter type the encoder cannot spell (a struct) yields **no** selector rather
   than a wrong one.
3. **Runs the differential.** The same calldata goes to the target runtime and to
   the guarded control through `evm_fuzz.differential_fuzz`, which reports an
   `outcome`, `state` or `return` divergence with the exact calldata.

It adds no engine. The campaign is the existing differential; the new part is the
targeting.

## Statuses and exit codes

| status | meaning | exit |
|---|---|---|
| `DIVERGENCE` | the target and the control differ on input in a blind region — a **lead** | 0 |
| `NO_DIVERGENCE` | not found within the seed budget; the region is unmodelled, so this is **not** a clean result | 1 |
| `UNRESOLVED` | no guarded control: a blind region has no oracle to compare against | 2 |
| `BLOCKED` | no target bytecode, or no calldata seed | 2 |
| `NO_BLIND_REGIONS` | every reachable function was modelled | 0 |

Without `--target-code` / `--control-code` the command prints the calldata plan —
which functions are blind and what it would send — and exits 2. That is the
operator's next step: compile the target and its patched twin to runtime bytecode.

## Measured

On a fixture with one assembly function and one fully modelled function:

```
$ blackheart blindspot --source /tmp/bs/src --target-code t.hex --control-code c.hex
DIVERGENCE in a blind region: 21 of 21 calldata differ between target and control
  blind: A.g  [inline-assembly, unmodelled-function]
  divergence (state): 0xe420264a
  ...
```

`0xe420264a` is `g(uint256)` — the selector is derived, not guessed. The same
target against itself reports `NO_DIVERGENCE` with "not found within budget … not a
clean result".

## Honest limits

- **It needs bytecode.** No compiler is bundled; the command derives the plan and
  refuses to run without the two runtime programs. It never compiles on its own and
  never claims a source-level result.
- **No control, no oracle.** A blind region compared to nothing is `UNRESOLVED`,
  never clean.
- **A divergence is a lead, not a finding.** It says the two revisions differ on
  input the model could not reason about; it does not price the impact. Price it
  with `value`, reproduce it with `fork-repro`, and gate it with `bounty gate`.
- **Fuzzing samples.** `NO_DIVERGENCE` is a bounded miss, not a proof of safety.
- **Declared parameter types only.** A struct parameter falls back to raw words
  without a selector; that is a weaker seed, and it is visible in the plan.

Acceptance bar: `tests/test_blindspot.py`.
