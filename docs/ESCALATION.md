# Escalation: a shape the model cannot read is a hand-off

A state-machine model is honest about what it cannot read. `blackheart
model-gaps` names every construct it refused — a value array it will not hold, an
internal call it cannot follow, inline assembly — and counts them. That is half
the work. The other half is that **the gap must carry the thing that can read
it**, and the run must be able to install that thing and continue.

`blackheart/escalation.py` is that half. It adds no engine: a remedy is either an
engine already registered in `blackheart.engines.ENGINE_ADAPTERS` (run through
the existing compatibility gate by `engines.stage.run_engine_stage`) or a front
end the repository already has and that needs no install.

## The rule

> A construct with no reader is a silent miss. Every construct the classifier can
> emit names at least one, the plan is produced on every run, and `doctor` fails
> when one has none.

Three properties are load-bearing and each is tested:

1. **Complete.** `unremedied_constructs()` is empty, and
   `tests/test_escalation.py` reads the classifier's own `return` literals from
   its AST, so a construct added to the classifier without a remedy fails the
   suite and the doctor — it cannot slip into the `other` bucket unnoticed.
2. **Planned, always.** `plan()` needs no tool, no network and no compatibility
   record, so `model-gaps` and `pipeline --source --model-gaps` attach the
   remedy for every gap to every verdict.
3. **Language-aware.** The engines offered are intersected with the verified
   toolchain registry (`toolchain.registry`), so a Vyper tree is never handed a
   Solidity-only engine. Vyper resolves to Slither and the AST/Vyper readers;
   Solidity resolves to Slither, Halmos, Echidna and Medusa.

## The map

| construct | reader |
|---|---|
| `value-array-local`, `value-array-write`, `struct-literal-write`, `raw-call`, `membership-guard`, `delete-nested-mapping`, `try-catch`, `unresolved-internal-call`, `unmodelled-helper-call`, `return-of-unresolved-call` | Slither (parses what the lexer refuses), Wake |
| `inline-assembly` | Halmos (symbolic over bytecode), Wake, the AST |
| `unbounded-loop` | Echidna, Medusa (bounded fuzz), Slither |
| `unknown-identifier`, `type-expression`, `bytes-literal`, `unknown-guard-identifier`, `opaque-deployment-value`, `break-continue` | the solc AST front end, Slither |
| `safeerc20-library-call` | the protocol composition, Slither |
| `loop-bound-keyword` | the AST, the Vyper reader |
| `other` | Slither, Wake |

A remedy is a claim about **reading**, not about detecting: Slither parses arrays
and loops the lexer refuses, so it reads the construct even when its own detector
has nothing to say about it.

## Running it

```bash
# plan only: every gap with its reader and whether the reader is installed
blackheart model-gaps PATH

# install what can be installed, then run the mapped engines behind the gate
blackheart model-gaps PATH --escalate --install \
  --compatibility record.json --component <name> --repository <repo> --commit <sha>
```

Installation goes through the repository's own pinned installers
(`engines bootstrap` for the EVM engines, the official package managers for the
rest, `install.sh` only with explicit consent) — `toolchain.autoprovision`.
Nothing is invented: a tool with no safe recipe is reported with its docs and
never run.

The gate is the same one every engine uses: a record is bound to the component,
repository and commit it was verified against, so `--component` must name what
the record names. Without a record every engine is `BLOCKED` and **not invoked**.

## What the ledger says

| status | meaning |
|---|---|
| `NO_GAP` | the model read every statement in the reachable surface |
| `PLANNED` | the remedy for every gap is named; nothing was run |
| `ESCALATED` | every construct was handed to an engine that ran; each engine's own state is carried verbatim |
| `PARTIAL` | some constructs have no engine that ran |
| `BLOCKED` | no mapped engine ran; each reports its own reason (install it, or bind a record) |
| `FRONT_END_ONLY` | every gap has a front end and no engine for this stack |
| `NO_REMEDY` | a construct no row maps — a gap in the map itself |

## Honest limits

- **Trying is not closing.** An engine that ran and found nothing is not clean,
  and a construct escalated to an engine stays a gap until a model covers the
  shape or the engine reports on it. `ESCALATED` means the hand-off happened, not
  that the code was proven.
- An engine's own state is carried verbatim: `PARTIAL` from Slither on a Vyper
  tree means it ran with declared gaps, and it is never rounded up to
  `COMPLETED`.
- The map measures **reading**, not detection. A reader that parses a construct
  does not promise its rules understand the bug in it.
- On a Vyper tree the verified registry names no engine for inline assembly; the
  AST and Vyper readers are the only path, and the plan says so rather than
  offering a Solidity-only engine that would be a lie.

Acceptance bar: `tests/test_escalation.py`.
