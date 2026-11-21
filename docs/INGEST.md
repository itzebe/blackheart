# Repository ingestion (`blackheart ingest`)

Every earlier mission began the same way: clone the target, open the source, and
hand-transcribe its interface into the engine's `Target`/`OpSpec` model. That
step is where a research engine stops researching and starts typing. `ingest`
removes it for the first stage.

```bash
python3 -m blackheart ingest path/to/repo            # markdown triage sheet
python3 -m blackheart ingest path/to/repo --json     # machine-readable
python3 -m blackheart ingest path/to/repo --out out  # write surface.md
python3 -m blackheart capability                     # what the engine can/cannot do
```

## What it does

1. **Scans** every `.sol` file (test, snapshot, script and mock trees excluded by
   default; `include_tests=True` to include them).
2. **Extracts** contracts, libraries and interfaces; for each, its functions with
   visibility, mutability, modifiers, parameters, source line, and body; its
   state variables; and its declared modifiers.
3. **Matches** twelve rules against every function and emits a `CandidateFlag`
   per hit, each carrying the exact source line as evidence.
4. **Renders** a triage sheet and a JSON payload.

The scanner is lexer-grade: it strips comments and string literals while
preserving byte offsets, so `file:line` is always the real line. It is not a
compiler and can be fooled by exotic syntax, which is why the output is framed as
leads.

## The rules and the categories they map to

| rule | objective category | fires on |
|---|---|---|
| `unchecked-low-level-call` | `silent-transfer-failure` | `.call` whose success flag is not observed |
| `delegatecall-present` | `storage-collision` | `.delegatecall` outside a library |
| `tx-origin-used` | `auth-bypass` | `tx.origin` |
| `unguarded-state-changer` | `access-control` | external state changer in a contract that has guards, without one |
| `unguarded-initializer` | `privilege-escalation` | public `initialize*` with no `initializer` modifier |
| `selfdestruct-present` | `denial-of-service` | `selfdestruct` / `suicide` |
| `unbounded-loop-over-param` | `denial-of-service` | loop over a caller-supplied array |
| `ecrecover-unchecked` | `signature-bypass` | `ecrecover` with no `address(0)` check |
| `timestamp-comparison` | `ordering-timing` | `block.timestamp` in a comparison |
| `oracle-staleness-unchecked` | `oracle-manipulation` | `latestRoundData` with no `updatedAt` |
| `self-balance-pricing` | `accounting-manipulation` | pricing off `balanceOf(address(this))` |
| `mint-without-transfer` | `unbacked-debt` | a mint with no visible collateral intake |

The mapping is validated at import: a rule pointing at a category that does not
exist in `blackheart.objectives._OBJECTIVE_CATALOG` raises, so the taxonomy and
the rules cannot drift. `tests/test_ingest.py` asserts the same thing.

## What it is not

A flag is **a lead, not a finding**. Each rule is precision-first: it fires on a
shape, and the sheet tells you the line, the reason and the attacker question it
would have to answer. `tests/test_ingest.py` pins that a guarded twin
(`onlyOwner`, `initializer`, a checked `.call`) does **not** fire, because a
triage sheet full of false positives is not read.

## Honest scope

`ingest` reads source. It does not compile, deploy, execute or model. The
executable model is still authored by a human, and a bug in a closed component
(an unverified contract, a closed order book) is invisible to it. That is stated
in the engine itself: `python3 -m blackheart capability`.
