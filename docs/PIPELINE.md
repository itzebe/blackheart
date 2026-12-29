# The close-the-loop pipeline

`blackheart pipeline` is the one operation that turns a **verified deployment**
into a **priced, independently re-run finding** — or says exactly which step
stopped it.

It introduces no engine. It composes modules that already exist and carries each
module's own verdict:

| Stage | Module | What it decides |
|---|---|---|
| `attest` | `blackheart.verified_source` | Is there verified source for this address? |
| `model` | `blackheart.ingest.verified` | Does the source scan and synthesise into an executable model? |
| `certify` | `blackheart.discovery.certify` | Is there a reproducible violating sequence within the bound? |
| `price` | `blackheart.value` | What did the attacker gain, and who lost? |
| `verify` | `blackheart.statespace.verify` | Does it reproduce in a fresh model, and does a guarded control hold? |
| `evidence` | `blackheart.evidence` | Store the reproduction, certificate, price and verdict as immutable evidence. |
| `finding` | `blackheart.findings` | Write the A–J record, with the honest verdict. |

## Usage

```bash
blackheart pipeline \
  --chain-id 1 \
  --address 0x... \
  --control-address 0x... \
  --repository sourcify:1:0x... \
  --compatibility record.json \
  --in-scope --authorized \
  --findings research/private/findings \
  --evidence research/private/evidence \
  --reports research/private/reports \
  --report
```

Without `--control-address` the result can reach `REPRODUCED` but **not**
`VERIFIED`, and the finding is `STRONGLY_SUPPORTED`, never `CONFIRMED`. Without
`--in-scope --authorized` the independent verifier records the scope as
unestablished and the same downgrade applies. That is deliberate: a reproduced
model violation is not an authorized, controlled vulnerability.


## Source-only mode: no deployment, no hand-written hypothesis

```bash
blackheart pipeline --source ./src --contract Vault --max-depth 4 \
  --control-source ./fixed --control-contract VaultGuarded \
  --compiler-ast --poc --no-finding
```

`--compiler-ast` compiles the target's import closure and builds the surface
from solc's AST; if no compiler is available it falls back to the lexer and names
the reason. Pin the binary with `--compiler PATH` (for example a versioned
`solc-0.8.16`), add import roots with `--include-path PATH`, and add remappings
with `--remapping PREFIX=TARGET`. Foundry `foundry.toml`/`remappings.txt` and
ancestor `node_modules` are discovered automatically. `--ast FILE` uses a
supplied source-unit AST, combined-json payload, Foundry build-info file, or
build-info directory without compiling.

`--source` scans a local `.sol` file or tree, synthesises the executable model,
lets the bounded-exhaustive certifier enumerate **every** declared invariant,
prices each witness, selects the strongest one, re-runs it in a fresh model, and
optionally runs a source-level Foundry PoC. There is no attestation and no
deployment claim: `source_bound` is false and the finding says the model is
local.

`--control-source/--control-contract` supplies a guarded twin from source; the
verifier then records control integrity without a second deployment. A twin read
from its own file is merged into the PoC's sources, so its control test is
rendered and executed: the run records a `poc-control` stage and
`PipelineResult.poc_control` with the twin's own status (`FAIL` is the required
answer), and `MISSION.md` prints it. Without a twin nothing is invented — the
record says the control is absent, and a reviewer can only reject.

`--patch --derive-control` removes the last hand step: when `patch` proves the
witness needs a precondition the target lacks, the pipeline renders that
precondition into a copy of the target's own source, records the copy as the
control (`control DERIVED`) and runs both tests. A guarded twin already in the
tree is still preferred (`control-derived SKIPPED` names it), because a second
implementation is stronger evidence than a patched copy. Nothing is derived from
a patch that is not `PROVEN`. A local run
still cannot establish on-chain scope or authorization, so the strongest honest
status is `REPRODUCED` unless `--in-scope --authorized` are also supplied. That
is not a missing feature: an unauthorized local reproduction must not be upgraded
to an authorized vulnerability.

### Protocol mode

```bash
blackheart pipeline --source ./src --protocol --max-depth 4 \
  --control-source ./fixed --control-contract protocol-control \
  --in-scope --authorized --poc
```

`--protocol` composes **every** recovered contract into one `ProtocolTarget`.
Caller→callee links are inferred from source (`--no-infer-links` disables it).
A statement-level external call executes in source order in the callee's
sub-state; a reverting callee reverts the caller atomically. A call the
composition cannot resolve is `UNMODELLED` and aborts the path. The model
coverage ledger is aggregated across contracts, so an unresolved external call
is a named gap rather than a silent no-op.

A contract whose model calls code the actor controls (`msg.sender.call`,
`payable(msg.sender).transfer`) is **composed with itself**, even without
`--protocol`. The single-contract engine records the call but has no re-entry,
so a search over it would be clean over a model that cannot express the attack --
a DAO-shaped bank reported `NO_VIOLATION`. The composition gives the callback a
bounded `__reenter__` parameter and the drain is found; the model line says so.

The source trace names the **owning contract** of each step, not the composed
target. `--poc` renders a multi-contract Foundry test that deploys each called
contract and routes each step to its contract; only the supported invariant
forms render (`conservation:`, `authorization:`, `solvency:`, `ether:solvency:`,
`bounded:` and `round-trip:share-issuance`), and an unsupported form is reported,
never invented. A `round-trip:share-issuance` witness asserts that every
positive-amount deposit issued at least one share, so the ERC4626
inflation/"Unstoppable" class reaches a real forge run instead of stopping at a
rendered string.

### Strict verification

```bash
blackheart pipeline ... --poc --require-independent-engine
```

The verifier records the **producer engine** and the **verifier engine**.
`--require-independent-engine` refuses `INDEPENDENTLY_VERIFIED` when both are
the same, or when provenance was not recorded. A passing Foundry PoC supplies
`foundry`; without it the honest disposition is `REPRODUCED`. The strict flag is
opt-in because a fresh instance of the same engine is still a useful re-run — it
is simply not an independent engine.

## Statuses and exit codes

| Status | Meaning | Exit |
|---|---|---|
| `VERIFIED` | Independently reproduced in a fresh model, a guarded control held, and scope/authorization were established. With `--require-independent-engine`, a distinct engine (a passing Foundry PoC) must also have re-run the witness. A finding is written `CONFIRMED`. | 0 |
| `REPRODUCED` | Reproduced in a fresh model, but no control or no scope. A finding is written `STRONGLY_SUPPORTED`. | 0 |
| `NO_VIOLATION` | No violation within the certifier bound. A bounded negative, not safety. No finding. | 0 |
| `CERTIFIED_LEAD` | A reproducible model witness exists, but the verifier rejected it or could not establish it. No finding. | 1 |
| `ERROR` | The model, certifier, pricer or verifier failed. No finding. | 1 |
| `BLOCKED` | The compatibility gate refused before the model ran. No finding. | 2 |
| `NOT_VERIFIED` | No verified source for the address. No model. | 3 |
| `UNMODELLED` | Verified source exists, but no executable surface could be recovered. | 3 |

## What it proves — and what it does not

A `VERIFIED` result proves:

- the verified source was fetched and bound to the address;
- the source synthesised into an executable model;
- a bounded-exhaustive search found a sequence that breaks a declared invariant;
- the sequence reproduced in a **fresh** model instance;
- when a control was supplied, the control did **not** break the same invariant;
- the value engine priced the consequence (or said it could not);
- the finding carries evidence and an independent verification result.

It does **not** prove:

- that the source is the deployed bytecode — `source_bound` is only true when a
  real compiler rebuilt the source and the runtime matched (use `--rpc`); a
  missing compiler is `RECOMPILE_FAILED`, not a match;
- that the model covers arbitrary Solidity — it covers a fixed statement subset,
  and unmodelled operations do not move state;
- that the violation is a Foundry PoC — the reproduction is model-level unless
  `--poc` rendered and ran one; a PoC is still a reproduction, not a priced finding;
- that the finding is payable or correctly classified — severity is `unrated` and the
  program's official policy decides eligibility and payout;
- that a clean result is safe — `NO_VIOLATION` is bounded by `--max-depth` and the
  modelled surface.

## Optional proof stages

- `--rpc URL [--block N]` fetches the deployed runtime and attempts a real
  solc/forge recompilation; `source_bound` is reported honestly.
- `--poc` renders and runs a source-level Foundry test for a conservation,
  authorization, solvency, ether-solvency or bounded-field invariant. An
  `ether:solvency:<mapping>` witness with a re-entry step renders a callback
  harness, so the re-entrancy is executed rather than described. With
  `--protocol`, it renders a multi-contract test that deploys each called
  contract. With
  `--rpc`, the test targets the deployed address on a fork. It accepts
  `--constructor-args` and `--proxy` for single-contract runs. `INCOMPLETE` is
  not a failed reproduction. A rendered test is not a reproduction until it
  runs: `PASS` requires forge, a compiled test and a held assertion. The
  `poc-live` CI job installs Foundry and runs `tests/test_poc_live.py`
  (`-m live`) on every push; that test also runs the same witness against the
  guarded twin and requires `FAIL`, so the PoC is proven to discriminate, not
  merely to compile.
- `--require-independent-engine` makes a distinct verifier engine mandatory for
  `INDEPENDENTLY_VERIFIED`; a same-engine re-run is `REPRODUCED`.
- `--mutation-audit` asks whether the invariant set would catch a mutation;
  `--mutation-class` selects class-specific families. A `SURVIVED` mutation is
  weak-oracle evidence, not a bug.

The full additive surface (protocol composition, pinned-commit controls,
concrete-EVM witness replay, market economics, policy planning, corpus and
reviewer use) is `blackheart closure`; see `docs/CLOSURE.md`.

## When the enumeration stops short: solve, then beam

The certifier is the only search allowed to say "no counterexample within depth
N", and its cost is `branching ** depth`, so an ordered lifecycle that needs a
dozen steps is out of reach however large the sequence budget is. Two cases stop
the enumeration short, and **both** ask the solver first:

- **truncated** — the sequence budget ran out, so nothing past it was proven;
- **complete but shallow** — the enumeration finished, but only to `--max-depth`.
  A depth-6 proof is a bounded negative, not a safe target: the twelve-step
  lifecycle is outside it and invisible to it. `--no-bmc-complete` restricts the
  escalation to the truncated case only.

The ordered escalation, where neither step may upgrade a miss to clean:

1. **`bmc`** — `blackheart.assurance.source_bmc.escalate` solves the same model
   at `--bmc-depth` (default 14, deeper than `--max-depth` on purpose; `0`
   disables it), inside a wall clock (`--bmc-budget`, default 20 s -- on expiry
   the answer is `TRUNCATED`, never clean, so a large model cannot stall the
   run), and **replays** any symbolic witness on the concrete target. A
   witness is accepted only when the target's own predicate breaks on the
   replayed sequence, so the bridge can only miss, never invent. It expresses
   five families -- `conservation` (`sum(<ledger>) == <total>`),
   `authorization` (`<slot> == the deployment's value`, including a string
   sentinel), `cap` (`<supply> <= <cap>`), `ether:solvency`, and a composed
   `<contract>:solvency:<mapping>-<token>` -- and namespaces a composed target's
   state per contract (`Bank.balanceOf[...]`), because the symbolic layer's state
   is flat and two contracts would otherwise share one key. A family outside the
   table is `UNSUPPORTED` **with the ids named**, so the wall is a work item, not
   a silence. A miss is `UNSAT` only when the converted model is the whole
   target's model; a skipped operation, an unnameable key or a path the layer
   could not apply makes it `TRUNCATED` with the construct named, and every
   truncation carries the next bound to try. The search is the operations'
   *influence cone* (what can move the relation, transitively through the guards
   of what moves it), a dead guard branch is not re-explored when its negation is
   implied, and the depth loop is shallow-first, so a depth-1 break is found in a
   handful of paths and a thirteen-step one still gets the whole budget.
2. **`portfolio`** — the directed beam over the same alphabet, unchanged.

A `SAT` from step 1 becomes the run's witness and the pipeline continues through
`price`, `poc`, `verify` and `finding` exactly as for an enumerated witness.
Measured on a fixture whose break needs twelve ticks plus one unbacked credit:
`--max-depth 6` reads `NO_VIOLATION` on its own (a bounded negative over a
13-step bug), and the same command with the default `--bmc-depth 13` reports
`bmc CERTIFIED ... SAT conservation:balances-totalSupply at depth 13 (replayed)`,
renders the 13-step PoC, and reaches `REPRODUCED`; with a guarded twin the run
also reports `poc PASS` and `poc-control FAIL`. Setting `--bmc-depth 0` restores
the `NO_VIOLATION` — the counterfactual that names what the escalation buys.
That 13-step solve takes **0.8 s**; on `tests/fixtures/privileged_config` an
unguarded `setFeeUnsafe` beside a guarded `setFee` is
`SAT VulnerableConfig:authorization:feeBps` at depth 1 in **under 0.1 s**, where
the earlier bridge could not express the family at all.

## Caching: the deterministic stages are computed once

The certifier and the portfolio are deterministic over the model and their
budgets (no tool, no network, fixed seeds), so an identical surface always
reaches an identical answer and is remembered:

- certificates under `~/.blackheart/cache/certificates` (key = target
  fingerprint + budgets);
- portfolio results under `~/.blackheart/cache/certificates/portfolio` (key =
  target fingerprint + every strategy, depth and sequence knob + seed).

`BLACKHEART_CERT_CACHE=off` disables both; `BLACKHEART_CERT_CACHE_DIR` relocates
them. A **clocked** search (`--time-budget`) is never cached, because a wall
clock makes it non-deterministic. A cache hit is recorded as its own stage
status (`CACHED`), so a re-run says why it was fast. Measured on
`harnesses/dvdf/src --protocol --max-depth 3`: 70.4 s cold, **0.1 s warm**, same
`INCOMPLETE` verdict — a cached bounded negative is still a bounded negative,
never a clean target.

## Identity and the compatibility gate

The pipeline builds the model under the same language-aware gate as every other
engine. The identity is:

- component: `ingest:<ContractName>`, or `ingest:<protocol-name>` in
  `--protocol` mode
- repository: `--repository`, or `sourcify:<chain>:<address>`, or
  `local:<absolute-source-path>` in `--source` mode
- commit: `--commit`, or the verified source fingerprint

The compatibility record must bind to that identity. A mismatched record is
`BLOCKED` before the model is built. The result prints the identity it used, so a
record can be written from it.

## Acceptance

`tests/test_pipeline.py` pins the honest paths:

- vulnerable source + clean control + scope -> `VERIFIED`, `CONFIRMED`, evidence;
- vulnerable source without a control -> `REPRODUCED`, `STRONGLY_SUPPORTED`;
- clean source -> `NO_VIOLATION`, no finding;
- a control that also violates -> `CERTIFIED_LEAD`, no finding;
- unverified address -> `NOT_VERIFIED`, no model;
- mismatched compatibility record -> `BLOCKED`, no model, no finding.

`tests/test_pipeline_source.py`, `tests/test_protocol_pipeline.py` and
`tests/test_verification_independence.py` pin the source and verification paths:

- a protocol witness is traced to its owning contract, never to the composed name;
- a protocol PoC that compiles and runs can be the distinct engine that confirms;
- a fresh model instance is not a distinct engine, and strict mode reports
  `REPRODUCED` with the reason instead of confirming.

`tests/test_poc_live.py` (`-m live`, run by the `poc-live` CI job with Foundry
installed) pins the real reproduction: a source witness becomes a Foundry test
that compiles and passes, the verifier is the distinct `foundry` engine, and the
same witness fails on the guarded twin.
