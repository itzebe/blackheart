# Formulating exploitation, from the codebase itself

A catalogue answers *"is this one of the bugs I know?"*. The question a research
tool exists for is different: **what is wrong here** -- including the class nobody
has named, and the class that needs no money, no reentrancy and no oracle.

`blackheart formulate --source PATH` models the tree and derives candidate attacks
from its own structure, then tries to **falsify** each one with the strongest engine
that can express it.

```
$ blackheart formulate --source tests/fixtures/proxy_trust --depth 2
formulate: tests/fixtures/proxy_trust -- FALSIFIED
  tier EXECUTABLE (solidity:proxy_trust); levers {'authority': 1, ...}
     state        HELD       ... every state relation ... holds under every reachable sequence
     availability HELD       ... an operation that is available cannot be made unavailable
  !! authority    FALSIFIED  `UnguardedProxy:authorization:implementation` breaks in 1 step(s)
                             | attacker:UnguardedProxy.upgrade
```

## Eight levers, because they need different searches

| lever | derived from | falsified by |
|---|---|---|
| **MONEY** | a per-actor asset family + value-moving ops | capital bundles, certifier |
| **AUTHORITY** | a slot some writers guard and another does not | certifier |
| **DELEGATION** | a code slot written *and* called through | certifier |
| **STATE** | the relations the behaviour exhibits | relations (+ oracle), certifier |
| **ORDERING** | a guard that reads the clock or a nonce | certifier |
| **INFORMATION** | a scalar one op reads to price and another writes | capital bundles, certifier |
| **AVAILABILITY** | an operation that can be made unreachable | relations (liveness) |
| **INPUT** | a lead the scanner sees and no model can run | nothing -- named untestable |

A lever is not a bug type. Money is one of eight, and the other seven reach classes
no value model can: an unguarded upgrade (authority), a clock-gated compound
(ordering), a permanently poisonable pool (availability), a parser surface on a
stack with no executable model (input).

## The rules that keep it honest

1. **Every hypothesis cites a structural fact** -- an asset family, a guarded
   writer, a clock input, a code slot, a `file:line` asymmetry. A hypothesis
   derived without one is dropped and the drop is reported. Nothing is derived
   from a name in a comment or from a category list.
2. **A verdict names the engine, or the reason none can act.** `UNTESTABLE` is
   never "clean": it names the missing power. `BLIND` means no model could be
   derived at all -- and the tree's scanner leads are still listed, each named
   untestable.
3. **A bounded miss is not a negative.** `HELD` prints the depth, the sequence
   count and the bundle budget beside it.
4. **A witness is a lead about the model.** A reproduction on a deployment still
   needs the same evidence, independent verification and policy gate as any other
   lead.

## What it measures today

| target | lever | verdict |
|---|---|---|
| `tests/fixtures/proxy_trust` (Solidity) | AUTHORITY | `FALSIFIED`, 1 step, unguarded `upgrade` |
| guarded twin only | -- | not a finding |
| `tests/fixtures/natspec_vault` | MONEY (capital) | `FALSIFIED`, borrow 1, net 301 |
| `tests/fixtures/solvency` `--contract VulnerableBank` | MONEY | `FALSIFIED` at depth 4, 4 steps |
| a JavaScript token model | MONEY + STATE | `FALSIFIED`, 1 step |
| the same model guarded | -- | not a finding |
| a prose-only tree | -- | `BLIND`, exit 2 |

The JavaScript and Solidity rows use the *same* derivation and falsification code:
the model dispatch is the tree's (`ingest/source_model.py`), so a stack with an
executable model gets the levers, and a stack without one gets its leads named
untestable instead of a clean result.

## Limits

* The levers are derived from an **executable model** or a source surface. A stack
  with neither (an unsupported language, a closed binary) is `BLIND` -- honest, but
  it means fewer levers, not more certainty.
* `ORDERING` derives from the model's declared time/nonce inputs; a target whose
  clock dependence the model does not expose is not derived.
* `INFORMATION` derives from a protocol scalar; a price read through a call the
  model cannot resolve is a `blind_spot`, not a silent pass.
* The certifier is bounded. `HELD` inside the bound is not a proof of safety, and
  the report says so every time.

## Do more to disprove: two engines, and widening before a verdict

A bounded search is not a verdict. The front door now does more before it stops:

* **A second, independent falsifier.** After the bounded-exhaustive certifier,
  `formulate` runs **metamorphic equivalence** (`blackheart/metamorphic`). The
  certifier only breaks a *declared* invariant; a relative bug -- a rounding
  direction, a per-call payout, a first-mover bonus -- satisfies every invariant
  and is invisible to it. Metamorphic compares two executions the developer
  assumed equal and flags the actor who ends strictly better, so a target the
  certifier reports `HELD` is still attacked by an engine that asks a different
  question. It is gated like every engine, so it runs under an authority:
  `formulate` establishes the **source-tree authority** the pipeline already uses
  for a local tree (its identity is the tree itself, read-only), so the second
  falsifier runs **by default**; an explicit `--compatibility RECORD` is honoured
  instead, and a caller's installed authority is inherited, never widened. Only a
  *direct* `falsify()` call with no authority is a named blind spot.
* **Widening a truncated search.** When the certifier stops only because it ran
  out of budget (truncated, no witness), `formulate --widen N` re-runs it at a
  doubled depth/budget, up to `N` rounds, before the run is allowed to conclude
  `HELD`. An exhaustive search is *not* widened -- it is already complete inside
  its bound. `aede` (the whole loop) widens twice.
* The `BLIND` case is a **hand-off**, not a dead end: every language front end is
  tried first, and the note names `blackheart model-gaps --escalate` (Slither /
  Wake / Halmos / Echidna / Medusa or the solc AST) as the next engine.

Acceptance bar: `tests/test_formulate_disprove.py` (the metamorphic falsifier
always runs under an authority and is a named gap without one; a truncated,
witness-free search is widened and an exhaustive one is not).
