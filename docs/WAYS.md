# The ways in

> Discovery is the product. A patch is only ever a control.

`blackheart ways PATH` answers one question for any tree: **which ways of looking
does this repository own, which of them apply here, and what did each one find?**
It is the portable front door to the discovery instruments, and it adds no search
engine -- every technique calls a module that already exists and keeps that
module's own verdict.

It never edits code. Nothing in `blackheart/ways/` patches, remediates or
repairs; finding and fixing are separate jobs and this layer does only the first.

```bash
blackheart ways PATH            # plan, run the source techniques, render
blackheart ways PATH --deep     # also run the eight deep techniques in process
blackheart ways PATH --json     # the same report, machine-readable
blackheart ways --list          # every technique, its executor and its need
blackheart ways PATH --only clone-drift
blackheart ways PATH --deep --contract Bank --deep-budget 60
blackheart ways PATH --deep --since HEAD~1   # attribute leads to the change
blackheart ways PATH --deep --max-depth 3     # search one step deeper
blackheart ways PATH --deep --control-source TWIN --only blindspot   # compile and fuzz the blind region
blackheart ways PATH --deep --target-code T --control-code C   # or supply the two runtime programs
```

Exit codes: `0` leads found, `1` nothing found inside the bound, `2` blind or
incomplete coverage.

## The techniques

Five read a tree directly and run in this process. Eight more are *deep*: they
need an executable model, a compiled artifact or a git ref, so they run only under
`--deep`, and name their command otherwise. Two always name the command that
runs them -- a priced choice of falsifier and the whole-hunt composition --
because naming a command is honest where a cheap imitation would not be.
`blindspot` is the one in between: it needs two runtime programs. With
`--control-source` this layer compiles the target tree and the patched twin under
the same self-test authority every deep technique runs behind, so the differential
runs without the operator producing bytecode; `--target-code`/`--control-code`
still accept the two programs directly, and without either the technique names
the command that supplies them.

| key | runs | needs | what it looks for |
| --- | --- | --- | --- |
| `rules` | in-process | source | known dangerous shapes in every language with a rule pack |
| `chain-primitives` | in-process | source | a chain primitive (delegatecall, account owner, CPI, storage TTL) beside a value-moving flag |
| `siblings` | in-process | source (Solidity) | an authority slot written by both a guarded and an unguarded function |
| `selector-clash` | in-process | source (Solidity) | one 4-byte selector produced by two signatures |
| `clone-drift` | in-process | source | a check present in one copy of a near-identical function and absent from another |
| `model-search` | deep | model | a sequence that breaks a derived invariant, at depth 2 |
| `formulate` | deep | model | hypotheses across eight levers |
| `relations` | deep | model | a state relation a reachable sequence violates, with an oracle |
| `metamorphic` | deep | model | a split-additivity, reversibility or commutativity break |
| `manipulation` | deep | model | the priced canonical attack of every venue the tree declares |
| `model-gaps` | deep | model | the constructs the model could not read, ranked by the classes they blind |
| `blindspot` | deep, with `--control-source` (or `--target-code` + `--control-code`) | bytecode | a divergence on an unmodelled function |
| `reverse` | deep | bytecode | a closed component read from its compiled runtime code |
| `delta` | deep | git | the changed surface since `--since`, attributed to every lead |
| `brain` | delegated | model | which falsifier to spend on, from measured hit rates |
| `hunt` | delegated | model | recall, search, certify, verify, order, remember |

## Copy drift

`clone-drift` is the technique this layer adds. A fix is often applied to three of
four copies of the same routine; this finds the fourth. It extracts named
functions -- `function`, `def`, `fn`, `func`, `fun`, and a modifier-prefixed
method (`public int withdraw(`) -- normalises each to a token shape (identifiers
and numbers become placeholders, so a rename is not a difference), groups
near-duplicates by Jaccard similarity over token shingles, and reports the copy
that lacks a check its twin carries.

A unit is sized by its signature **and** its body, and a same-name pair is
admitted when the bodies agree once their check lines are set aside. Both rules
exist for the same measured reason: a dropped check shortens the body, so sizing
the body alone pushed the guard-free copy under the token floor and measuring the
bodies *with* their checks left the pair under the similarity floor -- the pair a
dropped check created disappeared with the check. Measured on
`tests/fixtures/clone_drift/dropped_guard` (a two-statement `withdraw`, guard on
one copy): **0 leads before, 1 after**, and the same-name pair with different
bodies (`same_name_unrelated`) stays clean.

The limits are load-bearing and stated rather than hidden: a function the
extractor cannot delimit is not compared (a language's method syntax without a
keyword, a body past its read cap, fewer than a dozen tokens including its
signature); a check written differently is a difference in *shape*, so a changed
operator (`>` to `>=`) or a negation is reported while a rename is not; a check
commented out with `//`, `#`, `--` or `/* */` is not a check; and a copy that
diverged past the similarity floor is not a clone. A report is a lead, never a
finding.

## Statuses and verdicts

A technique is `APPLIED` (it ran), `DELEGATED` (it applies; its command is
named), `SKIPPED` (a deep technique the `--deep-budget` was spent before, or
expired inside it, and its retry with the leftover budget did not fit either),
`NOT_APPLICABLE` (the tree has nothing for it),
`UNAVAILABLE` (it needs a model, bytecode or runtime this tree or host does not
provide) or `ERROR` (it raised -- and an error is never a negative).

The report is fail-closed:

- `LEADS` -- at least one technique found something;
- `INCOMPLETE` -- nothing found and a technique raised;
- `NO_LEAD_IN_BOUND` -- the techniques ran and found nothing inside their bound;
- `BLIND` -- no technique could read the tree at all.

`NO_LEAD_IN_BOUND` is a bounded negative, never a clean tree. `complete` is false
whenever a technique raised or its own cap truncated it, and the report says
which. The lead count is a per-technique sum, so when two techniques flag the
same line the report also prints the number of **distinct sites** -- a count that
double-counts a location reads as more breadth than the run found. JSON carries
the same pair (`lead_count`, `site_count`).

Every technique's own line is printed, because a coverage claim without its
denominator is not one: `## What each technique read` carries the run's verdict
and bound ("state-dedup to depth 2; 47,524 sequence(s)"), `## Not run, and why`
names the reason and the remedy for a technique that could not run, `## Deeper
ways in, named not run` carries a delegated technique's exact command, and
`## Incomplete coverage` carries the technique whose own bound truncated it.

## Universality

The playbook is driven by `blackheart/languages.py`, so it cannot claim a language
the rest of the repository does not know. A tree is read by the techniques that
apply to what it carries: a Solidity protocol gets the Solidity-specific ways, a
Go service gets the universal ones, a mixed tree gets each where it applies, and a
tree with neither production source nor a compiled artifact is `BLIND` rather than
quietly empty. A tree that is empty only because its code arrives through a
symlink says so: no reader here follows a symlink, so the note names the
symlinked directories and asks for the real path. A **closed target** -- a deployment bundle whose source is absent --
is not blind: its `deployedBytecode` is the surface, and `--deep` reads it. The delegated
entries are chosen by what the detected languages can actually derive -- a C tree
is told that no executable model exists instead of being handed a Solidity command.

## Deep runs

`--deep` runs eight techniques in this process, each through the engine its own
command uses. The engine boundary is honoured the same way `pipeline` honours it:
a model is derived in the repository's own self-test compatibility context, which
cannot authorise a third-party target.

The budget is a wall clock **inside** a technique as well as between them, and
it is **shared fairly**: each remaining deep technique gets an equal share of what
is left, so one long search cannot starve the seven after it and one that finishes
early leaves its remainder to the rest (`--deep-budget`, default 180 s). A search
that catches `Exception` cannot
swallow the clock -- the interruption is a `BaseException` -- and a technique cut
off mid-search is `SKIPPED` with "the budget expired inside this technique" and
its partial result discarded, so the run never reads as complete.

A technique skipped that way is **retried once with the budget the others left**,
because the ceiling is what the operator granted and leaving it unspent while a
technique reads `SKIPPED` helps nobody. Measured on `harnesses/dvdf/src`
(`--deep-budget 120`): `formulate` was cut off at its 15 s share, the other
techniques finished in 6 s, and the retry ran it to completion in the leftover --
11 applied, 0 skipped, 37 s total. A retry that still does not fit stays
`SKIPPED` and says so ("it was retried with the leftover budget and still needs
more than 101s"), and a leftover under 2 s is not worth a retry at all. Where the
runtime cannot deliver a signal (a non-main thread, no `SIGALRM`) the search is
left to its own sequence bound and the report does not pretend otherwise.

- `model-search` runs the bounded-exhaustive certifier over the derived model,
  keeps the shortest attacker-reachable witness per invariant, and prices it with
  the universal value engine. The depth is `--max-depth` (default 2), the same
  knob `formulate` and `relations` take, and it is a real bound in both
  directions: `tests/fixtures/solvency` is a 0-witness
  bounded negative at depth 2 and the witness
  `attacker:SolvencyToken.approve -> attacker:VulnerableBank.deposit ->
  attacker:VulnerableBank.withdraw` at depth 3 (156,240 sequences, 13 s). A break
  deeper than the bound is outside it by construction; the note prints the depth
  it searched and the sequence budget when it truncated.
- `model-gaps` profiles the derived model and turns every unmodelled construct
  into a lead, with the classes it blinds.
- `formulate` falsifies hypotheses across eight levers and reports a `FALSIFIED`
  one with the engine that broke it.
- `relations` proposes the state relations the author relied on and reports the
  ones an independent implementation violates (`UNNAMED`) -- or `UNVERIFIED`
  when no oracle exists, which is never a clean result.
- `metamorphic` compares split-additivity, reversibility and commutativity and
  reports a divergence, or a bounded negative with the number of plans that ran.
- `manipulation` classifies every contract into a venue, reads the parameters the
  source declares, and prices that venue's canonical attack. An undeclared
  parameter is `INCOMPLETE`; no venue at all is `NOT_APPLICABLE`.
- `reverse` reads `deployedBytecode` from the tree's own build (`out/`,
  `artifacts/`, `build/`, `deployments/`) -- but only for a component the tree's
  source does **not** declare, because the model already reads that one and
  re-reading its bytecode would restate the source as a heuristic lead. What is
  left is the genuinely closed component: a deployment whose source is absent.
- `delta` computes the surface changed since `--since REF` and the playbook
  marks every lead that sits on it. Without `--since` it is `NOT_APPLICABLE` with
  the reason; a ref that does not resolve is `UNAVAILABLE`, never "no change".
  The delta is information, not a gate: the other techniques still reason over
  the whole model, and the note says how many leads fell on the change.

Measured on this host (2026-12-30):

| tree | time | result |
| --- | --- | --- |
| `tests/fixtures/proxy_trust --deep` | 0.92 s | 10 applied, 2 delegated, 2 not applicable, 2 unavailable; **7 leads** (5 distinct sites; `clone-drift` finds the unguarded `upgrade`) |
| `tests/fixtures/closed_component --deep` | 0.6 s | `reverse` applied, **1 lead** from the unguarded artifact and none from the guarded one beside it |
| `tests/fixtures/blindspot_compiled --only blindspot --deep --control-source guarded` | 0.64 s | compiled 2 target + 1 control contract, 21 calldata, 2 divergences, **1 lead** (`Vault.setFee`, the missing cap behind the assembly) |
| `harnesses/erc4626/src --deep` | 0.01 s | `manipulation` `LEAD_UNCONTROLLED`, net 1e19 wei |
| `tests/fixtures/roles --only model-search --deep` | 0.30 s | 3,930 sequences, 2 invariants, 2 witnesses |
| `tests/fixtures/privileged_config --only model-search --deep` | 0.02 s | 128 sequences, 1 witness (`setFeeUnsafe`) |
| `tests/fixtures/solvency --only model-search --deep` | 0.85 s | 6,384 sequences, **0 witnesses at depth 2** (its break needs depth 3) |
| the same with `--max-depth 3` | 13 s | 156,240 sequences, **1 witness** (`approve -> deposit -> withdraw`, asset theft) |
| a bundle holding only `out/OpenVault.sol/OpenVault.json` | 0.4 s | no source, `reverse` applied, **1 lead**; without `--deep` the same tree is `BLIND` and says `--deep` is what runs it |
| `harnesses/dvdf/src --deep --deep-budget 120` | 37 s | 11 applied, 0 skipped; `formulate` was retried with the leftover budget and completed (`0 falsified of 9 hypotheses`) |
| `harnesses/adversarial --deep --deep-budget 90` | 86 s | 11 applied, **25 leads**; `model-search` 47,524 sequences / 1 witness, `formulate` 1 falsified of 9, `manipulation` names "3 contract(s) above the cap not read" |
| a temp git tree with one changed file `--since HEAD` | 0.9 s | `delta` applied, 2 of 6 leads on the changed surface |

A leads-only tree (`tests/fixtures/rules`, Java) answers `metamorphic`
`UNAVAILABLE -- no executable model to compare`, never a silent clean.

## What it does not do

- It does not run the two techniques that are a chooser or the whole composition:
  `brain` is a chooser over these techniques rather than one of them, and `hunt`
  is the full composition (minutes). Each is named with the exact command.
  `blindspot` compiles the pair from source when `--control-source` is given and a
  compiler is installed (a build that does not parse is reported with the
  compiler's words, and a control is chosen only when exactly one compiled
  contract exposes the region's function -- two candidates are ambiguous and no
  candidate is named), and names the command when neither source nor bytecode is
  supplied.
- It does not turn a lead into a finding. Evidence, an independent verification
  and the bounty gate still decide that.
- It does not fix anything, and it writes no file into the target tree.

Acceptance bars: `tests/test_ways.py` (the registry resolves, every delegated
command is a registered command, six languages get the source techniques, a
raising technique is `INCOMPLETE`, an empty tree is `BLIND`, no remediation is in
the playbook, a deep technique is named without `--deep` and runs with it, an
unaffordable one is `SKIPPED`, a budget that expires *inside* a technique is
`SKIPPED` too, a tree with no model says so, the certifier names the unguarded
writer in one step and keeps one lead per invariant, the manipulation model prices
a declared venue and is `NOT_APPLICABLE` without one, the bytecode technique reads
a closed component and does not re-read one whose source is in the tree, the delta
needs a ref and attributes leads to the change) and `tests/test_clone_drift.py`
(the missing check is reported, the guarded pair is clean, a commented-out check
is not a check, Solidity is compared too, an authority check is high severity, a
brace inside a string does not end the body, truncation is reported).
