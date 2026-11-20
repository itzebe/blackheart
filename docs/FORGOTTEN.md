# Forgotten paths and assumption-breaking discovery

> *Never assume that the absence of a known attack means the absence of a
> vulnerability. Never assume that a system's intended operating conditions
> describe all of its actual security-relevant behaviour.*

BLACKHEART's other engines search a system's **intended** surface. This one attacks
the surface itself: the implicit assumptions a system rests on, and the execution
paths nobody documented. It introduces **no new search engine and no new verifier** —
every experiment it runs is executed by the engines that already exist, and every
verdict it reports is theirs.

CLI: `python3 -m blackheart forgotten <sub>`. Code: `blackheart/forgotten/`.
Acceptance bar: `tests/test_forgotten.py`.

---

## 1. Why the existing pipeline structurally cannot find these bugs

Three gaps, and the design answers each directly.

| Gap | Consequence | Answer |
| --- | --- | --- |
| `SystemModel` records *intended* behaviour, never the assumptions that behaviour rests on | no strategy can target an assumption, so none is ever falsified | the **assumption registry** (§3) |
| every search runs over the **current** alphabet | a legacy selector, an undocumented initializer or a fallback is invisible to *every* strategy, including the certifier | **forgotten-path discovery** (§4) |
| "no counterexample" is reported without bounding what was tried | a clean result reads like a clean bill | **bounded verdicts** (§7) |

The two axes are separable and are measured separately (§8): *environment mutation*
falsifies an assumption on the known alphabet; *forgotten-path discovery* widens the
alphabet on the known environment.

---

## 2. The pipeline

```
surface ──▶ assumption registry ──▶ mutation planner ──▶ experiments
   │                                     │                   │
   │                                     │                   ├─▶ differential judge
   └──▶ forgotten-path discovery ────────┘                   ├─▶ IndependentSequenceVerifier
                                                              └─▶ value engine (pricing)
                                                                       │
                                                              ForgottenReport
```

`discover()` runs both axes. One experiment that raises does not sink the run: its
error is recorded on its own `ExperimentOutcome` and the rest continue.

---

## 3. The assumption registry

`from_model(model)` builds a `TargetSurface`; `derive(surface)` returns an
`AssumptionRegistry`. Nothing is supplied by the operator — an assumption is derived
from what the model, the executable target and (when available) the deployment records
actually say.

Sixteen categories are recognised (`CATEGORIES`): caller identity, token semantics,
balance/accounting, oracle correctness, time dependence, proxy relationship, upgrade
process, external dependency, callback/reentrancy, signature validity, initialization,
state transition, cross-contract trust, economic/liquidity, execution context, legacy
path.

Every assumption carries the mission's required fields:

| Field | Meaning |
| --- | --- |
| `assumption_id` | stable, content-addressed (`AS-` + 12 hex) |
| `target`, `subject`, `category` | what it is about |
| `expected_behaviour` / `alternative_behaviour` | the assumption and its negation |
| `security_invariant` | the property that fails if the alternative holds |
| `testable_hypothesis`, `falsification` | what to run, and what result refutes it |
| `evidence`, `grounding`, `confidence`, `uncertainty` | provenance and honesty |
| `requires` | the execution conditions the test needs |

**Grounding** is the honesty device. An assumption is `GROUNDED` (read from the
artefact), `INFERRED` (a reasonable reading, capped at 0.5 confidence) or
`UNGROUNDED` (no evidence — **confidence 0.0**, and the unknown stays unknown). The
registry also reports which categories it could *not* investigate, so a thin surface
is visible rather than silently clean.

> An assumption is a **question**, not a vulnerability. `registry.summary_line()`
> says so, and no code path promotes one.

---

## 4. Forgotten-path discovery

`discover_forgotten_paths(surface, target=...)` enumerates the overlooked execution
paths across fifteen kinds (`PATH_KINDS`): deprecated/legacy functions, prior
implementations, proxy/beacon history, public-but-undocumented functions, fallback and
receive, alternate selectors, delegatecall/external-call paths, initialization and
migration leftovers, historical role grants, stale approvals, dormant dependencies,
unexpected cross-contract entries, callback-driven transitions, unusual-state
functions, and self-destruct/upgrade remnants.

Each path carries:

- `reachability` — `REACHABLE` / `PRIVILEGED` / `UNREACHABLE` / `UNKNOWN`, judged
  against the **executable** target, never the documentation;
- `reconciliation` — `BOTH` (source and target agree) / `SOURCE_ONLY` / `TARGET_ONLY` /
  `UNCHECKED`, so a documented-but-absent path and a present-but-undocumented path are
  distinguished rather than merged;
- `is_candidate_lead()` — reachable, unprivileged, asset-moving.

A source-only path is reported `UNREACHABLE`, never assumed dead and never dropped. No
target means `UNKNOWN` for every path — the engine does not guess.

---

## 5. Environment mutations and the planner

Twenty mutations (`MUTATIONS`), each naming the assumption category it challenges and
the mechanism it uses:

- **env** — a real environment key the target may honour (`oracle_stale_seconds`,
  `oracle_price_override`, `token_fee_bps`, `token_returns_false`, `block_timestamp`,
  `block_number`, `chain_id`, `liquidity_scale`, `implementation`, `storage_layout`,
  `reenter_on_call`, `external_call_outcome`, `initial_balance`, `tx_ordering`, …);
- **engine** — already covered by an existing strategy (actor substitution is the
  explorer's job), so it is credited to the baseline rather than re-implemented.

`applicable(mutation_id, target)` returns one of `APPLICABLE`, `NOT_APPLICABLE`,
`ALREADY_COVERED`, `UNKNOWN`. **`NOT_APPLICABLE` is a value, not a silent no-op** — a
target that cannot honour a mutation never yields a "no difference" that could be
misread as "tested and safe".

The **planner** (`plan(registry, target, surface)`) emits one `PlannedExperiment` per
assumption whose mutations the target can honour, each with an explicit `reason`. It
never applies every mutation to every contract, and it records what it skipped and why.
`MutatedTarget` is a transparent wrapper — the engines, invariants and state are
untouched; only the environment differs.

---

## 6. Differential analysis and combination discovery

`observe(target, steps)` runs a sequence and records storage, balances, events, return
values, reverts, errors and which invariants held. `diff(clean, mutated)` reports the
fields that moved. `classify(...)` then returns one of:

| Verdict | Meaning |
| --- | --- |
| `NO_DIFFERENCE` | the runs are identical on every observed field |
| `BENIGN` | a difference that preserves the property |
| `VIOLATES_PROPERTY` | holds clean, breaks mutated — the property is falsified |
| `UNRESOLVED` | cannot be decided: the clean baseline is already broken, or the control also breaks it |

**A behavioural difference is not a vulnerability.** `VIOLATES_PROPERTY` requires the
property to *hold in the clean run* and *break in the mutated run*; if the guarded
control also breaks under the same mutation, the property does not discriminate and the
result is `UNRESOLVED`, never a finding.

**Combinations** (`_combinations`) pair applicable mutations — the "legacy path +
stale auth", "fee-on-transfer + accounting", "oracle boundary + liquidation" family.
Each combination is executed and judged exactly like a single experiment; there is no
fixed strategy ceiling, only the configured budget.

**Attribution** is enforced. A mutation only *causes* a break if the break is absent
from the **full** alphabet in the clean environment. If the same invariant also breaks
clean, a forgotten path exposed it, the mutation did not — the invariant is moved to
`ExperimentOutcome.unattributed` and left to the forgotten-path axis. Without this, a
mutation would take credit for someone else's bug.

---

## 7. Verification and the bounded verdict

A candidate reaches `INDEPENDENTLY_VERIFIED` only through
`IndependentSequenceVerifier`, and this layer is **stricter** than the base verifier on
one point: scope and authorization **fail closed**. `in_scope=None` and
`authorization_gate_passed=None` are passed to the verifier as `False`, so an
assumption-break found under a *fabricated* environment can never be read as a finding
against an asset nobody confirmed is in scope. Passing `--in-scope --authorized` is an
operator assertion, and it is recorded as one.

Three report verdicts, each bounded:

- `NOT FOUND under N applicable condition(s). Bounded: does NOT cover conditions the
  target cannot honour, sequences longer than {max_steps}, or properties not declared.
  Not a proof of absence.`
- `CANDIDATE ASSUMPTION-BREAKS: … Leads, not findings.`
- `VERIFIED: … Controlled local fixtures only — a capability result, not a production
  finding.`

---

## 8. Benchmark — the measured claim

`python3 -m blackheart forgotten benchmark`. Six controlled fixture pairs
(`FORGOTTEN_PAIRS`), each a vulnerable implementation and a `-guarded` twin that
overrides exactly one method:

| Fixture | Invariant | Axis |
| --- | --- | --- |
| `fee-on-transfer-vault` | `never-credit-more-than-held`, `full-withdrawal-honoured` | token semantics — **seeded** |
| `legacy-sweep-vault` | `only-owner-moves-others-funds` | forgotten path |
| `stale-oracle-lending` | `borrow-bounded-by-fresh-price` | oracle correctness + combination |
| `callback-vault` | `single-payout-per-balance` | callback reentrancy |
| `unlocked-initializer` | `owner-set-once` | initialization leftover |
| `harmless-legacy-decoy` | *(none)* | **negative control** |

The **baseline** is modelled faithfully on a conventional automated workflow: the
existing engines at the same budget, on the **clean** environment, over the
**documented** alphabet only (`_documented_view` refuses to even execute an
undocumented operation — a documented-only harness has no way to call it).

Measured result at `seed=0, sequences=200, random_runs=50, max_steps=4`:

```
baseline detected 0/5, enhanced detected 5/5 (+5 additional), 5 independently
verified, 0 false positive(s), 0 over-report(s), 0 missed by both.
Seeded assumption-break: baseline 0/1, enhanced 1/1.
Controlled local fixtures only.
```

The seeded case is the honesty test the mission asks for: `fee-on-transfer-vault`'s
documentation never mentions a fee, so no vulnerability-specific instruction exists to
follow — the only route in is to derive the token-semantics assumption and apply the
mutation. `test_seeded_case_needs_no_vulnerability_specific_instruction` asserts that.

Reproduce:

```bash
python3 -m blackheart forgotten benchmark
python3 -m blackheart forgotten --fixture legacy-sweep-vault --in-scope --authorized discover
python3 -m blackheart forgotten --fixture fee-on-transfer-vault paths
python3 -m pytest tests/test_forgotten.py -q
```

---

## 9. Historical and deployment intelligence

`from_records(target, records)` builds a `DeploymentHistory` from deployment history:
creation transaction and block, implementation timeline (each with `since_block` /
`until_block` / `tx_hash`), role grants and revocations, configuration changes, and the
verified-source vs deployed-bytecode hashes. **Current state and historical observation
are kept in separate fields**, and every fact carries `provenance` (source, chain id,
block number, transaction hash, address).

It never fabricates: missing facts are listed in `gaps`, and a fact without provenance
is listed in `ungrounded_facts()` — which makes the whole report read
`NOT TRUSTWORTHY`. `stale_grants()` finds a role still held by an address granted it in
a prior era; `source_drift` flags a verified-source/bytecode hash mismatch.

---

## 10. Authorization

Active execution is limited to **local fixtures** and authorized forks. This module
contains no network code: `blackheart/forgotten/` never opens a socket, never submits a
transaction, and never touches a live contract. Public-chain inspection, when added
upstream, is read-only and belongs to the intelligence layer, not here.

The fail-closed rule in §7 is the enforcement point: without explicit scope and
authorization facts, nothing is promoted.

---

## 11. Known limitations

- The fixtures are **in-memory models**, not deployed bytecode. They exercise the
  pipeline end to end (search → judge → verify → price) but they do not prove the
  engine works against a real EVM. A fork-backed adapter is the natural next step.
- The surface is derived from `SystemModel` plus the executable target. Source/bytecode
  parsing (ABI, storage layout, real selectors from runtime code) is *shaped* for in
  `surface.py` but only populated when a caller supplies it; `TargetSurface.unknowns`
  says so.
- Mutation **combinations** are pairwise by default (`max_combination=2`). Larger
  combinations are supported by the config but not benchmarked.
- The baseline is a faithful *model* of a conventional workflow, not a specific
  commercial scanner. It is honest about what it is: the existing engines, clean
  environment, documented alphabet.
- `oracle-boundary` and similar env mutations only bite on a target that honours the
  key. Where it does not, the mutation is `NOT_APPLICABLE` — by design, and reported as
  such rather than as a pass.

---

## 12. Non-negotiable invariants of this layer

1. An assumption is a question, never a finding.
2. A behavioural difference is classified, never celebrated.
3. `VIOLATES_PROPERTY` needs a clean run that holds and a mutated run that breaks.
4. A control that also breaks the property makes the result `UNRESOLVED`.
5. `NOT_APPLICABLE` ≠ "no difference" ≠ "safe".
6. Scope and authorization fail closed.
7. A mutation is credited with a break only if the break is absent from the full
   alphabet in the clean environment.
8. Every verdict states its bound.
