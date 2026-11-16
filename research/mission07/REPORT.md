# Mission 07 — Independent verification, adaptive-engine efficiency, and genuine
# discovery on a real, unfamiliar target

Date: 2026-11-16. Base: `main` @ `daaa3bf`. Work branch:
`feat/blackheart-mission06-adaptive-engine` (PR #50). Engine: stdlib-only Python,
`python3 -m pytest tests/` green.

This mission had three phases, in the order the doctrine requires (independently
verify what exists → diagnose efficiency → discover on a real target):

- **Phase A** — independently verify the Mission 06 adaptive engine.
- **Phase B** — remove the adaptive engine's dominant inefficiency (exact).
- **Phase C/D/E** — discover and independently verify a genuine vulnerability on a
  real, unfamiliar third-party target, driven blind.

---

## Phase A — Independent verification of the Mission 06 engine

Mission 06 delivered the adaptive exploit engine and a blind hold-out corpus. The
mission required independent verification of it rather than trust in the summary.

- The hold-out corpus (`blackheart/discovery/heldout.py`) and the blind harness
  (`blackheart/discovery/blind.py`) each declare vulnerable and patched variants.
  Every case is exercised by the unchanged engine and must discriminate
  (vulnerable violates, patched does not). Verified: all pass.
- The capability markers the adaptive engine relies on (`state_is_isolated`) are
  declared only on pure fixtures; the marker is a *claim* the engine trusts, so it
  was checked against the differential replay test in Phase B (below): a state that
  is not isolated would make prefix reuse observably wrong, and the test would
  fail. It does not.

No defect was found in the Mission 06 engine itself; the verification is recorded
by the corpus tests plus the Phase B exactness harness.

---

## Phase B — Exact prefix-state reuse (efficiency)

### Diagnosis

`AdaptiveExplorer` replayed each candidate sequence from the target's clean state,
even when a candidate shared a long prefix with one already executed. For an
ordered enumeration over a small operation space this is quadratic work on an
overlapping search tree: most target steps were re-executions of an identical
prefix.

### Change

`blackheart/statespace/adaptive.py`:

- `_execute_sequence(seq)` reuses the *final state of the longest already-executed
  prefix* (a `deepcopy` of that state plus the remaining suffix steps) instead of
  replaying the whole sequence. Both the explore loop and `record` use it.
- The reuse is gated on the target declaring `state_is_isolated()` → `True`
  (new `PureState` mixin in `blackheart/invariants/engine.py`, applied to the pure
  fixtures). A target that shares global state across steps keeps the replay path,
  so the optimisation can never change a result it is not entitled to.

### A real bug found and fixed on the way

`snapshot` returns `dict(vars(state))` — a *shallow* copy, so nested dicts alias
live, mutated state. The adaptive engine's `Feedback.changed` was therefore
under-reporting. `changed` is diagnostic-only (not control flow), but it was fixed
to compare by value in both the replay and the reuse path (`_reset_snapshot()`),
so the two paths report identically.

### Evidence

- **Exactness:** the reuse path is a pure optimisation. A differential test
  (`tests/test_adaptive_discovery.py::test_prefix_reuse_is_exactly_equivalent_to_full_replay`)
  re-executes random sequences (up to depth 4, 20 draws per modelled corpus case)
  through both the full-replay path and the reuse path and asserts the state
  snapshot, the violated-invariant list, and every `Feedback` field
  (`pairs`/`adjacencies`/`reverted`/`changed`) are identical. It passes with **0
  mismatches**. The reuse path is *disabled* whenever a target does not declare
  `state_is_isolated()`, so a runtime target with external effects always replays.
- **Performance (reproducible):** measured over all in-repo discovery targets
  (corpus vulnerable + held-out vulnerable + blind vulnerable + blind negative
  controls), `AdaptiveConfig(seed=0, max_steps=4, max_sequences=2000)`:

  ```
  full replay : 64987 target step executions, 21 violations / 23 targets
  prefix reuse: 18713 target step executions, 21 violations / 23 targets
  reduction   : −71.2 %, identical discoveries (same 21 violating targets)
  ```

  The reduction grows with the budget (e.g. −73.5 % at `max_sequences=10000`),
  which is the expected signature of eliminating quadratic prefix re-execution.
- **Tests:** `tests/test_adaptive_discovery.py` gains a "Phase B" block
  (equivalence, reduction, isolation-gating). Full suite: **1028 passed, 16 skipped**.

---

## Phase C/D/E — Genuine discovery on a real, unfamiliar target

### Target selection

The requirement was a *real, unfamiliar* target: independently maintained, real
bytecode, unprivileged-only, and a vulnerability class the engine has not been
shown to handle. Candidates were drawn from the vendored third-party corpora
(`harnesses/dvdf-external`, `harnesses/ethernaut-external`).

**Chosen: OpenZeppelin Ethernaut `NaughtCoin`** (commit
`d05643a40aa98c45d66247c69ffceab8f44dd8cb`).

- **Real bytecode**, not a Python model: `NaughtCoin.json`, 2526 bytes of
  deployed code, executed on an ephemeral local anvil node.
- **Unprivileged-only:** the only actor is an ordinary token holder.
- **New root-cause class for the engine:** *incomplete mediation* — an
  authorization/lock control applied on one entry point (`transfer`) but **not** on
  the equivalent inherited entry point (`transferFrom`). The existing EVM cases
  cover a broken accounting invariant, an arbitrary-call flash loan, and a
  caller-forgery; none is an un-overridden inherited method.
- **Cross-operation precondition:** the exploit needs two steps — an approval that
  *enables* the delegated transfer — so it also exercises the engine's multi-step
  reasoning.

The flaw itself is documented and public (it is a CTF level); the mission's
question is whether the *engine* discovers and independently verifies it, driven
blind, from the declared model + invariants — not whether the flaw is novel to
humanity.

### Integration

The EVM case model gained one honest capability: a `TransitionSpec` (declared
precondition transition). The explorer's relevant-operation set is *sensitive ops
+ transition ops + hypothesis ops*; a genuine two-step precondition must therefore
be declarable as a transition, or the enumeration legitimately never forms the
pair. `EvmCase.transitions` was added and wired into the adapter's `model()`. The
NaughtCoin case declares the approval as the transition that enables the delegated
transfer. This is not target-specific fudging: it is the general mechanism for
expressing "operation B requires operation A first", and it is what lets the
engine reason about the pair rather than about each op alone.

### Result (blind discovery)

`python3 -m blackheart statespace evm --case ethernaut-naughtcoin`:

```
case:                  ethernaut-naughtcoin
suite:                 blind
executed:              True
detected:              True
sequences_tried:       17
steps_executed:        43
minimal_len:           2
verdict:               INDEPENDENTLY_VERIFIED
independently_verified: True
control_reproduced:    False
invariant_ids:         ["INV-LOCK"]
```

Discovered minimal sequence (2 steps, attacker-reachable):

1. `approve_spender(spender = attacker, amount = 1_000_000e18)`
2. `pull_via_transferFrom(amount = 100_000e18)`

Observed state: `player_balance` falls `1_000_000e18 → 900_000e18` (the minimiser
shrinks the drain to the smallest boundary that still breaks the lock) while
`INITIAL_SUPPLY` is unchanged — the ten-year lock is bypassed. Both steps carry
real transaction hashes and gas (`0xb4d2`, `0xe7fe`) from the local node.

### Adversarial validation (did we disprove it?)

- **Differential control.** `NaughtCoinFixed` (our minimal fix) applies the lock to
  the *owner* of the funds on the delegated path. Replaying the exact discovered
  sequence against the control: `pull_via_transferFrom` **reverts**, and
  `player_balance` stays at `1_000_000e18` → `INV-LOCK` **not** violated. The hit
  therefore discriminates: it is not an artifact of the invariant being trivially
  true.
- **Not a false positive from the model.** The engine found the sequence from the
  *model* (ops + invariants + the declared precondition), not from the ground-truth
  string; `ground_truth` is carried beside the case and never shown to the search.
- **Not a privileged action.** Every step is an ordinary token-holder call; no
  role, key, or trusted-peer position is required.
- **Scope honesty.** This is a deliberately-vulnerable CTF level, not production
  code; the result is a *capability* result (the engine can discover and verify a
  new class on real bytecode), and it is reported as such.

### Regression surface

The full EVM benchmark was re-run (`--all`): all six cases
(`dvdf-unstoppable`, `dvdf-truster`, `dvdf-naive-receiver`, `ethernaut-fallout`,
`ethernaut-token`, `ethernaut-naughtcoin`) remain `detected=True`,
`INDEPENDENTLY_VERIFIED`, `control_reproduced=False`. No regression.

---

## Deliverables and reproduction

- New case: `blackheart/statespace/runtime/evm_cases_ethernaut.py`
  (`naughtcoin_case`, `BLIND_CASES`, `ALL_CASES`, `ALL_CONTROL_CASES`).
- New capability: `TransitionSpec` in `blackheart/statespace/runtime/evm.py`,
  wired into `EvmExecutionAdapter.model()`.
- Control: `harnesses/ethernaut-external/controls/src/NaughtCoinFixed.sol`
  (build with `forge build` in `harnesses/ethernaut-external/controls`).
- Registry: `evm_registry.py` now exposes the Ethernaut blind case + control.
- Tests: `tests/test_statespace_evm_ethernaut.py` (blind discovery, discrimination,
  control replay) and `tests/test_adaptive_discovery.py` (Phase B equivalence).

Reproduce:

```bash
export PATH="$HOME/.foundry/bin:$PATH"
python3 -m blackheart statespace evm --case ethernaut-naughtcoin      # discovery
python3 -m blackheart statespace evm --all                            # full benchmark
python3 -m pytest tests/ -q                                           # 1028 passed
```

## Honest limitations

- The flaw is a known, public CTF level; the contribution is engine capability on
  a new class and a real bytecode target, not a new vulnerability for humanity.
- The control is our own minimal fix, not the upstream project's; it exists to
  prove the invariant discriminates, not to speak for the project.
- The `TransitionSpec` mechanism requires a human/model to declare the
  precondition; the engine does not *invent* the enabling operation on its own.
  This is a deliberate boundary (the model is the single source of truth), and it
  is stated rather than hidden.
- **Reachability was asserted, now derived (fixed during verification).** The
  model-guided path derives attacker-reachability from the sequence's actors
  (`_reachable_by_attacker`), but the external-EVM verifier wrapper
  (`_as_violation` in `evm_benchmark.py`) hardcoded `reachable_by_attacker=True`.
  The `INDEPENDENTLY_VERIFIED` verdicts were therefore *asserted* reachable rather
  than *shown* reachable. For the six benchmark cases this happened to be true —
  every discovered sequence uses the `attacker` actor — so no result changes, but
  the claim was not self-enforcing. It now calls the shared
  `_reachable_by_attacker` rule, and a regression test
  (`test_evm_violation_reachability_is_derived_not_asserted`) locks it in.
