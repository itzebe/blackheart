---
name: blackheart-stateful-fuzzing
description: >
  Break security invariants with stateful fuzzing and Foundry/Echidna adversarial tests. Use
  when you need to test whether a property holds across arbitrary sequences of operations
  rather than per-function, to build adversarial Foundry tests, malicious mocks, reentrancy and
  replay probes, or to minimise and reproduce a failing invariant deterministically.
triggers:
  - stateful fuzzing
  - invariant
  - foundry
  - echidna
  - counterexample
---

# Stateful invariant breaking

Do not only test whether individual functions return expected values. Define properties that
must remain true throughout **arbitrary sequences** of operations, then search for a sequence
that breaks them.

## Candidate invariants

- Assets cannot be withdrawn without sufficient authorization.
- Outstanding credit cannot exceed properly backed collateral.
- Total accounting liabilities cannot exceed valid obligations.
- Unauthorized actors cannot change protected state.
- A signature cannot authorize an unintended operation.
- Replayed requests cannot create duplicate settlements.
- Failed operations cannot leave partially committed state.
- Liquidation cannot improperly seize healthy positions.
- State transitions cannot create assets from nothing.

## How to execute

1. Write the invariant as a boolean predicate over the system state. It must be **non-vacuous**:
   it must be possible for a reachable state to violate it. Test the invariant against a
   deliberately broken variant first — if it does not fail there, it proves nothing.
2. In Python, use the built-in engine:
   `python3 -m blackheart.cli hunt <program-id> --runs 1000 --steps 30`
   It records the seed, the exact sequence, the minimised sequence, a deterministic
   reproduction, and a reachability classification.
3. In Foundry, write a handler with adversarial actors and a `testFuzz_*` or `invariant_*`
   test. Run it against both the vulnerable and the fixed variant. The fixed variant must pass;
   the vulnerable variant must fail and print a shrunk counterexample.
4. In Echidna, write `echidna_*` properties returning `true` when the property holds.
5. When an invariant fails: save the seed, save the sequence, minimise it, reproduce it
   deterministically, decide whether an attacker can reach it, and save a regression test.

## Foundry patterns that matter

- `vm.prank` applies to the **next call only**. `vm.prank(a); vault.withdraw(vault.shares(a))`
  pranks the inner `shares` call, not `withdraw`. Read the value first, then prank.
- Use `bound(x, lo, hi)` to keep fuzz inputs in a meaningful range; raw `uint256` inputs are
  almost always too large to be interesting.
- Invariant tests need `targetContract(address(handler))` so the fuzzer calls your handler.
- A fuzz test that fails with "insufficient balance" is telling you the harness is wrong, not
  that the target is vulnerable. Fix the harness.

## Gotchas

- A failing test alone is **not** a vulnerability. Reachability and impact must be established
  separately, then confirmed by an independent agent.
- Do not call a property a "security invariant" if a benign donation also breaks it. Choose the
  direction (lower bound vs upper bound) that corresponds to the real security property.
- Never broadcast a fuzz-found transaction to a production network.

## Edge cases

- **Vacuously-true invariant**: it passes everywhere because no reachable state triggers it.
  Verify against a known-broken variant before trusting a pass.
- **Harness-induced failure**: actor cannot pay, allowance missing, overflow in the test. Fix
  the harness.
- **Unreachable counterexample**: attacker cannot control the required precondition. Classify
  `INFORMATIONAL`.
