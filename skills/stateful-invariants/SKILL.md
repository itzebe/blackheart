---
name: stateful-invariants
description: >
  Search for security-invariant violations across arbitrary sequences of operations
  using stateful fuzzing, then save the seed, minimise the failing sequence, reproduce
  it deterministically, and write a regression test. Use whenever a protocol has
  accounting, solvency, authorization, or settlement invariants to protect.
  <example>Fuzz this protocol for a solvency invariant violation</example>
  <example>Find a call sequence that breaks an accounting invariant</example>
triggers:
  - invariant
  - fuzz
  - stateful
  - property
  - echidna
  - medusa
---

# Stateful invariant-breaking

Testing whether individual functions return expected values finds shallow bugs. Real
losses come from broken invariants. This skill searches sequences, not single calls.

## Invariants to define (examples, not a checklist)

- Assets cannot be withdrawn without sufficient authorization.
- Outstanding credit cannot exceed properly backed collateral.
- Total accounting liabilities cannot exceed valid obligations.
- Unauthorized actors cannot change protected state.
- A signature cannot authorize an unintended operation.
- Replayed requests cannot create duplicate settlements.
- Failed operations cannot leave partially committed state.
- Liquidation cannot improperly seize healthy positions.
- State transitions cannot create assets from nothing.

## Engines

- **Solidity**: Echidna (`echidna_*` properties + `targetContract`) or Medusa.
- **Foundry**: `invariant_*` functions with a handler contract.
- **Python model**: `blackheart.invariants.StatefulHarness` over an accounting model.

## When an invariant breaks — the exact procedure

1. Save the **seed**.
2. Save the **exact sequence**.
3. **Minimise** it (delta-debugging).
4. **Reproduce** deterministically.
5. Decide whether an attacker can **reach** it.
6. Establish the **actual security impact**.
7. Get **independent reproduction** (`blackheart-verifier`).
8. Save a **regression test**.

**A failed test alone is not a vulnerability.**

## Python harness usage

```python
from blackheart.invariants import StatefulHarness, Invariant, Step

def build_model(): ...
def build_invariants():
    return [Invariant("solvency", "credit <= collateral value",
                      lambda m: None if m.solvent() else "credit exceeds collateral")]

h = StatefulHarness(build_model(), build_invariants(), seed=1337)
v = h.run(runs=400, steps=12)
if v:
    print(h.reproduce(v.minimized))          # deterministic
    open("regression_test.py", "w").write(h.regression_test(v))
```

## Gotchas

- Do not fuzz a mock. If you replace real accounting with a stub, you are testing the
  stub.
- Do not omit the seed or sequence; the failure must be reproducible by someone else.
- Do not call a broken invariant a finding until reachability and impact are shown.
- Do not report a clean run as a clean bill of health; report the run count and coverage.
