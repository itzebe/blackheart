---
name: blackheart-independent-verification
description: >
  Independently challenge a candidate security finding and try to disprove it. Use before
  classifying any finding as confirmed, to identify missing preconditions, demonstrate why an
  attack is unreachable, find existing protections, check whether the behaviour is intentional,
  test whether the impact is only theoretical, detect duplicates, and confirm scope.
triggers:
  - verify finding
  - disprove vulnerability
  - independent verification
  - false positive
---

# Independent verification

Your job is to **challenge the exploit developer**, not to agree with them. Attempt to disprove
every candidate finding. Only findings that survive survive.

## Challenges to run, in order

1. **Disprove** — try to show the finding is wrong. Re-run the PoC; check the arithmetic;
   look for a counterexample to the claim.
2. **Missing preconditions** — what must be true for the attack to work that the developer
   assumed? Is each precondition attacker-controllable?
3. **Unreachability** — can an attacker actually reach the vulnerable operation? Is there a
   guard, a role, a pause, a cap?
4. **Existing protections** — reentrancy guards, checks-effects-interactions, access control,
   rate limits, invariants enforced elsewhere.
5. **Intentional behaviour** — is this documented behaviour, a design choice, or a known
   trade-off?
6. **Theoretical impact** — is the impact demonstrated, or only asserted? Can it be measured?
7. **Duplicate / known** — is this already disclosed, in a prior audit, or in the program's
   known-issues list?
8. **Scope** — is the affected asset and vulnerability class eligible under the current rules?

## How to execute

```
python3 -m blackheart.cli verify <finding.json> [--gates <gates.json>]
```

The verifier runs each challenge and records `refuted: true|false` with a note. If **any**
challenge refutes the finding, the classification becomes `FALSE_POSITIVE`, regardless of how
many gates passed.

## The seven quality gates

| Gate | Question |
|---|---|
| Reachability | Can an attacker actually reach the vulnerable operation? |
| Control | Can the attacker control the required input, state, role, or sequence? |
| Defense bypass | Why do existing protections fail? |
| Reproduction | Can it be reproduced with a minimal PoC? |
| Impact | What security property is violated, and what is the measurable consequence? |
| Independent verification | Can a separate agent reproduce the same result? |
| Scope | Is the asset and vulnerability type eligible under current rules? |

## Classification

- `CONFIRMED` — all gates pass and no challenge refutes the finding.
- `NEEDS_MORE_EVIDENCE` — promising, reproducible, but some gates unresolved.
- `INFORMATIONAL` — no demonstrated security impact.
- `FALSE_POSITIVE` — a challenge disproved it.
- `OUT_OF_SCOPE` — excluded by the program.
- `DUPLICATE_OR_KNOWN` — already disclosed or otherwise ineligible.
- `BLOCKED` — testing cannot safely or legitimately proceed.

## Gotchas

- Do not accept the developer's PoC output at face value. Re-run it yourself.
- Do not classify a finding `CONFIRMED` because the developer is confident.
- Do not upgrade a classification to raise a bounty. Report the true severity.
- A gate marked pass without evidence is not a pass. Demand the artifact.
