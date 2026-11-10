---
name: attack-chains
description: >
  Build multi-step attack hypotheses that combine operations, contracts, users, roles,
  and state transitions, then test them end to end. Use when a single-function review
  found nothing, when composing low-severity issues, or when planning an exploit
  sequence such as deposit->borrow->transfer->withdraw.
  <example>Build attack chains for this vault</example>
  <example>Can I combine these two issues into a real exploit?</example>
triggers:
  - attack chain
  - chain
  - sequence
  - compose
  - multi-step
---

# Attack chains

Most severe exploits are chains, not single bugs. This skill builds and tests sequences
across multiple operations, roles, and transactions.

## How to Execute

```bash
blackheart chains                       # all hypotheses, ranked by priority
blackheart chains --objective OBJ-02    # chains relevant to one objective
blackheart chains --json                # machine-readable for tooling
```

Priority = impact×3 + accessibility×2 + testability + novelty. Test the highest first.

## Candidate chain shapes

- Deposit → borrow → transfer → withdraw (unbacked debt)
- Approve → callback → external interaction → state update (reentrancy)
- Create authorization → change state → replay authorization (signature replay)
- Modify collateral → trigger liquidation → exploit accounting
- Bridge/teleport → settle → reverse or replay
- Upgrade → initialize → exercise privileged functionality
- Change oracle state → borrow → restore oracle state
- Deposit → withdraw → deposit (rounding drift)
- Donate underlying → trigger exchange-rate change → redeem

## Rules for a valid chain

- Every link must be reachable by the **same attacker identity**. If step 3 needs admin
  and step 1 is unprivileged, the chain is broken — say so.
- Every precondition must be verified or the chain is marked `blocked`.
- The impact is the **end-to-end** impact, not the sum of per-step severities.
- A chain is a hypothesis until it is executed in the local environment and passes all
  finding gates.

## Output Format

```
## Chain <id>: <name>
objective: <OBJ-n>

1. <step> — capability: <...> — reachable: <yes/no>
...

preconditions: <list>
weakest link: <step + why it holds or not>
execution: <command> -> <result>
impact: <final>
```

## Gotchas

- Do not chain steps that need incompatible roles or identities.
- Do not assume a precondition "probably holds".
- Do not stop at two steps when a third is needed for real impact.
- Do not report the chain without executing it.
