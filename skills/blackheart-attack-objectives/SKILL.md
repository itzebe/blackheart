---
name: blackheart-attack-objectives
description: >
  Generate attacker objectives and multi-operation attack chains for a target before reading
  individual functions. Use when starting a security engagement and you need to think like an
  adversary: enumerate what an attacker wants, what preconditions they need, which trust
  boundaries they cross, and how operations combine into an attack. Produces structured
  objectives and chains, not prose.
triggers:
  - attacker objectives
  - attack chain
  - threat model
  - attack surface
---

# Attacker objectives and attack chains

Generate attacker objectives **before** reviewing individual functions. Objectives are what
the attacker wants; chains are hypotheses about how operations combine to get it.

## How to execute

1. Enumerate the product's assets and security properties: funds, credit, authorization,
   accounting integrity, availability, confidentiality, protocol trust.
2. For each, write an objective: *"Steal or withdraw assets without authorization"*,
   *"Create unbacked debt or credit"*, *"Bypass signature verification"*, *"Replay or forge
   authorization"*, *"Cause inconsistent contract states"*, *"Manipulate collateral
   valuations"*, *"Exploit rounding or precision differences"*, *"Exploit trust between
   external protocols"*, *"Manipulate state through transaction ordering or timing"*.
3. For every objective, record all nine fields:
   attacker capabilities, required preconditions, assets/security properties at risk,
   relevant entry points, trust boundaries, expected security invariant, potential attack
   sequence, safe test environment.
4. Build chains that combine operations across actors, roles, and transactions:
   `deposit → borrow → transfer → withdraw`, `approve → callback → external interaction →
   state update`, `modify collateral → trigger liquidation → exploit accounting`,
   `upgrade → initialize → exercise privileged functionality`.
5. Prioritise by impact, attacker accessibility, novelty, testability, and probability of
   violating an invariant.

## Commands

```
python3 -m blackheart.cli objectives <program-id> --solidity <path> --entry-points a,b,c
python3 -m blackheart.cli chains <program-id>
```

## Output format

```json
{
  "objective_id": "obj-0001",
  "category": "asset-theft",
  "title": "Withdraw another user's assets without authorization",
  "attacker_capabilities": ["unprivileged user", "arbitrary call ordering"],
  "preconditions": ["victim has a live position"],
  "assets_at_risk": ["user principal"],
  "entry_points": ["withdraw", "deposit"],
  "trust_boundaries": ["user -> contract", "contract -> external protocol"],
  "expected_invariant": "principal_preserved",
  "attack_sequence": ["donate", "deposit", "withdraw"],
  "safe_environment": "local harness, no mainnet fork"
}
```

## Gotchas

- Do not limit analysis to documented checklist vulnerabilities. Generate objectives from the
  product's own semantics.
- A chain is a **test hypothesis**, never a claim that the target is vulnerable.
- Do not skip the "safe environment" field; an objective you cannot test safely is not usable.
