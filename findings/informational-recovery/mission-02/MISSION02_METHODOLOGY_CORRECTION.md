# MISSION 02 — Methodology correction

This document challenges Mission 01 (`UMA-SUPERBOND-01`, class C, 65/100) as an independent
reviewer would, and states what changed. Mission 01's evidence is untouched; this is an
assessment of it.

## 1. The seven challenges

### 1.1 Was the vulnerability genuinely exploitable?

Not established. The defect claim is that `SuperbondEscalationManager` does not override
`getPrice()`, so the inherited `BaseEscalationManager.getPrice()` returns `0`, and an OOv3
assertion settled through that manager would account the bond against a price of zero.

Two things were never shown:

- that any assertion ever reached such a manager in production;
- that a zero price is *wrong* rather than the base class's documented "no price opinion".

The second point matters more than the first. `BaseEscalationManager` is a base class; a derived
manager that does not need a price may legitimately leave the hook at its default. Mission 01
treated the default as a defect without establishing that the Superbond design requires a price.
That is an assumption dressed as a finding.

### 1.2 Was the contract deployed?

No. The 2026-11-21 census found **zero** `Superbond*` contracts on Ethereum mainnet and no
reference to Superbond in any of UMA's 28 official network manifests. Mission 01 reached the same
conclusion, but only after the code review was finished.

### 1.3 Was it used by any production integration?

No evidence of any. No manifest entry, no deploy script in the repository (only vendored
`lib/uma-protocol` copies), no on-chain instance.

### 1.4 Was the affected behaviour already documented?

Partly. The behaviour is the base class's default. "A derived contract inherits a default" is not
by itself a vulnerability; the finding needed the missing premise (that the integration requires a
non-zero price) and never supplied it.

### 1.5 Was the original novelty assessment correct?

The question is malformed without deployment. Novelty is a property of a *deployed* behaviour
relative to audits and prior disclosures; a code-only observation is novel by default and
therefore says nothing.

### 1.6 Did the reported economic impact represent an attack on an eligible asset?

No. The economics (asserter −2,000; disputer +1,000 net; Store +1,000) were computed on a
hypothetical 2,000-unit bond, not on balances held by any deployed contract.

### 1.7 Did the harness demonstrate production exploitability?

No. It compiled the repository contract and asserted `getPrice() == 0`, with a differential
control (`FixedSuperbondEscalationManager`) proving the override changes behaviour. That is a
good *code* experiment. It demonstrates a local code property, not an attack on a deployment.
Mission 01 said so in its own classification, but the 65/100 score still implied a live candidate.

## 2. Where the methodology failed

| # | failure | consequence |
|---|---|---|
| M1 | Code-first: reviewed the contract before asking whether it existed in production | Effort spent on a non-target |
| M2 | Inferred deployment from repository presence | The central eligibility fact was never tested until late |
| M3 | Modelled impact on hypothetical balances | An "economic impact" that no attacker could realise |
| M4 | Assumed base-class semantics were hostile | A design default was read as a defect |
| M5 | No reviewer pass on "is this even a defect?" | The missing premise survived to the report |
| M6 | Scored a non-candidate (65/100) | A number implied progress where a binary fact said "no". Mission 02 repeated this and then removed it — see `MISSION02_METHODOLOGY_REVISION.md` |

M6 is the most corrosive: a score can be computed for anything, so it must never be computed at
all. The first response to Mission 01 was a four-gate module that still allowed a score to rank
candidates; the second response (revision 2, below) replaced the four gates with seven mandatory
ones and banned the invented threshold outright — the doctrine now states it
(`BOUNTY_NO_THRESHOLD_RULE`), the gate module exposes five classifications, and a regression test
fails if a generic score is reintroduced as a rule.

## 3. The corrected method, as applied in Mission 02

1. **Deployment gate.** Resolve the address from an official manifest or UMA's own tooling, read
   the EIP-1967 implementation slot on-chain, fetch the runtime bytecode, and hash it. A contract
   that is not deployed is not a candidate, whatever its code says.
2. **Identity gate.** Fetch the verified source for the *implementation the proxy currently
   points at*, compile-verify it, and diff it against the repository at a pinned commit. This
   caught a published-but-superseded address in Mission 02 (C-1).
3. **Reachability gate.** Enumerate every external function and bind it to its gate. An attack
   path that needs a role, a key, or a whitelist is not this attacker's path.
4. **Economic gate.** Compute attacker cost against damage on *real* balances. If the cheapest
   action costs more than the damage, the "attack" is a fee, not an exploit.
5. **Reviewer gate.** Argue the finding down before writing it up.
6. **Never score.** A composite score, and any numeric "submission bar" such as 80/100, is an
   invented rule that no program published. Classification is by the seven mandatory gates, and a
   failure in one is not compensated by strength in another (`doctrine.BOUNTY_NO_THRESHOLD_RULE`).

## 4. What Mission 02 did differently, concretely

- Started from `packages/core/networks/*.json` and UMA's own CLI constants, not from source files.
- Read the proxy implementation slot instead of trusting a README — and found that the README's
  address was superseded.
- Killed hypotheses by reading the deployed implementation (e.g. `_startReentrantGuardDisabled()`
  before the dispute/settle callbacks; `setEventBased` setting `refundOnDispute = true`).
- Proved the remaining gates with 11 tests against live state rather than describing them.

## 5. Residual methodological risk

- Reading a gate is not the same as proving it. The fork tests cover the gates that matter for
  value movement; they do not cover every function.
- A negative is only as strong as the surface enumerated. The attack-surface map is the record of
  what was considered; anything absent from it was not considered.
