# The evolving research engine

BLACKHEART is not a scanner. This document describes the part of it that makes
it *get better over time*: a persistent research memory, an autonomous hypothesis
engine, a class-aware tool selector, an adversarial verifier, and a
self-improvement loop with a benchmark that can reject a bad idea.

The mission for this work was explicit: the objective is **not** more scanners.
It is to make BLACKHEART progressively better at discovering, reproducing,
understanding, validating, and reporting real vulnerabilities — and to prove the
improvement with measurements rather than claims.

---

## 1. Persistent research memory (`blackheart/research/`)

Every investigation — confirmed, unconfirmed, disproven, or incomplete — writes
one `ResearchRecord`. The record is deliberately rich: target + exact revision,
scope reference, vulnerability class, hypothesis, strategy, tools + configs,
reproducible commands, expected vs actual outcome, evidence hashes, exploitability
verdict, impact, false-positive reason, reusable lessons, confidence, and whether
it was independently verified.

The memory is an **append-only JSONL log**, replayed into the current state of
each record, so a status change is a new event and history is never lost. It
keeps four buckets strictly separate and exposes only *confirmed* records through
`attack_knowledge()`:

```
CONFIRMED    reproduced and independently verified  -> attack knowledge
UNCONFIRMED  a live hypothesis, not yet proven       -> a lead
DISPROVEN    actively falsified                       -> do not re-run
INCOMPLETE   started but not finished                 -> unfinished work
```

Two safety properties are enforced in code, not by convention:

- `ResearchRecord.promote(CONFIRMED)` **refuses** unless the record is marked
  independently verified *and* carries an evidence reference. An unverified idea
  can never be read back as a vulnerability.
- `ResearchMemory.save()` stamps a content hash so `verify_integrity()` can detect
  a tampered record.

Retrieval is what the hypothesis engine depends on: `search()` matches on target,
class, and free text across hypothesis/strategy/lessons/impact/false-positive
reason; `lessons_for()` returns both confirmed lessons and the reasons a
hypothesis was disproven; `disproven_signatures()` lets the engine skip a
falsified idea unless new evidence arrives.

## 2. Protocol intelligence and threat modeling (`blackheart/threatmodel/`)

Before the hypothesis engine may hunt, a **protocol-specific threat model** must
exist (mission P1 / Phase 2). This is the step that keeps the AI from drifting
into generic pattern-matching: the researcher writes down *what the protocol is,
what it promises, and where it stops trusting*, and only then does automated
hunting begin.

A `ThreatModel` records the architecture, the critical assets, the trust
boundaries (each with the **assumption** the trusted side makes about the
untrusted side), the security assumptions (each with the invariant that breaks
`if_false`), the security-relevant state transitions and their guards, and the
invariants — at least one **per critical asset**. It also carries the selected
**impacts** (Part 3.B), drawn from a canonical catalogue of thirteen, so effort
flows to consequential bugs rather than coverage.

Two enforcement points, both in code:

- `ThreatModel.is_complete()` / `missing()` is a **gate**. It requires a summary,
  architecture, critical assets, trust boundaries, assumptions, invariants,
  selected impacts, and that *every* critical asset is covered by an invariant.
  A `TargetProfile` is deliberately *not* a threat model — bootstrapping one with
  `model_from_profile()` leaves the assumption and invariant fields empty, and the
  gate reports them.
- `HypothesisEngine(profile, threat_model=…)` **raises `ThreatModelIncomplete`**
  rather than hunting against an incomplete model, and re-ranks the objectives so
  the selected impacts are investigated first (`steer_objectives`). Objectives are
  never dropped — only reordered — so nothing is silently hidden.

## 3. Autonomous hypothesis engine (`blackheart/hypothesis/`)

Given a target and the memory, the engine enumerates candidate hypotheses from the
objective catalogue and the attack-chain templates, then scores each on:

| Component | Weight | Meaning |
|---|---|---|
| exploitability | 0.30 | how readily an external attacker reaches it |
| impact | 0.30 | potential security/economic consequence |
| novelty | 0.15 | how much prior work already covers this (target, class) |
| evidence | 0.15 | did prior attempts in this class reach reproduction? |
| feasibility | 0.10 | can the right tools actually run in this environment? |

It ranks them, selects the next one, and **explains** the selection in words. A
(target, class) the memory has already *disproven* is skipped — unless the caller
supplies `new_evidence=True`, the one legitimate reason to revisit a falsified
idea.

### Surface applicability — the measured improvement

The baseline strategy scored every class from static constants, so it ranked the
same class first for *every* target. It never asked whether the target exposes the
surface a class needs. `blackheart/hypothesis/surface.py` reads the target's real
surface (entry points, trust boundaries, roles, dependencies, notes) and derives a
multiplier per class: classes whose required surface is **absent** are damped;
those **present** are boosted.

The detector is negation-aware and CamelCase-aware: `VaultNoOracle` with notes
"no external price dependency" is correctly read as *not* having an oracle. This
mattered — naive substring matching inverted the ranking on the benchmark's
negative corpus.

## 4. Class-aware tool selection (`blackheart/exploit/toolselect.py`)

Tools are selected **by vulnerability class**, not run indiscriminately. For each
of fifteen classes the selector returns the primary tools that can actually
demonstrate it, corroborating tools, the secure control the class needs, the
engine method to use (stateful fuzz, differential pair, malformed input, memory
safety, workflow reachability), and a rationale. Tools missing from the current
environment are named as missing, not pretended.

## 5. Adversarial verification (`blackheart/verify/`)

The seven original gates are unchanged. Four opt-in challenges were added, each
applied only when the verifier supplies the corresponding fact (so existing
verdicts are untouched, and supplying them can only tighten the verifier):

- **root-cause** — is the stated root cause the real mechanism, not a symptom?
- **reproduction-integrity** — does the *secure control* also "reproduce"? If so
  the PoC does not discriminate a vulnerability from benign behaviour.
- **authorization-boundary** — is the asset explicitly AUTHORIZED by the gate?
- **false-positive-explanation** — does a benign explanation account for the
  observation?

## 6. Self-improvement (`blackheart/learning/`)

The engine closes the loop the mission describes:

```
extract lesson -> identify the weakness -> propose an improvement
-> demonstrate the OLD weakness with a failing case
-> benchmark on the historical corpus AND the negative corpus
-> measure -> accept or reject -> freeze the lesson as a regression test
```

Two hard safety properties:

- **The engine may not weaken safety.** `PROTECTED_PATHS` names `blackheart/authz`
  and `blackheart/verify`; any improvement that targets them is **refused**.
- **No overfitting.** Adoption requires improvement on the historical corpus
  *and* no regression on the negative corpus. A change that only memorises the
  historical corpus is rejected.

An "improvement" is a *value* (a `Strategy`), measured directly — the engine does
not rewrite its own source, so a human can review an adoption.

### Measured result

`python3 -m blackheart learn demo`:

| Corpus | Metric | Baseline | Surface-aware |
|---|---|---|---|
| historical | top-1 accuracy | 0.00 | **0.75** |
| historical | MRR | 0.149 | **0.781** |
| historical | surface-suppression | 0.485 | **0.879** |
| negative | top-1 accuracy | 0.00 | **1.00** |
| negative | MRR | 0.279 | **1.000** |

The negative corpus is the anti-overfitting gate: the surface-aware strategy is
*better* there too, because the rule it learned ("consider whether the target
exposes the surface a class needs") is the correct generalisation, not a
memorisation of the historical cases.

## 7. Resumable research queue (`blackheart/research/queue.py`)

A persistent, crash-safe queue of research tasks. Each entry carries the
authorized (target, asset), the profile and authorization record, priority,
attempt budget, completion criteria, and progress. Three properties the mission
requires:

- **Authorization is re-checked on every dequeue.** A stale or revoked scope moves
  the entry to BLOCKED and it does not run — this is how a closed program stops
  affected testing immediately.
- **Bounded.** A target that exhausts its attempt budget is BLOCKED, so the queue
  cannot loop forever.
- **Recoverable.** State is an append-only log; a restart (or a new sandbox)
  loses nothing.

## 8. Honest limits

- The benchmark corpora are small (four historical, four negative scenarios).
  They demonstrate a real, generalisable improvement; they do not establish
  general superiority, and the numbers above are exact and reproducible, not
  projections.
- The surface detector is keyword/surface-based. It is negation- and
  CamelCase-aware and validated against the negative corpus, but it is a model of
  the target, not a proof about it.
- The learning engine adopts improvements as reviewed *values*. It does not edit
  source, and it cannot modify the authorization or verification modules.
- Continuous operation needs a scheduled runner; BLACKHEART provides the
  resumable state and the CLI, not the scheduler itself.

## 9. Commands

```bash
blackheart research summary                 # bucket counts
blackheart research search --target X --vclass oracle-manipulation
blackheart research export --out memory.md  # markdown dump by bucket
blackheart research integrity               # re-hash stored records
blackheart threatmodel catalog                       # the 13 canonical impacts
blackheart threatmodel scaffold --profile p.json --impact theft-or-freeze --out model.json
blackheart threatmodel check --model model.json      # gate: exits non-zero until complete
blackheart threatmodel steer --profile p.json --model model.json
blackheart hypothesis --profile p.json --surface      # ranked next investigation
blackheart hypothesis --profile p.json --threat-model model.json  # gated + impact-steered
blackheart learn bench                      # baseline vs surface-aware
blackheart learn demo --out research/private/learning # full loop + regression test
blackheart queue plan                       # what would run next, and why
```
