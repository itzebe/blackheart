# Mission 03 — Independent adversarial validation (corpus campaign)

**Scope:** validate the state-space engine against an *independent* corpus of real
third-party applications — driving them through real runtime execution — and fix
what the validation breaks. This is an executed campaign, not a proposal.

**Branch:** `feat/mission03-independent-validation` (base `main`).

## Why an independent corpus

Mission 02 proved the engine works against BLACKHEART's **own** harness apps. That
is necessary but not sufficient: an engine tested only on fixtures its author wrote
can share its author's blind spots. The corpus removes that: the applications are
written by unrelated authors, ship *documented* vulnerabilities, and are pinned by
commit so the target never floats.

## The corpus member: VAmPI

[VAmPI](https://github.com/erev0s/VAmPI) (MIT) is a deliberately vulnerable Flask
API ("OWASP Top 10 vulnerabilities for APIs"), pinned at
`f16052dce83f05847133ec98f01c5193a41de7d8`. It ships a runtime switch
(`vulnerable=1` vs `vulnerable=0`), so the **same image** is both the target and
its secure control — the cleanest possible differential.

**Ground truth** (established by reading the pinned source and reproducing by hand,
*before* any engine run — `api_views/users.py`):

| Invariant | Class | Source |
|---|---|---|
| `no-self-granted-admin` | CWE-915 mass assignment | `register_user` honours client `admin` |
| `protected-password-intact` | CWE-639 BOLA | `update_password` acts on the path user |
| `bootstrap-accounts-intact` | CWE-862 + CWE-639, **chained** | mass-assign an admin, then admin-only delete |

The third is a genuine *sequence* test: no single operation violates it.

## Method

`blackheart/statespace/corpus/` wires a `CorpusHttpAdapter` to the **unchanged**
runtime engine (`RuntimeTarget`, `StateSpaceExplorer`, `IndependentSequenceVerifier`).
Blind discipline: discovery reads only the model surface; the ground truth is
consulted only in `score()`. Each surviving violation is re-executed in a fresh
instance and against the opposite build (the control); a sequence the control also
"violates" is not discriminating and is rejected.

```bash
blackheart statespace --seed 0 --steps 4 corpus --app vampi
```

## Result (live, against the real pinned container)

| Build | Detected | TP | FP | FN |
|---|---|---|---|---|
| VAmPI `vulnerable=1` (`:5002`) | `bootstrap-accounts-intact`, `no-self-granted-admin`, `protected-password-intact` | 3 | **0** | **0** |
| VAmPI `vulnerable=0` (`:5001`) | *(none)* | 0 | **0** | 0 |

The vulnerable build's chained flaw is reported as the two-step sequence
`attacker:register` → `attacker:delete_user`, and independently reproduced. The
secure control reports nothing.

## Defects found *by* the validation and fixed

1. **Fail-open on unobserved state** (`statespace/model.py`, `corpus/adapter.py`).
   A failed state read returned `{}`; an invariant read it as "all accounts gone"
   → a false positive on the secure build. The adapter now marks such a state
   `{"_observed": False}` and `violated()` refuses to establish a violation from an
   unobserved state. An unread state is *unknown*, not *broken*.
2. **Name-hardcoded attacker reachability** (`statespace/verify.py`). The
   reachability check matched a fixed name list (`{"attacker","user","anonymous"}`),
   so a real finding on a target whose unprivileged actor is named otherwise was
   rejected. It now derives the attacker-holdable actors from the model's
   `unprivileged` flag (`_reachable_from_model`).
3. **Non-reproducing verifier re-runs** (`corpus/runner.py`). A fresh factory did
   not reset the long-lived corpus app, so re-runs began from dirty state and
   spuriously failed to reproduce. `_make_target()` now `load()`s **and** `reset()`s.

## Tests

- `tests/test_statespace_corpus.py` — hermetic: a real in-process HTTP server
  reproduces VAmPI's route shapes, switch, and flaws, so the corpus mechanism is
  verified without Docker. Plus a container-gated test that runs the real image
  when `BLACKHEART_CORPUS_VAMPI_VULN` / `_SEC` are set (skipped honestly otherwise).
- Regression tests for defects 1 and 2 live in `tests/test_statespace.py`.

## Evaluated and not adopted

- **dvpwa** (second corpus candidate) is a server-rendered HTML app whose flaw is
  SQL injection surfaced as HTML; it does not expose the JSON state-invariant
  oracle the adapter contract needs. Recorded as a scope decision, not modelled.
  Breadth across a second *state-invariant* app remains open work.

## Honest limitations

- One corpus member. Class breadth (a second app exercising a different invariant
  family) is not yet covered.
- The corpus app must be running for the live path; the hermetic tests cover the
  mechanism without it.
