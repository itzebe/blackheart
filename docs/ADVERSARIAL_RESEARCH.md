# The auto-activated adversarial research campaign

`blackheart/research/campaign.py` (`blackheart research campaign`,
`blackheart drive --no-research` to skip it) is the layer that runs the **whole**
adversarial loop once a codebase has been modelled. It adds **no engine**: each
step calls a tested module and carries that module's own verdict.

## Why it exists

BLACKHEART already had every part of the loop as a separate engine
(`formulate`, `relations`, `manipulation`, `hunt`, `assurance`, `metamorphic`,
`review/logic`, `novelty`, `research.ResearchMemory`, `pursuit`). What was
missing was the **composition that activates itself** after modelling and reports
one verdict on the five-class novelty scale -- no manual command per phase, no
vulnerability-class selection.

## What one call does

```
blackheart research campaign --source PATH [--contract NAME] [--control TWIN]
                             [--known-issue TEXT ...] [--depth N] [--budget N]
```

1. **Model** the target (`formulate` -> `derive_model_target`, every supported
   language). A tree with no executable model is `BLIND` (exit 2), never "clean".
2. **Original hypotheses** -- `formulate` derives eight levers (money, authority,
   delegation, state, ordering, information, availability, input) from the
   target's *own* structure, never from a historical signature. The `state` and
   `availability` levers come from `relations.investigate`, which derives the
   target's own state algebra (conservation, supply, ordering, monotone,
   invariance, nonneg, liveness) and falsifies each -- so a class nobody wrote
   down is still in the space.
3. **Real experiments** -- each hypothesis is falsified by a bounded search over
   the executable model; a witness is a reproduced attack (`sequence` + priced
   `impact`), not a claim.
4. **Manipulation ideation** -- the contract surface is matched against the
   41-primitive manipulation catalog (`manipulation.match_contract`) and its
   primed chains are composed (`build_plan`). Beside the surface catalog, a
   **universal model-level** ideation reads the target's own invariants
   (`manipulation.model_leads.derive_model_leads`), so every modelled language --
   Rust, Anchor, JS/TS, Python -- gets manipulation-family leads, not just
   Solidity/Vyper. A tree with no surface is `MODEL_ONLY` (model leads), never
   silently skipped and never "clean".
5. **Adversarial self-challenge** -- an optional guarded twin (`--control`) is
   modelled the same way. A finding the twin does **not** reproduce is
   `CONFIRMED_BY_CONTROL`; one it **also** reproduces is `CONTROL_ALSO_VULNERABLE`
   and is **rejected**, not reported.
6. **Five-class novelty** -- each reproduced finding is `KNOWN` / `VARIANT` /
   `NOVEL_HYPOTHESIS` / `NOVEL_VERIFIED` / `UNRESOLVED` against `--known-issue`
   texts. Matching is by wording **and** class agreement: a same-wording entry in
   a different vulnerability class is not the same issue. Novelty is never
   claimed without a comparison: no corpus -> `UNRESOLVED`.
7. **Persistence** -- every outcome is written to the research memory
   (`ResearchMemory`), so a later run sees the disproven hypotheses and
   `should_skip` refuses to repeat an exhausted idea unless the new run
   *reproduces* it (new evidence).

**Deriving new bug classes from the target's own arithmetic.** The fixed relation
families are a catalogue; `relations.algebra` (`derive_algebraic_relations`) searches the
observed states for the target's **own** maths -- **four** families, all from the model's
numeric state (so universal across languages), each falsified by the bounded search:

* **linear** -- the most-held sum `a + b == c` per unordered triple (an accounting
  invariant; the most-held rule rejects zero-state coincidences);
* **ratio** -- a fixed ratio `n == d * k` over the non-zero states (a rate); a `k == 1`
  ratio is proposed only when no derived sum already implies it;
* **product** -- the constant product `a * b == c` (an AMM's `x*y == k`) where both
  factors are non-zero, proposed once because factors commute;
* **cross** -- the cross-product `a * b == c * d` (a V2-style `x*y == k*u`), a
  higher-degree relation no linear/ratio/product expresses.

A relation the observed states already break is not proposed; the minority it breaks on is
the defect. The campaign reports a broken relation as a `state` hypothesis whose engine is
`relations.algebraic`, control-corroborated against the guarded twin, novelty-screened and
persisted. Measured -- each breaks on the vulnerable and holds on the guarded twin:
`tests/fixtures/algebraic_linear` (`pending + settled == total`),
`tests/fixtures/algebraic_product` (`reserveA * reserveB == k`),
`tests/fixtures/algebraic_cross` (`a * b == c * d`). A relation is a lead about the model,
never a finding.

## Auto-activation

`blackheart drive <path>` already models and acts; it now **automatically** runs
the campaign after the drive loop (skip with `--no-research`). The campaign
models and researches in one call, so the operator supplies a codebase and the
engine selects the levers itself -- that is the "automatic activation".

## Honesty rules

- A `HELD` hypothesis is a **bounded negative**, never "safe".
- A `BLIND` target (no executable model) is reported blind; nothing here is
  falsifiable and the command exits 2.
- A `CONTROL_ALSO_VULNERABLE` finding is rejected -- the control refuted it.
- Novelty is a **wording overlap** against the corpus, a lead, never the
  determination; `UNRESOLVED` is never "novel".
- The campaign never submits, deploys or touches an external system; it is
  read-only over local source.

## Acceptance bar

`tests/test_adversarial_research.py` -- the five-class classifier, the
one-token screen rule, the skip-disproven rule, and the full end-to-end campaign
on `tests/fixtures/share_issuance` (modelling, automatic activation, original
hypotheses across levers, a reproduced witness, control corroboration, novelty,
persistence), the control rejection, the BLIND target, operation with no provider
or external tool, **manipulation ideation** on a Solidity tree, **universality**
-- the same campaign modelling a TypeScript tree and reporting the surface-only
phase `MODEL_ONLY` with model-level leads rather than clean -- and the novelty
**class agreement** rule.
