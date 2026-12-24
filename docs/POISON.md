# POISON — the attack-artifact portfolio

`blackheart poison <path> [--out DIR] [--contract C] [--depth D] [--failures N]`

A single generator answers one narrow question: which **first** harness fits, which
**five** PoC forms an invariant has, which **one** venue a contract is. `poison`
asks *every* applicable engine what it can break and emits a **portfolio** of
distinct attack artifacts for one target, each in the most concrete form the engine
supports, each labelled honestly.

It adds **no engine**: every artifact is produced by an existing one and carries
that engine's own verdict. The layer's job is *composition and variety*.

## The five artifact kinds

| kind | what it is | produced by | verdict |
|---|---|---|---|
| `HARNESS` | a property-test harness (Echidna / Forge) that tries to falsify an invariant — one per attack template the surface supports | `engines/harnessgen.generate_harnesses` | `RENDERED` |
| `PROBE` | a filled probe scenario for a matched manipulation primitive (the 41-mechanism catalog) — the concrete trick, with mechanism/probe/evidence | `manipulation.match_contracts` + `prober` | `LEAD` |
| `SCENARIO` | a priced market scenario for the venue the contract is (erc4626 donation, sandwich, oracle pump, ...) | `manipulation.model_source` + `run_target` | the run's own status |
| `WITNESS` | a bounded-exhaustive certificate violation from the **model**, one per broken invariant — the **universal** tier (Solidity/Vyper, Rust/Anchor, JS/TS, Python, ...) | `ingest.source_model.derive_model_target` + `assurance.certify` | `CERTIFIED_LEAD` |
| `CONTROL` | the guarded twin a witness shows was missing — the fix that rejects the same sequence | `patch.synthesise_patch` | `DERIVED` |

`harnessgen.generate_harnesses` is the change that makes the harness tier a
*portfolio* rather than a single pick: it loops every template in `TEMPLATE_ORDER`
(erc4626 profit, reentrancy, permit replay, solvency, governance, donation DoS,
oracle manipulation, token conservation, protected state, owner unchanged, aave
wrapper) and keeps one plan per attack type the surface can render. A template that
cannot fit is skipped, never raised.

## Honesty is the whole point

A generated artifact is a **test that tries** to break the target. A `WITNESS` is a
bounded-exhaustive **model** counterexample. Neither is a finding until it
reproduces on the target **and** a guarded twin rejects the same sequence. So:

- a `PROBE`/matched primitive is a `LEAD`, never a finding;
- a `WITNESS` is a `CERTIFIED_LEAD` and its note says "a model counterexample, not a
  deployed finding";
- a tree with no model and no Solidity attack surface is `BLIND` **with a reason**
  (exit 2) — never an empty "clean" success;
- a bounded miss is never "clean".

Every portfolio also carries the `HONESTY` line in its JSON and Markdown.

## Diversity — what "different types of attacks" means here

`PoisonPortfolio.diversity` reports the counts that matter:

```json
{"artifacts": 16, "distinct_attack_classes": 10,
 "families": ["accounting", "authorization", "fund_release", ...],
 "forms": ["certificate", "guard", "probe", "property-test"],
 "by_kind": {"HARNESS": 2, "PROBE": 12, "WITNESS": 1, "CONTROL": 1}}
```

Measured on the repository's own fixtures:

- `tests/fixtures/solvency` → **16 artifacts / 10 attack classes** (2 harnesses,
  12 probes from the manipulation catalog, the `solvency` witness, and its derived
  control) — verdict `CERTIFIED_LEAD`.
- `harnesses/erc4626` → **27 artifacts / 14 attack classes** (3 harnesses incl.
  `erc4626:attacker-profit`, 24 probes incl. donation-inflation, first-depositor,
  rounding-direction, fee-on-transfer, rebasing-token, aave wrapper) — `RENDERED`.
- `tests/fixtures/token` → 7 artifacts / 4 classes (3 harnesses + 4 probes).

## What it writes with `--out`

```
out/
  harnesses/<Contract>/<template>/   # a minimal Foundry project: test/*.t.sol, foundry.toml, echidna.yaml
  probes/<Contract>/<primitive>.t.sol
  witnesses/<model>/<invariant>.json # component, invariant, steps, priced value
```

The harnesses and probes are real, runnable files: `forge test` or `echidna` on a
harness tries to break the contract (a passing property on the *vulnerable* twin is
the counterexample); the probes are fork-test skeletons the operator fills with
target addresses (the primitive names the test). Running them is the existing
`poc`/`engines`/`fork-repro` path, gated by the compatibility record.

## Limits (stated, not hidden)

- The harness/probe/scenario tiers are **Solidity** (they read a `ContractSurface`
  or a venue model). Every other modelled language still gets the **universal
  WITNESS** tier (a model counterexample + its steps), because `derive_model_target`
  and `certify` are language-agnostic.
- A probe skeleton is a *probe*, not a filled attack: the operator supplies the
  deployment addresses and calldata the primitive's `probe`/`evidence` describe.
- A `WITNESS` proves the *model* breaks; reproduction on a real deployment is the
  `pipeline --poc` / `fork-repro` / `drive` path, and confirmation still needs an
  independent review and the bounty gate.
- `--failures N` widens the witness tier to N counterexamples per invariant
  (default 1: one per attack class).

Acceptance bar: `tests/test_poison.py`.
