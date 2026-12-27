# Model coverage backlog — a real protocol (Plyra), measured 2026-12-27

`source-model` is the binding capability gap (BOUND, level 4, target 5). This
records the **exact, measured** backlog on a real third‑party protocol so the
modelling work proceeds against data, not guesses. A construct is closed only
when the gap count drops **and** the whole suite stays green; a row here is never
a level bump. A bounded negative is not a clean target.

## Not a model gap: dependencies live in submodules

A Foundry project's dependencies are its pinned `lib/` submodules. `recruit`
already runs `git submodule update --init`, and once they are on disk the
resolver reads them: **36 dependency contracts resolved, 0 unresolved imports**,
and `onlyOwner` / `SafeERC20` / `Math` resolve. Before that, 10 OpenZeppelin
imports showed as "unresolved" — a provisioning fact, not a parser gap.

## Per‑contract coverage on real code (`pipeline --source … --contract …`)

| contract | reachable fns modelled | gaps | note |
|---|---|---|---|
| PortfolioSeal | 18/18 (COMPLETE) | 0 | `certify INCOMPLETE`: no unprivileged invariant — its writes are owner‑registered tenant roles |
| ForgeVaultV2 | 87/100 | 66 | the yield vault — the interesting target |
| ForgeFactoryV2 | 87/100 | 66 | factory |

PortfolioSeal proves the model fully reads a real contract (0 gaps); it derives
no invariant because an unprivileged actor cannot reach a write (a fail‑closed
`INCOMPLETE`, correct, not a clean result).

## The vault's 81‑gap ledger, by kind

- **49 `unresolved` call edges** — static **library** calls the model treats as an
  instance receiver it cannot resolve: `Math.mulDiv` (`deposit:318`,
  `withdraw:351`), `MerkleProof.*`, `deployer.deploy` (external deployer),
  `return.Math`.
- **8 `call`** — "link target not modelled": in‑tree libraries
  `WaterfallDistributor.allocateLoss` / `distributeYield` / `TrancheState` /
  `calculateYieldPerShareDelta` (skipped — no externally callable function).
- **6 `internal`** — internal calls whose target is not in the alphabet:
  `_realizeLoss`, `_distribute`, `_queueIfDue`, `_queueLoss`, `_afterPendingLoss`.
- **7 `statement`** — `shares = c ? amount : Math.mulDiv(...)` (ternary‑with‑call,
  `deposit:318`), `_deploy(p)` (external deployer), `peakDeployed = _peakSince(...)`
  (data‑dependent timestamp loop), `_realizeLoss()`.
- **11 functions** — parser rejected ≥1 statement (`deposit`, `withdraw`,
  `submitReport`, `realizeLoss`, `createPool` and their internal callees).

## Ordered construct plan (each: change, where, acceptance)

1. **Static library calls.** Resolve `Lib.func(args)` when `Lib` is a declared
   library. Two coordinated parts: (a) an exact builtin evaluator for the
   canonical OpenZeppelin `Math` pure helpers (`mulDiv`, `mulDivRoundingUp`,
   `min`, `max`, `sqrt`, `average`) — `mulDiv(a,b,c) = floor(a·b/c)` over the
   full‑width product, uint256‑wrapped, so it is exact, never a wrapped inline;
   (b) a `_parse_simple` fork so a **ternary‑with‑library‑call assignment**
   (`shares = c ? amount : Math.mulDiv(...)`) parses to an evaluable value rather
   than `_call_assignment`. Acceptance: `deposit`/`withdraw` model on Plyra (gap
   count drops), a fixture using `Math.mulDiv` models, `tests/test_synthesize.py`
   and the broad suite stay green. *Part (a) was written and unit‑verified
   (marker `_math_library_builtin`, exact values) but moved the measured gap
   count **zero** because the statement is parse‑blocked at (b); it was reverted
   rather than ship a half that changes nothing. Do (a)+(b) together.*
2. **In‑tree libraries.** Feed `src/libraries/*.sol` (`WaterfallDistributor`,
   `MeridianMath`) to the model as readable **internal‑callee** surfaces (never
   composed as targets), so `WaterfallDistributor.allocateLoss` links and models.
3. **External‑deployer creation.** `_deploy` deploys a pool through
   `deployer.deploy(bytecode)`; model the created contract as the deployer's
   declared product (a bounded assumption named in the report) or keep it a
   **named** gap — never a guessed instance.
4. **Data‑dependent loops.** `_peakSince`'s `for (d = now / 1 days; d > day; --d)`
   is a bounded unroll with the bound printed (it may not stop inside it —
   reported, never accepted as done).

The honest rule: change one construct, re‑run this measurement, and quote both
numbers. The `source-model` rung stays BOUND (4) until a real contract's coverage
is complete enough to certify — measured, not asserted.
