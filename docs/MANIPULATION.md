# Manipulation ideation

> How can this protocol be made to release value it did not mean to?

`blackheart manipulation` is the "think like the thief" layer. It does not
search state; it **names the mechanisms** by which an unprivileged actor makes a
protocol pay out, mis-account, or accept the wrong actor, and it matches those
mechanisms to the target's own surface. It is a **lead source, never a finding
engine**: every output is a hypothesis with a probe, and nothing is promoted
without evidence.

The engine is `blackheart/manipulation/`:

| module | job |
|---|---|
| `catalog.py` | 31 primitives in five families, each with a mechanism, impact, outcome, levers, preconditions, distinctive signals, a probe, the evidence to capture, the honest limit, and references |
| `match.py` | matches a `ContractSurface` to the catalog (distinctive signal + context, defences defeat) |
| `chains.py` | composes matched primitives into bounded multi-step chains |
| `plan.py` | assembles the leads, chains, the question, and the honesty line |

## The five families

| family | what it changes |
|---|---|
| `fund_release` | makes a value-out path give more than it should (double claim, reentrancy, fee-on-transfer, donation inflation, …) |
| `accounting` | changes what the code believes (share/asset desync, interest rounding, queue window, paused bypass, storage collision, re-init) |
| `authorization` | makes the code accept the wrong actor (access confusion, delegatecall, signature domain, role self-grant) |
| `market` | creates the conditions (oracle manipulation, flash loan, sandwich, liquidation window, governance flash loan) |
| `state_machine` | chooses the order or the moment (order dependence, timestamp, front-run) |

A chain usually starts in `market` (borrow power), moves through `accounting` or
`authorization` (change the belief), and ends in `fund_release` (take the value
out).

## Precision: a generic word is not a lead

A primitive has three signal groups:

- `required_any` — the **distinctive** signal(s). A lead needs at least one.
- `context_any` — a second group that must also match when the primitive defines
  one (e.g. an external call **and** a value-out path). This stops `withdraw`
  alone from matching reentrancy.
- `absent_any` — signals that **defeat** the primitive (e.g. `SafeERC20` defeats
  the raw-transfer return check).

A primitive that hits only a generic or partial signal is `UNTESTABLE`, not a
lead. This is the same rule the dedupe layer uses: a generic word must never
carry match weight.

## Chains

`chains.py` composes only primitives that **already matched** the target. The
relation is about mechanism, not class: a flash loan funds a price move; a price
move feeds a borrow or a liquidation; a signature replay enables a permit
front-run. A non-`fund_release` lead may finish with any `fund_release` lead, so
a chain can always end in a drain. The search is bounded by `--max-steps`
(default 3) and `limit` (20).

## The plan

`plan.py` returns the question verbatim, the `LEAD`s (with score, mechanism,
impact, probe, evidence, limitations), the `UNTESTABLE` partials, the chains, and
the honesty line. The honesty line is fixed:

> Leads only. Each lead is a hypothesis until its probe runs and produces
> evidence; a probe that fails is NOT_REPRODUCED, never 'clean'.

## CLI

```
blackheart manipulation catalog [--family F] [--json]
blackheart manipulation match   --source PATH [--contract NAME] [--json]
blackheart manipulation chains  --source PATH [--contract NAME] [--max-steps N] [--json]
blackheart manipulation plan    --source PATH [--contract NAME] [--max-steps N] [--json]
```

`match`, `chains` and `plan` exit `2` when there is no lead (an honest "nothing
found", never "clean"). `catalog` exits `2` only if the catalog itself is
unsound.

## Honest limits

- The catalog is a map of **known mechanisms**, not a proof of coverage. A
  mechanism that is not in the catalog is invisible to it.
- Matching is signal-based on the scanner's surface; it does not understand
  semantics. A lead is a place to look, not a claim.
- The single-contract model has no external link, so a lead that needs one is
  `UNTESTABLE` until a protocol composition or a fork supplies it.
- A chain is a plausible sequence, not a proven one. Each step still needs its
  probe.
- This layer never executes anything and never submits anything.

## Acceptance bar

`tests/test_manipulation.py`: the catalog is structurally sound and every
primitive answers the question; a generic word is not a lead; `SafeERC20`
defeats the raw-transfer check; an ERC-4626 vault matches donation inflation; a
call-before-debit matches reentrancy and a bare withdraw does not; a flash-loan
surface composes with an oracle lead; the plan is always leads, never findings;
the CLI catalog/match/plan work and a no-lead run exits 2.
