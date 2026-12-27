# The funnel: what the model read, and what it derived

`blackheart funnel --source PATH` answers one question about a tree:

> The model opened this code — **did it derive anything worth breaking?**

The certifier can only falsify a property it was given. A contract the model
reads perfectly and derives nothing for is not a clean target; it is a target
with no hypothesis, and every verdict over it is `INCOMPLETE`. That distinction
is invisible in a coverage number, which is why this command exists.

## What it measures

For every production contract in the tree it reports:

| column | meaning |
|---|---|
| `ops` | entry points the model read / entry points the scanner recovered |
| `props` | properties derived, once each |
| `status` | `PROPERTY`, `NO_PROPERTY`, `NOT_MODELLED` or `NOT_A_TARGET` |
| `families` | the property families, for the histogram |

Two levels are measured, because they derive different things:

* **single contract** — `synthesize` on the contract alone. A bank derives
  nothing here: its `solvency` invariant needs the token it holds.
* **composition** — `build_protocol` over the tree. This is where
  `solvency`, `outflow`, `reserve-backing` and cross-contract conservation
  appear.

A property derived at both levels is counted once. `--no-compose` reports the
single-contract layer only, which is what a caller gets when it does not run the
composition.

## The fail-closed rule

The exit code is the verdict, and it carries its denominator:

* **0** — at least one target derived a property, every contract was opened, and
  at least one reachable operation was modelled.
* **2** — otherwise: the tree carried no contract this command reads, the
  profile was truncated (`--max-contracts`), no contract was modelled, or **no
  property was derived for any target**.

The last one is the point. A tree of contracts the model reads but derives
nothing for prints `BLOCKED - no property was derived ...` and exits 2. It is
never "no violations found", because there is nothing a violation could have
been found of.

Contracts that derived nothing are listed under *the model backlog, not a clean
result* — that list is the work queue, and it is what
[`model-gaps`](MODEL_GAPS.md) turns into constructs.

## Measured

All numbers from this repository, no hand-editing.

| tree | contracts | entry points modelled | targets with a property | notes |
|---|---|---|---|---|
| `tests/fixtures/registry_plain` | 1 | 1/1 | **0/1** | a score ledger: the model reads every operation and derives nothing — `BLOCKED`, exit 2 |
| `tests/fixtures/registry` | 2 | 6/6 | 2/2 | an identity registry and its guarded twin: `unique-binding` (`docs/UNIQUE_BINDING.md`) |
| `tests/fixtures/solvency` | 3 | 8/8 | 3/3 | the bank's `solvency` arrives only in the composition |
| `harnesses/dvdf/src` | 4 | 16/16 | 3/3 | `authorization`, `conservation`, `erc4626`, `outflow`, `round-trip` |
| `harnesses/adversarial` | 15 | 33/33 | **7/12** | both lending markets, the phishing proxy and both oracles derive nothing |

The `harnesses/adversarial` row is the honest picture of a mature model on a
harness whose whole point is a lending-market manipulation: the model reads
every entry point and cannot state what should hold about the market. That is a
derivation gap, not a parsing gap, and the command names it instead of reporting
a clean tree.

## Naming the class a surface *is*

"Derived nothing" and "not a state-invariant class" are different answers, and
the first implies the model is weak while the second does not. For a contract
that derives no property, the funnel asks the manipulation classifier what the
surface *is* and prints it:

```
VulnerableLendingMarket: 2 operation(s) modelled, no property derived from the
  surface (class: lending -- the manipulation layer prices this, not a state
  invariant)
SpotOracle: 2 operation(s) modelled, no property derived from the surface
  (no venue class matched (SpotOracle))
```

The decisive fact for the lending pair: `harnesses/adversarial`'s
`VulnerableLendingMarket` and `SafeLendingMarket` have **byte-identical code**
after renaming — they differ only in the oracle the deployment wires in. No
state invariant over that source can discriminate them, so the class belongs to
`manipulation model`, which classifies both as `lending` /
`lending:spot-oracle-pump` and (on a tree with one oracle) prices the attack
against its control.

A class is **not** a property: the row keeps `status: NO_PROPERTY`, the verdict
stays fail-closed, and a tree whose every target is a lending market still exits
2. An ambiguity the classifier cannot resolve (`ambiguous oracle contracts
(SpotOracle, TwapOracle)`) is printed as its own reason rather than turned into a
class.

## Honest limits

* A derived property is not a finding. It is the *precondition* for one; the
  witness, the control, the binding and the gate still decide.
* A contract with no property is not safe and not broken — it is unmeasured.
* The class named beside a propertyless contract is what the surface *is*, read
  by `manipulation.model.classify`; it is not a hypothesis and never a verdict.
  `no venue class matched` is the classifier having nothing to say, not the
  absence of a defect.
* The family histogram is display grouping, not a taxonomy: an id the grouping
  rule does not recognise is printed whole rather than guessed at.
* Point it at a project root. A vendored directory (`vendor/`, `lib/`,
  `node_modules/`) is skipped by the one source-tree hygiene every reader shares,
  so a path inside one reads as "no contract this command reads".
* The composition is bounded and inferred (`infer_links=True`); a tree too large
  to compose is reported as a note, never as a clean result.

## Acceptance bar

`tests/test_funnel.py`: a tree that derives nothing is blocked and exits 2; a
tree that derives something is not; the composition supplies the property a
lone contract cannot; a truncated profile fails closed; an interface is counted
but is not a target; `--deep` attaches the pipeline's verdict without upgrading
it; a propertyless surface names the class that prices it (or the classifier's
own reason), the class never becomes a property, and the lending twins' sources
are pinned as identical so the classification's premise cannot drift.
