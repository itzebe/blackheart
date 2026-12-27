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

## Model: from a protocol to a priced scenario

`manipulation plan` names mechanisms from a contract's text; `market simulate`
prices a scenario an operator wrote. `manipulation model` joins them: it
classifies a real contract into a venue, reads the parameters the source
actually declares, builds the venue's canonical manipulation as a priced
scenario, and runs it. When a guarded twin is supplied, the same primitive runs
against it, and the control decides.

```
blackheart manipulation model --source Vault.sol --control-source SafeVault.sol
blackheart manipulation model --source src/ --contract Vault --json
blackheart manipulation model --source Pool.sol \
    --param reserve_x=1000000e18 --param reserve_y=1000000e18 --param fee_bps=30
```

A parameter the source does not state is `INCOMPLETE`, never guessed. An AMM's
reserves and fee are **runtime state**, not source constants, so an AMM is
`INCOMPLETE` from source alone. `--param NAME=VALUE` (repeatable) is the
sanctioned way to supply one -- a read-only pool read, or a published figure --
and every such value is labelled `declared` in the output, so the price is never
presented as something the source proved. `NAME` is the parameter the run
reported missing (`reserve_x`, `reserve_y`, `fee_bps`); an unknown name is
refused with the names the source does use, because a typo that silently priced
a pool from some other number is worse than the `INCOMPLETE` it replaced.

Supported classes: `erc4626` (first-depositor donation), `constant_product`
(sandwich), `lending` (spot-oracle pump), `orderbook` (front-run), `staking`
(flash-stake), `bridge` (message replay), `perp` (mark-price push) and
`governance` (flash-loan vote). For lending the oracle is resolved from the
tree: a `price()` that reads `reserve0`/`reserve1` is a spot oracle (the
manipulable target); one that returns a stored value is the fixed control.
`orderbook` (front-run) is modelled when the source declares its levels
(`askPrices`/`askSizes`/`bidPrices`/`bidSizes`): the attacker buys the cheap
asks, posts a higher ask, and the victim's buy fills it; a deep flat book is the
control. `staking` (flash-stake) is modelled when the source declares
`rewardRate` and `totalStaked`: the attacker lets rewards accrue, stakes a large
balance without settling, claims the retroactive reward and withdraws; a `stake`
that calls `updateReward` first is the guarded control. `bridge` (message
replay) is modelled when the source declares `totalLocked`: the attacker locks,
relays a message, relays it again, and the vulnerable destination mints the
replay unbacked; a relay that checks `processed`/`nonce` is the guarded control.
`perp` (mark-price push) is modelled when the source declares `indexPrice`: the
attacker pushes the mark, shorts at the inflated mark, lets it revert and
closes; a venue that prices the position at the index is the guarded control.
`governance` (flash-loan vote) is modelled when the source declares `quorum`
and `proposalValue`: the attacker flash-loans the quorum, votes and passes the
proposal; a governor that snapshots voting power at proposal creation (or uses
`getPriorVotes`/checkpoints) is the guarded control. Levels, rates, totals,
backing, prices, quorums and proposal values are runtime data in most
deployments, so a source that does not declare them is `INCOMPLETE`, never
guessed, and an ambiguous oracle set (none, or more than one implementation) is
`INCOMPLETE`.

The parameters come from the source, never from a default: `totalAssets()`
returning `balanceOf(address(this))` is a donation-inflatable total;
`VIRTUAL_SHARES`/`VIRTUAL_ASSETS` and a `require(shares > 0)` guard are the
defences a real vault carries; a pool's `reserve0`/`reserve1`/`FEE_BPS` are read
only when declared as literals. A parameter the source does not declare is
`INCOMPLETE` with the missing key named.

| verdict | meaning |
|---|---|
| `LEAD` | the target pays and the guarded twin does not |
| `LEAD_UNCONTROLLED` | the target pays and no control was supplied |
| `CONTROL_ALSO_VULNERABLE` | both pay, so the model does not discriminate |
| `NO_LEAD` | the target does not pay under this model -- not "safe" |
| `NOT_APPLICABLE` | the primitive does not apply (e.g. a stored asset total) |
| `INCOMPLETE` | a parameter the source does not declare |
| `UNMODELLED` | not a venue class this layer models |

The model is a lead, never a finding: a `LEAD` says the model discriminates, not
that the deployed protocol pays.

`pipeline --source PATH --manipulation` attaches the same plan; with `--protocol`
it matches every recovered contract and, for each one, runs `manipulation model`,
recording the priced verdict on the stage (`models` for a protocol run, `model`
for a single-contract run).

## CLI

```
blackheart manipulation catalog [--family F] [--json]
blackheart manipulation match   --source PATH [--contract NAME] [--json]
blackheart manipulation chains  --source PATH [--contract NAME] [--max-steps N] [--json]
blackheart manipulation plan    --source PATH [--contract NAME] [--max-steps N] [--json]
blackheart manipulation model   --source PATH [--contract NAME] [--control-source PATH] [--json]
                                [--param NAME=VALUE ...]
blackheart manipulation record  --source PATH --findings DIR [--repository URL] [--json]
blackheart manipulation probe   --lead ID [--scenario FILE] [--template] [--render]
                                [--rpc URL] [--compatibility RECORD] [--json]
```

`pipeline --source PATH --manipulation` attaches the same plan to the pipeline
result; with `--protocol` it matches **every** recovered contract and reports
one plan per contract.

`match`, `chains` and `plan` exit `2` when there is no lead (an honest "nothing
found", never "clean"). `catalog` exits `2` only if the catalog itself is
unsound.

## Running a probe

The probe text names the test; the calldata is the operator's. `manipulation
probe` turns a declarative scenario (calls, caller, calldata, value, funding,
balance deltas) into a Foundry test through `blackheart/fork_scenario.py` and
runs it through the compatibility-gated fork runner. The statuses are the
runner's own:

- `PASS` — the declared scenario held (the attack reproduced);
- `FAIL` — the test ran and an assertion did not hold (the guard held);
- `BLOCKED` — no `--rpc`, no compatibility record bound to the target, or forge
  is absent; **nothing was run**;
- `INCOMPLETE` — the scenario is invalid or the build/output could not be read.

`--template` prints the JSON skeleton (status `INCOMPLETE`); `--render` prints
the Solidity without running. A `PASS` is a reproduction of a declared scenario,
never a finding.

## Findings

`manipulation record` writes one `UNCONFIRMED` record per lead to the findings
repository: the mechanism, the preconditions, the probe, the evidence lines, the
chain (as a related id) and the honest limitation. The id is content-derived, so
re-recording a lead appends a new state rather than creating a second identity.
A lead can never read back as a confirmed vulnerability; confirmation still
requires evidence and an independent verification.

## Honest limits

- The catalog is a map of **known mechanisms**, not a proof of coverage. A
  mechanism that is not in the catalog is invisible to it.
- Matching is signal-based on the scanner's surface; it does not understand
  semantics. A lead is a place to look, not a claim.
- The single-contract model has no external link, so a lead that needs one is
  `UNTESTABLE` until a protocol composition or a fork supplies it.
- A chain is a plausible sequence, not a proven one. Each step still needs its
  probe.
- The prober never invents calldata: an empty scenario is `INCOMPLETE`, not a
  fake pass. A `PASS` is a reproduction, not a finding.
- This layer never broadcasts a transaction and never submits a report.

## Acceptance bar

`tests/test_manipulation.py`: the catalog is structurally sound and every
primitive answers the question; a generic word is not a lead; `SafeERC20`
defeats the raw-transfer check; an ERC-4626 vault matches donation inflation; a
call-before-debit matches reentrancy and a bare withdraw does not; a flash-loan
surface composes with an oracle lead; the plan is always leads, never findings;
the CLI catalog/match/plan work and a no-lead run exits 2; the probe renders a
Foundry test, blocks without an RPC or a compatibility record without ever
calling the runner, and is `INCOMPLETE` on an invalid scenario; the findings
bridge produces `UNCONFIRMED` records and persists them.
`tests/test_pipeline_source.py` pins the single-contract and protocol stages.
