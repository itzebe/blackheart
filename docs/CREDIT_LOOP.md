# The self-funded credit loop

Relay, January 2027. The attacker did not break in. It made the protocol send
value to itself, and the protocol's deposit-recognition path counted every round
trip as a fresh deposit, so the protocol's own solvers paid each one out:
roughly forty round trips, about 1,253 ETH paid against deposits nothing backed,
and the protocol's own float drained across every chain it ran. Reported
timeline: gas funded at 06:57, test withdrawals on fifteen-plus chains from
07:42, ~$646K out of the Ethereum contract at 08:20 and then Base, Arbitrum and
BSC, and forty self-directed transfers at 08:42.

The defect is not "a transfer was miscounted". It is that **the credit ledger
accepts an event the protocol itself can emit**, and the payout path is the thing
that emits it. Once that loop closes, each payout manufactures the deposit that
justifies the next payout.

## Three ways into the same loop

| path | what the recognition gets wrong |
|---|---|
| `self_transfer` | the protocol's own outbound transfer (refund, rebate, gas top-up, a solver paying a quote) is observed inbound and credited — the Relay shape |
| `reindex` | the same transfer is credited twice: no idempotency key (a re-org, a re-index, a replayed webhook) |
| `spoof` | a credit is attributed to an account that never funded it (no pull from the credited account) |

All three reach the same invariants, which is why one model covers them:

- `unpaid-receipts-cover-claims` — outstanding credit never exceeds what the
  protocol received and has not paid;
- `payouts-never-exceed-receipts` — the protocol never pays out more than it
  received;
- `treasury-never-negative` — the protocol's own balance never goes below zero.

## The model

`blackheart/invariants/credit_loop_targets.py` carries `CreditLoop` and
`GuardedCreditLoop`, registered as `credit-loop` and `credit-loop-guarded` in
`blackheart/invariants/registry.py` and paired in `DIFFERENTIAL_PAIRS`.

The guarded twin restores the three controls the incident lacked: the
recognition path ignores value the protocol itself emitted, every credit carries
an idempotency key, and a credit must be funded by a pull from the credited
account. A payout is additionally bounded by real unclaimed receipts. Either
control alone breaks the loop.

Measured: the differential pair reports six invariant violations on the
vulnerable target and zero on the guarded one; each of the three paths breaks
both credit invariants on its own; and the forty-round sequence pays 100 against
a receipt of 1 while the guarded twin pays exactly 1.
`tests/test_credit_loop.py` is the acceptance bar, including the
bounded-exhaustive certificate at depth 3.

## Finding the shape in source

Two rules in `blackheart/scan/defi_packs.py`, each with a guarded twin in
`tests/test_scan_defi.py`:

- `sol-self-balance-credit` — a credited balance raised from the contract's own
  balance (`deposits[msg.sender] += address(this).balance - credited`), with a
  pull from the sender as the guard;
- `sol-receive-credits-unfunded` — a payable fallback that credits a ledger from
  whatever arrives rather than from `msg.value`.

A flag is a lead, never a finding.

## Proposing it

`self-funded-credit-loop` in `blackheart/manipulation/catalog.py` names the
mechanism, its distinctive signals (`solver`, `relayer`, `indexer`, `refund`,
`rebate`) and its defeaters, so the ideation layer raises it without being told.
Measured on a Relay-shaped contract: `blackheart manipulation match` returns it
as the top lead at 0.95, citing the `relayer` guard and the deposit credited in
`receive`.

The incident record is `relay-2027-credit-loop` in
`blackheart/incidents/catalog.py`, mapped to the pair, the primitive and the
rule.

## What the pipeline does with it, measured

On a Relay-shaped contract, `pipeline --source --manipulation` reports
`NO VIOLATION within the model bound` **and** names both rules as uncertified
leads: *"6 scanner lead(s) remain uncertified by the model
(sol-call-value-no-guard, sol-low-level-call, sol-receive-credits-unfunded,
sol-self-balance-credit); a bounded negative is not a clean target."*

That is the honest state of the class. The generic derived invariants
(conservation, solvency, reserve backing) do not express credit-coverage, so the
engine certifies nothing and says so instead of reading clean. The pair and the
primitive supply the oracle when an analyst takes the lead up, and deriving the
invariant from source -- so the pipeline certifies it unaided -- is the named
next step.

## Honest limits

The indexer or solver that trusted the event is off-chain, so this models the
**accounting shape it trusted**, not its code. The cross-chain fan-out and each
chain's solver inventory are bounded model parameters, not the exact deployment.
A witness here is a lead about the model; a finding needs the real deployment,
evidence and an independent reproduction.
