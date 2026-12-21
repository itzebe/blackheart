# SVM probing: study, falsify, then ask the program

Reading a Solana account proves nothing about behaviour. `blackheart svm` closes
that gap without an SDK, without a dependency, and without touching the chain:
it builds instructions by hand, simulates them read-only, and — before any of
that — studies the target and tries to **disprove** the hypothesis.

## The order is the point

```
blackheart svm study --hypothesis "..." [--path P] [--program ID]
                     [--market M --alt A --cpi-offset N [--emissions-offset N]]
                     [--rpc URL] [--out study.json]
blackheart svm probe --spec probe.json --study study.json [--rpc URL]
blackheart svm alt   --address A [--rpc URL]
```

`study` runs every check it can and records each one as `SURVIVED`, `REFUTED` or
`UNTESTABLE`. A single `REFUTED` claim kills the hypothesis and **no probe runs**.
A single `UNTESTABLE` claim blocks the probe — an untested idea is not "probably
fine". Only a hypothesis that survived a real attempt authorises a probe, and the
study is bound to the source tree's digest, so a stale study is refused.

This is `blackheart belief` applied one layer earlier: falsify before you
believe, and refuse when you could not.

## The probe

A probe is a `simulateTransaction`: no signature is verified, no transaction is
sent, nothing on chain changes. `SvmRpc` has no `sendTransaction` and refuses the
method by name. The verdict is one of `PASS` / `FAIL` / `BLOCKED` / `INCOMPLETE`,
with the program's own logs attached so the verdict can be checked.

Two instructions in one transaction are the useful case: the second reads the
state the first produced. That is how a state transition is observed without
sending anything.

```json
{
  "payer": "<pubkey>",
  "instructions": [
    {"program": "<program>", "data": "<base58>",
     "accounts": [{"pubkey": "...", "is_signer": true, "is_writable": true}]},
    {"program": "<program>", "data": "<base58>", "accounts": []}
  ]
}
```

## What it is built from

| module | job |
|---|---|
| `wire.py` | base58, compact-u16, legacy transaction serialisation |
| `accounts.py` | little-endian reads, address-lookup-table resolution by exact fit, CPI context vectors |
| `rpc.py` | read-only JSON-RPC: `getAccountInfo`, `getLatestBlockhash`, `simulateTransaction` |
| `study.py` | the claims, the disproof attempts, the gate |
| `probe.py` | build, simulate, classify |

## Worked example (Exponent, 2026-11-30)

The hypothesis: *a market's stored emission watermark can drift from the adapter's
reported claimable.* `study` could not refute it offline (the claimable is
computed, not stored), so it survived and authorised a probe. The probe ran
`CollectEmission(Some(1000))` then `GetPosition` in one simulation:

```
claimable[0] = 83,207,082,186  ->  83,207,081,186     (exactly -1000)
claimable[1] = 167,856,223,497,068                     (untouched)
```

The hypothesis is dead, and it died on evidence rather than on argument.

## Static leads: the seven Anchor classes the executable model does not run

`blackheart ingest --language rust` emits category-linked leads for the Anchor
shapes the state model cannot execute, each with a guarded twin that stays
silent (`tests/test_solana_depth.py`):

| rule | class | the guarded twin |
|---|---|---|
| `anchor-close-unbound` | a `close` into a caller-supplied destination | `close = authority` |
| `anchor-mint-unbound` | a token account whose `mint` is not constrained | `address = KNOWN_MINT` |
| `anchor-sysvar-unchecked` | a Clock/Rent account typed as a raw account | `Sysvar<'info, Clock>` |
| `anchor-init-if-needed` | `init_if_needed` on a one-shot security account | `init` |
| `anchor-pda-unchecked` | a written vault/state with no seeds/address | `seeds`/`bump` |
| `anchor-token2022-unvalidated` | a Token-2022 hook/extension with no validation | an extension check |
| `anchor-multisig-unchecked` | a membership/threshold change with no signer consent | a signer `require!` |

A `/// CHECK:` comment is stripped by the parser and never clears a field: an
assertion is not a check. A lead is never a finding; it still needs a
reproduction and an independent review.

## Honest limits

- The study's offline checks can only refute a hypothesis whose evidence is
  *stored*. A computed value cannot be refuted offline; that is why the probe
  exists.
- A `PASS` is an observation, not a finding. Nothing here writes to the findings
  repository; that still goes through `blackheart findings` with evidence.
- Account layouts are caller-supplied offsets. A wrong offset produces an
  `UNTESTABLE` claim, never a guess.
- Simulation is not execution: an account the probe cannot supply is
  `BLOCKED`, and a program that rejects the instruction is `FAIL`, never
  "secure".
