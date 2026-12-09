# Unaided

`blackheart unaided` is one target-agnostic entry point. It is a dispatcher, not
a new engine: a local source tree runs the source pipeline, a live address runs
the attested pipeline, and both derive their own hypothesis.

```
blackheart unaided --source path/to/tree
blackheart unaided --address 0x... --chain-id 1 --rpc URL
blackheart unaided --source path/to/tree --json
```

## The verdict ladder

| Verdict | Meaning |
|---|---|
| `FOUND` | A certified witness exists. It is **not** payable. |
| `NO_FINDINGS` | No violation within the bound and the model is complete. |
| `INCOMPLETE` | Reachable items are outside the model. Not a clean result. |
| `UNRESOLVED` | A lead or unresolved stage. Not a finding. |
| `BLOCKED` | Attestation, modelling or the run itself failed. |

`payable` is always `false`. A witness becomes a payable finding only through
independent verification and the official policy gate:

```
blackheart mission --source PATH --policy program.json --known-issues PROGRAM
```

## What “unaided” means here

- No hand-written hypothesis: the certifier enumerates the target's own
  invariants.
- No target-specific code: the same command works on any supported source tree
  or verified address.
- No fabricated success: an incomplete model is `INCOMPLETE`, a missing verified
  source is `BLOCKED`, and a witness is `FOUND`, never `PAYABLE`.

## Honest limits

- The address path needs verified source (Sourcify). An unverified address is
  `BLOCKED`, not guessed.
- A source-only witness has no deployment binding; it cannot be `PAYABLE`.
- `NO_FINDINGS` is “not found within the bound”, never proof of safety.
- The command does not replace the bounty gate; it stops before it.
