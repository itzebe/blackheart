# Attack-class taxonomy — the ledger that makes a miss visible

`blackheart taxonomy` answers one question: *which classes of bug can this
engine see, which does it only flag, and which can it not see at all?*

It is not a guarantee. No engine can promise "we will never miss a bug": a
contract can compose an unmodelled library, a new primitive, or an off-chain
component in a way no local model anticipates, and "find every possible bug" is
undecidable. What the ledger guarantees is narrower and honest: **a class is never
silently absent.** Every class is counted, and every class the engine cannot model
carries the reason it cannot and the next action that would open it. A clean
result over a target is only meaningful against this denominator.

```
blackheart taxonomy            # the full ledger, by section
blackheart taxonomy --check    # exit 2 if a claim does not resolve
blackheart taxonomy --json     # machine-readable
```

## The three statuses

- **MODELLED** — an executable vulnerable/guarded pair (or a derived model)
  exists and the certifier breaks the vulnerable side while the control holds.
  The row names the model and the objective category it is mapped to. A model is
  a *representative* of its class, never proof the class is absent from a target.
- **LEAD** — a statically triaged rule exists (`scan`, `ingest` or the
  manipulation catalogue). A flag is a lead, never a finding: it still needs a
  reproduction, evidence and an independent review.
- **NAMED_GAP** — the engine cannot see the class. The row carries the reason and
  the next action. A gap is counted, never hidden.

## Validation — a claim must resolve

`validate()` runs at import and from `--check`. A `MODELLED` row must name a
model that exists in `invariants.registry.TARGET_SPECS`; a `LEAD` row must name a
rule that exists in `scan.all_rules()` or `ingest.rust_flags.RUST_RULES`; a
`NAMED_GAP` must carry a reason and a next action. A row that names something
that does not exist fails closed, so the ledger cannot drift from the code. The
doctor runs `taxonomy --check` as a hard gate, so a new class with no home cannot
merge silently.

## How a gap becomes a lead, and a lead a model

The ledger is the workflow, not a snapshot:

1. A class is `NAMED_GAP` with its next action.
2. A scanner rule turns it into `LEAD` (a flag with `file:line` evidence and a
   guarded twin that must stay silent).
3. An executable vulnerable/guarded pair turns it into `MODELLED`, registered in
   `invariants/registry.py` and mapped to an objective category, so the
   certifier can break it.

This round moved 28 rows up that ladder and closed five structural families:

- **Solana depth** — seven new Anchor rules (`anchor-close-unbound`,
  `anchor-mint-unbound`, `anchor-sysvar-unchecked`, `anchor-init-if-needed`,
  `anchor-pda-unchecked`, `anchor-token2022-unvalidated`,
  `anchor-multisig-unchecked`), each with a guarded twin that stays silent
  (`tests/test_solana_depth.py`).
- **Three invariant families** (`blackheart/invariants/family_targets.py`) — a
  monotonic counter a reset lowers (`monotonic:counter`), a consumed nonce paid
  more than once (`unique:consumed-nonce`), and an unguarded permanent pause that
  strands every claim (`reachable:no-stranded-claim`).
- **Privacy primitives** (`blackheart/invariants/privacy_targets.py`) — a ZK
  nullifier spent twice, a proof accepted for a state root it was not computed
  over, an FHE handle read before its ACL grant or before it was initialised, a
  ciphertext decrypted to the caller's claimed value, and a commit-reveal reveal
  that does not hash to its commit.

- **Four DeFi / cross-chain pairs** (`blackheart/invariants/defi_extra_targets.py`) —
  an unwrap that pays native without burning wrapped (`wrap:native-backing`), a
  Merkle claim that never records the claimant (`merkle:claimed-once`), a
  session-key spend that ignores its cap (`spending-limit:cap`), and a withdrawal
  released before its proof finalises (`l2:proof-finalised`).
- **A scan rule** — `sol-default-visibility` fires on a 0.4 function with no
  visibility keyword and stays silent on an explicit one, so the
  default-visibility class moved from gap to lead.
- **Two more pairs** (`blackheart/invariants/cast_rate_targets.py`) — a narrowing
  cast in a withdrawal limit (`cast:no-truncate`: `uint128(amount)` guarded,
  `amount` paid) and an LST redeemed at a cached exchange rate after a loss
  (`lst:exchange-rate`). Splitting each broad row also *opened* two narrower,
  honest gaps — cast inference in the synthesiser, and the LST withdrawal queue —
  which is the ledger working: a covered shape never hides the rest of its row.
- **Three more pairs** (`blackheart/invariants/v4_ai_targets.py`) — a v4 lock
  released with a delta outstanding (`v4:balanced-at-unlock`), a singleton keyed
  by currency so one pool debits another (`v4:pool-isolated`), and a consumer
  that adopts any answer from an off-chain model (`ai-oracle:answer-bounded`).
  The v4 hook row moved to `LEAD` through two new catalog primitives
  (`univ4-hook-drain`, `intent-underfill`) rather than being called modelled:
  the venue prices the drain; source detection of a hook's trust is not
  automatic.

Every new pair breaks under the adaptive certifier on the vulnerable side and
holds under the **bounded-exhaustive** certifier on the guarded side
(`tests/test_family_targets.py`, `tests/test_privacy_targets.py`,
`tests/test_defi_extra_targets.py`).

## Two priced venues

The market sandbox gained `univ4` (a singleton pool whose untrusted hook drains
the shared manager) and `intent` (a solver fill that ignores the user's limit),
each discriminating: the same attack is `PROFITABLE` on the vulnerable market and
`UNPROFITABLE` on its control (`tests/test_venue_extra.py`). They are priced
scenarios; `manipulation model` does not yet auto-detect them from source, which
is a named gap.

## What is still not covered, and why it is honest

The ledger names 31 gaps. The largest are structural: narrowing casts (the model
carries width-less integers), cross-contract state that no composition closure
reaches, off-chain/agent components, FHE *primitive* internals (lattice or
circuit arithmetic), and primitives with no local model (trusted setup). Each is a
counted row with a next action, not a silence. Re-run `blackheart taxonomy
--check` after adding a class or a model; the ledger and the code cannot diverge.
