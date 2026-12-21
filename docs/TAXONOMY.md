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

Current state (2026-12-21): **144 classes — 110 modelled, 30 lead only, 0 named
gaps, 4 out of scope.** The backlog is empty because every class the engine can
open has been opened; the four out-of-scope rows are the classes that need a
trusted-party adversary, which the unprivileged-attacker model excludes by
design.

```
blackheart taxonomy            # the full ledger, by section
blackheart taxonomy --check    # exit 2 if a claim does not resolve
blackheart taxonomy --json     # machine-readable
```

## The four statuses

- **MODELLED** — an executable vulnerable/guarded pair (or a derived model)
  exists and the certifier breaks the vulnerable side while the control holds.
  The row names the model and the objective category it is mapped to. A model is
  a *representative* of its class, never proof the class is absent from a target.
- **LEAD** — a statically triaged rule exists (`scan`, `ingest` or the
  manipulation catalogue). A flag is a lead, never a finding: it still needs a
  reproduction, evidence and an independent review.
- **NAMED_GAP** — the engine cannot see the class. The row carries the reason and
  the next action. A gap is counted, never hidden. (None remain today; the status
  stays in the ledger because a new class starts here.)
- **OUT_OF_SCOPE** — the class needs a trusted party to *be* the adversary: a
  colluding relayer or operator majority, a block-builder market, a sequencer
  promise. The one thing the unprivileged-attacker question excludes is
  privilege, so claiming to model these would be a lie. The row carries the
  reason and where the finding belongs instead (`centralization`,
  `market-structure`, ...), and `validate()` refuses an out-of-scope row that
  names a model, a lead or a next action, so it can never be laundered into
  coverage.

## Validation — a claim must resolve

`validate()` runs at import and from `--check`. A `MODELLED` row must name a
model that exists in `invariants.registry.TARGET_SPECS`; a `LEAD` row must name a
rule that exists in `scan.all_rules()`, `ingest.rust_flags.RUST_RULES` or the
check registry (`blackheart.checks`); a `NAMED_GAP` must carry a reason and a
next action; an `OUT_OF_SCOPE` row must carry a reason and a `belongs_to` kind. A row that names something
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

## Closing the backlog: what moved and how

The previous round left 26 named gaps. Each was closed by the instrument the
class actually needs, never by relabelling:

- **Nine executable pairs** (`blackheart/invariants/defi_more_targets.py`) — a burn
  that never lowers supply, a harvest that pays a strategy for value it did not
  earn, an LST withdrawal queue served last-in-first-out, a session key that
  outlives its expiry or replays one authorisation, an operator that exits before
  a reported slash lands, a bridge that credits a message on the wrong chain, and
  an account credited on a chain it does not belong to. Each guarded twin differs
  in one method and holds.
- **Four Solana / Token-2022 pairs** (`blackheart/invariants/solana_targets.py`) —
  an account written and paid against without the PDA check, a user account read
  as a vault because the type tag is not checked, a CPI that debits an account the
  signer does not own, and a confidential transfer that records the plaintext
  amount. The models assert the *check*; the runtime's account serialisation, seed
  hashing and zero-knowledge proof are named limits.
- **Eight executable checks** (`blackheart/checks/`, `blackheart check`) — the
  classes that are not a state machine at all: read-what-you-sign over EVM calldata
  and over a hand-decoded Solana legacy message, chain truth across two independent
  endpoints, metadata content against its committed hash, a frontend domain's
  DNSSEC/CAA posture, a Solana transaction plan (ALT freeze, signer supply, packet
  and account limits), untrusted content entering a prompt without the framing
  boundary, and a verifying key with no ceremony transcript. A check returns
  leads with evidence and its limitation; a blocked or incomplete check is never
  clean.
- **Cast width in the source model** (`ingest/synthesize.py`) — a narrowing cast is
  now `x mod 2**N` instead of an identity, so a guard that reads `uint128(amount)`
  while the code credits `amount` is modelled with both numbers, and
  `sol-narrowing-cast-limit` finds the shape in real source.
- **Four classes recorded out of scope** — relayer/validator collusion, operator
  collusion, builder censorship/proposer theft and sequencer preconfirmation
  bribery each need a trusted-party majority, so they carry a reason and where the
  finding belongs instead of a model that would pretend to see them.

## What is still not covered, and why it is honest

Zero named gaps remain, which is a statement about the *ledger*, not about any
target: a model is a representative of its class and a check reads one artifact.
The limits are now carried where they belong — in each model's note and each
check's limitation — and the four out-of-scope rows name the classes no local
engine can decide. Re-run `blackheart taxonomy --check` after adding a class or a
model; the ledger and the code cannot diverge.
