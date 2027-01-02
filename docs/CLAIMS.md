# Claims — attack what the project says about itself

A protocol that has been audited is a survivor of other people's assumptions. What
is left is rarely a shape nobody scanned for; it is a **claim that is false**.

> "Only the owner can move funds out of this vault."
> "Funds can only leave through `withdraw`."
> "The rate cannot be manipulated in one transaction."

Those sentences are published in NatSpec, in a README, in an audit response. Users
and auditors rely on them. Nothing in a rule pack tests them, and no invariant is
derived from them, because they are prose.

`blackheart claims audit` makes them the target.

    blackheart claims audit --source PATH [--docs FILE ...] [--depth N] [--json]

## What it does

1. **Mines the claims.** NatSpec blocks, code comments and the project's own
   documents. A sentence is a claim only when it carries a modal -- *only, cannot,
   never, always, guaranteed, safe, trusted, immutable, audited, assume* -- and
   names something a bug could falsify. A description asserts nothing and is never
   mined: testing it would be theatre.
2. **Classifies it by what would have to be true.** `AUTHORIZATION`,
   `CONSERVATION`, `SUPPLY`, `NO_REENTRANCY`, `ORACLE`, `ROUNDING`, `ORDERING`,
   `UNIQUENESS`, `UPGRADE`, or `UNCLASSIFIED` -- which is kept and reported, never
   dropped.
3. **Adapts the instrument to this tree.** The instrument is chosen from three
   facts about *this* target: its stack, the invariants the model actually derives,
   and what is installed. The same claim on a Solidity vault and on a Rust pallet
   is attacked by different machinery.
4. **Falsifies.** An executable check where one exists, a static lead where only a
   rule reaches it, and an explicit reason where nothing does.

## The verdicts are not interchangeable

| verdict | meaning |
|---|---|
| `BROKEN` | an executable check produced a witness that contradicts the claim. The only verdict that is a finding. |
| `SUSPECT` | a static rule points at the claim; no witness yet. |
| `HOLDS_IN_BOUND` | an **executable** instrument ran and found nothing, within the bound printed beside it. A bounded negative, never a proof. |
| `NO_LEAD` | only static rules could look at the claim, and they found nothing. A fact about the rules, not a test of the claim. |
| `UNTESTABLE` | nothing here could reach the claim, and the reason is given. |
| `NO_MODEL` | the tree yielded no model, so nothing was tested at all. |

Exit codes: **0** a claim was broken, **1** every claim held within its bound,
**2** nothing could be audited (no claim, or no model). A tree that states nothing
about its own safety prints *"no claim found ... this is not a clean tree"*.

A claim stated in a **document** (`--docs SECURITY.md`) belongs to the contract the
document is about, and a tree with several models is not guessed at: `--contract
NAME` names it, and without it the verdict says so.

## The instruments

- **`custody`** -- the executable form of "only X may move funds". A payout that
  reads a per-caller claim, or compares the caller to an authority, is guarded and
  is not a violation -- even when the model could not lower that check into a
  `guard`. A payout that consults nothing about its caller pays anyone. Measured
  from the rest state **and** from a funded one, because a vault holds nothing
  before it is funded and every payout would otherwise move zero.
- **`manipulation`** -- the priced venue model, for a claim about a **sequence**
  ("the share price cannot be moved within a single transaction", "the reported
  price cannot be manipulated"). The model classifies the contract into a venue
  from its own source, derives the parameters the source declares, and prices the
  venue's canonical attack. `--control-source` supplies the guarded twin: only
  when the twin survives the same attack is the price a contradiction of the
  claim (`BROKEN`); without a control the result is a **priced lead**, which is
  `SUSPECT` and never `BROKEN`. An unmodelled venue is `NO_LEAD` with the venue's
  own reason in the bound.
- **`metamorphic`** -- for a claim about **order or independence** ("the order of
  deposits does not matter", "the result does not depend on which call goes
  first"). It needs no invariant and no oracle: it runs two executions of the same
  model (split-additivity, reversibility, commutativity) from a fresh state and
  reports the actor who ends strictly better in a field another position lost in.
  That is a measured counterexample to a universal claim, so it is `BROKEN`; the
  safe direction, and a gain with no matched loss, are not leads at all.
- **`flash`** -- for a claim about **funding** ("an attacker would need capital",
  "no borrowed funds can be repaid in one transaction"). It is chosen by what the
  claim says, not by its kind, because a project states this in prose as often as
  in a comment. The flash primitive credits the actor unlimited borrowed value for
  one atomic bundle and asks whether the bundle can repay, so the assumption is
  tested rather than granted. Three outcomes, each printed: `PROFITABLE` (a
  counterexample with the borrowed amount, the net and the invariant it broke),
  a bounded miss with the bundle count and depth (`HOLDS_IN_BOUND`, never a
  proof), and `UNMODELLED` when the model carries no per-actor asset family
  (`NO_LEAD`, with the reason).
- **`math`** -- the exact-rational differential, for a claim that states a
  **rounding direction**. The claim's own direction is the property: "a deposit
  never mints more shares than the exact ratio" means the integer result must be
  at most `a*s/t`. The engine runs the contract's own integer arithmetic beside
  an exact `Fraction` reference and reports the input where the result took the
  other direction. `Math.mulDiv` and `Math.mulDivRoundingUp` are read as the
  division they perform -- the spelling most DeFi uses -- while a `mulDiv` whose
  rounding argument is a *variable* is left unmodelled, because the direction is
  the parameter's and guessing it would invent a model.
- **`model:<family>`** -- the bounded-exhaustive certifier over the invariant
  families the claim implies (`authorization`, `conservation`, `solvency`, `cap`,
  `unique-binding`), at the depth and budget printed with the verdict.
- **`asymmetry`** -- a guarded writer beside an unguarded writer of the same
  authority slot: the claim failing on one path.
- **`scan:<category>`** -- the language pack's rules for the claim's category. A
  hit is a `SUSPECT`, never a `BROKEN`: a static match cannot break a claim.

## Measured

`tests/fixtures/claimed_safe` is a pair whose **comments are identical** and whose
code differs by one guard:

| tree | claims | verdict |
|---|---|---|
| `ClaimedVault.sol` -- `sweep(address)` has no guard | 3 | **BROKEN**, evidence `ClaimedVault.sweep moves 200 of the contract's value with no guard` |
| `HonestVault.sol` -- `sweep` requires `msg.sender == owner` | 2 | **HOLDS_IN_BOUND** |
| `RoundingVault.sol` -- claims floor, computes `(a*s + t - 1) / t` | 1 | **BROKEN**: `convertToShares(assets=1) returned 1 where the exact ratio is 3/1000000000000000000000` |
| `HonestRoundingVault.sol` -- the same claim, `(a*s) / t` | 1 | **HOLDS_IN_BOUND** |
| `MulDivVault.sol` -- the same claim, `Math.mulDivRoundingUp` | 1 | **BROKEN** (attribution `integer-vs-exact`) |
| `HonestMulDivVault.sol` -- `Math.mulDiv` | 1 | **HOLDS_IN_BOUND** |
| `DonationVault.sol` + `--control-source HonestDonationVault.sol` | 1 | **BROKEN**: the priced `erc4626:first-depositor-donation` extracts `10000000000000000000 wei` while the control survives |
| `HonestDonationVault.sol` (its own control) | 1 | **HOLDS_IN_BOUND** |
| `DonationVault.sol` with no control | 1 | **SUSPECT**: a priced lead, no control to discriminate it |
| `PriceConsumer.sol` -- a price claim on a tree with no venue | 1 | **NO_LEAD**, bound `manipulation: no venue class matched (PriceConsumer)` |
| `OrderClaimVault.sol` -- "the order of deposits does not matter", first depositor gets double shares | 1 | **BROKEN**: `commutativity` -- the attacker ends 100 better in `balanceOf` while another position loses 100 |
| `HonestOrderVault.sol` -- the same claim, no bonus | 1 | **HOLDS_IN_BOUND** (`metamorphic: no divergence over 2 plan(s)`) |
| `SECURITY.md` claim + `--contract SolvencyToken` | 1 | **HOLDS_IN_BOUND**: `flash: unprofitable over 79672 bundle(s) at depth 3 -- a bounded miss, never a proof` |
| `SECURITY.md` claim + `--contract VulnerableBank` | 1 | **NO_LEAD**: `flash: the model carries no per-actor asset family for 'attacker'` |
| `SECURITY.md` claim, three models, no `--contract` | 1 | **NO_LEAD**: "name the contract the claim is about" |

That is the whole property: the same published claim, false in one tree and true in
the other, and the layer tells them apart.

On a real, audited protocol (`trust-ethos/ethos-smart-contracts`, 77 Solidity
files) the audit mined **219 claims** and reported them honestly rather than
flatteringly: **13 `HOLDS_IN_BOUND`** (an executable instrument ran), **117
`NO_LEAD`** (only a static rule could look, and it found nothing), **85 `SUSPECT`**
(a rule points at the claim), **4 `UNTESTABLE`**, **0 `BROKEN`**. The `NO_LEAD`
majority is the useful number: it is the backlog of claim kinds no instrument here
can execute yet, and calling those "held" would have been the lie this repository
exists to avoid.

## The composition: a claim that spans two contracts

A relation between two contracts — "the bank always holds enough of its token to
cover every recorded balance" — cannot be expressed by a model of either one. With
`--protocol` the audit composes the tree (`ingest.protocol.build_protocol`,
`infer_links=True`) and certifies the composed target, and `--contract NAME` roots
the composition at that contract's link closure.

Rooting matters and is not cosmetic: two implementations of one interface (a
vulnerable bank beside its guarded twin) make every link through that interface
**ambiguous**, and an ambiguous link is never guessed, so the whole-tree
composition is *weaker* than the rooted one. The composition is also added to the
model set **after** the `--contract` filter, or the filter discards the very model
the flag exists to build — which is what it did until the two were ordered
correctly.

Measured on `tests/fixtures/solvency` with `--protocol --contract VulnerableBank
--depth 3 --budget 400000`:

```
BROKEN  CONSERVATION  tests/fixtures/claimed_safe/BACKING.md:3
  -> protocol: VulnerableBank:solvency:balanceOf-SolvencyToken broken by
     attacker:SolvencyToken.approve(spender=VulnerableBank, amount=1)
     -> attacker:VulnerableBank.deposit(amount=1)
     -> attacker:VulnerableBank.withdraw(amount=1)
```

Three defects were found by measuring this and each was a silent false clean:

1. **The certifier was never selected for any claim.** `adapt._has_family` read
   `spec.id`; `InvariantSpec` carries `inv_id`. The `AttributeError` was caught by
   the tolerance `except`, so the family list was always empty and every claim read
   "only static rules could look at this claim" over claims a certifier could have
   tested.
2. **A truncated search was reported as a clean one.** `_certify_family` ignored
   the certificate's `exhaustive` flag, so a run that stopped at its sequence
   budget counted as "ran and found nothing". On the live Ethos tree **105 claims
   truncated at the 40,000-sequence budget** and 14 of them were reported
   `HOLDS_IN_BOUND` on a search that had not finished. A truncation now outranks a
   clean instrument and the bound says so.
3. **Witnesses were dropped.** The certificate's `violations` are dicts keyed
   `invariant_id`/`minimal_sequence`; reading `.invariant` off them returned `""`,
   so the certifier could find a counterexample and the claim layer reported none.
   The fixture's three-step witness was found at depth 3 (93,651 of 813,099
   sequences) and discarded.

One precision rule keeps the instrument usable on a real tree: a surface with **no
operation** (an interface beside an implementation) is a model with nothing to
search, not a search that stopped. The certifier calls its empty alphabet
non-exhaustive, and treating that as a truncation made every claim on a real tree
unsettled.

Re-measured on the live Ethos tree (223 claims, default depth 2 / 40,000
sequences): **23 `HOLDS_IN_BOUND` / 110 `NO_LEAD` / 86 `SUSPECT` / 4 `UNTESTABLE`**
— and every `HOLDS_IN_BOUND` now names an exhaustive certification or a
non-truncated instrument. Before the repairs the same tree reported 14 holds, of
which all 14 rested on instruments that had either not run or not finished.

## The model a claim is tested on has to derive something

A claim layer is only as good as the model it hands its instruments, and on a real
tree that model was empty. Measured on the live Ethos tree (`external:/tmp/ethos/src`, 36
contracts): `_models` synthesised each contract with `synthesize(surface)` and **no
registry**, so an inherited guard, a base body and a library call all resolved to
nothing and **every contract derived zero invariants** — 22 operations for
`EthosVouchV2`, 29 for `EthosProfile`, 12 for `EthosMarket`, and no property at
all. With no property there is no family, so no certifier instrument could ever act
on a claim there: the 223-claim audit was, in effect, a static scan.

`_models` now scans the tree once and synthesises every contract against it
(`registry=` the tree's surfaces, `constants=` the same map), which is what
`pipeline`, `hunt` and `drive` already do. Measured on the same tree: every
contract derives authorization properties (`authorization:contractAddressManager`,
`authorization:configuredMaximumVouchAmount`, ...) and the model grows with it
(`EthosVouchV2` 22 → 34 operations, `EthosProfile` 29 → 38, `EthosMarket` 12 →
23). The regression is pinned by
`tests/fixtures/inherited_guard/Guarded.sol`, where the guarded setter's modifier
lives in an abstract base: bare synthesis derives nothing, the tree-as-registry
derives `authorization:fee`.

The second half is precision. With the model alive, one unguarded `mint` in
`PositionToken.sol` made **every** authorization claim in the tree `SUSPECT` — 86
of them citing a file none of the claims were about, because the scan instrument
matched on *category* alone. A rule hit now points at a claim only when it is in
the claim's own file; a hit elsewhere is a **tree-level lead**, printed once in the
report's notes so it is not lost and does not drown the claims it has nothing to do
with (`tests/fixtures/cross_file_lead/`).

Re-measured on the live Ethos tree (223 claims, depth 2 / 40,000 sequences):

| verdict | before | after |
|---|---|---|
| `HOLDS_IN_BOUND` | 23 | **101** |
| `NO_LEAD` | 110 | 114 |
| `SUSPECT` | 86 | **4** |
| `UNTESTABLE` | 4 | 4 |

The 101 holds each name an exhaustive certification at depth 2 (or a
non-truncated executable instrument); the 4 survivors are the claims in
`PositionToken.sol` itself — "Only callable by the market contract", "Transfers
directly to `address(0)` … are blocked" — which is exactly where a static lead
belongs, and where a human should look first.

## A bound is tested at the boundary the claim names

"`configuredMinimumVouchAmount` must be non-zero (zero would allow free
reservations)" is one of the most common things a contract asserts about itself,
and it had no kind at all: the miner filed it `UNCLASSIFIED`, so no instrument
could look at it. `BOUNDS` is that kind ("must be non-zero", "must be at least",
"must not exceed", "must be within", "cannot be negative", ...), checked **last**
in the classifier so it never re-labels a claim another instrument already speaks
to.

The instrument needs no twin, because **the author's claim is the oracle**: the
model is asked whether any operation can write the value at the boundary the claim
names. A write that completes is the witness; a write the operation's own guard
refuses is the hold.

Three rules keep it honest:

- **The value must be one the model holds.** A claim whose subject the model
  cannot name is **not executed** — the verdict is `NO_LEAD` and the reason names
  the gap ("the model does not hold `token_`, so the claim was not executed"), never
  a hold. A clean verdict over a value nobody located is the one outcome worse than
  a gap.
- **The state is seeded positive first**, so "the reset state is already zero" is
  not mistaken for a defect: the claim is about the *write* path.
- **The sweep is the operation's declared alphabet**, every declared value with 0
  first — the boundary is the point, so the alphabet is enumerated rather than
  sampled, and the bound prints how many operation/argument combinations were
  tried.

A bound sentence usually names its value on the *previous* doc line (`@param`
lines, or a block ending "Must be non-zero (zero would brick the contract)"), so a
`BOUNDS` claim with no named value binds to the declaration its comment block
annotates. Without that the sentence that states the bound was the one sentence
nothing could test.

Measured on `tests/fixtures/bounds_claim/`: `LooseConfig` (a setter with no guard)
is **BROKEN** — `attacker:setMinimum(next=0) writes minimum = 0` — and
`MinimumConfig` (the same setter behind `require(next > 0)`) is `HOLDS_IN_BOUND`
over its declared alphabet.

On the live Ethos tree the instrument settles two claims, and each was re-read in
the source rather than trusted to the model: `configuredMinimumVouchAmount`
(the setter reverts on `if (configuredMinimumVouchAmount_ == 0)`) and
`configuredMaximumVouchAmount` (the setter reverts when the maximum is below the
non-zero minimum, so 0 cannot pass either). Both are `HOLDS_IN_BOUND` over **338**
operation/argument combinations; the audit moves from 101 to **103**
`HOLDS_IN_BOUND`.

`EMPTY` is the same instrument inverted: "`stored` must be empty" is broken by a
completed step that leaves the value **set**, and a mapping's "empty" is no entries,
so a step that adds one is the same witness. Measured on
`tests/fixtures/empty_claim/`: the unguarded setter is `BROKEN` —
`attacker:submit(value=100) leaves stored set to 100` — and the guarded one holds
over 8 operation/argument combinations.

A permission is an authorization claim whatever its nouns. "you may not vouch for
archived profiles" names neither an authority nor a value, so it reached no
instrument; `may not` / `cannot be called` / `no one can` now classify as
`AUTHORIZATION`, whose instruments can break it.

The same repair reached the verdict text: a claim an executable instrument
*offered* to test and could not is now `NO_LEAD` with the instrument's own reason,
instead of the generic "only static rules could look at this claim" — which was
false whenever an instrument had tried and named what it was missing.

## A direction is tested by moving the value

"Never decremented on sells" and "`totalMinted` only ever increases" are a
direction, and a direction is not a cap: the kinds that already existed
(`SUPPLY`, `CONSERVATION`) speak to bounds and books, and no instrument of theirs
settles whether a value can move the wrong way. `MONOTONE` is that kind, and it is
checked **before** the supply vocabulary, because "totalMinted only increases" reads
as a supply claim and a cap cannot answer it.

The instrument is the same shape as `BOUNDS` and needs no twin — **the author's
claim is the oracle**: the value is seeded above zero, the operations are applied,
and a completed step that leaves it lower is the witness.

Two defects were found by measuring it, and both produced a **false hold on the
exact claim the instrument exists for**:

- **Scope is whole words.** A substring test read `mint` out of the value's own name
  (`totalMinted`) and scoped the claim to `mint`, so the `burn` that lowered the
  value was never applied. A claim that names an operation ("on sells") is about
  that operation; a claim that names none is universal. The bound says which scope
  was used.
- **A direction sweeps from the large end.** Reusing the bound's "zero first"
  alphabet tried only `amount = 0`, and `totalMinted -= 0` is no change, so a
  contract whose `burn` decrements the value came back holding. A bound is tested at
  its boundary; a direction needs the value to move.

A value is not always a top-level state variable: a struct member (`m.totalVolume`)
sits inside a nested dict, so the slot is resolved by path, and the state is
deep-copied per attempt because it nests.

Measured on `tests/fixtures/monotone_claim/`: `GrowingSupply` holds over 8
operation/argument combinations; `ShrinkingSupply` is **BROKEN** —
`attacker:burn(amount=100) lowers totalMinted from 1000 to 900`; and
`ScopedSupply`, whose claim is "never decremented on sell" beside a `burn` that does
decrement, holds **scoped to `sell`** — the precision the substring test destroyed.

The honest limit is named, not hidden: a claim about a struct member inside a
mapping the model holds **with no entries** cannot be tested without inventing an
entry, and the reason says so ("the model holds no entries for `markets`, so a claim
about `totalVolume` inside it cannot be tested without inventing an entry"). That is
an assumption an operator has to grant — the difference between a model gap and an
invented state is exactly the difference this repository refuses to blur.

## Honest limits

Each limit below is enforced somewhere and measured, so it is a boundary an
operator can see rather than a sentence in a document.

- **A vocabulary gap is counted, not footnoted.** A claim-shaped sentence the miner
  cannot classify reaches no instrument, so it is reported as a *mining gap* —
  `mining gap: N claim-shaped sentence(s) the vocabulary does not classify … (e.g.
  …)` — and counted in the JSON summary (`unclassified`,
  `unclassified_examples`). Measured on the live Ethos tree: **60** such sentences
  before `EMPTY` and the permission phrasing, **53** after — each addition paired
  with the instrument that acts on it, because a kind with no instrument would only
  move a claim from one silent bucket to another. What remains: the vocabulary is
  small on purpose (a false claim is worse than a missed one), and a claim split
  across a sentence boundary may still be missed.
- **`custody` declines by name instead of guessing.** A payout authorised by a
  signature, a merkle proof or a permit is *guarded* — just not by a caller check —
  so a contract whose body carries one of those shapes (`ecrecover`,
  `ECDSA.recover`, `isValidSignature`, `SignatureChecker`, `MerkleProof`,
  `permit(`) is named and the instrument **does not judge its payouts**. The
  decline is a bound on the verdict: never evidence of a break, never a lead, and a
  claim whose own contract declined is `NO_LEAD`, never `HOLDS_IN_BOUND` — an
  instrument that declined did not run. What remains: the shapes are a list, so a
  bespoke authorisation scheme is not recognised; the model-level
  `authorization:<slot>` family is the instrument that reads those, and it is
  selected whenever the model derives one.
- **A claim no instrument expresses is a lead for a human.** `UNTESTABLE` and
  `NO_LEAD` are never counted as safety: `ClaimAudit.clean` is hard-coded `False`,
  and the renderer states that a bounded negative is not a clean protocol.

`tests/fixtures/signed_claim/` pins the first two: a `ecrecover`-guarded payout is
not called unguarded, its claim is `NO_LEAD` with the reason naming the unread
authority model, and a sentence the vocabulary cannot classify is counted and
printed.

## Acceptance bar

`tests/test_claims.py` -- a claim is mined only when it states something
falsifiable, the instrument is chosen from the tree rather than a fixed pipeline,
the false claim breaks with evidence naming the payout, its guarded twin holds, and
a bounded negative never reads as a clean protocol.
