# PARITY-01 — Parity Technologies Bug Bounty

**Mission date:** 2026-11-21
**Target:** `paritytech/polkadot-sdk` @ `9c2cd60e68c300a31990c66e6a04fc1a8c13ddb9`,
`substrate/frame` — 709 attacker-reachable dispatchables.
**Verdict:** `NO QUALIFYING FINDING` — 250 leads and 73 falsified claims, all
resolved to by-design behaviour, a config bound or a test helper.
**Findings:** none against the target. Three defects **in blackheart** were found
by running the new scanners on real code and fixed: `PARITY-01-F01` (weight
attributes mis-parsed, 634 false leads), `PARITY-01-F03` (origin guards missed by
name, including `pallet-sudo::sudo`), and `PARITY-01-F02` recorded as an
informational observation in the target.

**What this is not.** A negative here is not a clean bill of health: one pallet was
executed, the rest were read. Section 3.5 states the bound.

**Toolchain.** `rustc`, `cargo`, nightly, `clippy`, `cargo-fuzz`, `cargo-audit`
and `cargo-deny` are installed; `blackheart tools verify` reports all 34 tools
functional (`evidence/tools-verify.txt`), and the compatibility gate admits the
tool used here (`evidence/E-PARITY-01-04-compat-gate.txt`).

---

## 1. Gate A — official policy, captured

| Field | Value |
|---|---|
| Program | Parity Technologies Bug Bounty Program |
| Policy URL | https://www.parity.io/bug-bounty |
| Retrieved (UTC) | 2026-11-21T17:32:30Z |
| HTTP | 200, 45,919 bytes |
| SHA-256 (raw page) | `30a66ae009f0402407f6a3f80aab55743e061b6f30afb5fbd015e52492ea343d` |
| Submission channel | Parity's official submissions form only — a report hosted elsewhere and linked is disqualified on sight |

### In scope

- **Polkadot SDK** — implementation bugs that can bring down or take control of
  Polkadot/Kusama without host access, including pallets and primitives.
- **Runtimes** — anything compromising the intended behaviour of Kusama/Polkadot
  runtimes in the Polkadot Fellowship.
- **Parity Releases Pipeline** — anything letting an attacker inject code into
  distributed binaries or halt the release process.
- **Production infrastructure** — publicly available infrastructure, *excluding*
  publicly available web pages.
- **Polkadot-JS** — `apps`, `extensions`, `common` only.

### Explicitly out of scope

Frontier, Polkadot API (PAPI), Novasama Wallets, **ink!**, Snowbridge,
Hyperbridge, parachains, static/dynamic websites under parity.io /
polkadot.network / polkadotsdk.io, third-party tooling, social engineering,
and anything already known or publicly disclosed.

### Gate A gaps — recorded, not papered over

The published policy contains **no severity table and no reward amounts**.
Rewards are "at the sole discretion of Parity Technologies". Two Gate A fields
(*severity definitions*, *reward conditions*) therefore cannot be satisfied from
the policy itself, so a hypothetical finding here is at best
`F_NOT_ASSESSED` on payout — the technical validity of a report and its
payability are separate questions, and the program answers only the first.

---

## 2. Gate — language-aware tool selection

The doctrine forbids running an engine before the stack is identified and a
tool's compatibility is verified against it. Measured, not assumed:

```
$ blackheart compat detect --root <polkadot-sdk file + Cargo.toml>
  Rust/Substrate           confirmed   files=1     production=1
    manifests: Cargo.toml
  security-relevant: Rust/Substrate
  complete: True

$ blackheart compat check --file record.json
decision: BLOCK          (exit 2)
  - missing required compatibility fields: target component, identified
    language and version, framework and runtime, selected tool, official
    compatibility evidence, reason for tool selection, expected test coverage,
    known limitations
  - compatibility smoke test has not run; run it before full analysis
```

Evidence: `evidence/compat-detect.json`, `evidence/compat-check.txt`.

### What is installed, and what it can consume

| Installed at the time of the gate | Consumes |
|---|---|
| forge, cast, anvil, slither, echidna, medusa, halmos, wake, myth, heimdall | **EVM / Solidity only** |

At the moment the gate ran there was no `rustc`, no `cargo`, no `cargo-fuzz` and
no `clippy` on this host, so the verified Rust/Substrate registry entry
(`cargo test`, `proptest`, `cargo-fuzz`) named tools that were not installed and
therefore authorised nothing. That is now closed: the Rust toolchain is
installed and verified (`evidence/tools-verify.txt`, 34 functional, 0 missing).

### The decisive point

The only part of the Parity surface an EVM toolchain could reach is **Frontier**
— and Frontier is named in the policy's exclusion list. The one thing this
toolchain does well is explicitly out of scope; everything in scope is Rust.

### What running this cost, and the defect the paperwork found

Writing the compatibility record broke the documented workflow: `blackheart
compat template` emits `_policy` and `_statuses` as commentary and `compat
check` rejected the file with `unknown compatibility field(s)`, before the gate
ever ran. Fixed — commentary keys prefixed with `_` are ignored, any other
unknown key still fails closed; pinned by
`tests/test_tool_compatibility.py::test_the_template_a_mission_writes_is_a_record_the_gate_can_read`.
A real record for a real target found that; no fixture would have.

The rest of the cost was a shallow clone and a single-pallet build. A full
workspace build is hours of CPU and tens of GB; `cargo test -p pallet-assets`
is the shape that fits this host.

---

## 3. Analysis performed (this session)

The blocker in section 2 is cleared and the new scanners were run on the target.
Target: `paritytech/polkadot-sdk` @ `9c2cd60e68c300a31990c66e6a04fc1a8c13ddb9`,
`substrate/frame` (every FRAME pallet; the scope statement names "pallets and
primitives" explicitly).

### 3.1 Attack surface recovered

```
$ blackheart ingest /home/openhands/work/polkadot-sdk/substrate/frame --language rust
files scanned: 1195   modules: 1096   functions: 18755
dispatchables (attacker-reachable): 709
leads: 250            scanner errors: 0
```

(Before the scanner fix described below the same tree reported 1474 files, 738
dispatchables and 891 leads; the difference is the test and benchmark files that
are no longer read as if they were the pallet.)

| rule | leads |
|---|---|
| saturating-arithmetic-in-value-path | 81 |
| unchecked-cast | 65 |
| unbounded-storage-iteration | 28 |
| no-origin-check | 21 |
| panic-in-dispatchable | 20 |
| event-before-state-change | 16 |
| time-window-comparison | 11 |
| multiplication-without-checked | 8 |
| missing-weight-annotation | 0 |

`missing-weight-annotation` is zero, and zero is the only correct value: a modern
FRAME dispatchable without a weight does not compile. The first run reported
**634**, every one a false lead, caused by three parsing faults in the Rust
scanner (`_attributes_before` lost the attribute run at the `pub ` that precedes
`fn`; multi-line `#[pallet::weight(...)]` was not matched; the
`weight = T::WeightInfo` spelling was not recognised). Fixed, pinned by test,
and recorded in `evidence/E-PARITY-01-01-scanner-before.txt` and
`evidence/E-PARITY-01-02-scanner-after.txt` (findings `PARITY-01-F01`, `PARITY-01-F03`).

### 3.2 Claims derived and attacked

```
$ blackheart interrogate /home/openhands/work/polkadot-sdk/substrate/frame --language rust
claims tested: 2836   falsified: 73   survived: 2763   untestable: 0
```

Falsified by claim: bounded-work 28, authorization 25, no-panic 20.

The first run falsified 93, and 20 of those were the checker's own fault: the
origin-guard test matched a fixed list of names, so `Self::ensure_sudo(origin)?`,
`ensure_psm_admin`, `ensure_eth_signed` and `Origin::from_runtime_origin(origin)?`
all read as "no guard". It reported `pallet-sudo::sudo` as unguarded — the one
call where that must never be wrong. Any `ensure_<name>(...)` call is a guard in
FRAME's own convention; recognising that dropped authorization claims from 45 to
25 and is pinned by `tests/test_interrogate.py::test_custom_ensure_guard_counts_as_authorization`.

### 3.3 Triage — every falsified claim, resolved

Each lead was read against its source. A falsified claim is a counterexample
*candidate*; reachability decides whether it is a bug.

**Authorization (25 → 0 real).** Every one is a by-design open call, a helper
that is not a dispatchable, or a guard that lives one call deeper:

| site | verdict |
|---|---|
| `broker` `drop_region` / `drop_contribution` / `drop_history` / `drop_renewal` (4) | by design — documented "Can be any kind of origin", permissionless expiry cleanup, `Pays::No`, `do_drop_*` checks the expiry |
| `system` `remark` (1) | by design — a no-op data carrier |
| `system` `do_task` (1) | `_origin` is genuinely ignored, but `T::RuntimeTask = ()` by default and the `experimental` feature is enabled only by `frame/support/test` and `frame/examples/tasks`; no production runtime in this tree enables it (finding `PARITY-01-F02`) |
| `system` `apply_authorized_upgrade` (1) | by design — `validate_code_is_authorized` requires the code hash Root authorized first; the doc comment states "All origins are allowed" |
| `support/dispatch.rs` `f00`…`f100` (10) | test helpers, not a pallet |
| `benchmarking/pov` (2), `glutton` (1) | benchmark-only crates, never in a runtime |
| `contracts` `call_old_weight` / `instantiate_*_old_weight` (3) | deprecated shims that forward to `call` / `instantiate_with_code`, which enforce the origin through `Origin::from_runtime_origin`; the guard is one call deeper than the rule looks |
| `meta-tx::dispatch` (1) | by design — the relayer origin is irrelevant; authority is the inner signature the extension verifies |
| `revive::eth_transact` (1) | by design — returns `CallFiltered`; the real path is the `CheckedExtrinsic` conversion |

**Bounded work (28 → 0 real).** Every iteration is bounded by a config bound, a
`.take(n)` with the same `n` in the weight, or is Root-gated. Examples:
`identity::set_subs` checks `subs.len() <= MaxSubAccounts` before iterating;
`elections-phragmen::clean_defunct_voters` uses `Voting::iter().take(num_voters)`
and charges `num_voters`; `preimage::ensure_updated` is `T::ManagerOrigin`-gated
and charges `hashes.len()`; `staking::kick` walks `nom.targets`, bounded by
`MaxNominations`; `revive::batch_map_accounts` charges
`batch_map_accounts(accounts.len())`.

**No panic (20 → 0 real).** Each `.expect()`/`unwrap()` was read in context:
`identity::set_subs` and `add_sub` check the bound immediately before
`try_push(...).expect(...)`; `uniques::approve_transfer` assigns
`details.approved = Some(delegate)` two lines before the `expect`; the
`election-provider-*::submit_unsigned` sites `expect` after `validate_unsigned`
has run the same `dispatch_checks`; `support/dispatch.rs` sites are test
helpers; `staking::restore_ledger` is `T::AdminOrigin`-gated.

**Arithmetic (81 saturating, 8 multiplication).** The saturating hits are almost
all weight accumulation (`Weight::saturating_accrue`), which is the correct use.
The two multiplications that look dangerous are not:
`staking::chill_other` computes `threshold * max_nominator_count` where
`Percent`'s `Mul<N>` is `overflow_prune_mul` (documented "Non-overflow
multiplication") and both operands are runtime constants, not caller input;
`nis::{thaw_private,thaw_communal,privatize}` use the same impl on
`receipt.proportion * effective_issuance`.

### 3.4 Runtime origin audit (manual, because no engine covers it)

Every privileged origin binding in the production runtimes was read:
123 `type *Origin =` bindings under `polkadot/runtime/`. All are
`EnsureRoot`, a governance-collective origin, `EitherOf<EnsureRoot, <collective
admin>>` (e.g. `GeneralAdmin`, `LeaseAdmin` — both pallet-collective instances),
`TreasurySpender` (a spend-limited `EnsureOriginWithArg`), or
`DynamicParameterOrigin`. No privileged role resolves to a plain signed origin.

### 3.4b Executed check — pallet-assets accounting

The only executed test this session. The harness is
`substrate/frame/assets/src/invariant_fuzz.rs` (added for this mission, not
upstream): a randomised sequence driver over the value-moving dispatchables that
asserts the tight identity and the hand-maintained counters after every step.

```
$ cargo test -p pallet-assets invariant_fuzz -- --nocapture
test invariant_fuzz::random_sequences_preserve_accounting ... ok
test result: ok. 1 passed; 0 failed; 115 filtered out; finished in 4.74s

$ cargo test -p pallet-assets          # control: the pallet's own suite
test result: ok. 116 passed; 0 failed; 0 ignored
```

Verdict `PASS`, and PASS means what the coverage doctrine says it means: no
counterexample within this budget. It is not a proof, and it does not cover the
Holder/Freezer hooks of a live runtime, weight charging, or cross-pallet calls.

### 3.5 Verdict

**NO QUALIFYING FINDING.** 709 attacker-reachable dispatchables, 250 leads, 73
falsified claims — all resolved to by-design behaviour, a custom guard, a config
bound, or a test helper. The measured outcome of this mission is the scanner
correction in 3.1, not a vulnerability.

This is a negative result with a stated bound, not a clean bill of health. What
was **not** examined:

- **One pallet was executed, the other 60 were read.** `cargo test -p pallet-assets`
  passes 116/116 including a randomised invariant harness that asserts the *tight*
  accounting identity (`supply == sum(balance + held)`) that the pallet's own
  `do_try_state` relaxes to `>=` (`evidence/E-PARITY-01-05-invariant-run.txt`).
  Nothing else in 3.3 was proven by running code; every other verdict is a source
  reading.
- **Single-pallet view.** Cross-pallet composition (XCM, `pallet-contracts` host
  functions, `pallet-revive` precompiles, the `OnSetCode` upgrade path across
  `Executive`) is not modelled.
- **Weight accuracy is not checked.** A dispatchable that declares a weight and
  under-charges is invisible to a rule that only asks whether a weight exists.
- **No parachain or system-chain runtime** in this tree was audited.
- **Storage migrations** are read as code, not exercised against a pre-upgrade
  state.

The honest summary: this run proves the scanners read Polkadot-SDK correctly and
that a human can clear 73 claims against 709 dispatchables in one pass. It does
not prove the SDK is clean, and it is not a substitute for executing a sequence
against a built runtime.
