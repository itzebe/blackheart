# PARITY-01 — Parity Technologies Bug Bounty

**Mission date:** 2026-11-21
**Verdict:** `TOOLCHAIN BLOCKER CLEARED — ANALYSIS NOT STARTED`
**Findings:** none. **No engine ran.** That is not the same as "nothing to find".

> **Update (same day, later):** the blocker recorded below was a *missing
> toolchain*, and it has been fixed. `rustc`, `cargo`, nightly, `clippy`,
> `cargo-fuzz`, `cargo-audit` and `cargo-deny` are now installed and
> `blackheart tools verify` reports all 34 tools functional with none missing
> (`evidence/tools-verify.txt`). The gate can now be satisfied for this stack.
> **No analysis has been performed yet** — the section 3 conclusion stands until
> a target is actually built and run.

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

---

## 3. Why this is the answer, and not a report

The doctrine's bar is that a real weakness, proven, beats ten plausible ones
described. With no Rust toolchain and no way to build or run a Substrate
runtime here, any "finding" would be prose about code nobody executed — the
exact output the operator rejected on the previous mission.

So this mission stops at the gate, on purpose, and says so.

---

## 4. What a real attempt costs

To run this mission honestly:

1. ~~`rustup` + the runtime's pinned nightly (~1.5 GB).~~ **Done** — stable
   1.100.0, nightly 1.102.0, clippy, cargo-fuzz, cargo-audit, cargo-deny.
2. Shallow clone of `paritytech/polkadot-sdk` (~1.5 GB) and a **build** — a
   full workspace build is hours of CPU and tens of GB of `target/`; this host
   has 25 GB free. A single-pallet build (`cargo test -p pallet-…`) is the only
   realistic shape, and it still needs its dependency tree compiled.
3. A hypothesis worth testing. Pallet logic is where the money is, and the
   published issues and audits have already covered the obvious ground; the
   remaining surface is narrow and deep, not wide and shallow.

Without steps 1–2 there is no reproduction, and without a reproduction there is
no submission.

---

## 5. Byproduct: a real defect in the tooling

Writing the compatibility record for this mission **broke the documented
workflow**: `blackheart compat template` emits `_policy` and `_statuses` as
commentary, and `compat check` rejected the file with
`unknown compatibility field(s): _policy, _statuses` — before the gate ever ran.
Fixed: commentary keys prefixed with `_` are ignored, any other unknown key
still fails closed. Regression test:
`tests/test_tool_compatibility.py::test_the_template_a_mission_writes_is_a_record_the_gate_can_read`.

That defect was invisible until a real record was written for a real target,
which is the argument for doing the paperwork before the hunting.

---

## 6. Recommendation

The setup half is done. What remains is step 2 (clone and build a single pallet)
and step 3 (a hypothesis worth testing), which is real work and not a switch.

Either:

- **Continue the Rust path** — clone `polkadot-sdk`, build one pallet, and test
  one narrow hypothesis; or
- **Point the working engines at a stack they cover** — an EVM target whose
  program does not exclude the EVM surface.

Re-running the EVM engines against Polkadot would produce a clean scan of code
that is not in scope. That is the failure mode this repository exists to avoid.
