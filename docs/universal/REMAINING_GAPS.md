# Remaining gaps

The mission asks for a universal, self-configuring engine. This is what is not
there, with the exact engineering reason. Nothing below is hidden in a footnote
elsewhere.

## 1. The engine does not search for a tool that is not in the registry

**Mission:** "search for suitable free and open-source tools, evaluate
compatibility, maintenance status, provenance and license, select, install."

**Today:** a missing capability is planned through the repository's pinned
registry (`blackheart/toolchain`, `blackheart/engines/toolchain.json`); a
capability with no recipe is `MANUAL` with the ecosystem descriptor's documented
tools and a docs link. Nothing is invented, and nothing is installed from a
source the registry does not name.

**Why not built:** an automatic "search the web and pick a tool" step is a
supply-chain decision made by a model. The repository's own rule
(`AGENTS.md`, language-aware tool selection) is that a tool enters the registry
*with* official documentation and a verification date. The universal layer
respects that rule rather than working around it.

**What would close it:** a `toolchain discover` command that searches (Tavily),
proposes a pinned recipe with its licence and last-release date, and requires an
operator `--accept` before it enters the registry — a proposal, not an automatic
install.

## 2. Adapters are validated, not generated from documentation

**Mission:** "research official technical documentation ... generate an adapter".

**Today:** `AdapterFactory` takes a declarative descriptor, builds it, validates
it against a reference behaviour and refuses to register it otherwise. The
descriptor is operator-written (a JSON file).

**Why not built:** generating an argv + output contract from prose and trusting
it because it compiles is the failure mode the mission itself warns about. The
factory's guarantee is the honest one: *an adapter that has not passed its
reference checks is never used*.

**What would close it:** a descriptor-proposal step (same shape as §1): the
engine drafts a descriptor from a documentation URL, a human accepts it, and the
reference checks still decide.

## 3. Solana, Substrate, Cairo, TON and Stellar have models but no local runtime on this host

**Today:** the Anchor/pallet/ledger frontends produce a model and the hunt
certifies it. A concrete replay needs a runtime (`solana-test-validator`,
`substrate-contracts-node`, `scarb`, `toncli`, `soroban-cli`), and none is
installed here; `universal` reports `UNAVAILABLE`/`UNSUPPORTED` for the control
replay rather than claiming verification.

**Measured:** the Move path *is* exercised on a real VM (`aptos move test`); the
Solana path is model-only on this host.

**What would close it:** install the runtime through the same pinned-recipe
mechanism and add its `run_*_repro` adapter; `blackheart depth-scan` already
names the gap per chain.

## 4. The control replay covers Python (executed) and Move/Cairo (attempted)

**Today:** `replay_control` discriminates on Python (measured), attempts Move and
Cairo and reports `UNSUPPORTED` when the harness cannot express the module, and
reports `UNSUPPORTED` for JS/TS because the JS replay returns snapshots whose
judgement belongs to `relations --execute`.

**Why:** each language needs an assertion shape. Python's harness asserts the
invariant directly; JS/TS's returns state snapshots.

**What would close it:** an invariant evaluator over the JS/TS snapshots, reusing
`relations.execute._holds`.

## 5. The live suites were not run in this session

**Today:** the full `pytest tests/ -m "not slow"` suite passes — 7704 tests, 0
failures, 102 skipped (42.5 min) — and the first run of it caught one real
regression (`blackheart guide` did not name `universal`), which is fixed.

`-m "not slow"` excludes the live suites (`-m slow`, `-m live`, `-m network`):
the real-engine scans, the live Foundry PoC job and the fork suites. The EVM
end-to-end path in this report *did* run forge for real, but the live engine
suite was not re-run after the change.

## 6. Scope granularity is per asset, not per function

**Today:** an excluded contract is refused; an exclusion that names a function of
an in-scope contract is not modelled, so it would be treated as in scope.

## 7. No signed engagement record and no cross-host capability transfer

**Today:** the record is content-addressed and timestamped; `blackheart artifact
sign` (ML-DSA) exists but is not applied. A second host rebuilds the toolchain.

## 8. The "one command, any programme" claim has a boundary

The layer accepts a programme it is *given* (bundle or policy URL). It does not
discover programmes (`watch discover`/`recruit` do that), does not file reports,
and does not act on a live target. That boundary is deliberate and is enforced by
code, not by convention.
