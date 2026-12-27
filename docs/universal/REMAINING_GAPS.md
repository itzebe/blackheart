# Remaining gaps

The mission asks for a universal, self-configuring engine. This is what is still
not there, with the exact engineering reason. Nothing below is hidden in a
footnote elsewhere, and each item says what *is* implemented beside what is not.

Status legend: **implemented** (code + test), **partial** (works, with the limit
named), **not implemented** (with the reason).

---

## 1. Web tool search — implemented, with the acceptance gate kept

**Mission:** "search for suitable free and open-source tools, evaluate
compatibility, maintenance status, provenance and license, select, install."

**Implemented** (`blackheart/universal/toolsearch.py`, `universal tools
search|accept|install`, `universal run --search-tools`):

* keyless providers — **GitHub** (`in:name,description`, best-match order, never
  "most stars"), **PyPI** (exact package metadata, which is what pins a version),
  **crates.io**, **npm** (the `bin` field separates a CLI from a library), plus a
  **keyed** Tavily/You.com provider that is used when a key is present and
  reported as `SOURCE_UNAVAILABLE` when it is not;
* a relevance rule that requires the capability's own word in the tool's **name**
  (or the word *and* the tool kind in the description), because a bare "ton"
  search otherwise returns a typing-practice website that advertises "a ton of
  features";
* a recipe derived from the provider's own metadata (`pip`/`npm` with a **pinned**
  version, `release` with a **SHA-256**), and a candidate that carries **no
  pinned version is not installable** — it is reported, not installed;
* the gap analysis fills `proposals` on every missing *required* capability and
  **installs nothing**; `universal tools accept` records the operator's choice
  and `universal tools install` performs it through the same isolation and
  rollback path as everything else;
* an overlay registry (`~/.blackheart/universal/tools.json`) so an accepted tool
  is **reused** by later engagements instead of re-searched.

**Measured:** `toncli` was found (GitHub + PyPI), accepted, installed
(`~/.blackheart/venvs/toncli`, 0.0.43) and then **rejected by its own probe** —
its CLI prompts for a `func` path and never answers unattended. The install was
real; the capability is honest about not being usable. `aptos` was installed from
its **verified release** (`aptos-cli-9.7.0`, SHA-256 pinned) and probes `READY`.

**Limit:** the search is *discovery*, not a licence/health audit — it records the
licence the registry reports and the last push date, and the operator's
acceptance remains the decision. A tool the model cannot evaluate (an unlicensed
repo, no release) is proposed as `blocked` with the reason and never installed.

## 2. Adapters — validated, and now drafted from documentation (`PROBE_ONLY`)

**Mission:** "research official technical documentation ... generate an adapter".

**Implemented** (`blackheart/universal/propose.py`, `universal adapters
propose`): the engine reads an environment's documentation, extracts the commands
it shows, derives the tool name and a **real probe** (`<tool> --version`, or
`--help` when the page shows no version command) and writes a **draft**
descriptor that states, by name, what it did *not* model (`inspect`, `execute`,
`reproduce`) and why.

A draft can reach **`PROBE_ONLY`** — "the runtime exists and answers on this
host" — and that is deliberately weaker than `VALIDATED`: a probe-only adapter is
**never registered**, and registration still requires the reference-behaviour
checks that decide whether the runtime behaves as documented.

**Measured:** the TON documentation produced the draft `toncli --version` and the
probe **rejected** it with the tool's own words; a `python3 --version` draft
reached `PROBE_ONLY` and wrote no registry entry.

**Not implemented:** generating an `execute` argv contract from prose. A page
states commands, not a schema; inventing one is the exact failure the factory
exists to prevent. The draft names the missing operations instead.

## 3. Runtimes: three chains have a real replay, four are named as absent

**Implemented** (`blackheart/universal/runtimes.py`, `universal runtimes
status|install`): every chain the layer knows has a `RuntimeSpec` (tool, probe,
replay module, docs). A runtime is `READY` only when its **resolved** binary
answers within the timeout; a binary that hangs or errors is `UNUSABLE` with the
reason; a missing one is `ABSENT` with the install command.

**Measured on this host:** `evm` READY (forge 1.10.1), `move-aptos` READY
(aptos 9.7.0, installed from a verified release during the session), `ton`
UNUSABLE (the CLI prompts), `move-sui`/`starknet-cairo`/`solana`/`stellar`/
`substrate` ABSENT with their docs. Move is replayed for real on a
harness-shaped module (`aptos move test`, REPRODUCED); Solana, TON, Stellar and
Substrate have **no witness replay implemented** and say `NO_REPLAY`.

**Not implemented:** a Solana/TON/Stellar/Substrate witness replay adapter. Each
needs its own harness shape (an Anchor instruction context, a TON message, a
Soroban invocation) and a policy for what "the witness reproduces" means there;
that is the next engine, not a flag.

## 4. The control replay covers Python (executed), Move (executed on a shaped
module) and Cairo (attempted)

**Implemented:** `replay_control` discriminates on Python and Move for real.
**Partial:** a Move module that is not harness-shaped (`new()` plus getters) is
`UNSUPPORTED` with that reason; the engagement stays a **lead**. **Not
implemented:** an invariant judgement over JS/TS state snapshots (the snapshot
exists; the assertion belongs to `relations --execute`), and any Solana/TON/
Stellar/Substrate replay.

## 5. Test coverage: the suite, not the live suites

`pytest tests/ -m "not slow"` is the regression bar and was run in this session
(see `END_TO_END_VALIDATION.md` for the counts). `-m slow`/`-m live`/`-m
network` (real-engine scans, the Foundry PoC job, fork suites) are **not** run by
default; the EVM and Move end-to-end paths in this layer do run their real tools
(`forge test`, `aptos move test`) and are asserted in `tests/test_universal.py`
and `tests/test_universal_runtime.py` under `-m slow`.

## 6. Scope granularity is per asset *and* per function — implemented

An exclusion naming `Contract.function` (or `Module::function`) applies only when
the witness **calls** that function; a whole-contract exclusion still refuses
every witness there. The rule is `run.UniversalRunner._excluded_asset` and is
pinned by `tests/test_universal_persist.py`.

**Remaining limit:** the granularity is the *witness step*, so a function the
witness reaches only through an internal call the model inlined is covered by the
contract-level rule, not the function-level one.

## 7. Record integrity and cross-host transfer — implemented; signing is not

**Implemented:** `universal verify` re-walks the capability hash chain and every
engagement record's content digest; `universal export-store` writes a
deterministic archive plus a per-file SHA-256 manifest; `universal import-store`
refuses a manifest mismatch, an archive whose independently supplied pin does not
match, and an archive member that escapes the root — and then **re-resolves every
tool** the store claims, naming the ones this host still lacks. A record that
says a tool was installed there is provenance, not availability.

Two real defects were found and fixed while building this: a sealed record's
`verify()` could never be true (it hashed the body while `seal()` hashed the
content), so `evolve()` refused every change; and the digest was computed over an
order-dependent serialisation, so a record written with `sort_keys=True` failed
its own verification on re-read.

**Not implemented:** an ML-DSA signature over the record (`blackheart artifact
sign` exists and is not applied here) and a trust root for a transferred store.
An imported store is verified for **integrity**, not for **authenticity**; the
operator supplies the pin (`--sha256`) for that.

## 8. The "one command, any programme" claim has a boundary

The layer accepts a programme it is *given* (bundle or policy URL). It does not
discover programmes (`watch discover`/`recruit` do that), does not file reports,
and does not act on a live target. That boundary is enforced by code, not by
convention: no code path sends a transaction, submits a report or probes a live
endpoint.
