# Dynamic adapter factory

## What an adapter is here

An adapter is a **declarative descriptor**: the argv templates that start a local
execution environment, the reference checks that prove it works, the capability
declarations and the limitations. `blackheart/universal/adapters.py`
(`AdapterDescriptor`, `GeneratedAdapter`, `AdapterFactory`,
`AdapterBuildResult`, `load_descriptors`) turns a descriptor into an
`ExecutionAdapter` and refuses to register it until the reference checks pass.

The reason for a descriptor rather than generated Python: an adapter's *behaviour*
is a command line plus its output contract. Generating free-form code and trusting
it because it compiles is exactly the failure the mission warns about.

## The lifecycle — **implemented, tested**

```
DISCOVERED → BUILT → VALIDATED → REGISTERED
                     ↘ REJECTED (with the failing reference check)
```

- `BUILT` means the descriptor parsed and its argv rendered; nothing is trusted.
- `VALIDATED` requires every reference check to pass **against a known reference
  behaviour** — for the local ledger harness, a deposit/withdraw cycle on a
  reference implementation whose answer is known in advance.
- `REGISTERED` is the only state the runner will use, and the registry record
  carries the checks, their output and the limitations.

Measured on the shipped descriptor (`tests/fixtures/universal_adapters/local_ledger.json`,
which drives `blackheart/universal/harnesses/ledger_harness.py`):

```
$ python3 -m blackheart universal adapters \
    --dir tests/fixtures/universal_adapters --store /tmp/bhad3 --run-tests
adapter local-ledger: VALIDATED (registered)
  [PASS] guarded-transfer-debits-the-sender
  [PASS] guarded-transfer-rejects-an-overdraft
  [PASS] vulnerable-transfer-breaks-conservation
$ python3 -m blackheart universal adapters \
    --dir tests/fixtures/universal_adapters --store /tmp/bhad3 --run-tests
adapter local-ledger: REUSED (registered)
  [PASS] ...
```

The three reference checks are the point: the vulnerable transfer breaks
conservation, the guarded transfer debits the sender, and the guarded transfer
rejects an overdraft. A descriptor whose reference expectation is wrong is
`REJECTED` with the failing check recorded
(`test_an_adapter_whose_reference_behaviour_is_wrong_is_rejected`).

**Reuse.** `AdapterFactory.remember` writes `<store>/adapters/registry.json` keyed
by the descriptor's digest; a later build whose descriptor still matches, on a
host where the adapter still probes `READY`, is `REUSED` with the recorded checks
and the record it came from — no re-validation, but the liveness probe cannot be
skipped (`test_a_validated_adapter_is_reused_on_the_next_build`). A changed
descriptor is validated again.

## The shipped reference adapter — **implemented, tested**

`blackheart/universal/harnesses/ledger_harness.py` is a small, dependency-free
ledger with a deliberate double-credit defect, exposed through the same
`ExecutionAdapter` interface. It exists so the factory has a real environment to
validate against on a host with no chain toolchain, and so the adapter lifecycle
is tested without mocks.

## Partial

- **Capability declarations** are a fixed vocabulary (`run`, `trace`, `state`,
  `deploy`, `metadata`) plus free-text limitations; a capability the descriptor
  does not declare is refused at use, not assumed.
- **Descriptor sources** are the package and the operator's directories; the
  factory does not *write* a descriptor from documentation. Writing one is the
  documented operator step (`blackheart/universal/ecosystems/*.json` and
  `tests/fixtures/universal_adapters/local_ledger.json` are the templates).

## Documentation-derived drafts — fixed, implemented (2026-12-26)

`blackheart/universal/propose.py`, driven by `universal adapters propose`.

The fixed part is the *observation*: the engine reads an environment's
documentation (`--docs FILE_OR_HRRP`, or `--url` through the network seam), keeps
only fenced code blocks (a fenced block is what a page shows as a command), drops
pipes, redirects and sudo, groups the lines by program name, and picks the
dominant program. Its `--version`/`version` line becomes the probe; failing that,
`--help`. A page with no command raises `no runnable command in <doc>`, so a
prose page cannot produce a "tool" called `This`.

The result is a **DRAFT** descriptor with an explicit, named shape:

* `operations: []` and `execute: {}` — no operation is claimed to be executable;
* `unimplemented: ["inspect", "execute", "reproduce"]` and a `limitations` entry
  that says so in words;
* `status: "DRAFT"`, `evidence_tier: "static-only"`.

A draft is validated as far as its own claims allow: `AdapterFactory.build(...,
allow_probe_only=True)` runs the probe for real and returns

* `REJECTED` (with `failed_check == "probe"`) when the runtime does not answer —
  the TON CLI's first-run prompt is exactly this;
* `PROBE_ONLY` when it answers: "the runtime exists on this host", deliberately
  weaker than `VALIDATED`, and **never registered**;
* `UNVALIDATED` when probe-only is not allowed.

Registration still requires the reference-behaviour checks, so a draft cannot
become a trusted capability by existing.

## Not implemented

- **An `execute` argv contract generated from prose.** A documentation page
  states commands, not a schema for driving a target and reading its result.
  Inventing one is the failure this factory exists to prevent; the draft names
  the missing operations (`unimplemented`) instead, and the probe-only status is
  the honest ceiling until a human (or a reference implementation) supplies the
  contract.
- **A second real-chain adapter** beyond EVM (forge/anvil, via the existing
  pipeline) and Move (`aptos move test`, via `repro/move.py`). Those two are
  first-class engines already; the factory is exercised with the local harness.
