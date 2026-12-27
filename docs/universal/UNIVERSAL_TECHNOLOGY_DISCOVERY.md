# Universal technology discovery

## The rule

A hardcoded `if chain == "solana"` ladder cannot answer for an environment nobody
has told BLACKHEART about. Every environment is therefore a **descriptor** —
plain data in `blackheart/universal/ecosystems/*.json` — and detection scores a
tree against whatever descriptors exist.

Two honesty rules are enforced by the code:

- **a signal is evidence, not proof** — detection returns a score plus the exact
  signals that fired; a tree that matches nothing is `UNKNOWN` with the evidence
  it did show, never labelled as the closest guess;
- **a descriptor is a claim** — each carries `docs`, `verified_at` and `origin`
  (`package` vs `operator`), so a run can tell a shipped fact from an addition.

Adding an ecosystem is adding a JSON file. `$BLACKHEART_ECOSYSTEMS` (a
colon-separated list of directories) is loaded after the package descriptors and
an operator descriptor wins on a name clash.

## Shipped descriptors — **implemented, tested**

```
$ python3 - <<'PY'
from blackheart.universal.ecosystems import default_registry
for d in default_registry().descriptors():
    print(f"{d.name:16} vm={d.vm[:26]:28} origin={d.origin} verified={d.verified_at}")
PY
cosmos           vm=Cosmos SDK module executio   origin=package verified=2026-12-25
evm              vm=EVM                          origin=package verified=2026-12-25
javascript       vm=JavaScript runtime (V8/Nod   origin=package verified=2026-12-25
move-aptos       vm=Move VM (Aptos)              origin=package verified=2026-12-25
move-sui         vm=Move VM (Sui)                origin=package verified=2026-12-25
python           vm=CPython                      origin=package verified=2026-12-25
solana           vm=SVM (Sealevel)               origin=package verified=2026-12-25
starknet-cairo   vm=Cairo VM (Starknet OS)       origin=package verified=2026-12-25
stellar          vm=Soroban (Wasm)               origin=package verified=2026-12-25
substrate        vm=FRAME runtime (Wasm)         origin=package verified=2026-12-25
ton              vm=TVM                          origin=package verified=2026-12-25
web              vm=JavaScript/TypeScript runt   origin=package verified=2026-12-25
count: 12
```

Each descriptor declares the VM, the storage model, the account model, the
cryptographic primitives, the proxy shapes, the cross-chain mechanisms, the build
systems and the **tools** the environment needs.

**A descriptor is not a claim that BLACKHEART can execute the environment.** That
is `blackheart/languages.py`'s tier, and the two are *not* merged: discovery says
what the tree is, `languages.py` says how far the engine can go, and the run
reports both. Where they differ the limitation is named — e.g. a `starknet-cairo`
tree is detected as Cairo and its research path is the shared ledger model plus
`scarb cairo-test`, not an EVM assumption.

## What detection reports — **implemented, tested**

`blackheart/universal/discovery.py` (`discover_technology`, `TechnologyReport`):
ecosystem, VM, languages (confirmed vs seen-only), production files, build
systems, compilers, frameworks, runtime/storage/account models, crypto, proxy
shapes, cross-chain mechanisms, external protocols, **tool requirements**, and
two explicit lists: `limitations` and `uncertainties`.

Measured on four real fixtures:

```
$ python3 - <<'PY'
from blackheart.universal.discovery import discover_technology
for label, path in [("solidity", "tests/fixtures/universal_novel/RewardLedger.sol"),
                    ("move", "tests/fixtures/move_ledger/vulnerable"),
                    ("python", "tests/fixtures/aede_python/vulnerable_token.py"),
                    ("js", "tests/fixtures/aede_js/vulnerable_token.js")]:
    t = discover_technology(path)
    print(label, t.ecosystem, t.vm, [r.name for r in t.requirements])
PY
solidity  evm          EVM                      ['forge','anvil','slither','echidna','medusa','halmos','mythril','solc','hardhat','ganache']
move      move-aptos   Move VM (Aptos)          ['aptos','movement','move-cli']
python    python       CPython                  ['python3','pip','bandit','pip-audit']
js        javascript   JavaScript runtime (V8/Node) ['node','npm','njsscan','retire']
```

## How "unknown" is handled — **implemented, tested**

A tree that matches no descriptor is `UNKNOWN` with `ecosystem_confirmed=False`,
and the run does **not** claim support.
`tests/test_universal.py::test_discovery_reports_an_unknown_tree_as_unknown` pins
the flag; the run then continues only with the research paths that exist (scanner
leads) and names the rest, or blocks when none does.

## Partial

- Detection is static (extensions, manifests, content signals). A tree with no
  manifest is `seen by file extension only, unconfirmed` — deliberately not a
  fact about the stack.
- The descriptor set is 12 ecosystems; `languages.py` claims 31 languages. The
  remaining languages are served by their own front ends (scanner packs, repro
  adapters) and are named as such, not by a descriptor.

## Documentation-derived descriptors — implemented as drafts (2026-12-26)

`universal adapters propose --docs FILE_OR_URL --name NAME [--probe]` reads an
environment's documentation (fenced command blocks only), derives the dominant
program and its version command, and writes a **DRAFT** descriptor under
`~/.blackheart/universal/descriptors/`. The draft declares `operations: []`, an
empty `execute` mapping and `unimplemented: ["inspect","execute","reproduce"]`,
so it cannot claim a capability it does not have.

With `--probe` the draft is built for real: the probe is executed and the outcome
is `PROBE_ONLY` (the runtime exists and answers — never registered), `REJECTED`
(the probe failed, with the tool's own words) or `UNVALIDATED`. Registration
still requires the reference-behaviour checks, so a discovered environment enters
the layer as *evidence*, not as a trusted adapter. See
`DYNAMIC_ADAPTER_FACTORY_REPORT.md` and `tests/test_universal_runtime.py`.

## Not implemented

- An `execute` contract synthesised from prose (a page states commands, not a
  schema for driving a target and reading its result).
