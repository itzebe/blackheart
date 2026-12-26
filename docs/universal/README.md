# The universal layer — reports

`blackheart/universal/` is the composition layer that turns one bounty-programme
description into a bounded research run, on any ecosystem the repository can
model. It adds no search engine: every phase calls a module that already existed
and keeps that module's verdict.

The ten reports here are the delivery record. Each one separates **implemented**,
**tested**, **partial** and **not implemented**, and every claim names the command
that produced it.

| Report | Answers |
|---|---|
| `UNIVERSAL_INGESTION_BASELINE.md` | what existed before this work, and what the ingestion layer is |
| `UNIVERSAL_TECHNOLOGY_DISCOVERY.md` | how a tree's execution environment is identified without a hardcoded chain ladder |
| `AUTONOMOUS_TOOLCHAIN_REPORT.md` | how a missing tool is found, installed from a pinned free recipe, and re-resolved |
| `DYNAMIC_ADAPTER_FACTORY_REPORT.md` | how an integration is generated, tested against a reference and registered |
| `UNIVERSAL_SEMANTIC_ENGINE_REPORT.md` | the chain-independent representation and its per-ecosystem frontends |
| `AUTONOMOUS_RESEARCH_REPORT.md` | what the research phase runs and what it refuses to claim |
| `END_TO_END_VALIDATION.md` | the acceptance programme (Tests A–G) with real command output |
| `CAPABILITY_REUSE_REPORT.md` | what is reused, keyed by what, and when it is rebuilt |
| `SECURITY_AND_AUTHORIZATION_REPORT.md` | the authorization, scope, isolation and no-external-action boundaries |
| `REMAINING_GAPS.md` | the honest list of what is not there yet |

## The commands

```
python3 -m blackheart universal ingest   --bundle PROGRAMME.json          # normalise a programme
python3 -m blackheart universal discover --source PATH                    # what is this tree?
python3 -m blackheart universal plan     --source PATH                    # technology + tool gaps
python3 -m blackheart universal adapters --dir tests/fixtures/universal_adapters    # build & validate
python3 -m blackheart universal run      --bundle PROGRAMME.json --source PATH \
        [--control-source PATH] [--contract NAME] [--protocol] \
        [--depth N] [--time-budget S] [--install-tools] [--resume]
python3 -m blackheart universal status   --engagement ID
python3 -m blackheart universal verify   [--store DIR] [--base DIR]       # re-walk the chains
python3 -m blackheart universal export-store --out STORE.tar.gz          # portable capability store
python3 -m blackheart universal import-store --archive STORE.tar.gz --store DIR
python3 -m blackheart universal runtimes status [--chain NAME]           # what can execute here
python3 -m blackheart universal runtimes install --chain NAME            # pinned recipe, verified
python3 -m blackheart universal tools search --capability NAME           # web discovery (proposals)
python3 -m blackheart universal tools accept --capability NAME --name T  # the operator decides
python3 -m blackheart universal tools install --capability NAME          # isolated + verified
python3 -m blackheart universal adapters propose --docs FILE_OR_URL --name N [--probe]
```

`run` is the one command the mission asks for: ingest → materialize → discover →
gaps → provision → adapters → semantics → research → verify → report. It is
resumable, one live run per engagement, and it reuses a validated toolchain and a
recorded research artefact when the inputs are unchanged.

## The module map

| File | Role |
|---|---|
| `ingest.py` | programme bundle → `EngagementRecord` (+ authorization) |
| `record.py` | the content-addressed, mergeable engagement record |
| `ecosystems.py`, `ecosystems/*.json` | pluggable environment descriptors |
| `discovery.py` | `TechnologyReport` from a tree |
| `gaps.py` | requirement → `PRESENT`/`INSTALLABLE`/`MANUAL`/… |
| `toolchain.py` | plan, install, re-resolve, roll back, manifest |
| `adapters.py` | descriptor → validated `ExecutionAdapter` (`PROBE_ONLY` never registers) |
| `propose.py` | a draft descriptor read from an environment's documentation |
| `toolsearch.py` | keyless GitHub/PyPI/crates/npm discovery, pinned recipes, proposals |
| `runtimes.py` | per-chain runtime specs: `READY` / `UNUSABLE` / `ABSENT`, replay support |
| `transfer.py` | store verify, export with a manifest, import with re-resolution |
| `harnesses/` | the local reference environment |
| `semantics.py` | the chain-neutral `SemanticGraph` |
| `control.py` | differential replay on the real runtime |
| `run.py` | the orchestration, the lock, the verdict |
| `store.py` | per-engagement and per-store artefacts |
