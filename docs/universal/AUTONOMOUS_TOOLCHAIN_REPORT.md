# Autonomous toolchain

## The rule

A missing capability is a gap, not a stopping point — but installing is a
supply-chain action, so it is bounded:

- **free recipes only**, from the repository's own pinned installers
  (`blackheart/toolchain/provision.py`, `blackheart/engines/toolchain.json`,
  `blackheart/toolchain/ensure.py`);
- **the tool is verified, never the exit code**: success is *re-resolution* by
  `resolve_tool`, so a command that exits zero but leaves the binary unfindable is
  a failure;
- **no remote shell pipes** without explicit consent
  (`BLACKHEART_ALLOW_REMOTE_INSTALLER=1`); `install.sh` is never run implicitly;
- **an isolated venv per Python tool** under `~/.blackheart/venvs/<tool>`, with
  the console scripts linked into `~/.blackheart/bin` so the resolver finds them;
- **no overwrite without a check**: the universal layer records the tool state
  before an install and restores it if the install did not land (see §4).

## What the universal layer does — **implemented, tested**

`blackheart/universal/gaps.py` classifies every requirement the discovery phase
named: `PRESENT`, `LIBRARY`, `MANUAL`, `INSTALLABLE`, `UNAVAILABLE`, `UNKNOWN`.
`blackheart/universal/toolchain.py` (`build`) then:

1. plans through `toolchain.provision.plan_provision` (the exact commands);
2. with `--install-tools` (the operator's consent) runs the pinned recipes;
3. **re-plans and re-resolves** the environment, and decides the status from the
   *fresh* answer;
4. writes `toolchain.json` and a manifest under the store, so the next engagement
   reuses it.

## Measured — a real install

This host started with 27 tools missing (`bandit`, `pip-audit`, `cargo`,
`rustc`, `slither` engines, …). A Python engagement with `--install-tools`:

```
$ python3 -m blackheart universal run --bundle tests/fixtures/universal_bundles/python_token.json \
    --source tests/fixtures/aede_python/vulnerable_token.py \
    --control-source tests/fixtures/aede_python/guarded_token.py --install-tools ...
  gaps         COMPLETED  READY
  provision    INCOMPLETE PARTIAL
$ python3 -c "import json;print(json.load(open('.../toolchain.json'))['installed'])"
['Bandit']
$ which bandit   # resolved from ~/.local/bin after the install
/home/openhands/.local/bin/bandit
```

The `PARTIAL` was itself a defect: the status was decided from the **pre-install**
gap report, so a tool that had just landed still counted as blocking. Fixed —
`build` now re-analyses the gaps after the install ("success is re-resolution"),
and the same command reports `provision COMPLETED READY`.

## Rollback — **implemented, tested**

`ToolchainBuilder.rollback` reads the manifest written before a build and removes
exactly the files the build added.
`tests/test_universal.py::test_rollback_removes_only_what_the_build_added` asserts
a file that predates the build survives, a file outside the install root is never
touched, and only the build's own file is removed. Nothing is "repaired"
silently.

## Partial

- **Install coverage** is the repository's registry. A capability with no pinned
  recipe is `MANUAL` with its documentation link, never a guessed `pip install`.
- **Platform coverage**: Linux (apt/pip/npm/cargo/go). A macOS/Windows recipe is
  not written.
- **Version pinning** is per registry entry; the universal layer does not select
  a version itself.

## Not implemented

- **Searching for a tool that is not in the registry.** The mission asks the
  engine to search for a suitable free tool when a capability is missing. Today
  the answer is `MANUAL` plus the ecosystem's documented tools (from the
  descriptor's `tools` list). There is no web search + licence/maintenance
  evaluation + automatic registration step. This is the largest honest gap in
  the toolchain phase; see `REMAINING_GAPS.md`.
- **Uninstalling** a tool that became incompatible: incompatibility is detected
  and the engagement is blocked with the reason; removal is operator work.
