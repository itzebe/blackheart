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

## Searching for a tool the registry does not know — **implemented (2026-12-26)**

`blackheart/universal/toolsearch.py`, driven by `universal tools search`,
`tools accept`, `tools install` and `universal run --search-tools`.

**Providers.** GitHub code/repository search (`in:name,description`, best-match
order and never "most stars"), PyPI (exact package metadata), crates.io, npm
(the `bin` field separates a CLI from a library) — all keyless — plus a keyed
Tavily/You.com provider that is used when a key is present and reported as
`SOURCE_UNAVAILABLE` when it is not. A failed provider is an error with its
reason, never an empty success.

**Selection.** A hit qualifies only when the capability's own word is in the
tool's *name*, or when its description carries the word **and** the kind of tool.
That rule exists because a bare "ton" search returned a typing-practice site that
advertises "a ton of features", and because a repository that merely *mentions*
the chain is not the chain's tool.

**Recipe.** The provider's own metadata pins it: `pip`/`npm` with an exact
version, `release` with a SHA-256. A candidate with no pinned version is carried
as `blocked` with that reason and is **not installable**; a `shell` recipe (a
pipe into `bash`) is refused by name.

**Acceptance.** The gap report only *proposes* (`GapReport.searchable`,
`gaps.needs_search`). `tools accept` records the operator's choice in an overlay
registry at `~/.blackheart/universal/tools.json`, and `tools install` performs it
through the same isolated builder — virtualenv, SHA-256, `find_spec` verification,
rollback on failure — as everything else. A later engagement finds it in the
overlay and does not search again.

**Measured (real network, this host).**

```
$ python3 -m blackheart universal tools search --capability toncli
capability toncli: OK (5 candidate(s))
  provider github: OK -- 23 hit(s)
  provider crates: OK -- 2 hit(s)
  provider npm: OK -- 0 hit(s)
  provider tavily: ERROR -- TAVILY_API_KEY is not set

toncli 0.0.43  [PROPOSED/UNKNOWN]  licence: Apache-2.0
  recipe: pip install toncli==0.0.43
  repo:   https://github.com/disintar/toncli
```

The install ran for real; the capability was then **rejected by its own probe**,
because the TON CLI prompts on first run. `universal runtimes status` reports it
`UNUSABLE` with the tool's own words. A search that ends in an unusable tool is a
correct result, not a failure to hide.

`aptos` was installed through the pinned **release** recipe (SHA-256 verified) and
probes `READY` (`aptos 9.7.0`), which is what made the Move replay real.

**Partial / limits.**
- The "evaluate maintenance, provenance and licence" step records what the
  registry reports (licence, last push, archived flag) and lets the operator
  decide. It does not score a project.
- Only Linux recipes are written; a shell-pipe installer is never used.

## Not implemented

- **Uninstalling** a tool that became incompatible: incompatibility is detected
  and the engagement is blocked with the reason; removal is operator work.
- **Repairing a broken venv in place**: a failed re-verify is reported with the
  rollback path, and the fix is a reinstall, not a patch.
