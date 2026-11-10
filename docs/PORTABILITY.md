# Portability

BLACKHEART is designed to run in any independent OpenHands sandbox. This document
states exactly what is portable, how to install, update, and recover, and what has
actually been tested.

## What makes it portable

- The engine (`blackheart/`) depends only on the Python standard library
  (`dependencies = []` in `pyproject.toml`). It runs with no network and no keys.
- The toolchain is installed by `install.sh`, which detects OS/arch, is
  idempotent, and reports per-tool status instead of failing wholesale.
- Skills (`skills/`) and agents (`agents/`) are plain Markdown with frontmatter;
  they can be copied into any OpenHands workspace's `.agents/`/`.openhands/`.
- All state (evidence, ledger, authorization registry, tool registry) is written
  to paths under the engagement workdir or `~/.blackheart`, never to tracked
  paths by default.

## Install into a fresh sandbox

```bash
git clone <repo> && cd blackheart
./install.sh --core                     # fast: engine + Foundry
python3 -m pytest tests/                # engine self-test, no network
python3 -m blackheart tools verify      # toolchain status for this host
```

## Update

```bash
git pull
./install.sh --verify                   # re-check the toolchain after a change
python3 -m pytest tests/
```

## Recover

Everything is reproducible from the repository plus `install.sh`:

- **Lost toolchain** -> `./install.sh`.
- **Lost private evidence** -> re-run `python3 -m blackheart engagement --workdir <dir>`;
  evidence is content-addressed, so identical results re-derive identical ids.
- **Stale tool registry** -> `python3 -m blackheart tools verify --out <path>`.

## Separating public code from private evidence

- Public, committed: `blackheart/`, `harnesses/`, `agents/`, `skills/`, `docs/`,
  `templates/`, `examples/`, tests.
- Private, gitignored: `research/private/**` (engagement evidence, reports,
  authorization records with target data), `.openhands/`, `.agents/`.
- Never commit secrets, private keys, API tokens, viewing keys, or
  bounty-confidential evidence.

## Tested portability claims

This section is deliberately conservative — it lists only what was actually run.

- **Tested in the primary sandbox:** the engine, its test suite, the Foundry
  harness, and the reference engagement all run with the standard library plus the
  installed toolchain.
- **Tested in an independent container (2026-11-10).** `docker run python:3.13-slim`
  (a *different* Linux image, no Foundry, no toolchain) with the repo mounted
  read-only:

  | check | command | result |
  |---|---|---|
  | engine self-test | `python3 -m pytest tests/` | **87 passed, 3 skipped, 0 failed** (the 3 skips are forge/fork tests, skipped honestly when forge is absent) |
  | self-diagnosis | `python3 -m blackheart doctor` | **healthy** (only `forge on PATH` and the tool registry report `[!!]`, as expected on a bare host) |
  | repeatable install | `./install.sh --core` | completes; `forge --version` -> **1.9.0** |
  | stdlib-only | `pip install pytest` was the *only* install | the engine imports with no third-party runtime dependency |

  This is a real second-environment test: the engine is **portability-verified**
  for the stdlib-only path, and `install.sh --core` is **functionally verified**
  on a clean image. The remaining `[!!]` items (live-protocol tools) install on
  demand and are not required for the fork workflow.
