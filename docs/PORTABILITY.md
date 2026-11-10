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

- **Tested here:** the engine, its 60-test suite, the Foundry harness, and the
  reference engagement all run in this sandbox with the standard library plus the
  installed toolchain.
- **Not yet tested here:** a full `./install.sh` run on a *second, independent*
  sandbox. Until that is done, the installer is "designed to be portable and
  syntax-verified", not "portability-verified". Treat this as an open item (see
  `docs/RESEARCH_LOG.md`).
