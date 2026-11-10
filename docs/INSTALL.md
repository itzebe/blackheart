# Installation, update and uninstall

## Requirements

- Linux or macOS, `bash`, `git`, `curl` or `wget`, `python3` (3.10+), `jq`.
- `sudo` for two optional things only: `nmap` via apt, and the system profile block. Everything
  else installs into your home directory — **no root required**.
- Network access to GitHub releases and PyPI.

## Install

```bash
git clone https://github.com/itzebe/blackheart.git
cd blackheart
./install.sh
source ~/.bashrc
blackheart doctor
```

### What it does

| Step | Action | Location |
|------|--------|----------|
| 1 | Copy payload | `~/.blackheart/{skills,agents,policy,registry,scripts,bin,docs,config}` |
| 2 | Symlink skills | `~/.openhands/skills/<name>` → `~/.blackheart/skills/<name>` |
| 2 | Symlink agents | `~/.openhands/agents/<name>.md` → `~/.blackheart/agents/<name>.md` |
| 3 | Install CLI | `~/.blackheart/bin/blackheart` + link in `~/.local/bin` or `/usr/local/bin` |
| 4 | Profile block | appends to `~/.bashrc` and `~/.profile`; `/etc/profile.d/blackheart.sh` if sudo |
| 5 | `AGENTS.md` | `~/.blackheart/AGENTS.md` (layout notes for any agent) |
| 6 | Toolchain | `~/.blackheart/bin` + `~/.blackheart/venv` |

### Options

| Flag | Effect |
|------|--------|
| `--project` | install skills/agents into this repo's `.openhands/` (repo-local) |
| `--no-tools` | skills, agents and CLI only |
| `--tools-only` | refresh the toolchain only |
| `--link` | symlink the repo instead of copying (development) |
| `--yes` | non-interactive |

### Environment variables

| Variable | Default | Meaning |
|----------|---------|---------|
| `BLACKHEART_HOME` | `~/.blackheart` | toolkit home |
| `GITHUB_TOKEN` | unset | optional; raises GitHub release download rate limit |

## Update

```bash
./update.sh              # git pull (if a checkout) + reinstall + toolchain
./update.sh --no-tools   # skills/agents/CLI only
```

## Uninstall

```bash
./uninstall.sh --dry-run   # show exactly what would be removed
./uninstall.sh             # remove BLACKHEART-managed files
./uninstall.sh --purge     # also remove the whole BLACKHEART_HOME
```

`uninstall.sh` removes **only** what the install manifest recorded: the skills/agents symlinks,
the CLI link, installed binaries, the profile blocks, and the payload directories. It never
touches unrelated files, never deletes `research/private/` (your evidence), and deliberately
leaves system packages (`nmap`) in place — remove those yourself if you want.

## Portability

Nothing is bound to a sandbox, conversation, fixed home path or machine. To move to a new
environment: `git clone … && ./install.sh`. To install under a different prefix:

```bash
BLACKHEART_HOME=/opt/bh ./install.sh
```

See [`PORTABILITY.md`](PORTABILITY.md).

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `blackheart: command not found` | `source ~/.bashrc` or use `~/.blackheart/bin/blackheart` |
| skills/agents not discovered | confirm `~/.openhands/skills` and `~/.openhands/agents` contain the symlinks (`blackheart doctor`) |
| a tool is MISSING | `./install.sh --tools-only` then `blackheart tools check` |
| download rate-limited | set `GITHUB_TOKEN` and re-run |
| `slither` can't find `solc` | `solc-select install 0.8.20 && solc-select use 0.8.20` |
