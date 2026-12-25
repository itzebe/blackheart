# Self-improvement: close the gap at the moment the run is blocked

An engagement is blocked in one of two ways: the chain needs a **tool** that is not
installed, or it needs a **model** that does not exist. `blackheart selfimprove`
does both, unattended, and records what it did.

```
blackheart selfimprove <tree>                      # plan only
blackheart selfimprove <tree> --apply --authorized-by <name>
blackheart selfimprove <tree> --apply --authorized-by <name> --allow-remote-installer
```

## The operator's word is the only gate

`apply` refuses without `--authorized-by`. With it, every install and every
scaffold runs without a further question. The one class the toolchain otherwise
holds back — a **remote installer pipe** (`install.sh`, rustup, scarb, aptos, sui) —
needs the same word *plus* `--allow-remote-installer`, and that grant is recorded
as its own ledger event. Nothing else is asked for.

## What it does

1. **Installs** what each detected chain's registry entry names, through the
   repository's own pinned recipes (`toolchain.ensure.ensure_tool`). Success is
   **re-resolution**, never an exit code: a tool the installer "installed" but the
   resolver still cannot find is reported `COULD_NOT`, never `DONE`.
2. **Scaffolds a skill** for every shallow chain (`skills/<lang>-review/SKILL.md`)
   that states the measured status, the language's honest limitation and the next
   action — so the next session starts from the truth instead of re-deriving it.
3. **Writes an acceptance bar** for the missing model
   (`research/private/selfimprove/scaffold/test_<lang>_depth.py`), skipped with the
   reason, and appends the gap to `research/private/selfimprove/backlog.json`.
4. **Records every action** in a hash-chained ledger
   (`research/private/selfimprove/ledger.jsonl`), so what the tool installed on its
   own is auditable later and a deleted entry is detectable.

## What it will not do

* It never runs git, never commits, never merges, never touches a target.
  `tests/test_selfimprove.py` patches `subprocess` to explode and asserts the run
  still succeeds: installation is delegated, so this module cannot grow a shell.
* It never raises a tier. A scaffolded skill is a **plan**; `depth-scan` measures
  the same `SHALLOW` verdict before and after.
* It never installs from a non-standard registry, and never invents a recipe.

The floor (authorized scope, local/forks only, no destructive testing, no
fabricated evidence) is unchanged — see `blackheart restrictions`.
