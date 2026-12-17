---
name: toolchain-autoprovision
description: >
  Provision the verified toolchain a target's stack needs before any engine runs,
  through the repository's own pinned installers. Plans the tools from the
  detected languages, installs only the missing ones through a pinned / official
  recipe, and reports installed versus could-not-install fail-closed. Use after a
  tree is ingested or before a hunt, campaign or pipeline on an unfamiliar stack,
  and whenever `compat check` reports a missing tool.
triggers:
  - install tools
  - provision toolchain
  - missing tool
  - toolchain setup
  - install the toolchain
  - tool not found
  - set up the stack
---

# Toolchain auto-provisioning

The doctrine is language-aware: no engine runs before the stack is identified and
each tool's compatibility is verified. This skill is the *install* half of that
rule — the plan comes from the registry, the install comes from the repository's
own pinned recipe, and the report says exactly what landed.

## What it does

`blackheart ingest <path> --provision` plans the tools the detected stack needs.
`--install-tools` also installs the missing ones. The logic lives in one place,
`blackheart/toolchain/autoprovision.py`:

- `blackheart.toolchain.detect.detect_stack` identifies the languages;
- `blackheart.toolchain.resolve_language` maps each language to its registered
  tools (`NativeTool`), never a guessed list;
- `blackheart.toolchain.provision.plan_provision` checks presence through the
  repository's resolver (`resolve_tool`, not the shell `PATH`) and names what is
  missing;
- `autoprovision.provision` installs only the missing tools, then re-plans.

## The installer boundary (non-negotiable)

A tool maps to exactly one of these, and nothing else:

- **the repository's pinned engine installer** — `python3 -m blackheart engines
  bootstrap` — for Foundry, solc, Slither, Echidna, Medusa and Halmos;
- **an official package manager** recorded in `PROVISION_SPECS`
  (`pip` / `cargo` / `go` / `npm`);
- **the repository's own `install.sh`** for an `apt`/scanner tool, and only with
  `allow_repo_installer=True` (it runs remote installers and may need elevation).

A `manual` tool (no safe recipe) is reported with its official docs and never
run. A raw `curl | bash` from an unverified URL is never used.

## The honesty rule

The report is fail-closed. `status` is `READY` only when every binary-checkable
tool is present **after** the attempt. A command that exits zero but whose tool
the resolver still cannot find is **not** installed; it is reported under
`failed`. A missing *library* is the project's own dependency: it is reported,
never gated on. `BLOCKED` means a detected language has no verified toolchain —
stop and add the registry entry, never guess a tool.

## Use it

```
python3 -m blackheart ingest <path> --provision            # plan only
python3 -m blackheart ingest <path> --install-tools        # plan + install
python3 -m blackheart tools provision --source <path> --install   # the same plan, standalone
```

Read the stderr block: `present`, `installed`, `could not install`, `manual`,
`still missing`. If anything is `still missing`, the stack is not ready for the
engine that needs it — say so and do not run the engine as if it were.
