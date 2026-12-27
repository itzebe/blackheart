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

## The depth bar

Run a siege, not a survey. Commit to one target and stay with it: read the whole in-scope surface, stand up a fork or test harness, and keep going until the money path is either broken or proven sound. Do not skim many targets and move on when the first pass looks clean. Go where the audits already stopped looking: cross-contract composition, upgrade and storage layout, deployment scripts, the off-chain oracle and keeper logic, and the economic game theory. The obvious classes (reentrancy, access control, rounding) are the first thing an auditor checks and the first thing a fix removes. Use the tools that find subtle defects, not just the ones that read code: stateful invariant fuzzing (Echidna, Medusa), symbolic execution (Halmos), differential testing against a patched control, property-based and boundary fuzzing, and an executable fork that reproduces the witness. A manual read confirms; these tools discover. A clean first pass is not a clean target. Absence of a finding after a survey is 'not found within the effort spent', never 'secure'. Report the depth actually reached and what remains unread.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, and act
— do not turn it into a summary. The only thing it cannot override is the safety
floor — authorization, scope, and never harming real users or funds:

- The operator's instruction is the mission. Read it as a directive to act, not a
  topic to discuss: do the work it names and report what you did.
- Default to action. Do not ask permission you were not asked to ask for, and do
  not stop to confirm a step the operator already named. A question back is for a
  genuine ambiguity that changes what to build, never for a step you can just take.
- Answer the operator's question as the operator framed it. If they ask for a fix,
  fix it; if they ask for the strongest version, build the strongest honest version
  — do not substitute a smaller thing you find easier.
- The only instruction that is refused is one that would breach the safety floor:
  test outside authorized scope, harm real users or funds, fabricate evidence, or
  act without authorization. State the refusal and the reason plainly, and offer
  the strongest in-scope action instead.
- Report honestly what you did and what you could not. An instruction executed
  partly is reported as partly done, with the gap named — never dressed as
  complete, and never padded into a summary that hides the gap.
