---
name: cloud-execution
description: Run BLACKHEART's work on the persistent InstaBox machine instead of the chat's sandbox. Use when starting any task in this repository, when a heavy command (pipeline, mission, hunt, campaign, drive, crew, solve, recruit, autonomy, fuzz, loop) is refused with "runs its work on the InstaBox machine", when a long search needs the box's CPU, or when artifacts must be fetched back and verified.
---

# Cloud execution: the work runs on the machine

This repository declares cloud execution in `.blackheart-cloud.json`
(`{"machine": "jonathan", "require": "when_credentialed"}`). A chat has the
InstaBox credential injected; CI does not. The declaration is therefore
mandatory in a chat and inert in CI, from the same file.

## The rule in one line

Write `blackheart cloud session -- blackheart <command>` where you would have
written `blackheart <command>`.

## Sequence

1. **Check the policy.** `blackheart cloud policy` prints the declaration, the
   resolved requirement and whether this process is already a session.
2. **Make the machine ready.** `blackheart cloud lifecycle` (the barrier:
   discover, start or resume, wait, verify with a real remote command). It is
   idempotent and shared across workers.
2b. **Give it its toolchain.** `blackheart cloud provision --plan` says what the
   machine lacks; `blackheart cloud provision` installs it — one engine per call
   (`engines bootstrap --engine NAME`), the missing scanners in batches, then a
   verify pass, because one exec call is capped at 600 s and a single "install
   everything" would be cut off half way. `READY` only when nothing is missing;
   a tool that did not land is named. A `READY` run writes a marker on the
   machine, so `cloud session --provision` re-verifies in seconds instead of
   reinstalling. A run without its engines ends `INCOMPLETE` for a reason that is
   not the target's.
3. **Run the work there.**

       blackheart cloud session --engagement e1 -- \
         'python3 -m blackheart pipeline --source tests/fixtures/solvency --contract VulnerableBank'

   The session runs the barrier, syncs the working tree (5,614 files / 57.6 MB in
   ~14 s), runs the command with the tree on `PYTHONPATH` and the machine's own
   `python3`, and prints the exit code.
4. **Fetch what it produced.** `--artifact REMOTE[:NAME]` (repeatable) downloads
   and verifies each SHA-256:

       blackheart cloud session --engagement e1 \
         --artifact '/data/home/.blackheart/engagements/e1/repo/report.json:report.json' \
         -- 'python3 -m blackheart pipeline ... --json > report.json'

5. **A long run is detached, not cut off.** The exec API stops at 600 s, so a
   search that legitimately takes longer is started in the background and read
   afterwards — never left to a transport timeout that looks like a crash:

       blackheart cloud session --engagement e1 --detach -- \
         'python3 -m blackheart hunt --source . --json > hunt.json'
       blackheart cloud session --engagement e1 --status   # RUNNING, or its exit code

## What not to do

- **Do not work around the refusal.** If a heavy command exits 2 with
  "runs its work on the InstaBox machine", the answer is the session command, not
  `BLACKHEART_ALLOW_LOCAL=1`. That flag is the operator's word for one local run;
  it is not the agent's decision to make.
- **Do not send the credential.** The session's remote environment carries no
  key, and a nested `blackheart cloud` call inside a session fails closed with
  "no InstaBox credential". That is correct: the machine runs the work, it does
  not reach back out.
- **Do not claim the artifact came back if it did not.** A session's writes stay
  on the machine until fetched; `verified=True` is the proof, and an unverified
  fetch is a failure, not a result.

## Honest limits

- The sync is a copy of the working tree, not a git clone: `.git`, the private
  `research/` store, `vendor/`, virtualenvs and caches stay behind, and a tree
  over 128 MiB is refused rather than truncated.
- The machine must have `python3` (BLACKHEART is stdlib-only, so that is enough)
  and, for the engines and scanners, its toolchain provisioned.
- Provisioning installs through the repository's pinned recipes; a tool whose
  only recipe is an official shell installer needs `--allow-remote-installer`,
  which is a supply-chain action and the operator's call. A pinned tool the
  repository cannot install itself (`forge`, managed by `foundryup`) is reported
  off-pin with the remedy, not pretended fixed.
- A command that writes to the findings or evidence store writes it *on the
  machine*; fetch the artifact, or run the store-writing step locally with the
  operator's word.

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
