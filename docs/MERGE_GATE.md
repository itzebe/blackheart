# The unattended chain

A change should reach `main` without a person in the loop, and without the loop
ever lowering the bar. Three steps had to become mechanical, and only the middle
one was:

| step | before | now |
|---|---|---|
| **open** | an operator or an agent remembered to open a pull request | `auto-pr.yml` opens it from the branch's own head commit |
| **merge** | a human added an `automerge` label before the gate would act | the label is gone; `ci` on the pull request's own head is the gate |
| **rescue** | a red `main` waited for a person, and every later PR inherited the failure | `rescue-main.yml` re-runs once, then reverts the commit that broke it |

The decision logic is `blackheart/mergegate.py`, not YAML, because a shell
script cannot be unit-tested and this repository does not ship gates it cannot
test. `tests/test_mergegate.py` drives every branch of it over a recorded `gh`
and `git` transcript.

## Open

A push to any branch other than `main` gives that branch a pull request: the
first line of the head commit is the title, the rest is the body. A commit
message containing `[no-pr]` keeps a branch out of the queue, and `dependabot/*`
opens its own.

**Every push is gated, not only the one that opened the pull request.** A run
started with `GITHUB_TOKEN` raises no `pull_request` event -- GitHub suppresses
the events its own token causes -- so a run only exists when it is started by
name, which is why `ci.yml` accepts `workflow_dispatch`. The dispatch is keyed to
the **head commit**, so it happens for the opening *and* for every later push: a
second push used to open nothing and start nothing, so its head waited for a run
that would never exist. Measured on this repository, two pull requests sat
"pending forever" until `gh workflow run ci --ref BRANCH` was typed by hand. A
head that already has a run is left alone, so a re-run of `auto-pr` cannot spend
the CI twice on one commit, and a dispatch that fails is a `REFUSE` -- a gate
that cannot run must never read as a gate that passed.

**A gate runs to the end of the file.** In `ci.yml` every gate after the install
carries `if: !cancelled() && steps.install.outcome == 'success'`, so a red lint
step no longer ends the job: mypy, the suite, differential, grounding, coverage
and doctor still execute and still report. A single `Gate summary` step then
writes every gate and its outcome to the job summary, and names the ones that
failed. This was measured the hard way: nine merges landed while the workflow
stopped at ruff, so six real test failures sat behind it unseen.

## Merge

A pull request merges itself when all of these hold:

- it is open, not a draft, and its head is a branch in **this** repository --
  a fork is refused outright, because its author never had push access here and
  its green run is evidence about a tree this repository does not own;
- it carries no `no-automerge` label (the operator's veto; the label that
  *granted* merging is gone, since it added a human step without adding a check);
- it carries no finding, evidence or submission artifact -- those decisions stay
  human because the evidence and bounty gates exist so that they are not
  automatic;
- `ci` on the pull request's **own head** concluded successfully, and the merge
  names that head, so a commit pushed after the run finished is not merged by
  the run that checked the older one.

The gate fires on `pull_request` *and* on `workflow_run`. The second trigger is
what makes a bot-opened pull request mergeable at all: no `pull_request` event
is raised for it, so the gate learns about the finished run from `workflow_run`.

**A refusal reaches the person who has to act on it.** The reason used to live
only in the workflow log, so an instruction only a person can carry out -- "the
pull request is a draft; mark it ready, and it merges itself" -- was invisible in
the place that person looks. The gate now writes its `WAIT` or `REFUSE` reason as
a comment on the pull request itself, once: a marker identifies the gate's own
comment, because the sweep runs every ten minutes and a comment storm is its own
defect. It is a comment and not an action on purpose -- marking a draft ready
would override a signal its author set deliberately.

Every workflow checks out the **default branch**, never the pull request head: a
workflow holding a write token must not execute the tree it is deciding about.

## Rescue

`ci` failed on `main`. The workflow that merged the change is the one that has to
answer for it:

1. **Re-run once.** A flake is not a breakage, and reverting a good commit over a
   flake is a worse outcome than waiting one cycle.
2. **Revert, do not patch.** If it fails again *and the parent commit's `ci` was
   green*, the commit is reverted. A machine may restore the last known-good
   state; it may not invent a fix to a defect it does not understand.
3. **Escalate everything else.** A parent that was already red, a rescue that
   already exists for this head, a re-run that cannot be started, or a `main`
   that moved past the failing commit: each is reported with its reason instead
   of acted on. A machine that keeps reverting can walk `main` back through a
   week of work, and that is a worse failure than a red build.

The revert travels as its own pull request (`rescue/revert-<sha>`), so it passes
the same gate as any other change: it merges itself when `ci` on its own head is
green. Re-land the original change with the failure fixed.

## Which commit is reverted

`main` keeps moving while a red run is still finishing -- other changes merge
behind the one that broke it -- so the head is usually *not* the commit that
owns the verdict. Reverting the head would revert a change that did nothing and
leave the breakage in place: a revert that looks like a repair and is not one.

`attribute_failure` walks back from the head and returns the newest commit whose
own `ci` failed while **its parent's** was green. That green-to-red boundary is
the only attribution a machine may act on, and it is the commit that is
reverted. The rescue branch is cut from the head, not from the culprit, so its
diff carries only the culprit's revert and not every commit after it.

A commit with **no run at all** is not evidence of green, so it is walked past:
every change the gate merged before it dispatched its own verifying run has no
`ci` run for its merge commit, and on this repository the nearest recorded green
sat nine commits back. The window is 20 commits for that reason -- a shallower
one escalated on a breakage it could attribute perfectly well, measured. A
history that is red all the way back past the window has no boundary, so nothing
is reverted and the run escalates with that sentence: a machine that keeps
reverting is a machine that can walk `main` back through a week of work.

The failing run need not be the head's own: a run that is still finishing when
another change lands belongs to an ancestor, and that is still `main`'s
failure. `on_history` checks the failing run against the default branch's own
history; a red *pull request* runs the rescue too, and the gate answers `NOOP`
because that run is not on `main`.

**A re-run is a completion too.** The rescue re-runs the failed jobs once, and
that re-run's own completion is a `workflow_run` that fires the rescue again --
measured on this repository: a red `main` produced six rescue runs in six
minutes, each re-running the failed run. The run's `attempt` is what stops it:
the rescue re-runs only when `attempt` is 1, so a re-run that fails again is the
verdict and goes straight to attribution. Without that rule the machine spends
its day re-running its own re-runs.

**A dropped event is not a stop.** GitHub drops `workflow_run` events under load,
and a pull request whose completion was dropped waits forever -- measured on this
repository: a green pull request sat unmerged for over an hour because the only
gate run for its completion answered *"ci on this head is in progress"* and no
second event ever arrived. `auto-merge` also runs on a ten-minute schedule, and
`mergegate sweep` re-asks every open pull request created in the last six hours
(merging at most five per run), so the chain does not depend on every event
arriving. Older pull requests are reported and left alone: a dropped event is a
problem of the last few hours, and re-asking a month-old green pull request would
merge a dependency bump nobody is watching.

The workflow filters on the conclusion only, and the gate decides the rest.
Measured: `rescue-main`'s branch filter (`workflow_run.head_branch == 'main'`)
skipped **every** failure it existed for, because a dispatched `ci` run carries
no `head_branch` in the event payload -- so the rescue never ran at all. An
event filter is a guess about a payload; the gate is the thing that knows.

## Why a revert and not a repair

A repair requires understanding the defect, and a workflow has none. It also
requires editing code the failing run did not verify -- the exact thing the merge
gate exists to prevent. A revert is the one action that is always safe: it
returns `main` to a state whose `ci` is known to have passed, and it leaves the
change in the history for a person to fix. That is why the rescue is a *rollback*
with an attribution rule, not an autopilot that edits source.

## Reading the state

```
blackheart mergegate status  --repo OWNER/NAME
blackheart mergegate decide  --repo OWNER/NAME --pr N            # dry run
blackheart mergegate decide  --repo OWNER/NAME --pr N --apply    # merge if green
blackheart mergegate open-pr --repo OWNER/NAME --branch BRANCH   # dry run
blackheart mergegate rescue  --repo OWNER/NAME                   # dry run
```

Exit codes are the gate's own vocabulary: `0` merged, opened, reverted or
nothing to do; `1` refused; `3` waiting for a run that has not finished.

## What this does not do

- It does not open pull requests for a branch pushed by `GITHUB_TOKEN` (a
  workflow's own push raises no event); the branch that needs a pull request is
  pushed by a person or an agent.
- It does not repair code. A rescue restores the last known-good state and hands
  the defect back.
- It does not decide whether a finding is real. A change that carries evidence
  is refused by the gate and stays a human decision, always.
- It does not protect `main` from a change that is wrong *and* green. A test
  suite is the only thing that catches that, and the gate trusts it.
- It cannot gate the pull request that introduces it. Every workflow checks out
  the default branch, so the gate that runs is the one already on `main`; a pull
  request adding the gate is refused with that sentence and merged by hand,
  once. After it lands, nothing needs a person.
- It cannot open a pull request at all until one repository setting is on:
  **Settings → Actions → General → Workflow permissions → "Allow GitHub Actions
  to create and approve pull requests"**. GitHub answers `GraphQL: GitHub Actions
  is not permitted to create and approve pull requests` otherwise, and
  `auto-pr` fails closed with that sentence. The setting is read and set only by
  a repository administrator; no token the workflows hold can change it.

## The merge verifies itself

A merge performed with `GITHUB_TOKEN` raises **no `push` event** -- GitHub
suppresses the events its own token causes -- so the merged result would never be
verified on the default branch. Measured: a pull request merged at 07:03 had no
`ci` run for its merge commit at all, so a change that was green on its pull
request could redden `main` and nothing would notice until the next person
pushed.

The gate therefore starts that run itself when it is the one that merged
(`gh workflow run ci --ref <default branch>`), and `rescue-main` is already
listening for the result. `--out FILE` records the decision so the two events a
pull request raises (its own, and the `workflow_run` that follows its `ci`)
cannot start two runs for one merge.
