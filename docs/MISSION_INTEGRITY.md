# Mission Integrity Controller

A persistent record of the operator's assignment, and the guard that keeps every
other activity subordinate to it. It answers one question the engines cannot:
*is this action still the mission the operator gave me?*

It is bookkeeping and a brake, not an engine. It never runs a mission, never
decides whether a finding is real, and never upgrades evidence.

## What it stores

An immutable assignment plus mutable working state, in one JSON file:

| Field | Meaning |
|---|---|
| `objective` | the operator's assignment, in their words |
| `target`, `scope` | the authorised target and scope |
| `non_goals` | what the mission explicitly is not |
| `deliverables` | what must be produced |
| `criteria` | acceptance criteria, each `PENDING`/`MET`/`FAILED`/`BLOCKED` |
| `phase` | the current execution phase |
| `completed`, `outstanding` | done work and open work |
| `evidence` | references for each completed criterion |
| `blockers` | what is in the way |
| `checkpoint` | the last *verified* state, the point recovery returns to |
| `history` | every action, for stall and drift detection |

The assignment fields (`objective`, `target`, `scope`, `non_goals`,
`deliverables`, `criteria`) are immutable after `start`. Changing them requires
an explicit user change (`amend(..., by_user=True)`), which records the old and
new value.

The file carries a digest checked on load: a hand-edited record is reported, not
trusted.

## Commands

```bash
# create the mission (the assignment fields are fixed from here)
blackheart mission-integrity start --path .blackheart/mission.json \
  --objective "Audit the Acme Vault withdraw path" \
  --target Acme/Vault --scope Acme/Vault \
  --criterion "c1:ingest the repository" \
  --criterion "c2:model withdraw" \
  --criterion "c3:reproduce the bug"

# current state, completion and stall report
blackheart mission-integrity status --path .blackheart/mission.json

# record a verified checkpoint (recovery returns here, not to the last attempt)
blackheart mission-integrity checkpoint --path .blackheart/mission.json --label after-ingest

# after a restart, return to the verified checkpoint
blackheart mission-integrity recover --path .blackheart/mission.json

# mark a criterion MET -- evidence is mandatory
blackheart mission-integrity complete --path .blackheart/mission.json \
  --criterion c1 --evidence evidence/ingest.json

# complete the mission: refused (exit 2) while any criterion is unmet
blackheart mission-integrity finish --path .blackheart/mission.json

# ask whether an action may run under the mission (exit 2 when refused)
blackheart mission-integrity guard --path .blackheart/mission.json \
  --kind research --action "model the Vault withdraw path"
blackheart mission-integrity guard --path .blackheart/mission.json \
  --kind maintenance --action "install solc" --reason "the model needs solc" \
  --return-to modeling

# which mission is in force (exit 2 when none), and how to drop the registration
blackheart mission-integrity active
blackheart mission-integrity active --clear
```

The module also runs directly: `python3 -m blackheart.mission_integrity ...`.

Every command except `start` takes `--path`; without it the command acts on the
mission in force (see below), so an operator who started a mission does not
re-type the path at every step. `--path` still selects a specific record when
more than one exists.

## Which mission is in force

A guard a caller has to pass is advisory: every path that does not pass it is
unguarded, and the paths that can quietly displace the assignment are exactly the
ones nobody remembers to wire. So `start` registers the record, and the guard is
**discovered** by the code that acts:

1. `$BLACKHEART_MISSION` names a record explicitly. `off` disables discovery.
2. Otherwise a mission record under the working directory's `.blackheart`
   directory, when one exists.
3. Otherwise the pointer `start` wrote, under the mission home named by
   `$BLACKHEART_MISSION_HOME` (by default a `mission` directory under the user's
   home).

`loop.policy.decide` and `selfimprove.apply` resolve it when they were handed no
controller, so an external action is guarded on a path that never passed one.
The resolution is fail-closed: a record that exists but cannot be read (a failed
digest, a malformed file, a pointer to a missing record) **refuses** the action
instead of answering "no mission". `finish` and `cancel` deregister the mission,
so a completed assignment is no longer in force, and `active --clear` drops a
stale registration.

A **local** action is never gated: the operator started the loop, and the tools
that read the workspace reach no external asset. Discovery is also what keeps a
test suite honest -- the suite switches it off, so a developer's registered
mission cannot refuse a test's action.

## The rules it enforces

1. **Research stays on mission.** A research action that shares no token with the
   objective, target, scope, deliverables or outstanding work is refused as
   unrelated.
2. **Maintenance is a supporting operation.** It needs a reason, a bounded scope
   and a return path; the controller records it and returns control to the
   interrupted phase. A refused maintenance action does not run.
3. **No recursive self-repair.** A maintenance action may not start inside
   another maintenance action.
4. **Self-improvement is subordinate.** `selfimprove.apply(..., mission=ctl)`
   refuses when the mission is not `ACTIVE`, and records the provision as a
   supporting operation.
5. **The loop consults the mission.** `loop.policy.decide(..., mission=ctl)`
   refuses an external action the mission does not cover.
6. **Completion is verified, never assumed.** `complete()` requires evidence; an
   empty model response, a timeout or a tool failure is never completion;
   `finish()` refuses while any criterion is not `MET`.
7. **Recovery is to the checkpoint.** `recover()` restores the last verified
   checkpoint, not the last attempted action.
8. **Stalls are named.** Repeated actions, alternating (circular) work and runs
   with no completed work are reported by `stall()`.
9. **The mission in force is discovered.** `start` registers the record and the
   loop policy and self-improvement resolve it, so the guard applies on a path
   that never passed a controller. A broken record refuses rather than reading as
   "no mission".
10. **Every guard decision is recorded.** An allowed or refused decision is
    written to the history with its reason, so a refusal is evidence.

## Integration points

- `blackheart/selfimprove.py` -- `apply(..., mission=ctl)` enters maintenance,
  refuses a non-active mission, and returns to the interrupted phase. Called with
  no controller, it resolves the mission in force first.
- `blackheart/loop/policy.py` -- `decide(..., mission=ctl)` consults the guard
  for external actions, and resolves the mission in force when no controller was
  passed. A local action is allowed before the guard is consulted.

## Limitations (honest)

- **Relevance is a token heuristic.** The guard refuses an action whose words
  share nothing with the assignment; it is a drift brake, not a semantic judge.
  A sufficiently reworded unrelated action could pass, and a genuinely relevant
  action phrased with none of the mission's words would be refused. The operator
  can always amend the mission.
- **It does not schedule or execute work.** It records and guards; the engines,
  the driver and the operator still decide what to run.
- **The digest detects a hand edit of the file, not a host compromise.** A party
  who controls the machine can rewrite the record and its digest; detecting that
  needs an off-host anchor, which the project rules out.
- **Discovery is consulted where it is wired, and nowhere else.** The loop policy
  and self-improvement ask for the mission in force; a command that neither asks
  nor is wired is still unguarded, and the record says so rather than implying
  coverage. Local actions are never gated, and a registration is per host -- a
  mission started on another machine is not in force on this one.
