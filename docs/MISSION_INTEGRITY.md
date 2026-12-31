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
```

The module also runs directly: `python3 -m blackheart.mission_integrity ...`.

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

## Integration points

- `blackheart/selfimprove.py` -- `apply(..., mission=ctl)` enters maintenance,
  refuses a non-active mission, and returns to the interrupted phase.
- `blackheart/loop/policy.py` -- `decide(..., mission=ctl)` consults the guard
  for external actions; the default (`mission=None`) is unchanged.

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
- **The guard is advisory unless a caller passes the controller.** Existing code
  paths are unchanged when `mission=None`.
