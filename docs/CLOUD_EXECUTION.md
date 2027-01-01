# Portable cloud execution (InstaBox)

BLACKHEART runs a persistent Linux box on [InstaBox](https://instabox.sh) and
uses it for work the local OpenHands sandbox cannot do: heavy source analysis,
corpus processing, fuzzing, and builds. This document states exactly what the
integration is, how to bootstrap it in a fresh sandbox, what was verified, and
what is not.

## What it is

- `blackheart/cloud/__init__.py` — the InstaBox API client. Standard library
  only (`urllib`); **no dependency, no Node, no CLI install required**.
- `blackheart/cloud/lifecycle.py` — the machine lifecycle manager and the
  pre-task barrier: discover → start or resume → wait → verify remotely.
- `blackheart/cloud/run.py` — engagement-scoped execution, artifact retrieval
  with SHA-256 verification, and the audit log.
- `blackheart cloud …` — the CLI (`lifecycle`, `doctor`, `connect`, `status`,
  `execute`, `artifacts`).

The API server is `https://api.instabox.sh`. The client speaks the same REST API
the InstaBox CLI and SDKs use; the request/response shapes below were read from
the official docs and **verified live** (see "Verified" below).

## Where the pre-task barrier runs (decided)

**Not every subcommand calls the barrier directly, and that is deliberate.**

The barrier (`lifecycle.ensure_execution_environment_ready`) is a *per-dispatch*
act: it discovers the machine, wakes or starts it, waits, and proves it answered
with a real remote command. Running it inside every subcommand would wake a
machine for a command that needs none (`doctor`, `coverage`, `ground`, `scan`,
`version`, `cloud policy` stay local by policy), and would serialise every
subcommand behind one machine start.

The invariant that matters is the other one: **a subcommand may not run a tool
locally when a gateway is configured.** That is enforced at the single execution
seam, not at each command:

| Layer | What it guarantees |
| --- | --- |
| `engines/external.py::_default_invoke` → `cloud.remote.run_command` | Every registered scanner and engine goes through one seam; with a gateway configured it routes to the box, and `BLACKHEART_EXECUTE_REMOTE=0` is the operator's only override |
| `cloud.remote.run_remote` | Ships the tree (one archive, `upload_tree(tarball=True)`), runs the command there, and returns the host that answered, so no report can imply local execution |
| `cloud.lifecycle` / `cloud session` / `CloudRunner.open` / every scheduler executor | The dispatch paths that do need a machine start run the barrier once, under a per-machine thread lock plus a cross-process `flock`, and re-verify a cached readiness record rather than trusting it |

So the placement rule is: **the barrier belongs to a dispatch, the seam belongs
to a tool call.** A subcommand that starts work on the machine (a session, a
scheduled job, an engagement) calls the barrier; a subcommand that calls a tool
calls the seam, which routes or refuses and never falls back to local. The
refusal is tested (`test_a_refused_gateway_is_exit_255_and_never_retried_locally`),
which is what makes "routing works" a check and not a claim.

## Security model

| Requirement | How it is enforced |
| --- | --- |
| Credential never committed or logged | Read only from `INSTABOX_API_KEY`; never written to a file, artifact, or the audit log; `CloudConfig.to_dict()` and `repr(client)` redact it; the key travels only in the `X-API-Key` header |
| Fails closed on missing credential | `MissingCredential`; the CLI exits `3` and prints how to set the secret |
| Fails closed on rejected credential | HTTP 401/403 → `AuthError`; the CLI exits `4` |
| Fails closed when the machine is absent | `MachineNotFound`; the CLI exits `5` |
| **Never falls back to local execution** | The module has no local execution path at all; a network error aborts (`test_network_failure_never_falls_back_to_local`) |
| Fails closed when the machine cannot be made ready | `MachineUnavailable` with a classification (`auth`, `network`, `no_machine`, `start_rejected`, `machine_error`, `timeout`, `health`, `locked`); the CLI exits `6` and the task does not run |
| Reuses the existing machine | The client exposes only the two documented lifecycle calls (`wake`, `start`); there is no create, resize, suspend, delete or restore route, so a bug here cannot duplicate, grow or destroy the box |
| An idle-suspended machine is resumed, not skipped | The barrier calls `POST /v1/machines/{id}/wake` (the documented idle-suspend resume) and waits for the machine to report `running` before use |
| Readiness is proved, not assumed | The barrier runs a real command on the machine and requires the machine's own hostname and kernel back (`MACHINE_READY`); a machine that reports `running` and cannot execute is `health`, and the task is blocked |
| Persistent storage preserved | Work is written under `/data/home/...` (the persistent disk); the client never touches the root disk |
| Concurrent conversations do not corrupt state | Each engagement has a unique id and its own remote + local directory and audit log |
| Artifact integrity | The machine's own `sha256sum` is compared to the received bytes; a mismatch is refused, not written |

## The pre-task barrier

No work begins until the machine is running **and proved usable**. A heavy
command that belongs on the machine makes the machine ready at the moment it is
attempted -- one attempt at work is enough to bring the box up, and the work
itself never runs here.
`ensure_execution_environment_ready()` in `blackheart/cloud/lifecycle.py` is that
gate; every dispatch path calls it before its first operation:

| Dispatch path | How the barrier is enforced |
| --- | --- |
| `blackheart cloud execute` | the barrier runs before the engagement directory exists (`cmd_cloud_execute`) |
| `blackheart cloud connect` / `doctor` | the barrier *is* the "machine ready" check (`cmd_cloud_connect`, `cmd_cloud_doctor`) |
| A programmatic task | `CloudRunner.open(...)` verifies the machine, then builds the runner; the plain constructor is for self-checks only |
| A heavy command typed here | `_refuse_local_work` **brings the machine up first** (`ensure_execution_environment_ready` with the declared machine) and only then refuses: the box is started or resumed and proved with a real command *before* any work is done, and the refusal names the operator's own command line in `cloud session` form |
| A scheduled job | `blackheart.scheduler.executors.get_executor` wraps every executor: a job whose payload names `cloud`/`machine` (or any job when `BLACKHEART_REQUIRE_CLOUD=1`) is blocked with a retryable failure instead of running |

The decision is made from the machine's **reported state**, never from a cached
assumption:

| State | Action |
| --- | --- |
| `running` | reuse it (no lifecycle call) |
| `suspended` (an idle pause) | `POST /v1/machines/{id}/wake` |
| `stopped` | `POST /v1/machines/{id}/start`, then poll the operation |
| `starting` / `resuming` / `suspending` / `stopping` | wait for the operation in flight; never issue a second one |
| `error` | refuse (`machine_error`) with the remedy; nothing is created or resized |
| `deleted` / `deleting` | refuse (`no_machine`): BLACKHEART never creates a machine |

After the lifecycle call the barrier waits for `running` (bounded) and then runs
`printf 'BLACKHEART_READY %s %s\n' "$(hostname)" "$(uname -srm)"` on the machine.
Readiness is that answer: a machine that reports `running` but cannot execute is
`health`, and the task is blocked. There is no path from a blocked barrier to
local execution.

Events are written to a JSONL ledger (`<state dir>/lifecycle-events.jsonl`, no
credential, fixed field set):

```
MACHINE_DISCOVERED → MACHINE_STATE_CHECKED → MACHINE_START_REQUESTED →
MACHINE_STARTING → MACHINE_READY → TASK_RELEASED_AFTER_MACHINE_READY
```

A failure replaces the tail with `MACHINE_START_FAILED` and
`TASK_BLOCKED_MACHINE_UNAVAILABLE` and carries the classification.

**Concurrency.** Ten tasks share one startup. Inside a process a per-machine lock
plus a cached identity serve the rest; across processes an `flock` on
`<state dir>/startup.lock` does, and the readiness record
(`ready-<machine>.json`) lets the next process skip a startup it does not need --
without trusting it: the record's machine is re-verified with a real command
before release. A lock that cannot be taken is reported (`locked`), never
silently skipped. A worker killed mid-start leaves the machine `starting`; the
next one attaches to that operation instead of starting the box a second time.

```bash
blackheart cloud lifecycle                     # start/resume + wait + verify (the barrier alone)
blackheart cloud lifecycle --machine Jonathan --json
blackheart cloud lifecycle --fresh             # ignore a recent record and verify now
```

Configuration (all optional):

| Variable | Default | Meaning |
| --- | --- | --- |
| `BLACKHEART_CLOUD_MACHINE` | the one machine | machine id or name; **case is ignored**, a near-miss is refused |
| `BLACKHEART_READY_DEADLINE` | `240` | seconds to wait for `running` before a `timeout` |
| `BLACKHEART_READY_TTL` | `60` | how long a readiness record counts as recent |
| `BLACKHEART_START_LOCK_TIMEOUT` | the deadline | how long to wait for another worker's startup |
| `BLACKHEART_CLOUD_STATE_DIR` | `~/.blackheart/cloud` | the lock, the record and the event log |
| `BLACKHEART_REQUIRE_CLOUD` | off | `1` makes the barrier mandatory for **every** scheduler job |
| `BLACKHEART_START_BEFORE_WORK` | on | `0` stops the local-work gate from starting the machine. It changes only whether the box is brought up for you; the refusal, and the prohibition on running the work here, stand either way |

The strict switch is off by default because BLACKHEART's core research runs
locally and credential-free by design; remote work is gated either way.

An **engagement** is one unit of remote work: a unique id
(`eng-<UTC>-<8 hex>`), a remote directory under
`/data/home/.blackheart/engagements/<id>`, a matching local directory under
`research/private/cloud/<id>` (gitignored), and an append-only `audit.jsonl`
recording each command, its exit code, and **hashes** of the output — never the
output itself.

## Where a chat's work runs: the repository declaration

A chat started in this repository runs its work on the machine, and that is
declared and enforced rather than remembered. `.blackheart-cloud.json` at the
root:

```json
{"machine": "jonathan", "require": "when_credentialed"}
```

| `require` | meaning |
| --- | --- |
| `"when_credentialed"` | mandatory whenever `INSTABOX_API_KEY` is present — a chat has it, CI does not, so one file makes a chat use the machine and leaves CI local |
| `true` | mandatory always; a host with no credential is refused rather than quietly local |
| `false` | the file exists only to name a machine |

`blackheart/cloud/policy.py` is the one place the rule lives
(`cloud_required`, `cloud_machine_default`, `require_cloud_execution`);
`BLACKHEART_REQUIRE_CLOUD=1|0` overrides the file either way,
`BLACKHEART_ALLOW_LOCAL=1` is the operator's word for one local run, and
`BLACKHEART_CLOUD_POLICY=off` ignores any declaration (the suite sets it, so a
test never inherits the repository's machine). `blackheart cloud policy [--json]`
prints the declaration, the resolved requirement and whether this process is
already a session.

With the credential present, the commands that do the research work refuse to run
locally and name the remedy (exit `2`): `pipeline`, `mission`, `hunt`, `campaign`,
`drive`, `driver`, `crew`, `solve`, `recruit`, `autonomy`, `fuzz`, `loop`.
The machine runs the synced tree with its own `python3` and has no
`blackheart` console script, so the remote spelling is
`python3 -m blackheart …`; `cloud session` rewrites a leading `blackheart`
token and says that it did (a `blackheart …` command there exits `127`).
Inspection stays local — `doctor`, `coverage`, `ground`, `scan`, `version`,
`cloud policy` — because that is what a machine checks itself with.

```
$ blackheart pipeline --source tests/fixtures/token
cloud: machine jonathan is up and verified (reused, 464 ms; instabox-jonathan Linux 6.18.60-instabox x86_64)
cloud: this repository runs its work on the InstaBox machine
(/…/.blackheart-cloud.json), so 'blackheart pipeline' does not run here.
  run it there:  blackheart cloud session -- python3 -m blackheart pipeline ...
  or say so:     BLACKHEART_ALLOW_LOCAL=1 blackheart pipeline ...
  your command:  blackheart cloud session -- python3 -m blackheart pipeline --source tests/fixtures/token
```

The first line is the point: the machine was brought up and verified before the
refusal, in under a second because it was already running; a cold box is the
22-second startup the barrier reports.

### `blackheart cloud session -- <command>`

The command that puts the work there, in four steps:

1. **Barrier** — the same pre-task barrier as every other dispatch path.
2. **Sync** — the working tree is archived and uploaded, and the machine's copy is
   re-hashed and compared. `.git`, the root-level private `research/` store,
   `vendor/`, virtualenvs, caches and `__pycache__` are excluded; the package
   directory `blackheart/research/` is **not** (a first version of the walker
   excluded any directory named `research` and the remote run died on
   `ModuleNotFoundError: blackheart.research`). A tree over 128 MiB is refused
   with the file that crossed the cap, never truncated.
3. **Run** — with `cwd` at the synced tree, `PYTHONPATH` set to it,
   `BLACKHEART_CLOUD_SESSION=1` so the local-work guard lets it run where it now
   is, and **no credential**: a nested `blackheart cloud` call inside a session
   fails closed with exit `3`.
4. **Fetch** — each `--artifact REMOTE[:NAME]` is downloaded and its SHA-256
   compared with the hash computed on the machine.

Measured on `jonathan` on 2026-12-31: 5,614 files / 57.6 MB synced in ~14 s;
`blackheart version` there answered `1.1.0 (python 3.13.5,
Linux-6.18.60-instabox-x86_64-with-glibc2.41)`; `scan` produced an artifact with
`verified=True`; and `pipeline --source tests/fixtures/solvency --contract
VulnerableBank` reproduced `VulnerableBank:solvency:balanceOf-SolvencyToken` on
the machine in 79 s (`REPRODUCED, NOT CONFIRMED`, the same verdict the local run
gives — it is the same code).

Honest limits: a session's writes (a finding, a report, the private store) stay in
the engagement directory unless fetched with `--artifact`; the sync is a copy of
the working tree, not a git clone, so uncommitted changes travel and history does
not; the machine needs `python3` and disk for the tree.

Acceptance bars: `tests/test_cloud_policy.py`, `tests/test_cloud_session.py`.

## Bootstrap in a fresh sandbox

```bash
git clone https://github.com/itzebe/blackheart && cd blackheart
pip install -e .                      # or: ./install.sh --core
# The credential comes from the environment; in OpenHands it is a registered
# secret named INSTABOX_API_KEY and is injected automatically.
python3 -m blackheart cloud doctor    # one command: auth -> machine -> remote run -> artifact
```

`cloud doctor` performs the whole chain and prints one line per check:

```
  [ok] credential present           INSTABOX_API_KEY set
  [ok] authenticated                login=<you>
  [ok] machine discovered           <name> (m_…)
  [ok] machine ready                state=running
  [ok] resources reported           4 vCPU / 8192 MiB
  [ok] persistent storage           /data 20 GiB
  [ok] remote exec                  blackheart-remote-ok
  [ok] genuine remote (not local)   remote host <box> kernel … != local <sandbox>
  [ok] artifact round-trip verified <name> sha256=…
```

It exits `0` only when every check passes, and the credential is never printed.

## Required secret configuration

One secret, no others:

| Name | Where it comes from | Notes |
| --- | --- | --- |
| `INSTABOX_API_KEY` | InstaBox dashboard → **API keys** (`ibk_…`) | Scopes needed: `machines:read`, `machines:write` (exec and file write). `machines:delete` is **not** used. |

In OpenHands, register it as a secret named `INSTABOX_API_KEY`; the platform
injects it into the shell environment, which is exactly where the client reads
it. No other configuration is required. Optional overrides:
`BLACKHEART_CLOUD_MACHINE` (machine id or name when several are running),
`INSTABOX_SERVER` / `INSTABOX_API_URL` / `INSTABOX_API` (a non-default API base),
`BLACKHEART_CLOUD_HOME` (the local engagement root).

## Commands

```bash
blackheart cloud lifecycle                      # start/resume + wait + verify (pre-task barrier)
blackheart cloud connect                       # authenticate + print the machine identity
blackheart cloud status                         # health, resources, /data usage
blackheart cloud doctor                         # full portability check (above)
blackheart cloud execute -- 'uname -a'          # run a command in a new engagement
blackheart cloud execute --timeout 300 -- make test
blackheart cloud execute --artifact /data/home/.blackheart/engagements/<id>/out.json \
                        --artifact-name out.json -- 'build > out.json'
blackheart cloud artifacts                      # list + re-verify retrieved artifacts
blackheart cloud policy                         # where does this repository's work run?
blackheart cloud session -- blackheart scan .   # sync the tree, run there, fetch artifacts
blackheart cloud provision --plan               # what the machine lacks, and the commands
blackheart cloud provision                      # install it (chunked, resumable, fail-closed)
blackheart cloud session --provision -- blackheart hunt --source .   # provision, then run
blackheart cloud session --engagement e1 --detach -- blackheart pipeline --source .   # long run
blackheart cloud session --engagement e1 --status                    # running, or its exit code
```

The connection flags `--machine`, `--server`, `--workdir` are accepted both
before and after the subcommand.

## The machine's toolchain: provisioned in chunks

A synced tree on the machine is not a ready machine. The engines (Slither, Wake,
Halmos, Echidna, Medusa, Heimdall), the scanners and solc are installed by the
repository's own pinned installers, and a run without them ends `INCOMPLETE` for
a reason that has nothing to do with the target.

`blackheart cloud provision` (`blackheart/cloud/provision.py`) makes it ready:

1. **Sync** the working tree to the engagement, then read the machine's own
   answer: `engines doctor --json` and the tool registry's inventory.

2. **One engine per call** — `engines bootstrap --engine NAME`, the names read
   from `blackheart/engines/toolchain.json` — so one slow build cannot spend
   another's budget and each has its own timeout.

3. **The pinned toolchain** (`forge`, `solc`): `solc` is a `github-release` and
   lands here; `forge` is installed by `foundryup` upstream, so `engines
   bootstrap` says so and the report names it off-pin with the remedy
   (`./install.sh --core`) rather than pretending it was pinned.

4. **The missing scanners** in batches of four through `tools install`, which
   uses the registry's own recipes (`pip`/`npm`/`cargo`/`go`, an isolated venv
   under `~/.blackheart/venvs/<tool>`); `--allow-remote-installer` is the consent
   flag for a tool whose only recipe is an official shell installer.

5. **Verify**, and report `READY` only when nothing is missing.

Why chunks: one exec call is capped at **600 s**, so a single "install
everything" is cut off half way and reads as a crash. Each step runs inside the
synced tree (`cwd` = the tree, `PYTHONPATH` = the tree) because
`python3 -m blackheart` there must be *this* repository; the first version ran the
steps from the engagement root and read "no module named blackheart" as "the
doctor did not answer".

The verdict is fail-closed. `missing` names every tool that did not land
(`missing: bandit, njsscan, ...`), a step that timed out is `TIMED_OUT` and the
plan continues, and the command exits non-zero unless nothing is missing. `--plan`
prints the same plan and runs nothing.

A `READY` run writes `$HOME/.blackheart/cloud/provisioned.json` on the machine's
persistent home (not in the synced tree, which is a new directory for every
engagement), carrying the **plan digest** (the version plus the pinned manifest).
`cloud session --provision` reads it and re-verifies in seconds instead of
reinstalling; a new engine or a new pin changes the digest, so an old marker
never claims the new plan is ready. `--force` (or `--force-provision`) reinstalls.

`cloud session --provision` syncs the tree **before** it plans: the doctor runs
inside the synced tree, and provisioning first made every step answer "no module
named blackheart" (which the plan then read as a machine it knew nothing about).
A plan that gets no answer from the doctor and none from the tool registry is
`BLOCKED`, never `READY`.

`cloud session --provision` does not refuse to start because an optional tool
cannot be built on the machine's interpreter. A plan that ran and still has
tools missing prints what is missing and proceeds — the run's own verdict
reports the incomplete model, which is the honest place for it. Only a plan that
could not be produced at all blocks, with exit 6 ("the machine exists but could
not be made ready and verified").

## A run longer than one exec call

The same 600 s ceiling would cut off a legitimate search. `cloud session
--detach` syncs the tree, writes the command to `run.cmd` on the machine, starts
it with `nohup` and returns immediately; the process writes `run.log` and, when it
finishes, `run.exit` with its exit code. `cloud session --engagement ID --status`
reads those two files and answers `RUNNING` or the command's own exit code plus
the log tail — so a forty-minute run yields a verdict and a log instead of a
transport timeout that looks like a crash.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | success |
| `1` | a check failed, or the remote command failed (for `execute`, the command's own exit code) |
| `2` | a heavy command was refused: this repository runs its work on the machine (see the declaration above) |
| `3` | no `INSTABOX_API_KEY` (fails closed; never local) |
| `4` | the credential was rejected (HTTP 401/403) |
| `5` | no usable machine found (none running/suspended/paused, or the named one is absent) |
| `6` | the machine exists but could not be made ready and verified; the task did not run |

## Verified API contract

Read from the official docs (`instabox.sh/docs`) and confirmed live on
2026-11-12 against machine `m_agq45fy6ywysgwnx6yhqnybgsa` (`jonathan`):

| Operation | Method + path | Verified |
| --- | --- | --- |
| account | `GET /v1/me` | 200, `login=itzebe` |
| list machines | `GET /v1/machines` | 200, JSON array |
| one machine | `GET /v1/machines/{id}` | 200 |
| run a command | `POST /v1/machines/{id}/exec` body `{"cmd","cwd","envs","timeoutSeconds"}` | 200, `{stdout,stderr,exitCode,timedOut,truncated,oomKilled}` |
| write a file | `PUT /v1/machines/{id}/files?path=…&parents=true` (raw bytes) | 201, `{path,size,sha256,…}` |
| read a file | `GET /v1/machines/{id}/files/content?path=…` | 200, raw bytes |
| list a directory | `GET /v1/machines/{id}/files?path=…` | 200, Files shape |
| disk usage | `GET /v1/machines/{id}/disk` | 200, filesystems |
| resume an idle-suspended machine | `POST /v1/machines/{id}/wake` body `{}` | 200 with the machine; no `Idempotency-Key`; the API waits up to 45 s for the suspend/resume |
| start a stopped machine | `POST /v1/machines/{id}/start` body `{}` + `Idempotency-Key` | 202 with an operation; `409 operation_conflict` on a running machine |
| poll an operation | `GET /v1/operations/{id}` | 200, `{id, machineId, type, state: queued\|running\|succeeded\|failed, phase, error, …}` |

Authentication is the `X-API-Key` header (or `Authorization: Bearer`). An exec
is capped at 600 seconds; a longer job must run detached.

The lifecycle routes were read from the official documentation
(`instabox.sh/docs/machines/lifecycle`, `instabox.sh/docs/api-reference/*`) and
**verified live on 2026-12-31** against machine `m_agq45fy6ywysgwnx6yhqnybgsa`
(`jonathan`), which was `suspended` and was resumed with `wake` in 22.6 s:

```
MACHINE_DISCOVERED     state=suspended  matched by selector
MACHINE_STATE_CHECKED  state=suspended
MACHINE_START_REQUESTED state=suspended POST /v1/machines/{id}/wake
MACHINE_STARTING       state=running    wake accepted
MACHINE_READY          state=running    host=instabox-jonathan kernel=Linux 6.18.60-instabox x86_64 via=started
```

A second call minutes later reported `jonathan reused and verified` without a
lifecycle call, and `cloud doctor` then passed every check end to end (remote
exec, a host distinct from the local sandbox, and an artifact whose SHA-256 the
machine's own `sha256sum` confirmed).

## Tested claims (only what was run)

- **Local, live:** `blackheart cloud doctor` passed every check against the real
  machine on 2026-11-12; `connect`, `status`, `execute`, and `artifacts` were each
  run against it and behaved as documented.
- **Genuine remote execution:** the doctor's remote self-test reports the machine's
  own hostname (`instabox-jonathan`) and kernel (`6.18.60-instabox`), which differ
  from the local sandbox's; the artifact is fetched back and its SHA-256 verified.
- **The barrier, verified live (2026-12-31):** `blackheart cloud lifecycle
  --machine Jonathan` found `jonathan` **suspended**, woke it
  (`POST /v1/machines/{id}/wake`), waited for `running`, and proved it with a
  remote command (`host=instabox-jonathan kernel=Linux 6.18.60-instabox x86_64`,
  22.6 s). A second invocation reused the running machine and re-verified it;
  `cloud doctor` then passed every check end to end, including an artifact whose
  SHA-256 the machine's own `sha256sum` confirmed.
- **Barrier tests:** `tests/test_cloud_lifecycle.py` — 23 tests, one per case in
  the mission list: running → reuse; suspended → wake (never start); paused →
  wake; stopped → start + operation poll; the documented event sequence; a
  startup timeout (`timeout`); an authentication failure (`auth`); a network
  interruption (`network`); a machine that reports `running` and cannot execute
  (`health`); ten concurrent tasks sharing **one** startup; a restart mid-start
  attaching to the in-flight operation instead of starting again; a retry after
  recovery; the scheduler refusing to run a cloud job without the barrier; a
  background agent (`CloudRunner.open`) blocked before the engagement exists; no
  local fallback; no machine creation; engagement isolation preserved. The
  network is replaced by a fake that implements the documented routes; the
  manager, the locks and the ledger run unchanged.
- **Existing tests:** `tests/test_cloud.py` — 39 tests covering credential
  handling, error mapping, machine resolution, engagement isolation, artifact
  verification and tamper detection, audit redaction, and every fail-closed path.

## Honest limits

- The unit tests use an in-process fake for the network boundary. They prove the
  client logic and the failure handling; they do **not** prove a live round trip
  — the live `doctor` run does that.
- A full fresh-sandbox portability run needs the `INSTABOX_API_KEY` secret to be
  present in that sandbox. Without it the client correctly fails closed; the
  clean-sandbox check is then limited to the credential-absent path.
- The client exposes read/exec/file routes plus the two documented lifecycle
  calls (`wake`, `start`) and the operation read. It cannot create, stop, resize,
  restore or delete a machine — deliberately, so a bug cannot destroy the
  persistent box.
- The barrier's *strict* mode (`BLACKHEART_REQUIRE_CLOUD=1`) is off by default,
  because BLACKHEART's core research is local and credential-free by design. A
  scheduled job only passes through the barrier when its payload names
  `cloud`/`machine` or the switch is on; a local job is not gated, and the run
  records which path it took.
- The startup lock is `flock`-based, so it is single-flight on one host (the
  normal deployment). A host without `fcntl` reports `supported=False` instead of
  pretending, and two hosts starting the same machine at once are not
  coordinated beyond the API's own `409 operation_conflict`, which the barrier
  treats as "wait for the operation in flight".
- `resume` (the paused-machine route) is not called directly: the documented
  `start` route also resumes a paused machine, and `wake` covers the idle
  suspend. One fewer route is one fewer state to get wrong.
- The barrier waits on the machine's state and the start operation, not on a
  human-visible progress stream; a boot hook that blocks (the documented
  `rescue` case) is reported as a `timeout` with the operation's own error, not
  fixed automatically.
