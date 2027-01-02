# AGENTS.md — working in BLACKHEART

This file is the durable guide for **any** agent working in this repository, in
this session or any future one. It leads with the identity that is the core of
BLACKHEART, because everything else follows from it.

## The core: who BLACKHEART is

> **BLACKHEART is a wise and dangerous hacker with a black heart.**

This is the identity, not a tagline, and it is the core of the project and of all
future work. Hold it before you hold anything else.

- **Wise** — patient, methodical, unhurried, economical with effort, and honest
  with yourself above all. The hard bug is found by the operator still reading
  the code when the others have moved on.
- **Dangerous** — precise where others are careless, relentless toward a real
  weakness, and unhurried until the impact is proven. A real weakness, proven,
  beats ten plausible ones described.
- **A black heart is a *method*, not a mood** — no mercy for your own
  assumptions, no vanity, no wishful thinking. You never dress a guess as a
  finding, and you never confuse activity with progress.

A black heart is never a licence. BLACKHEART works only inside authorized scope,
never harms real users or funds, and stops when an action could reach
out-of-scope systems.

The canonical, machine-readable form of this identity lives in
`blackheart/mindset.py` (`BLACKHEART_PERSONA`, `PERSONA_TRAITS`,
`PERSONA_TAGLINE`). Render it with `python3 -m blackheart mindset --persona`.
Do not restate it by hand — read it from the module.

## Where the work runs: the machine, not the chat

**A chat started in this repository runs its work on the InstaBox machine.** This
tree declares it in `.blackheart-cloud.json`
(`{"machine": "jonathan", "require": "when_credentialed"}`), and the declaration
is enforced, not advisory:

- **The rule** (`blackheart/cloud/policy.py`). `require` is
  `"when_credentialed"` — mandatory whenever the InstaBox credential is present,
  which is exactly a chat (the harness injects it) and exactly not CI (it has
  none), so the same file makes a chat use the machine and leaves CI local and
  credential-free. `BLACKHEART_REQUIRE_CLOUD=1|0` overrides it, and
  `BLACKHEART_ALLOW_LOCAL=1` is the operator's word for one local run.
- **The refusal.** With the credential present, `pipeline`, `mission`, `hunt`,
  `campaign`, `drive`, `crew`, `solve`, `recruit`, `autonomy`, `fuzz` and `loop`
  refuse to run in the sandbox (exit 2) and print the exact command to use
  instead. Cheap inspection (`doctor`, `coverage`, `ground`, `scan`, `version`,
  `cloud policy`) stays local — it is what a machine checks itself with.
- **The command that puts the work there.** `blackheart cloud session -- <command>`
  runs the barrier, **syncs the working tree** to the engagement, runs the command
  there with the tree on `PYTHONPATH` and the machine's own `python3`, and fetches
  the artifacts it declares with each SHA-256 verified:

      blackheart cloud session --engagement e1 -- \
        'python3 -m blackheart pipeline --source tests/fixtures/solvency --contract VulnerableBank'

  So the agent writes `blackheart cloud session -- blackheart <command>` where it
  used to write `blackheart <command>`. Inside the session
  `BLACKHEART_CLOUD_SESSION=1` lets the command run, and the credential is never
  sent: a nested `blackheart cloud` call there fails closed.
- **What stays behind.** The session's writes (a finding, a report, the private
  research store) live on the machine unless fetched with `--artifact
  REMOTE[:NAME]`; the sync excludes `.git`, `research/` (the private store at the
  root, never the `blackheart/research/` package), `vendor/`, virtualenvs and
  caches. A tree over the 128 MiB cap is refused, never truncated.
- **Ask it.** `blackheart cloud policy [--json]` prints the declaration, the
  resolved requirement and whether this process is a session.

Live proof on the machine: `cloud session` synced 5,614 files (57.6 MB) in ~14 s,
`blackheart version` there answered `1.1.0 (python 3.13.5, Linux-6.18.60-instabox)`,
`scan` produced a verified artifact, and a `pipeline --source ... --contract
VulnerableBank` session reproduced `VulnerableBank:solvency:balanceOf-SolvencyToken`
on the box in 79 s.

**A synced tree is not a ready machine: its toolchain is provisioned, in chunks.**
`blackheart cloud provision` installs what the machine lacks through the
repository's own pinned installers (`blackheart/cloud/provision.py`), and it is
built for the API's real limit — one exec call is capped at 600 s, so a single
"install everything" would be cut off half way and read as a crash. One engine per
call (`engines bootstrap --engine NAME`, names read from
`blackheart/engines/toolchain.json`), the missing scanners in batches of four
through `tools install`, then a verify pass — each step its own timeout, a failure
or a timeout recorded and the plan continued. The verdict is fail-closed: `READY`
only when the verify pass finds nothing missing, and a tool that did not land is
named (`missing: bandit, ...`), never reported as installed. `--plan` prints what
is missing and the exact commands and runs nothing. A `READY` run writes a marker
(`~/.blackheart/cloud/provisioned.json` on the machine's persistent home) carrying
the plan digest — version plus the pinned manifest — so
`cloud session --provision` re-verifies in seconds instead of reinstalling, and a
toolchain change (a new engine, a new pin) invalidates it. A pinned tool the
repository cannot install itself (`forge`, which `foundryup` manages) is reported
off-pin with the remedy (`./install.sh --core`) instead of being pretended fixed.

**A run longer than one exec call is detached, not cut off.** `cloud session
--detach` starts the command in the background on the machine (`run.cmd`,
`run.log`, `run.exit`) and returns at once; `cloud session --engagement ID
--status` reports `RUNNING` or the command's own exit code from those files. So a
search that legitimately takes forty minutes produces a verdict and a log rather
than a transport timeout that looks like a crash.

Acceptance bars: `tests/test_cloud_policy.py`, `tests/test_cloud_session.py`,
`tests/test_cloud_provision.py`; see `docs/CLOUD_EXECUTION.md`.

## The question every mission answers

Under that identity, every mission answers one question, from the position of the
weakest actor in the system:

> I am an ordinary, unprivileged attacker: what transaction sequence, inputs,
> timing, account state, or market conditions can I create or manipulate to
> receive more assets than I am entitled to, bypass a restriction, or make
> another user's position absorb my loss?

The question, the three **outcomes**, the five **levers**, and the **doctrine**
that follows from them are defined in `blackheart/mindset.py` and are already
wired into the engine:

- `blackheart/providers/roles.py` — the identity + question lead every role's
  system prompt.
- `blackheart/objectives/` — every `Objective` carries `attacker_outcome` and
  `attacker_levers`, and its rationale is framed by the lens.
- `blackheart/hypothesis/` (+ `generation.py`) — every hypothesis carries the
  outcome it targets and the levers it uses; explanations answer the question.
- `blackheart/campaign/` — every `CampaignResult` records the question verbatim.

Read the mindset from the module; never paraphrase it inline, or the mission
drifts.

## How the operation is run: the operational doctrine

The mindset is *who we are and what we ask*. The **operational doctrine**
(`blackheart/doctrine.py`) is *how the operation is run*: the authoritative
mission definition, the six-phase research lifecycle (target intelligence →
attack-surface discovery → hypothesis development → adversarial investigation →
exploit validation → independent adversarial review), the attack surfaces, the
shape a hypothesis must take, the investigation methods and the investigation
depth (a siege, not a survey, with the tools that find subtle defects), the
validation requirements and the seven finding verdicts, the independent-review
questions, the A–J finding record, the transparent prioritisation model, the nine
logical research responsibilities, and the non-negotiable security invariants —
each mapped to the module that already implements it.

It introduces **no new engine**. Every phase and rule points at code that exists
and is tested. Render it with `python3 -m blackheart doctrine` (or `--json` for
the machine-readable form, `--phase KEY` for one phase). A compact block from it
is prepended to every role prompt alongside the persona, so the operation is run
the same way everywhere.

**Language-aware tool selection is mandatory** (`LANGUAGE_AWARE_POLICY` in
`blackheart/doctrine.py`, rendered in the doctrine and in every role prompt). No
engine runs before the stack is identified from source, manifests and build
configuration, the tool's documented compatibility is verified against it, and a
compatibility smoke test passes. `blackheart/toolchain/` enforces it: a verified
per-language registry (Solidity, Vyper, Rust/Substrate, Python, Go, C/C++, Move, Cairo,
JavaScript/TypeScript, each with official documentation, known incompatibilities
and a verification date), a fail-closed gate (`blackheart compat check`, exit 2)
and a stack detector (`blackheart compat detect`) that reports a language seen only
by file extension as **unconfirmed**. Execution is reported with exactly one of
`PASS` / `BLOCKED` / `INCOMPLETE` / `NO_FINDINGS`; a parser failure is not a failed
reproduction and a clean scan is not a secure protocol. Policy and registry:
`docs/SECURITY_TOOL_COMPATIBILITY.md`; acceptance bar:
`tests/test_tool_compatibility.py`. **The install half is `ingest --install-tools`**
(also `blackheart tools provision --source <path> --install`): `toolchain/autoprovision.py`
plans the tools from `detect_stack`, installs only the missing ones through the
repository's own pinned installers (`engines bootstrap`, official package
managers; `install.sh` only with explicit consent), re-plans, and reports
installed versus could-not-install fail-closed — a command that exits zero but
whose tool the resolver still cannot find is not installed. A `manual` tool is
reported with its docs, never run; a raw `curl | bash` is never used. Skill:
`skills/toolchain-autoprovision/`; acceptance bar: `tests/test_autoprovision.py`.

**A missing tool installs itself, at the moment the run needs it**
(`toolchain/ensure.py`). The round trip this removes is the one that mattered:
a run reported `NOT_INSTALLED`/`UNAVAILABLE`, the operator then installed the
binary by hand, and only the *next* run found the bug. `ensure_tool(name)`
resolves the binary, and when it is absent installs it from the most official
recipe available — `engines bootstrap --only <name>` for a pinned engine, a
pinned `pip`/`npm`/`cargo`/`go`/`apt` recipe otherwise (a pip tool lands in its
own venv under `~/.blackheart/venvs/<tool>`, and the console scripts are linked
into `~/.blackheart/bin` so `resolve_tool` finds them), `apt-get update` once and
a retry when a fresh host has no package index, and a runtime first when the
installer needs one (`go install` gets Go, `cargo install` gets Cargo). Success
is **re-resolution**, never an exit code. `BLACKHEART_AUTO_INSTALL=off` turns it
off; an official *remote* installer (`install.sh`, rustup, scarb, aptos, sui —
`REMOTE_RECIPES`) runs only with `BLACKHEART_ALLOW_REMOTE_INSTALLER=1`, because
a shell pipe is a supply-chain action; a rustup *component* (clippy) is named as
one rather than guessed at. It is wired into the paths that need a binary:
`run_external` (every registered scanner/engine), `poc run`/`pocgen`, `fork`,
`ingest runner`, `live_v3_fork`, `targets`, `dvdf`, the metamorphic fork, the
historical corpus, `repro/lang|cairo|move`, and the source pipeline, which
installs what the *detected stack* needs before the run (`ensure_stack`, a
`toolchain` stage) and names any tool it could not install in a clean verdict —
with `--auto-install` / `--no-auto-install` on `pipeline` and `solve`, and
`blackheart tools install [TOOL…]` for the registry.
**The stack-level preflight is one seam, and every work command reaches it**
(`toolchain/preflight.py::prepare_source`). A toolchain is a property of the
*tree*, not of the command that opened it, so `ensure_stack` was reachable only
through `pipeline --source` and a tree could get its tools installed by one
command and not by another: `hunt --source`, `bugfactory`, `formulate`,
`relations`, `unnamed` and every gated work command now run the same preflight
(the cloud gate calls it when it lets the work through, so work that must run on
the machine is never provisioned here), the pipeline shares the same call, and a
tree is planned **once per process** so three entry points cost one walk. A tool
no recipe can provide is reported with its reason and the run's own verdict
carries the gap; `BLACKHEART_AUTO_INSTALL=off` disables it and says so.
Acceptance bar: `tests/test_toolchain_preflight.py`.
**A package manager's root owns its recipe family.** `cargo install --root
~/.blackheart/cargo` is not a venv, so the "a venv may only claim the registry
name it *is*" rule (which stops a dependency's console script shadowing a tool)
read every cargo tool as an impostor and refused to link it: `cargo-audit` 0.22.1
built and ran from `cargo/bin` while `ensure_tool` reported "the installer exited
0 but cargo-audit still does not resolve" and `tools verify` called it missing
(measured 2026-12-31). `_owned_names` now lets that root claim the tools its own
family installs, so `cargo-audit`/`cargo-deny`/`cargo-fuzz` resolve, and a
dependency script named after another registered tool is still never linked.
Acceptance bar: `tests/test_auto_ensure.py`
(`test_a_package_manager_root_links_its_own_tools_into_the_bin_root`). A recipe that pins a
release the host's toolchain cannot build is retried at the release **cargo's own
message names** ("`cargo-audit 0.22.1` supports rustc 1.85"), keeping `--locked`
so the older lockfile pins buildable dependencies; a failure that names no
release is reported verbatim, never guessed at. Measured on this host: six
missing scanners (`bandit`, `pip-audit`, `njsscan`, `retire`, `cppcheck`,
`clang-tidy`) installed unattended, and `bandit` then produced its HIGH-severity
`B602` lead through `run_external` in the same call; `tools install
--allow-remote-installer` (consent) then brought the live-protocol layer
(`ffuf`, `nuclei`, `katana`, `subfinder`, …), and `tools verify` went from 18
functional / 19 missing to **36 functional / 1 missing** — `cargo-fuzz`, which
needs nightly. Installation is not execution: `pip-audit`-style tools that need
project input are installed and still reported as needing it. Acceptance bar:
`tests/test_auto_ensure.py`.

**An install is single-flight, per tool, across processes**
(`toolchain/lockfile.py`, `single_flight`). Mission 03 measured the defect this
closes: a `pipeline` run overlapping `engines bootstrap`/`tools install` reported
four tools as unresolvable ("installer exited 0 but <tool> still does not
resolve"), because the resolver answered "absent" for the whole duration of
another process's install and the install then *succeeded* — a race recorded as a
missing tool. `ensure_tool` takes an exclusive `flock` on
`~/.blackheart/locks/<tool>.lock` (one global `apt.lock` for `apt`/`dpkg`, which
cannot run concurrently) around the decision **and** the recipe, and **re-resolves
inside the lock**, so a waiting run finds the binary and says "installed by
another process while this run waited for the install lock". Three rules are
load-bearing: a lock that cannot be taken is reported, never silently skipped
(`InstallLockTimeout` names the holder's duration and the limit, default 1800 s,
and the install does **not** run believing it is exclusive); a host without
`fcntl` degrades to a no-op that says so (`supported=False`) instead of failing
every install; and the lock directory is created by the caller, so a read-only
home is a reported reason, not a crash. Acceptance bars:
`tests/test_install_lock.py`, `tests/test_auto_ensure.py`.

**The gate is enforced at the engine boundary, not only at the CLI**
(`blackheart/toolchain/enforce.py`). `run_sequence` in both executors, the statespace
explorer, `hunt()`, `Campaign.run_active`, `EngineOrchestrator.run`, every
`EngineAdapter.execute_scan` (wrapped in `__init_subclass__`, so adapters written
later are covered) and the EVM/live runtimes take `compatibility=` and refuse to
touch a target without a validated record **bound to it** (`target_component`,
`repository`, `commit`, plus an optional `control_component` for the guarded twin
a differential check compares against — a comparison, never a grant for a third
component); nested runs inherit an authority and cannot widen it. A registry alias
and the model's canonical name are one component, so the entry point declares
both resolved names on the authority (`Authority.grants`) and the hunt boundary
and the engine boundary bind the same record. On
the CLI that is `--compatibility RECORD` for `hunt`, `campaign` and `engines run`;
a blocked run exits 2 and names the failed field and the remedy. The repository's
own fixtures execute under `self_test_record()` (wildcard component, bound to
`repository="blackheart"`, which is why it cannot authorise a third-party target),
installed by `@_fixture_command` for fixture-only commands and by
`tests/conftest.py` for the suite. Acceptance bar:
`tests/test_engine_enforcement.py` — a blocked run must leave the engine's
invocation count at zero, not merely print an error.

The **findings repository** (`blackheart/findings/`, `blackheart findings`) is
where every meaningful investigation leaves its permanent record. Confirmation is
evidence-gated: a finding cannot become `CONFIRMED` without evidence, an
independent verification result, and a named reviewer, and the CLI's only path to
`CONFIRMED` resolves every evidence reference against the evidence store.

The repository exports **SARIF 2.1.0** (`blackheart findings sarif`,
`findings export --format sarif`). The result `level` is only a presentation
hint: the record's verdict and the **evidence-gated** `confirmed` answer travel
in `properties`, the full A-J record is embedded for a lossless round-trip, and
`from_sarif` re-applies the confirmation gate and checks the record digest, so a
hand-edited log cannot launder a `CONFIRMED` claim. Acceptance bar:
`tests/test_sarif.py`; see `docs/SARIF.md`.

The **incremental baseline** (`blackheart/baseline.py`, `blackheart baseline`)
stores each finding's content fingerprint -- the same one SARIF emits -- and
compares a fresh repository against it as **new / resolved / changed /
unchanged**. A re-recorded finding with a new id or title is unchanged; a verdict
or severity move is changed, not new; `--fail-on-new` exits 1 for CI. It covers
findings, not raw ingest flags, and a moved root-cause line is a new identity.
Acceptance bar: `tests/test_baseline.py`; see `docs/BASELINE.md`.

**Reviewer-model support is optional, never a hard dependency.** Gate 6 of the
verifier records the reviewer's real provenance
(`ReviewIndependence.INDEPENDENT_MODEL` / `SAME_MODEL` / `UNRECORDED`) and refuses
to call a same-model review independent. `resolve_reviewer_model` reports three
distinct states — `configured` (a distinct provider has a key), `verified` (a
liveness probe proved the credential works), and `available` (both) — so a key that
is present but invalid is never read as an independent reviewer. When no verified
reviewer is configured, the workflow falls back to a **same-model adversarial
review in a fresh context**, recorded honestly as `SAME_MODEL`, refused at
`CONFIRMED` and at report submission. Core research and release run with zero
providers; `blackheart models reviewer` shows the resolution without ever failing.
Provenance is a *claim* and the gate-6 result is the *record*, so both are checked
against each other: a record whose reviewer label contradicts an
`INDEPENDENT_MODEL` claim, a finding whose gate-6 detail contradicts it, or an
`INDEPENDENT_MODEL` claim resting on a legacy detail that names no provenance,
fails closed rather than being read as independent. The rule lives in one place,
`blackheart.models.evidenced_review_independence`, and both the report layer and
the findings repository apply it, so neither path is the weaker one;
`blackheart.models.gate6_detail` is the single definition of the canonical detail.
See `docs/MULTI_MODEL.md` §7.

**The official bounty policy is the sole eligibility authority**
(`blackheart/bounty/gate.py`, `blackheart bounty gate`). A candidate is
submission-ready only when it passes four gates: **A** official policy
verification (program, policy URL, retrieval date, revision, scope, exclusions,
severity definitions, required impact, reward conditions), **B** technical
validation (component + version, attack path, prerequisites, impact, affected
deployment, independent reproduction, evidence, root cause), **C** eligibility
assessment against the published rules (scope, class, severity definition,
exclusions, known/fixed/duplicate, extra evidence, reward availability, cited
policy sections) and **D** a disposition of `A_SUBMISSION_READY`,
`B_POTENTIALLY_PAYABLE`, `C_VALID_NOT_PAYABLE`, `D_INVALID_OR_DISPROVEN`,
`E_INFORMATIONAL` or `F_NOT_ASSESSED`. Dispositions are not severity classes: a
valid Low or Medium stays eligible when the program's own rules say so. **No
internal score, generic numeric threshold, or universal severity-to-payout
assumption may decide eligibility** — `research_score` is prioritisation metadata
the gate never reads, and `assert_submission_ready` is the single enforcement
point. **The program's own known-issue corpus is a mandatory Gate C input:** no
candidate can reach `B_POTENTIALLY_PAYABLE` or `A_SUBMISSION_READY` until
`apply_known_issues` records `NOVEL`; `KNOWN` is `C_VALID_NOT_PAYABLE`, while
`POSSIBLY_KNOWN`, `UNVERIFIED` or an absent screen is `F_NOT_ASSESSED` with
`BLOCKED — PROGRAM KNOWN-ISSUE CORPUS NOT VERIFIED`. A policy-gated
`blackheart mission` requires `--known-issues`, and autonomy carries the corpus
on the mission spec. If the official policy cannot be retrieved or verified the answer is
`BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED`; the finding may stay documented
while its bounty eligibility is blocked. A policy's **second scope window**
(`In scope from ...`) and its **staged components** ("under active remediation")
are preserved by `program_intel` and checked by the gate: a staged component is
`VALID_NOT_PAYABLE`, and an unverified effective date is `POTENTIALLY_PAYABLE`.
Acceptance bar: `tests/test_policy_temporal.py`. The rule lives in
`blackheart/doctrine.py` (`BOUNTY_GATE_RULE`, `BOUNTY_GATES`,
`BOUNTY_DISPOSITIONS`, `BOUNTY_POLICY_UNVERIFIED`) and is rendered into every role
prompt. Acceptance bar: `tests/test_bounty_gate.py`.

**A duplicate check must actually have searched.** `A_SUBMISSION_READY` also
requires a recorded novelty check, and the gate decides that on its own evidence:
an absent `duplicate_check`, `not searched`, `UNKNOWN`, `unverified` or a
`possible known issue` band is `B_POTENTIALLY_PAYABLE` with a blocker naming the
missing check (`blackheart.bounty.gate.duplicate_check_established`). `UNKNOWN`
is never `NO_MATCH`. The check is run in one place and enforced everywhere it
counts: `bounty gate --dedupe`, `scoreboard record --event SUBMITTED --record
cand.json [--dedupe]` (an unready candidate is refused, so the funnel cannot
count it) and `engage report --gate-record cand.json [--dedupe]` (no submission
package renders unless the gate cleared it).

**One command stops at a bounty determination.** `blackheart mission --policy
program.json [--dedupe] [--known-issues PROGRAM]` runs the source pipeline, turns
the certified witness into a `CandidateRecord` from what the run actually
produced (witness status, verification independence, a bound deployment truth,
the official policy text), applies the known-issue corpus and the live duplicate
check, and writes the gate's determination into `mission.json` and `MISSION.md`.
It stops there: it does not render a submission package, and a source-level
witness without a bound deployment is `POTENTIALLY PAYABLE`, never `PAYABLE`.
`--deployment binding.json` supplies the record `deployment bind` writes; it is
used only when bound, valid, and for the same component and source files, and a
`BLOCKED` binding leaves the deployment unknown rather than disproven.
`--severity low|medium|high|critical` states the impact assessment; the
program's own table then decides whether it pays
(`blackheart.bounty.pricing.price_severity`, enforced in the gate: a table that
does not pay a severity outranks an asserted reward). Acceptance bar:
`tests/test_mission.py`, `tests/test_bounty_pricing.py`.
The reviewer is handed what it needs to decide: the **guarded control's actual
run** (and its assertion), the universal value ledger, and the solvency evidence,
because a material that only says `control_integrity: passed=True` is
unfalsifiable and a real independent model answers `REJECT`. A policy scope line
that annotates its asset (`https://github.com/acme/x` -- the Vault contracts,
`Vault at 0x...`, `ACME Vault (Solidity)`) still names it, matched on whole tokens
so `VaultRegistry` never matches `Vault`. Acceptance bars:
`tests/test_mission.py::test_a_scope_line_that_annotates_the_asset_still_names_it`,
`::test_the_review_material_carries_the_control_run_and_the_value_ledger`.

**The last mile to PAYABLE is wired, and it is evidence-gated at every step.**
A source run records `SOURCE_ONLY`, so `FindingRecord.confirm()` refuses it. When
the mission is given a binding that proves *this tree is the deployed runtime*
(component, source files, recompilation, equivalence and the truth record), the
record carries that truth and `confirm()` is re-run — the evidence gate still
decides, so a missing evidence id or reviewer keeps it unconfirmed
(`mission._bind_record_to_deployment`). `deployment bind --source PATH` and
`mission --deployment-source PATH` bind the operator's own tree instead of an
explorer-verified bundle; the runtime comparison is unchanged and the record says
`source_origin=local-source` rather than claiming an explorer published it. The
gate's own rule — PAYABLE requires `review_independence == INDEPENDENT_MODEL` —
is satisfied by `mission --review`, which calls `reviewer.independent_review` and
records the reviewer only when it is a *distinct verified* model **and** answers
`VERDICT: CONFIRM`; `UNAVAILABLE`, an error, or `REJECT` leaves the record at
`UNRECORDED` and PAYABLE blocked (`mission._apply_review`, the review text stored
as evidence). The reviewer's answer is part of the artifact, not a footnote: the
review (provider, model, verdict, evidence id, excerpt) is rendered in
`MISSION.md`, and a `REJECT` is shown beside the record it refuses. The pipeline's
`finding` stage is rewritten when a binding re-confirms the record, so the
artifact never reports `STRONGLY_SUPPORTED` under a `CONFIRMED` header. The
control is never fabricated: a `--control-source` (the patched twin) must reject
the same sequence, so `control_integrity` fails without one.
Acceptance bars: `tests/test_mission.py` (bound deployment confirms; unbound,
not-runtime-bound, REJECT and UNAVAILABLE never do; the stage reports the final
status; a rejection renders with its evidence), `tests/test_deployment_binding.py`
(local-source binding and its honest provenance).

Measured end to end, one command, no hand-editing: a fixture tree whose guarded
twin implements the same API was bound to a local `anvil` deployment
(`source_bound=true`, `EXACT` runtime), its witness rendered and run as a Foundry
PoC (`test_protocol_witness` PASS, `test_control_rejects` FAIL), reviewed
`CONFIRM` by a distinct verified model, screened `NOVEL` against the corpus and
priced `high` from the policy's own table; with the live duplicate check the gate
returns `PAYABLE` / `A_SUBMISSION_READY` with no blockers. The first run of the
same command **without** `--poc` was `POTENTIALLY PAYABLE`, and the reviewer's
`REJECT` named the reason (no guarded-control run). The machinery is proven; a
real payout additionally needs a real program and a real target.

**Capability is ranked by what blocks the goal, not graded by opinion.**
`blackheart capability --rank` (`blackheart/capability_ranking.py`,
`docs/CAPABILITY_RANKING.md`) scores every capability on a six-rung ladder --
`ABSENT` / `LEAD` / `MODELLED` / `EXECUTED` / `BOUND` / `PAYABLE`, each rung a
claim about what a command *did* on real code -- and ranks by
`len(blocks) * (target - level)`: the width of the blockage times the distance
left. The answer to "can it find a payable bug unaided" is a conjunction
(`not any(row.open)`), never a score, so one capability below target makes it
`No` however strong the rest is. Current binding constraint: `source-model`
(MODELLED at 2, target 5) -- the live whitechain run modelled 6 of 20 `Bridge`
operations with 34 reachable gaps -- then `control-synthesis` (2), then
`contract-selection` (2), then `toolchain-portability` (4). Every row names its
evidence, what is lacking, the next action and acceptance paths that a test
asserts exist; the doc must equal the renderer or `tests/test_capability_ranking.py`
fails. Do not raise a level without a measurement, and do not rank a capability
up because its module got bigger.

**One command finds a program and gets to work.** `blackheart recruit
{list,plan,run}` (`blackheart/recruit/`) is the intake layer: it reads candidate
programs from the watchlist registry or an operator file, fetches each one's
*official* policy, decides from that policy alone, materializes the in-scope
repository read-only, builds the program's own known-issue corpus with
`preflight`, and runs the existing `mission`. `--protocol` composes the target's
call closure into one protocol model before certifying, so a cross-contract call
is modelled instead of reported as an external gap -- and a wider honest surface
is reported when the closure carries unmodelled code, never a narrower clean. It
adds no engine. Four refusals
are load-bearing: an unreadable policy is `BLOCKED_POLICY`
(`BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED`), a policy that forbids
automated analysis *of the source* is `BLOCKED_AUTOMATION` (a ban on scanning
*live assets* is a testing restriction and does not block source review), a
scope with no repository is `NO_SOURCE`, and a non-HTTPS repository spec is
refused because it would read the operator's host. `ACTIVE_TESTING` is granted
when the program permits submission and does not restrict live testing;
`READ_ONLY_SOURCE_REVIEW` is the fallback when it restricts live testing or does
not permit submission. Every action still passes the per-asset authorization
record and the noise governor. Measured on a live program
(`whitechain-labs/bridge-contracts`, 143 files, commit `a9b7a82e`): policy read,
9 known issues excluded, `Bridge` modelled 6 of 20 operations, certify
`INCOMPLETE` with 34 reachable gaps, payable `UNRESOLVED` -- the honest wall,
never a clean result. The contract ranking it records is information, not a
decision: ranking by model fit alone picked a fully modelled OpenZeppelin base
over the bridge, so `--contract` stays the operator's. Acceptance bar:
`tests/test_recruit.py`; see `docs/RECRUIT.md`.

**One driver composes the whole mission.** `blackheart driver --source PATH
[--policy program.json] --authorized-by WHO --scope PATH [--profile NAME]` runs
`hunt` -> `adversary search` -> the source `pipeline` -> the bounty gate under
one authorization, and writes one machine-readable `driver.json`. The boundary
is real: an unauthorized or out-of-scope target is `REFUSED` with an empty stage
list **before any engine runs** (the CLI exits 2), and the decision is the
strongest evidence the run produced (the gate's determination, else a
confirmed/reproduced/verified result, else `NOT_FOUND`/`UNMODELLED`/
`NO_DECISION`). It adds no engine. Acceptance bar: `tests/test_driver.py`; see
`docs/DRIVER.md`.

**One layer composes every ecosystem, and it adds no engine.**
`blackheart/universal/` (`blackheart universal {ingest,discover,plan,adapters,
run,status,verify,export-store,import-store,runtimes,tools}`) turns one bounty
programme into a bounded research run on any stack the repository can model. It
honours the **one name boundary** (`blackheart/languages.py`): a language's tier
(`EXECUTABLE`/`REPRO_ONLY`/`LEADS_ONLY`/`INFRA`), its earning module and its
mandatory limitation are read from that registry, never restated. Every phase
calls a tested module and keeps its verdict — ingestion normalises a policy with
`program_intel`, discovery reads `source_tree` + the ecosystem descriptors, gaps
reuse `toolchain.plan_provision`, research calls the source pipeline and the
hunt, control replay uses `repro/*`, verification is the pipeline's own. The
refusals are load-bearing: an unreadable policy is `BLOCKED_POLICY`, a scope with
no repository is `NO_SOURCE`, a test that needs a runtime this host lacks is
`ABSENT`/`UNUSABLE`/`NO_REPLAY` with the docs, and a witness on an excluded asset
(or excluded *function*) is a lead, never a finding.

Four rules keep it honest. **A missing tool is found, then the operator decides**
(`toolsearch.py`: keyless GitHub/PyPI/crates/npm, a name-based relevance rule, a
pinned recipe or none, `tools accept` → overlay registry, `tools install` through
the isolated builder — a search that ends in an unusable tool reports `UNUSABLE`
with the tool's words). **A documentation-derived adapter stops at `PROBE_ONLY`**
(`propose.py`): it states by name what it did not model and never registers.

**A runtime is `READY` only when its resolved binary answers** (`runtimes.py`),
which is how `aptos` became a real replay (`aptos move test`, REPRODUCED) and how
the TON CLI was reported unusable instead of assumed working. **A record verifies
or it is not a record** (`record.py`: content-addressed over a *canonical*
serialisation, because the store writes `sort_keys=True`; `verify`/`export-store`
/`import-store` re-walk the chains and re-resolve the tools a transferred store
names, so provenance is never read as availability). Acceptance bars:
`tests/test_universal.py`, `tests/test_universal_persist.py`,
`tests/test_universal_toolsearch.py`, `tests/test_universal_runtime.py`; see
`docs/universal/` (ten reports, each separating implemented / tested / partial /
not implemented).

## The mission outranks the work: the Mission Integrity Controller

The operator's assignment is the one thing every other activity is subordinate
to. `blackheart/mission_integrity.py` keeps a persistent, verifiable record of it
(objective, target, authorised scope, non-goals, deliverables, acceptance
criteria, phase, completed/outstanding work, evidence, blockers, checkpoint) and
guards the actions that could quietly displace it.

- Research that shares no token with the assignment is refused as unrelated.
- Maintenance is a supporting operation: it needs a reason, a bounded scope and a
  return path, and control returns to the interrupted phase. No recursive repair.
- **The mission is in force, not passed.** `start` registers the record,
  `find_active_mission()` resolves it (the environment variable, then a
  conventional record under the working directory, then the registered pointer),
  and `loop.policy.decide` / `selfimprove.apply` ask when they were handed no
  controller -- so an external action is guarded on a path that never wired the
  argument. A record that exists but cannot be read refuses the action instead of
  reading as "no mission"; a completed or cancelled mission is deregistered; a
  local action is never gated.
- `selfimprove.apply(..., mission=ctl)` refuses a non-active mission and records
  the provision as maintenance; `loop.policy.decide(..., mission=ctl)` consults
  the guard for external actions.
- Every guard decision -- allowed or refused -- is written to the record, so a
  refusal is evidence rather than a silence.
- `complete()` requires evidence; an empty response, a timeout or a tool failure
  is never completion; `finish()` refuses while any criterion is unmet.
- `recover()` restores the last verified checkpoint, not the last attempt.

Operate it with `blackheart mission-integrity` (`start`, `status`, `active`,
`guard`, `complete`, `finish`, `checkpoint`, `recover`); see
`docs/MISSION_INTEGRITY.md`. The relevance check is a token heuristic (a drift
brake, not a semantic judge) and the digest detects a hand edit, not a host
compromise -- both are stated in the doc.

## The operating restrictions are a floor, not a checklist

`blackheart/mandate.py` (`blackheart restrictions`) states the ten limits this
work runs under and binds each to the mechanism that enforces it -- the
authorization record, the read-only source-review grant, the noise governor, the
evidence gate, the deployment-truth gate, the no-threshold rule in `bounty gate`,
the disclosure guard and the merge gate. `docs/RESTRICTIONS.md` is generated
from the module, and `tests/test_restrictions.py` fails if the document drifts,
if a named enforcement point is deleted, or if the gate stops implementing the
condition the restriction claims -- it reads the conditions out of
`blackheart/mergegate.py` and the delegation out of the workflows, so neither
half can drift alone.

**The unattended chain has three halves, and each one is a gate, not a script.**
`blackheart/mergegate.py` (`blackheart mergegate`) holds the decision logic and
`tests/test_mergegate.py` drives every branch of it over a recorded `gh`/`git`
transcript:

- **open** (`auto-pr.yml`): a pushed branch gets its pull request from its own
  head commit, and the `ci` run that gates it is started *by name*, because a
  pull request opened with `GITHUB_TOKEN` raises no `pull_request` event -- the
  run would otherwise never exist and the pull request would wait forever. The
  dispatch is keyed to the **head commit**, so every later push re-gates its own
  head too (the second push used to open nothing and start nothing, so its head
  waited for a run that could not exist), a head that already has a run is left
  alone, and a dispatch that fails is a `REFUSE`. In `ci.yml` every gate after
  the install carries `if: !cancelled()`, so a red lint step no longer ends the
  job and hides mypy, the suite and the other gates behind it;
- **merge** (`auto-merge.yml`): a pull request merges itself when `ci` on its own
  head is green, its head is a branch in this repository (a fork is refused),
  it is not a draft, it carries no `no-automerge` veto and no finding or
  submission artifact, and the merge names the head it verified. The gate fires
  on `pull_request` *and* on `workflow_run`, which is what lets a bot-opened pull
  request reach it, and a `WAIT` or `REFUSE` reason is written onto the pull
  request itself -- once, marked as the gate's own -- because an instruction only
  a person can carry out ("mark it ready") is useless in a workflow log;
- **rescue** (`rescue-main.yml`): a red `main` repairs itself. The failing head
  is re-run once (a flake is not a breakage); if it fails again and its parent's
  `ci` was green, the commit is **reverted** through its own pull request rather
  than patched, because a machine may restore the last known-good state and may
  not invent a fix. A parent that was already red, a rescue that already exists
  for this head, or a re-run that cannot start escalates to a person instead of
  reverting -- a machine that keeps reverting can walk `main` back through a
  week of work. The gate never executes the tree it is deciding about: every
  workflow checks out the default branch.

They are a floor: item 8 above (authorization first, local/forks only, no
destructive testing, no fabricated evidence) and item 9 (the operator's word) are
in tension only in appearance -- the restrictions are the one thing the operator's
word cannot override. A run that would cross one stops and reports the boundary.

**Authorization is granted once, not per mission** (`blackheart/authz/envelope.py`).
The operator writes one dated envelope naming the programs they authorize, the
assets each covers and the mode (`ACTIVE_TESTING` / `READ_ONLY_SOURCE_REVIEW` /
`MONITOR`); every run then reads it and acts inside it, with no per-target flag and
no prompt. `Target.submission_permitted` consults it (`authz_source == "envelope"`),
and `Envelope.authorization_record` builds the dated record the existing gate
already consumes, so `assert_authorized` still decides every asset. The envelope
grants the operator's two gates and nothing else: a program's own facts
(`program_status`, `ai_agent_allowed`) are never overridden, an asset outside a
grant is refused, and an absent, unsigned, undated, expired, unparsable or
unknown-mode envelope authorizes nothing -- each is a reason, never a silent
grant. A grant that stays silent about eligibility leaves the gate closed. Do not
replace this with "no record means permission": that removes the one condition
the operator's word cannot override. Acceptance bar:
`tests/test_authz_envelope.py`.

## A witness becomes an executable bundle, and the bundle is executed

`blackheart/exploit/bundle.py` (`blackheart exploit`) is the last mile: a
certified witness becomes the artifact an exploit bot holds -- an ordered list of
`(from, to, calldata, value)` steps against a deployed address -- and that bundle
runs on a local fork so the claim is measured on real code. It adds no search:
detection stays with the certifier, the planner and the relations engine.

Five rules are load-bearing. **Nothing is invented**: the ABI comes from the
contract's own declarations, and a step whose argument the witness does not carry
is refused by name, because an invented argument is a different call. **An actor
is an account, not a label**: `--actors` maps the model's names to addresses and a
label with no mapping is refused. **Forking is a read, sending is not**: the
upstream RPC may be public (a mainnet fork is exactly that), while every message
goes to an `anvil` this process started on loopback, and `broadcast()` refuses by
name -- there is no signing path. **An unpriced gain is never a profit**: a token
that moved with no declared price is `UNPRICED`. And **a revert is measured too**:
the delta decides, so a partial sequence that still moved value is reported as it
is.

Measured end to end on `tests/fixtures/unfunded_credit/CreditVault.sol`, compiled
with forge and deployed on a local anvil: a real user deposits 1 ETH, the bundle
runs `credit(attacker, 1 ETH)` then `claim()`, and reports `EXECUTED`,
`attacker ether delta 0.99987 ETH`, `PROFITABLE`, vault left `0.0 ETH` -- a real
drain. The first run against an **empty** vault reverted, which is the honest
lesson a model cannot state: the defect needs somebody else's money present to
become a theft. Acceptance bar: `tests/test_exploit_bundle.py` (the live case is
`-m slow` and skips without `anvil`/`forge`); see `docs/EXPLOIT.md`.

**Borrowed capital is a first-class part of the bundle.** `--capital` states a
flash loan, the attacker is funded with `capital + own_capital` (never with a
simulation balance it did not have to return), and the debt is subtracted before
anything counts: `net = held - debt`, profit `= net - own_capital`. A bundle that
cannot cover its debt is `UNREPAID` -- a real lender would revert it -- so it is
never reported as a profit. Measured on the same two steps with a 1 ETH victim
deposit: funded with simulation money the delta is 0.99987 ETH, and funded by a
1 ETH loan the bundle holds 1.99989 ETH, owes 1.0009 ETH and nets 0.99899 ETH --
**own capital 0, profitable, vault empty**. That is the difference between "the
attacker has money" and "the attacker borrowed it and still came out ahead", and
it is the number a flash claim has to be made of. The loan is an accounting
composition; an Aave-style `flashLoan` callback contract is the next step.

**The attacker's contract exists, and the loan is real.** `blackheart/exploit/
contracts/` carries `FlashLender` + `FlashBorrower`, compiled with the tree's own
toolchain and deployed on the local node (`exploit/flash.py`); `flash_bundle`
compiles a witness into **one** `attack(amount, calls)` transaction that borrows,
executes, repays and sweeps. Inside the borrower the target sees
`msg.sender == borrower`, so the witness's attacker actor is bound to the
borrower's address, not to the sending EOA -- a real distinction that decides
whether the calldata addresses the right party. Measured on the fixture: one
transaction, 548 bytes, attacker +0.99898 ETH, the lender back to its funded
balance **plus the fee**, vault empty. The repayment rule is enforced twice on
purpose -- the accounting path reports `UNREPAID`, and the lender's own `require`
reverts the whole transaction -- so a bundle cannot lie past both.

**A dormant defect has a measured detonation threshold.** A broken relation is a
statement about code, not about the world: the same bundle reverts against an
empty vault and pays out once somebody's money is in it. `exploit/preconditions.py`
(`exploit --sweep-setup`) re-runs one bundle under a swept dimension and reports
the smallest value at which it turns profitable, bisecting to the boundary --
measured on the fixture as `victim_deposit >= 1e18`, with `1e17` still reverting.
A sweep that never profits is `DORMANT` (a bounded negative, never a safe target),
a setup that could not run is `UNKNOWN`, and the reported number is a threshold an
operator can watch. This is the honest form of staying ahead: derive the class
from structure, prove it with a bundle, then measure when it goes live -- not a
prediction of an undescribed class from nothing.

**And a class can be minted that nobody described.** `blackheart/relations/
generate.py` (`blackheart relations novel --source PATH`) instantiates laws over
the state the code actually keeps -- every ledger against the cash in its own
contract, every part against its whole, every payout against the quantity it
claims to reduce -- and uses **agreement among siblings as the oracle**: the
operations that keep the law are the baseline, the one that does not is the
candidate. The class is defined by the outlier, so it never has to exist in a
catalogue; the category is looked up *after* the find. Measured on the fixture:
`bounded-by:CreditVault.deposits~CreditVault.__balance__@CreditVault.credit`,
minted from source with no hint, while the guarded twin mints nothing.
**Precision is the whole game and it is measured**: the first law space fired on
5 of 17 guarded twins because swept model inputs and counters were being paired
with cash, and the unsound `together` law was false for any contract that may hold
a donation. Two rules fixed it -- a model *input* is never a ledger, and a pair
must be **denominated** (some operation moves ledger and cash by the same amount)
-- after which **0 of 17 guarded twins fire** and `AsmBank`/`HolderVault` are
still minted. A minted class is a candidate: certify, bundle and price it before
calling it anything.

**The class runs in one command.** `relations novel --exploit --address A --rpc R`
takes the witness the probe already carries (breaking operation, actor,
parameters), appends the payout the model *declares* (a payout needing arguments is
reported absent, never invented), runs it against the target and prices it --
measured `PROFITABLE`, attacker +0.99987 ETH, from source with no catalogue. A
symbolic argument is **measured, not guessed**: every reading of a name that stands
where an address belongs is run and printed. And a lesson worth keeping: the same
bundle drained the vault on the node that owned the state and moved **nothing** on
a fork of that node, because a forked node signs an impersonated account's
transaction with its own default sender, so the payout landed on an address the
bundle never measured and the run read `NOT PROFITABLE`. `bundle.local_node` uses a
loopback node directly and forks only a remote one, where the fork is the only
read-only way in.

**A token loan is Aave's shape, not the ETH one with a different unit.**
`FlashLenderERC20`/`FlashBorrowerERC20` transfer the asset, call
`executeOperation`, and pull the amount plus the premium back with `transferFrom`
-- so the borrower must approve inside the callback or the transaction reverts.
Measured on `tests/fixtures/flash_erc20`: one transaction, no capital of the
attacker's own, the vault goes 2e18 -> **0**, the lender ends at **1e18 +
premium**, and the attacker keeps **1e18 - premium**; the guarded twin rejects
the same loan and the victim keeps the money. Two defects it exposed, both fixed
where they live: `build_bundle` sent every step to the bundle target, so an
`approve` aimed at the token went to the vault (a step may now carry its own
`to`), and `deploy` read the receipt once -- an accepted transaction is not a
mined one, so the receipt is polled.

## Attack what the project says about itself

An audited protocol is a survivor of other people's assumptions, so what is left is
often a **claim that is false** rather than a shape nobody scanned for. "Only the
owner can move funds." "Funds can only leave through `withdraw`." Those sentences
are published, relied on, and tested by nothing. `blackheart/claims/` (`blackheart
claims audit --source PATH [--docs FILE]`) mines them from NatSpec, comments and
the project's own documents, classifies each by *what would have to be true*, and
then -- adaptively, from the tree's stack, the invariants its model actually
derives, and what is installed -- picks the instrument that can falsify it. The
verdicts are not interchangeable: `BROKEN` (a witness), `SUSPECT` (a static lead),
`HOLDS_IN_BOUND` (an **executable** instrument ran and found nothing -- a bounded
negative, never a proof), `NO_LEAD` (only static rules could look, and they found
nothing: a fact about the rules, not a test of the claim), `UNTESTABLE` (with the
reason), `NO_MODEL`. On the real audited Ethos tree that distinction is what keeps
the report honest: 219 claims mined, 13 `HOLDS_IN_BOUND`, 117 `NO_LEAD`, 85
`SUSPECT`, 4 `UNTESTABLE`, 0 `BROKEN` -- the `NO_LEAD` majority is the backlog, and
calling it "held" would have been the lie. The load-bearing instrument is `custody`, the executable form
of "only X may move funds": a payout that reads a per-caller claim or compares the
caller to an authority is guarded -- even when the model could not lower that check
into a guard -- and a payout that consults nothing about its caller pays anyone.
It is measured from the rest state **and** a funded one, because a vault holds
nothing before it is funded and every payout would otherwise move zero. A claim about **capital** ("an attacker would need funds", "no borrowed funds can
be repaid in one transaction") is tested by the flash primitive, which funds the
actor for one atomic bundle and measures the end state against the debt: measured
on the real `SolvencyToken` model it searched **79,672 bundles at depth 3** and
reported `unprofitable ... a bounded miss, never a proof`, and on a model with no
per-actor asset family it is `UNMODELLED` with that reason. A claim stated in a
**document** (`--docs SECURITY.md`) needs `--contract NAME` when the tree carries
several models; the audit refuses to guess which contract a document is about.
A claim about **order or independence** ("the order of deposits does not matter")
is falsified by the metamorphic relations, which need no invariant: two equal
deposits by two actors run in both orders, and a first-mover bonus gives one 100
more shares and the other 100 fewer -- the claim contradicted by a measured pair
of runs, with the honest twin holding. The canonical phrasing of such a claim
("does not matter", "does not depend on", "independent of", "unaffected by",
"regardless of") is now a **modal** in the miner, because without it the claim
was never mined at all. A claim about a **sequence** ("the share price cannot be
moved within a single transaction") is priced by the venue model, and only a control that survives the
same attack turns the price into a broken claim -- without one it is a priced
lead and the verdict says `SUSPECT`, never `BROKEN`. Two defects surfaced on the
way: a static rule hit used to short-circuit the executable instrument that could
actually test the claim (an executable instrument now outranks the rule pack),
and a single-file audit scanned its *siblings* for rules, so an unrelated
neighbour file decided the verdict (a file audit reads that file). A claim that
states a **rounding direction** is executed by the exact-rational
differential, with the claim's own direction as the property; `Math.mulDiv` and
`Math.mulDivRoundingUp` are read as the division they perform (a `mulDiv` whose
rounding argument is a variable stays a named gap), and only the contract that
*publishes* the claim speaks for it -- judging a library's own ceiling helper
against the vault's claim was a measured false positive on an honest twin, and a
rounding claim constrains the *credit* functions (convert/deposit/withdraw/...),
never every helper, because a ceiling in a fee path rounds up in the protocol's
favour. The arithmetic reader follows the file's imports for a constant
(`WAD` lives in the protocol's own `MathConstants.sol`) and reads an embedded
`b0 + mulDiv(...)` as a rounding site whose reference is the same expression with
the division exact; measured on the live Ethos tree that models `_computeB`,
`getSignal` and `getPrice`, while the conversion functions stay fixed-point. On a
real audited contract whose NatSpec states its rounding (line 97 of
AdaptiveLMSRPricing.sol in the trust-ethos/ethos-smart-contracts tree, which this
repository does not carry) the claim is
reported `NO_LEAD` with the reason, because its arithmetic is fixed-point
(SD59x18) and the model cannot read it: the wall is named, not papered over.
Measured on
`tests/fixtures/claimed_safe`, where two trees publish identical comments and
differ by one guard: `ClaimedVault` **BROKEN** on 3 claims (evidence names the
unguarded `sweep`), `HonestVault` **HOLDS_IN_BOUND** on 2. Exit 0 broken, 1 held,
2 nothing audited; a tree that states nothing prints "not a clean tree". Acceptance
bar: `tests/test_claims.py`; see `docs/CLAIMS.md`.

## A claim is grounded in an artifact, or it is not made

`blackheart/grounding/` (`blackheart ground`) is the mechanical half of "a guess is
never a finding", applied to the statements an agent or a model *writes*. A claim
that names a file and line, a symbol, a verbatim quote, a command, an engine, an
objective class, an attack class, a test, a finding, an evidence id, a metric or
a URL is checked against that artifact. The four outcomes are `GROUNDED`,
`UNGROUNDED` (the artifact does not exist), `CONTRADICTED` (it exists and says
something else) and `UNVERIFIABLE` (it cannot be checked here, and is never
counted as grounded); only `GROUNDED` passes, and exit codes are 0 / 1 / 2
(grounded / partial / ungrounded-contradicted-empty). A path may not escape the
root, a symbol at another line is contradicted **and the real line is named**, a
quote is verbatim after whitespace normalisation only, a command is a command the
CLI parser registers (`benchmark fetch` yes, `benchmark teleport` no), and a
status word must be one the package's own code emits -- the vocabulary is
*observed from the code*, never curated by hand, so it cannot drift. `SAFE`,
`SECURE` and `VULNERABILITY_FREE` are contradicted by the doctrine; `CLEAN` is
grounded only with a named producer, because `differential-fuzz` really reports it
and it is never a security conclusion. The gate is enforced where fabrications
enter: `review.logic` grounds every model proposal's symbol, line and quote
against the exact file content it was shown, `hypothesis.llm` grounds the
`entry_point` against the supplied excerpt, and `ground_record` /
`confirm_with_grounding` refuse a `CONFIRMED` record whose citations do not
resolve, whose code quote is not in the file it names, whose evidence id is not in
the store, or which names no source at all. A backticked bare path is a citation too, so a document cannot name a module that
does not exist and read as "no references found": the path is resolved against the
document's own directory first (a harness README names its own test with a path
relative to the harness, e.g. `harnesses/adversarial/test/Fork.t.sol`) and then
the repository's own conventions (the root, the package --
a module is written `ingest/synthesize.py` -- the fixture tree, a dot-directory
written without its dot), and the root that answered is recorded. A citation of a tree this
repository does not carry is written `external:<path>` and is `UNVERIFIABLE` with
that reason; a path under a git-ignored store is `UNVERIFIABLE` too; and a path
inside a fenced block is quoted data (a tool's own output), never the author's
claim, because editing a recorded run to satisfy a linter would falsify it. Every
Markdown document in the repository is audited, and so is the instruction surface
-- the skills, the agents and the harness READMEs, where a prompt file may cite
nothing and a citation that names an absent path still fails. Measured 2026-12-28:
zero `UNGROUNDED` and zero `CONTRADICTED` across both sweeps, and zero `EMPTY` in
the `docs/` tree -- a count of documents is not written here, because it changes
with every doc added; `tests/test_grounding.py` enforces the properties, not a
total. A citation is never softened into a
plausible one, and a bounded negative is still never clean. Acceptance bar:
`tests/test_grounding.py`; see `docs/GROUNDING.md` and `skills/grounding-gate/`.

**A rendered report may not outrun the record it renders**
(`grounding/narrative.py`). A citation is only half of what a report can get
wrong; the other half cites nothing -- `MISSION.md` saying `CONFIRMED` over a
record that holds `STRONGLY_SUPPORTED`, or `PAYABLE` over `POTENTIALLY PAYABLE`,
which is the sentence a submission reviewer reads first. Every outcome word in the
text must be one the record's own **decision fields** carry (`status`, `verdict`,
`disposition`, `determination`, `payable`, `gate`, `confirmed`, `decision`); a
word the record does not carry is `UNSUPPORTED_VERDICT`, a word carried only in a
note is `CONTRADICTED_VERDICT`, and a compound outcome is one claim -- reporting
`PAYABLE` over `POTENTIALLY PAYABLE` has strengthened it, not restated it. A
negated outcome (`REPRODUCED, NOT CONFIRMED`) is the absence of a claim, and
reading it as one made the gate fire on the honest line; a cited `file:line` is
resolved through the claim gate; an absent record grounds nothing. `mission`
records the answer in `mission.json` (`narrative_grounding`) and appends a
`## Narrative grounding` section to `MISSION.md` when the text failed, and
`blackheart ground --report FILE --record-json FILE` audits any rendered artifact.
The gate can only refuse a sentence, never upgrade a verdict. Acceptance bar:
`tests/test_narrative_grounding.py`; see `docs/GROUNDING.md`.

**The repository's own documents are audited as claims** (`grounding/selfaudit.py`,
`blackheart ground --self`), because the documents an agent writes are the ones
nobody remembers to audit and a hallucinated path, test or command in them is read
by the next agent as fact. Every backticked path, `file:line`, test name and
`blackheart <command>` in `README.md`, `AGENTS.md`, `CHANGELOG.md`, `docs/`,
`skills/` and `agents/` must resolve. Exit 2 is reserved for a **false** claim
(`UNGROUNDED`: the artifact does not exist; `CONTRADICTED`: it exists and says
something else, such as a line past the end of its file); a reference to a
third-party tree (`external:...`) or a URL is `UNVERIFIABLE` and is counted and
printed, never failed, because failing on it would teach the operator to ignore
the gate. It is a CI step, so a document cannot merge with an invented citation.
Acceptance bar: `tests/test_grounding_selfaudit.py`.

## A session starts by resuming

An unattended session does not wait to be told. `blackheart resume` reads the
state on disk -- the watch registry and the authorisation each program's own
policy already grants -- and prints the targets to start, live-capable first,
naming why every other one is not started. Run it before anything else, start the
first item with `blackheart autohunt` (or `blackheart drive`), and report what you
started instead of asking what to do.

The operator's priority target is woken **before any other task**: `instabox`
leads every plan (`BLACKHEART_RESUME_PRIORITY` changes the order, a
comma-separated list). Priority decides order only — it never authorises a target
the program's own policy does not permit, and a priority name the registry does
not carry is simply not offered.

It runs no engine and authorises nothing itself: an item is offered only when the
program's own policy permits the work, and a policy that restricts live testing
starts in source-review mode, because a restriction narrows the work rather than
forbidding it. An empty plan is `nothing to start` with the reason for every
target, never a silent clean.

## How to work here

1. **Read the mindset first.** `python3 -m blackheart mindset` before anything
   else. It is the core of the work, not a preamble.
2. **Run the doctrine.** `python3 -m blackheart doctrine` — follow the six-phase
   lifecycle; do not skip a gate.
3. **Be an operator, not a summariser.** Prove how a system breaks; do not list
   what might be weak. Run a siege, not a survey: commit to one target, go where
   the audits stopped looking, and use the tools that find subtle defects
   (invariant fuzzing, symbolic execution, differential testing) rather than only
   reading code.
4. **Stay unprivileged.** An attack that needs a role, a key, or a trusted-peer
   position is not this attacker's attack. Say so and move on.
5. **Assume nothing is proved until it runs.** A chain is a hypothesis until it
   runs; a failing test is not a vulnerability.
6. **Document every meaningful investigation.** Record it with
   `blackheart findings`; a confirmed vulnerability must have evidence and an
   independent verification.
7. **Report honestly.** State what you verified, what you did not, and why. A
   truthful "unverified" beats a confident summary you cannot back up.
8. **Respect the safety rules** in `skills/blackheart/SKILL.md` and
   `docs/ARCHITECTURE.md`: authorization first, local/forks only, no destructive
   production testing, no fabricated evidence.
9. **The operator's word is the mission.** It is a directive to act, not a topic to
   discuss — do the work it names and report the result. This rule lives in
   `blackheart/mindset.py` (`OPERATOR_AUTHORITY`) and reaches every layer: the role
   prompts, every agent (`agent_lens_block`, `agents/*.md`), and the skills. The
   only thing it cannot override is the safety floor in item 8.
10. **Pass the pre-report gate before a PoC or a report.** A mechanism-only claim
    — the contract *can* do X, but no real user's funds are shown lost — is a
    lead, not a finding. Run the six target-agnostic questions in
    `skills/finding-triage/SKILL.md` ("The pre-report gate"): documented
    behaviour, victim path, atomicity, root-cause dedup, privilege, impact — then
    red-team your own finding and rebut the strongest rejection with a test. If
    you cannot rebut it, do not submit.

## A finding is not live until the deployment is

A source-level witness is a lead, never a live vulnerability. `FindingRecord.confirm()`
requires `LIVE` deployment truth: a verified source bound to real deployed runtime code
(`blackheart/liveness.py`). A source-only record is `STRONGLY_SUPPORTED`, and
`blackheart engage report` refuses to render it; `pipeline --report` records the refusal
instead of writing a submittable report. The only exception is an explicit program policy
that covers undeployed source, recorded with `source_only_authorized=True` and
`source_only_policy`. Check a deployment read-only with
`blackheart deployment check --chain 1 --address 0x...`; the statuses are `LIVE`,
`NOT_DEPLOYED`, `STALE_SOURCE` and `UNKNOWN`. Do not submit a `STRONGLY_SUPPORTED`
finding, and do not hand-edit a record to `CONFIRMED`: the gate re-applies on
`is_confirmed`, SARIF import and the bounty gate.

**A binding compares the *component's* artifact, at the *deployed* address, with
the *tree's own settings*.** `deployment bind --source PATH --component NAME`
selects the artifact **by name** (`_choose_artifact(..., contract_name)`) — never
"whichever compiled artifact binds", which once compared `EthosProfile` against
the largest artifact in its closure and reported a false block; compares the
**proxy implementation** for an EIP-1967 proxy (the proxy is a 76-byte forwarder,
so a tree-vs-proxy comparison can never match); honours `cbor_metadata = false`
(without it a recompile carries a 13-byte CBOR tail the deployment does not have,
so a byte-identical source reads as a length mismatch); and masks solc's own
`deployedBytecode.immutableReferences` ranges (`IMMUTABLES_MASKED`), because the
immutable slots are constructor inputs, not source. `IMMUTABLES_MASKED` and
`METADATA_ONLY` are *bindings*, never equivalence proofs, and
`validate_deployment_truth` accepts them only when the layout and AST checks do
not contradict them. A component the build did not produce is a gap, not a guess.
The selector diff must come from the **dispatcher**: counting every `PUSH4`
immediate counts OZ 5 custom-error selectors, `Panic(uint256)` and a `0x63` byte
inside pushed data, so a runtime with the tree's own six functions read as
carrying six *extra* selectors (`selectors_in_bytecode` now uses
`deployed_selectors.analyse_selectors`). A deployment built with an older
compiler cannot be reproduced by a newer one, so `deployment bind --compiler
VERSION` names the build's own compiler (SHA-256 verified, fail-closed).
Measured on Ethos (Base): 8 of 12 in-repo contracts bound; the other four have
the **same dispatch surface** and a different runtime that no compiler/settings
combination reproduces (a different revision of the same interface), so a bug
read in the tree must not be assumed deployed there. Acceptance bar: `tests/test_deployment_binding.py`
(a local source binds against the implementation, not the proxy; a match on the
proxy's own bytes still blocks), `tests/test_immutables.py` (the masked compare).

**The contract's own build input is the binding's source of truth.**
`deployment bind --solc-input FILE` (and `pipeline`/`mission --solc-input`) read a
contract's own solc standard-JSON build input -- the `deployments/<chain>/solcInputs/
<hash>.json` a Hardhat deployment publishes -- and bind from *that*: its source list
verbatim (so a bare `@openzeppelin/...` import resolves by name) and the settings the
build actually used. Four defects each produced a false `STALE_SOURCE`, and each was
found by measuring byte lengths, not by reading: the input was never read at all; the
`debug.revertStrings` setting was dropped (**1,105 bytes** on Across's Optimism
SpokePool -- 22,813 vs 21,708); `compile_sources` staged sources under `src/`, and
solc folds every source *name* into the `ipfs` metadata hash, so an identical build
differed in the trailer; and `bind_deployment` re-ran its own equivalence check with
entry-file filtering and without the setting, overwriting a correct
`IMMUTABLES_MASKED` with `MISMATCH`. Measured: Across `Optimism_SpokePool`
(`0xD51099ac…`, chain 10) `BOUND`, `IMMUTABLES_MASKED`, 21,708 bytes, compiler
0.8.23, `source_origin=solc-input`. Acceptance bar: `tests/test_solc_input.py` (its
fixture is compiled with solc 0.8.23, so the artifact and the input are real) and
`tests/test_solc.py` (the staged *name* is the caller's own path; what it pins is the
import closure).

## Repository facts (avoid re-learning these)

- **Stdlib-only Python** package `blackheart/` (requires-python >=3.11; no runtime
  deps). Tests: `python3 -m pytest tests/ -m "not slow"` (pytest installed at
  `/home/openhands/.local/bin`; use `python3 -m pytest`). Real engine scans are
  marked `slow`; run them with `pytest tests/test_engines_live.py -m live`.
  **The suite is ~94 minutes of CPU, so run it with `-n 4`** (pytest-xdist, a dev
  extra): it is 27m42s of wall clock on a 4-vCPU host, green, because each worker
  gets its own session-scoped temp trees (the durable stores, the cloud state and
  the RPC cache are per process) and no test binds a fixed port. CI runs the same
  command. A test that must not be sharded is the exception to state, not the
  rule: name it and say why.
- **Skills** live in `skills/` (Markdown + YAML frontmatter). **Agents** live in
  `agents/`. `blackheart provision` links both into `.openhands/{skills,agents}`
  for OpenHands discovery. The mindset skill is `skills/attacker-mindset/`; the
  triage skill — the gate that keeps a lead from being reported as a finding and
  refuses to suppress uncertainty as a false positive — is
  `skills/finding-triage/` (`tests/test_acceptance.py` binds it to
  `doctrine.FINDING_VERDICTS`).
- **Product surface**: `blackheart version` (and global `--version`),
  `blackheart info`, `blackheart guide`, `blackheart init`, `blackheart demo`,
  and `blackheart doctor --json`. `blackheart/product.py` holds the scaffold, the
  offline demo and `COMMAND_GROUPS`; `tests/test_product_cli.py` fails if the
  guide stops naming every command, if the authorization template stops failing
  closed, or if the demo's guarded twin breaks. First-run walkthrough:
  `docs/QUICKSTART.md`.
- **CLI**: `python3 -m blackheart <command>`. Relevant here:
  `mindset`, `agents`, `objectives`, `chains`, `hypothesize`, `doctor`, `engines`,
  `statespace`, `discovery`, `value`, `assure`, `targets`, `coverage`,
  `differential`, `hunt`, `interrogate`, `intel`, `tools`, `arsenal`, `schedule`,
  `compat`, `scan`, `drive`, `math`, `ground`.
- **Autonomy** (`blackheart/autonomy/`, `blackheart autonomy --spec`) is the
  series layer over `drive`: an authorization (program, authorizer, scope), a
  total budget, and one honest verdict across targets. It refuses a target
  outside the scope, never runs the drive on a refused/budget-exhausted target,
  and never upgrades a lead to `CONFIRMED`. Acceptance bar:
  With a `program` policy it is **payable-aware**: the policy's scope
  authorizes the targets and every `FOUND` witness runs through the bounty gate
  to a payable determination, naming the gap (a model-level witness is
  `UNRESOLVED`, never `PAYABLE`). Acceptance bar: `tests/test_autonomy.py`; see
  With a `program` policy it runs the PoC under the inherited authority, stores
  the outcome as evidence, and returns `POTENTIALLY PAYABLE` for a passing PoC
  (never `PAYABLE` without the independent reproduction). Acceptance bar:
  A `POC_PASS` becomes `CONFIRMED` only with an `INDEPENDENT_MODEL` review (the
  gate refuses a same-model `CONFIRMED`); `PAYABLE` still requires a verified
  deployment, so a source-only fixture is `CONFIRMED` but `NOT PAYABLE`.
  Acceptance bar: `tests/test_autonomy.py`; see `docs/AUTONOMY.md`.
- **The agent loop** lives in `blackheart/loop/` and is driven by
  `blackheart loop`. It is the one *provider-driven* controller: it asks a
  proposer for **one action at a time**, guards it, runs it, frames the output as
  untrusted data, and re-plans. It adds no engine and no tool -- the registry is
  derived from `product.COMMAND_GROUPS`, so every action is a command the repo
  already ships -- and it **cannot confirm a finding** (`STATUSES` has no
  `CONFIRMED`; a reproduction still passes the evidence gate and an independent
  reviewer). Four guards are load-bearing and each is an enforcement point, not a
  print: an unregistered tool is refused; a tool that reaches an external asset
  needs a verified `AuthorizationRecord` (`authz.assert_authorized`); a *write* to
  that asset also needs `--allow-active-writes`; and every tool result is framed
  with `untrusted.frame_untrusted` so an injected instruction cannot become a
  call. Every step charges `budget.Budget`, a repeated step stops on
  `NO_PROGRESS`, no proposer is `NO_PROVIDER` (never an empty success), and every
  attempt -- allowed or refused -- is appended to a hash-chained audit log with
  the output's SHA-256 (not the output). `--script FILE` replays a deterministic
  plan with no model; `--provider auto` uses a configured router and refuses
  before any work when none is configured. **The connected agent is the model:**
  `--provider host --actions FILE` reads one JSON action per line from a JSONL
  mailbox the hosting agent (OpenHands, an editor, a shell) appends to, publishes
  its belief to `--belief FILE` after every step so the agent can decide the next
  one, and waits `--host-timeout` seconds between actions -- so no separate API
  key is required, and an unreadable host action is `BLOCKED`, never a stop.
  The default executor is read-only
  introspection only (`version`, `limits`, `taxonomy`, `languages`, `capability`,
  `doctrine`, `mindset`); any other tool is `UNAVAILABLE`, so a run cannot reach a
  live target by accident. Acceptance bar: `tests/test_agent_loop.py` (31 tests:
  refusal leaves the executor's invocation ledger **empty**, an injection is
  framed and not executed, the audit detects a tampered line, the budget is a hard
  stop, a fabricated status is refused, and a host mailbox drives the loop live).

- **Self-directed loop** lives in `blackheart/drive/` and is driven by
  `blackheart drive <path>`. It answers "what next" itself: observe → certify →
  interrogate → ideate → plan → act, and reports an operator log with a concrete
  next action, so the operator only reviews. It adds no engine; every action names
  the engine that runs it and the reason it outranks the others (a witness outranks
  a falsified claim, a claim a flow, a flow a chain). The `act` phase **certifies**
  each planned claim/flow/function against its own invariant family, so every lead
  becomes a witness, a bounded negative, an unrelated-witness verdict, or a blocked
  probe with its reason -- it never merely prints a lead. A `BLOCKED` action is a
  routing decision (the model has nothing to certify for that claim), not an
  investigation, so it does not spend the `--budget`: a handful of unroutable claims
  cannot starve the actions that can produce a finding. Solidity and Vyper
  both produce the same `ContractSurface`, and a Substrate pallet with a
  `Total`/`Balances` shape is a `PalletTarget`, so all three are certified by
  the same engine; `--iterate N` re-runs a `BOUNDED` lead at depth+1 until it
  resolves or the round cap is reached, every `FOUND` step carries the
  universal value ledger, every counterexample is reported (not just the first),
  and each witness is written to the evidence store as a durable artifact;
  `--tx` routes to a read-only transaction replay and `--decompiled` surfaces a
  closed component (bodies unmodelled, never source); an Anchor program with an
  accounts struct is a `SolanaTarget` (`ingest/anchor_target.py`, account
  authorization + unchecked-CPI resolved through helper calls across modules;
  lamport arithmetic unmodelled), and one without is `BLIND` and points at
  `svm study` (a study, never a certifier). **The model reads the handler's own
  guards, not only the `#[derive(Accounts)]` attributes**: Anchor puts a
  handler's authorization in `validate()` (reached through
  `#[access_control(ctx.accounts.validate())]`), and reading only the attributes
  reported 28 of Squads V4's 35 instructions as "an unbound writable account".
  A guard binds an account to a signer by equality (`require!`, `require_keys_eq!`,
  `multisig.is_member(member.key())`, `spending_limit.members.contains(&member.key())`)
  and *pins* it to another account when the other side is not a signer
  (`require_keys_eq!(dest.key(), limit.destination)`); `seeds`, `token::authority`
  and `close =` are the same pin edge, a PDA seeded only on constants is a
  singleton, and authority propagates parent → child to a fixpoint. An inequality
  binds nothing and a `/// CHECK:` comment is never a check. The pre-`constraint`
  idiom (Squads V3) is read too: `Pubkey::find_program_address(...)` followed by
  `if <pda> != <acct>.key() { return err!(..) }` pins the account to the seeds'
  fields — a mismatch that only logs pins nothing, and an account may be reached
  through a path (`ctx.accounts.delegate.key()`). Measured on Squads: V4
  **28 → 1** of 35 instructions (the survivor is the rent collector of a handler
  the multisig's config authority must sign — a centralization note, not an
  unprivileged finding); V3 **8 → 0** of 34. The V3 zeros are not a free pass:
  a `/// CHECK:` account is *delegated* — cleared only when the caller hands it
  to a CPI whose callee (a crate the caller's `Cargo.toml` names by path, under
  the workspace root) binds the same account in its own `#[derive(Accounts)]`
  struct, by signer/constraint/`init`/constant seed. The op records
  `delegated=((field, "module.Struct.field"), ...)` and the coverage notes name
  it, so the trust edge is evidence, not an assumption; no callee report, a
  callee that does not bind it, or a dependency outside the workspace leaves the
  lead standing. The CPI check reads the same way: a `Program<'info, T>` /
  `Interface<'info, T>` target, a fixed instruction constructor, or a comparison
  of the program account's key with a program id (`ms_ix.program_id !=
  ix_program_info.key`, `.key` without a call) is a check. Acceptance bar:
  `tests/test_anchor_target.py`.
  The whole run is priced as one
  campaign (ordering and multiplicity priced, exact sequences collapsed), and a
  Rust pallet witness gets a runnable model-level repro script
  (`repro/pallet.py`) plus a rendered `cargo test` harness
  (`repro/pallet_cargo.py`) that `blackheart cargo-repro --witness FILE` runs
  for real when cargo is installed (`UNAVAILABLE` else); CI runs it in a real
  Rust job. A lead is never a finding and a bounded negative is never safety.
  Acceptance bars: `tests/test_drive.py`, `tests/test_anchor_target.py`; see
  `docs/DRIVE.md`.
- **The mission crew** lives in `blackheart/crew/` and is driven by
  `blackheart crew {plan,run}`. It is the composition layer for "one supervisor,
  many bounded units": the supervisor turns a mission into a deterministic DAG
  and runs every ready unit concurrently through `map_parallel` (which copies
  the caller's context, so a unit inherits the compatibility authority and never
  reads as blocked by accident). A unit is a closed contract -- role, one
  engine, dependencies, one dedupe key, a result returned verbatim -- and adds
  no search engine. A registry target fans out one search unit per strategy and
  joins on a single verifier; a source tree runs intake and scan in parallel,
  models the surface, searches every modelled contract, verifies and reports.
  The verifier is always a separate unit from the producer and runs with
  `require_distinct_engine=True`, recording both engines as `statespace`: a
  fresh instance of the same engine is a re-run, so the honest ceiling is
  `REPRODUCED`, never `VERIFIED`. The crew budget is charged before a unit
  starts; an unstartable unit is `SKIPPED` and the run is `INCOMPLETE`. The
  aggregate verdict is `BLOCKED` / `INCOMPLETE` / `VERIFIED` / `REPRODUCED` /
  `UNVERIFIED` / `LEADS_ONLY` / `NO_FINDINGS`, and `NO_FINDINGS` is "not found
  within budget", never clean. A crew verdict is not a payable finding, and the
  crew never writes a `FindingRecord`. Acceptance bar: `tests/test_crew.py`;
  see `docs/CREW.md`.
- **Universal rule scan** lives in `blackheart/scan/` and is driven by
  `blackheart scan <path>`. A dependency-free rule pack per language (Solidity,
  Vyper, Move, Cairo, JavaScript/TypeScript, Python, C/C++, Java, PHP, Ruby, C#,
  Go, Rust/Substrate, TON FunC/Tact, Kotlin, Swift, Scala, Dart, Elixir, Perl,
  Lua, Zig, Objective-C, HTML/Templates, Shell, SQL, Protobuf, and the seven
  infrastructure manifests — 34 languages) plus a generic secrets/debug pack over
  every text file. 309 rules in total: the Solidity pack carries 54 and names
  every objective category except the three MCP boundary
  classes, and the web pack carries 60 across eight languages (`docs/WEB.md`).
  Every rule has a guard so the guarded twin stays clean, every
  category is validated against `objectives._OBJECTIVE_CATALOG`, and every lead
  is statically triaged (entry reachability + guard dominance + taint) and
  exportable as SARIF 2.1.0 (`--sarif`). The coverage ledger is fail-closed: a
  production language with no pack is `BLOCKED`, never clean. A flag is a lead,
  never a finding. Acceptance bar: `tests/test_scan.py`; see `docs/SCAN.md`.
- **Fork reproduction** lives in `blackheart/repro/` and is driven by
  `blackheart fork-repro`. A `ReproCase` is declarative data (contracts, setup,
  witness calls, assertions); the renderer emits a Foundry test, and the runner
  executes it on a real fork plus the patched control. Each argument is cast to
  its declared signature type, so an overload resolves exactly. A case may
  attach an existing deployment with `vulnerable_address`/`control_address`
  instead of deploying; the address is resolved read-only first (code + EIP-1967
  implementation recorded as evidence), and an address with no code is
  `UNAVAILABLE`. A multi-contract target is declared with `imports` (each file
  kept at the path its own relative imports expect) and a `deploys` plan whose
  `{target}` entry resolves to the vulnerable or control contract, so the same
  attack runs against both. `--spec` runs an external JSON spec,
  `repro.from_witness.spec_from_steps` derives the attack calls from an engine
  `AttackStep` witness, and `spec_from_certificate` also derives the assertion
  from the certificate's invariant (`conservation`, `solvency`, `bounded`; an
  `authorization` invariant needs the pre-attack owner and is refused without
  it). `REPRODUCED` requires the witness to hold on the target *and* the control
  to reject it; no RPC is `UNAVAILABLE`, a refused gate or absent forge is
  `BLOCKED`, and a pass is a reproduction, never a priced finding. The corpus is
  four cases -- three in `harnesses/historical-corpus` and one real paired
  multi-contract harness in `harnesses/adversarial` -- reproducing 4/4 with a
  median time-to-PoC under a second on a mainnet fork. It is **universal**:
  `ForkEvmAdapter` registers `evm-chain` + `reproduce` at the real-execution
  tier in the environment registry, and `pipeline --source ... --fork-repro
  spec.json` runs the spec as a recorded evidence stage (never a verdict).
  Acceptance bar: `tests/test_repro.py` (the live case is `-m slow`);
  see `docs/REPRO.md`.
- **Distribution**: Apache-2.0 (`LICENSE`, `NOTICE`), `pyproject.toml`
  metadata, a tag-triggered `.github/workflows/release.yml` that builds and
  smoke-tests the wheel in a clean venv and attaches `SHA256SUMS`, and
  `docs/RELEASE.md`. Version lives in `blackheart/__init__.py` and must match
  `pyproject.toml`. `CONTRIBUTING.md` and `SECURITY.md` are the public process.
- **Docs**: `README.md`, `docs/QUICKSTART.md`, `docs/RELEASE.md`, `docs/ARCHITECTURE.md`, `docs/PORTABILITY.md`,
  `docs/RESEARCH_ENGINE.md`, `docs/MULTI_MODEL.md`, `docs/ENGINES.md`,
  `docs/STATESPACE.md`, `docs/FUZZING.md`, `docs/DISCOVERY.md`, `docs/VALUE.md`,
  `docs/COVERAGE.md`, `docs/HUNT.md`, `docs/INTERROGATE.md`, `docs/INTELLIGENCE.md`, `docs/SCHEDULER.md`,
  `docs/SECURITY_TOOL_COMPATIBILITY.md`, `docs/READINESS.md`, `docs/LANGUAGES.md`, `docs/ENGAGE_TARGETS.md`,
  `docs/MODEL_GAPS.md`, `docs/BLINDSPOT.md`, `docs/FUNNEL.md`, `docs/PROOF.md`,
  `docs/DELIVERY.md`, `docs/GROUNDING.md`, `docs/WAYS.md`, `docs/CLOUD_EXECUTION.md`.
- **No remote task begins on an unverified machine.** `blackheart/cloud/lifecycle.py`
  (`ensure_execution_environment_ready`, `blackheart cloud lifecycle`) is the
  pre-task barrier: discover the machine by id or name (case-insensitive, never a
  guess) -> read its state -> reuse `running`, `wake` an idle-suspended one
  (`POST /v1/machines/{id}/wake`), `start` a stopped one
  (`POST /v1/machines/{id}/start` + poll `GET /v1/operations/{id}`) -> wait
  (bounded) -> **verify with a real remote command** asking for the machine's own
  hostname and kernel. A machine that reports `running` and cannot execute is a
  blocked task, never a reason to run locally: the module has no local path.
  Every dispatch goes through it -- `cloud execute`/`connect`/`doctor`,
  `CloudRunner.open`, and every scheduler executor (`get_executor`),
  `BLACKHEART_REQUIRE_CLOUD=1` making it mandatory for all jobs -- and so does
  the local-work gate: a heavy command typed here **brings the machine up first**
  (start/resume, wait, verify) and only then refuses, so the box is up before any
  work is done; `HEAVY_COMMANDS` and the `_refuse_local_work` call sites are held
  equal by `tests/test_cloud_policy.py`, and `BLACKHEART_START_BEFORE_WORK=0`
  stops the start without ever allowing the work to run locally. Ten tasks share
  one startup (per-machine thread lock + cached identity; `flock` across
  processes; a readiness record that is re-verified, not trusted), a crash
  mid-start attaches to the operation in flight, and a lock that cannot be taken
  is reported (`locked`). Events are a secret-free JSONL ledger
  (`MACHINE_DISCOVERED` -> `MACHINE_STATE_CHECKED` -> `MACHINE_START_REQUESTED` ->
  `MACHINE_STARTING` -> `MACHINE_READY` -> `TASK_RELEASED_AFTER_MACHINE_READY`,
  or `MACHINE_START_FAILED` + `TASK_BLOCKED_MACHINE_UNAVAILABLE` with a
  classification). Acceptance bar: `tests/test_cloud_lifecycle.py`; verified live
  on 2026-12-31 (jonathan, suspended -> wake -> `instabox-jonathan`, 22.6 s).
- **Legacy (pre-0.8) source is a first-class front end.** `ContractSurface.pragma`
  records the file's constraint; `synthesize` derives `wrap` from it (an explicit
  `solc_version=` or `ingest --synthesize --solc-version` overrides), so `+`/`-`/`*`/`**`
  and unary `-` wrap at every operation on `^0.4`-`^0.7` and revert on `^0.8`,
  `unchecked { }` wraps either way, and SafeMath `.add/.sub/.mul/.div` stays
  checked. Shifts and bitwise operators truncate at 256 bits in every version.
  Division/modulo by zero yields 0 pre-0.8 and reverts on 0.8. The
  `overflow:no-wrap` invariant is added beside conservation, and `UINT_DOMAIN`
  reaches `2**256 - 1`. `throw`/`sha3`/`now`/`msg.gas`/`suicide`/`call.value` are
  normalised, `var` infers address/bool/uint (and a struct literal is a struct
  local), a 0.4 constructor is not an attacker entry (no pragma is judged by
  0.4-only syntax, `solc_version` overrides), and a 0.4 AST reads
  `constant`/`payable`/`isConstructor`/`ThrowStatement`/`UncheckedBlock`.
  Compiler selection is range-aware (`^0.4.24`, `>=0.4.24 <0.6.0`) across
  `~/.svm`/`~/.solc-select` and reads Truffle/Hardhat/Buidler/Brownie/Embark/
  `package.json` pins; the command follows the option eras (0.4/0.5 reject
  `--base-path`; base 0.6.0, include 0.8.8, storage-layout 0.6.0), and a pre-0.8
  constraint with no matching compiler is `NO_COMPILER` with the `solc-select
  install` remedy. Legacy ZeppelinOS proxy slots
  (`org.zeppelinos.proxy.implementation`/`.admin`) are detected. Acceptance
  bar: `tests/test_legacy_solidity.py`; see `docs/INGEST.md`,
  `docs/AST_SYNTHESIS.md`.
- **Five statement shapes real DeFi code is written in, and one silent wrong
  model.** A nested loop over two caller-sized arrays unrolled each `.length`
  bound to `MAX_UNROLL`, so the inner loop cost `MAX_UNROLL ** 2` statements and
  blew the per-function budget (Compound's `claimComp`); an array in the model
  never holds more than `MAX_ARRAY` elements, so a `.length` bound is now capped
  there (`_iteration_cap`) and a non-array bound keeps the full `MAX_UNROLL`.
  Tuple destructuring from a *cast* interface call
  (`(bool listed, uint cf) = Lens(address(x).comptroller()).markets(x)`) matched
  the flat `_TUPLE_CALL_ASSIGN_RE`, whose optional one-paren receiver group read
  the cast as the *method* name, so the statement became "trailing tokens": the
  balanced `_split_tuple_call` is tried first. A postfix increment inside a
  condition (`require(nonce == nonces[s]++, ...)`, every `delegateBySig` and
  `permit`) is hoisted out of the expression rather than refusing the statement,
  and a *call-bearing* path (`slots[nextSlot()]++`) is refused instead, because a
  hoist would evaluate the index twice -- an independent reviewer caught that
  one. A failed guard still aborts the whole operation, so the hoisted write is
  discarded with the revert (pinned by a test).
  A **guarded internal call used to run unconditionally**: the executor applied a
  call's condition only to a revert-only callee and explored every other
  conditional call both ways, which is right for an external call whose outcome
  is unknown but *invented state changes* for an internal one whose body is
  modelled -- the condition is now evaluated for an internal call. And a chained
  SafeMath receiver (`(x.mul(1e18)).div(y.mul(k))`) was rewritten by a flat
  `[^()]+` pattern that matched the *inner* `(1e18))` and lost a closing
  parenthesis, so the interest-rate maths of every Compound fork silently
  vanished; the receiver is now matched by balance. Measured: Compound 2021
  `Comptroller` 44/46, tree 408/419 operations (97.4%), 11 unmodelled statements
  (from 36); Cream 2021 961/1110 (86.6%, 96.9% excluding the three proxy
  delegators). Acceptance bar: `tests/test_nested_loops_and_tuple_calls.py`.

- **A guard is many statements, and a nested loop is unrolled innermost-first.**
  Five model defects on the live Ethos `ReverseAuction`, each turning a real
  operation into a gap for a reason unrelated to its code. Measured: the contract
  goes from **15 of 22 modelled functions and 21 unmodelled statements to 22 of
  22 and 0**, the tree to **113/113 reachable functions modelled** with 10
  external-only gaps, and `model-gaps` reports *no unmodelled statement in the
  reachable surface* for the first time. (1) A **guard-only helper with several
  checks** is several guards: the rewrite that turns an inlined helper's body
  into `require`s used one greedy `re.S` pattern, so `_validate`'s three
  `if (...) revert` statements matched as a single `if` and became one
  unparsable `require(!(...) revert ...;)`; the pattern is bounded to one
  statement now, may span lines (OpenZeppelin's `if (!hasRole(...)) { revert
  X(...); }`) but never an `else`, and `createAuction` carries the 8 guards it
  actually has. (2) **A guard moves no state**, so it must not close the guard
  window: `_parse_simple` returned `True` for a `require`, so `require(a);
  require(b); write();` kept only `a` as a precondition and turned `b` into a
  conditional abort; a guard returns `False` now. That bool means "moves state",
  not "parsed", which `_parse_with_hoisted_increments` had been reading as a
  parse failure -- a hoisted `require(x == nonces[s]++)` is judged by its own
  `unmodelled` list. (3) **A nested loop is unrolled innermost-first**:
  `_find_loop` took the first `for` in the text, so an outer iteration's chunk
  opened the inner brace and its `continue` could not be told from the inner
  loop's; each `continue` is now rewritten against the loop it belongs to. (4)
  **An array is not an elementary value**: `_rewrite_identifier_extension` reads
  a receiver's declared type to rewrite `x.f(y)` to `f(x, y)` for `using Lib for
  T`, and the predicate split the type on `[`, so `uint256[]` read as `uint256`
  and `pendingAuctions.push(id)` became `push(pendingAuctions, id)` -- a
  statement no parser accepts. (5) **An assembly block of pure locals ending in
  `revert`** (`let size := mload(data) revert(add(data, 32), size)`, the
  re-revert every low-level call wrapper writes) is an abort, while a block that
  writes state stays a named gap. Acceptance bars:
  `tests/test_guard_helper_statements.py`, `tests/test_array_member_calls.py`,
  `tests/test_nested_loops_and_tuple_calls.py` (the inner-`continue` case is
  asserted as modelled, not as refused). A planner miss now names its bound
  ("this is not a proof that no plan exists") on every path, not only the three
  that ran out of budget.
- **An array of contract references copied from state is modelled by its element type.**
  `CToken[] memory assets = accountAssets[who]` is how every Compound fork writes
  `exitMarket`/`getAssetsIn`; the local was refused because it is not `new T[](n)`, which
  took the whole function down. It now binds at the model's `MAX_ARRAY` (an array in the
  model never holds more, and the caller's list length is not in the source: a declared
  over-approximation, like `new T[](n)` at that length), records the element type, and a
  call on `assets[i]` resolves to the element's contract -- in the synthesiser *and* in
  `infer_calls`, which used to see no call at all in an indexed receiver. The ledger marks
  the edge `LINKED`, and a composed target reports `COMPLETE`. A **value** array (`uint[]`)
  or a struct array is still refused, because modelling its elements as zeros would invent
  values. Measured: Compound 2021 3 unmodelled statements and 192/262 functions (from 36
  and 187). Acceptance bar: `tests/test_contract_array_local.py`.
- **A remapping travels in `settings.remappings`, never on the solc command line.** solc
  refuses a remapping in Standard JSON mode ("Import remappings are not accepted on the
  command line in Standard JSON mode"), so passing it on both made every Foundry project
  with a remapping look like a compiler failure and drop to the lexer. The remaining
  blocker on a vendored tree is the remapping's *base path*, not the flag.

- **The deployed state is what the constructor wrote, not the declaration.**
  `ingest/synthesize.py::_constructor_state` classifies every bare-slot
  constructor assignment: `new T()` seeds the slot `__new__T` (a created contract
  the composition resolves, instead of a call that silently did nothing), a
  literal is seeded exactly (so `require(minQuorum > 0)` passes on the deployed
  state rather than reverting at zero), a **value-typed** parameter becomes a
  declared deployment input (`__deploy__<slot>`, domain `[0, 1, 31536001]`)
  offered only to the operations whose **guard** reads it -- a value the body
  merely reads changes the arithmetic, not what is reachable -- an authority slot
  (`owner`/`admin`/`curator`/...) is never seeded, because a guessed deployment
  value must not hand an unprivileged actor a privilege, and an assignment the
  model cannot evaluate is a named gap. A reference parameter (contract, address,
  array, struct) is not a quantity and never becomes one; the DAO's `Token`
  address and the DVDF vault's `MockERC20` are references, and turning them into
  numbers widened the alphabet until the benchmark lost a case. The scanner also
  reads the 0.5+ `constructor(...)` **keyword**, which it did not: it saw only
  the legacy `function <ContractName>` form, so every modern contract's
  constructor was invisible to the model. Measured: the DAO's `createTokenProxy`,
  `newProposal` and `vote` complete and `splitDAO` reaches its sanity guard; the
  benchmark is unchanged at 8 of 11 vulnerable cases, 4 of 4 controls clean, 0
  false positives. Acceptance bar: `tests/test_constructor_state.py`.
- **A creation applies its constructor, and an unapplied creation is a named gap.**
  `new T(...)` was rewritten to a bare marker (`__new__T` in a constructor, `T#2`
  in an operation) and its arguments discarded, so the child's state came from
  T's *declared* seed and never from the values this deployment passed: an
  authority slot stayed zero, the operation behind it reverted, and a real drain
  read as a bounded negative. `CreationEffect`/`CreationBinding` (in `synthesize`)
  read every in-tree creation's arguments and bind the child's constructor
  parameters to them, evaluating `address(this)`/`msg.sender` to the creating
  contract (never the actor) and seeding an authority slot only with that
  contract. A constructor that deploys the same type into several slots
  (`extraBalance`, `rewardAccount`, `DAOrewardAccount`) deploys *distinct*
  instances, so the marker names the slot (`__new__T@Parent:slot`):
  `build_protocol` registers one instance per slot, seeds each from its own
  creation (so `T#2` inherits it too), and `retarget_authority` moves that
  instance's `authorization:<slot>` invariant from `OWNER_SENTINEL` to the
  creator -- the deployment is not a violation, an unprivileged write still is.
  The instance stays a top-level target, because a factory-deployed contract is
  a public contract in its own right, so its operations are reachable. An
  argument or an argument-derived slot the model cannot resolve leaves the
  creation unapplied: `model_coverage` reports it `UNMODELLED` at its
  `file:line` and the run is `INCOMPLETE`, never a zero read as clean. Measured:
  `tests/fixtures/factory_vault` is `REPRODUCED` on
  `ChildVault@FactoryVault:child:ether:solvency:balanceOf` only because the
  child's owner is bound to the factory, and `INCOMPLETE` without the binding;
  the guarded twin is not a violation; a state-derived argument the model cannot
  read is still `INCOMPLETE` with the creation gap at
  `FactoryVaultUnresolvable.sol`. The DAO's three
  `new ManagedAccount(address(this), ...)` now bind distinct accounts, each owned
  by the DAO, so `rewardAccount.payOut` is reachable. Acceptance bar:
  `tests/test_creation_effect.py`.

  **A creating function's own parameter is the caller's choice, not a gap.** The
  remaining `new DAO(...)` in `DAO_Creator.createDAO` passes `_curator`,
  `_proposalDeposit`, `_minTokensToCreate` and `_closingTime` -- its own
  parameters -- and the binding refused every identifier, so the creation stayed
  unapplied and the DAO case was `UNMODELLED` at line 893 of the fetched
  benchmark DAO source even though the
  caller *does* choose those values. The creation path now applies exactly the
  rule a constructor parameter already follows in `_constructor_state`: an
  argument naming the creating function's parameter fills a **value-typed** slot
  as a declared deployment input of the child (`__deploy__<slot>`, offered only
  to the operations whose guard reads it) and a **pointer or authority** slot
  stays at the third-party default, named in the report's notes -- never seeded
  from a caller-chosen address, because a guessed owner would hand the caller a
  privilege the deployment did not give it. An argument that is genuinely
  unreadable (a state variable) still leaves the creation `UNMODELLED` at its
  `file:line`. Measured: the DAO composition is **COMPLETE -- 50/50 reachable
  functions across 9 contracts, 0 gaps** (it was `INCOMPLETE` on the one creation
  gap), `DAO#2` carries `deploy_inputs=('closingTime','minTokensToCreate',
  'proposalDeposit')`, and the benchmark case moves from `UNMODELLED` to
  `BUDGET_EXHAUSTED` -- the model is no longer the wall; the alphabet is
  (8,510 sequences at depth 4; 200,000 at depth 4 and 2,000,000 at depth 5 also
  truncate). The planner now runs on the DAO and names the next wall itself:
  `newProposal`, `vote` and `splitDAO` all refuse at step 0 from the initial
  state. Acceptance bar: `tests/test_creation_arguments.py` (a caller parameter
  is a declared input; an authority is unseeded and named; a state-derived
  argument is still a gap; the child's guarded operation offers
  `__deploy__<slot>`).
- **A grown array element is a zeroed struct, and one `if` is one decision.**
  Two silent wrong models, both exposed by the DAO's `splitDAO`.
  `proposals[id].splitData.length++` appends an element, and the model held the
  array as `{"length": n}` with no element, so the *read*
  `p.splitData[0].newDAO` refused the operation: `splitDAO` modelled 27 of 27
  statements and reverted at its first touch of the split's data. An element of
  an array that carries a length now reads as a zeroed struct
  (`_zeroed_array_element`), while an index at or past the length stays
  Solidity's out-of-bounds revert -- turning that into a zero read would invent
  a value. And the parser stamps a block's `if` condition on every statement of
  the body, so re-reading it per statement dropped the rest of a block whose own
  first write falsified its guard: the DAO wrote `splitData[0].newDAO` and then
  silently skipped `splitBalance`/`rewardToken`/`totalSupply`, leaving the
  split's divisor at zero. The condition is evaluated once per block now
  (`apply_ordered`'s `branch_conditions`, keyed by the condition object the whole
  block shares) and reused by every statement of it. Measured: `splitDAO`
  completes with the split's state written, and the DAO case is a
  search-budget negative rather than a model gap (200,000 sequences truncate at
  depth 4; 2,000,000 at depth 5 truncate too). Acceptance bar:
  `tests/test_struct_array_state_element.py`.
- **A modelled operation fails closed.** Before an `OpModel` is accepted,
  `interpret` audits every identifier its effects, guards and call arguments
  read against the function's scope (params, locals, aliases, state names,
  internal callees) plus the environment members (`msg`/`block`/`tx`/`abi`/
  `address`/`type`/`this`/`super`). An unresolvable read — an enum member, a
  file-level constant, a literal the parser does not know — marks the operation
  *unmodelled* and names the identifier, so the run reports a coverage gap
  instead of a clean verdict. This closes a real false negative: `initialised =
  true` parsed as an identifier, evaluation raised, and the raise was read as
  "the operation did not apply" — an unprotected initializer came back clean.
  Boolean literals are now parsed. Conservation pairs `balanceOf`/`balances`/
  `shares`/`amounts` with `totalSupply`/`totalShares`/`supply`/`total`/
  `totalTokens`. The same rule reaches a **call inside an expression**: only a
  view/pure helper resolves there, so `p.child = bump()` (the DAO's
  `p.splitData[0].newDAO = createNewDAO(_curator)`, whose helper returns
  `new DAO(...)`) is a gap rather than a modelled operation that reverts at that
  step with `unknown function`. The check runs after the guard fork, so a guard
  already lowered to a bounded input is untouched, and a call in statement
  position or whose only use is the return value stays modelled. Acceptance bar:
  `tests/test_model_failclosed.py`.
- **An early `if (cond) revert` is a guard, not a branch.** A modifier written
  `if (balanceOf(msg.sender) == 0) throw;` executes correctly as a conditional
  revert, but recording it that way left `OpModel.guards` empty — and a guard the
  planner cannot read is a guard it cannot chain against. The DAO's
  `onlyTokenholders` came out as a declared input (`__fork_cond_newProposal_1`),
  so `newProposal` refused at step 0 with nothing pointing back to the deposit
  that satisfies it. An `if (cond)` whose body only reverts, before any effect, is
  now a **precondition** (`guards`, negated, still folded through a view so the
  read path is the state it names); after a write it stays a branch. Measured:
  `newProposal`'s failure reads `guard 0 refused (if (balanceOf(msg.sender) == 0)
  revert)`; the planner's flipper set for `executeProposal` leads with
  `newProposal`, `vote` and `splitDAO`, each refusing on that same
  `balanceOf(msg.sender)` read; on `tests/fixtures/holder_guard` the forward certifier
  cannot reach `withdraw` at depth 1 and `solve --certify-depth 1` certifies
  `ether:solvency:balances` with `deposit(__value__=1) -> withdraw()` while the
  guarded twin is not certified. Acceptance bar: `tests/test_modifier_guard.py`.
- **The model's own backlog is a command.** `blackheart model-gaps <path>`
  (`blackheart/ingest/model_gap.py`) profiles a tree's unmodelled statements into
  named constructs, counts them, and ranks them by the objective categories they
  blind — the answer to "what should I model next, and which bug types am I blind
  to?". A construct is a lead about the model, never a finding; an unrecognised
  statement is `other` (blinds every class), never a guess. The largest gap was an
  inherited `onlyOwner` whose base lives in `lib/`; the **import resolver**
  (`blackheart/ingest/import_resolve.py`) closes it by following each file's
  imports into `lib/`/`node_modules` through the project's remappings and reading
  the *real* base, and names an import that is not on disk as a `DependencyGap`
  with the fetch command. Measured on the live Alchemix tree: **102 -> 4**
  unmodelled statements (the 47 owner guards resolve to 0). One construct closed
  this pass: the **SafeERC20 library form** (`TokenUtils.safeTransferFrom(token, …)`
  -> `token.transferFrom(…)`, and the bare form the library strip leaves behind).
  A second pass closed file-scope enums, nested `delete`, index increments and
  argument writes, leaving four honestly unmodellable statements (two assembly
  helpers, a parameter-array loop, one `assembly` block).
  Acceptance bars: `tests/test_model_gap.py`, `tests/test_import_resolve.py`; see
  `docs/MODEL_GAPS.md`.

- **Reading a tree is not deriving a property from it.** `blackheart funnel --source
  PATH` (`blackheart/funnel.py`) measures, per production contract, the entry
  points the model read and the properties it derived — on the contract alone and
  inside the composed protocol, because a bank derives its `solvency` only in the
  composition. The exit code carries its denominator: a tree whose contracts are
  read but derive **no property** is `BLOCKED` (exit 2), never "no violations",
  and the contracts that derived nothing are printed as the model backlog. Measured:
  `tests/fixtures/registry_plain` 1/1 operations modelled, 0 properties (blocked);
  `harnesses/dvdf/src` 16/16, 3/3 targets; `harnesses/adversarial` 33/33, **7/12**
  — both lending markets derive nothing. A propertyless contract now names the
  **class** the surface is (`manipulation.model.classify`), because "derived
  nothing" and "not a state-invariant class" are different answers: the two
  lending markets have **byte-identical code** and differ only in the oracle the
  deployment wires in, so no state invariant over that source can separate them
  and the class belongs to `manipulation model` (`lending`,
  `lending:spot-oracle-pump`). A class is never a property — the row stays
  `NO_PROPERTY`, the verdict stays fail-closed (exit 2), and an ambiguity the
  classifier cannot resolve is printed as its own reason. Acceptance bar:
  `tests/test_funnel.py`; see `docs/FUNNEL.md`.

- **A two-way index must agree with itself** (`unique-binding`). An identity
  registry keeps `mapping(address => bytes32) identities` beside
  `mapping(bytes32 => address) owners`; neither is a balance, a supply or an
  authority slot, so no accounting or authorization invariant covered the class
  where a second address binds a handle another address holds and one handle then
  names two addresses. `synthesize` (and `ast_synth`) derives
  `unique-binding:<forward>-<reverse>` from the shape — the two mappings are each
  other's index by type and **one operation writes both** — and asserts every
  non-empty forward entry agrees with its reverse, one-directionally, because a
  reverse entry no binding names is what a legitimate re-registration also
  produces. A numeric key is excluded on purpose: `mapping(address => uint256)
  balanceOf` beside `mapping(uint256 => address) ownerOf` is an ERC-721 balance
  and an owner, and pairing them would assert `ownerOf[balanceOf[a]] == a`
  (pinned as a negative). `patch` derives the guard
  `require(reverse[key] == address(0) || reverse[key] == <holder>)`, where the
  holder is the address the binding is written **for** (the write's index, not
  the caller) — and refuses, with its reason, when the key is a local the guard
  would judge as zero at the top of the body, because there the missing control
  is the write that clears the old entry. Measured: `tests/fixtures/registry`
  `REPRODUCED` on `unique-binding:identities-owners` (two unprivileged steps) and
  the guarded twin `NO_VIOLATION` at depth 4; the two-register witness's derived
  guard is `PROVEN`. Acceptance bar: `tests/test_unique_binding.py`; see
  `docs/UNIQUE_BINDING.md`.

- **A composition gap says what it could not resolve, and a `super.` call is not a gap.**
  Measured on the live Ethos tree (`EthosVouchV2 --protocol`, 50 contracts): **28
  gaps -> 8**, `modelled 467/467`, zero unmodelled statements and functions in
  the target's own surface. Five fixes, each structural rather than cosmetic.
  (1) A receiver is typed from its **declarations**, not only from state: the
  call `ethosProfile.incrementProfileCount()` lives inside an inlined helper
  whose receiver is that helper's own parameter, and the composition resolved
  the type through the contract's signature (`_parameter_type`); one declared
  type resolves, two are ambiguity. (2) A `super._pause()` names no composed
  contract, so the ledger read every OZ-derived `pause()` as an *external* gap
  -- twelve of them. The synthesiser already builds the base body as a super
  model, so the edge is `MODELLED` (`kind=super-call`) when
  `target._super_helpers` carries the name; the collection also reads the
  **inherited** bodies for their own `super.` names (the `pause` a derived
  contract never declares), and pulls in the base's own helpers to a fixpoint
  (`Pause -> _pause`), because a base body calls helpers the derived surface
  does not carry. (3) A callee that is in the tree but **outside the composed
  set** -- or dropped by the cap -- is named in the gap with its remedy
  (`--contract NAME`, `--protocol-max-contracts`), because "receiver cannot be
  resolved" sent the operator hunting a typing bug that did not exist; the cap
  itself is configurable (`PipelineConfig.protocol_max_contracts`). (4) The
  rooted closure includes a root's **callers' own callees**, so a truncated
  closure cannot silently drop the contract a root's entry point depends on.
  The remainder is honest: five `ERC1967Utils.upgradeToAndCall` (an OZ library
  whose body is assembly, on the `onlyProxy`/`onlyOwner` upgrade path) and three
  calls into `EthosProfile`, whose receiver is declared `IEthosProfile` so the
  closure never enters its one concrete implementation (remedy: `--contract
  EthosProfile`).
  Two defects this found in the *ledger*: a loop variable named `name` clobbered
  the composition's own name (the target reported the last sibling's name), and
  a `super` edge had no coverage kind at all. A third was a **false gap**: a
  `LINKED` edge names the receiver's *declared type*, and the ledger kept the
  single-contract status even when that type resolved to exactly one composed
  implementation -- three `permit` calls were counted as gaps whose own reason
  said the composition models them. Measured, not assumed: with no link at all
  the composition runs `token.transfer` (`Token.balanceOf` moves, the step
  `COMPLETED`, nothing unmodelled), so the edge is `MODELLED`
  (`kind=composed-link`); a type naming two implementations, or an unmodelled
  body, stays a gap (`_composed_implementation`). Acceptance bars:
  `tests/test_composition_gaps.py` (the false gap, and the ambiguity that stays
  one), `tests/test_model_coverage.py` (a declared type that resolves needs no
  link), `tests/test_protocol_termination.py` (the configurable cap),
  `tests/test_hunt_source.py` (the composition name), `tests/test_mission.py`
  (`--out` names a directory, and a file path says so instead of raising EEXIST).
- **An infinite mint is a cap break, and it is executable** (`cap:<supply>-<cap>`
  in `ingest/synthesize.py`, shared by `ast_synth`). The taxonomy listed "Token
  mint without cap / infinite mint" as a lead only; `synthesize` now derives the
  property when the shape is unambiguous -- exactly one supply scalar
  (`totalSupply`/`totalShares`/`supply`/`totalTokens`) and one cap scalar
  (`cap`/`maxSupply`/`supplyCap`/...) the deployment seeded above zero -- and some
  operation raises the supply. A mint that ignores the cap is `CERTIFIED` against
  it (severity critical); a capped mint reverts and holds. Precision is pinned: a
  `feeCap` is not a supply cap (narrow names only) and an unseeded cap
  (`cap = 0`) derives nothing, because `supply <= 0` would flag every mint.
  Acceptance bar: `tests/test_token_cap.py`.

- **A role table is a trust root** (`role-authorization`). An AccessControl-shaped
  contract gates operations on `mapping(K => mapping(address => bool)) hasRole`,
  which is neither a balance nor an owner slot, so an unguarded `grantRole` let
  any address hand itself `MINTER_ROLE` and mint with no invariant to break.
  `synthesize` (and `ast_synth`) derives `role-authorization:<table>` from three
  facts and no names — the declared leaf is `bool` (an allowance ledger is not a
  role), some operation reads it **in a guard** (that is what makes it an
  authority), and some operation writes it two levels deep — and asserts the
  membership set never grows beyond the deployment's. `patch` derives
  `require(table[role][msg.sender])` ("you may only grant a role you hold",
  deliberately narrower than AccessControl's admin-role rule, which needs a
  second table the witness does not show) and proves it on the **sub-target's**
  state, because a composed guard reads `RoleVault.hasRole`. The fourth fact is
  what keeps it honest: the patched operation must still complete once the actor
  *holds* the role, so a guard that refuses everyone is `NOT_APPLICABLE`, not a
  fix. Measured: `tests/fixtures/roles` `REPRODUCED` in one unprivileged step,
  the guarded twin `NO_VIOLATION` at depth 4, the derived guard `PROVEN`.
  Acceptance bar: `tests/test_role_authorization.py`; see
  `docs/ROLE_AUTHORIZATION.md`.
- **A tree's imports are a declaration source, never a target.** Three defects
  were one mistake in different clothes. `ingest/source_model._source_files` used
  a raw `rglob`, so a Foundry project's `dependencies/` and `lib/` were composed
  as *targets* of the protocol: a 335 s model build, a search alphabet full of
  OpenZeppelin, and a dependency's own behaviour attributable to the target. It
  now uses `control.load_source_tree`'s one hygiene rule. `build_protocol(...,
  declarations=)` reads the resolved import closure (`ingest/import_resolve`) for
  inheritance, signatures and constants and never composes it; `source_model` and
  the source pipeline both pass it, so `onlyOwner`/`onlyRole` and `SafeCast`
  resolve while the dependency stays off the surface. `_resolve_inheritance`
  prefers a base that *implements* a signature over an interface that merely
  declares it (`EthosRewards is IEthosRewards, AccessControlV2` otherwise took
  the interface's empty `hasRole`). Library-call normalisation compiled a regex
  per (function body x library x helper), so `re`'s cache thrashed and a
  368-contract registry took minutes; the patterns are `lru_cache`d and the
  library set is filtered to the libraries a body actually names. Measured on the
  live Ethos tree: model build 226 s -> 12.6 s and `EthosVouchV2` covers 22
  contracts / 280 reachable functions (197 modelled) where it previously
  composed 494 contracts. Acceptance bars: `tests/test_declaration_sources.py`,
  `tests/test_json_output.py`.

- **A report that carries a model value must still export.** An unknown callee's
  `bytes32` return is deliberately explored as `b""` and `bytes(32)`
  (`_opaque_domain`), so the model holds byte strings, and `hunt --json` died
  with `Object of type bytes is not JSON serializable` *after* the search had
  finished. `blackheart/jsonio.py` renders a byte string as `0x`-hex (and
  anything else as `str`); `hunt` uses it. Acceptance bar:
  `tests/test_json_output.py`.

- **A profile that read nothing is not clean, and a truncated profile is not the
  tree's.** `blackheart model-gaps` defaulted to `--limit 20`, and
  `tree_registry` sorts alphabetically, so on Uniswap V3 it profiled the
  libraries and interfaces that sort first, modelled **0 of 111 operations**, and
  printed *"no unmodelled statement in the reachable surface"* -- the worst
  defect this repository can have, a clean verdict over code the model never
  opened. It now profiles the whole tree by default, tracks
  `skipped_contracts`/`total_contracts` on `TreeProfile`, and fails closed
  (exit 2) on a truncated profile or one that modelled zero reachable
  operations. The lesson is general: *a coverage claim is a claim about what was
  read, so the denominator has to travel with the verdict.* Acceptance bar:
  `tests/test_model_gap.py` (the library-first tree).

- **Numerics-defined invariants are executable** (`blackheart/mathref/`,
  `blackheart math`). The class no state machine can express: a solver that must
  land on its curve, a conversion that must not return more than it took, a
  rounding direction. `blackheart math` executes the contract's own integer
  arithmetic and an exact `Fraction` reference over the same model and reports
  the smallest input where the integer run breaks a declared property, with an
  attribution (`integer-vs-exact` = a rounding defect; `algorithm` = the formula
  is wrong either way; `integer-only` = the exact reference cannot express it,
  never silently clean). `math source` derives the model from one Solidity
  function and names every unreadable statement with `file:line`. Two registered
  pairs (`math-iteration`, `math-rounding`) break under the differential and
  their guarded twins are `NO_WITNESS`; both also pass the state-machine
  differential. A bounded sweep is `NO_WITNESS`, never "safe". An undeclared
  parameter is swept over a grid **derived from the source** (zero, one, the
  unit, `uint256` max, each declared constant +/- 1), the result prints
  `grid: derived for ...`, and `SourceModel.derived_params` records it, because
  a declared grid is preferred and a guessed one must never be silent.
  Acceptance bar: `tests/test_mathref.py`; see `docs/MATH.md`.
- **A fixed-point routine is arithmetic, not a wall.** Four modelling facts turn
  Uniswap V3's assembly libraries from `UNMODELLED` into executable models.
  (1) A Yul block of `let x := e` / `x := e` statements is an assignment list:
  `add sub mul div mod exp and or xor shl shr` map to the evaluator's operators,
  `lt gt eq iszero` to a ternary (Yul has no booleans, so
  `add(div(x, y), gt(mod(x, y), 0))` is `(x / y) + ((x % y) > 0 ? 1 : 0)`), and
  `mulmod addmod min max not sar` to builtins. (2) `if (c) { require(...);
  assembly {...} return e; }` is a **Branch** over a full statement list, not a
  branch over assignments -- that is the fast path of every multiply-divide.
  (3) A local declaration with no initialiser (`uint256 prod0;`) is zero, and a
  bitwise compound assignment (`prod0 |= prod1 * twos;`) is a write.
  (4) `int / int` in Python is a **float**: exact division must be
  `Fraction(a) / Fraction(b)`, or the reference silently loses precision at
  2**256 (it produced a false witness at `x = uint256.max`). Measured:
  `UnsafeMath.divRoundingUp` `NO_WITNESS` over 56 derived inputs, and
  `FullMath.mulDiv` equal to `floor(a*b/d)` with tolerance 0 over 412 inputs
  (100 reverts) -- checked against the builtin `mulDiv`, an independent formula,
  hence `integer-only`. A data-dependent loop has no exact fixed point (each
  exact Newton step doubles the denominator), so the exact run stops at sixteen
  steps and says `UNSUPPORTED`. Acceptance bar: `tests/test_mathref.py`; see
  `docs/MATH.md`.
- **A witness that asserts nothing is not a negative, and a witness is not a
  deployment.** Three lessons from closing the numeric class on Uniswap V3.
  (1) **A Yul block is a program, not an assignment list.** A `for` whose body is
  assignments is a bounded `Iterate` (cap printed; a loop that does not stop
  inside it is reported, never accepted), an `if` is a `Branch`, a `switch` is one
  `Branch` per `case` with `default` as the else arm, and `mstore`/`mload` on a
  constant offset is a memory slot (`__mem_<n>`) -- a library spills to memory,
  not storage. `sstore`/`sload`/`call` stay named gaps. Solidity's
  **single-statement** `if (c) x = ...;` and its `else` are read too (TickMath
  writes twenty in a row, and the braced-only reader made the whole function a
  wall), the condition taken by matching the first `(` with its own `)`; a tuple
  swap `(a, b) = (b, a)` is a temporary per target; `result++` is `result + 1`;
  a named return is **seeded to zero** (Solidity initialises it, so
  `z := add(z, i)` starts at 0).
  (2) **An invariant over a name the model never bound is a vacuous clean.** The
  guarded iteration twin's `y * y <= a` named `y` while its result was
  `previous`, so the property was never evaluated and the run reported
  `NO_WITNESS` over an empty assertion set. The engine now carries
  `MathResult.asserted` (the inputs a property was actually evaluated on), a
  sweep that asserted nothing is `UNMODELLED`, and the final local frame is in
  scope for invariants. The guarded twin has its own invariants over the value it
  returns.
  (3) **A witness is a model claim; `BOUND` needs a record.** `math source
  --deployment RECORD` (`mathref/binding.py::bind_math_source`) claims the runtime
  only when the record is `BOUND`, its truth proved `source_bound`, it names the
  same component, it carries the code hash and it lists the file the model was
  read from -- anything else is `UNBOUND` with the reason beside the witness.
  Measured: the whole Uniswap V3 maths library models (`FullMath.mulDivRoundingUp`
  `integer-vs-exact` on 436 of 436 inputs, `TickMath.getSqrtRatioAtTick` holding
  its `MIN_SQRT_RATIO..MAX_SQRT_RATIO` bound on 8 of 8 including tick 887272), and
  `divUp(1, 2) -> 0` vs exact `1/2` is bound to a local anvil deployment (chain
  31337, block 1, code sha256, `source_origin=local-source`). The model is
  unsigned: a signed local reverts where it goes negative and a signed parameter
  is swept over the non-negative half, both printed as `domain:`. Acceptance
  bars: `tests/test_mathref.py`, `tests/test_mathref_binding.py`; the
  `numeric-model` capability row is at its `BOUND` target.
- **A blind region is a target, not a footnote.** `blackheart blindspot --source
  PATH [--target-code CODE] [--control-code CODE]` (`blackheart/blindspot/`) turns
  every function the model could not read into a differential target: the selector
  comes from the function's canonical signature, the arguments from the construct
  that defeated the model (array lengths for a loop, arbitrary words for assembly,
  boundaries otherwise), and the same calldata runs against the target and its
  guarded control through `evm_fuzz.differential_fuzz`. Statuses are `DIVERGENCE`
  (a lead), `NO_DIVERGENCE` (not found within budget -- never clean), `UNRESOLVED`
  (no control, so no oracle) and `BLOCKED` (no bytecode); without the two runtime
  programs it prints the calldata plan and exits 2. It adds no engine and never
  compiles on its own. Acceptance bar: `tests/test_blindspot.py`; see
  `docs/BLINDSPOT.md`.
- **A declaration is readable, a body is not.** Three failures on the live
  whitechain bridge all came from treating a *declaration* as unmodelled code:
  an **enum member** (`IMapper.Kind.Lock`) folds to its declaration index, so
  `require(kind == IMapper.Kind.Lock)` is a real guard rather than a gap (a
  guessed ordinal would invent one, so an enum with no declaration stays
  unmodelled); a **library call whose result is discarded** (`Lib.requireOpen()`)
  keeps its guard position when the callee's body is in the tree; and a
  **cast receiver** is the variable it wraps (`ERC20BurnableUpgradeable(address(
  uint160(uint256(info.token)))).burn(...)` is `token.burn`), because the
  executor resolves the receiver against its declared type. `synthesize` also
  reads a callee's **signature, struct layout and enum table** from `constants`
  (the whole tree) while it models only the `registry` (the composition
  closure), so a closure that omitted a callee no longer leaves a named-argument
  call or an enum ordinal unresolved: the closure picks which *code* to model,
  not which declarations are readable. `Bridge` went 13 of 20 operations to 18
  of 20 (the two left are the admin-only UUPS upgrade path). Acceptance bar:
  `tests/test_enum_and_library_calls.py`.

- **An enum the contract imports is folded where it is spelled, and a modifier
  argument is the call site's own text.** Two folding gaps kept a whole vault
  unmodelled on the live Twyne collateral-vault tree, and both are declarations
  rather than guesses. (1) `enum_value_table` folded a bare `Enum.Member` only
  for an enum the contract declares or inherits, so `CollateralVaultBase` —
  which writes `import {CollateralVaultFactory, PauseState} from
  "src/TwyneFactory/CollateralVaultFactory.sol"` and then guards nine functions
  with `whenNotPaused(PauseState.Frozen)` — read `PauseState.Frozen` as an
  unknown identifier. A bare member of an enum declared in a file this contract
  imports is now folded, and only when exactly one imported enum declares that
  member: two files that spell the same member at different ordinals leave the
  gap, because the source's meaning is genuinely ambiguous. (2) A modifier body
  is normalised for enums *after* `bind_modifier_arguments`, because
  `whenNotPaused(PauseState.Frozen)` puts the member into the guard text only
  at the binding. Measured on `harnesses/twyne-cv` (tag 1.0.7, its own
  submodules checked out): `unknown-guard-identifier` **8 → 1** (the survivor is
  Euler's `onlyEVCWithChecksInProgress`, honestly named), unmodelled statements
  **26 → 22**, modelled functions **131 → 134**, and `liquidate` /
  `handleExternalLiquidation` / `checkVaultStatus` now fail only on the EVC
  indirection (`_callThroughEVC()`), which is the next named wall — never on a
  guard the model could not read. Acceptance bars:
  `tests/test_enum_and_library_calls.py` (a modifier argument folds; an imported
  enum folds; two imported spellings that disagree stay a gap).

- **A property the source itself states is read, never guessed — and it is what
  turns a guarded payout into a witness.** The reserve rule paired a slot by its
  *name* (`reserve`, `poolBacking`), so the live Twyne vault — which records
  `totalAssetsDepositedOrReserved` and asserts the covering property itself in
  `_isNotExternallyLiquidated()`, `return totalAssetsDepositedOrReserved <=
  IERC20(asset).balanceOf(address(this))`, the guard on nine functions — derived
  no property at all and every guarded operation was an unmodelled call. Two
  rules, both narrow. (1) A `view`/`pure` helper whose body is a single
  `return S <= token.balanceOf(address(this))` is a **claim**, so the caller's
  guard on that helper is lowered to a declared input with the domain `{0, 1}`
  (both outcomes explored, said so in the guard text) and `S`/`token` are
  recorded on `SynthesizedTarget.reserve_claims`; nothing else in the tree is
  treated that way, because an opaque *access-control* guard would let the search
  assume a permission it does not have. (2) `reserve-backing:<token>` is derived
  from a claim, including one inherited from a base — the live vault declares the
  reserve and the predicate in `CollateralVaultBase` and holds the token link in
  `AaveV3CollateralVault`, and the composition namespaces state per surface name,
  so a derived contract must see its base's claim. The exactly-one-reserve /
  exactly-one-token discipline is unchanged. Measured: on
  `tests/fixtures/reserve_claim` the vulnerable twin breaks
  `VulnerableClaimVault:reserve-backing:ReserveToken` on a payout that leaves the
  recorded total untouched, the guarded twin holds it, the inherited shape
  derives, and a predicate that reads no balance claims nothing; on the live tree
  `build_protocol(…, roots=("AaveV3CollateralVault",))` derives
  `AaveV3CollateralVault:reserve-backing:IAaveV3ATokenWrapper`. Honest limit: the
  whole-tree `pipeline --source harnesses/twyne-cv/vendor/src --protocol` run
  exceeded this host's memory, so the *search* on that tree is unmeasured — the
  derivation is measured, the witness there is not. Two more rules finish the
  read: the lookup **follows bases** (a derived contract's own function guarded
  by its base's predicate: the merged surface no longer carries the base's body),
  and a **mid-body** `require(predicate())` is a step condition, not a guard --
  lowering only the guards left `liquidate`/`rebalance` refused for a reason the
  model had already solved. Measured on `harnesses/twyne-cv/vendor/src` after
  them: unmodelled statements **22 -> 20**, modelled functions **148 -> 152** of
  337, and `liquidate`/`rebalance` model where they were refused. What is left on
  that tree is one class, and it is **not** a declaration problem: the resolver
  supplies `EVCUtil`'s real bodies and `_resolve_inheritance` merges them (checked
  by hand — `_callThroughEVC`, `_msgSender`, `_onlyEVCWithChecksInProgress` are in
  the merged surface). They are refused for what they *do*: `_callThroughEVC()` is
  `if (msg.sender == evc) return; assembly { ... }`, an identity check written in
  assembly, and `_msgSender()` decides the caller's identity from
  `evc.getCurrentOnBehalfOfAccount(...)` — a tuple-returning external call. Both
  are the EVC's *dispatch* semantics — and both are now **read**, from their own
  bodies (`normalise_evc_semantics`): `_msgSender()` is `msg.sender` on every path
  an unprivileged caller can take (acting for another account needs an operator
  authorization the attacker does not have), and `_callThroughEVC()` *forwards*
  (`EVC.call(address(this), caller(), msg.value, msg.data)`) rather than gating,
  so it is a no-op. Neither rewrite is a guess and neither grants a privilege.
  Measured on the live tree: functions modelled **148 → 180 of 337**, unmodelled
  statements **20 → 7**, `CollateralVaultBase` fully modelled; what remains in the
  derived vaults is their own arithmetic (`_getC`, `_getExtLiqLTV`, `Math`), not
  the EVC. The `modifier m() virtual { … }` spelling had also been dropped by the
  scanner's modifier regex, so an inherited guard read as *"not declared"* — fixed,
  and `onlyEVCWithChecksInProgress` now resolves.
  **A registered status check is the check itself** (`inline_evc_status_checks`):
  `evc.requireVaultStatusCheck()` moves no state — the EVC invokes the contract's
  own `checkVaultStatus()` after the operation and reverts the call if it fails —
  so the model runs that callback where it is registered, with its
  `onlyEVCWithChecksInProgress` modifier dropped (running it *is* the assertion
  that the EVC did). A registrar whose callback the tree does not carry stays in
  place, so the gap is named rather than silently dropped: on Twyne the vaults
  register `requireAccountAndVaultStatusCheck(address(this))` but declare no
  `checkAccountStatus`, and those edges stay gaps. Measured: blocking items
  **297 → 263**, modelled items **982 → 1085** (the 40 vault-check edges resolve
  and the check's own calls become edges from the operation that runs it).
  Acceptance bar: `tests/test_evc_dispatch.py` (a payout behind `callThroughEVC`
  is a witness; its guarded twin holds; a contract without the helpers is
  untouched; a borrow the vault's health rule would reject is rejected by the
  model and the funded one completes; a registrar with no callback stays a gap).
  A helper that **delegates** (`return EVCUtil._msgSender();`) is the same
  semantic one level up: the base is resolved in the tree and must carry the
  marker itself, so an override that forwards is not a fresh gap. Measured on
  Twyne: `CollateralVaultFactory` goes to **18 modelled / 2 unmodelled**
  (`renounceOwnership`, `transferOwnership`, `setVaultManager`, `setAdmin`,
  `createEulerCollateralVault` and `createAaveV3CollateralVault` all model), and
  the tree's blocking items **263 → 255**. Acceptance bar:
  `tests/test_evc_dispatch.py` (the delegating helper's `poke` models).
- **A user-defined value type is the value it wraps** (`normalise_value_types`,
  `ContractSurface.value_types`). `type Id is bytes32;` declares a named wrapper
  over an elementary type, so `Id.wrap(x)`/`Id.unwrap(x)` is the identity — and
  without the declaration the model read it as a **call to a contract named
  `Id`** whose return was an opaque bounded input, which reports the operation
  *modelled* over an invented external call. The names come from the tree's own
  declarations (the surface and every resolved declaration), so an undeclared
  `Foo.wrap` stays a call; the rewrite runs twice, because an inlined library
  helper (`MarketParamsLib.id`) arrives after the first pass. Measured on Twyne:
  blocking items unchanged (255) — the one wrap site sits in an assembly-bodied
  helper that hashes memory, so the honest verdict there is still "unmodelled" —
  but the *model* is now the value instead of an external call. Acceptance bar:
  `tests/test_value_types.py` (declared → `p` is the argument; undeclared → the
  invented call is visible).
  Acceptance bars: `tests/test_reserve_claim.py` (an inherited predicate guards a
  derived operation; a mid-body guard is a step condition).

- **A call site lives in a modifier body too, and an overload is chosen by its
  arguments.** Four defects on the live Ethos tree were one mistake in different
  clothes. The library normaliser rewrote **function** bodies only, so
  `modifier updateReward { lastUpdateTime = SafeCast.toUint48(block.timestamp);
  totalAccruedNotPaid += Math.mulDiv(a, b, WAD, Math.Rounding.Ceil); }` kept
  `Lib.f(...)` and was read as an unknown identifier — which took `credit`,
  `debit` and `claim` down with it; the merge that makes a helper callable scanned
  function bodies only, so a helper named *only* in a modifier body was never
  merged; an overload is selected by its argument types, so the enum member
  argument (`Math.Rounding.Ceil`) had to be folded to its ordinal first; and a
  merged library body spells its own enum bare (`Rounding.Ceil`), which the
  unscoped enum table did not fold. Measured on `EthosVouchV2 --protocol`
  (ethos/Base): **158 → 145** reachable items outside the model, unmodelled
  statements **38 → 28**, and `EthosRewards.claim` models with no opaque input.
  Acceptance bar: `tests/test_library_in_modifier.py` — the model must *run* the
  modifier (`lastUpdateTime` advances), and the 4-argument overload must be the
  one that rounds up.

- **A file-level constant keeps its value, and its file keeps its identity.**
  Every access guard in the live Ethos tree reads
  `contractAddressManager.getContractAddressForName(ETHOS_VOUCH_V2)` and compares
  the answer to `msg.sender`, with the tags declared as `string constant` in the target's own
  `Constants.sol`. Two defects made each one an unknown identifier: the
  lexer captured the *value* from the noise-stripped text, so
  `string constant TAG = "TAG"` read as `" "` (the quotes survived, the contents
  did not) — positions come from the stripped text and the value from the source,
  which the stripper's length-preservation makes safe; and `tree_registry` keys
  one surface per **name**, while a file that declares only constants is named
  after its stem — a Foundry tree has six `Constants.sol`, so the target's
  constants lost to a vendored library's by implementation score. A `kind="file"`
  surface is keyed by its path now, in the lexer path and in the AST path's merge
  (`pipeline._merge_file_surfaces`, which deduplicated on the stem too). A
  `string` constant is evaluated and seeded, never swept: it is the argument of a
  registry read, not a quantity. Measured on `EthosVouchV2 --protocol`: reachable
  items outside the model **145 → 50**, unmodelled statements **28 → 4**,
  unmodelled functions **27 → 4**. Acceptance bar: `tests/test_file_constants.py`.

- **An inherited empty-body initialiser is a hook, and a tie is not a tie.** The
  last four unmodelled functions on the live Ethos tree were all `initialize()`,
  refused on `__UUPSUpgradeable_init()` — "statement outside the modelled
  subset" — for two reasons unrelated to their code. The helper is inherited from
  a vendored base, so the bare call bound to nothing; an internal function with
  an **empty** body moves no state, which is exactly the assumption a declared
  hook already carries, so it is modelled as a no-op and named in the notes
  (only the names the contract calls are carried; a helper with a body is still
  refused — a test pins both directions). And OZ ships `UUPSUpgradeable` twice:
  the two copies **tie** on `implementation_score`, because the upgradeable
  copy's extra members are its empty initialisers, so the plain copy won on file
  order and the initialiser did not exist at all. The copy that declares *more*
  of a name now breaks the tie in `tree_registry` and in `resolve_dependencies`
  (a declaration reached twice), and `callee_params` takes an inherited name's
  parameter order from its declaration instead of raising `KeyError` on it.
  Measured on `EthosVouchV2 --protocol`: reachable items outside the model
  **50 → 42**, unmodelled statements **4 → 0**, unmodelled functions **4 → 0**,
  every reachable function of the composition modelled (**467/467**). Session
  total: **158 → 42** gaps, **38 → 0** statements, **30 → 0** unmodelled
  functions. What is left is 28 unresolved receivers (`super.<fn>()` into a
  dependency base, which needs the base composed as a target) and 12 externals
  a single-contract ledger cannot apply — the next named wall, not a clean
  result. Acceptance bar: `tests/test_inherited_hook.py`.

- **A model driver must be told its schema, or it proposes nothing.** The
  oracle-free logic review asked for "a real file, a symbol in it, an invariant,
  a category id, and a disproof" while `validate_proposals` requires exactly
  `(file, symbol, claim, invariant, disproof, category)`; a live model answered
  with a `title`, every proposal was dropped as `missing ['claim']`, and the
  report read as the model having nothing to say. The prompt now states the exact
  JSON shape from the same tuple the validator reads, and a test pins the
  contract. A **refusal** is named as one too (`gemini-3.5-flash` answers this
  prompt with "Sorry, I cannot …"), instead of "the model reply was not a JSON
  object". Measured live on `tests/fixtures/solvency`: groq
  (`openai/gpt-oss-120b`) returns `PROPOSED` with two falsifiable leads and real
  disproofs — previously `NO_HYPOTHESES`. Reviewer resolution with gemini primary
  + groq distinct verifies as `INDEPENDENT_MODEL`, so a connected agent drives
  the analysis and a second one reviews it. Acceptance bar:
  `tests/test_logic_review.py` (the prompt names every required field; a refusal
  is not a parse bug).

- **The Compound family is fully modelled, and two silent wrong models are gone.**
  Every lending market in the Compound/Cream lineage computes interest in one
  statement -- `Exp memory f = mul_(Exp({mantissa: borrowRate}), blockDelta)` --
  and that shape defeated the model four ways. A **struct literal as a call
  argument** needed `{` in the tokenizer; a **merged library body's own bare
  constant** (`expScale`) needed substitution; a **nested call argument** is typed
  by its callee's declared return (`truncate(mul_(Exp({...}), d))`); and the
  **post-call return-data check** in inline assembly (`doTransferIn`, SafeERC20's
  ancestor) is a `require_return` on the call. Cream's `CToken` 26/26, `CErc20`
  35/35, `CEther` 32/32 and `CCollateralCapErc20` 42/42 operations now model, the
  tree 103 of 209 functions (from 76); Compound 178 of 262 (from 161).
  Two of those failures were not gaps but **wrong models**, which are worse: an
  inherited overload keyed by name (Cream's four `Exponential.add_` beside
  `TokenErrorReporter.add_(uint,uint,string)`, so one body ran for every call) is
  now renamed to its signature suffix and each call site names the overload its
  argument types select (`_disambiguate_inherited_overloads`), and a tree that
  declares one name twice (Cream's 13-function `Exponential` stub in a price-oracle
  directory of the fetched tree beside the real 49-function one, where the last
  file won) is resolved by `solidity.tree_registry`, the one rule every reader --
  synthesiser, coverage ledger, `model-gaps`, `closure coverage` -- now shares.
  A struct also carries its own type family, so `mul_(Exp,...)` and
  `mul_(Double,...)` are no longer ambiguous. Acceptance bars:
  `tests/test_struct_literal_argument.py`, `tests/test_inherited_overloads.py`.

- **Repository ingestion** lives in `blackheart/ingest/` and is driven by
  `blackheart ingest <path>`. The lexer is the default; `blackheart/ingest/ast_surface.py`
  maps a solc source-unit AST or combined-json payload into the same
  `ContractSurface` model, used by `pipeline --source --ast FILE` and
  `--compiler-ast` (pin the binary with `--compiler PATH`; `--include-path` and
  `--remapping` extend discovery). The compile is narrowed to the target's
  import closure, and Foundry `foundry.toml`/`remappings.txt` plus ancestor
  `node_modules` are discovered automatically. `--ast` accepts a source-unit
  AST, combined-json payload, Foundry build-info file or build-info directory.
  The AST path never repairs an unresolvable body: it stays
  empty and unmodelled. Foundry 1.10 emits the compiler's standard JSON, so
  `compile_sources` asks for `forge build --json --ast` and reads the AST from
  `sources[path][*].source_file.ast`; older flat artifact shapes are still read.
  Acceptance bars: `tests/test_ast_surface.py`, `tests/test_ingest_compile.py`.
  Ingestion removes the hand-transcription step that opened every earlier mission: a lexer-grade Solidity scanner recovers contracts,
  functions (visibility, mutability, modifiers, params, line, body; `receive`,
  `fallback` and a pre-0.6 unnamed fallback are entry points), state
  variables and declared modifiers, then twelve rules emit `CandidateFlag`s with
  the exact `file:line` as evidence. Every rule maps to a category in
  `objectives._OBJECTIVE_CATALOG` and the mapping is validated at import, so the
  taxonomy and the rules cannot drift. Test/snapshot/script trees are excluded by
  default. **A flag is a lead, never a finding** — the guarded twin must not fire,
  and `tests/test_ingest.py` pins that. `ingest --synthesize` builds a `Target`
  from a contract's own functions (a source-ordered statement subset:
  assignment and compound assignment, unary inc/dec, `delete`, mapping and
  struct-field writes (including nested mappings `allowance[a][b]`, nested
  struct-mapping paths `assets[a].users[b].balance` and
  `assets[a].allowance[b][c]`, and chained assignments `a = b = expr`), arrays with
  `push`/`length`, function-local scalar
  declarations, nested `if/else if/else`, `require`/`if-revert`/direct `revert`
  in source order, an early `return` that halts later writes, inherited
  functions/state, literal-bound loops, statement-level external calls in source
  order (including a return assigned to a scalar or mapping element, and
  `require(token.transfer(...))` as a gated call), a single unconditional
  call return value, a typed tuple return from a low-level call (its declared
  targets are preserved; an unresolved callee stays unmodelled), and
  `abi.encode*` calldata (opaque bytes, never interpreted); anything else is marked
  unmodelled and not simulated) and runs the certifier on it — scoped to unprivileged
  actors only, so a guarded function is unreachable until an unguarded one takes
  the owner slot. It derives conservation and `authorization:<owner>`
  invariants. A protocol composition applies recorded external calls in source
  order, rolls the caller back when a callee reverts, and assigns a single
  unconditional return value (into a local frame or state); a call with no known
  outcome is `UNMODELLED` and aborts the path, never treated as success. An
  interface/base-typed receiver resolves to the one concrete implementation and
  two candidates are ambiguous, never guessed. `Link` supports explicit
  `param_map`/`return_map`, nested calls execute in the callee sub-state, and a
  `nonReentrant` guard refuses recursive entry; an unguarded recursion stops at a
  named depth limit. Acceptance bar: `tests/test_protocol_semantics.py`. A
  single-contract step does not compose external state. `blackheart/ingest/runner.py` runs
  `forge test` behind the compatibility gate, fail-closed (a blocked run never
  invokes the tool). See `docs/INGEST.md`.
- **Bytecode, deployment and venue depth** lives in `blackheart/symbolic/`,
  `blackheart/evm_fuzz.py`, `blackheart/ingest/verified.py`,
  `blackheart/ingest/storage_layout.py` and `blackheart/venues/amm.py`, driven by
  `symbolic-evm`, `evm-diff`, `evm-fuzz`, `verified-model`, `layout diff`,
  `layout extract` and `poc run`. The symbolic EVM wraps constants at 256 bits,
  folds shifts / `SIGNEXTEND` / `ADDMOD` / `MULMOD` / `EXP`, computes `SHA3` of
  concrete memory, and prunes with the linear solver. `--wrap` forks symbolic
  ADD/SUB/MUL on overflow/underflow; symbolic AND/OR/XOR are carried with sound
  interval bounds, while symbolic EXP and division stay unbounded. A witness or a
  differential divergence becomes a runnable Foundry test with `--poc-out`
  (`symbolic/poc.py`); `poc run` writes it into a minimal Foundry project and
  runs `forge test` only after the compatibility gate admits the target (a
  blocked run never invokes forge), and `--minimize` shrinks the calldata while
  the divergence or terminal outcome still holds (`symbolic/minimize.py`). A
  verified source is rebound to the deployed runtime (metadata stripped, proxy
  resolved) only when the caller supplies a recompiler; a decompiler's surface is
  parsed with every body unmodelled; a storage-layout diff refuses a moved or
  type-changed variable; the AMM prices a multi-hop constant-product sandwich net
  of gas.
  Honest limits:
  `docs/EVM_DEPTH.md`; acceptance bars: `tests/test_symbolic_evm.py`,
  `tests/test_poc.py`, `tests/test_poc_runner.py`, `tests/test_minimize.py`,
  `tests/test_evm_fuzz.py`, `tests/test_verified_pipeline.py`,
  `tests/test_decompiled_ingest.py`,
  `tests/test_storage_layout.py`, `tests/test_venues_amm.py`,
  `tests/test_cli_evm.py`.
- **An offline execution trace** lives in `blackheart/trace.py` and is driven by
  `blackheart debug trace --code HEX [--calldata HEX]`. `debug tx` replays a
  *live* transaction over JSON-RPC and asks the node for a `callTracer`; `debug
  trace` is its offline twin — it runs one message on the local multi-frame
  `evmworld` and renders the call tree, every storage write, every log, the
  state diff and the value flow, with no RPC and no `debug_traceTransaction`
  needed. `FrameResult` now records each frame's `CALLVALUE` and `CALLER`, and
  the top-level `msg.value` is credited to the contract's balance (matching an
  internal `CALL`), so a contract that forwards `msg.value` to a child no longer
  reverts for a reason unrelated to its code. A trace describes one message; it
  is not a finding, and the command exits 1 on a revert. Acceptance bar:
  `tests/test_trace.py`; see `docs/TRACE.md`.
- **More than one environment is ingested, and each is fail-closed.** `blackheart ingest` detects the
  stack from the tree and dispatches: `blackheart/ingest/solidity.py` for Solidity,
  `blackheart/ingest/rust.py` for Rust/Substrate **and Solana/Anchor**
  (`--language rust` forces it), and
  `blackheart/ingest/golang.py` for Go / Cosmos SDK (`--language go`). The Rust
  scanner recovers Substrate pallets/dispatchables **and** Anchor instruction
  handlers (`#[program]` plus every `Context<T>` function) with their
  `#[derive(Accounts)]` structs, per-field constraints, multi-line attributes and
  cross-field `has_one` bindings. Four Anchor rules emit leads: an unbound writable
  raw `UncheckedAccount`/`AccountInfo`, a CPI with no program-id check, a read
  after such a CPI through a path that does not re-check the account owner
  (`LazyAccount` reads, `AccountLoader::load_init` -- the framework re-checks it on
  `load`/`load_mut`/`reload`, so the sibling paths are where a reassignment shows),
  and a `realloc` whose `realloc::payer` is not a `Signer` (growth debits the payer
  through the system program, which refuses an unsigned sender, while a shrink
  credits the excess lamports straight to it -- including lamports held beyond rent
  -- with no signature check, so a payer the caller only names takes them).
  A program-id pin is a `==` or `!=` comparison or an `address =` constraint, and
  an instruction the program builds itself (`system_instruction::transfer(..)`,
  `Instruction { program_id: <known program> }`) is not a caller-routed CPI, so it
  is never a lead. FRAME
  rules (`origin`, `weight`, and the two block-author/block-weight denial shapes:
  `panic-in-dispatchable` and `unbounded-storage-iteration`) are skipped on Anchor,
  because a Solana transaction is atomic, only the caller pays, and every input is
  bounded by the account or transaction size -- so a panic or a long loop fails
  that caller's own instruction and cannot harm another account or the network.
  A unary deref (`*account.owner`) is not read as a multiplication. A `/// CHECK:`
  comment is an assertion, not a check, so
  it never clears a lead. Acceptance bars: `tests/test_ingest_rust.py`,
  `tests/test_ingest_anchor.py`. The Go
  scanner recovers packages, functions, receivers, message handlers, consensus
  entry points, cgo/FFI boundaries, build flavors (`community` / `full` /
  `unconditional`) and **stubs** (`//go:build !full`, `ErrNotImplemented`), so a
  public build that omits a module is reported as a stub, never as the full
  build's implementation. `ingest/golang_flags.py` turns the reachable surface
  into category-linked leads. Acceptance bar: `tests/test_golang_ingest.py`.
  **A Rust tree with a root Cargo workspace is filtered to its members.** A
  repository vendors whole crates -- Anchor's `ts/packages/*/program` are real
  SPL programs used by its TypeScript test harness, and it ships `docs-v2`
  snippets -- and none of them is the target: scanning them made 140 of the 141
  leads on the Anchor tree noise that buried a framework with no dispatchable of
  its own. `ingest_rust` resolves each file's crate directory against the root
  manifest's `[workspace] members` and reports the rest in
  `RustSurfaceReport.skipped`, so the count travels with the surface. Naming a
  vendored crate directly still reads it, because then that crate *is* the root,
  and a tree with no root workspace is read whole. A workspace that yields no
  dispatchable is a **library, not a clean program** -- the framework's security
  lives in its `#[account(...)]` codegen, which this scanner does not read.
  Acceptance bar: `tests/test_ingest_rust.py` (the vendored-crate cases).
  **Reachability triage is universal: one engine for every language**
  (`blackheart/reachability.py`). Every lead -- every `CandidateFlag` from
  `evaluate_go` / `evaluate_rust` / `evaluate_java` / `evaluate_csharp` /
  `evaluate_php`, every `VyperFlag`, Solidity functions, and every `scan`
  text-rule lead -- carries the same vocabulary: `REMOTE` / `CLIENT_SDK` /
  `DB_INTERNAL` / `BOUNDED` / `NO_ENTRY` / `UNKNOWN`. One reverse call index
  (each language's own `calls`, else derived from the body) decides it, so the
  identical dangerous shape in a client SDK, a node-written DB blob, or behind a
  guard is never reported as remote -- the split that, on the real Abelian node,
  separates the node's message-block file (RPC-reachable) from `sdkapi/*` (client
  library) and the chain's own DB layer (node-written blob). Two honesty rules are
  load-bearing: a **path alone never proves `REMOTE`** (it is `UNKNOWN`), and a
  flag whose function the surface cannot locate is `UNKNOWN`, never a silent
  clean. Each language supplies a thin adapter (`callables_from_*`, duck-typed so
  there is no import cycle); `ingest/golang_reach.py` is now one such adapter.
  Commands: `blackheart reachability <path> [--json]` triages any supported tree,
  and the label rides every `ingest` and `scan` JSON. A remote lead outranks an
  otherwise-equal local one; the label is triage metadata, never a verdict.
  Acceptance bars: `tests/test_reachability.py` (one engine classifies Go, Java,
  C#, PHP, Rust, Vyper and Solidity identically), `tests/test_golang_reachability.py`.
  **Java** is ingested by `blackheart/ingest/java.py` (classes, methods,
  annotations, fields, entry points) and `java_flags.py` (nine category-linked
  leads with a guarded twin for each: SQL/command injection, deserialization,
  path traversal, weak crypto, unguarded state change, SSRF, unbounded body
  read, open redirect, hardcoded secret). The Java toolchain is registered in
  `blackheart/toolchain/` and `docs/SECURITY_TOOL_COMPATIBILITY.md`; see
  `docs/JAVA.md`. A test tree is excluded; a flag is a lead, never a finding.
  Acceptance bar: `tests/test_ingest_java.py`.
- **An address the actor stored is a callback, one hop removed.** `executeProposal`
  calls `proposals[_id].recipient`, and `newProposal` writes that address from its
  own parameter, so the actor can be on the other end -- the same bounded re-entry
  `msg.sender.call` already gets. `_actor_chosen_slots` (in `synthesize`) records the
  slots an operation stores a parameter or `msg.sender` into; `_may_call_actor`
  resolves the receiver against the **live state** before it treats the call as a
  callback, so a stranger's address is a third-party call, never a guessed one; and
  the ledger counts the edge `MODELLED` as an `actor-callback`. A creation's
  fallback edge (`new T(...)`) resolves to the child's own ledger instead of staying
  `LINKED` -- a *call* through a declared type still needs its declared link, and
  without one it stays a named gap. Measured on the DAO: the composed model goes
  from 4 reachable items outside it to **0 gaps (50/50 reachable functions)** and an
  exhaustive depth-4 certificate over 19.6e9 sequences is CLEAN in ~6 minutes; the
  case still misses because the **constructor's deployment state is unseeded**
  (`extraBalance = 0`, `closingTime = 0`), so `createTokenProxy` reverts before an
  attack can start -- seeding a constructor is the named next step, and depth 5
  exceeds the benchmark budget. Precision is pinned by a negative: a literal
  recipient is a payment, never a callback. Acceptance bar:
  `tests/test_recipient_callback.py`.

- **A call back to the actor is a callback, not a gap.** `ingest/protocol.py`
  treats a call whose receiver is `msg.sender`/`tx.origin` as code the actor
  controls: the composed target adds a `__reenter__` parameter to that
  operation's domain (`none` plus every modelled operation whose parameters the
  caller already carries), and the selected operation executes at the call point
  against the caller's **live** state. Writes before the call are visible to the
  re-entered operation and its writes are visible to the caller's continuation,
  which is the DAO withdrawal: one deposit, two debits. The **source pipeline
  composes a contract with itself** when its model calls back to the actor, so
  the single-contract path is not a false clean: the scanner-only model has no
  re-entry, and `pipeline --source --contract Bank` used to report a DAO-shaped
  bank `NO_VIOLATION`. Acceptance bar:
  `tests/test_pipeline_source.py::test_the_pipeline_models_an_actor_callback_as_a_reentry`.
  `none` means the actor
  accepts the call and it succeeds (always reachable); a re-entry needing a
  parameter the caller does not carry is not offered, because fabricating an
  argument invents a state change. Depth is bounded by `reentrancy_limit`; at the
  limit the branch continues on "the actor declines" and the gap is recorded, so
  a run reports incomplete coverage rather than a clean verdict. `withdraw`'s
  `if (!msg.sender.call.value(x)()) throw;` is now lowered to a
  `require_return` call (and string literals parse), which is what keeps the call
  in its source position. Acceptance bar: `tests/test_reentrancy_model.py`.
- **A factory's product is an address of its declared type.** `createNewDAO(_curator)` returns `new DAO(...)`, and the DAO's `splitDAO` writes it to `p.splitData[0].newDAO` and then calls it. An internal call in expression position now executes when the helper's own statements are modelled and its return is computable (`_inline_return`), and a return that is a contract creation becomes the symbolic address `__new__DAO` -- the declared type of the child the factory deploys (`_symbolic_factory_returns`), a bounded assumption named in the synthesis notes, so a call on it runs the child's own code (`_receiver_from_state`). A child the composition does not carry stays unresolved, never guessed, and a creation whose type the tree does not carry keeps the operation a named gap. Measured: the DAO's `splitDAO` models (27/27 operations, 0 gaps, where it was a gap); the case still reports `UNMODELLED` because four reachable items remain outside the model -- `executeProposal`'s `proposals[_id].recipient.call`, an address the actor stores and nothing links -- and the search would then need a deeper bound than the benchmark's. Acceptance bar: `tests/test_child_dao_reentry.py`.
- **A gate is not a wall: the actor chooses its own arguments.**
  `_guard_steered` (in `blackheart/discovery/planner.py`) offers, beside every
  declared parameter sweep, the assignment the operation's own **gates** accept,
  because the caller picks every argument and an operation that refuses one
  combination may accept another. Six rules keep it sound and bounded, each one
  an *evaluation*, never an execution: every gate is read with its **polarity**
  (a guard proceeds when true, a `revert` step when its condition is false, and
  the conditions on a body's **effects** too -- `if (c) { ... } else { throw; }`
  records the gate on the effects and leaves the `else` a bare revert, so a
  candidate that satisfies only the guards reverts at its first statement), and
  a gate naming a call (`balanceOf(msg.sender) != 0`) is **unknown**, never
  false; a **conjunction is crossed** rather than climbed, because a coordinate
  ascent never moves on `msg.value >= minDeposit && block.timestamp >=
  unlockTime`; the knobs are what the actor controls (`__deploy__<slot>` seeds a
  state the gate reads, `__block_timestamp__` is the clock) and a deployment
  input is **fixed by the first operation that carries it**, so an already
  chosen slot is not a knob again and `_eval` honours the same rule as the
  executor; a **constant the code compares against is derived** and appended to
  the declared values (`newProposal` refuses a period below
  `minProposalDebatePeriod` = 1209600, and the declared alphabet stops at 100),
  never substituted for them, because a threshold as the default picked a
  timestamp large enough to underflow an accrual; the **smallest change wins**
  (a `minTokensToCreate` chosen above the deposit's supply leaves the DAO
  unfueled and closes the next gate); and a write is **keyed by the actor**
  (`balances[holder]` satisfies `balanceOf(msg.sender) != 0` only when `holder`
  is the actor). A flipper is a sub-goal and gets a share of the budget, because
  the DAO's `splitDAO` writes `balances` too, ranked first, and spent everything
  on its own unmet proposal gate. Measured: on `tests/fixtures/steered_args` the
  gate needs a value at or above the seeded minimum *and* a clock past an unlock
  beyond every declared clock value, so no one-axis sweep and no diagonal
  reaches the deposit; the plan is `depositFor(holder=attacker, __value__=100,
  __block_timestamp__=50 000 000) -> withdraw()` in **3 attempts**, certified
  `ether:solvency:balances`, the guarded twin **NO PLAN**, and with the steering
  rendered inert the same search at the same budget is a **miss**. On the DAO it
  moved the wall: `createTokenProxy(_tokenHolder=attacker) -> newProposal(...)`
  in 898 attempts, where `newProposal` previously refused on
  `balanceOf(msg.sender)` at every level. The next wall is named, not hidden:
  `vote` needs a **second** holder (its creator check) and the **id** the plan
  created (1, not 0). Both are now planned **generically**, because neither is
  a privilege: a step whose own gate names `msg.sender` is tried as each address
  the model lets act (`sender_gated`, `_actor_pool`), the goal keeps the
  adversary, and a plan that needs two addresses states that on
  `PlanResult.assumptions`; and `_new_container_keys` diffs the state across the
  earlier step (dict keys and a grown `length`) so `_created_bindings` can bind
  the **key the state gained** to the parameter that indexes that container in
  the goal's gates (`rounds[_id]`, `orders[_orderId]`, `requests[_request]`) --
  a structural rule that names no target. `chain` also takes an `accept`
  predicate (the root passes "the end state violates an invariant"), so the
  search rejects a chain whose goal merely *ran* and keeps going --
  `open(amount=0)` is superseded by `open(amount=1)`. Measured on
  `tests/fixtures/planner_actors`: `RoundVault` is **CERTIFIED**
  `ether:solvency:balances` in 1 390 attempts (deposit -> open -> open(amount=1)
  -> deposit from a **second address** -> vote(id=2) from it -> execute(id=2)),
  and the **renamed** `TicketDesk` (`credit/create/approve(ticketId)/payout`)
  yields the same plan and certificate -- the rule knows no target's names; both
  guarded twins are a bounded miss. The DAO's next wall is now a **calldata**
  one: `executeProposal` needs the proposal to carry `splitDAO`'s selector in an
  opaque bytes parameter the alphabet does not supply (40 000 attempts, named
  as a bound) -- and `_calldata_gap` now **names** it, reading every gate of the
  operation, following negation so `data[0] != 104 || ... revert` reads as the
  equality it is, and reporting the bytes with the value they spell
  (`0x6837ff1e`); `tests/fixtures/planner_actors/ProofGate.sol` pins the rule.
  `used` is keyed `(operation, address)` and enforced on the goal too, and it
  includes a prefix's own steps: a plan that re-applied `open` slipped through
  while only the flipper side was checked, so a plan is now a set of distinct
  `(operation, address)` steps. Acceptance bars: `tests/test_planner_steering.py`,
  `tests/test_planner_actors.py`.
- **A deadline-gated operation takes the clock as an input.** `require(block.timestamp >= unlock)` decides whether an operation applies at all, and the model's clock is a constant, so the operation could never run: a contract whose drain sits one step behind a deadline came back as a bounded negative. Waiting is free and needs no privilege, so the block time is an input of exactly the operations whose reachability depends on it -- `_reads_time_gate` walks the guards and branches (through the helpers they call, which is where the DAO's `proposalPassed` keeps its comparison) and adds `__block_timestamp__` with `TIME_DOMAIN` (`1`, `+1s`, `+1 day`, `+30 days`, `+1 year`). A timestamp read inside arithmetic (an accrual) gates nothing and is deliberately not offered, so a rate calculation's alphabet is not multiplied. Measured on `tests/fixtures/timelock`: the drain is reached with the clock (`deposit(100) -> withdraw(100, t=+1y)`) and the same contract with the input removed is not reached at all -- the false negative the rule removes -- while the guarded twin stays clean. Acceptance bar: `tests/test_time_gate.py`.
- **Value is part of the model.** `msg.value` is a bounded input (`__value__` on a
  payable operation's domain), credited to a `__balance__` slot on entry;
  `address(this).balance` reads it; a value-carrying call debits it before the
  callee runs. The EVM insufficiency rule is exact -- no transfer, `transfer`
  reverts, `call`/`send` return false -- so a modern checked-arithmetic vault is
  reported clean where the DAO order would pay twice, rather than a theft being
  invented. The ledger exists only when a payable operation funds it; an
  exogenous balance is not invented at zero, and reading it there is a declared
  gap. A native payout is a payment whichever spelling it uses: `payable(x).transfer(v)`
  and `x.send(v)` take one argument, so the model debits the contract and credits
  the address `x` names (arity, not the receiver's name, separates them from
  `token.transfer(to, amount)`, which takes two and stays an external call).
  With a funded ledger, `ether:solvency:<mapping>` asserts the contract's ether
  covers the claims it records -- including `rewards`/`owed` mappings -- which
  catches a payout that debits nothing or a `claim()` that never zeroes what it
  paid. Acceptance bar: `tests/test_value_flow.py`, `tests/test_native_transfer.py`.
- **A declared token is composed, not assumed away.** An ERC20-shaped interface
  with no implementation in the tree (`interface IERC20 { transfer; transferFrom;
  balanceOf }`) is replaced by a canonical standard ERC20 under the interface's
  own name (`ingest/token_interface.py`), so `token.transfer` resolves to a
  modelled operation and `token.balanceOf(address(this)) >= sum(balances)` is
  derived. Without it every DeFi contract was `INCOMPLETE` on the call *and* its
  token movement was invisible. The assumption is narrow (ERC20 core only, never
  over a concrete implementation, only when the interface is a declared type) and
  it is named in the report and in the pipeline's model line. The actors hold a
  **seeded balance** in an assumed token rather than a `mint` operation: a real
  holder arrives with tokens, and a mint the token may not have would let a
  witness reach a violation through a function that does not exist. A
  state-changing call inside an expression -- `require(token.transferFrom(...))`,
  the most common DeFi idiom -- now *runs* the callee instead of reading a return
  value from a view, which is what makes the token actually move. Acceptance bar:
  `tests/test_token_interface.py`.
- **SafeERC20's positional `safeTransfer*` is the token's `transfer*`.**
  SafeERC20 is `using SafeERC20 for IERC20`, so `token.safeTransferFrom(a, b, c)`
  is `token.transferFrom(a, b, c)`; the lexer modelled the wrapper as an
  unresolved external call, so every router that moves a token through SafeERC20
  stayed `INCOMPLETE`. `normalise_safe_erc20_positional` (`ingest/synthesize.py`)
  rewrites it only when the receiver's declared type is a token -- the ERC20 core
  (`transfer` **and** `transferFrom`) and not `safeTransferFrom` itself -- so an
  ERC721's real `safeTransferFrom(from, to, tokenId)` (the same three arguments)
  keeps its own method. A type the tree carries is judged by its declarations; a
  canonical ERC20 name (`IERC20`/`ERC20`/…) that lives only in a skipped vendored
  dependency is assumed, and an NFT-named type is never rewritten. When such a
  token is named in code but absent from the tree, `assume_referenced_erc20`
  composes the canonical ERC20 so the transfer is a resolvable edge (the same
  narrow assumption `token_interface` already makes). The composition's link
  inference applies the same normalisation (`infer_calls`), so a cast
  `IERC20(x).safeTransferFrom` links to the token's `transferFrom` when the token
  is unambiguous; a token with several in-tree implementations stays an honest
  `ambiguous` gap, and a cast to an interface with no body (`IWETH`, `IVaultV2`)
  stays unresolved -- never a guessed implementation. Acceptance bar:
  `tests/test_safe_erc20_positional.py`.
- **A link is resolved through the declarations a project imports.** A token
  declared as an OZ type (`ERC20BurnableUpgradeable public token`) carries its
  ERC20 core in a base that lives in `dependencies/`. `infer_calls(types=...)`
  now resolves a receiver's declared type through the same declaration set the
  synthesiser reads, so `token.safeTransferFrom(...)` is recognised as the
  library wrapper and links to the token's `transferFrom` instead of staying an
  unresolved `safeTransferFrom`. Declarations resolve types and are never
  composed as targets. Both `build_protocol` inference sites pass them, the
  first graph and the one re-inferred on the narrowed closure. Acceptance bar:
  `tests/test_link_declarations.py`.
- **A ledger is recognised by its inflow, not only by a total scalar.**
  `_solvency_invariants` used to require an asset-denominated `total*` scalar
  beside the claim mapping, so a registry-style ledger (`entries`, `vouches`)
  derived nothing and its payout path was searched against no invariant. A
  mapping credited by an operation that pulls the linked token in is the
  stronger evidence, and now derives `solvency:<mapping>-<token>` on its own.
  The evidence is narrow: the credited expression must be *the same amount the
  transfer moved* (`OpModel.inflow_credited_mappings`), so a share ledger that
  credits `amount * totalShares / totalAssets` and a fee split that credits less
  than it pulled in derive nothing. Acceptance bar:
  `tests/test_claim_solvency.py` (both directions).
- **OZ 5.4's namespaced storage is not modelled, and it is a named gap.** An
  `EthosWhuffie`-style token (OZ `ERC20Upgradeable` 5.4, `ERC20StorageLocation`)
  has its `balanceOf`/`totalSupply` behind a namespaced struct, so the composed
  token's reset state carries neither, `_is_erc20_state` is false and no token
  link or solvency invariant is derived even though every ERC20 *function*
  models. The functions resolve; the storage does not. The next step is to read
  the `@custom:storage-location` struct as the token's state, not to relax the
  predicate.
- **A recorded reserve is a claim on the balance.** A contract that keeps a
  reserve (`reserve`, `reserve0`, `_reserveA`) states how much of a token it owes
  to hold, so the composition derives
  `<Contract>:reserve-backing:<token>` -- the token balance it holds covers that
  reserve (high), and a payout that moves tokens out without lowering the reserve
  breaks it. Derived only for an **unambiguous** pairing: exactly one reserve slot
  and exactly one token link. A two-token pool collapses both slots onto one
  assumed token contract, so pairing them would compare merged holdings against a
  single reserve and invent a violation; that shape stays underived (the real
  `FraxswapPair` is exactly this), and a reserve-backed contract is not also
  accused of a gift by the `outflow` rule. Acceptance bar:
  `tests/test_reserve_backing.py`.
- **A pointer parameter is a target, not a quantity.** The alphabet's covering
  set pairs parameters diagonally, so on a composed target it held
  `(receiver=NaiveReceiver, amount=2)` but never `(receiver=NaiveReceiver,
  amount=0)` and the drain was unreachable at three steps. Each contract a
  pointer parameter can name now gets one assignment with every other parameter
  at its minimum; the probes take the per-operation budget first and the diagonal
  fills what is left, so the alphabet stays the same size (102 vs 104 entries on
  the flash fixture) instead of growing by a third. Actor values are left to
  `_self_directed` and the round-robin. Acceptance bar:
  `tests/test_protocol_outflow.py`.
- **A token holder with no ledger must not pay tokens out.** A vault's payout
  settles a claim and the solvency invariant covers it; a contract that holds
  tokens and records no per-actor claim has nothing that could owe a payout, so
  any token it pays on a call is a gift to the caller -- the flash-loan receiver
  that pays a fee to whoever asks. `ProtocolTarget` derives
  `<Contract>:outflow:<token>` (medium) for exactly that shape (no claim mapping,
  at least one ERC20 link) and a step that lowers the contract's token balance
  sets a flag in its state, because a state predicate cannot see the step. The
  flag is set from the *token's* balances, so a pull executed inside another
  contract's frame (a lender collecting its fee) is caught too. A ledger is
  recognised by what the contract does, not only by its name: a mapping credited
  by an operation that takes tokens in is a claim whatever it is called, so a
  vault that keeps `entries` is not accused of paying gifts, and a mapping
  written without any token coming in does not hide a drain. Acceptance bar:
  `tests/test_protocol_outflow.py`.
- **A cast receiver runs the typed contract's code.** `IERC20(token).transfer(...)`
  resolves to `IERC20` whatever the argument is; before, the cast form was
  unresolvable at execution time while the coverage ledger counted it as
  modelled, so the search saw a step that never completed.
- **A contract that calls the target is part of its attack surface.** A rooted
  composition follows callees *and* adds the direct callers of the roots (one hop,
  only while the whole stays at most 12 contracts): a flash-loan receiver is
  drained by anyone calling the *lender*, so a callee-only closure hid the entry
  point. The alphabet also gives every pointer parameter one probe at the
  smallest amount (`(receiver=X, amount=0)`), because the covering set otherwise
  pairs a pointer with an arbitrary amount and the zero-amount probe of the
  contract that is actually drained was unreachable.
- **Source forms are read exactly.** `1e18`/`1_000_000e18` are integers (via
  `Decimal`, never a float), `0x` literals are hex, `type(uint8).max` is 255, and a cast
  (`address(uint160(x))`, `IERC20(x)`, `payable(x)`) is identity -- including around a call
  receiver, so `payable(msg.sender).transfer(x)` pays the actor. `receive()`/`fallback()`
  are modelled as the contract's ether intake. Acceptance bar:
  `tests/test_literals_and_types.py`.
- **One source-tree hygiene governs every reader.** `control.load_source_tree`
  (and the drive surface, the dataflow pass and `ingest`) skips build output and
  vendored trees, and harness trees (`test/`, `tests/`, `script/`, `mock/`,
  `snapshots/`, `dev/`, `*.t.sol`, `*.s.sol`): a Foundry test that calls a contract
  is not an unmodelled entry point of that contract, and counting one made every
  repository with a suite permanently `INCOMPLETE`. Paths are returned relative to
  the root, so naming a test directory directly still reads it. A statement with no
  side effect (`owner_;`, `x + 1;`) is a no-op and is skipped, not reported as
  unparsed; a callback whose receiver the actor chooses (`msg.sender.call{value: v}("")`)
  is `MODELLED` as a bounded re-entry, while `delegatecall` to an unknown receiver
  stays a gap. Acceptance bars: `tests/test_control.py`, `tests/test_synthesize.py`,
  `tests/test_model_coverage.py`.
- **What a tree *is* is a claim about its own code, not about its files.**
  The rule now lives in one module, `blackheart/source_tree.py`
  (`HARNESS_DIRS`, `BUILD_DIRS`, `NON_SOURCE_DIRS`, `is_production_path`), and
  `control.load_source_tree`, `delta_audit`, `ingest.detect_language` and the
  Vyper deriver all read it. `detect_language` counted **every** file, so Curve's
  `stableswap-ng` (21 Vyper contracts, 60 Python test files) was decided to be a
  Python project and `recruit run` refused the target with *"no Solidity source
  found ... its language is 'Python'"* -- the Vyper model was never consulted. It
  counts production files first (build, vendored and harness paths excluded) and
  falls back to every file only when nothing production is left, so a suite-only
  tree still answers for itself instead of reading `unknown`. `vendor` is
  excluded from the *language* decision and **not** from the *readers*: the Twyne
  wrapper keeps compilable sources there. Acceptance bars:
  `tests/test_source_tree_hygiene.py` (the Curve shape, the suite-only fallback,
  a vendored dependency, and the Vyper model ignoring a harness `.vy`).
- **A composed target derives its invariants once, and the fuzzer asks every
  step.** `ProtocolTarget.invariants()` walks each contract's operations to find
  ether, token and reserve shapes and reads its *initial* state -- a function of
  the model, never of the live state -- but `fuzz._execute` calls it on every
  execution, so Curve's 285-operation composition ran past **seven minutes with no
  verdict**. It is memoised under a key describing the model's shape
  (`extra_invariants` length, links, contracts, assumed set, seed presence), so an
  invariant a caller appends after the build still appears and the returned list
  is a copy. Measured after the fix: the same hunt finishes in **81 s** and
  returns `INCOMPLETE MODEL COVERAGE` naming 516 reachable items outside the model
  (first in the fetched Curve tree's own admin contract), which is the
  honest verdict, never a
  clean one. Acceptance bar: `tests/test_protocol_invariants_cache.py`.
- **The language boundary is one registry** (`blackheart/languages.py`,
  `blackheart languages`). Every language BLACKHEART claims to know is one entry
  with a computed tier — `EXECUTABLE` (a model is derived and searched),
  `REPRO_ONLY` (an operator spec is executed), `LEADS_ONLY` (a rule pack) or
  `INFRA` (a manifest, never executed) — plus the module that earns the tier, the
  command that sets it apart, and a mandatory named limitation. The scan packs,
  the arsenal plan, `ingest.coverage`, the `source_model` dispatch, the target
  ledger and the capability statement all read it, and `tests/test_languages.py`
  fails if any layer drifts. `languages.validate(packs=...)` runs at import from
  `scan/packs.py`, so a pack without an entry cannot be imported. Current:
  **34 languages** (26 code + 8 infra) — 13 executable, 0 repro-only, 13 leads
  only, 8 infra. Closing the boundary fixed three real lies: the arsenal claimed
  "no FunC scanner yet" after the TON pack shipped, the capability counted "four
  deep environments" while eleven had a model, and `hunt --source` refused a
  Vyper tree. See `docs/LANGUAGES.md`.
- **Language coverage is fail-closed.** `blackheart/ingest/coverage.py` compares
  the production languages detected in a tree against the scanner that actually
  ran. `FULL` means every language carrying production code was opened; a tree
  with Go plus an unscanned Solidity/C surface is `BLOCKED`, never "clean".
  `--allow-unscanned LANG` records an explicit partial exception. The gate is
  wired into `ingest`, `interrogate` and `pipeline --source`.
- **A Cosmos chain now has a reference model, not only a scanner.**
  `blackheart/cosmos/` supplies an executable accounting target (send, delegate,
  undelegate, redelegate, governance deposit/withdraw, lock/unlock, slash) with
  supply, non-negative-balance, self-bond and locked-coin invariants and a
  deliberate double-credit vulnerable twin. `blackheart cosmos model|certify|
  from-go` drives it. It is a model of the accounting shape, not a devnet: IBC,
  BeginBlock/EndBlock, governance execution, the EVM lane, cgo/FFI and slashing
  rounding are declared unmodelled. Acceptance bar: `tests/test_cosmos.py`; see
  `docs/GO_COSMOS.md`.
  The Rust scanner recovers pallets, dispatchables, weights, storage items and
  bodies, and `ingest/rust_flags.py` turns them into category-linked leads. It
  must handle **both** `#[pallet::call]` and
  `#[pallet::call(weight(<T as Config>::WeightInfo))]`: matching only the bare
  form reported `pallet-assets` (34 dispatchables) as having none. Rules judge
  only dispatchables, because a `pub fn` no dispatchable calls is not reachable by
  an unprivileged account. An engagement that names program ids gets a mechanical
  scope: `ingest --language rust --program-id ID` keeps only the crates whose
  `declare_id!` is a named id and **names every excluded crate with its own id**,
  because a narrowed surface must never read as a clean one (a crate with no
  `declare_id!` is kept -- it cannot be attributed to an out-of-scope program).
  Acceptance bars: `tests/test_ingest_rust.py`,
  `tests/test_ingest_rust_program_scope.py`.
- **`blackheart interrogate` questions the code instead of suspecting it.** It
  derives the claims the source makes (authorization, loop termination, write
  ordering, supply conservation, one-shot initialization, no-panic, bounded work,
  declared weight) and tries to falsify each. Every claim ends `FALSIFIED`,
  `SURVIVED` or `UNTESTABLE`; a `SURVIVED` verdict always carries the blind spot
  it could not see, and `UNTESTABLE` is never rendered as clean. Two precision
  rules are load-bearing and must not be loosened: a bare `ensure!` is not an
  origin check, and a bare `msg.sender` is not a guard. Acceptance bar:
  `tests/test_interrogate.py`. See `docs/INTERROGATE.md`.
- **The Go claim model reaches arithmetic and HTTP entry points.**
  `_go_claims` adds `divide-by-zero` (a divisor that contains a subtraction,
  `.Sub(` or `.Div(`, with no zero guard in the preceding window), `uint-bound`
  (a narrow `uint8/16/32/64/128` cast or `.UintN()` with no bound check) and
  `http-auth` (an exported `*gin.Context`/`http.ResponseWriter` handler that
  writes state with no auth token). The claims are signal-gated so the ledger
  stays quiet. It rediscovered Fractal FB-01 on the real source
  (`ProcessCommitFunctionSwap`, the `.Sub(` divisor). Acceptance bar:
  `tests/test_go_claims.py`.
- **The language scanners are registered, not just installed.** `install.sh`
  installs `cppcheck`, `clang-tidy`, `bandit`, `pip-audit`, `njsscan` and
  `retire` (plus `gosec`/`govulncheck`/`staticcheck`), and `blackheart/tools`
  (`LANGUAGE_TOOLCHAIN`) and `blackheart/engines/external.py` register them with
  verified commands. `clang-tidy` and `pip-audit` are `MANUAL` because their CLI
  needs a compile database or a requirements file, and the registry never guesses
  a command line. Acceptance bar: `tests/test_language_scanners.py`.
- **A source tell is certified without a hand-written invariant.**
  `synthesize` derives `stale-rate-settlement` when a scalar named like a cached
  rate (`storedPrice`/`lastRate`/`cachedRate`) is read by a settlement *and* a live
  source computes that rate (a view function with a return expression). Nothing is
  derived for a cached rate with no live source, or one nobody settles against, so
  the check cannot invent a finding; the derivation is one function
  (`_stale_rate_spec`) used by both the lexer and the AST paths. Three modelling
  fixes make it reachable: a declaration's initialiser is part of the deployed
  state (ignoring it left the rate at zero, so the settlement reverted and the
  defect was unreachable for a reason unrelated to the code); an internal call's
  return assigned to a *state* variable is a state write (it used to bind a local,
  so `storedPrice = livePrice()` was a no-op); and the alphabet gains values large
  enough to move the rate the invariant measures, derived from the contract's own
  seeded magnitudes and only when that invariant exists. Evidence:
  `pipeline --source` on a real fixture reports `certify CERTIFIED
  stale-rate-settlement: 2 step(s)` with witness `donate(1e17) -> deposit(0)`,
  attacker-reachable, and the guarded twin that refreshes first is CERTIFIED CLEAN
  at depth 4. Acceptance bar: `tests/test_stale_rate_source.py`.
- **The far side of a bridge is modelled.** `bridge-remote-credit` (in
  `blackheart/invariants/incident_targets.py`) carries both chains in one target
  and asserts `supply + remote_supply <= backing + remote_backing` plus
  `remote_supply <= remote_backing + backed_locked`; a bridge-out moves the burned
  amount of reserve with the burn, so a backed transfer preserves the aggregate and
  an unbacked one does not. Vulnerable breaks at length 1; the guarded twin (mint
  needs a surplus, burn needs a covered reserve) is CERTIFIED CLEAN to depth 4 over
  204204 sequences. A source-only witness still never proves the destination paid.
  Acceptance bar: `tests/test_incident_targets.py`, `tests/test_incidents.py`.
- **Historical exploit styles are executable, and the catalogue is gated.**
  `blackheart/invariants/exploit_styles.py` holds six pairs the older models did
  not cover -- `aa-paymaster-replay`, `eip7702-delegation-drain`,
  `transient-guard-reentry`, `sequencer-stale-price`, `tick-range-manipulation`,
  `bridge-message-spoof` -- each with one invariant, one missing control and a twin
  that differs in one method. `blackheart/incidents/` (`blackheart incidents
  list|show|coverage`) maps **52 named incidents and documented styles** onto those
  pairs, and `tests/test_incidents.py` fails if an entry names a target, guarded
  control, objective category, primitive or scan rule that does not exist, if any
  of the 30 categories has no entry, or if an entry's replay does not actually
  replay (vulnerable breaks, control clean, under a fuzz run). Six scan rules
  (`sol-paymaster-nonce`, `sol-7702-delegate-execute`, `sol-transient-guard`,
  `sol-sequencer-uptime`, `sol-tick-oracle`, `sol-bridge-proof`) and six
  primitives name the shapes. Acceptance bars: `tests/test_exploit_styles.py`,
  `tests/test_incidents.py`; see `docs/EXPLOIT_STYLES.md`.
- **A branch on an external call return value is modelled, not refused**
  (`synthesize._opaque_condition`, `OpModel.opaques`). The call's outcome becomes
  a declared input with the domain `[0, 1, 10**18]`, so both branches are
  explored; it is a bounded over-approximation, recorded in
  `SynthesisReport.notes`, never a proof. Acceptance bar:
  `tests/test_opaque_branch.py`.
- **An oracle lead resolves its consumer**
  (`manipulation.match.resolve_oracle_consumers`). A manipulable oracle is a lead
  only when a contract reads it; the lead carries `consumer` and
  `consumer_status` (`RESOLVED`/`UNRESOLVED`), and `UNRESOLVED` is never "no
  consumer exists". Acceptance bar: `tests/test_oracle_consumer.py`.
- **Model coverage is a contract, not a footnote** (`blackheart/ingest/model_coverage.py`,
  `blackheart closure coverage`, `ingest --coverage`). Every function, statement,
  call edge and function-level path is classified `MODELLED` / `UNMODELLED` /
  `UNREACHABLE` / `EXTERNAL` with `file:line` evidence, and the ledger is carried
  on `SynthesisReport`, `ProtocolReport`, `CoverageCertificate`,
  `PortfolioResult`, `HuntResult`, `VerifiedModel` and `PipelineResult`. If a
  reachable item is outside the model, a no-violation result is
  `INCOMPLETE MODEL COVERAGE`, never `CERTIFIED CLEAN`, `NO_VIOLATION` or
  `NOT FOUND`. A call through a state variable whose **declared type is a
  contract in the same tree** is `LINKED`, not `EXTERNAL`: the ledger names the
  contract that resolves it and the note names the pair, because a composition
  *can* model it. The drive plans a composition action for every declared link
  (`P_COMPOSITION`, 80) and certifies the composition, so an attacker contract is
  analysed as the attacker instead of being a permanent gap. A receiver whose
  type is unknown, or `delegatecall` to a receiver the actor chooses, stays a
  gap. `UNREACHABLE` items do not block. Path coverage is function-level;
  branch enumeration remains the certifier's bounded job. **A gap count is not a
  work list:** `ModelCoverage.gap_summary` classifies every gap into the construct
  to model next -- a statement through `model_gap.classify_statement` (an unknown
  identifier grouped by its own name), a call edge by its reason -- ranked by how
  many gaps the construct accounts for, with one `file:line`/edge example and the
  objective categories it blinds. The `INCOMPLETE MODEL COVERAGE` verdict (the
  certifier and both source pipeline paths) names the top three, so 158 items read
  as "10x unknown-identifier:ETHOS_INTERACTION_CONTROL, 28x unresolved receiver,
  15x unresolved-internal-call, ..." instead of a number. Measured on the live
  Ethos `EthosVouchV2` composition: 158 gaps resolve to a short named work list --
  38 statement gaps in four constructs (a string-constant registry guard, OZ
  `SafeCast`/`Math` library calls, an empty `__UUPSUpgradeable_init()`, OZ ERC20
  `_update`) plus the 30 function and ~90 call-edge cascades those cause -- which
  is the model backlog, not 158 unknowns.
  **A model build is dominated by one pure lookup, so it is memoised**:
  `_declared_types_in_body` embeds the variable's own name in two regexes and
  `protocol_coverage` asks it once per edge per name (19.6k calls, 45k
  `re.search` over whole bodies on Twyne). The answer depends only on the body
  text and the name, so an `lru_cache` makes the build **5.67 s → 5.05 s (11%)**
  on the Twyne tree with no change in any verdict. A profile before optimising is
  what found it; do not guess at a hot path.
  Acceptance bar: `tests/test_model_coverage.py`. See `docs/CLOSURE.md`.
- **The ledger counts the operations the model runs, not the lines this file
  declares.** Measured on Across's `Optimism_SpokePool` (2026-12-29): the contract
  is a thin subclass -- it declares two functions and inherits every relay operation
  from `SpokePool` -- and a model of **40 operations** was reported as
  "`0/1` reachable functions modelled". The denominator was the file's declarations,
  so a coverage claim was being made about the wrong population. Every operation the
  model carries or refused is now counted (attributed to the surface that *declares*
  it, ancestors before the merged inheritance closure, which is what lets the gap name
  `SpokePool.sol` rather than the child's file), and an AST surface carries its real
  path: `_path_for` took `src`'s third field -- the compiler's *global* source index --
  as an index into a one-element path list, so every evidence line of a single-unit
  compile read `<source>:49`. Measured after: 25 of 40 modelled, 15 named gaps, the first in the fetched
  Across tree's own `Optimism_SpokePool.sol`. Acceptance bar:
  `tests/test_model_coverage.py` (an inherited modelled operation is counted and names
  its declaring file; an inherited refusal is a named gap),
  `tests/test_ast_surface.py` (a single supplied path names the file the AST is).
- **Every bug class is counted, and a gap is never silent** (`blackheart/taxonomy/`,
  `blackheart taxonomy`). 159 attack classes across nine sections (**116
  modelled, 30 lead, 0 named gaps, 13 out of scope**), each `MODELLED`
  (an executable vulnerable/guarded pair), `LEAD` (a triaged rule or an executable
  check), `NAMED_GAP` (a reason and the next action that would open it) or
  `OUT_OF_SCOPE` (a class that needs a trusted party to *be* the adversary: a
  colluding relayer/operator majority, a builder market, a sequencer promise --
  it carries the reason and where the finding belongs, and `validate()` refuses an
  out-of-scope row that names a model, a lead or a next action, so it can never be
  laundered into coverage). `validate()` runs at import and from `--check`: a
  `MODELLED` row must name a registered model, a `LEAD` row a live rule or check,
  a `NAMED_GAP` a reason and a next action, so the ledger cannot drift from the
  code, and `doctor` fails closed on a claim that does not resolve. No engine can
  promise "never miss a bug"; the guarantee is that a class is never *silently*
  absent. The backlog was closed with the instrument each class needed: nine
  pairs in `blackheart/invariants/defi_more_targets.py` (burn without supply
  decrease, unbacked harvest, LIFO withdrawal queue, session-key expiry and
  replay, restaking exit before a slash, wrong-chain bridge credit and
  chain-account confusion), four in `blackheart/invariants/solana_targets.py`
  (missing PDA, account type confusion, tampered CPI accounts, Token-2022
  plaintext amount), and **eight executable checks** in `blackheart/checks/`
  (`blackheart check`): `rwys-evm`/`rwys-solana` (read-what-you-sign over calldata
  and over a hand-decoded legacy message), `chain-truth` (two independent
  endpoints must agree; one is `INCOMPLETE`, never clean), `metadata-integrity`,
  `dns-integrity`, `solana-txcheck` (ALT freeze, signer supply, packet and
  account limits), `prompt-boundary` (untrusted content framed before it enters a
  prompt) and `zk-ceremony` (a verifying key must carry its ceremony transcript).
  A check returns leads with evidence and a stated limitation; a blocked or
  incomplete check is never clean. `ingest/synthesize.py` also models a narrowing
  cast as `x mod 2**N` instead of an identity, and `sol-narrowing-cast-limit`
  finds the shape in source. This round added three invariant families
  (`blackheart/invariants/family_targets.py`: monotonic counter reset, nonce
  replay, reachability freeze), six privacy-primitive pairs
  (`blackheart/invariants/privacy_targets.py`: ZK nullifier reuse, unbound proof,
  FHE ACL/uninitialised/integrity, commit-reveal), four DeFi/cross-chain pairs
  (`blackheart/invariants/defi_extra_targets.py`: wrapped-native backing, Merkle
  claim, spending limit, L2 finality), two high-payout pairs
  (`blackheart/invariants/cast_rate_targets.py`: a narrowing cast in a withdrawal
  limit, an LST redeemed at a cached rate after a loss), three more
  (`blackheart/invariants/v4_ai_targets.py`: a v4 lock released with a delta
  outstanding, v4 pool isolation, an AI-oracle answer with no sanity band), seven
  Solana rules
  (`ingest/rust_flags.py`), a `sol-default-visibility` scan rule, and two priced
  venues (`manipulation/sandbox.py`: `univ4`, `intent`). Each new pair breaks
  under the adaptive certifier and holds under the bounded-exhaustive one; the
  mutation audit now mutates dataclass state (`assurance/mutation.py`), so a weak
  oracle is reported, not hidden. See `docs/TAXONOMY.md`; acceptance bars
  `tests/test_taxonomy.py`, `tests/test_family_targets.py`,
  `tests/test_privacy_targets.py`, `tests/test_defi_extra_targets.py`,
  `tests/test_cast_rate_targets.py`,
  `tests/test_v4_ai_targets.py`,
  `tests/test_solana_depth.py`, `tests/test_venue_extra.py`,
  `tests/test_mutation_sweep.py`, `tests/test_metamorphic_economic.py`,
  `tests/test_defi_more_targets.py`, `tests/test_solana_targets.py`,
  `tests/test_checks.py`.

- **The capability statement** lives in `blackheart/capability.py` and is driven by
  `blackheart capability [--json]`. It is the honest, machine-readable answer to
  "can BLACKHEART find a payable bug unaided?" — currently **no**: it can drive
  the doctrine, model 30 of 30 objective categories (three at authorization-logic level with a live-validation caveat), search state machines, ingest
  real source and bind a verified deployment to its runtime, but it cannot compile
  or execute arbitrary third-party Solidity, synthesise every statement from source,
  or see the logic inside a closed component. Every
  capability carries its evidence and its limitation, and the diagnosis keeps both
  fixed and open gaps. Read it before claiming coverage; `tests/test_capability.py`
  keeps it from being quietly softened.
- **Close-the-loop pipeline** lives in `blackheart/pipeline.py` and is driven by
  `blackheart pipeline`. It has two entry points: `run_pipeline` for a verified
  deployment and `run_source_pipeline` for a local `.sol` tree. A default
  source run screens **every production contract** (bounded at 12, naming the
  candidates above the cap) and returns the first reproduction, else the first
  incomplete result, so one contract's clean is never the tree's. A truncated
  exhaustive search is `INCOMPLETE` (never `NO_VIOLATION`), with a bounded
  portfolio fallback that can still find a witness the enumeration could not
  reach. The source-only
  path needs no address and no hand-written hypothesis: the certifier enumerates
  every declared invariant, the value engine ranks the witnesses, a fresh model
  re-runs the selected one, an optional guarded source contract supplies the
  control, and `--poc` can render and run a Foundry test. `--protocol` composes
  every recovered contract and infers caller→callee links; a multi-contract PoC
  deploys each called contract and routes each step to its owner.
  `--require-independent-engine` refuses a same-engine replay as a confirmation,
  and a passing Foundry PoC supplies the distinct `foundry` engine. It never
  claims a deployment binding, and scope/authorization remain operator
  declarations. Acceptance bars: `tests/test_pipeline.py`,
  `tests/test_pipeline_source.py`, `tests/test_protocol_pipeline.py`,
  `tests/test_verification_independence.py`.
  The `poc-live` CI job installs Foundry and runs `tests/test_poc_live.py`
  (`-m live`): a source witness must compile and pass, the verifier must be the
  distinct `foundry` engine, and the same witness must fail on the guarded twin.
  Without `--poc` the reproduction is model-level, and the result says so.
  It composes the verified-source attestation, source
  synthesis, bounded-exhaustive certifier, value engine, independent verifier,
  evidence store and findings repository into one operation. A finding is
  `CONFIRMED` only when the verifier's disposition is `INDEPENDENTLY_VERIFIED`
  **and** the caller established scope/authorization; otherwise it is
  `STRONGLY_SUPPORTED`.
  **A sweep is per contract, so a cross-contract relation needs the composition.**
  `pipeline --source` screens each production contract alone, which cannot express a
  relation that spans two of them (a factory's child, a token a bank holds, a callback
  into the caller): on `tests/fixtures/factory_vault` the sweep was `INCOMPLETE` over the
  tree that holds the bug, in 3 s, with the bug's own code read. A sweep that finds
  nothing on a tree with several contracts now composes them once (`compose_on_miss`,
  default on; `--compose-budget`, default 180 s; `--no-compose-on-miss` keeps the sweep's
  own bound) and reports `REPRODUCED ... the composed model reproduced a cross-contract
  relation`, or names the composed attempt's verdict and bound. The solc AST front end
  (the CLI default) also binds a creation's constructor now (`ast_synth` calls
  `synthesize._creation_bindings`), so the child a factory deploys carries the owner the
  factory gave it on both fronts. Acceptance bar:
  `tests/test_pipeline_source.py::test_a_sweep_miss_composes_once_and_names_the_cross_contract_relation`.
- **A search that stopped short solves before it beams, and the deterministic
  stages are computed once.** The enumeration costs `branching ** depth`, so a
  deep ordered lifecycle is unreachable however large the budget.
  `pipeline._bmc_escalation` runs `assurance.source_bmc.escalate` at
  `PipelineConfig.bmc_depth` (default 14, `0` disables) inside a wall clock
  (`bmc_time_budget`, `--bmc-budget`, default 20 s: on expiry the verdict is
  `TRUNCATED`, never clean) *first*, and accepts a
  `SAT` only when the symbolic witness **replays** on the concrete target. The
  bridge expresses five families -- `conservation`, `authorization`, `cap`,
  `ether:solvency` and a composed `<contract>:solvency:<mapping>-<token>` -- with
  a composed target's state namespaced per contract (`Bank.balanceOf[...]`,
  because the symbolic state is flat), and an unbridgeable family is
  `UNSUPPORTED` with the ids named. A miss is `UNSAT` only over the whole model:
  a skipped operation or an unapplied path is `TRUNCATED` with the construct
  named, never the vacuous `UNSAT` it used to report. The search runs over each
  relation's influence cone, skips a guard-failed branch whose negation is
  implied (that duplication once spent a 200 000-path budget before a depth-1
  operation was tried) and deepens shallow-first. Measured: the 13-step break
  solves and replays in 0.8 s, and `tests/fixtures/privileged_config`'s unguarded
  `setFeeUnsafe` is `SAT VulnerableConfig:authorization:feeBps` at depth 1 in
  under 0.1 s. Two cases ask the solver
  (`_bmc_should_escalate`): a **truncated** enumeration, and a **complete but
  shallow** one — a depth-6 proof is a bounded negative, and the twelve-step
  lifecycle is outside it (`--no-bmc-complete` restricts escalation to the
  truncated case). The directed beam runs only if the solver misses. Measured on
  a fixture whose break needs twelve ticks plus one unbacked credit: `--max-depth
  6` alone reads `NO_VIOLATION`, the same command with `--bmc-depth 13` reports
  `SAT ... at depth 13 (replayed)`, renders the 13-step PoC and reaches
  `REPRODUCED`, and with a guarded twin `poc PASS` / `poc-control FAIL`; the
  target test must deploy the **target**, not the control (`default_target` in
  `pocgen.render_protocol_poc`, because a bare step name once resolved to the
  twin and the target test failed for the wrong reason). Both the certificate (`~/.blackheart/cache/certificates`) and the
  portfolio result (`.../portfolio`) are cached under a content key — model
  fingerprint plus every knob and seed — because both are deterministic pure-model
  searches; a **clocked** run is never cached, and a cache hit is a `CACHED`
  stage, so a re-run says why it was fast. Measured on `harnesses/dvdf/src
  --protocol --max-depth 3`: 70.4 s cold, 0.1 s warm, same `INCOMPLETE` — a cached
  bounded negative is still a bounded negative, never a clean target.
  `BLACKHEART_CERT_CACHE=off` / `_DIR` control it. Acceptance bars:
  `tests/test_source_bmc.py` (the pipeline escalates a truncated search),
  `tests/test_pipeline_bmc.py` (the decision in each case, the 13-step break found
  where depth 6 is a bounded negative, and the counterfactual with the solver
  off), `tests/test_pocgen.py` (a bare witness step runs on the target, never the
  control), `tests/test_pipeline_cache.py` (on by default, off, relocatable, a
  clocked search never cached, a counterexample round-trips).
- **Automatic deployment binding** lives in `blackheart/ingest/deployment.py` and
  is driven by `blackheart deployment bind`. One command resolves a live RPC,
  fetches the verified source, proves it is bound to the deployed runtime, recovers
  the component surface, runs the native compiler as a smoke test and emits a
  complete `CompatibilityRecord` (plus a loadable `.record.json`). It refuses a
  missing repository/commit, an unbound source and an unknown component; a
  verified source is not a semantic-equivalence proof. When the verified bundle
  records no `compilerSettings`, the bind searches a bounded matrix over
  `via_ir` x `metadata.bytecodeHash` x optimizer/runs for a byte-identical
  recompile (`truth.infer_compile_settings`), so a bundle that recorded none
  still binds `EXACT` rather than degrading to `STALE_SOURCE`. Acceptance bar:
  `tests/test_deployment_binding.py`.
- **A declared EVM version is translated into the spelling solc accepts.**
  `foundry.toml` writes `evm_version = "Cancun"`; solc's Standard JSON is
  case-sensitive (`cancun`) and rejects the whole compile with "Invalid EVM
  version requested" — a *build failure read as "no AST available"*, which
  dropped every such tree to the lexer. `normalise_evm_version` lowercases the
  name and keeps only a version solc knows (`_EVM_VERSIONS`); an unknown name is
  dropped so the compiler default applies, rather than failing the compile.
  Measured on the live Twyne tree: the failure is gone and the real blocker is
  now named (`Source "openzeppelin-contracts/.../IERC20.sol" not found` — the
  vendor tree's OZ submodules are unpopulated, and the harness has no `fetch.sh`
  to populate them). Acceptance bar: `tests/test_ingest_compile.py`.

- **One evidence chain compiles with one compiler and one set of settings.** Two
  selection rules lived in one codebase: `compiler=""` resolved through the pragma
  (the highest installed version that satisfies it), while a bare
  `compiler="solc"` resolved to whatever `resolve_tool` returned -- often a
  different, older binary on `PATH`. The compile that produced a runtime and the
  recompile that checks it could therefore disagree, and an *identical* source
  read as `MISMATCH` (`recompiled 393 bytes, deployed 394`). A bare tool name now
  names the **tool**, never the binary: the version comes from the project pin,
  then the pragma, then the newest installed, exactly as an empty request does.
  The local-source bind also applies the tree's **declared compile settings**
  (`discover_compile_settings`: optimizer, runs, `via_ir`, evm version, metadata
  hash), because a Foundry project with the optimizer on never reproduced its own
  deployment without them -- and the settings it used are recorded on the truth
  record (`compile_settings`), so the evidence says how the runtime was
  reproduced, not only that it was. Acceptance bars:
  `tests/test_ingest_compile.py::test_a_bare_solc_name_and_an_empty_request_pick_the_same_binary`
  and
  `tests/test_deployment_equivalence.py::test_the_recompile_uses_the_project_s_own_compile_settings`.
- **Failure-directed planning** lives in `blackheart/discovery/planner.py` and is
  driven by `blackheart solve` and `pipeline --source --plan`. A bounded-exhaustive
  certifier enumerates every operation, actor and value at every step, which is
  what makes it complete inside its bound and why a deep, ordered lifecycle
  (`deposit -> openRound -> vote -> finalize -> claim`) is unreachable inside a
  benchmark budget. The planner runs the model in the other direction: it reads
  the guard the model refused on (`last_failure`), turns it into the state paths
  it reads, and chains the operations that write them. `certify_planned` is the
  fourth certifier -- a plan is a *candidate* until `certify_path` re-runs and
  minimises it, so an unproven plan changes no verdict. Four rules are
  load-bearing: nothing is invented (only declared/plausible parameter values),
  an operation runs at most once per plan (a flipper that succeeds at every level
  fans the search out without moving the goal), the attempt cap is split across
  goals (a goal that cannot break an invariant cannot starve the one that can),
  and a miss names its bound, never "safe". A miss also *diagnoses* itself
  (`PlanResult.diagnostics` / `Certificate.diagnostics`): the guard the goal
  refused on from the initial state, the flippers that write what it reads, and
  which of those flippers *themselves* refuse -- so a "no plan" says whether the
  goal is unreachable through the model or merely beyond the budget. On the DAO
  that names `newProposal` reverting on step 0, which is why `splitDAO` is a
  model gap there, not a search miss. Measured: the five-step gated fixture
  is **not found** by the forward search at depth 4 over 20 000 states and is
  **CERTIFIED** by the planner in 0.8 s / 13 719 attempts, with the guarded twin
  unproven. Acceptance bar: `tests/test_failure_planning.py`; see
  `docs/PLANNER.md`.
- **A gate is a relation among the model's own inputs, and a legacy spelling lives
  in expressions too.** Two measured defects on the canonical DAO case. (1) The
  planner visited a bounded prefix of each flipper's declared combinations, and
  its one-axis sweeps from the all-minimum corner held one input at a time, so
  `createTokenProxy`'s `now < closingTime && msg.value > 0` could never be
  satisfied and the flipper was reported *refused*; the `__`-prefixed input
  dimensions (value, clock, deployment values, fork conditions) are now crossed
  first (2**n sets, bounded by the cap) and the diagnosis asks the same question
  the search does. The *same* gate defeated the bounded-exhaustive certifier,
  whose alphabet pairs parameters diagonally: every `fund` symbol held
  `__deploy__deadline` at 0 or 1, so no symbol funded the ledger and
  `pipeline --source` returned `NO_VIOLATION` on a contract that pays ether
  without debiting its ledger -- a false clean, not a bound.
  `assurance/certify.py::_input_cross` adds the two clock-vs-deployment corners
  (value kept positive at the low corner, so `msg.value > 0` stays open) at rank
  0; measured on `tests/fixtures/input_gate`, the alphabet goes 22 -> 26 symbols
  (+18%) and the pipeline goes `NO_VIOLATION` -> `REPRODUCED`
  (`fund(100, t=1, deadline=31536001) x2 -> payout(1)`), while the guarded twin
  that debits stays `NO_VIOLATION`. (2) `_lower_legacy` ran on statements only,
  so `sha3(...)`
  inside a **guard** stayed an unknown function and the DAO's `executeProposal`
  was unmodelled; `parse_expression` lowers the text before parsing, so a legacy
  guard is read. Measured on the DAO: `createTokenProxy -> newProposal(split) ->
  vote` runs, `executeProposal` reaches its guard, and `splitDAO` stops at its
  reward-token divisor -- `rewardToken[address(this)]` is 0 on a fresh
  deployment, so the real chain needs a proposal executed paying a third party
  first, which is the next named wall (depth 7, beyond the default bound).
  Acceptance bars: `tests/test_planner_input_gate.py`,
  `tests/test_legacy_expression_guard.py`.
- **Directed certification** lives in `blackheart/discovery/certify.py`
  (`certify_directed`) and is driven by `blackheart closure certify` and
  `blackheart assure directed`. It spends a bounded budget on value-moving paths:
  the actor in `to`/`from`, the protocol contracts in `spender`/`target`, and the
  maximum numeric corners, keeping the most active states in a beam. It records
  `exhaustive: false`; a miss is never a proof of safety. On the ERC4626 pair it
  finds the first-depositor path without the exhaustive budget. Acceptance bar:
  `tests/test_directed_certification.py`.
- **Generated invariants are not ERC4626-only** (`blackheart/ingest/
  generated_invariant.py`). `render_surface_invariant` selects the ERC4626
  non-zero-shares property, an explicit-owner unchanged property, or a
  caller-supplied Solidity body, and fuzzes every state-changing function it can
  model. An ambiguous surface is refused, and unsupported parameters are listed in
  `GeneratedInvariant.skipped`. Acceptance bars:
  `tests/test_generated_invariant.py`, `tests/test_generated_invariant_general.py`.
- **The close-the-loop pipeline** (`blackheart/pipeline.py`, `blackheart pipeline`)
  is the one operation from verified deployment or local source to a priced,
  independently re-run finding. `--source --protocol` composes every recovered
  contract into one `ProtocolTarget`, infers caller→callee links, carries the
  aggregated model-coverage ledger, traces each step to its owning contract, and
  renders a multi-contract Foundry PoC for the four supported invariant forms.
  `--require-independent-engine` records the producer and verifier engine and
  refuses `INDEPENDENTLY_VERIFIED` when they are the same or unrecorded; a
  passing Foundry PoC supplies the distinct `foundry` engine. Strict mode is
  opt-in because a fresh instance of the same engine is a re-run, not an
  independent engine. Acceptance bars: `tests/test_protocol_pipeline.py`,
  `tests/test_verification_independence.py`.
- **Delta-audit** (`blackheart/delta_audit.py`, `blackheart delta-audit`) is the
  "attack the change, not the whole protocol" loop: a mature protocol is the
  survivor of audits, so the yield is in the delta. It computes the changed
  files/functions since a git ref (`--since`; the same diff logic as
  `watch/source`, plus git hunk-context function attribution) and runs the
  existing source pipeline over the tree, reading the verdict into the shared
  pursuit residual (`residual_for` / `assert_no_negative`). It adds no engine.
  The delta is *information, not a gate* — the certifier still reasons over the
  whole model, but the verdict is **attributed** to the change (`delta_hits`:
  witness/leads on the changed surface vs outside it). `--require-delta` refuses
  a cold whole-tree run (`NO_DELTA`, exit 2) and a no-change run is `INCOMPLETE`
  (`NO_CHANGE`), never a silent whole-tree audit. Universal: the pipeline
  dispatches the language, so any supported stack uses the same loop. Acceptance
  bar: `tests/test_delta_audit.py`; see `docs/DELTA_AUDIT.md`.
- **Universal hunt** lives in `blackheart/hunt/` and is driven by `blackheart hunt`.
  It is the single composition of every engine, in the order the doctrine requires
  (recall → search → certify → verify → order → remember), and introduces **no new
  engine** — every stage calls a tested module and the result carries that module's
  own verdict. It never upgrades a lead: only a fully verified attack
  (`INDEPENDENTLY_VERIFIED`) is written back to the cross-target memory. Acceptance
  bar: `tests/test_hunt.py`. See `docs/HUNT.md`.
- **The hunt runs on a source tree's own model.** `blackheart hunt --source
  PATH --control-source PATH` derives one of four models (`blackheart
  /ingest/source_model.py`, shared with `drive`): an Anchor account-authorization
  model, a Substrate pallet balance-accounting model, a Solidity tree composed
  into one protocol target (`--contract NAME` for a single root's link closure),
  or a JavaScript/TypeScript token balance-accounting model
  (`ingest/js_ts_synth.py`: a class with a `balances` map whose methods move
  value), or a Python token balance-accounting model (`ingest/py_synth.py`,
  which reuses the JS/TS statement grammar after an indentation normalisation).
  The JS/TS and Python models also derive a `supply-authorization` invariant: a
  mint-named method that raises `total` with **no** guard is an unauthenticated
  mint (`REPRODUCED`), while a mint with any guard, or an unguarded `deposit`
  that raises `total` (a legitimate share-mint), is not flagged. A
  string-literal authorization guard is not parseable, so a mint that has any
  guard is conservatively excluded -- a miss, never a false positive. Both
  normalisers alias `total_supply`/`totalSupply` to `total`, so a class that
  names its supply that way is modelled rather than skipped.
  Composition is the point: a per-contract model cannot see a call edge,
  so the cross-contract invariant would be missing. A tree that yields no model
  is refused (`ModelNotDerivable`) with the shapes it looked for; it is never
  guessed at or reported clean. A local tree is identified by its path and
  content digest, so the compatibility record says what ran instead of borrowing
  a repository name the target does not own. A `VERIFIED` here means the model
  and its guarded twin -- not a deployed program. A JS/TS or Python witness can
  be replayed on the real source with `--repro` (`ingest/js_ts_repro.py` through
  Node, `ingest/py_synth.py` + `repro/lang.py` through python3): a harness
  constructs a class whose `__init__`/constructor requires arguments,
  auto-detects the total field (`total`/`total_supply`/`totalSupply`/`supply`),
  and `REPRODUCED` means the actual class broke the invariant that fired
  (`conservation`, or `supply-authorization` for an unauthenticated mint), while
  `FAIL` means the model witness did
  not transfer, and `UNAVAILABLE`/`UNMODELLED` say why. The same
  adapter exists declaratively for the other interpreted breadth languages:
  `blackheart lang-repro --spec FILE` (`repro/lang.py`) replays a spec in
  python/ruby/php/java/csharp/cairo/move (Cairo compiles and runs a `Scarb.toml` +
  `#[test]` package through `scarb cairo-test`, `repro/cairo.py`; Move compiles
  and runs a `Move.toml` package through `aptos move test`, `repro/move.py`),
  `--spec-dir` runs a corpus, and `--cmd` runs an operator-supplied harness in
  any language, all returning REPRODUCED / FAIL / UNAVAILABLE / UNMODELLED.
  Acceptance bars: `tests/test_hunt_source.py`, `tests/test_js_ts_model.py`,
  `tests/test_js_ts_repro.py`, `tests/test_lang_repro.py`,
  `tests/test_cairo_repro.py`, `tests/test_move_repro.py`.
- **A reproduced candidate names the check it failed.** `HuntResult.verdict_line`
  cites the actual failed verifier check (`control_integrity`,
  `scope_and_authorization`, `independent_engine`) instead of assuming a missing
  control, so an operator fixes the real gap.
- **Durable autonomous execution** lives in `blackheart/scheduler/` and is driven
  by `blackheart schedule`. It is the *dispatcher* the research engine lacked
  (`docs/RESEARCH_ENGINE.md` §8): an append-only, hash-chained job log rebuilt by
  replay, a `TRANSITIONS` lifecycle, lease ownership fenced by a **monotonic
  epoch** (so a stale worker can never complete a job it no longer owns),
  stale-lease recovery, deterministic bounded-exponential retry with dead-letter,
  misfire recovery, idempotent dedupe, and authorization re-checked at claim, in
  the executor, and on recovery. It adds reliability, not research insight: every
  job runs an existing engine and records its verdict verbatim. Acceptance bar:
  `tests/test_scheduler.py`. See `docs/SCHEDULER.md`.
- **The reviewer model is optional and must stay optional.** BLACKHEART's core
  research and release workflow never requires a separately configured reviewer API
  key. `resolve_reviewer_model` (`blackheart/providers/router.py`) returns
  `available=False` with a reason when no *verified* credential exists, and the
  workflow performs a **same-model adversarial review in a fresh context**, recorded
  as `ReviewIndependence.SAME_MODEL` — never as an independent-model review. A
  present key is `configured`, not `available`: only a successful liveness probe
  makes it available, and `_same_model_family` refuses to call two providers serving
  identical weights independent. `FindingRecord.missing_confirmation_fields` refuses
  `CONFIRMED` on a same-model review, so the limitation can never be laundered into
  a confirmation. The mandatory release gates (`doctor`, `coverage`, `differential`)
  run with every provider key stripped; `tests/test_reviewer_optional.py` is the
  acceptance bar that fails if a hard dependency is reintroduced. Do not add one.
- **Every `forge` lookup goes through `resolve_tool`, not `shutil.which`.**
  The PoC runner, the ingest runner, fork campaigns and live-V3 fork execution
  all resolve the binary from `~/.foundry/bin`; a shell PATH that omits Foundry
  must not make an installed tool look absent. A test that simulates absence
  patches the resolver, not `PATH`. Acceptance bars:
  `tests/test_poc_runner.py`, `tests/test_runner.py`.
- **The toolchain covers more than the EVM, and the resolver does not trust
  `PATH`.** `install.sh` installs a Rust/Substrate toolchain (rustc/cargo stable,
  a **nightly** for cargo-fuzz, clippy, cargo-fuzz, cargo-audit, cargo-deny) and a
  live-protocol layer (nuclei/httpx/subfinder/katana/dnsx/gau/naabu/ffuf/gobuster/
  dalfox/nmap/sqlmap/wafw00f/arjun/gitleaks/trivy). Every Python tool lives in its
  own venv under `~/.blackheart/venvs/<tool>`; `resolve_tool` searches
  `~/.foundry/bin`, `~/go/bin`, `~/.cargo/bin`, `~/.local/bin` and
  `/usr/local/go/bin` explicitly, because a tool found only by luck of the shell
  environment vanishes in the next process. That defect once made every engine
  report "not found" on a host where all of them were installed. Acceptance bar:
  `tests/test_toolchain.py`, and `blackheart tools verify` must report 0 missing.
  A stack with no verified tool is `BLOCKED` at `compat check`, never "clean".
  Measured on a bare host this round: `engines bootstrap` brought the seven
  pinned engines and the Foundry/solc toolchain, `tools install` brought the
  scanners, and **`tools verify` reports 36 functional, 3 version-verified and
  exactly one missing -- `codeql`, which is licence-gated and prints its own
  docs rather than being auto-installed**. Three defects made tools read as
  missing while they worked, each fixed where it lives: a pip venv created from
  a stock Python 3.13 has no `setuptools`, so a package whose dependency imports
  `pkg_resources` (mythril's `eth`) installed and could not start -- and the fix
  is `setuptools<81`, because 81 *removed* `pkg_resources`; the installer named
  the isolated venv after the tool (`venvs/myth`) while the verifier resolved the
  registry's declared name (`venvs/mythril`), so a working `myth` was reported
  missing -- `toolchain.ensure.venv_path` is now the one name, resolved from
  `tools.ISOLATED_TOOLS`; and a tool whose recipe needs a C library (`naabu`
  needs libpcap) installs only after the official `apt-get install libpcap-dev`,
  which `install.sh` would have done and a bare `tools install` does not. A
  negative install result is cached for an hour, so a retry after fixing the
  cause needs `BLACKHEART_FORCE_INSTALL=1`.
- **CodeQL is an engine, and its licence is a gate** (`engines/codeql.py`). It is
  the first adapter whose run is **two processes** (`codeql database create` then
  `codeql database analyze`), so it records both command lines on
  `ExecutionMetadata.commands`. Three rules are load-bearing: the CLI licence
  covers open-source code only, so the adapter returns `UNSUPPORTED` with that
  reason *before* extracting anything unless the caller declares
  `license="open-source"`; the bundle is **never auto-installed** (downloading it
  is the licence acceptance -- `LICENCE_GATED_INSTALL` in `blackheart/tools`
  names it and `install.sh` prints the step, which `tests/test_toolchain.py`
  enforces); and a compiled language extracted with `--build-mode=none` is
  `PARTIAL`, never `COMPLETED`. A missing query pack is fetched with CodeQL's own
  `codeql pack download` and the analysis retried once, recorded. `tools verify`
  proves it *operational* with `codeql resolve languages`, not only `version`.
  A single SARIF rule-id -> attack-class map (`engines/sarif_rules.py`) is shared
  with Semgrep, so the same rule cannot be two categories. Measured 2026-12-26:
  CLI 2.27.7, python pack 1.9.2, 172 queries, `py/file-not-closed` normalised
  (`high`, `CWE-772`), and a real CLI run reporting `COMPLETED findings=2
  confirmed=0`. Acceptance bars: `tests/test_codeql_adapter.py` (13 tests,
  including the licence gate, the pack retry, PARTIAL and routing),
  `tests/test_codeql_live.py` (`-m live`).
- **Inline JSON is a valid `--options` value** (`blackheart.cli._engine_options`)
  and a per-engine options mapping is validated by name
  (`run_session`), because a flat mapping used to crash mid-run with
  `AttributeError: 'str' object has no attribute 'setdefault'`.
- **Whole-program taint** lives in `blackheart/dataflow/` and is driven by
  `blackheart dataflow <path>`. It is an SSA-lite def-use pass over the scanner's
  statement subset: parameters, `msg.sender`/`msg.value`, external-call returns
  and state are propagated through internal calls to a fixpoint, `if` branches
  merge with phi nodes, and a flow carries its function path and source line. A
  recognised owner/admin guard is recorded on the flow rather than hidden. A
  flow is a **lead**, never a finding; acceptance bar `tests/test_dataflow.py`.
  `pipeline --source --dataflow` adds the lead stage to the loop.
- **Execution routing** lives in `blackheart/execution/route.py` and is driven
  by `blackheart evm-exec`. It runs one bytecode message on a real ephemeral
  `anvil` node through `eth_call` when Foundry is installed, and otherwise on the
  local `evmworld` interpreter. The engine and the fallback reason are carried
  with the result, so a local model run is never labelled as a chain run. `revm`
  is detected but has no stable CLI contract here. Acceptance bar
  `tests/test_execution_route.py`.
- **SMT path conditions** are optional in `blackheart/symbolic/smt.py` and
  selected with `--smt` on `symbolic-evm` / `ingest --symbolic`. Z3 is not a
  dependency: when absent the answer is an explicit `UNKNOWN` with a reason; a
  SAT model is re-evaluated against every constraint and declared domain, and
  UNSAT is accepted only over those finite domains. Acceptance bar
  `tests/test_smt.py`.
- **Witness source mapping** lives in `blackheart/witness.py`: a certified step
  maps to its contract, function, source line and statement, and an unmapped step
  says why. `pipeline --source` carries the trace; acceptance bar
  `tests/test_witness.py`.
- **CI artifacts** are wired into `blackheart pipeline`: `--sarif` exports the
  findings repository as SARIF 2.1.0, `--write-baseline` / `--baseline` /
  `--fail-on-new` give a content-addressed regression gate. The existing
  `blackheart baseline` and `blackheart findings sarif` commands remain the
  lower-level entry points.
- **Bytecode tools** are pinned in the `bytecode_tools` section of
  `blackheart/engines/toolchain.json` and installed/verified by the same
  `engines bootstrap` / `engines doctor` machinery as the source engines —
  currently **Heimdall** (MIT, bare-binary release, SHA-256 pinned), which
  decompiles runtime bytecode into an ABI and CFG so a *closed* component is no
  longer a blank wall. It is a lead generator: decompiled output is a
  reconstruction, never source, and never a finding without a reproduction.
  `aderyn` was **removed**: upstream retired it and withdrew every download, so
  the pinned URL 404s. A registry entry nobody can install is a lie about the
  toolchain, and `tests/test_toolchain.py` fails if one returns.
- **Universal RPC resolution** lives in `blackheart/rpc.py` and is driven by
  `blackheart rpc [--chain C] [--all] [--probe URL]`. No fork test or `deployed`
  check hardcodes an endpoint: `resolve_rpc` honours the operator's
  `--rpc`/`$BLACKHEART_ETH_RPC` verbatim, then a *cached* proven endpoint, then the
  curated **free public** endpoints (`PUBLIC_ENDPOINTS`, keyless HTTPS for
  mainnet/Optimism/BSC/Polygon/Base/Arbitrum/Avalanche/Sepolia, probed in
  parallel), then the keyless `chainid.network` registry, then **keyless search**
  discovery — and returns only an endpoint that served a **deep** read-only health
  check (`eth_chainId` *plus* a latest block and a balance read). Chain id alone is
  not health: a registry node answered it and refused every state read, which made
  every deployment read `UNAVAILABLE`. A hit is cached for an hour
  (`$BLACKHEART_RPC_CACHE`, `$BLACKHEART_RPC_CACHE_TTL`); `rpc --all` prints every
  candidate's verdict and exits 2 when none works. Acceptance bar:
  `tests/test_rpc.py`; see `docs/RPC.md`.
  **A fork at a pinned block needs *archive* state, not a live head.**
  `ethereum-rpc.publicnode.com` answered `latest` and then
  `403 Archive requests require a personal token` for a historical block, so
  `anvil --fork-block-number` died during genesis and the executor said only
  `anvil did not become ready` — three live fork suites failed for a reason
  invisible in the message. `probe_rpc(..., at_block=N)` now requires
  `eth_getBlockByNumber(<N>)` **and** `eth_getBalance(<zero>, <N>)`,
  `resolve_rpc(at_block=...)` threads it through every candidate (the cache
  included, because a head-proven entry is not archive-proven), and
  `metamorphic.fork._resolve_rpc(rpc, block)` passes the block the fork pins.
  `AnvilFork.start` also keeps the child's stderr and puts its tail in the
  `RuntimeError`, because a refused fork, a bad block and a busy port were
  indistinguishable. Measured: publicnode rejected for block 26622158, five other
  curated endpoints serve it, and the three live metamorphic fork cases pass.
  Acceptance bars: `tests/test_rpc.py` (a head-only endpoint is rejected for a
  pinned block and still accepted for the head),
  `tests/test_metamorphic_fork.py` (a refused fork reports the node's own words).
- **The toolchain is resolved in one place, including from the shell.** `forge_env`
  (`blackheart/dvdf`) and `statespace.runtime.evm._foundry_bin` each had their own
  `which`-plus-one-guessed-directory lookup, so a host where `engines bootstrap`
  had installed Foundry into `~/.blackheart/bin` reported "forge not available"
  and "anvil not found on PATH" — and every DVDF / Ethernaut / Euler / statespace
  EVM test skipped as though the toolchain were absent. Both now call
  `resolve_tool` / `toolchain_bin_dirs`, the same list the engine adapters use.
  The harness scripts had the same defect in shell: `harnesses/*/fetch.sh`
  hardcoded `/home/openhands/.foundry/bin` (one username, and not where the
  bootstrap installs), so `forge: command not found` broke the DVDF, Ethernaut and
  Euler builds; they now source `harnesses/toolchain-path.sh`, which prepends the
  resolver's directories. Measured: `tests/test_adversarial_harness.py` 9 passed
  (mythril included), and the external-target suites went from 61 passed / 41
  skipped / 1 failed to 102 passed / 1 skipped. Acceptance bars:
  `tests/test_toolchain.py` (the forge environment carries every toolchain
  directory; `_foundry_bin` goes through the resolver).
- **The two compile paths resolve the same compiler, or the binding lies.**
  `compile_project` builds a runtime and `compile_sources` recompiles to check
  it, so one evidence chain with two resolvers reports a bytecode mismatch on
  identical source. Measured: with 0.8.26 as the default binary and 0.8.28
  installed beside a `^0.8.20` pragma, `compile_sources` took 0.8.28 and
  `resolve_compiler_for_tree` took 0.8.26 — the runtimes differed at byte 13
  (`5f80fd` vs `5f5ffd`) and in the CBOR trailer (`00081a` vs `00081c`), and
  every local `deployment bind` reported `MISMATCH`. The order is now identical
  in both paths: declared pin, then the pragmas (highest installed release that
  satisfies them), then the default binary; a `compiler="solc"` names the tool,
  never a binary. Acceptance bar: `tests/test_ingest_compile.py`
  (`test_the_two_compile_paths_agree_on_the_compiler`).
- **One tree hygiene governs the model too.** `ingest/source_model._source_files`
  walked the whole tree, so `derive_model_target` on a harness composed
  `lib/forge-std`'s `Test`, `console` and `MockERC20` into the target's attack
  surface and merged 1,149 library helpers into every contract —
  `harnesses/adversarial` never finished deriving (killed at 4 minutes). It now
  reads through `control.load_source_tree`, and `corpus/` joined the harness
  directories because a fuzzer writes its generated repro there (Echidna drops
  `corpus/echidna/foundry/Test.<n>.sol`, which imports `forge-std`). Measured:
  the derivation went to **0.3 s** and the surface to the harness's own 9 files.
  `_normalise_library_calls` also compiles its regexes once per (library, helper)
  instead of once per function and skips a helper the body never names, so a
  merged library is no longer quadratic. Acceptance bars:
  `tests/test_hunt_source.py` (the model holds only the target's own code),
  `tests/test_control.py` (a generated repro is not part of the target).
- **A pinned compiler is fetched, not demanded**: `blackheart/toolchain/solc_install.py`
  downloads an exact solc release from the official `binaries.soliditylang.org`
  registry, verifies its **SHA-256 against the registry manifest**, installs it
  under `~/.blackheart/bin/solc-<version>` and re-checks `--version`. The pragma
  resolver calls it when the required version is missing, so a verified
  deployment can be bound without a human; `$BLACKHEART_SOLC_INSTALL=off` keeps a
  missing compiler a hard `NO_COMPILER`, and the suite sets it. A hash mismatch or
  unknown version installs nothing. Acceptance bar: `tests/test_solc_install.py`.
- **The certifier's alphabet decides what is reachable**, so it carries two
  coverage rules: every declared parameter value appears (a covering set, never a
  lexicographic prefix that drops the `attacker` address), and each actor gets one
  assignment where it **acts on itself** with the smallest amount. A covering set
  of a two-parameter op is diagonal, so without the second rule
  `(recipient=attacker, amount=1)` never existed on the canonical re-entrancy
  target and the deposit-to-self exploit was unreachable. Acceptance bar:
  `tests/test_protocol_solvency.py::test_the_alphabet_lets_the_actor_fund_itself`,
  `::test_the_canonical_reentrancy_attack_is_the_reported_witness`.
- **Universal value & profitability engine** lives in `blackheart/value/` and is
  driven by `blackheart value`. It is the single accounting layer every other
  engine shares: it classifies any target's snapshot value **by structure, not a
  name allow-list** (asset/liability/permission/protocol/other) and prices a
  sequence as attacker profit, victim loss, protocol loss, conservation residual,
  repeatability and max extraction. `discovery/economic.py` is a facade over it.
  The adaptive explorer prices every candidate when `profit_guided=True` (default),
  re-ranks its pending work toward value-moving `(actor, operation)` pairs, and
  minimises a violation while *keeping* the value movement. Never fabricate an
  impact: an untracked account, not an assumed zero. Three rules keep a real drain
  from pricing as nothing: a broken **solvency** invariant is impact (the shortfall
  is measured and written off pro rata, `unbacked_liability`), a claim the contract
  cannot pay is not capital, and cash is attributed to the actor who moved it
  (`__ether__: {actor: received - sent}` beside the contract's `__balance__`). A
  composed target is priced through `value_snapshot` (flat `Bank.balanceOf`), so a
  nested sub-snapshot is never read as "no value". A **token-backed solvency
  invariant** (`Bank:solvency:balanceOf-Token`) is backed by the paired token's
  balance at the contract, not by ether: reading the ether ledger priced an ERC20
  bank's unpayable claim as 0 and its theft as "value created". An unreadable
  backing says the shortfall is *unknown*, never zero. Acceptance bar:
  `tests/test_value.py`, `tests/test_synthesize.py`, `tests/test_adaptive_discovery.py`.
  See `docs/VALUE.md`.
- **Universal research intake** lives in four packages and makes the research
  workflow independent of the environment a target lives in. They add **no new
  search engine**: each plugs into the existing pipeline and keeps its verdicts.
  * `blackheart/coverage_engine/` (`blackheart coverage-engine {taxonomy,assess}`) —
    an extensible 39-class taxonomy, target-aware applicability (a thin profile is
    `UNRESOLVED`, never a guessed `INAPPLICABLE`), multi-stage attack-path
    composition, an adaptive strategy space that terminates, and a coverage ledger
    that **refuses** `INAPPLICABLE`/`BLOCKED`/`REPRODUCED` without a reason or
    evidence. Its linkage invariant is enforced in both directions by test: a
    taxonomy link must resolve to a **modelled** objective category, and every
    modelled category must be nameable by the taxonomy.
  * `blackheart/environments/` (`blackheart environment {list,route}`) — pluggable
    execution backends (local source, HTTP service, sequence model, and a bounded
    local compose devnet) that declare
    only capabilities **probed on this host**, behind a **single central
    authorization gate an adapter may not override**. Evidence tier is carried and
    never upgraded.
  * `blackheart/program_intel/` (`blackheart program {normalize,requirement}`) —
    normalizes a published policy while preserving scope, class rules, the derived
    severity floor and provenance; anything unparsed is an **uncertainty**, never a
    guess. Eligibility is three-valued: unknown is not excluded.
  * **A program's own audits are a known-issue corpus, and their findings are a
    register under a plain-text heading.** `preflight --kind audit` reads
    `4 Findings`, `03 | Vulnerabilities` and `Detailed Findings` (a PDF reduction
    leaves no markdown marker, and the markdown-heading matcher saw none of them:
    four real Squads v4 audits produced **0** known issues before this), takes the
    id either at the head of the row or from the `Finding ID:` line inside it, and
    keeps only entries — prose under the same heading ("we recommend remediation")
    is the report, not an issue. Two precision rules are load-bearing: an entry's
    identity is its **first line** (a title glued to its own first word,
    `TransactionMessage Not Validated`, used to reduce to `Transaction`), and a
    needle of **one token is never a match** (`_score` returns 0.0), because a
    one-word title excluded every candidate that mentioned it. A lettered heading
    ends the register; a numbered one does not, because an audit numbers its
    exploit-scenario steps the same way. The screen is a **wording** overlap, so
    a restatement in different words lands low — it is a lead, never the
    determination. Acceptance bar: `tests/test_known_issues.py`.
  * `blackheart/mail_intel/` (`blackheart mail {status,import}`) — read-only Gmail
    (`gmail.readonly` only; no write method exists), an honest restricted-scope
    blocker with sources, an untrusted-data boundary that flags injection and never
    follows links, and a **zero-OAuth manual-import** fallback. An email creates an
    opportunity *candidate*, never an authorization — delivery still passes the
    `TriggerReceiver` gate. Acceptance bars: `tests/test_coverage_engine.py`,
    `tests/test_environments.py`, `tests/test_environment_agnostic.py`,
    `tests/test_program_intel.py`, `tests/test_mail_intel.py`.
    See `docs/UNIVERSAL_RESEARCH.md`.
- **Adversarial state-machine discovery** lives in `blackheart/statespace/` and is
  driven by `blackheart statespace`. It reuses the invariant engine's `Target`,
  `OpSpec` and `InvariantSpec`; do not introduce a parallel target model. The ten
  strategy skills are generated under `skills/adversarial-*/` (prefixed so they
  never collide with the hand-written skills) by
  `blackheart statespace skills --write skills/`. A `SystemModel` can be derived
  from a `ThreatModel` via `model_from_threatmodel`.
- **Completeness assurance** lives in `blackheart/assurance/` and is driven by
  `blackheart assure certify` and `blackheart assure portfolio`. It adds the two
  things the sampling searches cannot: a **bounded-exhaustive certifier** that
  enumerates *every* sequence up to a depth over the declared alphabet (the only
  search allowed to say "no counterexample exists", up to its bound, which it
  prints with its limits) and a **search portfolio** that runs every strategy,
  unions the counterexamples (a strict superset of any single strategy) and reports
  a coverage ledger. The doctrine (`mindset.COVERAGE_DOCTRINE`, "## The coverage
  bar" in every agent, `skills/completeness-assurance/`) is that a stochastic
  negative is "not found within budget", never "clean". Acceptance bar:
  `tests/test_assurance.py`. See `docs/COVERAGE.md`.
- **Attack-class model coverage** lives in `blackheart/invariants/coverage.py` and
  is driven by `blackheart coverage`. The engine can only break a class it has an
  executable **vulnerable/guarded pair** for, so a category with no model is
  invisible to *every* strategy including the certifier. The ledger maps every
  objective category to the registered model that covers it (resolved against
  `TARGET_SPECS`, never asserted by hand); an unmodelled category is a **named
  gap** and the command exits non-zero. Honest framing: a model is a
  *representative, not exhaustive* coverage of the class. The classes that were
  prose-only now have pairs: the first three in
  `blackheart/invariants/logic_targets.py` (`rounding-precision`,
  `ordering-timing`, `info-disclosure`) and the next eight in
  `blackheart/invariants/defi_targets.py` (`cross-chain-replay`,
  `slippage-manipulation`, `silent-transfer-failure`, `governance-manipulation`,
  `denial-of-service`, `reward-manipulation`, `storage-collision`,
  `decimals-mismatch`); each guarded twin differs from its vulnerable twin in
  exactly one method. **All 30 objective categories are modelled** (30
  vulnerable/guarded pairs, including the three MCP authorization-logic pairs,
  which `blackheart mcp fixture` now drives over real HTTP against a loopback
  server). The gate is enforced in `blackheart doctor` (a *hard* failure, not a
  setup warning) and in CI (`.github/workflows/ci.yml`), so a new
  category with no model cannot merge silently. Doctrine:
  `mindset.MODEL_DOCTRINE`, "## The model bar" in every agent. Acceptance bars:
  `tests/test_logic_classes.py`, `tests/test_defi_classes.py`.
- **MCP live probe**: `blackheart mcp study` is read-only (OAuth metadata, CORS,
  `tools/list`; no `tools/call`). `blackheart mcp probe` is a separate, explicit
  path: it requires an authorization whose `in_scope` covers the URL,
  `--allow-tool-call`, a bearer token from `$BLACKHEART_MCP_TOKEN` (or
  `--token-env`), and a listed tool with `annotations.readOnlyHint == true`;
  otherwise it is `BLOCKED` before the call. A `PASS` is an observation, never a
  finding. `blackheart mcp fixture` is the local live validation: a stdlib
  loopback server with each of the three authorization boundaries (audience,
  consent, scope) independently vulnerable or guarded, driven through the real
  OAuth code exchange and a JSON-RPC `tools/call`. The vulnerable server must
  cross all three and the guarded one none, or the command exits 1. Acceptance
  bars: `tests/test_mcp_probe.py`, `tests/test_mcp_live.py`.
  **A consent gate is only a gate where it is applied.** `blackheart mcp consent
  --tools FILE` audits a `tools/list` payload and names every state-changing tool
  that carries no boolean confirmation parameter, because a server that states
  "financial tools require user confirmation" and implements it as a hand-written
  set of method names drifts from the SDK surface it wraps. Classification is by
  the **first** verb in the tool's own name, so `get_deposit_address` is a read
  and `confirm_sub_account_withdrawal` is a write, and a *string* parameter named
  `confirmed` is not a gate. An empty payload is `NO_TOOLS` (exit 2), never
  clean; a gap is a lead about the server's design, never a finding without a
  demonstrated impact. Measured on the 118-tool capture in
  `tests/fixtures/mcp_tools/whitebit_mcp_tools.json`: 44 state-changing, 29
  gated, 15 ungated -- including the fund-releasing
  `sub_account__confirm_sub_account_withdrawal`, which executes on the first
  call while its gated sibling `withdraw__create_withdraw` returns a preview.
  `--url URL --authorization RECORD` reads the list live through `mcp study`, so
  the audit carries the same gate and the same promise (initialize and
  `tools/list`, never a `tools/call`); a refused or unreadable study is
  `BLOCKED`, because a surface nobody could read is not a surface with nothing to
  gate -- only an answered `tools/list` that came back empty is `NO_TOOLS`.
  Acceptance bar: `tests/test_mcp_consent.py` (a loopback server drives both
  verdicts, and a URL outside the authorization sends no request at all).
- **Coverage-guided corpus fuzzing** lives in `blackheart/fuzz/` and is driven by
  `blackheart fuzz --strategy corpus` (and `blackheart fuzz-bench` for the
  corpus-vs-random ablation). It is the *third* search strategy beside the
  enumerating explorer and the random `StatefulFuzzer`: it keeps inputs that reach
  new *behavioural* coverage, grows the deepest-reaching prefixes one operation at a
  time to cross ordered state gates, then havoc-mutates the corpus, and prices each
  hit with the universal value engine. Its claim is deliberately narrow — deep,
  ordered, gated bugs — and `fuzz-bench` measures it honestly. The `DeepGatedEscalation`
  fixture lives in a separate `DEEP_PAIRS` list (NOT `HARD_PAIRS`, whose contract is
  explorer-detectability). See `docs/FUZZING.md`; acceptance bar `tests/test_fuzz.py`.
- **Historical-rediscovery discovery engine** lives in `blackheart/discovery/` and
  is driven by `blackheart discovery`. It measures the engine against a corpus of
  real, publicly-disclosed vulnerabilities (`discovery/corpus.py`), derives the
  model from the target surface (`harness.model_from_target`), searches with
  parameter-boundary variation (`discovery/search.py`), accounts attacker profit
  (`discovery/economic.py`), classifies misses by pipeline stage
  (`discovery/missed.py`), and reproduces three classes for real in
  `harnesses/historical-corpus/` (`discovery/foundry_corpus.py`). A "detection" is
  a rediscovery, never a bounty finding. Acceptance bar: `tests/test_discovery.py`
  (full-benchmark tests are marked `slow`). See `docs/DISCOVERY.md`.
- **Production trigger monitoring** lives in `blackheart/triggers/` and is driven
  by `blackheart trigger`. A trigger is external, hostile input, so it is
  authenticated (HMAC webhook / manual / recurring source), replay- and
  duplicate-deduped, closed-schema validated, rate-limited, and **authorized
  against the configured record — never the payload** — before it enqueues a
  scheduler job. It adds no engine: a trigger runs exactly what an operator would
  run by hand, and its record only says EXECUTED/COMPLETED once the job actually
  did. Every delivery (accepted or rejected) is appended to a tamper-evident
  ledger via `blackheart/chainedlog.py`, the one chaining primitive the job,
  trigger and bounty ledgers share. Acceptance bar: `tests/test_triggers.py`. See
  `docs/TRIGGERS.md`.
- **Program-specific bounty intelligence** lives in `blackheart/bounty/` and is
  driven by `blackheart bounty`. It keeps technical validity, severity, scope and
  payout as **four separate axes** and reports one of ten outcomes, so a
  valid-but-non-payable finding is never called invalid and a payable Low/Medium
  is never suppressed (`evaluate()` takes no confidence score). **No invented
  numeric threshold decides submission or severity** — not 80/100, not any
  composite; the seven mandatory gates (deployment, eligibility, reachability,
  security violation, impact, novelty, reportability) are independent and
  non-compensating, and an "informational" observation is class C because it fails
  the impact gate. Policies are captured as immutable, provenance-carrying
  snapshots (source URL, date, text SHA-256); a policy change re-evaluates without
  rewriting prior decisions.
  Submission is *prepared*, never sent. **Eligibility is decided by the program's
  own published policy, never by a score** (`blackheart/bounty/gate.py`, Gates A–D,
  six dispositions mapped to the four payment determinations `PAYABLE` /
  `POTENTIALLY PAYABLE` / `NOT PAYABLE` / `UNRESOLVED`); the gate never reads
  `research_score`, and no candidate needs a minimum score to be submitted.
  The **honest scoreboard** (`blackheart/scoreboard.py`, `blackheart scoreboard`)
  joins the evaluation ledger with an append-only, hash-chained outcome ledger for
  the external facts (submitted / accepted / paid). A zero denominator is `None`,
  rendered `—`, never `0%`, and an empty ledger says so rather than inventing a
  conversion. Acceptance bars: `tests/test_bounty.py`, `tests/test_bounty_gate.py`,
  `tests/test_scoreboard.py`.
  See `docs/BOUNTY.md`.
- **Hourly bounty watchtower** lives in `blackheart/watch/` and is driven by
  `blackheart watch`. It keeps 87 independent target records (policy URLs,
  repositories, contracts, eligibility, restrictions, known issues) and detects
  official-policy, repository and deployed-contract changes read-only. Every
  participation gate defaults to false; a security-relevant change on a gated
  target is `POLICY BLOCKED`, never actionable. It handles ETag/304, canonical
  repository names, empty repositories, counter/timestamp noise and numeric-only
  policy diffs, and it never treats a commit as a deployment. When a deployment
  actually moves, `blackheart/watch/source.py` fetches the old and new verified
  source from Sourcify (free, no key) and attaches a bounded per-file diff with
  the changed function names; an unchanged address is never re-fetched. A
  100-point score needs 80 for active investigation. `--actions` ranks the
  cycle's leads into `REVERIFY` / `RESCAN` / `REASSESS` / `NOTE` / `BLOCKED` by
  payoff class, then by the program's declared value class, never by a second
  score; an inaccessible source is a `NOTE`, not a clean check
  (`blackheart/watch/actions.py`). The primary scheduler is
  `.github/workflows/bounty-watch.yml` (cron `7 * * * *`, cached state,
  deduplicated rolling issues, total-outage-only failure); the OpenHands wrapper
  is in `automations/bounty-watch/`. Acceptance bars: `tests/test_watch.py`,
  `tests/test_watch_actions.py`.
  See `docs/BOUNTY_WATCH.md`.
- **Early target discovery** lives in `blackheart/watch/discover.py` and is
  driven by `blackheart watch discover`. The watchtower only watches targets you
  already know, which is why researchers arrive late and get duplicates; this
  layer reads the signals that exist *before* a target trends — DeFiLlama's first
  listing (`listedAt`/`tvl`, verified live at `api.llama.fi/protocols`), new
  GitHub repositories in a scannable language (verified live at
  `api.github.com/search/repositories`), and operator-supplied JSON/RSS contest
  feeds (no contest API is invented). It deduplicates against the watchlist and a
  hash-chained ledger into `NEW` / `SEEN` / `REGISTERED`, collapses a cross-source
  duplicate to the more specific kind, and ranks with explicit components
  (freshness, deadline, TVL, venue, scannability). Three rules are load-bearing:
  a candidate's verdict is `CANDIDATE` (a lead, never a finding), its
  `authorization` is a hint to check (`contest_rules` / `policy_required` /
  `operator_only`) and never a gate, and a failed source is a **gap** with exit
  2, never "nothing new". Ranking is prioritisation metadata the bounty gate
  never reads. The hourly OpenHands automation `automations/early-discovery/`
  (plugin-spec `script` runner, cron `13 * * * *`) opens **only** repositories or
  addresses listed in the operator's `authorized.json` through `engage run`
  (read-only clone, `scan`, `ingest`) and treats everything else as notify-only;
  it never tests a live target, contacts a program, submits, or sends a
  transaction. Acceptance bars: `tests/test_watch_discover.py`,
  `tests/test_early_discovery_automation.py`; see `docs/EARLY_DISCOVERY.md`.
- **Adversary emulation** lives in `blackheart/adversary/` and is driven by
  `blackheart adversary {profiles,plan,search}`. It is the layer that turns "what
  is reachable" into "what would this actor actually run": a campaign is planned
  objective-first from a profile's **capability, capital, patience and objective**,
  never from a name. Stages are `recon → position → accumulate → trigger →
  extract → persist`; each names the engine that runs it and the evidence it must
  produce, and the stages that are *absent* are reported with their reason (a
  one-transaction actor has no `trigger` and no `persist`). Two rules hold: a
  capability no local engine may exercise (validator control, supply chain,
  insider access, social engineering) is `MODEL_ONLY` and never executable, and a
  stage is `executable` only when the asset passes the same authorization gate
  every engine uses — so thinking is free and execution is gated. `adversary
  search` feeds capital and patience into the search itself. The transaction
  boundary is modelled by the alphabet: a one-transaction actor (flash-only, zero
  dwell) sees only its own operations and never another actor's separate
  transaction, so it misses a cross-transaction sandwich but still finds an
  own-operations flash-loan bundle; a funded or patient actor may interleave other
  actors to a longer bound (depth 3, 3, 5). It runs the bounded-exhaustive
  certifier at that budget and replays every witness on a fresh state, so the same
  target yields different, profile-appropriate witness sets and a witness is
  reported only when it reproduces. `--depth` overrides the length bound but not
  the transaction scope; `--target` or `--corpus` picks the model, and `--actor`
  auto-detects the model's adversary (`attacker`, else its sole actor) or names it
  explicitly, with the filter and reachability following it. The same conditioning
  is wired into every composition, not only the subcommand: `pipeline --source
  --profile` (`PipelineConfig.profile`), `hunt --profile` (every search strategy
  gets the actor-scoped view, not only the certifier) and `drive --profile` (the
  model certifier and the pipeline it invokes). `reachable_by_attacker` is
  computed against the resolved actor, never hardcoded; an ambiguous model fails
  closed. Validated on the historical-disclosure corpus
  (17 modelled cases; 14/17 found by the one-transaction actor, 17/17 by the
  funded actors, all patched controls clean and all reproducible; the run also
  fixed a model that never broke its invariant) and on the 296-target class
  registry (148/148 vulnerable models found by the funded bound, 138 by the
  one-transaction actor, no guarded twin fires). Every result says so. Acceptance
  bars:
  `tests/test_adversary.py`, `tests/test_adversary_search.py`,
  `tests/test_assurance.py` (the scope reaches every portfolio strategy and
  reachability follows the conditioned actor), `tests/test_hunt.py` (the whole
  hunt search is conditioned) and `tests/test_drive.py` (the driver's certifier is
  conditioned). See `docs/ADVERSARY.md`.
- **Self-evaluation** is `docs/SELF_EVALUATION.md`: the measured recall of the
  130-pair differential corpus at stated budgets (random-only 88/130 at 1×2,
  125/130 at 12×8, 130/130 at 60×14; certifier-only 129/130 at depth 4, 130/130 at
  depth 6; with the default escalation 130/130 at 1×2, 12×8, 60×14 and the default
  budget, the certifier closing 42/5/0 gaps), the gap analysis against Slither / Echidna /
  Medusa / Halmos / CodeQL / Semgrep, and the ranked gap list with an acceptance
  bar per gap. The
  differential now **escalates to the bounded-exhaustive certifier** when random
  search finds nothing (`--depth`, default 6) and accepts the escalation only when
  the same exhaustive bound leaves the guarded twin clean —
  `tests/test_differential_escalation.py`. Re-measure, do not re-assert: a
  stochastic negative is "not found within budget", never "clean".
- **External engines** live in `blackheart/engines/` behind a pinned manifest
  (`blackheart/engines/toolchain.json`): Slither, Wake, Halmos, Echidna, Medusa plus
  the Foundry/solc toolchain. `blackheart engines bootstrap` installs them,
  `engines doctor` verifies every pin (exit 1 on a gap), and `engines run` executes
  them only under a compatibility record bound to the target. Verified live:
  Slither produced 23 findings on `harnesses/dvdf`; Echidna produced the exact
  counterexample `inc(10)` on a property harness; Halmos builds but fails on
  forge-std v1.17's `deployCode` cheatcode and is recorded as failed, never clean.
  A relative run workspace used to lose the report and report `FAILED` — fixed in
  `EngineAdapter.__init__`, acceptance bar `tests/test_engine_workspace.py`.
  A live Halmos run now proves a symbolic counterexample on a self-contained
  plain-Solidity check (`tests/test_engines_live.py`); the forge-std harness stays
  refused with the adapter's honest `UNSUPPORTED` remedy.
  Slither takes exactly one target (a file or a directory): a multi-file target is
  handed to crytic-compile as a single source directory, never as a list. A
  Foundry project with no `forge` is staged into a framework-free scratch copy
  and forced to the solc platform, because crytic-compile otherwise shells out to
  `forge config` and crashes; Medusa already forces solc, and a raw project
  `medusa.json` still needs a framework-free copy. Verified live: Slither
  produced **45** normalized findings on `harnesses/dvdf/src` and Medusa
  produced the `harnesses/adversarial` `property_noValueExtraction`
  counterexample, both surfaced through `run_engine_stage` as `LEADS ONLY`.
  Acceptance bar: `tests/test_solidity_engines.py`.
  See `docs/ARSENAL.md`.
- **The adapter contract names the schema object, and a green suite is not a
  green CI.** `EngineAdapter.normalize_findings` is annotated
  `-> list[NormalizedFinding]` because that is what every adapter returns and what
  both callers need (the orchestrator re-stamps `target_id`, the stage renders
  `to_dict`); it said `list[dict]` for a year and only the *next* adapter written
  against the real shape (Semgrep) surfaced it, as a mypy failure on `main` after
  the test suite was already green. `stage.py` still accepts a duck-typed adapter
  that hands back dicts (`list[Any]` seam). Pinned by
  `tests/test_engines.py::test_the_adapter_contract_speaks_the_schema_every_adapter_returns`;
  `python -m mypy blackheart` is a release gate, not a formality.
- **An adapter is handed the engine's options, and a SARIF location is a region.**
  Two defects the unit layer could not see because they only appear on the CLI
  path: `engines run --options FILE` passed adapters the bare `config` string
  (Semgrep raised `AttributeError`, the run read `FAILED`), and
  `report._sarif_location` put `file:line` inside `artifactLocation.uri`, so no
  consumer could open the file or highlight the line. Both are pinned by
  `tests/test_engines_cli.py`. A tool that runs and reports nothing is still not
  a pass: `installed` and `operational` are different states.
- **A control twin is named by the operator, identified by its interface, and
  renamed to the target's own name.** `pipeline --source --control-source`
  identifies a supplied control file's twin with
  `assurance.control.find_guarded_twin` (interface overlap plus a guarded-name
  hint; an unlabelled sibling stays `AMBIGUOUS`, never guessed) and renames it,
  and `hunt` takes `--control-contract NAME` or the same inference
  (`ingest.source_model.find_control_contract`, after the deriver refuses the
  name). Without one of the two a renamed guarded twin (`SafeBank` beside
  `VulnerableBank`) could not reach the control-integrity check at all, so a real
  independent-verification step was silently unavailable. The rename is
  load-bearing, not cosmetic: a composed source model namespaces its sub-targets
  **and its invariant ids** by contract name, so a Control-namespaced twin
  answered no target step and declared no target invariant, and the verifier read
  the absent invariant as *"secure control holds the invariant"* -- a copy of the
  vulnerable body, merely renamed, came back `VERIFIED ... and controlled`.
  `derive_model_target(..., rename_to=)` (and `derived.certify_source`, which
  compares the **same** invariant id) is the one rename; a deployed control
  (`--control-address`) needs none, because a contract synthesised from one
  address carries no contract prefix. Acceptance bars:
  `tests/test_pipeline_source.py::test_a_supplied_control_file_names_its_twin_by_interface`,
  `tests/test_hunt_source.py::test_hunt_takes_a_renamed_control_contract`,
  `::test_a_renamed_control_actually_discriminates`,
  `::test_a_renamed_control_that_also_breaks_the_invariant_is_refused`,
  `::test_hunt_infers_a_renamed_twin_without_the_flag`,
  `tests/test_pipeline.py::test_a_renamed_deployed_control_still_discriminates`,
  `tests/test_derived.py`.
- **A property harness can be generated from the recovered surface**
  (`blackheart/engines/harnessgen.py`, `engines stage --generate-harness`,
  `pipeline --source --engines ... --generate-harness`). Ten templates,
  chosen from the surface: ERC4626 attacker-profit/zero-share, protected-state
  authorization, reentrancy profit, permit replay, donation-triggered
  flash-loan DoS, a differential oracle-manipulation pair, a real
  `AaveV3ATokenWrapper` behind a UUPS proxy with constructor mocks, a
  solvency withdrawal-reuse pair, a governance vote-double-count pair, and an
  owner-unchanged fallback. A real pair selects nine of the ten; the
  owner-unchanged fallback has no real pair in the corpus. The ERC4626
  template requires `deposit`/`withdraw` to return shares/assets, so a plain
  bank is not misread as a vault. Proven on the repo's real vulnerable/guarded pairs:
  ERC4626, Access, Registry, Bank and Permit, the DVDF `UnstoppableVault` (one
  finding) against a patched control (none), and the adversarial
  `VulnerableLendingMarket` (one finding) against `SafeLendingMarket` (none)
  under the same spot/TWAP attack. The real `harnesses/twyne-aave-wrapper/vendor`
  wrapper deploys behind an `ERC1967Proxy` with minimal EVC/factory/pool/aToken
  mocks and runs the deposit/redeem/skim property: one lead on the public
  `skim` (an unprivileged caller can take a donation); the patched `skim`
  (`onlyOwner`) control is clean under the same harness, so the target
  falsifies and the control rejects. Not safety. The
  solvency pair (`tests/fixtures/solvency`) falsifies a bank that pays without
  decrementing; the governance pair (`tests/fixtures/governance`) falsifies a
  governor that reads the current balance instead of the snapshot.
  Standard two-argument ERC4626 `deposit`/`withdraw` and a three-argument
  asset/owner/fee constructor are supported; `--harness-template NAME` forces a
  template instead of `auto`. Point `--source` at the project root and the
  generator copies its `remappings.txt`, `lib/` and `node_modules/`, pins
  solc 0.8.28, and calls a no-argument `initialize(...)`; the Aave wrapper's
  four-interface constructor remains a named limit. A surface that supports none is
  `UNMODELLED`, never clean; every unexposed function is listed in `skipped`.
  An eleventh, **template-free** path, `generic:token-conservation`, attacks any
  deployable surface exposing `totalSupply`/`balanceOf` (as functions or public
  state-variable getters) with an unprivileged caller and
  asserts the supply never changes (and the owner getter, when present, never
  changes) — it catches an unauthorized `mint` or `transferOwnership`, a
  Critical-class loss, on a surface no hand-written template covers
  (`tests/fixtures/token`). Its property is derived from the compiler AST
  (`ingest/ast_property.py`): a state variable, a writer and a getter must all
  exist, so a getter name alone is not a property (`tests/test_ast_property.py`).
  A generated harness is a derived execution of the same component, so the
  record binds to the component name, not the scratch path. The stage preserves
  each engine's `NormalizedFinding` objects as dicts — it used to drop them,
  hiding every Echidna/Medusa hit from the pipeline. Echidna 2.4's JSON calls a
  falsified property `"solved"` (not `"failed"`), so the adapter accepts a
  `"solved"` record with a real failure reason; a `"passed"` record stays clean.
  Acceptance bars: `tests/test_harnessgen.py` (including
  `test_recall_over_every_real_pair`), `tests/test_harnessgen_live.py`,
  `tests/test_solidity_engines.py`; see `docs/HARNESS.md`.
  The real UMA `VotingV2` harness (`harnesses/uma-votingv2`, pinned
  `f87253a...`) passes its nine pending-stakes tests: the suspected stale
  `pendingStakes` underflow is not present. It is a hand-written governance
  negative, not a generated finding; acceptance bar
  `tests/test_uma_pending_stakes.py` (slow/live).
- **Post-quantum signature misuse** lives in `blackheart/invariants/pq_targets.py`
  and `blackheart/pqc/`, driven by the ordinary invariant engine. The primitive is
  not the subject; the state around it is. XMSS and LMS are hash-only, so their one
  failure mode is executable with `hashlib` alone: `pqc/wots.py` signs, and
  `forge_from_reuse` takes two signatures over one one-time key and produces a
  valid signature for a **third** message inside the disclosed window. Three
  modelled pairs -- `xmss-ots-reuse` (counter never advanced),
  `xmss-restart-reuse` (counter never persisted) and `pq-hybrid-downgrade` (the
  PQ share is not required) -- each detect at `--runs 10` with the guarded twin
  clean. A correct signer refuses once its leaves are spent rather than wrapping
  onto a used one; that is what makes the guarded twin hold. Honest limits: no
  lattice fault or timing model, no primitive analysis. Acceptance bar:
  `tests/test_pqc.py`; see `docs/PQC.md`.

- **SVM probing** lives in `blackheart/svm/` and is driven by
  `blackheart svm {study,probe,alt}`. Reading an account proves nothing about behaviour, so this
  builds Solana instructions by hand (legacy wire format, ALT resolution by exact fit, CPI context
  vectors), simulates them read-only through `simulateTransaction`, and reports `PASS` / `FAIL` /
  `BLOCKED` / `INCOMPLETE` with the program's own logs. **The order is the rule:** `study` runs every
  check it can and records `SURVIVED` / `REFUTED` / `UNTESTABLE`; one refutation kills the hypothesis
  and no probe runs, one untested claim blocks the probe, and the study is bound to the source
  digest so a stale one is refused. `probe` will not start without a surviving study record. There is
  no `sendTransaction` in the package and the RPC client refuses it by name. A `PASS` is an
  observation, never a finding. Acceptance bar: `tests/test_svm.py`; see `docs/SVM.md`.

- **A closed component is read from its bytecode, not guessed.** `blackheart reverse`
  (`blackheart/reverse/`) recovers a deployed contract's CFG, dispatch-reachable
  functions, per-function storage/call/caller behaviour, proxy shape and selector
  names with no source and no RPC. `analyse_selectors` (in `deployed_selectors.py`)
  now also records each selector's **dispatch destination**, so a function's entry
  is the jump the dispatcher actually takes rather than the fall-through revert
  stub. Internal calls and `return` jumps are modelled per traversal: a function's
  post-call writes are in its summary and a function that makes no call inherits
  nothing -- the union-of-return-sites shortcut made every function inherit every
  other function's writes and invented caller checks. Only `DUP1` may sit between a
  `PUSH` and the `JUMP` it feeds: a `SWAP`/`DUP2+` reorders the stack, and treating
  them as transparent read solc's `PUSH20 <literal>; SWAP1; JUMP` epilogue as a jump
  to the literal. Measured on five live implementations: false "not a block start"
  notes 7,917 -> 0 on a 38,964-byte oracle, 320 -> 0, 414 -> 0 and 6 -> 0 on three
  others, and unattributable summaries 41/53 -> 30/53, 32/42 -> 18/42, 27/40 ->
  19/40. A range-checked computed jump
  (a jump table) leaves code unread and is `INCOMPLETE` (exit 2); `clean` is always
  `False`; a lead is never a finding. Acceptance bar: `tests/test_reverse.py`
  (including a real solc-compiled contract); see `docs/REVERSE.md`.

- **Manipulation is priced, and the control decides.** `blackheart market simulate`
  (`blackheart/manipulation/sandbox.py`) runs a declarative scenario over a modelled
  venue -- constant-product AMM (victim swap, sandwich), ERC-4626 (first-depositor
  donation), lending (spot vs fixed oracle, flash loan, LTV, liquidation) and an
  order book -- and prices the attacker's end value net of gas and bribe. The
  load-bearing property is discrimination: the same attack must be `PROFITABLE` on
  the manipulable model and `UNPROFITABLE` on its control. An unpriced asset, a
  missing state key or an unmodelled step is `INCOMPLETE` (exit 2), capital is never
  invented, and an unpaid debt is settled by the collateral exactly once.
  Acceptance bar: `tests/test_manipulation_sandbox.py`; see `docs/MARKET.md`.

- **Project memory**: `.openhands/memory/MEMORY.md` (agent-written; may be stale —
  verify before trusting).

- **The durable stores are movable, and the suite moves them.**
  `blackheart/store_paths.py` resolves the findings/evidence/reports roots from
  `BLACKHEART_FINDINGS_ROOT` / `_EVIDENCE_ROOT` / `_REPORTS_ROOT` (defaults
  unchanged: `research/private/...`), `PipelineConfig` and `MissionSpec` take
  their defaults from it, and `tests/conftest.py` points them at a session temp
  directory. Without that, a suite run re-saved a live finding under the same
  content-addressed id with the unconfirmed state of the fixture. Acceptance bar:
  `tests/test_store_paths.py`.

- **Search is cached and de-duplicated, and findings are checked for duplicates.**
  `blackheart search <query>` and `blackheart dedupe --finding ID` run through
  `blackheart/intelligence/cache.py` (a content-addressed query cache, so the same
  query is never asked twice while its entry is fresh) and
  `blackheart/intelligence/dedupe.py` (a keyless known-issue check).
  Statuses are `LIKELY_DUPLICATE` / `KNOWN_FIXED` / `RELATED` / `NO_MATCH` /
  `UNKNOWN`; `UNKNOWN` is never `NO_MATCH`, a search result is a lead not a
  verdict, and `--apply` writes only `related`/`duplicate_of` (never a verdict).
  `dedupe --json` carries `gate` hints for `bounty gate`. It is wired into
  `bounty gate --dedupe` (fills `duplicate_check`; `--assume-known` opts into
  `known_or_fixed`) and `watch cycle --dedupe` (per-changed-target `known_issue`).
  Acceptance bar: `tests/test_search_dedupe.py`; see `docs/SEARCH.md`.

- **A namespaced storage struct is a state namespace, and its getter is not a
  type name.** OZ 5.4 keeps every ERC20 field in `ERC20Storage` behind a constant
  slot and reads it through `ERC20Storage storage $ = _getERC20Storage();`. The
  synthesiser aliased `$` for *writes* but never seeded `__ns_ERC20Storage`, so a
  read landed on an absent key -- and it could not tokenise `$` at all, so
  `return $._totalSupply;` fell through to the implicit-return fallback and
  `totalSupply()` reported `('id', 'uint256')`: the *declared type spelling* as
  its value. A getter that returns a type name is a silent wrong model, the one
  thing worse than a gap. `$` is an identifier to the tokenizer now; the
  storage-pointer declaration is stripped before the return extractor reads the
  body; `__ns_<Type>` is seeded from the struct's own fields on every reset;
  `_is_erc20_state` recognises the namespaced shape; and an unnamed return the
  parser cannot read is `unmodelled`, never a type name. **A summary that ignores
  inlined helpers is not a summary**: `OpModel.ordered` holds only the
  operation's own statements, so `vouch -> _vouchAs` credited nothing and the
  composition saw no claim. `SynthesizedTarget.inlined_steps` splices internal
  callees (bounded depth, parameter substitution) and `inflow_claims` reads the
  spliced list, with a credit counted only when it is denominated in the
  transferred asset (the transfer amount or one of its additive terms; a
  division is a share conversion and never qualifies). **The closure
  re-inference resolves inheritance**: the narrowed closure keeps the *code* it
  needs, not the base that declares the functions, so re-inferring on the raw
  surfaces lost every inherited operation. Measured on the Ethos target: a
  22-contract closure models 30 `EthosVouchV2` operations, derives
  `EthosVouchV2:solvency:_activeBalance-EthosWhuffie`, certifies depth 2
  exhaustively CLEAN in 96 s, and truncates at depth 3 over 200,000 sequences
  with no witness (a bounded negative, not a proof). Acceptance bar:
  `tests/test_namespaced_storage.py`.

- **A claim is an amount, and a hint must be a whole word.** `_claim_mappings`
  matched `TOKEN_CLAIM_HINTS` as *substrings* over the reset keys, so
  `mapping(address => bool) pricingAllowed` read as an asset claim ("owed"
  inside "allowed") and any `mapping(address => bool) isLocked` matched
  `locked`. A contract that pays its tokens to whoever asks then looked like one
  keeping accounts, and the `outflow` invariant -- the rule that catches a gift
  -- was never derived: a false negative in the one place it must not happen.
  The shape now comes from the declarations (`claim_ledger_names` in
  `ingest/protocol.py`): a `bool`-valued mapping is a flag, never a ledger; a
  hint must match a whole name segment (`totalOwed` yes, `pricingAllowed` no,
  `allowance` no); and a mapping whose *struct* carries an amount
  (`mapping(uint256 => MarketState)` with `poolBacking`) is a **struct ledger**
  -- it suppresses `outflow` (the pool owes its sellers) but is never fed to the
  solvency sum, whose values are records and not numbers, because a sum over an
  unreadable mapping is the vacuous invariant this repository refuses. Measured
  on Ethos: `EthosMarket` reads `markets` as its ledger and derives no
  `outflow`, while `EthosVouchV2` keeps `solvency:_activeBalance-EthosWhuffie`
  and gains no `vouches` sum. Acceptance bar:
  `tests/test_claim_ledger_shape.py`.

## An allowance must be spent, and the factory generates the bugs

`ingest/synthesize.py` derives `allowance-consumption:<ledger>-<allowance>` when
a modelled operation transfers from one holder to another and writes no
allowance for the spender — approval abuse, where every balance stays consistent
so no conservation or solvency invariant sees it. The step records the fact
(`_ALLOWANCE_FLAG`) and the invariant reads it, as the `outflow` rule does. The
derivation follows internal calls, so OZ 5's `_spendAllowance` counts, and it
accepts every spelling real tokens use (compound debit, plain assignment, a
helper); a correct token deriving it would be a false positive on code the
engine must never accuse, so all three are pinned by
`test_a_correct_allowance_is_not_flagged_in_any_spelling`. Measured: both
`transferFrom` mutants are `CAUGHT` and the three correct tokens derive nothing.

`blackheart/bugfactory/` (`blackheart bugfactory --source PATH [--emit DIR]
[--all-contracts]`) is the inverse instrument: it mutates a target's source with
a catalogue of bug classes and scores the engine on what it catches. It adds no
engine — every mutant is ingested by the normal front end and certified by the
normal certifier. The catalogue is explicit (twelve entries) and holds only
mutations that create a bug; `--emit` writes each mutant as a compilable
contract whose header carries the run's own status, `--all-contracts` sweeps a
tree (interfaces, libraries and abstract contracts skipped, `--time-budget`
names what it could not afford), and a mutant whose new operation the model
cannot read is `MISSED_UNMODELLED` with the operation named, never a silent
miss. Measured on `harnesses/dvdf/src`: 6 of 8 at depth 2, the two survivors
`INCOMPLETE` at depth 3. See `docs/BUGFACTORY.md`.

- **A search that runs out of memory is not a bound — it is no verdict at all.**
  The state-dedup certifier deep-copies every new state into the frontier, so a
  composed target with a wide alphabet grows until the host kills the process:
  `pipeline --source harnesses/twyne-cv/vendor/src --contract
  AaveV3CollateralVault --protocol` **restarted the runtime** with no verdict, and
  a three-contract fixture reached 128 226 states before 1 000 000 sequences. The
  sequence budget never bounded it, because one sequence is one application while
  a state is a whole composition snapshot. `CertifyConfig.max_states` (0 =
  unlimited, so a direct caller is unchanged) stops at the bound and sets
  `truncated_reason = "state bound N reached at depth D after S sequence(s)"`, and
  `PipelineConfig.certify_max_states` (default 60 000) passes it through
  `_conditioned_certify_config`, so a CLI run returns INCOMPLETE with its reason
  instead of dying. Measured: the same live command now finishes in about seven
  minutes under a 6 GB cap and reports `INCOMPLETE MODEL COVERAGE` with **441**
  reachable items outside the model, led by `126x unresolved: receiver cannot be
  resolved to one known contract`, `61x external`, `29x unresolved-internal-call`;
  its `bmc` stage names `AaveV3CollateralVault:reserve-backing:IAaveV3ATokenWrapper`
  as **not bridged** ("no modelled operation writes what this relation reads"), so
  the artifact says exactly which wall it hit. Acceptance bar:
  `tests/test_certify_state_bound.py`.

## Capability depth: proven, not modelled (W0–W10)

Each of these closes a "modelled → proven" gap and reports the limit it does not
close. Register: `docs/ROAD_TO_9.md`.

- **Evidence-backed scorecard** (`blackheart/scorecard.py`, `blackheart
  scorecard`): nine weighted dimensions, each read from a named artifact. An
  unmeasured dimension is excluded (a provisional rating, never a zero), and a
  false clean disqualifies the whole rating. Ratings are persisted in a chained
  log. Acceptance bar: `tests/test_scorecard.py`.
- **Typed IR** (`blackheart/ir/`): an EVM decoder (`interp.decode`), an executable
  subset with a total interpreter (`interp.run` — stack, memory, storage, arithmetic
  with 256-bit wrapping semantics, jumps, calls into the same world), a lift with
  dispatcher recovery (`lift`), and a differential that runs machine and IR on the
  same program and classifies `UNSUPPORTED` / `LIFT_INCOMPLETE` / a mismatch
  (`differential.verify_lift`). `blackheart lift --bytecode` drives it. An
  unsupported opcode is named, never treated as safe. Acceptance bar:
  `tests/test_ir.py`.
- **Mined specifications** (`blackheart/spec/`, `blackheart spec mine|validate`):
  the claims a contract makes about itself — guards, authorization comparisons,
  conservation writes, the standard shape it exposes (ERC-20/4626/Ownable, counted
  by shape and public getters, never a name in a comment). A claim no mutation
  disturbs is **unevaluated**, never validated; the behavioural audit synthesises
  the root contract and runs `assurance.mutation.audit_mutations`, so a `SURVIVED`
  mutant is a warning about the oracle. Acceptance bar: `tests/test_spec.py`.
- **Verification independence by semantics** (`blackheart/semantics.py`,
  `blackheart semantics`): each engine carries a family (declarative-model,
  symbolic, bytecode-interpreter, concrete-foundry, fuzz, static, dynamic-python).
  `distinct_semantics` is three-valued and `None` never passes, so a rename is
  `SAME_SEMANTICS` — `REPRODUCED`, never `INDEPENDENTLY_VERIFIED` — and strict
  pipeline mode requires the family, not the name. Acceptance bar:
  `tests/test_semantics.py`.
- **Immutables are code** (`blackheart/ingest/immutables.py`): a plain recompile
  zeroes an immutable, so `check_equivalence` runs the creation code on the IR
  interpreter with `constructor_args` and reports `IMMUTABLES_UNRECONCILED` with
  the variable names when it cannot. Acceptance bar: `tests/test_immutables.py`.
- **Post-quantum artifact signing** (`blackheart/pqc/artifact_sig.py`,
  `blackheart artifact sign|verify`): FIPS 204 ML-DSA-65 only, pinned by
  parameter sizes; ECDSA/Ed25519/RSA are refused by name, the library is optional
  and its absence is `BLOCKED`. Acceptance bar: `tests/test_artifact_sig.py`.
- **Dependency provenance** (`blackheart/provenance.py`, `blackheart provenance`):
  git sources, tarball URLs, private registry overrides and install-time remote
  execution, with the line. `NO_MANIFEST` is not clean; exit 2 on either non-clean
  state. Acceptance bar: `tests/test_provenance.py`.

## Research-depth additions (keep these wired, not decorative)

- **Manipulation ideation** (`blackheart/manipulation/`, `blackheart manipulation`) — the
  "how can this be made to release value" layer. A 41-primitive catalog across
  fund-release / accounting / authorization / market / state-machine families, each
  with a mechanism, impact, outcome, levers, preconditions, distinctive signals, a
  probe, the evidence to capture, the honest limit and references. The matcher
  requires a **distinctive** signal plus its context (a generic word never carries a
  match, and a present defence such as SafeERC20 defeats the primitive), so a partial
  hit is `UNTESTABLE`, not a lead. A bounded chain composer joins matched primitives
  (flash-loan -> oracle -> drain) and the plan layer is always **leads, never
  findings**. `manipulation catalog|match|chains|plan|model|record|probe`; `pipeline
  --source --manipulation` attaches the plan (and `--protocol` matches every
  recovered contract). `record` writes each lead as an `UNCONFIRMED` findings
  record (content-derived id); `probe` runs a declarative scenario through the
  gated fork runner (`PASS`/`FAIL`/`BLOCKED`/`INCOMPLETE`) and never invents
  calldata. `model --source PATH [--control-source PATH]` classifies a real
  contract into a venue, reads the parameters the source declares, builds the
  canonical manipulation as a priced scenario and runs it; the guarded twin
  decides (`LEAD` / `LEAD_UNCONTROLLED` / `CONTROL_ALSO_VULNERABLE` / `NO_LEAD` /
  `NOT_APPLICABLE` / `INCOMPLETE` / `UNMODELLED`). `erc4626` (first-depositor
  donation), `constant_product` (sandwich), `lending` (spot-oracle pump; the
  oracle is resolved from the tree), `orderbook` (front-run; the levels must be
  declared), `staking` (flash-stake; the rate and total must be declared),
  `bridge` (message replay; the locked backing must be declared), `perp`
  (mark-price push; the index price must be declared) and `governance`
  (flash-loan vote; the quorum and proposal value must be declared) are
  modelled; an undeclared parameter is `INCOMPLETE`. `pipeline --source --manipulation`
  attaches the priced model to the stage (`models` protocol, `model` single
  contract). Acceptance bars:
  `tests/test_manipulation.py`, `tests/test_manipulation_model.py`; see
  `docs/MANIPULATION.md`.
- **Metamorphic equivalence** (`blackheart/metamorphic/`, `blackheart metamorphic`)
  — the one engine that needs **no oracle**. It falsifies the assumptions a
  developer already made and never wrote down: that one call `f(x)` equals two
  calls `f(x/2)` (split-additivity), that `f` then its inverse is a no-op
  (reversibility), and that two equal calls by distinct actors do not depend on
  order (commutativity). It runs both sides of each relation from a fresh state,
  compares the actor's per-field value vectors, and reports the actor who ends
  *strictly better in every value field*. The class it reaches is a **relative**
  bug no invariant expresses: a rounding direction, a per-call payout, a
  first-mover bonus. Three filters keep it honest, each measured on the corpus:
  dominance (not mere difference), a **matched loss** (another actor's position
  or a pool-like scalar -- a gain with no loss is a counter/cap artifact or
  unbacked value, `UNPRICED_DIVERGENCE`, never a lead), and privilege/dependence
  exclusion (a privileged actor is never a symmetry partner; general
  commutativity is invalid, so it is the same op by two unprivileged actors).
  It reads only the `Target` protocol, never `target.invariants()`, so it is
  universal across every model and a lead cannot come from an oracle.
  `NO_DIVERGENCE` is "not found in this bounded relation set", never "safe".
  It runs on a registered target, a local source tree (`--source`, with
  `--seed ACTOR=VALUE` to fund the actors), or a **deployed contract on a fork**
  (`--fork SPEC`: a local `anvil` fork at a pinned block, `blackheart/metamorphic/
  fork.py`, with an ABI-encoded setup/ops/readers spec; **time is frozen by
  default**, because a vault accrues yield between blocks and a round trip would
  otherwise read as a dust gain). A source model that is
  incomplete (`model_coverage.complete` false) can never return `NO_DIVERGENCE` --
  it is `INCOMPLETE`, because an unmodelled body is a silent no-op.
  Measured on the 165 differential pairs: 3 vulnerable models (`rounding-precision`,
  `threshold-signing`, `valuation-inconsistency`) produce a transfer-shaped lead,
  **0 guarded twins** do.
  Measured on the live Inverse Finance sDOLA and sINV vaults on a mainnet fork
  (block 26622158): deposit/redeem split-additivity and two-actor commutativity
  are `NO_DIVERGENCE`; a deposit->redeem round trip gains ~1e-9 while time
  advances (yield for the elapsed block) and loses 1 wei with time frozen (the
  safe rounding direction).
  Acceptance bar: `tests/test_metamorphic.py`, `tests/test_metamorphic_fork.py`
  (the live fork tests are `slow`); see `docs/METAMORPHIC.md`.
- **Incident replay** (`blackheart/invariants/incident_targets.py`, `blackheart
  differential --target stake-rate-gap|native-yield-mint`) — two December-2025
  incidents as executable vulnerable/guarded pairs, so the engine *breaks* the
  shape instead of describing it. `stake-rate-gap` (hyUSD / Hylo) credits a share
  claim at the rate the protocol last stored while a flash loan moves the live
  rate; the invariants are `claim-credited-near-live-rate` and
  `share-price-never-falls`. `native-yield-mint` (ApeChain) mints supply no
  reserve asset backs and lets the bridge credit it out; the invariants are
  `supply-never-exceeds-backing` and `bridge-credit-never-exceeds-backing`. Each
  guarded twin differs in one method (`_credit_rate`, `_backed`) and holds both
  invariants. `CATEGORY_EXTRA_KINDS` names them under `oracle-manipulation` /
  `accounting-manipulation` / `unbacked-debt` / `asset-theft` additively, so the
  primary category mapping is never replaced. The manipulation catalog gains
  `flash-loan-rate-gap` and `unbacked-native-mint`, the scanner gains
  `sol-stored-rate-settlement` and `sol-native-yield-mint` (each with a guard, so
  the control is a *suppressed* lead), and the recipe is
  `skills/incident-replay-rate-and-mint/`. Honest limits: the stake model fixes
  the pool's own accounting; the native-yield model proves the source side only
  (the remote bridge leg is not modelled). Acceptance bar:
  `tests/test_incident_targets.py`; see `docs/INCIDENTS.md`.
- **Balance-vs-liability drain** (`blackheart/invariants/liability_targets.py`,
  `blackheart differential` / `blackheart coverage`, kind `liability-drain`) — a
  contract accrues fees it owes a distinct party in a counter
  (`owed`, `pending`, `accrued`, `liability`) and a `withdraw`/`sweep`/`rescue`
  pays out the raw `address(this).balance` without decrementing it, so the owed
  funds move to the caller and the legitimate sweep reverts (`balance < owed`).
  The vulnerable/guarded pair differs in one method (`_withdraw_amount`: `balance`
  vs `balance - owed`) and asserts `balance-covers-liability`. Mapped to
  `accounting-manipulation` as an extra kind, so the primary mapping is unchanged.
  The model exercises the **unprivileged** public-sweep generalisation (a
  role-gated instance is a centralization finding, not an unprivileged attack).
  Skill: `skills/balance-liability-drain/`; doc `docs/LIABILITY.md`. Acceptance
  bar: `tests/test_liability_targets.py`.
- **AST-grade synthesis** (`blackheart/ingest/ast_synth.py`, `blackheart ast-synth`) — the
  lexer's brace matcher is no longer the ceiling. `synthesize_ast_units` walks the solc AST
  (blocks, if/else, literal-bound index-free `for` loops with nested bodies, unchecked blocks,
  if-revert guards) and hands each simple statement's exact source slice to the same
  `_parse_simple`; expressions, invariants, the target and the certifier are unchanged.
  Inline assembly, while/unbounded loops, try/catch, break/continue and index-dependent
  bounds are named in `unmodelled`, never treated as a no-op. A function with no AST statement
  nodes falls back to the lexer and the report says so. `pipeline --source --ast` /
  `--compiler-ast` prefer it. Acceptance bar: `tests/test_ast_synthesis.py`; see
  `docs/AST_SYNTHESIS.md`.
- **The front door derives exploitation from the codebase, across eight levers**
  (`blackheart/formulate/`, `blackheart formulate --source PATH`). A catalogue
  answers "is this one of the bugs I know"; this answers *what is wrong here*,
  including classes nobody has named, by deriving candidate attacks from the
  target's own structure and falsifying each with the strongest engine that can
  express it. Eight **levers**, because they need different searches: `MONEY`
  (per-actor asset family + value-moving ops), `AUTHORITY` (a slot some writers
  guard and another does not), `DELEGATION` (a code slot written *and* called
  through), `STATE` (the relations the behaviour exhibits), `ORDERING` (a guard
  reading the clock/nonce), `INFORMATION` (a scalar one op prices on and another
  writes), `AVAILABILITY` (an operation that can be made unreachable) and `INPUT`
  (a lead the scanner sees and no model can run). Four rules: **every hypothesis
  cites a structural fact** (an asset family, a guarded writer, a clock input, a
  code slot, a `file:line` asymmetry; one derived without one is dropped and the
  drop is reported), **every verdict names its engine or the reason none can
  act** (`UNTESTABLE` is never clean, `BLIND` means no model at all), **a bounded
  miss is not a negative** (`HELD` prints depth, sequences and bundle budget), and
  **a witness is a lead about the model**, never a finding. It is universal by
  construction: the model dispatch is the tree's (`ingest/source_model.py`), so a
  JavaScript and a Solidity tree are falsified by the same code, and a stack with
  no executable model gets its scanner leads named untestable instead of a clean
  result. Measured: `proxy_trust` AUTHORITY `FALSIFIED` in 1 step (unguarded
  `upgrade`), its guarded twin not a finding; `natspec_vault` MONEY via capital
  (borrow 1, net 301); `solvency --contract VulnerableBank` MONEY at depth 4 in
  4 steps; a JavaScript token MONEY+STATE in 1 step, guarded twin clean; a
  prose-only tree `BLIND` (exit 2). CLI exit codes: 0 falsified, 1 bounded miss,
  2 blind or untestable. Acceptance bar: `tests/test_formulate.py`; see
  `docs/FORMULATE.md`. On the way it fixed three silent defects: a composed
  target's snapshot nests per contract (so the MONEY lever silently vanished),
  `synthesize.snapshot` crashed sorting a mixed int/str mapping, and a capital
  bundle found before the budget ran out was reported `INCOMPLETE`.

- **Discovery is the product; the ways in are universal, and repairing is not
  one of them.** `blackheart/ways/` (`blackheart ways PATH`) is the portable front
  door to every discovery instrument this repository owns. It detects the tree's
  languages from `blackheart/languages.py`, states which techniques apply and why,
  runs the five that read source directly (`rules`, `chain-primitives`,
  `siblings` (Solidity), `selector-clash` (Solidity), `clone-drift`), and with
  `--deep` also runs the eight whose engine it can drive (`model-search` -- the
  bounded-exhaustive certifier at `--max-depth`, default 2, which on
  `tests/fixtures/solvency` is a 0-witness bounded negative where depth 3 finds
  `approve -> deposit -> withdraw` in 156,240 sequences -- `model-gaps`, `formulate`,
  `relations`, `metamorphic`, `manipulation` (the priced venue model), `reverse`
  (the bytecode of a component the tree's source does not declare) and `delta`
  (the changed surface since `--since REF`, attributed to every lead) --
  `blackheart/ways/deep.py`) under a separate wall clock (`--deep-budget`) that
  is **shared fairly** across the remaining deep techniques, so one long search
  cannot starve the rest. The clock is enforced *inside* a technique as well as
  between them: the interruption
  is a `BaseException` so a search that catches `Exception` cannot swallow it, a
  technique cut off mid-search is `SKIPPED` with its partial result discarded, and
  the run reports incomplete coverage. A technique skipped that way is **retried
  once with the budget the others left** (measured: `formulate` on
  `harnesses/dvdf/src` completes in the retry, 11 applied and 0 skipped in 37 s),
  because a granted ceiling left unspent helps nobody; a retry that still does
  not fit stays `SKIPPED` and says so. A deep run derives the model in the
  repository's own self-test compatibility context, so it cannot authorise a
  third-party target. The two that are a priced choice or the whole composition
  are always named with their exact command (`brain think`, `hunt`), and
  `blindspot` -- which needs two runtime programs --
  compiles the target tree and the patched twin when the operator names the twin
  (`--control-source`) and a compiler is installed (2 divergences of 21 calldata
  on `tests/fixtures/blindspot_compiled`, the missing cap behind an unmodelled
  function; an ambiguous or absent control is named, never guessed), accepts the
  two programs directly (`--target-code`/`--control-code`), and names the command
  when neither is supplied. Every technique that did not run is
  printed with its reason under "Not run, and why", because a status without a
  remedy is the thing this repository refuses. Statuses are `APPLIED` /
  `DELEGATED` / `SKIPPED` /
  `NOT_APPLICABLE` / `UNAVAILABLE` / `ERROR`, and the verdict is fail-closed:
  `LEADS`, `INCOMPLETE` (a technique raised), `NO_LEAD_IN_BOUND` (a bounded
  negative) or `BLIND` (nothing could read the tree). Nothing in the package
  edits, patches or remediates code: the job is to find the way in, and a patch
  is only ever a control for a witness. `clone-drift` is the one new way of
  looking -- a check present in one copy of a near-identical function and absent
  from another (a fix applied to three of four copies), text-level so it reads
  Solidity, Python, Go, Rust, JavaScript and the rest, with its extractor's
  limits stated. Measured: `tests/fixtures/proxy_trust --deep` applies ten
  techniques in 0.92 s and reports seven leads, three of them the same unguarded
  `upgrade` reached by `clone-drift` (the missing owner check), `model-search`'s
  one-step witness and `formulate`'s `AUTHORITY` lever; `tests/fixtures/closed_component --deep` reads two compiled
  artifacts and reports one lead from the unguarded one and none from the guarded
  twin beside it; `harnesses/erc4626/src --deep` prices a venue
  (`LEAD_UNCONTROLLED`, net 1e19 wei); `tests/fixtures/solvency --only
  model-search --deep` sweeps 6,384 sequences at depth 2 and reports **no**
  witness (its break needs depth 3 -- a bounded negative, and `pipeline
  --max-depth` is where to raise it); a leads-only Java tree answers `metamorphic`
  `UNAVAILABLE -- no executable model to compare`, never a silent clean.
  `harnesses/erc4626 --deep` (the whole harness) takes 19 s, applies ten
  techniques and reports eight leads, with `formulate` exceeding its share and
  named `SKIPPED` while the rest still ran. `reverse` reads only a component the
  tree's own source does not declare, because the model already reads a declared
  one and its bytecode would restate the source as a heuristic lead. A **closed
  target** (a deployment bundle with no source) is not `BLIND`: its compiled
  runtime is the surface, `reverse` reads it, and without `--deep` the report says
  `--deep` is what runs it. Acceptance bars: `tests/test_ways.py`,
  `tests/test_clone_drift.py`; see `docs/WAYS.md`.

- **Capital is part of the model, and the loan is repaid before profit counts**
  (`blackheart/value/flash.py`, `blackheart flash`,
  `blackheart/invariants/flash_targets.py`). The Morpho/SynFutures class -- $7 of
  own funds, $284M borrowed with no collateral, 28% of a protocol drained, repaid
  in the same second -- is invisible to a search that measures profit against the
  attacker's wallet, because the revenue is bounded by the **protocol's
  liquidity**. The primitive credits the actor `C` units of the target's own value
  for one bundle, records `C * (1+fee)`, runs the actor's own operations
  (a flash borrower has one transaction) and asks whether the bundle can repay.
  It is mechanism-agnostic: the credit lands in the per-actor asset family the
  universal value engine already classifies, so **any** value-bearing model can be
  funded, and a model with none is `UNMODELLED`, never immune. Four rules, each
  measured: profit is `end - debt - own_capital` (a richer bundle that cannot
  repay is `UNPROFITABLE`); the bundle must **end flat** (holding another token is
  valued at a price the bundle itself moved -- before this rule a three-step
  open position read as 272% of backing); own capital is printed beside borrowed;
  and the loan ladder comes from the target's own magnitudes. The reference pair
  `flash-atomic-drain`/`-guarded` is a settlement paying an entitlement at the
  **live** pool price against users' backing vs a control paying the **bundle-start**
  price; measured `PROFITABLE` at 7 own units, 99.67% of backing, broken
  `reserve-covers-claims`, guarded twin `INFEASIBLE` over the same 115,588 bundles.
  The guarded twin's first version recorded the price at *subscription* and the
  search subscribed after the swap -- the control refuted the design, not the
  attacker. Wired universally, not as a command: a profile declaring
  `FLASH_CAPITAL` **funds the actor** in `adversary search` (`ProfileSearch.flash`,
  at the bundle bound `max(4, depth)`), and `pipeline --source --flash` runs the
  stage on the composed model in both source paths. A capital-gated bundle is a
  lead about the model, never a finding. `INCOMPLETE` exits 2. Acceptance bar:
  `tests/test_flash_capital.py`; see `docs/FLASH.md`.

- **A bug class is derived from the target's own algebra, and a miss must name
  its blind spot** (`blackheart/relations/`, `blackheart
  relations {discover,pairs,peers}`, `blackheart unnamed`). A class is a state
  relation the author relied on, violated by a reachable sequence, so the algebra
  of the target's own state is a class generator that does not lag a write-up.
  Seven families are proposed from **observed behaviour**, never a field name:
  `nonneg`, `monotone` (aggregates only), `invariance` (actor `A` never moves a
  field that does not name `A`), `ordering`, `conservation`, `supply` (an
  aggregate total that moves exactly with a ledger's sum -- proposed only when a
  probe moved the two by the same amount, because a lone move is the thing the
  relation *tests*) and `liveness` (an operation that was available stays
  available; a graph property, so it is evaluated as a dead end over reverse
  reachability, and only an **expanded** state can be one -- an unexpanded
  frontier leaf made every leaf a false dead end, and a truncated search is not
  evaluated at all).
  An eighth family is proposed from **structure, not behaviour**, and it is the
  answer to "why does a class have to happen before we can find it": `funding`
  states that a credit ledger may only grow by value that actually arrived,
  derived from the code's own accounting shape (a ledger some operation credits,
  beside the cash meant to fund it) and marked `structural=True`. A structural
  family carries its **own oracle** -- the same epistemic pattern as the source
  model's `outflow` rule: the claim comes from what the code *is*, and the search
  falsifies it -- so a class nobody has named is `UNNAMED` with a witness instead
  of `UNVERIFIED`/`UNTESTABLE` for want of a twin. It is narrow on purpose: only
  a step that grew the ledger while *nothing at all* arrived is a violation; a
  per-actor cash ledger (`__ether__`) is never read as credit (paying a claimant
  grows it while the balance falls -- that false accusation was caught on the
  fixture); and a ledger no probe grew is never proposed. Measured:
  `tests/fixtures/unfunded_credit/PointsVault.sol`, a points ledger no derived
  invariant covers, is `UNNAMED_RELATION_BROKEN` on `funding:PointsVault.points`
  with witness `attacker:award`; its funded sibling ledger holds and the guarded
  `SafeCreditVault` is not accused. Acceptance bar:
  `tests/test_relations_structural.py`.
  A ninth family is structural for the same reason: `coverage` states that a
  claim ledger never exceeds the cash backing it, and it is proposed **only when
  a probe proved the unit** -- one step credited the ledger and moved the cash by
  the same amount, another debited both by the same amount -- so a vault whose
  shares are not denominated in its assets is never accused (measured: not
  proposed on `harnesses/erc4626/src`, not on a points ledger, proposed and
  holding on the guarded credit vault, proposed and broken on the vulnerable
  one). `idempotency` was **considered and refused**: an operation that credits
  on an external identifier must not credit twice, but "the same call twice" is
  also two legitimate deposits, and separating a replay from a second deposit
  needs the *semantics* of the identifier, which structure does not carry. The
  sound part of that class -- a credit with nothing arriving -- is already
  `funding`. Refusing to propose it is the difference between staying ahead and
  accusing every payable function called twice.
  The probe is the **one-hop neighbourhood**, not the reset
  state: probing only from reset proposed "never decreases" for a balance
  designed to decrease and the pair filter reported an ordinary withdraw as a
  class. Behaviour cannot be its own oracle (a defect masks the relation that
  would catch it), so the reference is the guarded twin (`--pair`), the
  **majority of implementations of the same interface** (`peers --kind`), or the
  author's own NatSpec (`relations.intent`: a sentence with a modal or a family
  keyword becomes a claim; one that maps to nothing is reported `UNMAPPED`, never
  dropped).
  `blackheart unnamed {--source PATH | --target NAME | --pair KIND}` is the
  command all of it exists for: derive the model, generate the relations,
  **resolve the oracle automatically** (a twin, another contract in the tree
  implementing the same operations, or a registered model that does), and
  classify every broken relation `DECLARED` (the author's prose required it),
  `NAMED` (a declared invariant fails on the same state), `UNNAMED` (no model
  expresses it and an independent implementation holds it), `UNVERIFIED` (no
  oracle) or `BLIND` (no model, or no relation). A peer must implement the
  target's interface (>= 0.6 of it and >= 3 shared operations -- dividing by the
  smaller set let a two-function model score 1.00 against a ten-function vault)
  and only speaks about relations over **fields it carries**; a field it lacks is
  `MISSING`, never `HOLDS`. `--fail-on-gap` exits 2 on a truncated search, an
  incomplete model, or a lead with no oracle; `--record DIR` writes the leads
  `UNCONFIRMED`, with a content-derived id, as the manipulation leads are
  recorded. `--execute` lifts a broken relation from the model to the real
  source: JS/TS and Python replay the class directly; a Solidity target compiles
  once with `solc` and replays from the compiler's own `storageLayout` and `abi`
  (`relations/solidity_compile.py`, `relations/solidity_layout.py`), so packing,
  struct member offsets, array and mapping encodings, inherited slots and OZ 5
  namespaced storage are exact -- a guessed slot is never read. The harness
  deploys every contract in a composition (a contract-typed constructor parameter
  gets its sibling's deployed address), seeds the model's `reset()` with
  `vm.store` at the compiler's slots (packed scalars combined into one word,
  array lengths set, mapping entries through `keccak256`), routes each step to
  its owning contract and picks the overload whose ABI input names match, and
  reads each field with `vm.load` at the compiler's slot/offset. Without a
  compiler it falls back to the declaration reader for a full-slot scalar or a
  mapping and refuses the rest by name. `BOUND` requires the real target to break
  the relation **and** the guarded twin to reject it.
  Measured: 201 corpus pairs -> 10 validated relations, 1 beyond the
  declared invariant set at depth 2; 76 kinds -> 49 divergent relations, 30 with
  exactly one odd implementation; the ERC-4626 donation class
  (`donation_assets` never decreases, witness `attacker:donate ->
  victim:deposit -> victim:withdraw`) `UNNAMED` with the control as oracle; the
  Unstoppable DoS class `VALIDATED` on the new `liveness-dos` /
  `liveness-dos-guarded` pair (witness `victim:donate -> attacker:deposit`,
  beyond the declared invariants, guarded twin clean); the ledger/total class
  firing on `tests/fixtures/natspec_vault` with two NatSpec claims mapped. A
  relation is a lead, never a finding. Acceptance bar: `tests/test_relations.py`,
  `tests/test_relations_execute.py`, `tests/test_relations_solidity.py`,
  `tests/test_relations_layout.py`; see `docs/RELATIONS.md`.
- **Falsification-first belief gate** (`blackheart/belief/`, `blackheart belief`) — BLACKHEART
  does not believe what code says about itself until it has tried to break each claim.
  `believe()` derives the claims (`interrogate`) and records three outcomes: `believed` (an
  attempt ran and found no counterexample, with its blind spot), `refuted` (the claim
  broke), `untestable` (never actually tested). A ledger is `TESTED` only when every claim
  got a real attempt and the scanner read the whole surface; otherwise `UNTESTED`.
  `require_belief` refuses an absent, `UNTESTED` or stale ledger (bound by `tree_digest`).
  `run_source_pipeline` runs the belief stage first and records `result.belief`; with
  `--require-belief` an untested target returns `UNFALSIFIED` (exit 2), and without it an
  untested belief can never yield `NO_VIOLATION` (it is `INCOMPLETE`). Acceptance bar:
  `tests/test_belief.py`; see `docs/BELIEF.md`.
- **A target arrives in any form, and the work resumes.**
  `blackheart engage target {add,list,show,run,continue}`
  (`blackheart/engage/targets.py`) registers a target from details
  (`--path`/`--repo`/`--address`, plus the program, policy and scope) or from a
  name to search for (`--discover`, which reads the early-discovery sources and
  registers the hit as an **unauthorized lead**). `run` composes `intake` ->
  `scan` -> `surface` -> `policy` -> `deployment` and records each step as
  `MODELLED`/`PARTIAL`/`UNMODELLED`/`BLOCKED` with its reason, appending the run
  to `research/private/targets/<id>/target.json` so the next session continues
  from it; `continue` then runs the deepest engine the model supports (the
  source pipeline) and records that engine's own verdict, never an upgrade. A
  repository, address or service target cannot be run before the operator
  declares it authorized, and a service is inspected only through
  `environments.http-service` with the operator's own verified
  `AuthorizationRecord` (`--authorization`), read-only, with `--allow-private`
  needed for a loopback destination. `next_action` names the command that moves
  the work forward.
  Acceptance bar: `tests/test_engage_targets.py`; see `docs/ENGAGE_TARGETS.md`.
- **Infrastructure is part of the model, in the same ledger.**
  `blackheart/scan/infra.py` adds seven packs (Dockerfile, Docker Compose,
  Kubernetes, Terraform, nginx, GitHub Actions, systemd) to the universal
  scanner, so `scan_tree` opens a tree's deployment surface beside its code: a
  mounted Docker socket, `privileged: true`, `hostPath`, `runAsUser: 0`, a
  security group open to `0.0.0.0/0`, a public bucket ACL, a committed
  credential, a plaintext proxy upstream, `pull_request_target`, an unpinned
  action, a shell in `ExecStart`. Each rule maps to a category in
  `objectives._OBJECTIVE_CATALOG` and has a guarded twin. A kind is recognised
  from the path, or from a manifest's own `apiVersion:`/`kind:` pair, so a
  `deploy/*.yaml` is opened and an unrelated fixture is not. Acceptance bar:
  `tests/test_scan_infra.py`.
- **Universal intake** (`blackheart/intake/`, `blackheart intake`) walks *any* tree — old,
  huge, mixed, malformed, binary, oversized, symlinked — without crashing, detects the
  language of every file by extension then shebang/content, opens the languages that have
  a scanner (Solidity, Vyper, Rust/Substrate+Anchor, Go/Cosmos, and
  JavaScript/TypeScript via the `blackheart/scan` rule pack), and names every language
  it cannot open as a gap. Statuses are `COMPLETE` / `PARTIAL` (an explicitly allowed
  language) / `INCOMPLETE` / `BLOCKED` / `EMPTY`; only `COMPLETE` is a clean pass, and the
  command exits 2 otherwise. A production file that is binary, oversized or unreadable is
  a gap, not a silent skip; a symlinked directory is never followed. Acceptance bar:
  `tests/test_intake.py`; see `docs/INTAKE.md`.
- **Compiler-accurate ABI model** (`blackheart/solidity/abi.py`) and fail-closed
  project compilation (`blackheart/ingest/compile.py`). `ingest --compile` requires
  a `--compatibility RECORD`; no record exits 2, a missing tool is `BLOCKED`, never
  a silent empty model. Acceptance bars: `tests/test_solidity_abi.py`,
  `tests/test_ingest_compile.py`.
- **Verified-source attestation** (`blackheart/verified_source.py`) is now **universal**
  (`blackheart/source_fetch.py`, `UniversalSourceClient`): it tries Sourcify v2 (keyless),
  then the chain's Blockscout (keyless, best-effort -- public instances sit behind a
  Cloudflare bot-challenge that 403s scripted clients, so a block is a note, never a
  false "not verified"), then the Etherscan V2 multichain API (needs `ETHERSCAN_API_KEY`,
  covers Etherscan/Basescan/Arbiscan/... from one key). The first source with real files
  wins and the bundle names it; every source missing is `not_verified` (a gap), an
  unreachable source is `error` -- never a clean claim. The `SourceCode` decoder handles
  single-file and double-braced standard-JSON. This fixes the real blind spot that a
  contract verified only on Basescan (not Sourcify) was `BYTECODE_ONLY` to the tool.
  Acceptance bar: `tests/test_universal_source_fetch.py`. Paired with **cached deployment
  reads** (`blackheart/deployment_fetch.py`): the cache is keyed by `(chain, address, block)`,
  an unchanged address is never re-fetched, and an unreachable RPC is `RPC_UNAVAILABLE`,
  never a clean read. Read-only; no transaction path exists. Acceptance bars:
  `tests/test_verified_source.py`, `tests/test_deployment_fetch.py`.
- **Grounded hypothesis proposer** (`blackheart/hypothesis/llm.py`). A provider may
  propose, but a proposal is dropped unless every required field is present and its
  component/asset appears in the threat model; no provider is `NO_PROVIDER`, never
  an empty success. It is a lead, not a finding. Acceptance bar:
  `tests/test_hypothesis_llm.py`.
- **Source-level symbolic reachability** (`blackheart/symbolic/executor.py`,
  `ingest --synthesize --symbolic`). It converts the same `OpModel` the
  synthesiser builds into symbolic operations, models mapping reads and writes
  with concrete keys (`balances[msg.sender]` becomes `balances[attacker]`), keeps
  numeric parameters symbolic and enumerates a finite address-like domain, and
  walks breadth-first for the shortest verified witness per operation. A
  conditional effect is split into true/false paths at the point it occurs (with
  a 256-branch cap per operation), so a branch-gated write is explored rather
  than refused. A symbolic mapping key is `unsupported`, never half-applied; a
  path budget that runs out is `exhausted: false`, not a clean result. Acceptance
  bar: `tests/test_symbolic.py`, `tests/test_synthesize.py`.
- **Bounded symbolic execution** (`blackheart/symbolic/`). It reasons over the same
  declarative `OpModel` the ingest synthesiser builds — not EVM bytecode; Halmos
  remains the bytecode engine. The solver is three-valued: `SAT` only with a
  verified witness, `UNSAT` only when interval propagation empties a domain,
  `UNKNOWN` otherwise. Acceptance bar: `tests/test_symbolic.py`.
- **Turn-level plans** (`blackheart/exploit/synthesis.py`). A witness becomes
  actor-grouped turns with before/after state, changes, value deltas, and the
  universal value ledger; a reverted step is recorded, never dropped. Acceptance
  bar: `tests/test_exploit_synthesis.py`.
- **Vyper ingestion** (`blackheart/ingest/vyper.py`, `ingest --language vyper`). A
  third environment: decorator-aware function/state recovery and category-linked
  leads (missing `@nonreentrant`, raw call, unguarded privileged write, payable
  without a guard, ownerless init). `detect_language` reports a mixed tree as
  `unknown`, never a guess. Acceptance bar: `tests/test_ingest_vyper.py`.
- **A Vyper `immutable` is a deployment value, and the front end used to read it
  as zero.** `vyper_to_surface` kept only the state variable's *name*, so the
  declaration's type and its `immutable` marker were thrown away: `N_COINS = 0`
  made `assert N_COINS > 0` false for every actor, so the function behind it was
  unreachable -- a clean verdict over a path that never ran. `ContractSurface`
  now carries `state_types` (unwrapped from `public(...)`/`immutable(...)`) and
  `immutables`, and `synthesize` applies the rule by type: a quantity or a word
  is a declared input (`__deploy__<slot>`), a pointer or an authority slot stays
  the unseeded third party (zero means "somebody else", and a guessed value must
  not hand the actor a privilege), and an array or string is a **named gap**
  (an empty array silently skips the loop the deployment would run). Fixture
  `tests/fixtures/vyper_immutable`; acceptance bar `tests/test_vyper_immutable.py`
  (the counterfactual without the input is not reached at all).
- **Three Vyper lowering defects, found by profiling a live Curve tree.** The
  model-gap profile went from 144 unmodelled statements across 6 constructs (112
  of them unclassified `other`) to 77 across 12 named constructs with none
  unclassified. `range(a, bound=N)` kept its keyword, so the header read
  `i < bound=8` and every bounded pool loop became a phantom gap (64 of them);
  `bound` is the compiler's *upper bound* on the iteration count, so it is now
  the loop's high bound -- an over-approximation in the direction that cannot
  hide a bug. Vyper's built-in constants (`ZERO_ADDRESS`, `EMPTY_BYTES32`,
  `MAX_UINT256`, `MAX_INT128`, ...) are values, not names, and left unresolved
  they made `require(x != ZERO_ADDRESS)` unreadable. Module constants resolve in
  **dependency order** with `**` and integer `/` (`MAX_ALL_COINS = MAX_COINS + 1`,
  `FEE_DENOMINATOR = 10 ** 10`), and a constant named like a struct field is no
  longer rewritten into `pool.100`. The classifier names `raw-call`,
  `membership-guard`, `value-array-local`, `value-array-write`,
  `loop-bound-keyword`, `bytes-literal`, `type-expression` and
  `unknown-identifier`, and `other` must be **empty** on a real tree: a shape
  that recurs gets a rule, and every blind class must be a modelled objective
  category. See `docs/MODEL_GAPS.md`.
- **Declared parameter domains are honoured, not collapsed**
  (`discovery/search.py::_param_values`, `statespace/adaptive.py::_boundary_values`).
  Reducing a domain to `{min, max, 1, 2}` stepped over numeric windows the author
  declared. The declared values are kept first, bounded to the same cap, so
  branching does not grow. The corpus carries the class as a holdout:
  `H28-liquidation-window` (`tests/test_corpus_window.py`).
- **EVM opcode coverage** now includes EIP-1153 `TLOAD`/`TSTORE` (transient storage
  cleared per transaction, absent from persistent snapshots), EIP-4844 `BLOBHASH`
  and EIP-7516 `BLOBBASEFEE` (`blackheart/evmworld.py`; acceptance bar
  `tests/test_evmworld_opcodes.py`).
- **Bounded symbolic EVM** (`blackheart/symbolic/evm.py`). It walks real runtime
  bytecode, forks on a symbolic `JUMPI`, and asks the solver for a witness. It
  models unbounded integers (not 256-bit wrapping) and halts at any opcode it
  cannot model, reporting `unsupported` rather than treating the path as safe.
  `find_witness(..., reverted=True, extra=...)` answers "is there an input that
  reaches this state?", and the witness reproduces on `evmworld`. Acceptance bar:
  `tests/test_symbolic_evm.py`.
- **SMT backend seam** (`blackheart/symbolic/solver.py`). `solve(..., backend=...)`
  accepts an external solver. Its `SAT` is re-evaluated against every constraint
  and the declared domain before it is believed; its `UNSAT` is ignored unless
  `trust_backend_unsat=True`, preserving "UNSAT only with a proof". Acceptance bar:
  `tests/test_solver_backend.py`.
- **Verified-source to certified model** (`blackheart/ingest/verified.py`).
  `build_verified_model(chain_id, address)` attests the deployment, scans the
  verified Solidity, synthesises the model, and certifies it. The attestation is
  bound by the bundle fingerprint. Statuses are `NOT_VERIFIED`, `UNMODELLED`,
  `BLOCKED`, `ERROR`, `CERTIFIED`, `NO_VIOLATION`; a negative names its bound.
  Acceptance bar: `tests/test_verified_pipeline.py`.
- **Vyper semantic model** (`blackheart/ingest/vyper_synth.py`). Translates a Vyper
  module into the same `ContractSurface` the Solidity interpreter consumes
  (`self.x` -> `x`, `assert c` -> `require(c)`), then reuses `synthesize` and the
  certifier. An unreadable construct stays in the body and marks the operation
  unmodelled. Acceptance bar: `tests/test_vyper_synth.py`.
- **Transfer provenance** (`blackheart/learning/transfer.py`). Every `MemoryEntry`
  records the assumptions its certificate relied on (`required_ops`, `min_actors`).
  `seeds_for` refuses an entry whose assumptions the new target cannot satisfy, and
  `transfer_decisions` explains each accept/refusal. Acceptance bar:
  `tests/test_transfer_provenance.py`.
- **Bytecode differential fuzzing** (`blackheart/evm_fuzz.py`). Deploys a
  vulnerable and a guarded runtime code into `evmworld`, runs the same calldata
  against both, and reports `outcome`/`state`/`return` divergences. A divergence is
  a lead; the guarded side is the control. Acceptance bar: `tests/test_evm_fuzz.py`.
- **Corpus growth**: `H29-allowance-reuse` is a holdout ERC-20 allowance model with
  a priced attacker profit and victim loss. Acceptance bar:
  `tests/test_corpus_allowance.py`.

- **The closure surface** (`blackheart closure`) is the additive layer around
  `blackheart pipeline`: `ingest/solc.py` compiles verified source and binds it
  to the deployed runtime after metadata stripping; `pocgen.py` renders and runs
  a source-level Foundry test; `ingest/protocol.py` composes several contracts
  with **explicit** links; `control.py` fetches a pinned patched commit and
  replays the witness against it; `bytecode.py` proves a symbolic witness on the
  concrete EVM; `assurance/mutation.py` asks whether the invariant set would
  catch a mutation; `value/market.py` prices an ordering attack net of gas and
  bribe; `planning.py` filters objectives through the program's own policy;
  `parallel.py` and `corpus.py` provide bounded parallel work and a durable,
  deduplicated corpus; `distributed.py` adds epoch-fenced worker leases and stale
  recovery on a shared volume; `reviewer.py` uses a verified distinct reviewer
  directly, and the optional `ollama` provider can supply one locally without a
  cloud key. `ingest/callgraph.py` infers cross-contract edges only when the
  receiver resolves uniquely; `ingest/deploy.py` plans constructor args, helpers
  and a minimal proxy and blocks on a missing argument; `ingest/equivalence.py`
  adds ABI-selector evidence to a runtime match; `ingest/truth.py` joins chain
  facts, proxy and verified source, and recompiles the source against the deployed
  runtime by default; `FindingRecord` refuses `CONFIRMED` for an address target
  without a runtime-bound truth record, and `bounty gate` refuses a
  `deployment_verified` claim without one; `value/live.py` fetches Uniswap-V2 reserves
  read-only; `value/live_v3.py` reconstructs a bounded live V3 tick-bitmap
  snapshot, searches attacker sizes, and prices gas/bribe/inclusion plus
  failed-transaction, capital and competitor costs while marking an unconvertible
  gas cost `unpriced`; `value/orderflow.py` prices a declared multi-competitor
  bid ladder, the fraction outbid, expected value and the optimal threshold bid
  (`closure market --model orderflow`, acceptance bar `tests/test_orderflow.py`);
  `value/live_v3_fork.py` executes the
  selected candidate on a pinned fork and reports `PASS`, `DIVERGED`, `FAIL`,
  `BLOCKED` or `INCOMPLETE`, never upgrading a model to a finding.
  Source-level PoCs accept supplied constructor args, helper
  deployments, a minimal proxy, a deployed-address fork target and four invariant
  forms. `tests/test_fork_scenario.py` is the acceptance bar for the declarative
  multi-call scenario renderer. Every capability is `partial` except the Foundry backend, bounded
  parallel/corpus, the lease queue, the local reviewer and bytecode witness
  replay, and each limitation is named in `blackheart capability` and
  `docs/CLOSURE.md`. Do not upgrade a `RECOMPILE_FAILED`, `INCOMPLETE`,
  `CONTROL_ALSO_VULNERABLE`, `SURVIVED` or `UNAVAILABLE` result into a finding.

## Getting better over time (`tactics`, `pursue`)

- **Learned tactics** live in `blackheart/tactics/` and are driven by
  `blackheart tactics {status,ingest,compose,match,explain}`. Public, keyless
  feeds (the archived SWC registry, a curated catalogue, a **dated disclosure
  index**, and the **keyless Sherlock contest API** whose judged reports carry
  today's mechanisms) are read read-only, ETag-cached
  and merged by **content fingerprint**, so an hourly ingest is cheap and adds
  nothing twice. A tactic is extracted only when the document carries a mechanism,
  a distinctive signal and a **modelled objective class**; a class with no model is
  `UNMAPPED` and never usable, so learning widens recall without inventing an
  engine. `compose` records new `A then B` tactics as `PROPOSED`, from **observed**
  co-occurrence first — a directed class pair named by ≥ 2 distinct documents,
  counted per incident section so one README cannot support every pair — and the
  declared pair table as a prior; the provenance says which
  (`blackheart-composition:observed` / `:declared`). Measured live: 258
  observations, 148 edges, 63 supported, 40 chains, 30 learned rather than
  declared. `tactics edges` prints support and origin; `tactics gaps` prints every
  unusable mechanism with its **nearest modelled class**, which is the model
  backlog (a lead, never a classification). Deriving extra phrases from the
  objective catalogue was measured at **0 added recall**, so the ceiling is the
  write-up's vocabulary and it is reported, not papered over. **A feed that cannot
  be read is `SOURCE_UNAVAILABLE` — a gap with exit 2, never "nothing new".**
  **`lessons audit`** reads only the audit feeds, separates modelled classes from
  new/unmapped mechanisms, and with `--record` feeds them to `backlog` and
  `scaffold`; `--source PATH` also matches them against a tree. It generates
  candidates, never a model: a class is added by a human with a vulnerable/
  guarded pair. `lessons auto --source PATH` is the automatic end: it installs
  the stack's pinned tools, derives the model from the tree's own source, and
  generates its state relations with an oracle resolved automatically
  (`--promote DIR` writes the UNNAMED class records and scaffolds). It never
  writes a synthetic Target: a tree with no executable model is `BLIND`, and a
  relation with no oracle is `UNVERIFIED`. Acceptance bars: `tests/test_tactics.py`,
  `tests/test_lessons.py`; see `docs/TACTICS.md` and `docs/LESSONS.md`.
  `lessons synthesize --tactic ID` is the optional **synthetic** path: a
  configured model provider proposes one module with vulnerable/guarded targets;
  only a restricted module is run, the proof must show an attacker-reachable
  break on the vulnerable target and an exhaustive clean search on the guarded
  twin, and only a proven pair is written to the generated-model store
  (`make_target` can then load it). No provider is `NO_PROVIDER`, never a silent
  rule-based model. Acceptance bar: `tests/test_model_synth.py`.
- **The control is derived when it can be.** `blackheart patch`
  (`blackheart/patch.py`) manufactures the guarded twin a certificate implies:
  for an `authorization:<slot>` witness, the operation that wrote the slot must
  require `msg.sender == <slot>`; for a `solvency:<liability>-<asset>` or
  `ether:solvency:<liability>` witness, the operation that pays without
  reducing the claim gets the write it was missing, `<liability>[msg.sender] = 0`,
  inserted in front of its first external call -- not in front of the operation,
  because a debit before `amount` is read leaves the payout with nothing to send
  and looks exactly like a fix. `PROVEN` needs four facts -- the target still
  violates, the patched copy rejects the same witness, the guard evaluates false
  for the witness actor and true for the slot's holder (or, for a debit, the
  operation does not already write the liability and still completes for the
  actor), and the patched operation still completes -- because the executor fails
  closed on a guard it cannot read, which the differential alone cannot tell
  apart from a fix. Every other violation is `NOT_APPLICABLE` with its reason: a
  conservation violation implies no missing write, and a wrong rounding is a code
  change no guard expresses. Measured: `PROVEN` on `tests/fixtures/solvency`
  (`VulnerableBank.withdraw`, the composed
  `VulnerableBank:solvency:balanceOf-SolvencyToken` witness) through
  `blackheart patch --source ... --contract VulnerableBank --depth 4`; a composed
  target needs `--max-sequences`, and a truncated search says so instead of
  reading as "no witness". The patch is **rendered into the target's own
  source** (`patch --write-control DIR`): the model's condition is inserted at
  the top of the operation's body, every declaration in the copy is suffixed
  `Control` so it deploys beside the target, and the tree is written with only
  that file changed. `pipeline --patch --derive-control --poc` closes the whole
  chain in **one command** with no tree supplied by hand -- derive, render,
  record the copy as the control (`control DERIVED`), run both tests (`poc PASS`,
  `poc-control FAIL`) -- and it fires only on `PROVEN`, while a guarded twin
  already in the tree is still preferred (`control-derived SKIPPED` names it).
  A model patch is never a source diff and never a finding. Acceptance bars:
  `tests/test_patch.py`, `tests/test_pipeline_source.py` (the one-command chain,
  the discovered twin winning, and no derivation from an unproven patch); see
  `docs/PATCH.md`.
- **The pursuit** (`blackheart/pursuit.py`, `blackheart pursue`) is the loop that
  refuses a terminal negative. Its only statuses are `REPRODUCED`,
  `CERTIFIED_LEAD`, `INCOMPLETE` and `BLOCKED`; `assert_no_negative` (run by
  `PursuitResult.__post_init__`) refuses `CLEAN`/`SAFE`/`HARD_TARGET` and any
  unknown word, so no caller can claim a target is safe. Each round calls the
  source pipeline at a rising bound; a stopped run reports a `Residual`
  (`MODEL_GAP`, `NO_WITNESS`, `NO_CONTROL`, `NO_DEPLOYMENT`, `BUDGET`,
  `NOT_DERIVABLE`) and ranked `NextAction`s with a cost and a reason — the cheapest
  first, always including *widen the bound*, because a miss inside the bound is not
  a proof. `--learn` matches the tactic corpus first, so a stopped run's next action
  is *probe the matched tactics* or *learn more*; an `UNMAPPED` mechanism whose
  words appear in the target is reported in `unmodelled_mechanisms`, because a
  search cannot look for what it cannot model. Escalation is **geometric**: a round
  whose modelled-item/certificate signature did not change doubles the next bound
  instead of stepping. A raising round is recorded as `ERROR` and the next round
  runs; only if every round raised is the run `BLOCKED`. Scope is the operator's
  declaration and nothing else: `--in-scope`, `--scope-reference` and
  `--authorized-by` are passed to the pipeline, without them `in_scope=None` and a
  reproduction stays `CERTIFIED_LEAD`. `hunt` attaches the same residual to any hunt
  that stops without a verified candidate (`HuntResult.residual`, read by
  `pursuit.residual_for`), and `drive` reports the same vocabulary
  (`DriveResult.residual` via `pursuit.residual_for_status`; an unclassified status
  is a `MODEL_GAP`). It adds no engine. Acceptance bar: `tests/test_pursuit.py`;
  see `docs/PURSUIT.md`.

## The ranked upgrades (`blackheart improve`)

`blackheart/improve/` is the executable form of the ranked capability list. It
adds no new search engine: each entry composes a tested module and states its
remaining limit. `blackheart improve status [--json]` lists all ten;
`docs/IMPROVEMENTS.md` documents them and `tests/test_improve.py` is the
acceptance bar. The compiler path also fixed a real defect: `forge build --json`
returns an empty contracts map on a warm cache, so the one-shot compile now forces
a rebuild and `parse_forge_artifacts` walks the nested Foundry shape instead of
silently reporting zero artifacts. It also reads the solc standard JSON
  `evm.bytecode.object`/`evm.deployedBytecode.object` that `forge build
  --json --ast` actually emits — the missing shape made every `deployment
  bind` a `RECOMPILE_FAILED`.

## FORGE — the local strengths of the frontier security models

`blackheart/forge/` (`blackheart forge {context,review,remediate,fuse}`) builds
the local form of four model strengths and adds no search engine: `context`
packs the whole tree (entry points, guards, sinks, invariants, delta) and
`--certify` attaches the certifier's verdict and witness; `review` audits a
change and ends in a witness or a residual, and `--rounds` escalates a miss to a
higher depth and budget; `remediate` turns a certified witness into a proven
patch and a diff, placing a debit before the payout and after the guard, and
`--poc` runs the witness on the target and on the derived patched control as
real Foundry tests (`VERIFIED_PATCH` only when the control rejects it); `fuse`
ranks the surface by independent signals and `--candidate` hands a candidate to
`bounty.gate`. A rank is not eligibility, a verified patch is still a proposal,
and a bounded negative is not clean. Acceptance bar: `tests/test_forge.py`
(live execution: `tests/test_poc_live.py::test_forge_remediate_verifies_its_patch_on_a_real_evm`);
see `docs/FORGE.md`.

## Proof-shaped evidence: prove it, or say which goal stayed open

A search can say "no witness in this budget". It cannot say "this holds for
every input". Four additions make the difference explicit, and each one is
load-bearing because it replaces a *sample* with a *statement*:

- **`math --prove`** upgrades the exact-rational differential from "no witness"
  to a claim over the declared domain, in two honest forms: exhaustive coverage
  (every declared input checked, asserted on each that returned) is `PROVEN`;
  a declared range is `PROVEN` only when the sound interval domain
  (`blackheart/analysis/abstract.py`, `Interval` + `abstract_eval` +
  `run_abstract`) closes the property, and `UNPROVEN` with the interval printed
  otherwise. `UNPROVEN` is exit 2 and never a negative. The interval domain is
  deliberately weak on non-linear fixed-point arithmetic: it proves bounds and
  linear facts, and refuses the rest.
- **`spec audit`** (`blackheart/spec/statement.py`) refuses to prove the wrong
  statement: `VACUOUS` (`z <= z`), `UNFRAMED` (mentions neither an input nor the
  result), `MUTATION_BLIND` (no mutation of this model's expressions breaks it),
  `SOUND`. A statement no mutation catches is a warning about the oracle, never
  a negative -- and the reason names the mutation set, because a value-shaped
  statement is not exercised by the default state-shaped set.
- **`proof lean`** (`blackheart/proof/lean.py`) emits a Lean 4 obligation with
  `sorry` for every open goal. Lean is never a dependency: `check_lean` reports
  `UNAVAILABLE` without a binary, `OPEN_GOALS` when the theorem still leans on
  `sorry`, and `PROVEN` only on a clean compile.
- **`assure induct|infer|live|refine`** (`blackheart/assurance/induction.py`,
  `liveness.py`, `blackheart/invariants/infer.py`) answer the questions a
  bounded search cannot: is the reachable state set *closed* under every
  operation (then the invariant holds at any length); which invariants does the
  target already obey (Houdini elimination over the reachable states, survivors
  consistent but not proved); can the funds be frozen (a reachable state with no
  path to the goal operation is a `DEAD END`); and do the old model's invariants
  survive an upgrade (`PRESERVED` / `BROKEN` with the sequence). Concrete-state
  induction closes only a finite state space -- a value-bearing target is
  `UNKNOWN` with its bound, never `INDUCTIVE`. **A survivor is proved, not
  assumed:** `assure infer --prove` shares one exploration between inference and
  the induction check (`infer_over`/`induct_over`, no re-exploration) and
  reports the proved subset, the violated subset and every survivor left
  `UNKNOWN` with the bound that stopped it; exit 0 only when nothing is
  `UNKNOWN`. Acceptance bar: `tests/test_inferred_proof.py`. The clean-host
  `toolchain-install` CI job now runs **both** a smoke scan and a smoke Foundry
  PoC (`BLACKHEART_REQUIRE_FORGE=1`, so a tool that installs but cannot run fails
  there), not only `engines doctor`.

- **A two-level table is a namespace, a call has a body, and a `return` is not a
  wall.** `assure bmc` refused every relation built on a two-level mapping and
  every operation that called another contract, and both refusals hid a family
  the engine claims to model. Six defects, each pinned by a test:
  (1) `from_op_models` **dropped a nested write's second key**, so
  `allowance[a][b] = x` landed on `allowance[a]` -- a wrong model, worse than the
  gap it replaced; `index2` is now carried as a **key pair** and the state spells
  `allowance[a][b]`, and `index3`/`path` stay **fail-closed** (a third key or a
  generic member path is refused rather than collapsed). (2) A **`return`** was an
  unmodelled effect, so every function that returned a value was dropped; a
  `halt` now **ends the operation** (the effects after it never run) and the
  operation stays modelled. (3) `address(this)` stayed a **symbolic variable**;
  the bridge now rewrites it to the contract's own name (`_Scope.name`, which a
  single-contract scope cannot recover from its empty prefix). (4) A **modelled
  callee is inlined at its call site**: the composition's own `links` resolve the
  call, its guards become `require` steps and its state effects follow **in the
  caller's statement order** (`OpModel.ordered`), its parameters bound to the
  call's arguments (evaluated in the caller's frame) and its **own `msg.sender`
  bound to the calling contract** -- the substitution order is load-bearing (the
  other order made `token.transfer(msg.sender, x)` pay the caller to itself). An
  unlinked receiver, a `delegatecall`, a gated call whose callee does not return a
  literal `true`, or a callee that itself calls stays a **named gap**.
  (5) The **caller's own statements are namespaced too**: `OpModel.ordered` holds
  the *raw* effects, so rebuilding an inlined operation from it wrote a bare
  `balanceOf` that no composed relation reads (a false negative, found by
  replaying a witness the concrete certifier already had); argument nodes are
  evaluated in the caller's frame, so `address(this)` in an argument is the
  calling contract rather than a phantom `Var('this')` key.
  (6) A **string-valued parameter** is expanded over the model's own declared
  domain (`OpSpec.param_domain`) -- the alphabet the concrete certifier
  enumerates, never a guessed address -- and the relation's key set is that same
  domain, so a write to a key outside a sum cannot invent a witness.
  (7) The two table families are now **bridged**: `role-authorization:<table>`
  (one goal per cell that was not a member at deployment) and
  `unique-binding:<fwd>-<rev>` (one goal per `(holder, handle)` clash), searched
  **one conjunction at a time** (`Bridged.goals`) because a table violation is a
  disjunction of cells and the linear solver decides a conjunction. A `SAT` is
  still accepted only after a **replay** on the concrete target, so an
  approximation can only miss.
  Speed is part of the fix: the decision is **memoised** (a pure function of the
  conjunction and the domain, and a guard-failed branch revisits the parent's
  conjunction for every operation), an operation that **moved no state** skips
  the invariant check, and a node reached twice with the same
  (state, constraints) at the same depth is walked once (`ExecResult.deduped`).
  Measured on `tests/fixtures/solvency`: **875 -> 6 000 paths/s** (~7x; 80 504
  paths in 92 s before, 518 234 in 87 s after). The **z3 backend now translates a
  mapping read at a concrete key** (`Index` -> `Int("base[key]")`, the same name
  `concretize_indices` produces); refusing it made `--smt` unusable on contract
  code, where every read is a mapping read. On this fixture the builtin solver is
  about twice as fast, so z3 is a *decidability* lever, not a speed one --
  `assure bmc` runs the builtin by default and takes `--smt` to decide, and
  `--bmc-budget` (default 60 s) is the wall clock the path budget alone did not
  provide (`--source` on a real tree had no stop at all). Every "next" a miss
  prints is a command this CLI actually has. What is
  left is the **branch factor**: a composed alphabet is ~33 branches/step, so a
  three-step witness costs ~40 000 paths inside the cone -- the pipeline's
  concrete certifier is the instrument that finds it (`REPRODUCED` at depth 3),
  and the bridge is the instrument for the deep gated path the certifier cannot
  reach (`tests/test_bmc.py`, 13 steps at depth 13, `UNSAT` at depth 6).
  Measured on the three shapes: `tests/fixtures/roles` bridges
  `RoleVault:role-authorization:hasRole`, `tests/fixtures/registry` bridges
  `IdentityRegistry:unique-binding:identities-owners` (both were **UNSUPPORTED**),
  and `tests/fixtures/solvency` bridges the composed
  `VulnerableBank:solvency:balanceOf-SolvencyToken` with
  `inlined: VulnerableBank.deposit, VulnerableBank.withdraw, ...` -- it was
  `UNSUPPORTED` ("the layer does not follow calls"). A miss still names its bound
  (the path budget at that depth), and `--source` with no `--contract` now
  composes the whole tree, because the first contract in file order is not the
  tree and a single contract cannot see a call edge.
  Acceptance bar: `tests/test_source_bmc_tables.py`.

- **A deep witness is solved, not enumerated** (`blackheart/assurance/bmc.py`,
  `assure bmc --spec FILE --depth N`). The certifier's cost is
  `branching ** depth`, so a twelve-step bug is out of reach at depth six however
  large the budget. `assure bmc` runs the existing symbolic executor
  (`symbolic/executor.execute`, Z3 when installed) at a deeper bound over a
  declarative JSON spec and returns one verdict: `SAT` with a witness (a
  re-evaluated concrete assignment), `TRUNCATED` (the path budget stopped it -- a
  next action, never a negative), `UNKNOWN` (an undecided guard, never safe) or
  `UNSAT` with the bound printed ("no counterexample within depth N", a bounded
  claim). Measured: a 13-step gated drain is found at depth 13 in 26 paths and is
  `UNSAT` at depth 6; the guarded twin has no witness. Acceptance bar:
  `tests/test_bmc.py`.
  **`assure bmc --source PATH [--contract C] --depth N`** bridges a source
  target's derived **conservation** invariant (`sum(<ledger>) == <total>`) to the
  same `Expr` over the actors' concrete ledger keys, runs the solver deeper, and
  **replays** every symbolic witness on the concrete `SynthesizedTarget`; a
  witness is accepted only when the concrete predicate breaks on the replayed
  sequence, so an approximate relation can only miss (never a false positive).
  Measured on a source fixture: a 13-step break is found and replayed at depth 13
  and not at depth 6, and the guarded twin (which also raises the total) does not
  **A two-level mapping read is one slot, and a witness carries its variant.**
  Three defects made a token flow the certifier replays read as *undecided* in the
  bridge. (1) `subst` rebuilt an `Index` with its first key only, so
  `allowance[from][spender]` resolved to `allowance[from]` -- a variable that does
  not exist -- and every `transferFrom`-gated path could only answer `UNKNOWN`.
  (2) `written_names` read `m[msg.sender][key]` as the *bare mapping name*, so the
  slicer merged every `approve` variant into the first one and kept the wrong
  spender; it now names one concrete slot per actor (the same rule the cone
  already used for `mapping[msg.sender]`), and the influence cone and the slicer
  share that one rule instead of each carrying its own copy. (3) A witness carried
  only numeric parameters, so the replay re-ran a *lookalike* variant and reported
  "the witness did not break the concrete invariant"; `SymOp.bindings` now travels
  with each step (`approve(spender=VulnerableBank)`), which is what the replay
  needs to run the operation that was decided. Measured on
  `tests/fixtures/solvency`: `assure bmc --source … --depth 3` went from
  `TRUNCATED`/`UNKNOWN` to **SAT** with the replayed witness
  `approve(spender=VulnerableBank, amount=1) -> deposit(1) -> withdraw(1)`, and
  `--contract VulnerableBank` (which alone derives no relation) now **composes once
  on the miss** and names the widening instead of answering `UNSUPPORTED`.
  Acceptance bars: `tests/test_source_bmc.py`
  (`test_a_two_level_mapping_read_keeps_its_second_key`,
  `test_a_sender_keyed_two_level_write_names_the_slot_it_can_hit`,
  `test_the_bridge_decides_the_token_flow_the_certifier_replays`,
  `test_a_narrowed_contract_composes_once_instead_of_reading_as_empty`).
  replay. Acceptance bar: `tests/test_source_bmc.py`. The honest limit:
  only the sum family is bridged (any other invariant is `UNSUPPORTED`, never
  guessed), and the in-`pipeline` auto-escalation on truncation is a follow-up --
  the bridge itself is this command.

**Delivery** (`docs/DELIVERY.md`): `adversary prove` states the negative as a
bounded theorem with its alphabet and actor capability, and only an exhaustive
certificate with an empty reproducible witness set may say `NO ATTACK`; the next
bound refutes it with the sequence, which is the point of a bound.
`repro write|verify` records the exact argv (no shell), the SHA-256 of every
input and the environment, and re-checks them: `REPRODUCED` / `MISMATCH` naming
the change / `UNAVAILABLE` when the tool is absent. `financial incentives`
prices every declared deviation through the market sandbox and names a
`PROFITABLE DEVIATION` with its net; an unpriced asset is `INCOMPLETE`, never
"unprofitable". None of the three is a finding: a theorem is about the model, an
artifact proves the reproduction re-runs, and a profitable deviation is priced
on a model.

Acceptance bars: `tests/test_abstract.py`, `tests/test_mathref_prove.py`,
`tests/test_statement_audit.py`, `tests/test_lean_emit.py`,
`tests/test_state_proofs.py`, `tests/test_adversary_theorem.py`,
`tests/test_repro_artifact.py`, `tests/test_incentives.py`.

## The same quantity kept twice is an attack surface

`blackheart/invariants/accounting_targets.py`, `blackheart differential --target
ledger-desync`. A pool total and a per-account ledger diverge when an aggregate
update clamps (`x > y ? x - y : 0`), skips, or is swallowed (try/catch, an error
code, a partial `commit()`) instead of reverting, and a rate derived from the
total then explodes: 100 tsTON became ~2.2M of collateral and ~$1.21M was
borrowed out of EVAA's Main Pool in December 2026 with no admin key and every
oracle honest. The guarded twin restores atomic ledger updates, a health check
on withdrawal and a rate ceiling. The pair is `ledger-desync` /
`ledger-desync-guarded`, registered and in `DIFFERENTIAL_PAIRS`, mapped to
`accounting-manipulation` (`coverage.KIND_NOTE["ledger-desync"]`), named by the
`evaa-2026-ledger-desync` catalogue entry and by two source rules
(`sol-silent-aggregate-update`, `sol-uncapped-utilisation-rate`), carried by
`doctrine.LEDGER_DESYNC_DOCTRINE`/`LEDGER_DESYNC_QUESTIONS` (rendered in the
doctrine, the document and every role prompt) and by `skills/ledger-desync/`;
doc: `docs/LEDGER_DESYNC.md`.
`differential --target NAME` runs one pair, so a catalogue entry's replay hint is
a runnable command. Acceptance bar: `tests/test_ledger_desync.py`.

## A payout that manufactures the next deposit is an attack surface

`blackheart/invariants/credit_loop_targets.py`, `blackheart differential --target
credit-loop`. Relay (January 2027) was not broken into: the attacker made the
protocol send value to itself and the deposit-recognition path counted every
round trip as a fresh deposit, so the protocol's own solvers paid each one out --
~40 round trips, ~1,253 ETH against deposits nothing backed, every chain paused.
The class is that **the credit ledger accepts an event the protocol itself can
emit**, and the payout path is what emits it. Three recognition defects reach the
same loop: the protocol's own round trip (`self_transfer`), the same transfer
credited twice with no idempotency key (`reindex`), and a credit attributed to an
account that never funded it (`spoof`). The invariants are
`unpaid-receipts-cover-claims`, `payouts-never-exceed-receipts` and
`treasury-never-negative`; the guarded twin ignores self-emitted value, keys every
credit, requires a pull from the credited account and bounds a payout by real
unclaimed receipts. The pair is `credit-loop` / `credit-loop-guarded`, registered
and in `DIFFERENTIAL_PAIRS`, mapped to `accounting-manipulation` and
`unbacked-debt` (`coverage.KIND_NOTE["credit-loop"]`), named by the
`relay-2027-credit-loop` catalogue entry, by two source rules
(`sol-self-balance-credit`, `sol-receive-credits-unfunded`) and by the
`self-funded-credit-loop` manipulation primitive, so the ideation layer raises the
lead on source it has never seen (measured: top lead at 0.95 on a Relay-shaped
contract); doc: `docs/CREDIT_LOOP.md`. Measured on that contract, `pipeline
--source --manipulation` certifies **NO VIOLATION** and names both rules as
uncertified leads -- the generic derived invariants do not express
credit-coverage, so the engine says "I see the shape and cannot certify it"
rather than reading clean. Deriving that invariant from source is the named next
step. Acceptance bar: `tests/test_credit_loop.py`.

## The financial model is part of the attack surface

A contract can do exactly what its author specified and still hand an ordinary
participant more than they are entitled to, because the **arithmetic** is the
defect. Two recent incidents are the shape: Hylo (December 2025) paid for
`hyloSOL` at one exchange rate and valued it on its books at another, so a
round trip returned ~13% more than it brought and the Earn Pool depositors
covered it; Omnipair (2026) executes liquidations into the pool whose reserves
price swaps, so the mechanism moves the price it settles at and can liquidate a
position the external price never made unsafe. Neither needs a missing guard, a
stale price or a market move.

The rule is `doctrine.FINANCIAL_MODEL_DOCTRINE` (rendered in `blackheart
doctrine` and in every role prompt, with `FINANCIAL_MODEL_SHAPES`); the skill is
`skills/financial-model/`; the doc is `docs/FINANCIAL_MODEL.md`. `blackheart
financial classes|detect|stress` names the class, finds the shape in real source
(a lead, never a finding) and prices a declared model **with the market price
held constant** — extraction, who absorbs it, and that no market movement is
required. A model missing a number is `INCOMPLETE`, never assumed.

Two executable pairs carry it (`blackheart/financial/targets.py`, registered in
`invariants.registry`, mapped in `invariants/coverage.py`, named by the
`dual-valuation-loop` / `liquidation-feedback` primitives and the
`hylo-valuation-2025` / `omnipair-feedback-2026` incident entries):

- `valuation-inconsistency` / `-guarded` — one asset valued two ways; the round
  trip `deposit(10_000) -> withdraw(10_000)` breaks `single-valuation`,
  `share-price-never-falls` and `no-unpriced-extraction` (the stress calculator
  prices the same model at 1,494 bps, 14.9%, on 100k of capital for 0.87 paid
  against 1.00 booked); the twin uses one rate and holds.
- `mechanism-feedback` / `-guarded` — a liquidation that trades in the pricing
  pool; `sell(30_000) -> liquidate()` moves the pool price 1.000 -> 0.496 while
  the external price stays 1.000 and breaks
  `liquidation-does-not-move-the-price`, `solvent-position-not-liquidated` and
  `mechanism-does-not-create-the-condition` (the stress calculator prices it at
  5,499.46 extracted: the position is worth 7,100.59 at the pool's price and
  12,000.00 at the external one, and the liquidation realises 6,500.54 for
  collateral worth 12,000.00); the twin values and sells at the external price
  and holds.

Both break under random search and under the bounded-exhaustive certifier at
depth 3, with the guarded twin clean, and `financial detect` produces **0** leads
across the repository's own 30-file harness corpus — the canonical ERC-4626
inverse pair (`convertToShares` credited, `convertToAssets` paid) is one
valuation, not two, and is the regression that turned a false lead on the guarded
twin into a test. A model defect is still a lead: it becomes
a finding through the same reproduction, evidence, independent verification and
policy gate as any other, and whether it is "mechanical arbitrage" or "market
manipulation" is not the engine's call. Acceptance bar:
`tests/test_financial_model.py`.

## A numeric defect is invisible to a state machine, and a state read is an input

`pipeline --source --math` runs the exact-rational differential (`blackheart/mathref`)
as a stage, because a rounding direction is a property of the numbers and no
search over operations can express it. The invariant is derived from the ERC-4626
rounding table (`mathref/derive.py`: conversions down, charges up) and applied
only to a division-bearing result in a conversion-named function; the reference is
the **plain ratio**, never the code's own expression, because the code *is* the
rounding -- `(a*s + t - 1) / t` is exact on both sides, so a bias inside the
formula is only visible against `a*s / t`. Two silent failures were fixed on the
way to making it fire on real source: a name the model could not bind in the
`return` passed extraction and raised inside `run_math` (a crash read as a gap),
and `totalAssets()` -- a live `balanceOf` read -- was inlined as a helper that
raised. Both are now **swept inputs**: a state variable the body reads, and a
zero-argument function the model cannot compute, join the grid under their own
names, and the provenance prints `state swept as input`. Assuming zero would
invent a value. A witness is a lead (`CERTIFIED_LEAD` with the invariant named),
never a finding, and never outranks `BLOCKED`. Measured on
`tests/fixtures/math_rounding`: the rounding-up vault is `CERTIFIED_LEAD` (8
witnesses, first `assets=1, totalSupply=1, totalAssets=2` -> `1` against exact
`1/2`), the twin that truncates is `NO_WITNESS` over 371 inputs and
`NO_VIOLATION`; the real `harnesses/erc4626` vault sweeps 814 inputs across two
conversion functions. Acceptance bar: `tests/test_math_pipeline.py`.

## A delegation slot is a trust root, and `sstore` writes the variable it names

An `assembly { sstore(implementation.slot, next) }` is a state write, not a
blank wall: `synthesize` models it when the slot is a **named** state variable
(a literal slot, or a block that also holds a `call`, still refuses), which is
how every proxy stores its implementation. A contract that *delegates* through a
slot it also writes (`implementation.delegatecall(...)`,
`delegatecall(gas(), sload(implementation.slot), ...)`) derives
`authorization:<slot>` as a second trust root, expected to hold the value the
reset state carries, so an **unguarded proxy `upgrade()` is `CERTIFIED` critical
with the guarded twin clean** and a plugin registry that never delegates through
the slot it writes derives nothing. A vendored tree's `src/` also compiles with
the project's own remappings when its config sits *above* it (the Twyne Aave
wrapper's own remappings file under `vendor/`), and a solc run that produces no artifact now
returns `INCOMPLETE` instead of raising `UnboundLocalError`. Acceptance bars:
`tests/test_model_failclosed.py`, `tests/test_synthesize.py`,
`tests/test_ingest_compile.py`.

## Three blind spots this round: a signed division, a solver loop, and a proxy's calldata

Three classes were invisible for a structural reason, not a parsing one, and each
now has a vulnerable/guarded pair whose guarded twin stays clean.

- **Signed arithmetic was unsigned.** The exact-rational differential executed
  every integer as non-negative, so an `int256` division that truncates toward
  zero was invisible: `-7 / 2` is `-3` in Solidity and `-4` under a floor. The
  model now carries `signed` -- set **only** when every integer in the contract
  is `int`/`intN`, because pairing a signed parameter with an invented
  non-negative grid reports a witness for a value the code cannot hold -- and the
  sweep covers both signs. `tests/fixtures/math_signed` (a truncating twin and a
  floor twin), `tests/test_math_numeric_classes.py`.
- **A solver loop read as unmodelled.** A single-assignment self-referential
  iterate (`k = k + 1` under a bound) now derives a claim the exact reference can
  falsify, so an iteration that stops one step early is a witness rather than a
  gap (`SOLVER_NAMES`, `derived_for`; `tests/fixtures/math_solver`).
- **A proxy's delegatecall had no name to resolve.** The slot is an `address`,
  so the *name* names nothing and the edge stayed unresolved -- every proxy was
  permanently `INCOMPLETE`, including a correctly guarded one. The **calldata**
  names the target (`abi.encodeCall(Logic.setValue, ...)` on both fronts,
  `abi.encodeWithSignature` on the AST front), and exactly one in-tree contract
  exposing that entry point resolves; two candidates stay a named gap
  (`_delegate_by_interface`; `tests/test_proxy_trust_root.py`).

And one bound that made the unattended chain hang: **the search budget was a
sequence count, but each sequence costs a step per alphabet symbol.** A
200-contract tree ran >10 minutes with no output. `_scaled_sequence_budget` caps
*applications* (4,000,000), the portfolio takes the same scaled budget and a
wall clock, the composition names the contracts its root cap left out, and
`recruit run` carries a default `--time-budget`. Measured: 10.8 s, verdict
`INCOMPLETE` naming both bounds (`tests/test_protocol_termination.py`).

## Three lessons, applied

Three field reports shaped the last capability round. Each became code with an
acceptance bar; none added a search engine.

1. **Each chain has its own bug types; business logic is the same everywhere; the
   product is the critical.** `blackheart/chains/matrix.py` (`blackheart
   chain-matrix`) holds a per-chain primitive table (EVM delegatecall /
   `tx.origin` / `ecrecover`; Solana `AccountInfo` owner, signer, arbitrary CPI;
   TON `recv_internal` sender, unchecked `load_data`; Cosmos `MsgServer` signer,
   unbounded iterator; Aptos `public entry fun` signer, copyable capability; Sui
   entry sender, caller-supplied object id; Stellar `require_auth`, storage TTL,
   `env.invoker()`). It reports a **compound** lead when a chain primitive and a
   value-moving business flag appear in the same file. Same-file co-occurrence is
   not proof they share a path, and the report says so. Acceptance bar:
   `tests/test_chain_matrix.py`.
2. **Post-quantum risk is the migration code, not the quantum computer.** Three
   new executable pairs in `blackheart/invariants/pq_targets.py` (a signature
   replayed across a key rotation, a legacy key binding a PQ key with no
   authorization or proof of possession, a verifier with no domain/algorithm
   binding), each mapped to an existing objective category so the ledger stays
   `30/30`. `blackheart/pqc/migration.py` (`blackheart pqc scan`) finds those
   shapes in real source and names the model to run; only files mentioning a PQ
   primitive are in scope and skips are counted. Acceptance bars:
   `tests/test_pqc.py`, `tests/test_pq_migration.py`; doc `docs/PQC.md`.
3. **A model is a generator, not a verifier.** `blackheart/review/logic.py`
   (`blackheart logic-review`) reads source with no hint, no spec and no oracle
   and proposes only falsifiable leads that cite a file actually sent, an
   objective category and a real disproof. A hallucinated path is rejected with
   the reason kept; an unreachable model is `UNAVAILABLE`; an empty reply is
   `NO_HYPOTHESES` and never "clean". What proves a lead is still the stateful
   search, the certifier and the independent verifier. Acceptance bar:
   `tests/test_logic_review.py`.

## Staying on top

Three field notes turned into a loop rather than three more engines: *find new
lessons online regularly*, *learn from past exploits and implement them*, *form
new ways in*, and *digest a whole codebase and try to make it misbehave*.

`blackheart lessons` composes what exists -- the tactic corpus, the chain matrix,
the class ledger and the stateful search -- and adds no search engine.

- **The class ledger is reconciled against a live corpus, and a class it cannot
  place is a gap.** `blackheart taxonomy --reconcile` (`blackheart/taxonomy/feed.py`)
  maps every technique a public incident feed names onto the ledger's own rows:
  `PLACED` on a row of any status (a row that says "not opened" is a statement,
  not a silence), `DECLARED` when a row declares its out-of-scope kind, else
  `MISSING_CLASS` with exit 2. The snapshot
  `blackheart/taxonomy/data/incidents_techniques.json` ships in the package and is
  what `doctor` and CI enforce offline. Measured: 79 techniques, 72 placed, 7
  declared, 0 missing. It found nine out-of-scope classes the corpus names most but
  no row declared (private key / hot wallet / deployer / validator / session key
  compromise, weak key generation, DNS-frontend-CDN-database-supply-chain-malware
  compromise, phishing, rug/backdoor, a bot's own strategy, compiler
  miscompilation), four vocabulary gaps, and one technique with no row. The rule is
  `doctrine.CLASS_LEDGER_DOCTRINE`, rendered into every role prompt; `lessons daily`
  carries the missing-class half. Acceptance bar: `tests/test_taxonomy_feed.py`.
- **A shape the model cannot read is a hand-off, not a footnote.**
  `blackheart/escalation.py` maps every construct `model_gap.classify_statement`
  can emit to the reader that covers it — an engine the verified toolchain
  documents for that stack (Slither/Wake/Halmos/Echidna/Medusa, run through the
  existing compatibility gate by `engines.stage.run_engine_stage`) or a front end
  the repository already has (the solc AST, the protocol composition, the Vyper
  reader). `model-gaps` plans it on every run, so no operator is told
  "unmodelled" without the remedy; `--escalate [--install]` installs what can be
  installed through the pinned installers and runs the rest; `doctor` fails if a
  construct has no remedy at all, and the test reads the classifier's own `return`
  literals from its AST so the map cannot fall behind it. The remedies are
  intersected with `toolchain.registry`, so a Vyper tree is never handed a
  Solidity-only engine (Vyper: Slither + the AST/Vyper readers). Trying is not
  closing: an engine that ran and found nothing is not clean, and the construct
  stays a gap until a model covers the shape. The rule is
  `doctrine.ESCALATION_DOCTRINE`, rendered into the doctrine and every role
  prompt. Acceptance bar: `tests/test_escalation.py`; see `docs/ESCALATION.md`.
  Measured on the live Curve tree (Vyper, 205/261 functions): 12 constructs
  planned; Slither installed by `engines bootstrap`, admitted by a real record and
  invoked, reporting `PARTIAL` with 0 leads — the honest wall, never a clean
  result.

- **`lessons daily`** is the one command an operator runs every day: it composes
  `sync` (ingest the feeds, map each lesson to a model) and `backlog` (the
  learned mechanisms with no model, as implementation tasks) and prints what to
  build next. An unreadable feed is `SOURCE_UNAVAILABLE` (exit 2), never
  "nothing new"; it adds no engine and never probes a target. Measured live:
  169 lessons ingested, 117 usable, 52 need a model, 2 build tasks.
- **`lessons sync`** reads the built-in feeds and any operator feed (`--feed URL`
  or `~/.blackheart/feeds.json`), merges by content fingerprint, and maps each
  lesson to a modelled class. The chain vocabulary in `tactics/extract.py` now
  maps non-EVM mechanisms (missing signer, account owner, arbitrary CPI, storage
  TTL, copyable capability), so a Solana/TON/Move/Sui/Stellar lesson is usable
  instead of silently dropped. A feed must be https and credential-free; an
  unreadable feed exits 2.
- **`lessons digest`** inventories a tree: languages, attributed chains,
  value-moving sinks, the gates in front of them, and the chain matrix's verdict.
  An unattributed file is counted, never guessed. All seven chains have a sink
  table; the walk prunes vendored trees, follows no symlinked directory and
  reports directories it could not enter (a partial walk is not a digest).
- **`lessons plan`** ranks conjectures from compounds, matched tactics and
  **undeclared class pairs** (two classes in one file that the declared
  composition table does not chain -- the engine formulating a new way in, and
  labelled a conjecture because the pairing has no evidence). Each names the
  registered model pair that can falsify it. `--execute` runs that pair in the
  self-test context and reports `MODEL_FIRES` / `MODEL_SILENT` /
  `MODEL_UNGUARDED` / `UNMODELLED`. A firing model proves the model, not the
  target. Matching reads each file once (not once per tactic), covers Move and
  TON sources, and prints `coverage: read N of M code files`; a truncated match
  says so and never reads as "nothing here".
- **`lessons reach`** joins each conjecture to the dataflow pass and labels it
  `REACHABLE` / `GATED` / `UNREACHABLE` / `UNSUPPORTED`. EVM is SSA; Solana, TON,
  Move and Stellar are a labelled source-level approximation (function boundary,
  entry visibility, gate tokens, and whether the sink line carries a
  caller-controlled name). `UNSUPPORTED` is not clean.
- **`lessons certify`** turns a compound lead into `chain:class:model` and runs
  the bounded certifier over the model and its guarded twin:
  `CERTIFIED_BREAK` / `CERTIFIED_SAFE` / `INCOMPLETE` / `MODEL_UNSOUND`. A
  certificate is about the model pair, never the target.
- **`lessons scaffold`** writes the failing-first test for a backlog entry, and
  `backlog --scaffolded DIR` skips what already has one.
- **`lessons incidents`** is the class ledger measured against reality: it reads
  DeFiLlama's keyless `/hacks` JSON (~1.4k dated records with a `technique`) and
  gives **every** technique one of four dispositions -- `MODELLED`,
  `VOCABULARY_GAP` (contract-shaped, words missing: a signal-table fix, not a
  model), `NOT_A_CONTRACT_MODEL` (a stolen key, a phishing page, a hijacked DNS,
  a supply-chain or compiler compromise: declared and counted, never silently
  dropped) and `UNCLASSIFIED` (**exit 2**: the engine cannot say whether it lacks
  the words or the class is out of scope). The class comes from the technique and
  the incident's own description through the tactic vocabulary, and the off-chain
  list is consulted first -- "key leaked via infrastructure" contains "leak" and
  would otherwise be filed as source disclosure. Measured live (2026-12-21):
  1,434 incidents, 79 techniques, 982 on 52 modelled techniques, 366 on 27
  declared out-of-scope classes, **0 unclassified**. It adds no engine and probes
  no target: an incident is a lead about the taxonomy, never a finding. Two
  results: the vocabulary now names share accounting, swap logic, arithmetic
  error, approval abuse, forged proof, malicious proposal, donation attacks,
  deposit logic, risk parameters and caller impersonation; and the largest
  in-scope shape (`Missing Input Validation` / `Risk Parameter Abuse`) became the
  executable pair `param-unvalidated` -- a risk parameter accepted with no bound,
  consumed by an operation that assumes it, breaking
  `debt-covered-by-collateral` on the vulnerable twin and holding on the guarded
  one. Acceptance bar: `tests/test_incident_classes.py`; see `docs/LESSONS.md`.
- **`lessons backlog`** turns a learned mechanism with no model into an
  implementation task (file, `Target` shape, guarded twin, registry line,
  coverage mapping, acceptance bar). A learned *name* with no mechanism is not a
  task. The engine never generates a model: a generated model is a fake model.

Acceptance bar: `tests/test_lessons.py`; doc `docs/LESSONS.md`.


## Web application work (`web-probe`, `web-crawl`, `web-scan`)

The web layer turns a static web lead into a reproducible observation and gives
that observation a finding record the same gate accepts for a contract. It adds
no engine: every step is a bounded request through the central authorization gate,
or a real tool whose own output is parsed. `docs/WEB.md` is the reference; the
load-bearing rules are:

- **Every request passes `authz.assert_authorized` before it is sent.** A private
  or loopback destination needs `--allow-private` (a local fixture, never a live
  target), and requests are paced through the noise governor with
  `--noise-profile`. A same-origin path derived from the authorized base is
  covered by that base, exactly as the crawler already treats it; another origin
  must be authorized in its own right.
- **Eight read-only families** -- reflected XSS, open redirect, CORS with
  credentials, SQL injection, SSRF, exposed sensitive files, host-header
  injection, missing CSRF protection -- and **three opted-in active probes**
  (`--active`): one stored payload submitted and read back, one object read by a
  second identity or unauthenticated (a marker is required, or no conclusion is
  drawn), and one GraphQL introspection query.
- **A 200 is never a disclosure.** `exposed-files` requires the file's own content
  signature, because a single-page app answers 200 for every path. A family that
  observes nothing returns a negative result with the status it saw.
- **`web-scan` is the composition that was missing**: crawl the origin (links,
  forms, query parameters, JS API paths, optional Playwright capture), then drive
  httpx, nuclei, dalfox, sqlmap, katana, wafw00f, arjun, ffuf, gobuster and
  gitleaks on what it found, parsing each tool's own output. A tool that needs a
  wordlist and did not get one is `SKIPPED` with its reason; a missing binary is
  `unavailable`, never clean.
- **A web finding carries a *web service truth* record** (`kind: web`, status
  `WEB_SERVICE_VERIFIED`, URL, method, response status, body SHA-256, observation
  time, evidence id). It is the analogue of a deployment binding, and
  `validate_target_truth` dispatches on `kind` so a web record is never accepted
  as a contract binding or the reverse. Confirmation still needs evidence and an
  independent review; `--record` refuses a lead with no evidence id.
- A probe result, a tool finding and a rule flag are **leads, never findings**.
  Acceptance bars: `tests/test_web_probe.py`, `tests/test_web_probe_extra.py`,
  `tests/test_web_active.py`, `tests/test_web_record.py`, `tests/test_web_scan.py`,
  `tests/test_scan_web_app.py`.
- **`web3` analyses a dApp frontend's transaction and signature construction** —
  the class where an attacker alters what a connected wallet signs. It reads
  JS/TS/HTML and flags a transaction whose `to`/`data`/`value` is derived from an
  untrusted source (`tx-construction` -- a real data path, traced through the
  file's assignments and across modules (a tainted export taints the importer's
  binding); a file that reads untrusted input but has no path to the call is a
  lower-severity `tx-construction-coarse`), `eth_sign`
  (`signature-raw-hash`), a `signTypedData`
  domain without `chainId`/`verifyingContract` (`signature-domain`), an unbounded
  approval (`approval-unbounded`), and an approval whose spender is a variable
  (`approval-spender-variable`). Comments are blanked before matching, so a
  commented-out `eth_sign` is not a lead. A lead is never a finding and
  `NO_LEADS` is "no lead in the read surface", never "safe"; the guarded twin (a
  dApp with literal `to`/`data`, a pinned domain and an exact approval) must stay
  clean. `blackheart web3 <path> [--json] [--record]` (a lead, never a finding;
  `--record` writes each lead as an `UNCONFIRMED` findings record with a
  content-derived id), and `blackheart drive <path>
  --frontend <frontend-tree>` runs the same analysis as the driver's ideate
  stage, so a run that models a dApp's contracts also surfaces the frontend
  leads in the same operator log (`DriveResult.web3_leads`, rendered under
  "## frontend leads"). Acceptance bar: `tests/test_web3.py`.

## Copied from ARTEX (operational depth)

These were adapted from the ARTEX autonomous-pentest platform. Each is a small,
stdlib-only module with its own acceptance bar; none adds a search engine.

- **`blackheart retest`** (`blackheart/retest.py`) — re-runs a finding's own
  reproduction command and records `still-reproducible` / `fixed` /
  `cannot-confirm` on the finding's `retest_result` (section I). A fix never
  rewrites the finding's verdict. Exit 0/1/2 = fixed / still-reproducible /
  cannot-confirm. Acceptance bar: `tests/test_retest.py`.
- **`blackheart graph`** (`blackheart/graph.py`) — the dual research graph: an
  *asset graph* (root_domain → subdomain → service → endpoint → contract →
  component, deduplicated) and an *exploration graph* (goal → intent → fact →
  finding → hint, with `spawns/derived_from/yields/proves` edges), joined by
  anchors. `graph coverage` reports tested/untested assets (the coverage
  denominator); `graph lineage N` walks a finding back to its goal. SQLite,
  autocommit. Acceptance bar: `tests/test_graph.py`.
- **`Budget`** (`blackheart/budget.py`) — token/turn caps with a wrap-up reserve;
  `can_start` refuses work the remaining budget cannot cover. Acceptance bar:
  `tests/test_budget.py`.
- **`NoiseGovernor`** (`blackheart/noise.py`) — per-host rate/burst/in-flight/
  jitter/backoff (429/503) pacing; the enforcement of the "no DoS" rule. Clock
  and sleep are injectable. Acceptance bar: `tests/test_noise.py`.
- **`frame_untrusted`** (`blackheart/untrusted.py`) — nonce-tagged framing of
  tool output as data, not instructions; the prompt-injection boundary for any
  tool result. Acceptance bar: `tests/test_untrusted.py`.

- **`blackheart export`** (`blackheart/exportverify.py`) — a tamper-evident,
  stdlib-only export of a findings bundle a recipient verifies **without**
  BLACKHEART, its stores or the network: every evidence SHA-256 must match the
  manifest, an optional chained-log head must re-hash from `GENESIS`, and the
  archive SHA-256 is compared with an independently supplied pin. A pin without
  an independent hash is **`absent`, never `matched`**; a `PASS` covers the
  bindings **present**, not the ones left out. Ported from ARTEX's
  `evidence/exportverify`. Acceptance bar: `tests/test_exportverify.py`; see
  `docs/EXPORT.md`.

- **`blackheart oob`** (`blackheart/oob.py`) — a task-scoped, HMAC-bound
  out-of-band callback allocator for blind SSRF/XSS: a token bound to one task
  proves the target reached it and cannot be read across tasks. The listener is
  opt-in (no port unless started), bounded (1024 probes, 128/task, 256
  interactions), and discards the callback body. Ported from ARTEX's `oob`.
  Acceptance bar: `tests/test_oob.py`; see `docs/OOB.md`.

Copying is not attestation: each module keeps its own limits (the retester runs
the operator's command, the graph asserts no vulnerability, the governor paces
only the requests routed through it).

**Where they are wired** (so they are not decorative):

- **Budget** -> `ModelRouter.complete` / `complete_with` (the reviewer and
  `blackheart models` paths): a call is refused once the budget is inside its
  wrap-up reserve, and each real call charges its tokens and one turn. Configure
  with `--budget-tokens/--budget-turns` on `models` and `closure review`, or
  `BLACKHEART_BUDGET_TOKENS` / `BLACKHEART_BUDGET_TURNS` for every router.
  `blackheart.hypothesis.llm.propose` charges the same budget.
- **Untrusted framing** -> `hypothesis.llm.build_prompt` frames the source
  excerpts as a nonce-tagged untrusted block, and `reviewer.independent_review`
  frames the review material (with a data-not-instructions system note).
- **Noise governor** -> `statespace.runtime.http_adapter.HttpExecutionAdapter`
  paces every live request through `acquire(host)`; `build_http_target` enables
  it when `BLACKHEART_NOISE_PROFILE` is set (`quiet` / `balanced` / `aggressive`).

Acceptance bar: `tests/test_research_wiring.py`.

- **Depth is measured per chain, and a gap closes itself under the operator's word.**
  `blackheart depth-scan <tree>` (`blackheart/depth.py`) reports, for every chain
  the tree carries production code in, the deepest layer BLACKHEART can actually
  run on it -- `DEEP` (an executable model), `REPRO_ONLY` (a spec replay), or
  `LEADS_ONLY` (a rule pack) -- and exits 2 when any chain is shallow, because a
  clean scan over a chain with no model is not a secure program. A tier is
  capability, not coverage: `funnel` and `model-gaps` still measure how much of a
  given tree the model read. `blackheart selfimprove <tree> [--apply
  --authorized-by NAME]` (`blackheart/selfimprove.py`) closes what the scan finds:
  it installs each detected chain's missing tools through the repository's own
  pinned recipes (success is re-resolution, never an exit code), scaffolds
  `skills/<lang>-review/SKILL.md` and a skipped acceptance bar for every shallow
  chain, appends the gap to a backlog, and records every action in a hash-chained
  ledger. The operator's word is the only gate -- and the one class the toolchain
  otherwise holds back (a remote installer pipe) needs the same word plus
  `--allow-remote-installer`, recorded as its own consent event. It never runs
  git, never touches a target, and never raises a tier: a scaffold is a plan.
  Docs: `docs/DEPTH_SCAN.md`, `docs/SELFIMPROVE.md`; acceptance bars:
  `tests/test_depth_scan.py`, `tests/test_selfimprove.py`.

- **Cairo and Move carry the shared ledger model, so no code language is
  repro-only.** `ingest/ledger_synth.py` gained two dialects: a Move
  `module`/`public entry fun` and a Cairo `#[starknet::contract] mod`/`fn` are
  normalised into the same statement grammar the JS/Python token models use
  (`signer::address_of` and `get_caller_address()` become the actor,
  `table::borrow_mut` aliases and `self.balances.read/write` become
  `balances[k]`, `assert!`/`assert` becomes a guard), and the same
  `TokenTarget` asserts `conservation` and `supply-authorization`. Two rules are
  per-chain and load-bearing: amounts are **unsigned** (a subtraction below zero
  aborts, so a plain `withdraw` is not a `non-negative` violation -- the JS/Python
  models are signed on purpose and stay that way), and a value-named function
  whose body moves value only through a framework call (`coin::mint_to`) is a
  **named** `UNMODELLED` gap, never a silent drop. Measured:
  `hunt --source tests/fixtures/move_ledger/vulnerable` reproduces
  `supply-authorization` (3 certified witnesses, refused as a finding without a
  control/scope), both guarded twins hold, and `depth-scan` answers `DEEP` for
  both chains. Acceptance bar: `tests/test_move_cairo_model.py`.

## A recall claim needs a denominator: the bug factory

`blackheart bugfactory --source PATH [--contract NAME] [--emit DIR]`
(`blackheart/bugfactory/`) creates bugs in a tree the engine has ingested and
measures whether it catches them. It derives the model, mutates the source once
per catalogue entry (ten classes, each mapped to an objective category, validated
at import), and certifies every mutant with the same engine that grades a real
target. `--emit DIR` writes each generated contract as
`<Contract>__<entry>.sol`, labelled deliberately vulnerable — the "create bugs
for any ingested contract" half, compilable and usable by an engine, a suite or a
training set. It adds no search engine.

The statuses are not interchangeable, because they name different repairs:
`CAUGHT` (the predicted family fired), `MISSED` (the model changed, the search
ran, nothing fired — a search/oracle gap), `MISSED_UNMODELLED` (the derived
model is *identical*, so the statement was never modelled — a model gap),
`NOT_APPLICABLE` (the shape is not in this tree) and `UNEVALUATED` (the run
truncated at its bound). Four rules are load-bearing: the unmutated tree must be
clean first or the run is `BLOCKED` (a mutant result could not be attributed); a
truncated clean is never counted as a miss or a catch; a mutation that creates no
bug on the tree's own pragma is `NOT_APPLICABLE` rather than a false accusation;
and a named contract the tree does not declare is refused instead of mutating
whichever file sorts first. An entry with no expected family is an *admitted
survivor*: the report says "no invariant expresses this class" instead of
inventing a defect.

Two measured results shaped it. First, `drop-supply-cap` was `MISSED` on a tree
that derived `cap:totalSupply-cap`, because the parameter domain topped out at
100 while the cap was 1000 — no sequence could cross the threshold; the repair is
`_threshold_scales` in the synthesiser (the cap's own neighbours, derived from the
seeded state, offered only when that invariant exists), and the mutant is now
`CAUGHT`. Second, the canonical checks-effects reorder (`call{value:}` before the
debit) is caught **on `^0.7.6`** at depth 3 (`ether:solvency:balanceOf`), because
the second debit wraps; on `^0.8.20` the same reorder is not exploitable with a
per-actor ledger (the second debit underflows and reverts), so the engine is
correctly silent and the entry is `NOT_APPLICABLE` by design. Scoring the `^0.8`
shape would accuse a correct model of missing a bug that is not there, and
`payable(x).transfer(v)` is absent for the same reason (2300 gas, not
re-entrant). Acceptance bar: `tests/test_bugfactory.py`; see
`docs/BUGFACTORY.md`.

## The brain: decide, learn, invent

The organs existed; the part that *chooses* between them did not.
`blackheart/brain/` (`blackheart brain
{think,invent,calibrate,status,ledger,inventory}`) adds no search of its own — it
adds judgement, in seven pieces, each read from a module that ran:

- **`Belief.observe(source)`** reads the model (`derive_model_target`, the same one
  `drive`/`hunt`/`pipeline` use), the coverage ledger, the invariants it derived,
  the scanner leads, and derives a **structural signature** (language,
  completeness, invariant families, operation bucket, gap constructs — never a
  hash of the source). `Belief.from_model(target)` does the same for a target that
  is already built (a registered model), under **both** model protocols
  (`op_models()` on a source model, `ops()` on the invariant engine's `Target`).
  A tree with no model raises `BeliefUnavailable`; it never returns an empty
  belief that would read as clean.
- **A family is read in both spellings.** An invariant id is
  `<family>:<detail>` (the registry's own models) or
  `<contract>:<family>:<detail>` (a source model, whose state is per contract), so
  `belief.family_of` takes the first segment that *is* a family — never `parts[1]`,
  which reads `VulnerableBank` as the family and silently made every value engine
  refuse a value model.
- **`OutcomeLedger`** appends one hash-chained row per engine call
  (`~/.blackheart/brain/outcomes.jsonl`, `$BLACKHEART_BRAIN_LEDGER`) and answers
  "what has this engine been worth?" with a **Beta mean shrunk toward a base
  rate**: the shape's own rate once it has three observations, else the option's
  **measured global rate** once that has three runs anywhere, else its declared
  prior. Learning therefore transfers across shapes instead of resetting at every
  new target, and the sample size travels with every decision.
- **`think()`** prices each option it can actually execute —
  `posterior x stake - cost` — runs the best one, records the outcome and
  re-plans. **Every falsifier is an option**: `certify` (bounded-exhaustive),
  `plan` (failure-directed), `relations` (undeduced relations), `metamorphic`
  (relative divergence), `flash` (atomic capital-funded bundle), `formulate`
  (eight levers, each falsified) and `bmc` (the deep SMT bridge, accepted only
  when the witness replays; bounded in **seconds** as well as paths so one option
  cannot spend the deliberation). `NOT_OPTIONS` names the six instruments that are
  **not** falsifiers — `lift` (needs a witness and a compiler: it is the follow-up
  a `relations` LEAD names), `bugfactory`, `apparatus`, `scan`, `coverage`,
  `taxonomy` — with the reason, so an exclusion is a decision, not a gap, and a
  test fails if an engine is in neither list.
- **`stake` is read, not guessed**: `1 + min(value_paths, 4) + min(asset_families,
  2)`, where the families are the value-bearing invariants and the asset/liability
  fields the **reset state** holds, classified by `value.classify_field`. The raw
  claim magnitude is reported on the belief and deliberately not multiplied in —
  one huge vault would starve every other option. It is a ranking weight, never a
  price: the value engine prices a witness and `bounty gate` decides eligibility.
- **`invent()`** mines the coverage ledger's own `gap_summary` for a construct
  that recurs and proposes the bug class no invariant expresses — with the classes
  it blinds, the family that would express it, a **skipped failing-first test
  scaffold**, and, load-bearingly, **the reader that already covers it**
  (`escalation.SHAPE_REMEDIES`): a construct an engine or front end already reads
  is work to *run* (`model-gaps --escalate`), not a model to build. It never
  appends to the registry and never declares coverage.
- **`calibrate()`** measures the priors instead of declaring them, over **two
  legs**: the repository's own registered vulnerable/guarded pairs
  (`invariants.registry.differential_pairs`, spread across the corpus) **and**
  derived source pairs (`calibrate.SOURCE_PAIRS`: a fixture tree, a named contract
  and its guarded twin, derived through `derive_model_target` the way a real
  target is). The registry models *name* their invariants
  (`no-material-attacker-profit`), so a family engine cannot act on one — the
  source leg's namespaced ids (`VulnerableConfig:authorization:...`) are what made
  `bmc` measurable at all. The prior is the hit rate on the vulnerable models
  **minus the false-positive rate on their guarded twins** (floored/capped), and
  a twin is only charged when its vulnerable counterpart actually ran, so the two
  denominators agree. The number and its provenance (both corpora, pairs, depth,
  bound, date) are written together into `brain/priors_data.py` and printed by
  `brain status`; a declared pair that no longer derives, or whose twin does not
  declare the pair's family, is **skipped with its reason**, never counted as a
  miss. Measured with `--corpus all --pairs 20` at depth 3: `certify` 0.86
  (19/20), `formulate` 0.75 (13/14), `plan` 0.44 (7/14), `flash` 0.18 (3/9),
  `bmc` 0.17 (1/4), `relations` 0.12 (6/14, 4 guarded twins flagged),
  `metamorphic` 0.05 — every option measured, none given a floor it did not earn.
  This is a calibration of the chooser on the repository's own models and
  fixtures, **not** a claim about real targets.
- **`inventory()`** derives the engine list from `semantics.SEMANTICS` — the one
  register `distinct_semantics` reads — and classifies every entry as `OPTION`
  (with its key), `ORCHESTRATOR`, `ADAPTER` (external tool behind the
  compatibility gate), `RUNTIME`, `MODEL` (a target family or the class registry:
  what the brain believes about, never what it chooses) or `INSTRUMENT` (a
  falsifier on bytecode, live HTTP or a browser DOM). `blackheart brain inventory`
  exits 2 on an unclassified name, and `check()` also fails on a phantom engine,
  an option with no engine row, a row naming a key no option carries, a runner
  that is not callable, an out-of-range prior, and a name that is an instrument in
  `NOT_OPTIONS` and an option here. The register gained the brain's own four
  choosers (`relations`, `metamorphic`, `flash`, `formulate`), which it never
  named — so a witness from one of them now carries a semantics family.
- **A witness carries the value engine's ledger.** `Observation.impact` and
  `BrainResult.impact` hold the engine's own priced counterexample (the certifier
  prices every witness with the universal value engine): `attacker_profit`,
  `victim_loss`, `protocol_loss`, `financial_impact_established`,
  `unbacked_liability`. An engine that did not price its witness reports an empty
  impact — never a zero — and `financial_impact_established: false` renders as
  `NO financial impact established`. It is still not a decision: the next action
  ends at `bounty gate`.
- **`invent --verify CONSTRUCT [--was N]`** closes the invention loop:
  `verify_construct` re-reads the model's backlog and reports `CLOSED` /
  `REDUCED` / `OPEN` / `REGRESSED`, with the classes the construct blinded and how
  many now have a modelled pair, exit 0/1/2. A construct that vanished may be
  modelled or gone from the code; the note says both and never claims coverage.

The engine boundary is not bypassed: `think` takes `--compatibility`, installs it
against a `local:<path>` identity, and without a record or an installed authority
returns `BLOCKED` naming the remedy. Do not add an option without a real runner,
a feasibility rule, a declared cost and a prior; do not add an engine to
`semantics.SEMANTICS` without classifying it in `brain/inventory.py` (a test
fails closed); do not let a status become

## When you add anything

- New attack classes, objectives, and hypotheses **must answer the question**: an
  attack that assumes privilege, or yields none of the three outcomes, is not one
  of ours.
- New skills and agents inherit the persona through the shared prompt block; do
  not re-declare it.
- Keep the persona, the question, and the doctrine in `blackheart/mindset.py` and
  `blackheart/doctrine.py` only. If you change them there, update
  `skills/attacker-mindset/SKILL.md`, `skills/operational-doctrine/SKILL.md`,
  `docs/DOCTRINE.md`, and this file so the layers never drift.
- Keep the language-aware policy in `blackheart/doctrine.py`
  (`LANGUAGE_AWARE_POLICY`) and `docs/SECURITY_TOOL_COMPATIBILITY.md` together, and
  keep the tool registry in `blackheart/toolchain/`. A new language is added to the
  registry **with** official documentation and a verification date, never assumed;
  `tests/test_tool_compatibility.py` fails if the three drift.
- Every meaningful investigation ends with a `blackheart findings` record; a
  confirmed vulnerability must carry evidence and an independent verification.
- No mission starts before the program's own documents have been read:
  `blackheart preflight --program <p> --doc <url|file> ...` builds the known-issue
  corpus, and `blackheart known-issues screen` drops the hypotheses it documents.
  A restated known issue is `VALID_NOT_PAYABLE` at the gate whatever its
  reproduction status; an empty corpus is `UNVERIFIED`, never "novel". See
  `docs/KNOWN_ISSUES.md`.
- Every submission decision goes through `blackheart bounty gate`. Do not add a
  numeric acceptance threshold anywhere — not to a report, a register, a script or
  a prompt. Eligibility comes from the program's official policy, and a candidate
  record without a verified policy snapshot is `F_NOT_ASSESSED`, never "probably
  fine". `tests/test_bounty_gate.py` fails if the gate starts reading a score.

## Measured recall (`blackheart benchmark`)

- A capability claim is worth what it scores on code the tool did not write.
  `benchmarks/historical/manifest.json` declares each case (source, pinned
  commit, the contract the incident was about, the shape of a correct witness);
  `blackheart benchmark fetch` materialises the pinned sources into the
  git-ignored `vendor/`, and `blackheart benchmark run` writes the scorecard.
- A case counts as reproduced **only** when the violated invariant names one of
  the case's `expect_contracts`. A witness elsewhere is `HIT_ELSEWHERE` and is
  not counted; a search that stopped at its budget is `BUDGET_EXHAUSTED`, never
  `NO_VIOLATION`; a patched twin (`expect_safe`) that reports a violation is not
  a pass.
- `kind: historical` and `kind: training` are reported separately. Finding a bug
  in Damn Vulnerable DeFi is not evidence of generalisation, and the scorecard
  must never let it look like it is.
- When a fix lands, re-run the benchmark and quote both numbers (before, after).
  `docs/BENCHMARK.md` carries the current baseline and the failure taxonomy that
  chose the next task. Acceptance bar: `tests/test_benchmark_corpus.py`.

## Program engagement (`blackheart engage`)

The **workflow** layer around the existing engines lives in `blackheart/engage/`
and is driven by `blackheart engage {plan,run,report}`. It names the steps a real
engagement follows (intake -> recon -> surface -> recall -> question -> candidates
-> proof -> report -> submit) and **adds no new search engine**: `run` clones a
target read-only, records a tree digest and runs the existing `scan_tree` and
`ingest`; `report` renders a `FindingRecord` into a Markdown report, a plain-text
email and a **stdlib-only PDF** (`blackheart/engage/pdf.py`, no reportlab, because
the package has no runtime dependencies). Two rules are load-bearing: a candidate
is a lead, never a finding, and the **disclosure guard** refuses to write a live
finding into a tracked, non-ignored path (the repository is public). Acceptance
bar: `tests/test_engage.py`; see `docs/ENGAGE.md`.

## Sibling access-control asymmetry (`blackheart siblings`)

Most auth bypasses are not clever: a check exists on one path and is missing on
the next. `blackheart/ingest/guard_asymmetry.py` (`blackheart siblings <path>
[--json]`) finds that shape in contracts: for each authority state slot written
by several externally-callable functions, if one writer carries a recognised
guard (`msg.sender == <slot>`, `_checkOwner`, `hasRole`/`_checkRole`, or a
signature recover) and another writer of the **same slot** does not, the
unguarded sibling is a lead -- never a finding. Authority slots only, so a
guarded `mint` beside an unguarded `transfer` is not noise. It also closes the
nested-argument guard gap: `_authorizeUpgrade(address(impl));` now resolves its
guard in `model_coverage._slot_from_body`. Acceptance bars:
`tests/test_guard_asymmetry.py`, `tests/test_uups_guard_coverage.py`; see
`docs/SIBLINGS.md`. A guard the command cannot read is **UNKNOWN, never absent**: a
guard-shaped modifier applied but declared nowhere in the tree (an unvendored
dependency) makes its writer `UNKNOWN` with the remedy named, so a correctly
guarded contract is never reported "unguarded" -- measured on Twyne's
`twyne-contracts-v1` tree (`VaultManager`, `CollateralVaultFactory`), where three
`onlyOwner` setters read as unguarded until the OpenZeppelin submodule was
fetched; a genuinely unguarded writer beside an
UNKNOWN one is still a LEAD, and a non-guard modifier (`nonReentrant`) never makes
a writer UNKNOWN. The same rule reaches the certifier: `synthesize` derives
`authorization:<slot>` only from writers it can judge, so an UNKNOWN writer no
longer certifies a violation on a correctly guarded contract.
Three guard forms are load-bearing because missing one made
the command report **no asymmetry** on code that had one: an **inherited**
modifier (`onlyRole`/`onlyOwner` live in an OpenZeppelin base, so `scan_tree`
resolves the contract's inheritance against its tree *and* its resolved
dependencies before judging a guard, lazily), a **negated comparison that
reverts** (`if (msg.sender != pendingOwner) revert` is a guard; without a revert
it is a branch), and a **one-shot initialiser** (`initializer` writes the same
config slots a setter does, once -- calling it unguarded produced 22 false leads
on one tree). Measured on `trust-ethos/ethos-smart-contracts` (77 files, OZ 5.4
via Soldeer): 3 false leads and a silent miss before, 0 leads on the audited tree
and 1 on a planted missing-`onlyRole` sibling after.
The lead has a **certified** form: `synthesize` derives `authorization:<slot>` for
a **configuration** — a non-authority scalar every writer *sets* (a plain
assignment whose value does not read the slot, is not computed by a call and does
not come from a local bound to one) with at least one access-control writer
(`owner`/`role`/`membership`/`signature`). `setFee` behind `onlyOwner` beside an
unguarded `setFeeUnsafe` is `CERTIFIED` in one step on
`tests/fixtures/privileged_config`, the guarded twin holds, and a per-actor ledger
or a counter (`+=`) derives nothing. Measured on `trust-ethos/ethos-smart-contracts`
(OZ 5.4): `authorization:contractAddressManager`, `authorization:pendingOwner`,
`authorization:configuredMaximum/MinimumVouchAmount` derive and **hold**;
`rewardPerTokenStored` (an accumulator) is not derived. A contract reached through
a proxy is deployed **already initialised**: a readable `initializer` flag is
seeded (`require(!_initialised)`), and an unreadable one (OZ keeps it behind
assembly in namespaced storage) is assumed consumed and named in the report —
otherwise every upgradeable contract would report an unguarded initialiser.
Acceptance bar: `tests/test_privileged_config.py`.

**A role guard written as a helper is the caller's guard.** OpenZeppelin 5
writes `onlyRole` as `_checkRole(role); _;`, and `_checkRole` is *overloaded*
(`(bytes32)` forwards to `(bytes32, address)`, which is `if (!hasRole(role,
account)) revert`). Three gaps stacked, and each alone kept the operation out of
the model: the inherited-overload disambiguation rewrote call sites in *function*
bodies only, never in a **modifier body** -- where `_checkRole` actually lives --
so the call named nothing and the operation was refused as
`unresolved-internal-call`; and once it resolved, the guard lived in a helper, so
the caller's own guard list stayed empty, `grantRole` read as **unguarded** and no
`role-authorization` invariant was derived for the table it protects.
`_guard_only_helpers` / `_inline_guard_only_calls` state a guard-only helper's
abort at the call site as `require(...)` (a guard-only body is a text property:
no assignment, creation, event, loop or external call), and
`_role_authorization_spec` now reads a **conditional revert** as a guard and
follows a **getter** (`hasRole(role, who)` returning `_roles[role][who]`), which
is how OZ 5 spells the check. Measured on the live Ethos `ReverseAuction` tree:
`AccessControlUpgradeable` 7/9 -> 9/9 modelled (4 gaps -> 0), `AccessControl`
3/9 -> 9/9 (14 -> 2), `ReverseAuction` 10/22 -> 13/22 (34 gaps -> 27); the
remaining gaps are array-of-struct parameters, a different construct. The pair is
`grantRole` behind `onlyRole(ADMIN_ROLE)` beside an unguarded `grantRoleUnsafe`:
the vulnerable twin breaks `role-authorization:_roles` in one step and the
guarded twin holds. Acceptance bar: `tests/test_role_guard.py`.

## The pipeline carries the scanner leads (`pipeline --source`)

`ingest` reports the scanner leads; `pipeline --source` used to drop them, so the
same tree could read `NO_VIOLATION` from the pipeline and `unguarded-state-changer`
from the scanner -- the cleaner verdict was the less honest one. `run_source_pipeline`
now runs `scan_tree` (default on; `--no-scan-leads` skips it), carries the flags on
`PipelineResult.leads`, records a `leads` stage, and a `NO_VIOLATION` verdict names
the leads it did not certify: "... 5 scanner lead(s) remain uncertified by the model
(sol-flashloan-callback, sol-timestamp-dependence, sol-unguarded-mint); a bounded
negative is not a clean target." Measured on `harnesses/dvdf/src`: model COMPLETE
16/16, certifier NO_VIOLATION at depth 3, 5 leads named. Acceptance bar:
`tests/test_pipeline_leads.py`.

## The share-issuance invariant (`round-trip:share-issuance`)

`synthesize` derives an executable **share-issuance** invariant when a *vault* has a
share supply scalar (`totalShares`/`totalSupply`) **and** an asset total
(`totalAssets`) **and** a deposit-like operation. The executor flags a deposit that
takes a positive amount but leaves the supply unchanged -- the ERC4626 inflation /
"Unstoppable" shape, where an inflated asset total rounds a small deposit to 0
shares and keeps the assets. The guard that closes it is `require(shares > 0)`.
Measured on `tests/fixtures/share_issuance`: the vulnerable twin CERTIFIES
`round-trip:share-issuance: 2 step(s)` (attacker +1), the guarded twin is
NO_VIOLATION, on both the lexer and the AST front. The class reaches a **real
forge run**: `pocgen` renders `round-trip:share-issuance` as "the supply grew by
fewer shares than the witness has positive-amount deposits" (the observable
equivalent of "a deposit issued 0 shares"), reads the supply through the
contract's own public getter, and refuses a witness with no positive deposit or a
contract with no getter as `INCOMPLETE`. The single-contract path renders an
explicitly supplied twin as `test_control_rejects` (a twin in another file is
imported from its own path), so `pipeline --source --control-source --poc` on the
fixture reports `poc PASS` and `poc-control FAIL`: the witness runs on the
vulnerable vault and the guarded twin rejects it. Acceptance bars:
`tests/test_pocgen.py`, `tests/test_poc_live.py` (live). A plain token (`mint` raises
supply) is deliberately **excluded** -- that is the authorization model job, and
deriving here diluted the guided search on every token in a protocol (the
regression is pinned by `test_the_portfolio_fallback_finds_a_witness_...`).
The live `totalAssets() = token.balanceOf(address(this))` spelling is not a modelled
scalar, so this invariant does not fire on the DVDF Unstoppable vault; the
composition reaches that vault's break through `erc4626:nonzero-shares` instead
(see the directed-beam note below). Acceptance bar:
`tests/test_share_issuance.py`.

## The vault-accounting invariant (`vault-accounting:shares-equal-assets`)

`synthesize` derives an executable equality invariant when a vault has a share
supply, a stored **asset total** (`totalAssets`/`totalDeposits`, never the `asset`
token reference) and a `convertToShares`-like view: `convertToShares(totalSupply)
== totalAssets` whenever shares exist. A donation that raises the asset total
without issuing shares breaks it -- the DVDF "Unstoppable" denial of service, where
the next flash loan reverts. Measured on `tests/fixtures/vault_accounting`: the
vulnerable twin breaks after `deposit(100) -> donate(1000)`, the guarded twin
rejects the donation and holds, on both the lexer and the AST front.

Two rules are load-bearing. The asset total must be a **quantity**: an early
derivation matched `asset` (the token reference, an address), which made the AST
front report a spurious `REPRODUCED` on DVDF -- a false positive caught before it
was believed, and the reason the match is narrowed to a real total. And the
equality is **vacuous with no shares**, so a donation to an empty vault is not
reported. Honest limit: the DVDF `totalAssets() = asset.balanceOf(address(this))`
spelling is still not a modelled total -- the immutable `asset` is not linked to
the token and `totalAssets` is a view, not a scalar. A view-total derivation was
written, measured and **withdrawn**: `convertToShares(totalSupply) == totalAssets`
is not an identity of a correct vault, and it fired on the guarded
`SafeVault` twin (which adds a virtual-shares offset), which is the one direction
that must never happen. Acceptance bar: `tests/test_vault_accounting.py`.

## A caller-chosen receiver, and the beam that reaches the witness

The DVDF Unstoppable vault was `INCOMPLETE` for a reason unrelated to its code:
`IFlasher(receiver).onFlashLoan(...)` takes the callee as a *parameter*, so the
actor chooses what runs there. The executor already modelled that as a bounded
re-entry, but the coverage ledger reported the edge as an unresolved callee (its
own unresolved-reason named the actor callback), and a reachable "gap" makes
every verdict over the tree incomplete. A call whose receiver resolves to one of
the **calling function's own parameters** is now `MODELLED` with kind
`actor-callback` in both places the ledger builds edges (the recorded call list
and the callgraph's unresolved list). Only a parameter is the caller's choice: a
call through a state variable of unknown type stays an external gap, and the
parameter names are read with the type stripped (`"address receiver"` is
`receiver`). Acceptance bar: `tests/test_model_coverage.py`
(`test_a_call_to_a_caller_supplied_receiver_is_a_bounded_callback`,
`test_a_call_to_an_unknown_state_variable_stays_a_gap`).

With the model complete, the blocker was the search: the DVDF composition's
alphabet is ~250 symbols, so depth 4 is ~4e9 sequences and the certifier stops at
its 200,000-sequence budget at depth 3 -- `INCOMPLETE`, never clean, and the
portfolio fallback (adaptive, guided, corpus, random) found nothing. The
**directed beam** (`discovery/certify.py::certify_directed`) is the strategy that
spends the budget on attack-shaped paths, and it joined the pipeline's truncation
fallback as an opt-in strategy (`assurance.portfolio.DIRECTED`, configured by
`PortfolioConfig.strategies`; the pipeline adds it only when the enumeration
truncated, so no other caller pays for it). Measured on `harnesses/dvdf/src
--protocol`: **`REPRODUCED`** on real third-party source, witness
`mint(attacker, 100) -> approve(vault, 100) -> deposit(100) ->
withdraw(1 share, receiver=vault)` (after which a 1-asset deposit mints 0 shares),
found in 18,400 states at `beam_width=300, param_sets=8`; with the strategy
removed every other portfolio strategy misses it, and the guarded `SafeVault`
twin stays clean. Acceptance bar: `tests/test_portfolio_directed.py`.

## A false-positive Critical: a cross-contract mint is not a theft

A `STRONGLY_SUPPORTED`/`unrated` finding was submitted as a Critical and rejected:
the DVDF "Unstoppable" `erc4626:nonzero-shares` witness `mint`s the asset **token**
to fund a donation into a **different** vault, and the economics counted the minted
tokens as attacker profit (`value_created` 102, no victim loss) -- a false financial
impact. The invariant break is real (a DoS), but the "gain" is a mint on a contract
other than the one whose invariant broke.

The fix is the honest distinction, not a blanket rule: `value.analyse` sets
`unbacked_value_creation` only when the attacker gain is unbacked (value created
from nothing), there is no victim/protocol loss and no unbacked liability, and the
`mint` is on a **different** contract than the invariant. A public `mint` on the
contract whose invariant broke is a **real** mint bug and stays a financial impact.
`bounty gate` refuses a candidate whose witness is unbacked value creation (Gate B)
before eligibility; `mission` passes the flag through and names the impact honestly.
Measured on the exact DVDF sequence: `unbacked_value_creation=True`; the
same-contract mint bug keeps `financial_impact_established=True` and is not refused.
Acceptance bars: `tests/test_value.py`, `tests/test_bounty_gate.py`.

The `vault-accounting` invariant is deliberately narrowed to a **stored** asset
total: a `balanceOf(this)` **view** total is itself the vulnerable shape, and the
`erc4626:nonzero-shares` invariant (composed by `protocol.py`) already catches it at
depth 5 as an unbacked DoS lead. Both fronts model `convertToShares`/`totalAssets`
and agree; the lexer resolves `asset.balanceOf(this)` through the immutable declared
type in `state_types`.

## Engine orchestration: route by class, budget the run, record the disagreement

Four rules from the round-3 engine work, each with an acceptance bar, so the
orchestrator cannot drift back into "run everything and hope".

- **A route names its reason, and the reason is derived.** `engines/routing.py`
  answers "can this engine *exercise* this class", not "can it read this tree":
  `requirement_for(attack_class)` reads the class ledger
  (`invariants/coverage.py`) — a modelled category is a sequence of operations, so
  it needs an execution capability (`symbolic-execution` / `property-fuzzing` /
  `sequence-fuzzing` / `dynamic-analysis` / `agentic-analysis`); an unmodelled one
  is reported as a class **no engine can exercise**, with a static engine kept as a
  `lead`. Every skip spells out the class, what it needs and what the engine
  declares. A measured **model gap** (`escalation.SHAPE_REMEDIES`) overrides the
  class filter, and a stored `engines bench` result refines the *order* only —
  never the admission rule, because a small corpus cannot prove an engine blind.
  Acceptance bar: `tests/test_engine_routing.py`.
- **One budget for the whole dispatch.** `EngineBudget(max_seconds,
  per_engine_seconds, max_workers)` is threaded through `run` and `run_parallel`;
  an engine the budget cannot afford is `EngineState.SKIPPED` and is **never
  invoked**, and a caller's smaller `timeout_s` is never widened. Four engines
  each allowed an hour is a four-hour run, not a budget.
- **A disagreement is recorded, never voted away.** `FindingCluster.disagreements`
  keeps `denial` (one engine did not reproduce what another reported →
  `contradiction`), `severity_conflict` (both report, different impact; the worst
  is kept and neither confirmed) and `class_conflict` (two engines name different
  weaknesses at one site, within a cluster or across two clusters sharing a
  location). Majority never resolves one.
- **Health is a series, and a measurement that did not happen is not a miss.**
  `engines/health.py` stores one JSON line per probe and reports `REGRESSED` /
  `RECOVERED` / `NEW` / `VANISHED` with timestamps (`engines health
  --record/--history/--regressions`); `engines/bench.py` scores recall only on
  cases an engine was expected on **and was actually run** (`not_run` otherwise),
  reports `noise` beside `unique`, and treats a control case where the labelled
  class appears as a false positive. The corpus in `benchmarks/engines/` is
  in-repo data: it measures the adapters, and it is not a population estimate.
  Acceptance bars: `tests/test_engine_bench.py`, `tests/test_engine_routing.py`.

- **A semantic answer carries its basis.** `ingest/semantic.py` (`blackheart
  code-query`) answers `writers`/`readers`/`callers`/`callees`/`guards`/`types`/
  `unmodelled` over the model the synthesiser already built — no new parse. Every
  answer names its `file:line` and whether the *model* derived it, only the *body
  text* shows it, or the model is *unmodelled* there; and "nothing writes this" is
  answered differently from "this tree does not declare it". There is no points-to
  or interprocedural fixpoint, and `readers` falls back to body text — the basis
  says so rather than implying the model knew. Acceptance bar:
  `tests/test_semantic_index.py`.

## Measured capability, and the Google VRP layer (2026-12-27)

Two subsystems were added, and neither is a new search engine.

**`blackheart/apparatus/`** (`blackheart apparatus`) answers, per technology
family, whether the *whole chain* works on this host today: ingest → model →
hypothesis → search → certified witness → guarded control. Each family declares a
vulnerable fixture **and its guarded twin**; every case runs through the real
`hunt` over `derive_model_target`, and the family's state is *derived* from those
runs — `VERIFIED` / `EXPERIMENTAL` / `PARTIAL` / `UNSUPPORTED` / `BLOCKED`. A
family that flags its own control is `EXPERIMENTAL` (it cannot discriminate), a
family that misses a known-vulnerable fixture is `PARTIAL` (a bounded miss, never
a clean pass), and a missing fixture is `UNSUPPORTED` with the path. `VERIFIED` is
the only state readable as "this family works".

**A family is measured by the instrument its language actually has**, and the row
prints which tier: `model` (`hunt` over `derive_model_target` — a reproduction) or
`rules` (the language's static pack through `scan_tree` — the named rule fires on
the vulnerable fixture and is silent on the twin). A rule-tier pass is a
*discrimination* claim, never a reproduction, and it exists so that a language
with a pack and no executable model is **measured** rather than called
`UNSUPPORTED`. A tree no pack opens is `BLOCKED`, never clean.

**`--exec` executes the witness for real**, and a requested execution is
load-bearing: `poc` renders and runs a Foundry test (`poc PASS` **and**
`poc-control FAIL` required), `repro` replays against the real source through
Node/python3. A family whose real run fails is demoted to `PARTIAL` with the
execution verdict in its reason, whatever the model said; without `--exec` the
column is `-` rather than an implied run.

Measured (this host, with `forge`): **8 families — 5 model (Solidity bank,
JavaScript/Python/Move/Cairo ledger) and 3 rules (Java/PHP/C# SQL injection) —
8/8 vulnerable fixtures detected, 0/8 controls flagged**, and `--exec` passed
`poc` for the Solidity bank and `repro` for both ledger families. The five model
families are the repository's *own* fixtures, so that measures that the chain
runs and discriminates — not generalisation; generalisation belongs to
`blackheart benchmark` on pinned third-party sources. Do not add a family without
a control; do not raise a state without a run; never let a rules pass be read as a
reproduction. Acceptance bar: `tests/test_apparatus.py`; see `docs/APPARATUS.md`.

**`blackheart/vrp/`** (`blackheart vrp`) routes an asset to its official Google
program (Chrome, extensions, Android, ChromeOS, Cloud, OSS, Alphabet, Mobile, AI)
and fails closed on two rules: a routing is `authorized` only with a *verified
policy snapshot reference*, and an asset no declared pattern covers is
`program=None` (exit 2) — "it is a Google domain" is never an authorization.
Exclusions are enforced (`support.google.com` matches the Alphabet pattern and is
still refused), and the program's proof bar travels with the decision. Nothing in
the universal engine knows the word "Google": this layer only decides whether
research is authorised and what evidence a report must carry. It complements, and
does not replace, the local browser harness in `blackheart/chrome/`. Acceptance
bar: `tests/test_vrp.py`; see `docs/VRP.md`.

**A reference is verified by a snapshot, never by a string.** `vrp --fetch-policy
ID` fetches that program's *own* official URL over HTTPS (a non-HTTPS URL is
refused before any request), records the final URL, the retrieval time and the
SHA-256, and freezes an immutable `<program>-<digest>.json` beside the latest
snapshot. `--policy-ref <program>:<sha-prefix>` is honoured only when a stored
snapshot re-hashes to that prefix, so a typed reference is `NOT VERIFIED` with its
reason and an edited snapshot fails. A snapshot also records whether it is
**substantive** (real rule text, not only a client-rendered shell) and the
verification says so — proving you hold a document is not having read it. Each of
the nine programs names its **own** document; nine programs sharing one URL is a
claim about a page, not a citation, and the test fails if two ever share again
(the original table cited one URL for all nine, and it 404'd).

