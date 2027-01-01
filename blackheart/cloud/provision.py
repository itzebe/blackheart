"""Make the machine ready for BLACKHEART's work: its toolchain, chunked and resumable.

A synced tree on the machine is not a ready machine. The engines (Slither, Wake,
Halmos, Echidna, Medusa, Heimdall), the scanners and solc are installed by the
repository's own pinned installers, and a run without them is `INCOMPLETE` for a
reason that has nothing to do with the target.

One install can outlast the API's per-command ceiling (600 s), so the plan is
**chunked**: one engine per call, the missing scanners in small batches, then a
verify pass. Each step is its own exec, each has its own timeout, and a step that
fails or times out is recorded and the plan continues -- a tool that could not be
installed is named, never reported as installed.

The result is **fail-closed**: ``READY`` only when the verify pass finds nothing
missing. A marker (`~/.blackheart/cloud/provisioned.json`, on the machine's
persistent home) carries the plan digest, so a later session re-verifies in
seconds instead of reinstalling.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

#: The API caps one command at 600 s; a step stays well inside it so a step that
#: hits its own timeout is reported instead of being cut off by the transport.
PER_STEP_TIMEOUT_S = 480
#: Missing scanners installed per call. Small enough that one slow recipe does
#: not eat the step's budget for the others.
TOOL_BATCH = 4
#: The whole plan's budget. Exhausting it is `INCOMPLETE`, never "ready".
MAX_SECONDS = 3600
#: Written on the machine's persistent home; carries the plan digest.
#: On the machine's persistent home, not in the synced tree: a new engagement
#: is a new directory, so a marker inside the tree would never be found again.
MARKER_REL = "$HOME/.blackheart/cloud/provisioned.json"

#: The states ``engines doctor`` reports for something that is present and at
#: its pin. ``INSTALLED`` is the normal one; the others are kept because the
#: doctor's vocabulary is its own and a new state must not read as missing.
READY_STATES = ("OK", "INSTALLED", "PRESENT", "READY")

#: Engine names come from the manifest, never a list in this file.
MANIFEST_REL = "blackheart/engines/toolchain.json"

#: A tool the machine must have for a run to be complete. Read from the
#: repository's own registry, so a new tool is provisioned without an edit here.
_MISSING_TOOLS_SNIPPET = (
    "import json;from blackheart.tools import ToolRegistry;"
    "reg=ToolRegistry('research/private/tools/registry.json');recs=reg.verify_all();"
    "print(json.dumps({'missing':[r.name for r in recs if r.status in ('missing','unsupported')],"
    "'summary':ToolRegistry.summary(recs)}))"
)


@dataclass
class ProvisionStep:
    """One chunked install attempt on the machine."""

    name: str
    command: str
    status: str = "PENDING"          # INSTALLED / PRESENT / FAILED / TIMED_OUT / SKIPPED
    exit_code: Optional[int] = None
    duration_ms: int = 0
    tail: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "command": self.command,
            "status": self.status,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "tail": self.tail,
            "reason": self.reason,
        }


@dataclass
class ProvisionReport:
    machine: str
    workspace: str
    steps: list = field(default_factory=list)
    engines: dict = field(default_factory=dict)     # name -> state
    tools: dict = field(default_factory=dict)       # status -> count
    missing: list = field(default_factory=list)
    status: str = "INCOMPLETE"                      # READY / INCOMPLETE / PLAN
    toolchain: dict = field(default_factory=dict)   # forge/solc state
    pinned_off: list = field(default_factory=list)  # pinned tools off their pin
    notes: list = field(default_factory=list)
    plan_digest: str = ""
    seconds: float = 0.0

    @property
    def ready(self) -> bool:
        return self.status == "READY"

    def to_dict(self) -> dict:
        return {
            "machine": self.machine,
            "workspace": self.workspace,
            "status": self.status,
            "plan_digest": self.plan_digest,
            "engines": dict(self.engines),
            "toolchain": dict(self.toolchain),
            "pinned_off": list(self.pinned_off),
            "tools": dict(self.tools),
            "missing": list(self.missing),
            "steps": [s.to_dict() for s in self.steps],
            "notes": list(self.notes),
            "seconds": round(self.seconds, 1),
        }


# --------------------------------------------------------------------------- #
# What the machine is missing
# --------------------------------------------------------------------------- #

def engine_names(manifest: Optional[dict] = None) -> list:
    """Every engine and bytecode tool the manifest pins, in manifest order."""
    if manifest is None:
        return ["slither", "wake", "halmos", "echidna", "medusa", "heimdall"]
    data = manifest
    names = list((data.get("engines") or {}).keys())
    names += list((data.get("bytecode_tools") or {}).keys())
    return names


def toolchain_names(manifest: Optional[dict] = None) -> list:
    """The pinned compilers/local EVM (``forge``, ``solc``)."""
    if manifest is None:
        return ["forge", "solc"]
    return list((manifest.get("toolchain") or {}).keys())


def parse_doctor(text: str) -> dict:
    """`engines doctor --json` -> {section: {name: state}}.

    Three sections: the engines, the bytecode tools and the toolchain. ``forge``
    is installed by ``foundryup`` upstream, so ``engines bootstrap`` cannot pin
    it; that is reported, not hidden.
    """
    payload = _json_object(text)
    sections: dict = {"engines": {}, "bytecode_tools": {}, "toolchain": {}}
    for section in sections:
        for entry in payload.get(section, []) or []:
            name = entry.get("name")
            if name:
                sections[section][str(name)] = str(entry.get("state") or "UNKNOWN")
    return sections


def parse_tools(text: str) -> tuple:
    """The missing-tools snippet -> (missing names, {status: count})."""
    payload = _json_object(text)
    return list(payload.get("missing") or []), dict(payload.get("summary") or {})


def _json_object(text: str) -> dict:
    """The last JSON object in ``text`` (a command may print a header first)."""
    depth = 0
    start = -1
    best = ""
    for index, char in enumerate(text):
        if char == "{":
            if depth == 0:
                start = index
            depth += 1
        elif char == "}" and depth:
            depth -= 1
            if depth == 0 and start >= 0:
                best = text[start:index + 1]
    if not best:
        return {}
    try:
        value = json.loads(best)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


# --------------------------------------------------------------------------- #
# The plan
# --------------------------------------------------------------------------- #

def _run(runner, command: str, *, timeout_s: int) -> tuple:
    """Run one step inside the synced tree; (exit_code, timed_out, duration_ms, tail).

    Every step runs where the repository is: ``python3 -m blackheart`` needs the
    tree on ``PYTHONPATH``, and a step that ran in the engagement's root instead
    answered "no module named blackheart" -- which the first plan read as "the
    doctor did not answer".
    """
    from .session import session_env

    started = time.monotonic()
    result = runner.execute(
        command,
        cwd=f"{runner.remote_dir}/repo",
        envs=session_env(runner),
        timeout_seconds=timeout_s,
        check=False,
    )
    duration = int((time.monotonic() - started) * 1000)
    # The full output, not a tail: the doctor's JSON is several KB and a
    # truncated tail parses as nothing, which read as "did not answer".
    # ``stderr`` is included because a failed step often says nothing on stdout:
    # ``engines bootstrap --engine wake`` exited 1 with an empty tail, and the
    # cause (a pip build that could not find ``Python.h``) was only on stderr.
    stdout = getattr(result, "stdout", "") or ""
    stderr = getattr(result, "stderr", "") or ""
    return (
        int(getattr(result, "exit_code", 1)),
        bool(getattr(result, "timed_out", False)),
        duration,
        stdout if not stderr else f"{stdout}\n[stderr]\n{stderr}",
    )


def provision_machine(
    runner,
    *,
    install: bool = True,
    allow_remote_installer: bool = False,
    per_step_timeout_s: int = PER_STEP_TIMEOUT_S,
    max_seconds: int = MAX_SECONDS,
    log: Optional[Callable[[str], None]] = None,
    clock: Callable[[], float] = time.monotonic,
) -> ProvisionReport:
    """Install what the machine lacks, one chunk at a time, and verify it.

    ``install=False`` is a plan: it reports what is missing and the exact commands
    that would install it, and runs nothing.
    """
    say = log or (lambda _m: None)
    started = clock()
    report = ProvisionReport(machine=getattr(runner, "machine_name", ""),
                             workspace=getattr(runner, "remote_dir", ""))
    report.plan_digest = plan_digest()

    def budget_left() -> bool:
        return (clock() - started) < max_seconds

    # 1. What is missing, from the machine's own answer.
    doctor_cmd = "python3 -m blackheart engines doctor --json"
    code, timed_out, duration, tail = _run(runner, doctor_cmd, timeout_s=per_step_timeout_s)
    report.steps.append(ProvisionStep("engines doctor", doctor_cmd, "PRESENT",
                                      code, duration, tail[-1200:]))
    sections = parse_doctor(tail)
    states = {**sections["engines"], **sections["bytecode_tools"]}
    if not states:
        report.notes.append("engines doctor did not answer; the engine states are unknown")
    report.engines = states
    toolchain = dict(sections["toolchain"])

    tools_cmd = f"python3 -c {_sh_single_quote(_MISSING_TOOLS_SNIPPET)}"
    code, timed_out, duration, tail = _run(runner, tools_cmd, timeout_s=per_step_timeout_s)
    report.steps.append(ProvisionStep("tools inventory", tools_cmd, "PRESENT",
                                      code, duration, tail[-1200:]))
    missing_tools, summary = parse_tools(tail)
    report.tools = summary
    if not missing_tools and not summary:
        report.notes.append("the tool registry did not answer; the tool inventory is unknown")

    # 1b. Headroom. A `go install` of a big scanner needs a couple of gigabytes
    #     of transient build cache, and a full volume makes it fail with
    #     "no space left on device" -- which reads as a broken tool. Measured on
    #     this machine: trivy's build filled a 20 GB volume that was 98% full.
    if install:
        report.steps.append(_ensure_headroom(runner, timeout_s=min(per_step_timeout_s, 300),
                                             say=say))

    # 2. The engines, one per call, so one slow build cannot eat the budget for
    #    the rest -- and so each has its own honest timeout.
    for name in engine_names():
        state = states.get(name, "UNKNOWN")
        command = f"python3 -m blackheart engines bootstrap --engine {name}"
        step = ProvisionStep(f"engine {name}", command)
        if state in READY_STATES:
            step.status = "PRESENT"
            report.steps.append(step)
            continue
        if not install:
            step.status = "SKIPPED"
            step.reason = "plan only"
            report.steps.append(step)
            continue
        if not budget_left():
            step.status = "SKIPPED"
            step.reason = "the plan's time budget was exhausted"
            report.steps.append(step)
            continue
        say(f"installing engine {name} (state was {state})")
        code, timed_out, duration, tail = _run(runner, command, timeout_s=per_step_timeout_s)
        step.exit_code, step.duration_ms, step.tail = code, duration, tail[-1200:]
        if timed_out:
            step.status = "TIMED_OUT"
            step.reason = f"no answer inside {per_step_timeout_s}s"
        elif code == 0:
            step.status = "INSTALLED"
        else:
            step.status = "FAILED"
            step.reason = f"exit {code}"
        report.steps.append(step)

    # 2b. The pinned toolchain (solc is a github-release and lands here; forge is
    #     managed by foundryup upstream, so bootstrap says so and it stays off-pin
    #     -- named in the report with the remedy rather than pretended fixed).
    for name in toolchain_names():
        state = toolchain.get(name, "UNKNOWN")
        command = f"python3 -m blackheart engines bootstrap --engine {name}"
        step = ProvisionStep(f"toolchain {name}", command)
        if state in READY_STATES:
            step.status = "PRESENT"
            report.steps.append(step)
            continue
        if not install or not budget_left():
            step.status = "SKIPPED"
            step.reason = "plan only" if not install else "the plan's time budget was exhausted"
            report.steps.append(step)
            continue
        code, timed_out, duration, tail = _run(runner, command, timeout_s=per_step_timeout_s)
        step.exit_code, step.duration_ms, step.tail = code, duration, tail[-1200:]
        step.status = "INSTALLED" if code == 0 else "FAILED"
        report.steps.append(step)

    # 3. The scanners, in small batches through the registry's own recipes.
    batch: list = []
    for tool in missing_tools:
        batch.append(tool)
        if len(batch) < TOOL_BATCH:
            continue
        report.steps.append(_install_tools(runner, batch, install=install,
                                           allow_remote_installer=allow_remote_installer,
                                           timeout_s=per_step_timeout_s,
                                           budget_left=budget_left, say=say))
        batch = []
    if batch:
        report.steps.append(_install_tools(runner, batch, install=install,
                                           allow_remote_installer=allow_remote_installer,
                                           timeout_s=per_step_timeout_s,
                                           budget_left=budget_left, say=say))

    # 4. Verify: the only honest statement of the result, taken from the machine.
    code, timed_out, duration, tail = _run(runner, tools_cmd, timeout_s=per_step_timeout_s)
    report.steps.append(ProvisionStep("tools verify", tools_cmd, "PRESENT",
                                      code, duration, tail[-1200:]))
    still_missing, summary = parse_tools(tail) if code == 0 else (missing_tools, summary)
    report.tools = summary
    code, timed_out, duration, tail = _run(runner, doctor_cmd, timeout_s=per_step_timeout_s)
    report.steps.append(ProvisionStep("engines verify", doctor_cmd, "PRESENT",
                                      code, duration, tail[-1200:]))
    final = parse_doctor(tail)
    final_engines = {**final["engines"], **final["bytecode_tools"]}
    report.engines = final_engines or states
    final_toolchain = final["toolchain"] or toolchain

    bad_engines = sorted(n for n, s in report.engines.items() if s not in READY_STATES)
    report.missing = sorted(set(still_missing) | set(f"engine:{n}" for n in bad_engines))
    report.toolchain = final_toolchain
    report.pinned_off = sorted(n for n, s in final_toolchain.items()
                               if s not in READY_STATES)
    if report.pinned_off:
        report.notes.append(
            "off-pin toolchain: " + ", ".join(
                f"{n} ({final_toolchain[n]})" for n in report.pinned_off)
            + " -- forge is installed by foundryup, not by engines bootstrap; "
              "`./install.sh --core` pins it")
    report.seconds = clock() - started

    # A step's exit code is not the outcome: `engines bootstrap --engine forge`
    # exits non-zero because foundryup manages it, and the tool can still be at
    # its pin afterwards. The verify pass decides, so a step whose tool is READY
    # at the end reads PRESENT with its exit code kept.
    for step in report.steps:
        if step.status not in ("FAILED", "TIMED_OUT", "INSTALLED"):
            continue
        named = step.name.split(" ", 1)[-1]
        names = [n.strip() for n in named.split(",")]
        if all(_is_ready(report, n) for n in names if n):
            step.status = "PRESENT"
            step.reason = "present after the verify pass"

    # A machine that did not answer is not a ready machine. Measured: a session
    # provisioned before its tree was synced, every step answered "no module
    # named blackheart", nothing parsed, `missing` was empty -- and the plan read
    # READY over a machine it knew nothing about.
    answered = bool(report.engines) and bool(report.tools)
    if not install:
        report.status = "PLAN"
    elif not answered:
        report.status = "BLOCKED"
        report.notes.append(
            "the machine did not answer the doctor or the tool registry, so nothing "
            "is known about its toolchain; a sync, an interpreter or a network "
            "problem is named in the step tails")
    elif report.missing:
        report.status = "INCOMPLETE"
        report.notes.append(
            "a tool that is not installed is named here; a run that needs it is "
            "INCOMPLETE, never clean")
    else:
        report.status = "READY"
    return report


def _ensure_headroom(runner, *, timeout_s: int, say: Callable[[str], None]) -> ProvisionStep:
    """Free the machine's caches when its volume is too full to build in.

    A build cache is not the toolchain: `go clean -modcache`, `pip cache purge`
    and `npm cache clean` free space a re-run can rebuild, and a transient
    ``/data/tmp/go-build*`` from a failed build is garbage. The step reports what
    it found and what it freed, and it never touches the toolchain itself.
    """
    probe = "df -Pk /data 2>/dev/null | awk 'NR==2{print $4}'"
    command = (
        f"free=$({probe}); echo \"free_kb=$free\"; "
        "if [ -n \"$free\" ] && [ \"$free\" -lt 2097152 ]; then "
        "rm -rf /data/tmp/go-build* 2>/dev/null; "
        "go clean -modcache 2>/dev/null; "
        "python3 -m pip cache purge >/dev/null 2>&1; "
        "npm cache clean --force >/dev/null 2>&1; "
        f"echo \"freed_kb=$({probe})\"; fi"
    )
    step = ProvisionStep("headroom", command)
    if not getattr(runner, "remote_dir", ""):
        step.status = "SKIPPED"
        step.reason = "no workspace to probe"
        return step
    say("checking the machine's free space")
    code, timed_out, duration, tail = _run(runner, command, timeout_s=timeout_s)
    step.exit_code, step.duration_ms, step.tail = code, duration, tail[-1200:]
    if timed_out:
        step.status = "TIMED_OUT"
        step.reason = f"no answer inside {timeout_s}s"
        return step
    step.status = "PRESENT" if code == 0 else "FAILED"
    freed = re.search(r"freed_kb=(\d+)", tail or "")
    if freed:
        step.reason = f"freed {int(freed.group(1)) // 1024} MiB of build caches"
        say(f"freed {int(freed.group(1)) // 1024} MiB of build caches")
    return step


def session_may_run(report: ProvisionReport) -> tuple:
    """Whether a session proceeds after provisioning, and the reason it gives.

    A plan that ran and still has tools missing does **not** block the run: the
    machine has everything the run needs except an optional tool, and the run's
    own verdict reports the incomplete model. Only a plan that could not be
    produced at all blocks, because then nothing is known about the machine.
    """
    if report.ready:
        return True, ""
    if report.status == "BLOCKED":
        return False, "the machine's toolchain could not be read; nothing is known about it"
    return True, (
        "still missing: " + ", ".join(report.missing)
        + " -- the run proceeds and its own verdict reports an incomplete model"
    )


def _is_ready(report: ProvisionReport, name: str) -> bool:
    """True when the verify pass found ``name`` present (engine or registry tool)."""
    if report.engines.get(name) in READY_STATES:
        return True
    if report.toolchain.get(name) in READY_STATES:
        return True
    if f"engine:{name}" in report.missing:
        return False
    # The registry's summary counts, it does not name: a registry tool that the
    # verify pass no longer lists in `missing` landed.
    return name not in report.missing


def _install_tools(runner, names: list, *, install: bool, allow_remote_installer: bool,
                   timeout_s: int, budget_left: Callable[[], bool],
                   say: Callable[[str], None]) -> ProvisionStep:
    flag = " --allow-remote-installer" if allow_remote_installer else ""
    command = f"python3 -m blackheart tools install {' '.join(names)}{flag}"
    step = ProvisionStep(f"tools {','.join(names)}", command)
    if not install:
        step.status = "SKIPPED"
        step.reason = "plan only"
        return step
    if not budget_left():
        step.status = "SKIPPED"
        step.reason = "the plan's time budget was exhausted"
        return step
    say(f"installing {', '.join(names)}")
    code, timed_out, duration, tail = _run(runner, command, timeout_s=timeout_s)
    step.exit_code, step.duration_ms, step.tail = code, duration, tail[-1200:]
    if timed_out:
        step.status = "TIMED_OUT"
        step.reason = f"no answer inside {timeout_s}s"
    elif code == 0:
        step.status = "INSTALLED"
    else:
        # The verify pass decides; a non-zero here may still have installed some
        # of the batch, and the re-inventory is what says which.
        step.status = "FAILED"
        step.reason = f"exit {code}"
    return step


# --------------------------------------------------------------------------- #
# The marker
# --------------------------------------------------------------------------- #

def plan_digest() -> str:
    """A digest of what "provisioned" means: the version and the pinned manifest.

    A toolchain change (a new engine, a new pin) changes the digest, so a marker
    written by an older plan never claims the current one is ready.
    """
    import hashlib
    from pathlib import Path

    from .. import __version__

    digest = hashlib.sha256(f"blackheart {__version__}".encode())
    manifest = Path(__file__).resolve().parents[1] / "engines" / "toolchain.json"
    try:
        digest.update(manifest.read_bytes())
    except OSError:
        digest.update(b"no-manifest")
    return digest.hexdigest()


def read_marker(runner) -> dict:
    """The marker on the machine, or {} when there is none."""
    code, _timed_out, _duration, tail = _run(
        runner, f'cat "{MARKER_REL}" 2>/dev/null || true', timeout_s=60)
    if code != 0:
        return {}
    payload = _json_object(tail)
    return payload if payload.get("status") == "READY" else {}


def write_marker(runner, report: ProvisionReport) -> None:
    """Record a READY plan on the machine's persistent home."""
    payload = json.dumps({"status": report.status, "plan_digest": report.plan_digest,
                          "machine": report.machine, "missing": report.missing,
                          "engines": report.engines, "tools": report.tools})
    command = (
        f"mkdir -p {MARKER_REL.rsplit('/', 1)[0]} && "
        f"printf '%s' {_sh_single_quote(payload)} > \"{MARKER_REL}\""
    )
    _run(runner, command, timeout_s=120)


def marker_is_current(runner, *, digest: Optional[str] = None) -> bool:
    """True when a READY marker on the machine was written for this plan."""
    marker = read_marker(runner)
    return bool(marker) and marker.get("plan_digest") == (digest or plan_digest())


def _sh_single_quote(text: str) -> str:
    """Quote ``text`` for sh, including the single quotes inside it."""
    return "'" + text.replace("'", "'\\''") + "'"


def render(report: ProvisionReport) -> str:
    """A short human summary of a provision report."""
    lines = [f"toolchain {report.status} on {report.machine or 'the machine'}",
             f"  workspace: {report.workspace or '-'}"]
    for name, state in sorted(report.engines.items()):
        lines.append(f"  engine {name:10} {state}")
    for name, state in sorted(report.toolchain.items()):
        lines.append(f"  pin    {name:10} {state}")
    if report.tools:
        counts = ", ".join(f"{k}={v}" for k, v in sorted(report.tools.items()))
        lines.append(f"  tools  {counts}")
    changed = [s for s in report.steps if s.status in ("INSTALLED", "FAILED", "TIMED_OUT")]
    for step in changed:
        detail = f" ({step.reason})" if step.reason else ""
        lines.append(f"  {step.status:10} {step.name}{detail}")
    if report.missing:
        lines.append(f"  missing: {', '.join(report.missing)}")
    for note in report.notes:
        lines.append(f"  note: {note}")
    lines.append(f"  {report.seconds:.1f}s")
    return "\n".join(lines)


__all__ = [
    "MARKER_REL",
    "MAX_SECONDS",
    "PER_STEP_TIMEOUT_S",
    "ProvisionReport",
    "ProvisionStep",
    "TOOL_BATCH",
    "READY_STATES",
    "session_may_run",
    "engine_names",
    "toolchain_names",
    "marker_is_current",
    "parse_doctor",
    "parse_tools",
    "plan_digest",
    "provision_machine",
    "read_marker",
    "render",
    "write_marker",
]
