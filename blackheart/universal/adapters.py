"""The dynamic adapter factory: build a missing integration, then earn its trust.

When a mission meets an execution environment no backend serves, the answer is
not "unsupported". It is: describe the environment's documented interface, run it
for real, and only register it once it has passed a **reference-behaviour**
check that a mock cannot fake.

A descriptor is data -- a JSON object an operator, a documented API, or the
discovery stage can produce -- and the factory turns it into a working
:class:`~blackheart.environments.adapter.ExecutionAdapter`:

* the **probe** proves the runtime exists and answers on this host;
* the **reference checks** run the runtime and assert the *behaviour* it is
  documented to have (a guarded transfer debits, a vulnerable one does not, an
  inspect returns the state). Each check is a real subprocess with an expected
  exit code and/or an expected substring of stdout;
* only a backend that passes every reference check is ``VALIDATED`` and
  registered. A backend that compiles but misbehaves is ``REJECTED`` with the
  failing check named -- a generated adapter is never trusted because it exists.

Every command is an **argv list**; there is no shell, so a descriptor cannot
smuggle a pipeline. Placeholders (``{target}``, ``{operation}``, ``{params}``,
``{params_json}``, ``{spec}``) are substituted as whole arguments. The generated
adapter keeps the central authorization gate it inherits from
:class:`ExecutionAdapter` -- it cannot override ``execute``, only ``_execute``.

The factory also writes an adapter-specific pytest file (one test per reference
check) and can run it, so an integration carries its own acceptance bar.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..environments.adapter import (
    AdapterState,
    Capabilities,
    ExecutionAdapter,
    Observation,
    ProbeRequest,
    ProbeResult,
    validate_declaration,
)
from ..environments.registry import EnvironmentRegistry
from ..models import utcnow

__all__ = [
    "AdapterBuildResult",
    "AdapterDescriptor",
    "AdapterFactory",
    "GeneratedAdapter",
    "descriptor_from_dict",
]

_SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
_MAX_OUTPUT = 200_000


# --------------------------------------------------------------------------- #
# Descriptor
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ReferenceCheck:
    name: str
    command: tuple[str, ...]
    expect_exit: int = 0
    expect_stdout: str = ""
    expect_absent_stdout: str = ""
    note: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "command": list(self.command),
                "expect_exit": self.expect_exit,
                "expect_stdout": self.expect_stdout,
                "expect_absent_stdout": self.expect_absent_stdout,
                "note": self.note}


@dataclass(frozen=True)
class AdapterDescriptor:
    name: str
    ecosystem: str
    target_type: str
    operations: tuple[str, ...]
    evidence_tier: str
    probe: tuple[str, ...]
    execute: dict[str, tuple[str, ...]]
    reference: tuple[ReferenceCheck, ...] = ()
    network: bool = False
    state_control: bool = False
    snapshot_rollback: bool = False
    limitations: tuple[str, ...] = ()
    docs: tuple[str, ...] = ()
    timeout_s: float = 60.0
    origin: str = "operator"

    def capabilities(self) -> Capabilities:
        return Capabilities(
            target_types=(self.target_type,),
            operations=self.operations,
            network=self.network,
            state_control=self.state_control,
            snapshot_rollback=self.snapshot_rollback,
            evidence_tier=self.evidence_tier,
            limitations=list(self.limitations),
        )

    def to_dict(self) -> dict:
        return {
            "name": self.name, "ecosystem": self.ecosystem,
            "target_type": self.target_type, "operations": list(self.operations),
            "evidence_tier": self.evidence_tier, "probe": list(self.probe),
            "execute": {k: list(v) for k, v in self.execute.items()},
            "reference": [c.to_dict() for c in self.reference],
            "network": self.network, "state_control": self.state_control,
            "snapshot_rollback": self.snapshot_rollback,
            "limitations": list(self.limitations), "docs": list(self.docs),
            "timeout_s": self.timeout_s, "origin": self.origin,
        }


def _argv(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, str):
        raise ValueError(f"{field_name} must be an argv list, not a shell string")
    argv = tuple(str(v) for v in (value or ()))
    if not argv:
        raise ValueError(f"{field_name} is empty")
    return argv


def descriptor_from_dict(data: dict) -> AdapterDescriptor:
    draft = data.get("status") == "DRAFT"
    required: tuple[str, ...] = ("name", "ecosystem", "target_type",
                                 "evidence_tier", "probe")
    if not draft:
        required = (*required, "operations")
    missing = [k for k in required if not data.get(k)]
    if missing:
        raise ValueError(f"adapter descriptor missing {', '.join(missing)}")
    # A DRAFT derived from documentation carries a real probe and no execute
    # mapping -- the page does not state an argparse contract, and inventing one
    # is what the factory exists to prevent. Any other descriptor without an
    # execute mapping is refused, because it would be an adapter that can never
    # observe anything.
    if not data.get("execute") and not draft:
        raise ValueError("adapter descriptor missing execute")
    name = str(data["name"])
    if not _SAFE_NAME.match(name):
        raise ValueError(f"adapter name '{name}' must match {_SAFE_NAME.pattern}")
    execute = {str(k): _argv(v, f"execute.{k}") for k, v in dict(data["execute"]).items()}
    reference = tuple(
        ReferenceCheck(
            name=str(item["name"]),
            command=_argv(item["command"], f"reference[{item.get('name')}].command"),
            expect_exit=int(item.get("expect_exit", 0)),
            expect_stdout=str(item.get("expect_stdout", "")),
            expect_absent_stdout=str(item.get("expect_absent_stdout", "")),
            note=str(item.get("note", "")),
        )
        for item in data.get("reference", ())
    )
    desc = AdapterDescriptor(
        name=name, ecosystem=str(data["ecosystem"]),
        target_type=str(data["target_type"]),
        operations=tuple(str(o) for o in data["operations"]),
        evidence_tier=str(data["evidence_tier"]),
        probe=_argv(data["probe"], "probe"), execute=execute,
        reference=reference, network=bool(data.get("network", False)),
        state_control=bool(data.get("state_control", False)),
        snapshot_rollback=bool(data.get("snapshot_rollback", False)),
        limitations=tuple(str(x) for x in data.get("limitations", ())),
        docs=tuple(str(x) for x in data.get("docs", ())),
        timeout_s=float(data.get("timeout_s", 60.0)),
        origin=str(data.get("origin", "operator")),
    )
    problems = validate_declaration(desc.capabilities())
    if problems:
        raise ValueError(f"invalid capability declaration: {'; '.join(problems)}")
    if desc.evidence_tier == "real-execution" and "execute" not in desc.operations:
        raise ValueError("a real-execution adapter must declare the 'execute' operation")
    for op in desc.operations:
        if op in ("execute", "inspect", "reproduce", "snapshot") and op not in execute:
            raise ValueError(f"operation '{op}' is declared but has no execute command")
    return desc


# --------------------------------------------------------------------------- #
# The generated adapter
# --------------------------------------------------------------------------- #

def _substitute(argv: tuple[str, ...], mapping: dict[str, str]) -> list[str]:
    out: list[str] = []
    for arg in argv:
        def repl(match: re.Match) -> str:
            key = match.group(1)
            if key not in mapping:
                raise KeyError(key)
            return mapping[key]
        out.append(_PLACEHOLDER.sub(repl, arg))
    return out


def _run(argv: list[str], *, cwd: Optional[str], timeout: float) -> tuple[int, str]:
    try:
        proc = subprocess.run(  # noqa: S603 -- argv only, no shell
            argv, cwd=cwd, capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "PYTHONPATH": os.environ.get("PYTHONPATH", "")},
        )
    except FileNotFoundError as exc:
        return 127, f"{type(exc).__name__}: {exc}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except OSError as exc:
        return 126, f"{type(exc).__name__}: {exc}"
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


class GeneratedAdapter(ExecutionAdapter):
    """An adapter produced from a descriptor. Its trust is earned by validation."""

    def __init__(self, descriptor: AdapterDescriptor, *,
                 workdir: Optional[str] = None) -> None:
        self.descriptor = descriptor
        self.name = descriptor.name
        self.declared = descriptor.capabilities()
        self.workdir = workdir
        super().__init__()

    # -- probe ---------------------------------------------------------- #

    def _probe(self) -> ProbeResult:
        code, output = _run(list(self.descriptor.probe), cwd=self.workdir,
                            timeout=self.descriptor.timeout_s)
        if code != 0:
            return ProbeResult(
                state=AdapterState.MISSING,
                detail=f"probe exited {code}: {output.strip()[:400]}",
            )
        return ProbeResult(state=AdapterState.READY,
                           detail=f"probe ok: {output.strip()[:200]}",
                           confirmed=self.declared)

    # -- execute -------------------------------------------------------- #

    def _execute(self, request: ProbeRequest, caps: Capabilities) -> Observation:
        template = self.descriptor.execute.get(request.operation)
        if template is None:
            return Observation(adapter=self.name, target=request.target,
                               operation=request.operation, ok=False,
                               evidence_tier=caps.evidence_tier,
                               error=f"no command for operation '{request.operation}'")
        mapping = {
            "target": request.target,
            "operation": request.operation,
            "params": " ".join(f"{k}={v}" for k, v in request.params.items()),
            "params_json": json.dumps(request.params, sort_keys=True),
            "sequence": json.dumps([{"op": op, "params": p}
                                    for op, p in request.sequence], sort_keys=True),
            "spec": str(request.params.get("spec", "")),
        }
        try:
            argv = _substitute(template, mapping)
        except KeyError as exc:
            return Observation(adapter=self.name, target=request.target,
                               operation=request.operation, ok=False,
                               evidence_tier=caps.evidence_tier,
                               error=f"descriptor placeholder {exc} has no value")
        code, output = _run(argv, cwd=self.workdir, timeout=request.timeout_s
                            or self.descriptor.timeout_s)
        ok = code == 0
        facts: dict[str, Any] = {"exit": code, "argv": argv,
                                 "output_sha256_len": len(output)}
        parsed = _try_json(output)
        if parsed is not None:
            facts["parsed"] = parsed
        return Observation(adapter=self.name, target=request.target,
                           operation=request.operation, ok=ok,
                           evidence_tier=caps.evidence_tier,
                           raw=output[:_MAX_OUTPUT], facts=facts,
                           error="" if ok else output.strip()[:400],
                           limitation="; ".join(self.descriptor.limitations))


def _try_json(text: str) -> Optional[Any]:
    text = text.strip()
    if not text or text[0] not in "{[":
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


# --------------------------------------------------------------------------- #
# The factory
# --------------------------------------------------------------------------- #

@dataclass
class AdapterBuildResult:
    descriptor: AdapterDescriptor
    status: str = "REJECTED"       # VALIDATED | REUSED | PROBE_ONLY | REJECTED | UNVALIDATED
    adapter: Optional[GeneratedAdapter] = None
    probe: dict = field(default_factory=dict)
    checks: list[dict] = field(default_factory=list)
    failed_check: str = ""
    test_path: str = ""
    test_result: dict = field(default_factory=dict)
    registered: bool = False
    record_path: str = ""
    reused_from: str = ""
    created_at: str = field(default_factory=utcnow)

    @property
    def validated(self) -> bool:
        return self.status in ("VALIDATED", "REUSED")

    def to_dict(self) -> dict:
        return {
            "descriptor": self.descriptor.to_dict(),
            "status": self.status, "validated": self.validated,
            "probe": dict(self.probe), "checks": list(self.checks),
            "failed_check": self.failed_check,
            "test_path": self.test_path, "test_result": dict(self.test_result),
            "registered": self.registered, "record_path": self.record_path,
            "reused_from": self.reused_from, "created_at": self.created_at,
        }

    def render(self) -> str:
        lines = [f"adapter {self.descriptor.name}: {self.status}"]
        if self.probe:
            lines.append(f"  probe: {self.probe.get('state')} "
                         f"({self.probe.get('detail', '')[:120]})")
        for check in self.checks:
            mark = "PASS" if check["passed"] else "FAIL"
            lines.append(f"  [{mark}] {check['name']}")
        if self.failed_check:
            lines.append(f"  failed: {self.failed_check}")
        if self.test_path:
            lines.append(f"  tests: {self.test_path}")
        return "\n".join(lines)


def _descriptor_digest(descriptor: AdapterDescriptor) -> str:
    blob = json.dumps(descriptor.to_dict(), sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class AdapterFactory:
    """Turn descriptors into validated, registered execution backends."""

    def __init__(self, *, store_root: str | os.PathLike[str] | None = None) -> None:
        self.store_root = Path(store_root).expanduser() if store_root else (
            Path.home() / ".blackheart" / "universal")

    def record_dir(self) -> Path:
        d = self.store_root / "adapters"
        d.mkdir(parents=True, exist_ok=True)
        return d

    # ------------------------------------------------------------------ #

    def registry_path(self) -> Path:
        return self.record_dir() / "registry.json"

    def load_registry(self) -> dict:
        path = self.registry_path()
        if not path.is_file():
            return {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def remember(self, result: AdapterBuildResult) -> None:
        """Record a validated adapter so a later build can reuse it."""
        if not result.validated:
            return
        registry = self.load_registry()
        registry[result.descriptor.name] = {
            "digest": _descriptor_digest(result.descriptor),
            "status": result.status,
            "record": result.record_path,
            "validated_at": utcnow(),
            "checks": [c.get("name") for c in result.checks],
        }
        path = self.registry_path()
        path.write_text(json.dumps(registry, indent=2, sort_keys=True), encoding="utf-8")

    def build(self, descriptor: AdapterDescriptor | dict, *,
              workdir: Optional[str] = None,
              registry: Optional[EnvironmentRegistry] = None,
              write_tests: bool = True,
              run_tests: bool = False,
              reuse: bool = True,
              allow_probe_only: bool = False) -> AdapterBuildResult:
        if isinstance(descriptor, dict):
            descriptor = descriptor_from_dict(descriptor)
        result = AdapterBuildResult(descriptor=descriptor)

        adapter = GeneratedAdapter(descriptor, workdir=workdir)
        probe = adapter.probe()
        result.adapter = adapter
        result.probe = probe.to_dict()
        if probe.state is not AdapterState.READY:
            result.status = "REJECTED"
            result.failed_check = "probe"
            return result

        # A descriptor that already passed its reference checks, on a host where
        # it still probes READY, is reused: the evidence is the recorded one, and
        # the probe is the liveness check that a vanished tool cannot pass.
        cached = self.load_registry().get(descriptor.name) if reuse else None
        if cached and cached.get("digest") == _descriptor_digest(descriptor):
            result.status = "REUSED"
            result.reused_from = str(cached.get("record") or "")
            result.checks = [{"name": name, "passed": True,
                              "note": "reused: recorded from a previous build"}
                             for name in (cached.get("checks") or [])]
            if registry is not None:
                registry.register(adapter)
                result.registered = True
            result.record_path = self._write_record(result)
            return result

        # Reference behaviour, run for real.
        for check in descriptor.reference:
            code, output = _run(list(check.command), cwd=workdir,
                                timeout=descriptor.timeout_s)
            passed = code == check.expect_exit
            if passed and check.expect_stdout:
                passed = check.expect_stdout in output
            if passed and check.expect_absent_stdout:
                passed = check.expect_absent_stdout not in output
            result.checks.append({
                "name": check.name, "passed": passed, "exit": code,
                "expect_exit": check.expect_exit,
                "expect_stdout": check.expect_stdout,
                "output": output.strip()[:400], "note": check.note,
            })
            if not passed:
                result.failed_check = check.name
                result.status = "REJECTED"
                return result

        if not descriptor.reference:
            # A descriptor with no behavioural check is not validated. A draft
            # derived from documentation reaches PROBE_ONLY -- "the runtime
            # exists and answers" -- which is a weaker claim than VALIDATED and
            # is never registered, so a generated adapter cannot become trusted
            # by existing.
            result.status = "PROBE_ONLY" if allow_probe_only else "UNVALIDATED"
            return result

        result.status = "VALIDATED"
        if write_tests:
            result.test_path = self._write_tests(descriptor)
        if run_tests and result.test_path:
            result.test_result = self._run_tests(result.test_path)
        if registry is not None:
            registry.register(adapter)
            result.registered = True
        result.record_path = self._write_record(result)
        return result

    # ------------------------------------------------------------------ #

    def _write_tests(self, descriptor: AdapterDescriptor) -> str:
        path = self.record_dir() / f"test_{descriptor.name.replace('.', '_')}.py"
        lines = [
            '"""Generated acceptance tests for adapter %s."""' % descriptor.name,
            "from __future__ import annotations",
            "",
            "import subprocess",
            "",
            "",
        ]
        for check in descriptor.reference:
            fn = re.sub(r"[^a-z0-9]+", "_", check.name.lower()).strip("_") or "check"
            argv = list(check.command)
            lines += [
                f"def test_{fn}():",
                f"    proc = subprocess.run({argv!r}, capture_output=True, text=True)",
                f"    assert proc.returncode == {check.expect_exit}, proc.stderr",
            ]
            if check.expect_stdout:
                lines.append(
                    f"    assert {check.expect_stdout!r} in proc.stdout, proc.stdout")
            if check.expect_absent_stdout:
                lines.append(
                    f"    assert {check.expect_absent_stdout!r} not in proc.stdout")
            lines.append("")
        path.write_text("\n".join(lines), encoding="utf-8")
        return str(path)

    def _run_tests(self, test_path: str) -> dict:
        code, output = _run([sys.executable, "-m", "pytest", "-q", test_path],
                            cwd=None, timeout=300)
        return {"exit": code, "passed": code == 0, "output": output.strip()[-2000:]}

    def _write_record(self, result: AdapterBuildResult) -> str:
        path = self.record_dir() / f"{result.descriptor.name.replace('.', '_')}.json"
        path.write_text(json.dumps(result.to_dict(), indent=2, sort_keys=True),
                        encoding="utf-8")
        return str(path)


def load_descriptors(directory: str | os.PathLike[str]) -> list[AdapterDescriptor]:
    """Load every ``*.json`` adapter descriptor from a directory."""
    out: list[AdapterDescriptor] = []
    root = Path(directory)
    if not root.is_dir():
        return out
    for path in sorted(root.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        items = data if isinstance(data, list) else [data]
        for item in items:
            try:
                out.append(descriptor_from_dict(item))
            except ValueError:
                continue
    return out
