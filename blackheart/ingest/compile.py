"""Compile a Solidity project into artifacts, behind the compatibility gate.

This is the front of the source-to-execution loop: a real compiler turns source
into an ABI and bytecode the EVM adapters can deploy, instead of a lexer guessing
a surface. It is fail-closed in the same way as :mod:`blackheart.ingest.runner`:
a blocked run returns ``BLOCKED`` and **never invokes the compiler**, and a
compiler that is absent is reported as blocked, not as a clean build.

Statuses are the doctrine's: ``OK`` (artifacts produced), ``BLOCKED`` (the gate
refused or no compiler is installed; nothing ran), ``INCOMPLETE`` (the compiler
ran but produced nothing parseable).
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional

from ..toolchain.enforce import CompatibilityRecord, ExecutionTarget, bind

STATUSES = ("OK", "BLOCKED", "INCOMPLETE")


@dataclass(frozen=True)
class CompiledArtifact:
    contract: str
    abi: list[dict]
    bytecode: str = ""
    path: str = ""
    runtime_bytecode: str = ""
    storage_layout: dict = field(default_factory=dict)
    ast: dict = field(default_factory=dict)
    #: solc's ``deployedBytecode.immutableReferences``: the runtime byte ranges
    #: the constructor fills with immutable values.
    immutable_references: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "path": self.path,
            "abi": list(self.abi),
            "bytecode_len": len(self.bytecode),
            "runtime_bytecode_len": len(self.runtime_bytecode),
            "storage_slots": len((self.storage_layout or {}).get("storage") or []),
            "has_ast": bool(self.ast),
        }


@dataclass
class CompileOutcome:
    tool: str
    status: str
    artifacts: dict[str, CompiledArtifact] = field(default_factory=dict)
    reason: str = ""
    output: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "OK"

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "status": self.status,
            "reason": self.reason,
            "artifacts": {k: v.to_dict() for k, v in self.artifacts.items()},
        }


# --------------------------------------------------------------------------- #
# Tool discovery
# --------------------------------------------------------------------------- #

def find_compiler() -> Optional[tuple[str, str]]:
    """Return ``(tool, path)`` for an installed compiler, or ``None``.

    Uses the toolchain resolver, which searches the isolated install directories
    and ``PATH`` explicitly -- a compiler found only by luck of the shell is not
    found at all in the next process.

    ``solc`` is preferred over ``forge``: a standalone compiler is the narrowest
    dependency (one pinned binary, no project framework, no warm-cache quirks),
    and it exposes the standard-JSON interface that carries the AST and bytecode
    together. ``forge`` remains the fallback for a host that has only Foundry.
    """
    from ..engines.solidity.base import resolve_tool

    for tool in ("solc", "forge"):
        found = resolve_tool(tool)
        if found is not None:
            return tool, found.binary
    return None


# --------------------------------------------------------------------------- #
# Pure parsers (testable without a compiler)
# --------------------------------------------------------------------------- #

def _loads(text: str) -> Optional[Any]:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _forge_source_asts(payload: Any) -> dict[str, dict]:
    """Recover source-unit ASTs from Forge's standard-JSON output.

    Foundry 1.10 emits ``sources[path]`` as a list of compiler outputs, with the
    AST under ``source_file.ast``. Older releases emitted a flat artifact map
    and put ``ast`` on the contract. Both are read; an unrecognised shape yields
    no AST rather than a guessed one.
    """
    if not isinstance(payload, dict):
        return {}
    out: dict[str, dict] = {}
    sources = payload.get("sources")
    if not isinstance(sources, dict):
        return out
    for path, value in sources.items():
        entries = value if isinstance(value, list) else [value]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            source_file = entry.get("source_file") or entry.get("sourceFile")
            ast = (source_file.get("ast") if isinstance(source_file, dict) else None)
            ast = ast or entry.get("ast") or entry.get("AST")
            if isinstance(ast, dict) and ast:
                out[str(path)] = ast
    return out


def parse_forge_artifacts(payload: Any) -> dict[str, CompiledArtifact]:
    """Parse ``forge build --json`` output into artifacts, defensively.

    Foundry has emitted this as a flat mapping, as a mapping of source path to
    contract name to a list of entries, and as a list. A recursive walk finds
    every object carrying an ``abi``, so a shape change cannot silently produce
    an empty build. An object without an ``abi`` is not a contract.
    """
    out: dict[str, CompiledArtifact] = {}
    source_asts = _forge_source_asts(payload)

    def walk(node: Any, hint: str = "", path: str = "") -> None:
        if isinstance(node, list):
            for item in node:
                walk(item, hint, path)
            return
        if not isinstance(node, dict):
            return
        if "abi" in node:
            abi = node.get("abi")
            if abi is None:
                return
            evm = node.get("evm") if isinstance(node.get("evm"), dict) else {}
            bytecode = node.get("bytecode")
            if isinstance(bytecode, dict):
                bytecode = bytecode.get("object", "")
            if not bytecode and evm:
                bytecode = (evm.get("bytecode") or {}).get("object", "")
            deployed = node.get("deployedBytecode")
            if isinstance(deployed, dict):
                deployed = deployed.get("object", "")
            if not deployed and evm:
                deployed = (evm.get("deployedBytecode") or {}).get("object", "")
            raw_name = node.get("contractName") or hint or path
            name = str(raw_name).split(":")[-1] if raw_name else "contract"
            out[name] = CompiledArtifact(
                contract=name, abi=list(abi), bytecode=str(bytecode or ""),
                path=path or hint, runtime_bytecode=str(deployed or ""),
                storage_layout=dict(node.get("storageLayout") or {}),
                ast=dict(node.get("ast") or {}),
            )
            return
        for key, value in node.items():
            text = str(key)
            child_hint = hint if text in ("contract", "contracts") else text.split(":")[-1]
            if text.endswith(".sol") or (not path and isinstance(value, (dict, list))):
                child_path = text
            else:
                child_path = path
            walk(value, child_hint, child_path)

    walk(payload)
    for name, artifact in list(out.items()):
        if artifact.ast:
            continue
        path = str(artifact.path)
        ast = (source_asts.get(path)
               or source_asts.get(path.split(":", 1)[0])
               or next((ast for source, ast in source_asts.items()
                        if source.endswith("/" + path) or source.endswith(path)),
                       {}))
        if ast:
            out[name] = replace(artifact, ast=ast)
    return out


def parse_solc_combined_json(payload: Any) -> dict[str, CompiledArtifact]:
    """Parse ``solc --combined-json abi,bin`` output into artifacts."""
    out: dict[str, CompiledArtifact] = {}
    if not isinstance(payload, dict):
        return out
    contracts = payload.get("contracts") or {}
    if not isinstance(contracts, dict):
        return out
    sources = payload.get("sources") or {}
    for key, art in contracts.items():
        if not isinstance(art, dict):
            continue
        abi = art.get("abi")
        if isinstance(abi, str):
            abi = _loads(abi)
        if not isinstance(abi, list):
            continue
        name = key.split(":")[-1]
        source_name = key.split(":", 1)[0]
        source = sources.get(source_name) if isinstance(sources, dict) else None
        ast = source.get("AST") if isinstance(source, dict) else None
        layout = art.get("storage-layout")
        # solc < 0.7 emits combined-json storage-layout as a JSON string.
        if isinstance(layout, str):
            layout = _loads(layout)
        out[name] = CompiledArtifact(
            contract=name, abi=abi, bytecode=str(art.get("bin", "")),
            path=str(key), runtime_bytecode=str(art.get("bin-runtime", "")),
            storage_layout=dict(layout or {}) if isinstance(layout, dict) else {},
            ast=dict(ast or {}),
        )
    return out


# --------------------------------------------------------------------------- #
# Standard-JSON compile (in-engine, no framework)
# --------------------------------------------------------------------------- #

#: Outputs requested from the compiler. ``""`` is the per-source-unit selector
#: that carries the AST; ``*`` selects every contract's ABI, bytecode and layout.
STANDARD_JSON_OUTPUTS: tuple[str, ...] = (
    "abi",
    "evm.bytecode.object",
    "evm.deployedBytecode.object",
    # The byte ranges solc fills with immutable values: the only way to compare
    # a source that declares immutables without the deployment's constructor args.
    "evm.deployedBytecode.immutableReferences",
    "storageLayout",
)


#: The EVM version names solc accepts in Standard JSON. solc is case-sensitive
#: here (``cancun``) while a ``foundry.toml`` writes the display name
#: (``Cancun``): passing one through verbatim made the whole compile fail with
#: "Invalid EVM version requested", which dropped every such tree to the lexer.
_EVM_VERSIONS = frozenset({
    "homestead", "tangerinewhistle", "spuriousdragon", "byzantium",
    "constantinople", "petersburg", "istanbul", "berlin", "london", "paris",
    "shanghai", "cancun", "prague", "osaka",
})


def normalise_evm_version(value: str) -> str:
    """The solc spelling of a declared EVM version, or ``""`` when unrecognised.

    An unknown name is dropped rather than passed through: solc rejects the whole
    compile, and a compile that fails for a spelling is a build failure that is
    not a clean build. Dropping it keeps the compiler's default, and the caller
    records which version it used.
    """
    text = (value or "").strip().strip('"').strip("'").lower()
    return text if text in _EVM_VERSIONS else ""


def standard_json_input(
    files: dict[str, str],
    *,
    entry_files: Optional[list[str]] = None,
    remappings: list[str] | None = None,
    optimizer: Optional[bool] = None,
    optimizer_runs: Optional[int] = None,
    via_ir: Optional[bool] = None,
    evm_version: str = "",
    bytecode_hash: str = "",
    cbor_metadata: Optional[bool] = None,
    revert_strings: str = "",
    outputs: tuple[str, ...] = STANDARD_JSON_OUTPUTS,
) -> dict[str, Any]:
    """Build a solc standard-JSON input from in-memory sources.

    ``entry_files`` restricts the compile to a target's import closure; every
    file it names must be present in ``files`` (a caller that wants a different
    subset passes a filtered dict). Nothing is written to disk, so the compile
    needs no Foundry project and no human.
    """
    chosen = {path: files[path] for path in (entry_files or files) if path in files}
    settings: dict[str, Any] = {
        "outputSelection": {
            "*": {"*": list(outputs), "": ["ast"]},
        },
    }
    if remappings:
        settings["remappings"] = list(remappings)
    metadata: dict[str, Any] = {}
    if cbor_metadata is not None:
        # ``cbor_metadata = false`` in foundry.toml writes no CBOR trailer at
        # all; ignoring it leaves a 13-byte tail the deployment does not have,
        # so a byte-identical source reads as a length mismatch.
        metadata["appendCBOR"] = bool(cbor_metadata)
    if optimizer is not None:
        settings["optimizer"] = {
            "enabled": bool(optimizer),
            **({"runs": int(optimizer_runs)} if optimizer_runs is not None else {}),
        }
    elif optimizer_runs is not None:
        settings["optimizer"] = {"enabled": True, "runs": int(optimizer_runs)}
    if via_ir is not None:
        settings["viaIR"] = bool(via_ir)
    normalised_evm = normalise_evm_version(evm_version)
    if normalised_evm:
        settings["evmVersion"] = normalised_evm
    if bytecode_hash:
        # "none" appends only the solc version to the CBOR trailer, so a
        # deployment built that way reproduces byte-for-byte; "ipfs" (solc's
        # default) appends a source-hash that depends on the exact file set.
        metadata["bytecodeHash"] = bytecode_hash
    if metadata:
        settings["metadata"] = metadata
    if revert_strings:
        # ``debug.revertStrings`` decides whether panic/reason strings stay in
        # the runtime: ``strip`` is worth ~1 KB per contract. A build that used
        # it cannot be reproduced without it (measured on Across's SpokePool:
        # 22,866 bytes without the setting, 21,708 with it).
        settings["debug"] = {"revertStrings": revert_strings}
    return {
        "language": "Solidity",
        "sources": {path: {"content": text} for path, text in chosen.items()},
        "settings": settings,
    }


def parse_solc_standard_json(payload: Any) -> dict[str, CompiledArtifact]:
    """Parse ``solc --standard-json`` output into artifacts, keeping the AST.

    An object without an ABI is not a contract; a source-unit AST is attached to
    every contract defined in that file. A malformed shape yields no artifact
    rather than a guessed one, so a caller sees a real gap.
    """
    out: dict[str, CompiledArtifact] = {}
    if not isinstance(payload, dict):
        return out
    source_asts: dict[str, dict] = {}
    for path, source in (payload.get("sources") or {}).items():
        if isinstance(source, dict) and isinstance(source.get("ast"), dict):
            source_asts[str(path)] = source["ast"]
    contracts = payload.get("contracts")
    if not isinstance(contracts, dict):
        return out
    for source_path, by_name in contracts.items():
        if not isinstance(by_name, dict):
            continue
        for name, art in by_name.items():
            if not isinstance(art, dict):
                continue
            abi = art.get("abi")
            if not isinstance(abi, list):
                continue
            evm_raw = art.get("evm")
            evm: dict[Any, Any] = evm_raw if isinstance(evm_raw, dict) else {}
            bc_raw = evm.get("bytecode")
            bc: dict[Any, Any] = bc_raw if isinstance(bc_raw, dict) else {}
            dep_raw = evm.get("deployedBytecode")
            dep: dict[Any, Any] = dep_raw if isinstance(dep_raw, dict) else {}
            bytecode = bc.get("object", "")
            deployed = dep.get("object", "")
            layout = art.get("storageLayout")
            immutable_refs = dep.get("immutableReferences")
            out[str(name)] = CompiledArtifact(
                contract=str(name),
                abi=list(abi),
                bytecode=str(bytecode or ""),
                path=str(source_path),
                runtime_bytecode=str(deployed or ""),
                storage_layout=dict(layout or {}) if isinstance(layout, dict) else {},
                ast=dict(source_asts.get(str(source_path)) or {}),
                immutable_references=(dict(immutable_refs)
                                      if isinstance(immutable_refs, dict) else {}),
            )
    return out


def solc_errors(payload: Any) -> list[str]:
    """The compiler's error-severity diagnostics, never its warnings."""
    if not isinstance(payload, dict):
        return []
    out: list[str] = []
    for error in payload.get("errors") or []:
        if isinstance(error, dict) and error.get("severity") == "error":
            text = str(error.get("formattedMessage") or error.get("message") or "").strip()
            if text:
                out.append(text.splitlines()[0][:500])
    return out


def parse_solc_output(payload: Any) -> dict[str, CompiledArtifact]:
    """Read a standard-JSON *or* combined-json payload, whichever it is.

    Both shapes are produced by real solc invocations (``--standard-json`` and
    ``--combined-json``), and a caller that only knows "solc printed this" should
    not have to guess which. Standard-JSON is tried first because it is the one
    that carries the AST; an empty result falls back to combined-json.
    """
    artifacts = parse_solc_standard_json(payload)
    if artifacts:
        return artifacts
    artifacts = parse_solc_combined_json(payload)
    if artifacts:
        return artifacts
    # ``forge build --json`` prints a flat ``"path:Name" -> {abi, bytecode,
    # deployedBytecode}`` map, and Foundry is one of the compilers this seam
    # invokes. Reading only the two solc shapes reported a successful build as
    # INCOMPLETE.
    return parse_forge_artifacts(payload)


# --------------------------------------------------------------------------- #
# Compile
# --------------------------------------------------------------------------- #

def compile_standard_json(
    sources: dict[str, str],
    compiler: str,
    *,
    cwd: Optional[str | Path] = None,
    base_path: str = "",
    include_paths: list[str] | None = None,
    allow_paths: list[str] | None = None,
    remappings: list[str] | None = None,
    optimizer: Optional[bool] = None,
    optimizer_runs: Optional[int] = None,
    via_ir: Optional[bool] = None,
    evm_version: str = "",
    bytecode_hash: str = "",
    cbor_metadata: Optional[bool] = None,
    revert_strings: str = "",
    outputs: tuple[str, ...] = STANDARD_JSON_OUTPUTS,
    timeout: int = 180,
    runner=None,
    entry_files: Optional[list[str]] = None,
) -> CompileOutcome:
    """Compile in-memory sources with ``solc --standard-json``.

    This is the in-engine compile: it needs no Foundry project and no human, and
    it returns ABI, creation/runtime bytecode, storage layout and the source-unit
    AST in one pass. ``sources`` maps the compiler-visible path (as it appears in
    an import) to its content; imports that resolve to files on disk are found
    through ``base_path``/``include_paths``/``allow_paths``, exactly as the
    command-line compiler finds them.

    Fail-closed: a compiler that prints no parseable artifact, or reports an
    error-severity diagnostic, is ``INCOMPLETE`` with the compiler's own reason --
    never a clean build.
    """
    invoke = runner or subprocess.run
    payload_in = standard_json_input(
        sources,
        entry_files=entry_files,
        remappings=remappings,
        optimizer=optimizer,
        optimizer_runs=optimizer_runs,
        via_ir=via_ir,
        evm_version=evm_version,
        bytecode_hash=bytecode_hash,
        cbor_metadata=cbor_metadata,
        revert_strings=revert_strings,
        outputs=outputs,
    )
    cmd = [compiler, "--standard-json"]
    if base_path:
        cmd += ["--base-path", base_path]
    for include in include_paths or []:
        cmd += ["--include-path", include]
    if allow_paths:
        cmd += ["--allow-paths", ",".join(allow_paths)]
    # Remappings belong in the standard-JSON ``settings`` block (supplied by
    # ``standard_json_input``), never on the command line: solc refuses
    # ``--remappings`` together with ``--standard-json`` ("Import remappings are
    # not accepted on the command line in Standard JSON mode"). Passing them here
    # failed every project that declares one, which forced the lexer fallback.

    try:
        proc = invoke(cmd, input=json.dumps(payload_in), cwd=str(cwd) if cwd else None,
                      capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CompileOutcome("solc", "INCOMPLETE", reason=f"compiler failed: {exc}")

    payload = _loads(proc.stdout or "")
    artifacts = parse_solc_output(payload)
    errors = solc_errors(payload)
    if getattr(proc, "returncode", 0) != 0 or errors or not artifacts:
        reason = "the compiler produced no parseable artifacts (a build failure is not a clean build)"
        detail = errors[0] if errors else ""
        if not detail:
            for line in (proc.stderr or proc.stdout or "").splitlines():
                if line.strip():
                    detail = line.strip()[:500]
                    break
        if detail:
            reason += ": " + detail
        return CompileOutcome("solc", "INCOMPLETE", artifacts=artifacts, reason=reason,
                              output=(proc.stdout or proc.stderr or "")[:2000])
    return CompileOutcome("solc", "OK", artifacts=artifacts,
                          reason=f"compiled {len(artifacts)} contract(s) with solc")


def compile_solc_input(
    build_input: Any,
    compiler: str,
    *,
    timeout: int = 180,
    runner=None,
) -> CompileOutcome:
    """Compile a published standard-JSON input **verbatim**.

    The input carries its own ``outputSelection`` and settings, so nothing is
    reconstructed: the compile is the deployment's own build, which is what makes
    a byte-identical result meaningful. A compiler that prints no parseable
    artifact, or reports an error, is ``INCOMPLETE`` with the compiler's own
    reason.
    """
    invoke = runner or subprocess.run
    payload_in = {
        "language": "Solidity",
        "sources": {path: {"content": text}
                    for path, text in build_input.sources.items()},
        "settings": dict(build_input.settings or {}),
    }
    try:
        proc = invoke([compiler, "--standard-json"], input=json.dumps(payload_in),
                      capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CompileOutcome("solc", "INCOMPLETE", reason=f"compiler failed: {exc}")
    payload = _loads(proc.stdout or "")
    artifacts = parse_solc_output(payload)
    errors = solc_errors(payload)
    if getattr(proc, "returncode", 0) != 0 or errors or not artifacts:
        reason = ("the build input produced no parseable artifacts "
                  "(a build failure is not a clean build)")
        detail = errors[0] if errors else ""
        if not detail:
            for line in (proc.stderr or proc.stdout or "").splitlines():
                if line.strip():
                    detail = line.strip()[:500]
                    break
        if detail:
            reason += ": " + detail
        return CompileOutcome("solc", "INCOMPLETE", artifacts=artifacts,
                              reason=reason,
                              output=(proc.stdout or proc.stderr or "")[:2000])
    return CompileOutcome("solc", "OK", artifacts=artifacts,
                          reason=f"compiled {len(artifacts)} contract(s) from its own build input")


def compile_project(
    root: str | Path,
    *,
    compatibility: Optional[CompatibilityRecord],
    target_component: str,
    repository: str,
    commit: str = "",
    timeout: int = 600,
) -> CompileOutcome:
    """Compile ``root`` under the gate. Fail-closed: a block never invokes a tool."""
    if compatibility is None:
        return CompileOutcome("", "BLOCKED",
                              reason="no compatibility record; nothing was compiled")
    decision = bind(compatibility, ExecutionTarget(
        name=target_component, repository=repository, commit=commit))
    if decision.decision != "ADMIT":
        return CompileOutcome("", "BLOCKED",
                              reason="gate refused: " + "; ".join(decision.reasons))

    compiler = find_compiler()
    if compiler is None:
        return CompileOutcome("", "BLOCKED",
                              reason="no Solidity compiler (forge/solc) is installed on "
                                     "this host; nothing was compiled")
    tool, path = compiler
    # solc resolves ``--base-path`` relative to its own cwd, which is the root
    # too, so a relative root compiles the wrong tree (root/root). Resolve once.
    root = Path(root).expanduser().resolve()

    output = ""
    try:
        if tool == "forge":
            # ``forge build --json`` prints an empty contracts map when the
            # cache is warm. A one-shot compile must ask for the artifacts, so
            # force a rebuild rather than reporting a cached success as empty.
            proc = subprocess.run([path, "build", "--force", "--json"],
                                  cwd=str(root),
                                  capture_output=True, text=True, timeout=timeout)
            output = proc.stdout or proc.stderr or ""
            artifacts = parse_forge_artifacts(_loads(proc.stdout or ""))
        else:
            files = sorted(str(p) for p in root.rglob("*.sol"))
            if not files:
                return CompileOutcome(tool, "INCOMPLETE", reason="no .sol files under root")
            # A tree that is a *subdirectory* of its own project (a vendored
            # ``src/`` under ``remappings.txt``) imports ``lib/...`` sources that
            # are outside it. solc's standard JSON resolves an import only from
            # the input map or the include paths, so the whole project is read
            # and keyed relative to its root, and the entry files are the subset
            # under ``root``. Without this the compile is a ParserError and the
            # tree falls back to the lexer.
            from .solc import _entries_in_project, project_source_map

            project_root = _project_root(root)
            _project, sources = project_source_map(project_root)
            entry_files = _entries_in_project(
                [Path(f).resolve().relative_to(root).as_posix() for f in files],
                sources)
            if not entry_files:
                entry_files = [rel for rel in sources
                               if Path(rel).name in {Path(f).name for f in files}]
            # A project declares its remappings beside its config, which is
            # often an *ancestor* of the directory being compiled (a vendored
            # tree's ``src/`` under its own ``remappings.txt``). Without them
            # every ``forge-std/`` or ``@openzeppelin/`` import is unresolved and
            # the whole tree falls back to the lexer.
            from .solc import discover_compile_inputs, resolve_compiler_for_tree

            include_paths, remappings, _libs = discover_compile_inputs(root)
            remappings = _relative_remappings(remappings, project_root)
            # The tree's own pin decides the compiler, not the binary that
            # happens to be installed: a 0.8.28 project compiled with 0.8.26 is
            # a ParserError and a lexer fallback, which reads as coverage loss.
            resolved, why = resolve_compiler_for_tree(root, sources)
            if resolved is not None:
                _tool, path = resolved
            elif why:
                return CompileOutcome(tool, "BLOCKED", reason=why)
            outcome = compile_standard_json(
                sources, path, cwd=project_root, base_path=str(project_root),
                include_paths=include_paths,
                allow_paths=[str(project_root), *include_paths],
                remappings=remappings, timeout=timeout,
                entry_files=entry_files)
            artifacts = outcome.artifacts
            output = outcome.output or ""
            if outcome.status != "OK":
                return CompileOutcome(tool, "INCOMPLETE", artifacts=artifacts,
                                      reason=outcome.reason, output=outcome.output)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CompileOutcome(tool, "INCOMPLETE", reason=f"could not complete: {exc}")

    if not artifacts:
        # ``proc`` only exists on the forge path; the solc path carries its own
        # output, so a missing artifact must not raise ``UnboundLocalError``
        # where the contract is a fail-closed verdict.
        return CompileOutcome(tool, "INCOMPLETE",
                              reason="the compiler produced no parseable artifacts "
                                     "(a build failure is not a clean build)",
                              output=output[:2000])
    return CompileOutcome(tool, "OK", artifacts=artifacts,
                          reason=f"compiled {len(artifacts)} contract(s) with {tool}")


def _project_root(root: Path) -> Path:
    """The project ``root`` belongs to: the nearest ancestor that declares one."""
    for origin in [root, *list(root.parents)[:3]]:
        if (origin / "foundry.toml").is_file() or (origin / "remappings.txt").is_file():
            return origin
    return root


def _relative_remappings(remappings: list[str], project_root: Path) -> list[str]:
    """Remapping targets relative to the project root, so they match source keys."""
    out: list[str] = []
    for remap in remappings:
        if "=" not in remap:
            continue
        prefix, target = remap.split("=", 1)
        trailing = target.endswith("/")
        try:
            target = Path(target).resolve().relative_to(
                project_root.resolve()).as_posix()
        except (OSError, ValueError):
            pass
        out.append(f"{prefix}={target}" + ("/" if trailing and not target.endswith("/") else ""))
    return out


def models_from_compiled(outcome: CompileOutcome) -> dict[str, Any]:
    """A :class:`SystemModel` per compiled contract, read from its ABI."""
    from ..solidity.abi import propose_model_from_abi

    return {
        name: propose_model_from_abi(art.abi, target_name=name)
        for name, art in outcome.artifacts.items()
    }
