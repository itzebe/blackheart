"""CodeQL -- deep semantic queries over a compiled database.

CodeQL is not a linter with a database bolted on: it extracts a *relational*
model of the program (types, call graph, data flow, control flow) into a CodeQL
database, and then evaluates queries over it. That is the capability this
repository cannot get from a text or AST pass and does not get from any other
adapter: interprocedural taint across functions, modules and (for some
languages) library boundaries.

Its execution has three parts and the adapter performs all three, because a
"run" that skips the first is not a CodeQL run:

  1. ``codeql database create`` -- extract the database with the target's own
     toolchain (interpreted languages need no build; a compiled language is
     extracted with ``--build-mode=none``, which is a *declared* under-
     approximation recorded on the run),
  2. ``codeql database analyze`` -- evaluate the language's security suite over
     that database and write SARIF,
  3. normalisation -- SARIF results become :class:`NormalizedFinding` leads.

Load-bearing honesty rules:

  * **The CLI licence is a gate, not a footnote.** The CodeQL CLI is free for
    code that is itself open source and requires a paid GitHub Advanced Security
    licence otherwise. The adapter therefore refuses (``UNSUPPORTED``, with the
    reason) unless the caller declares ``license="open-source"`` for the target.
    It cannot verify a licence claim, so it records who made it.
  * **A clean database is not a clean target.** No findings means "no query in
    this suite fired", never "safe"; a compiled language analysed without a
    build is ``PARTIAL`` and says so.
  * **Engine output is untrusted evidence.** Every finding is a lead
    (``reproduction_status="not_attempted"``); the orchestrator resets each
    disposition to ``NEEDS_MORE_EVIDENCE``. Nothing here promotes a CodeQL
    result.
  * **No install without consent.** The bundle carries a licence that a human
    accepts on download, so this adapter never installs CodeQL. ``verify_health``
    reports MISSING with the exact remedy.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Optional

from ..models import utcnow
from .contract import (
    EngineState,
    Health,
    EngineUnavailable,
    ExecutionMetadata,
    ExecutionResult,
    redact_secrets,
    run_bounded,
)
from .sarif_rules import category_for as _category_for
from .sarif_rules import cwe_for as _cwe_for
from .schema import NormalizedFinding
from .solidity.base import SolidityEngineAdapter

#: Source suffix -> the CodeQL extractor's language name.
_LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".jsx": "javascript", ".ts": "javascript",
    ".tsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".java": "java",
    ".go": "go",
    ".c": "cpp", ".h": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hh": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".swift": "swift",
}

#: The query suite each language ships under ``codeql/<lang>-queries``.
_SUITES: dict[str, str] = {
    "python": "python-security-and-quality.qls",
    "javascript": "javascript-security-and-quality.qls",
    "java": "java-security-and-quality.qls",
    "go": "go-security-and-quality.qls",
    "cpp": "cpp-security-and-quality.qls",
    "csharp": "csharp-security-and-quality.qls",
    "ruby": "ruby-security-and-quality.qls",
    "swift": "swift-security-and-quality.qls",
}

#: Languages whose extractor needs a build. ``--build-mode=none`` extracts
#: without one, which loses anything only a real compile produces, so the run is
#: reported PARTIAL rather than COMPLETED.
_COMPILED = frozenset({"java", "go", "cpp", "csharp", "swift"})

#: Directories that are never the target's own code at any depth.
_ANY_SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv",
                            ".tox", ".mypy_cache", ".pytest_cache"})

#: Vendored or generated trees, skipped only at the target root: a nested
#: ``src/lib`` is a module of the project, while a root ``lib/`` is a dependency
#: (Foundry's, npm's, a vendored SDK's). Skipping the nested one would hide code
#: the target ships, so only the root form is excluded.
_ROOT_SKIP_DIRS = frozenset({"lib", "vendor", "dist", "build", "out", "cache",
                             "artifacts", "coverage", "dependencies"})

#: What a caller must declare before CodeQL may read the target.
_OPEN_SOURCE = frozenset({"open-source", "open source", "osi-approved", "osi"})

#: The licence text quoted in every refusal, so the boundary is never implicit.
_LICENCE_REASON = (
    "the CodeQL CLI licence covers open-source code only (a paid GitHub Advanced "
    "Security licence is required for private code); declare license='open-source' "
    "on the target to run it")

_INSTALL_REMEDY = (
    "download the official CLI bundle from "
    "https://github.com/github/codeql-cli-binaries/releases (accepting its licence), "
    "then put `codeql` on PATH or set $BLACKHEART_CODEQL. The adapter never "
    "installs it: the download is a licence acceptance only a human can make")


def detect_codeql_language(root: Path) -> Optional[str]:
    """The CodeQL language the target is mostly written in, or ``None``."""
    counts: dict[str, int] = {}
    root = Path(root)
    if root.is_file():
        return _LANGUAGE_BY_SUFFIX.get(root.suffix.lower())
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root).parts
        if any(part in _ANY_SKIP_DIRS for part in relative):
            continue
        if relative and relative[0] in _ROOT_SKIP_DIRS:
            continue
        language = _LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
        if language:
            counts[language] = counts.get(language, 0) + 1
    if not counts:
        return None
    return max(sorted(counts), key=lambda name: counts[name])


class CodeQLAdapter(SolidityEngineAdapter):
    name = "codeql"
    upstream_url = "https://github.com/github/codeql-cli-binaries"
    license_id = "CodeQL CLI licence (free for open-source code only)"
    description = "Deep semantic queries over a CodeQL database (SARIF)"
    #: ``codeql database analyze`` exits 0 whether or not a query fired; only
    #: the SARIF report distinguishes clean from findings.
    CLEAN_EXIT_CODES = frozenset({0})
    FINDING_EXIT_CODES = frozenset()
    DEFAULT_TIMEOUT_S = 3600.0

    def analysis_methods(self) -> tuple[str, ...]:
        return ("static-analysis", "semantic-queries", "dataflow")

    def target_types(self) -> tuple[str, ...]:
        return ("python-project", "javascript-project", "java-project",
                "go-project", "cpp-project", "csharp-project", "ruby-project",
                "swift-project", "any-source-tree")

    # -- discovery --------------------------------------------------------- #
    def verify_health(self) -> Health:
        if self.paths() is None:
            return Health(state=EngineState.MISSING,
                          detail=f"codeql is not installed: {_INSTALL_REMEDY}")
        return super().verify_health()

    def inspect_version(self) -> str:
        paths = self.paths()
        if paths is None:
            return ""
        cwd = self.workspace if self.workspace.is_dir() else Path.home()
        try:
            out = run_bounded([paths.binary, "version"], cwd=cwd, timeout_s=120.0,
                              max_output_bytes=64 * 1024)
        except OSError:
            return ""
        text = (out.stdout or "") + (out.stderr or "")
        for line in text.splitlines():
            if line.lower().startswith("codeql command-line toolchain release"):
                return line.split()[-1].rstrip(".")
        return ""

    # -- language and licence ---------------------------------------------- #
    def resolve_language(self, root: Path, options: dict) -> Optional[str]:
        declared = str(options.get("language") or self.config.get("language") or "")
        if declared:
            declared = declared.lower()
            return declared if declared in _SUITES else None
        return detect_codeql_language(root)

    def check_licence(self, options: dict) -> tuple[bool, str]:
        declared = str(options.get("license") or options.get("codeql_license")
                       or self.config.get("license") or "").strip().lower()
        if declared in _OPEN_SOURCE:
            return True, declared
        return False, declared

    def validate_configuration(self) -> tuple[bool, str]:
        # A licence declaration is per target, not per host, so it cannot be
        # checked here; the run refuses without one.
        return True, "ok"

    # -- execution --------------------------------------------------------- #
    def prepare_execution(self, target: str, **options: Any) -> ExecutionMetadata:
        root = self._project_root(target)
        return ExecutionMetadata(
            engine=self.name,
            version=self.inspect_version(),
            argv=self._create_argv(root, options),
            cwd=str(root),
            started_at=utcnow(),
            target=str(root),
        )

    def _create_argv(self, root: Path, options: dict) -> list[str]:
        paths = self.paths()
        binary = paths.binary if paths else "codeql"
        language = str(options.get("language") or self.config.get("language")
                       or detect_codeql_language(root) or "python")
        argv = [binary, "database", "create", str(self._db_dir()),
                f"--language={language}", f"--source-root={root}", "--overwrite",
                "--quiet"]
        if language in _COMPILED:
            argv.append("--build-mode=none")
        return argv

    def _analyze_argv(self, language: str) -> list[str]:
        paths = self.paths()
        binary = paths.binary if paths else "codeql"
        pack = f"codeql/{language}-queries"
        return [binary, "database", "analyze", str(self._db_dir()),
                f"{pack}:codeql-suites/{_SUITES[language]}",
                "--format=sarif-latest", f"--output={self._sarif_path()}",
                "--quiet"]

    def _pack_argv(self, language: str) -> list[str]:
        paths = self.paths()
        binary = paths.binary if paths else "codeql"
        return [binary, "pack", "download", f"codeql/{language}-queries"]

    def _db_dir(self) -> Path:
        return self._scratch_dir() / "codeql-db"

    def _sarif_path(self) -> Path:
        return self._scratch_dir() / "codeql.sarif"

    def execute_scan(self, target: str, **options: Any) -> ExecutionResult:
        health = self.verify_health()
        if health.state in (EngineState.MISSING, EngineState.CONFIGURATION_ERROR):
            raise EngineUnavailable(health.detail)

        root = self._project_root(target)
        meta = self.prepare_execution(target, **options)

        allowed, declared = self.check_licence(options)
        if not allowed:
            meta.state = EngineState.UNSUPPORTED
            meta.note = (f"licence not declared ({declared or 'none'}): "
                         f"{_LICENCE_REASON}")
            meta.finished_at = utcnow()
            return ExecutionResult(metadata=meta, raw_stderr=meta.note)

        language = self.resolve_language(root, options)
        if language is None:
            meta.state = EngineState.UNSUPPORTED
            meta.note = ("no CodeQL-supported language found in the target "
                         f"(supports {', '.join(sorted(_SUITES))}); declare "
                         "language= to force one")
            meta.finished_at = utcnow()
            return ExecutionResult(metadata=meta, raw_stderr=meta.note)

        timeout_s = float(options.get("timeout_s") or self.config.get("timeout_s")
                          or self.DEFAULT_TIMEOUT_S)
        env = self._build_env(root)
        cancel = options.get("cancel_event")

        # A stale database or report would be read as this run's result.
        for stale in (self._db_dir(), self._sarif_path()):
            try:
                if stale.is_dir():
                    shutil.rmtree(stale, ignore_errors=True)
                else:
                    stale.unlink(missing_ok=True)
            except OSError:
                pass

        analyze_argv = self._analyze_argv(language)
        meta.argv = self._create_argv(root, options)
        meta.commands = [list(meta.argv), list(analyze_argv)]
        notes: list[str] = [f"language {language}"]
        if language in _COMPILED:
            notes.append("extracted with --build-mode=none (no build command "
                         "supplied), so compile-dependent analysis is incomplete")

        try:
            created = run_bounded(meta.argv, cwd=meta.cwd, env=env,
                                  timeout_s=timeout_s, cancel_event=cancel)
        except OSError as exc:
            meta.state = EngineState.FAILED
            meta.note = f"could not execute codeql: {exc}"
            meta.finished_at = utcnow()
            return ExecutionResult(metadata=meta, raw_stderr=str(exc))

        if created.timed_out or created.cancelled:
            meta.state = (EngineState.CANCELLED if created.cancelled
                          else EngineState.FAILED)
            meta.note = "cancelled" if created.cancelled else "timeout during database create"
            meta.timed_out = created.timed_out
            meta.cancelled = created.cancelled
            meta.exit_code = created.returncode
            meta.finished_at = utcnow()
            return ExecutionResult(metadata=meta,
                                   raw_stdout=redact_secrets(created.stdout),
                                   raw_stderr=redact_secrets(created.stderr))

        if created.returncode != 0:
            meta.exit_code = created.returncode
            meta.state = EngineState.FAILED
            meta.note = _with_hint(f"database create exited {created.returncode}",
                                   created.stderr, created.stdout)
            meta.finished_at = utcnow()
            return ExecutionResult(metadata=meta,
                                   raw_stdout=redact_secrets(created.stdout),
                                   raw_stderr=redact_secrets(created.stderr))

        analyzed = run_bounded(analyze_argv, cwd=meta.cwd, env=env,
                               timeout_s=timeout_s, cancel_event=cancel)
        pack_attempt: Optional[str] = None
        if analyzed.returncode != 0 and _names_a_missing_pack(
                (analyzed.stderr or "") + (analyzed.stdout or "")):
            # A fresh host has the CLI but none of its query packs; CodeQL's own
            # remedy is `pack download`, which the official registry serves.
            pack_argv = self._pack_argv(language)
            meta.commands.append(list(pack_argv))
            packed = run_bounded(pack_argv, cwd=meta.cwd, env=env,
                                 timeout_s=timeout_s, cancel_event=cancel)
            pack_attempt = (f"pack download exited {packed.returncode}: "
                            f"{_error_line(packed.stderr) or 'ok'}")
            if packed.returncode == 0:
                analyzed = run_bounded(analyze_argv, cwd=meta.cwd, env=env,
                                       timeout_s=timeout_s, cancel_event=cancel)
        if pack_attempt:
            notes.append(pack_attempt)

        meta.finished_at = utcnow()
        meta.exit_code = analyzed.returncode
        meta.timed_out = analyzed.timed_out
        meta.cancelled = analyzed.cancelled
        meta.output_sha256 = analyzed.output_sha256

        artifacts, records = self._collect(root)
        parsed = records is not None
        if analyzed.cancelled:
            meta.state = EngineState.CANCELLED
            notes.append("cancelled during database analyze")
        elif analyzed.timed_out:
            meta.state = EngineState.FAILED
            notes.append("timeout during database analyze")
        elif not parsed:
            meta.state = EngineState.FAILED
            notes.append(f"database analyze exited {analyzed.returncode} with no "
                         "parseable SARIF")
        elif language in _COMPILED:
            meta.state = EngineState.PARTIAL
        else:
            meta.state = EngineState.COMPLETED
        if meta.state is EngineState.FAILED:
            hint = _error_line(analyzed.stderr) or _error_line(analyzed.stdout)
            if hint:
                notes.append(hint)
        meta.note = "; ".join(notes)

        return ExecutionResult(
            metadata=meta,
            raw_stdout=redact_secrets(analyzed.stdout),
            raw_stderr=redact_secrets(analyzed.stderr),
            artifacts=artifacts,
            raw_records=records or [],
        )

    # -- artifacts and normalisation --------------------------------------- #
    def _collect(self, root: Path, stdout: str = "",
                 stderr: str = "") -> tuple[dict[str, str], Optional[list[dict]]]:
        # The SARIF report is written where the adapter ran it, not under ``root``;
        # the parameters exist to satisfy the shared Solidity contract.
        report = self._sarif_path()
        if not report.is_file():
            return {}, None
        data = self._read_json(report)
        if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
            return {"codeql.sarif": str(report)}, None
        rule_meta: dict[str, dict] = {}
        for run in data["runs"]:
            driver = ((run.get("tool") or {}).get("driver") or {})
            for rule in driver.get("rules") or []:
                if isinstance(rule, dict) and rule.get("id"):
                    rule_meta[str(rule["id"])] = rule
        records: list[dict] = []
        for run in data["runs"]:
            for result in run.get("results") or []:
                if not isinstance(result, dict):
                    continue
                merged = dict(result)
                merged["_rule_meta"] = rule_meta.get(str(result.get("ruleId") or ""), {})
                records.append(merged)
        return {"codeql.sarif": str(report)}, records

    def normalize_findings(self, result: ExecutionResult) -> list[NormalizedFinding]:
        version = result.metadata.version
        artifact = result.artifacts.get("codeql.sarif", "")
        findings: list[NormalizedFinding] = []
        for record in result.raw_records:
            finding = self._normalize_one(record, version, result, artifact)
            if finding is not None:
                findings.append(finding)
        return findings

    def _normalize_one(self, record: dict, version: str, result: ExecutionResult,
                       artifact: str) -> Optional[NormalizedFinding]:
        rule_id = str(record.get("ruleId") or "").strip()
        if not rule_id:
            return None
        rule_meta = record.get("_rule_meta") or {}
        if not isinstance(rule_meta, dict):
            rule_meta = {}
        locations = record.get("locations") or [{}]
        first = locations[0] if locations and isinstance(locations[0], dict) else {}
        physical = first.get("physicalLocation") or {}
        # CodeQL puts the line in the region and, unlike some engines, always
        # carries ``startLine`` for a resolved location.
        region = physical.get("region") or {}
        uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
        line = region.get("startLine") or region.get("start_line") or 0
        source_location = f"{uri}:{line}" if uri and line else uri
        code_flows = _code_flows(record)
        related = _related_locations(record)
        message = (record.get("message") or {}).get("text", "")
        level = record.get("level") or (rule_meta.get("defaultConfiguration")
                                        or {}).get("level")
        title = f"{rule_id} [{Path(uri).name}]" if uri else rule_id
        return NormalizedFinding(
            source_engine=self.name,
            engine_version=version,
            target_id=result.metadata.target,
            raw_artifact=artifact,
            category=_category_for(rule_id),
            title=title,
            description=str(message or rule_id),
            severity=str(level or "warning"),
            cwe=_cwe_for(rule_meta),
            confidence=str((rule_meta.get("properties") or {}).get("precision") or ""),
            component=Path(uri).stem if uri else "",
            source_location=source_location,
            code_flows=code_flows,
            related_locations=related,
            # A query result executes nothing: claiming steps or an attack
            # vector would be inventing evidence the engine never produced.
            attack_vector="",
            preconditions=[],
            exploit_steps=[],
            reproduction="",
            evidence_refs=[artifact] if artifact else [],
            execution_environment=f"codeql {version}",
            impact="",
            remediation="",
            raw={k: v for k, v in record.items() if k != "_rule_meta"},
        ).finalize()



def _location_text(location: dict) -> str:
    """One SARIF location as ``path:line`` (the same spelling the rest of the tool uses)."""
    physical = (location or {}).get("physicalLocation") or {}
    region = physical.get("region") or {}
    uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
    line = region.get("startLine") or region.get("start_line") or 0
    if uri and line:
        return f"{uri}:{line}"
    return uri or ""


def _code_flows(record: dict) -> list[list[str]]:
    """The result's own ``codeFlows`` as lists of ``path:line`` steps.

    A data-flow query (``py/command-line-injection``) reports a source-to-sink
    path; dropping it left the finding as a single location and lost the reason
    the engine called it reachable. An empty ``threadFlows`` is an empty list,
    never a synthesised one.
    """
    flows: list[list[str]] = []
    for flow in record.get("codeFlows") or []:
        if not isinstance(flow, dict):
            continue
        steps: list[str] = []
        for thread in flow.get("threadFlows") or []:
            for item in (thread or {}).get("locations") or []:
                text = _location_text((item or {}).get("location") or {})
                if text:
                    steps.append(text)
        if steps:
            flows.append(steps)
    return flows


def _related_locations(record: dict) -> list[str]:
    """The result's ``relatedLocations`` as ``path:line`` (order preserved)."""
    out: list[str] = []
    for item in record.get("relatedLocations") or []:
        text = _location_text(item if isinstance(item, dict) else {})
        if text:
            out.append(text)
    return out


def _names_a_missing_pack(text: str) -> bool:
    lowered = text.lower()
    return "pack" in lowered and ("not found" in lowered or "download" in lowered
                                  or "no such" in lowered)


def _error_line(text: str) -> str:
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("error") or "error:" in stripped.lower():
            return stripped[:300]
    return ""


def _with_hint(headline: str, *streams: str) -> str:
    for stream in streams:
        hint = _error_line(stream)
        if hint:
            return f"{headline}: {hint}"
    return headline


__all__ = ["CodeQLAdapter", "detect_codeql_language"]
