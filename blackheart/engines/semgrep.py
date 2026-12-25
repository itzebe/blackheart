"""Semgrep -- fast, multi-language, rule-based static analysis.

Semgrep is the one engine in the set that is **language-agnostic**: it parses
source structurally (not via a compiler) and matches declarative rules, so the
same adapter contributes breadth across Solidity, Vyper, Rust, Go, Python,
JavaScript/TypeScript and the rest of the tree a target ships. That breadth is
exactly what the orchestrator's cross-engine corroboration needs: an independent
*second* static opinion on a class Slither or the scanners already named.

Honest limits, stated once here and carried on every finding:

  * Semgrep does **not** execute the target and cannot prove exploitability. Its
    output is a *static observation* (``reproduction_status="not_attempted"``);
    the orchestrator resets every disposition to ``NEEDS_MORE_EVIDENCE``.
  * Its severity is a rule author's judgement, not our severity. ``--error`` is
    passed so the process exit code is unambiguous (0 = clean, 1 = findings,
    >=2 = the run failed), but the exit code is never read as a verdict: only a
    parseable SARIF report is.
  * A default registry config may carry no rules for an exotic language, and a
    clean run over such a config is "no lead within budget", never "safe". The
    operator can point ``config`` at a local rule file or a registry pack.

The adapter reuses :class:`~blackheart.engines.solidity.base.SolidityEngineAdapter`
for the bounded, gated execution machinery (binary resolution, exit-code
classification, secret redaction, per-run scratch); it overrides the identity,
the argv and the SARIF normalisation. It is registered under ``semgrep`` so the
orchestrator's dedup / corroboration / no-self-promotion gates apply unchanged.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

from ..models import utcnow
from .contract import ExecutionMetadata, ExecutionResult
from .schema import NormalizedFinding
from .solidity.base import SolidityEngineAdapter

#: Rule-id fragments -> a BLACKHEART attack category, so the orchestrator's
#: chain-correlation edges can fire on Semgrep output like any other engine's.
#: Matched as whole lower-case substrings; the first hit wins. An unmatched rule
#: stays ``static-analysis`` -- never a guessed category.
_RULE_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("reentrancy", "reentrancy"),
    ("delegatecall", "access-control"),
    ("tx-origin", "access-control"),
    ("suicidal", "access-control"),
    ("missing-zero-check", "access-control"),
    ("arbitrary-send", "access-control"),
    ("command-injection", "command-injection"),
    ("shell-true", "command-injection"),
    ("subprocess", "command-injection"),
    ("sql-injection", "sql-injection"),
    ("sqli", "sql-injection"),
    ("xss", "xss"),
    ("ssrf", "ssrf"),
    ("open-redirect", "open-redirect"),
    ("path-traversal", "path-traversal"),
    ("deserial", "deserialization"),
    ("csrf", "csrf"),
    ("redirect", "open-redirect"),
    ("injection", "injection"),
    ("hardcoded", "hardcoded-secret"),
    ("secret", "hardcoded-secret"),
    ("md5", "weak-crypto"),
    ("sha1", "weak-crypto"),
    ("weak-crypto", "weak-crypto"),
    ("insecure-hash", "weak-crypto"),
    ("overflow", "arithmetic"),
    ("underflow", "arithmetic"),
    ("unchecked", "silent-transfer-failure"),
    ("uninitialized", "uninitialized-state"),
)

_CWE_TAG = re.compile(r"CWE-(\d{1,4})", re.IGNORECASE)

#: Vendored / build / harness directories that are not the target's own code.
#: Excluding them keeps a dependency's rules-match from being attributed to the
#: target (the same hygiene every other reader in this repository applies).
_EXCLUDE_DIRS = ("lib", "node_modules", "out", "cache", "artifacts", "vendor",
                 ".git", "dist", "build", "coverage", "corpus", "crytic-export")


def _category_for(rule_id: str) -> str:
    text = rule_id.lower()
    for fragment, category in _RULE_CATEGORIES:
        if fragment in text:
            return category
    return "static-analysis"


def _cwe_for(rule_meta: dict) -> str:
    properties = rule_meta.get("properties") or {}
    if not isinstance(properties, dict):
        return ""
    candidates = []
    cwe = properties.get("cwe")
    if cwe is not None:
        candidates.append(str(cwe))
    tags = properties.get("tags")
    if isinstance(tags, list):
        candidates.extend(str(t) for t in tags)
    for value in candidates:
        match = _CWE_TAG.search(value)
        if match:
            return f"CWE-{int(match.group(1))}"
    return ""


class SemgrepAdapter(SolidityEngineAdapter):
    name = "semgrep"
    upstream_url = "https://github.com/semgrep/semgrep"
    license_id = "LGPL-2.1"
    description = "Multi-language rule-based static analysis (SARIF)"
    #: Semgrep exits 0 with no findings and, with ``--error``, 1 when a rule
    #: fires. Anything >= 2 is a config/target/parse failure, not a clean scan.
    CLEAN_EXIT_CODES = frozenset({0})
    FINDING_EXIT_CODES = frozenset({1})
    DEFAULT_TIMEOUT_S = 900.0

    def analysis_methods(self) -> tuple[str, ...]:
        return ("static-analysis", "rule-matching")

    def target_types(self) -> tuple[str, ...]:
        # Semgrep reads source structurally, not through a compiler, so it is
        # applicable to any source tree the repository can identify a language
        # in. It is deliberately not restricted to ``solidity-project``.
        return ("any-source-tree", "solidity-project", "javascript-project",
                "python-project", "rust-project", "go-project", "cpp-project")

    # -- execution --------------------------------------------------------- #
    def _build_argv(self, root: Path, options: dict) -> list[str]:
        paths = self.paths()
        binary = paths.binary if paths else "semgrep"
        out = Path(options.get("sarif_out") or (self._scratch_dir() / "semgrep.sarif"))
        # A stale report left by an earlier run would be read as this run's
        # result; remove it before the scan.
        try:
            out.unlink(missing_ok=True)
        except OSError:
            pass
        config = str(options.get("config") or self.config.get("config") or "p/default")
        argv = [
            binary, "--sarif", "--quiet", "--error",
            "--metrics=off", "--disable-version-check",
            "--config", config,
            "--output", str(out),
        ]
        for directory in options.get("exclude") or _EXCLUDE_DIRS:
            argv.append(f"--exclude={directory}")
        argv.append(str(options.get("target_arg") or "."))
        return argv

    def prepare_execution(self, target: str, **options: Any) -> ExecutionMetadata:
        root = self._project_root(target)
        return ExecutionMetadata(
            engine=self.name,
            version=self.inspect_version(),
            argv=self._build_argv(root, options),
            cwd=str(root),
            started_at=utcnow(),
            target=str(root),
        )

    def _collect(self, root: Path,
                 stdout: str = "", stderr: str = ""
                 ) -> tuple[dict[str, str], Optional[list[dict]]]:
        candidate = self._scratch_dir() / "semgrep.sarif"
        if self.config.get("sarif_out"):
            candidate = Path(str(self.config["sarif_out"]))
        if not candidate.is_file():
            return {}, None
        data = self._read_json(candidate)
        if not isinstance(data, dict):
            return {"semgrep.sarif": str(candidate)}, None
        runs = data.get("runs")
        if not isinstance(runs, list):
            return {"semgrep.sarif": str(candidate)}, None
        # Index the rule metadata so severity/CWE come from the rule definition,
        # not from a per-result field semgrep often leaves absent.
        rule_meta: dict[str, dict] = {}
        for run in runs:
            driver = ((run.get("tool") or {}).get("driver") or {})
            for rule in driver.get("rules") or []:
                if isinstance(rule, dict) and rule.get("id"):
                    rule_meta[str(rule["id"])] = rule
        records: list[dict] = []
        for run in runs:
            for result in run.get("results") or []:
                if not isinstance(result, dict):
                    continue
                rule_id = str(result.get("ruleId") or "")
                merged = dict(result)
                merged["_rule_meta"] = rule_meta.get(rule_id, {})
                records.append(merged)
        return {"semgrep.sarif": str(candidate)}, records

    # -- normalization ----------------------------------------------------- #
    def normalize_findings(self, result: ExecutionResult) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        version = result.metadata.version
        artifact = result.artifacts.get("semgrep.sarif", "")
        for record in result.raw_records:
            finding = self._normalize_one(record, version, result, artifact)
            if finding is not None:
                findings.append(finding)
        return findings

    def _normalize_one(self, record: dict, version: str,
                       result: ExecutionResult, artifact: str
                       ) -> Optional[NormalizedFinding]:
        rule_id = str(record.get("ruleId") or "").strip()
        if not rule_id:
            return None
        rule_meta = record.get("_rule_meta") or {}
        if not isinstance(rule_meta, dict):
            rule_meta = {}
        location = record.get("locations") or [{}]
        first = location[0] if location and isinstance(location[0], dict) else {}
        physical = first.get("physicalLocation") or {}
        region = physical.get("region") or {}
        uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
        line = region.get("startLine") or region.get("start_line") or 0
        source_location = f"{uri}:{line}" if uri and line else uri
        message = (record.get("message") or {}).get("text", "")
        # Severity: the per-result level, else the rule's declared default level.
        level = record.get("level")
        if not level:
            level = (rule_meta.get("defaultConfiguration") or {}).get("level")
        title = rule_id
        if uri:
            title = f"{rule_id} [{Path(uri).name}]"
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
            # A rule match executes nothing; claiming an attack vector or steps
            # would be inventing evidence the engine never produced.
            attack_vector="",
            preconditions=[],
            exploit_steps=[],
            reproduction="",
            evidence_refs=[artifact] if artifact else [],
            execution_environment=f"semgrep {version}",
            impact="",
            remediation="",
            raw={k: v for k, v in record.items() if k != "_rule_meta"},
        ).finalize()


__all__ = ["SemgrepAdapter"]
