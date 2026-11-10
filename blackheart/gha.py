"""GitHub Actions supply-chain analysis (mission section 3/4).

A focused detector for the *confirmed* vulnerability class behind OSS-001: a
workflow triggered by ``workflow_run`` that consumes an artifact (or the
triggering run's head) and uses it as the ``actions/checkout`` ``repository`` /
``ref`` — i.e. it checks out and then executes code the triggering run did not
have to be trusted for. The privileged continuation runs with the base
repository's token and secrets, so an untrusted contributor reaches them.

This is deliberately narrow. It does not re-emit the broad "suspicious pattern"
list (``pull_request_target``, ``write-all``, unpinned actions): those are leads,
not findings, and on hardened repositories they are almost always mitigated.
The one thing this module reports is the reachable data flow that has an
exploit, with the precondition and the fix spelled out so a triager can dismiss
it honestly.

PyYAML is required to parse workflow structure and is declared as the optional
``gha`` extra. Without it the analyzer reports UNSUPPORTED rather than guessing.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

try:  # optional dependency; the core package stays stdlib-only
    import yaml
except ImportError:  # pragma: no cover - exercised via monkeypatch in tests
    yaml = None


RULE_WORKFLOW_RUN_ARTIFACT_CHECKOUT = "GH-WORKFLOW-RUN-ARTIFACT-CHECKOUT"

_TRUSTED_REPO_GUARD = re.compile(
    r"(?:head_repo(?:sitory)?\.full_name|head\.repo\.full_name)\s*==\s*github\.repository"
)
_ARTIFACT_EXPR = re.compile(r"needs\.[A-Za-z0-9_-]+\.outputs\.[A-Za-z0-9_-]+")


@dataclass
class Candidate:
    rule_id: str
    file: str
    job: str
    severity: str
    confidence: str
    message: str
    precondition: str
    remediation: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _on_map(doc: dict) -> dict:
    o = doc.get("on") or doc.get(True)
    if isinstance(o, str):
        return {o: {}}
    if isinstance(o, list):
        return {k: {} for k in o}
    return o if isinstance(o, dict) else {}


def _jobs(doc: dict) -> dict:
    jobs = doc.get("jobs")
    return jobs if isinstance(jobs, dict) else {}


def _steps(job: dict) -> list:
    steps = job.get("steps")
    return steps if isinstance(steps, list) else []


def _has_trusted_repo_guard(text: str) -> bool:
    """True when the workflow binds the triggering run's repo to the base repo."""
    return bool(_TRUSTED_REPO_GUARD.search(text))


def _artifact_sourced_checkout(doc: dict) -> list[tuple[str, list[str]]]:
    """Return (job, evidence) for checkouts that select the *repository* from an artifact.

    Keying on `repository` (not `ref`) is deliberate: a checkout that pins
    `repository: github.repository` but takes only the `ref` from an artifact
    cannot reach another repository's code, so it is not this vulnerability
    class. The `ref` value is still reported as context.
    """
    out: list[tuple[str, list[str]]] = []
    for jname, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        for s in _steps(job):
            if not isinstance(s, dict):
                continue
            if "actions/checkout" not in str(s.get("uses", "")):
                continue
            with_ = s.get("with") or {}
            if not isinstance(with_, dict):
                continue
            repo = str(with_.get("repository", ""))
            if "${{" not in repo or "github.repository" in repo or not _ARTIFACT_EXPR.search(repo):
                continue
            details = [f"repository: {repo.strip()}"]
            ref = str(with_.get("ref", ""))
            if ref:
                details.append(f"ref: {ref.strip()}")
            out.append((jname, details))
    return out


def analyze_document(doc: dict, text: str, path: str = "<memory>") -> list[Candidate]:
    """Analyze one parsed workflow. `text` is the raw file (for guard detection)."""
    if not isinstance(doc, dict):
        return []
    on = _on_map(doc)
    if "workflow_run" not in on:
        return []
    if _has_trusted_repo_guard(text):
        return []  # the standard fix is present; not exploitable

    out: list[Candidate] = []
    steps_all = [s for j in _jobs(doc).values() if isinstance(j, dict) for s in _steps(j)]
    downloads = any("download-artifact" in str(s.get("uses", "")) for s in steps_all if isinstance(s, dict))
    if not downloads:
        # Without a downloaded artifact there is no OSS-001 class data flow here.
        return []

    by_job: dict[str, list[str]] = {}
    for jname, details in _artifact_sourced_checkout(doc):
        by_job.setdefault(jname, []).extend(details)

    for jname, details in sorted(by_job.items()):
        out.append(Candidate(
            rule_id=RULE_WORKFLOW_RUN_ARTIFACT_CHECKOUT,
            file=path,
            job=jname,
            severity="high",
            confidence="high",
            message=(
                "workflow_run job checks out a repository/ref taken from a downloaded "
                "artifact without binding it to github.repository"
            ),
            precondition=(
                "a workflow_run source workflow must run for untrusted input (e.g. "
                "pull_request) and place attacker-influenced data in the artifact"
            ),
            remediation=(
                "add `if: github.event.workflow_run.head_repository.full_name == "
                "github.repository` and check out github.repository, not the artifact value"
            ),
            evidence=details + ["downloads an artifact",
                                "no head_repository==github.repository guard"],
        ))
    return out


def analyze_file(path: Path) -> list[Candidate]:
    if yaml is None:
        raise RuntimeError("PyYAML is required for workflow analysis (pip install pyyaml)")
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    return analyze_document(doc, text, path=str(path))


def _workflow_dirs(root: Path) -> list[Path]:
    direct = [root / ".github" / "workflows", root / ".github" / "actions"]
    dirs = [d for d in direct if d.is_dir()]
    if not dirs:
        dirs = [p for g in root.rglob(".github") if g.is_dir()
                for p in (g / "workflows", g / "actions") if p.is_dir()]
    return dirs


def analyze_tree(root: Path) -> list[Candidate]:
    """Analyze one repository or a corpus of repositories under `root`."""
    if yaml is None:
        raise RuntimeError("PyYAML is required for workflow analysis (pip install pyyaml)")
    out: list[Candidate] = []
    seen: set[Path] = set()
    for d in _workflow_dirs(root):
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix in (".yml", ".yaml") and p not in seen:
                seen.add(p)
                out.extend(analyze_file(p))
    return out


def render(cands: list[Candidate]) -> str:
    if not cands:
        return "no workflow_run artifact-checkout vulnerabilities found"
    lines = []
    for c in sorted(cands, key=lambda c: (c.file, c.job)):
        lines.append(f"[{c.severity.upper()}] {c.rule_id}  {c.file} :: {c.job}")
        lines.append(f"    {c.message}")
        lines.append(f"    precondition: {c.precondition}")
        lines.append(f"    fix: {c.remediation}")
    return "\n".join(lines)


def to_json(cands: list[Candidate]) -> str:
    return json.dumps([c.to_dict() for c in cands], indent=2)
