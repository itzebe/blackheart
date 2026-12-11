"""Where a dependency came from is part of what the code is.

A dependency fetched from a git branch, a tarball URL, or a private registry is
code the project did not review and cannot pin by digest, and a lifecycle script
that pipes a download into a shell is arbitrary code execution at install time.
This gate reads the manifests a tree actually ships and names those shapes. It
does not scan for CVEs (that is `trivy`/`pip-audit`) and it does not claim a clean
tree is safe -- it claims the manifests declare no unpinnable or remote-executing
source.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

MANIFESTS = ("package.json", "requirements.txt", "requirements-dev.txt",
             "pyproject.toml", "Cargo.toml", "go.mod", "pom.xml", "Gemfile",
             "composer.json", "Pipfile")

_OFFICIAL = ("pypi.org", "pypi.python.org", "registry.npmjs.org", "npmjs.org",
             "crates.io", "repo.maven.apache.org", "rubygems.org",
             "packagist.org", "proxy.golang.org")

_GIT = re.compile(r"(git\+|git://|github:|gitlab:|bitbucket:|"
                  r"\bgit\s*=\s*\{|\"git\"\s*:|github\.com/[\w.-]+/[\w.-]+#)")
_TARBALL = re.compile(r"https?://[^\s\"']+\.(tgz|tar\.gz|zip|whl)(\b|$)")
_INDEX = re.compile(r"(--index-url|--extra-index-url|\bregistry\s*=|\bindex\s*=|"
                    r"\"resolved\"\s*:\s*\"[^\"]*\")")
_REMOTE_EXEC = re.compile(r"(curl|wget|npx\s+https?://|base64\s+-d|"
                          r"\|\s*(ba)?sh\b|Invoke-WebRequest)")
_UNPINNED = re.compile(r"(\"|\s)(\*|latest|x)(\"|,|\s|$)")

#: A script that runs only at install time is where the remote code would execute.
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")


@dataclass(frozen=True)
class ProvenanceFinding:
    manifest: str
    kind: str
    detail: str
    risk: bool = True

    def to_dict(self) -> dict:
        return {"manifest": self.manifest, "kind": self.kind,
                "detail": self.detail, "risk": self.risk}


@dataclass
class ProvenanceReport:
    status: str
    findings: list[ProvenanceFinding] = field(default_factory=list)
    scanned: list[str] = field(default_factory=list)

    @property
    def risky(self) -> list[ProvenanceFinding]:
        return [f for f in self.findings if f.risk]

    def to_dict(self) -> dict:
        return {"status": self.status,
                "findings": [f.to_dict() for f in self.findings],
                "scanned": list(self.scanned)}


def _lifecycle_scripts(text: str) -> list[str]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    return [f"{name}: {value}" for name, value in scripts.items()
            if str(name) in _LIFECYCLE and _REMOTE_EXEC.search(str(value))]


def check_manifest(path: str | Path) -> list[ProvenanceFinding]:
    name = str(path)
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[ProvenanceFinding] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        if _GIT.search(stripped):
            out.append(ProvenanceFinding(name, "git-source", f"line {number}: {stripped[:160]}"))
        elif _TARBALL.search(stripped):
            out.append(ProvenanceFinding(name, "remote-tarball",
                                         f"line {number}: {stripped[:160]}"))
        for match in _INDEX.finditer(stripped):
            snippet = stripped[match.start():match.end() + 120]
            if not any(official in snippet for official in _OFFICIAL):
                out.append(ProvenanceFinding(name, "registry-override",
                                             f"line {number}: {snippet[:160]}"))
                break
        if _UNPINNED.search(stripped):
            out.append(ProvenanceFinding(name, "unpinned",
                                         f"line {number}: {stripped[:160]}", risk=False))
    for script in _lifecycle_scripts(text):
        out.append(ProvenanceFinding(name, "install-script-remote", script))
    return out


def discover(root: str | Path) -> list[Path]:
    base = Path(root)
    found: list[Path] = []
    for name in MANIFESTS:
        candidate = base / name
        if candidate.is_file():
            found.append(candidate)
    if base.is_dir():
        found.extend(sorted(p for p in base.glob("*.txt")
                            if p.name.startswith("requirements")))
    seen: set[Path] = set()
    unique = []
    for path in found:
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def scan_tree(root: str | Path) -> ProvenanceReport:
    manifests = discover(root)
    if not manifests:
        return ProvenanceReport("NO_MANIFEST")
    findings: list[ProvenanceFinding] = []
    for path in manifests:
        findings.extend(check_manifest(path))
    status = "PROVENANCE_RISK" if any(f.risk for f in findings) else "CLEAN"
    return ProvenanceReport(status, findings, [str(p) for p in manifests])


def render(report: ProvenanceReport) -> str:
    lines = [f"# Dependency provenance: {report.status}", ""]
    if report.status == "NO_MANIFEST":
        lines.append("No manifest was found; nothing is claimed about the tree.")
        return "\n".join(lines) + "\n"
    lines.append("Scanned: " + ", ".join(report.scanned))
    lines.append("")
    for finding in sorted(report.findings, key=lambda f: (not f.risk, f.manifest)):
        mark = "RISK" if finding.risk else "note"
        lines.append(f"- [{mark}] {finding.manifest}: {finding.kind} -- {finding.detail}")
    if not report.findings:
        lines.append("- No remote, git or private-registry source is declared.")
    lines += ["", "This is a manifest check, not a vulnerability scan: a clean "
              "result means no unpinnable or install-time-remote source was "
              "declared, never that the dependency is safe."]
    return "\n".join(lines) + "\n"


def iter_risk(report: ProvenanceReport) -> Iterable[ProvenanceFinding]:
    return report.risky
