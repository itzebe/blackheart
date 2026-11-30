"""Plan and run the verified external scanners over any source tree.

This is the general form of the one-off sweep: it detects the languages from
file extensions, maps each to the tools registered in
:mod:`blackheart.engines.external`, runs them behind the compatibility gate, and
writes a lead register. It adds no engine and never upgrades a lead to a
finding.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable

from .engines.external import EXTERNAL_TOOLS, ExternalOutcome, run_external

#: Extension -> language. A file with no entry is ignored.
EXTENSIONS: dict[str, str] = {
    ".go": "go", ".rs": "rust", ".sol": "solidity", ".vy": "vyper",
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".c": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".h": "cpp", ".hh": "cpp", ".hpp": "cpp", ".hxx": "cpp",
    ".move": "move", ".cairo": "cairo",
    ".fc": "func", ".func": "func", ".tact": "tact",
}

#: Dependency, build, and VCS directories are not target source. Pruning them is
#: what keeps a Node or Rust tree from being counted as 90% dependencies.
EXCLUDE_DIRS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", "vendor", "target", "dist",
    "build", "out", ".venv", "venv", "__pycache__", ".next", "coverage",
    ".pytest_cache", ".mypy_cache", ".ruff_cache",
})

#: Language -> the external tools worth running. Only tools registered in
#: ``EXTERNAL_TOOLS`` are included; a missing tool is reported, never skipped
#: silently.
LANGUAGE_TOOLS: dict[str, tuple[str, ...]] = {
    "go": ("gosec", "govulncheck", "staticcheck", "semgrep"),
    "rust": ("semgrep",),
    "solidity": ("semgrep",),
    "vyper": ("semgrep",),
    "python": ("bandit", "semgrep"),
    "javascript": ("njsscan", "retire", "semgrep"),
    "typescript": ("njsscan", "retire", "semgrep"),
    "cpp": ("cppcheck", "semgrep"),
    "move": (),
    "cairo": (),
    "func": (),
    "tact": (),
}

#: The deeper engines, which are not external scanners. Named so a plan says
#: what else to run, rather than implying semgrep is the whole audit.
ENGINE_HINTS: dict[str, tuple[str, ...]] = {
    "solidity": ("slither", "wake", "halmos", "echidna", "medusa"),
    "vyper": ("slither", "wake"),
    "rust": ("cargo-audit", "cargo-deny", "cargo-fuzz"),
    "go": ("blackheart ingest --language go", "blackheart interrogate --language go"),
    "func": ("no FunC scanner yet; manual review",),
    "tact": ("no Tact scanner yet; manual review",),
}


#: Detected language -> the registry's canonical name.
CANON: dict[str, str] = {
    "javascript": "JavaScript/TypeScript", "typescript": "JavaScript/TypeScript",
    "solidity": "Solidity", "cpp": "C/C++", "go": "Go", "rust": "Rust/Substrate",
    "python": "Python", "vyper": "Vyper", "move": "Move", "cairo": "Cairo",
}

#: External tool -> the canonical languages it is verified for in the registry.
#: ``run_plan`` derives a per-tool compatibility record from this map, because a
#: record authorises one tool for one language, never a suite.
TOOL_LANGUAGES: dict[str, tuple[str, ...]] = {
    "semgrep": ("JavaScript/TypeScript", "Solidity", "Vyper", "Python", "Go",
                "C/C++", "Rust/Substrate"),
    "gosec": ("Go",),
    "govulncheck": ("Go",),
    "staticcheck": ("Go",),
    "cppcheck": ("C/C++",),
    "clang-tidy": ("C/C++",),
    "bandit": ("Python",),
    "pip-audit": ("Python",),
    "njsscan": ("JavaScript/TypeScript",),
    "retire": ("JavaScript/TypeScript",),
}


@dataclass(frozen=True)
class Target:
    path: str
    languages: dict[str, int]
    tools: tuple[str, ...]
    engine_hints: tuple[str, ...]
    #: Detected languages with an in-engine rule pack (`blackheart scan`).
    scan_packs: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {"path": self.path, "languages": dict(self.languages),
                "tools": list(self.tools), "engine_hints": list(self.engine_hints),
                "scan_packs": list(self.scan_packs)}


def inventory(path: str | os.PathLike[str]) -> dict[str, int]:
    """Count source files by language, pruning dependency/build directories."""
    root = Path(path)
    counts: dict[str, int] = {}
    if not root.is_dir():
        return counts
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for name in filenames:
            language = EXTENSIONS.get(Path(name).suffix.lower())
            if language:
                counts[language] = counts.get(language, 0) + 1
    return dict(sorted(counts.items()))


def plan(path: str | os.PathLike[str]) -> Target:
    """The tools to run on ``path`` and the deeper engines worth naming."""
    languages = inventory(path)
    tools: list[str] = []
    for language in languages:
        for tool in LANGUAGE_TOOLS.get(language, ()):
            if tool not in tools:
                tools.append(tool)
    hints: list[str] = []
    for language in languages:
        for hint in ENGINE_HINTS.get(language, ()):
            if hint not in hints:
                hints.append(hint)
    try:
        from .scan import SUPPORTED_LANGUAGES as scan_supported
    except Exception:  # noqa: BLE001 -- a missing scan pack must not break planning
        scan_supported = ()
    scan_packs: list[str] = []
    for language in languages:
        canonical = CANON.get(language, language)
        if canonical in scan_supported and canonical not in scan_packs:
            scan_packs.append(canonical)
    return Target(str(path), languages, tuple(tools), tuple(hints), tuple(scan_packs))


def run_plan(
    target: Target,
    *,
    compatibility: Any,
    repository: str = "",
    commit: str = "",
    runner: Any = None,
    timeout: int = 300,
) -> list[ExternalOutcome]:
    """Run every planned tool behind the gate; one failure never aborts the rest."""
    outcomes: list[ExternalOutcome] = []
    for tool in target.tools:
        spec = EXTERNAL_TOOLS.get(tool)
        run_cwd = target.path if spec is not None and spec.cwd == "target" else "."
        language = next(
            (CANON[lang] for lang in target.languages
             if CANON.get(lang) in TOOL_LANGUAGES.get(tool, ())), "")
        record = compatibility
        if language:
            try:
                record = replace(compatibility, tool=tool, language=language)
            except TypeError:
                record = compatibility
        try:
            outcomes.append(run_external(
                tool, target.path, compatibility=record,
                repository=repository, commit=commit,
                runner=runner, timeout=timeout, cwd=run_cwd))
        except Exception as exc:  # a tool crash is INCOMPLETE, not a clean result
            outcomes.append(ExternalOutcome(
                tool, "INCOMPLETE", f"{type(exc).__name__}: {exc}"))
    return outcomes


def render_markdown(target: Target, outcomes: Iterable[ExternalOutcome]) -> str:
    lines = [f"# Arsenal — {target.path}", ""]
    if target.languages:
        lines.append("Languages: " + ", ".join(
            f"{language} ({count})" for language, count in target.languages.items()))
    else:
        lines.append("Languages: none detected")
    lines.append("")
    outcomes = list(outcomes)
    if outcomes:
        lines += ["| tool | status | leads | detail |", "|---|---|---|---|"]
        for outcome in outcomes:
            detail = (outcome.detail or "").replace("|", "\\|")
            lines.append(f"| {outcome.tool} | {outcome.status} | "
                         f"{len(outcome.leads)} | {detail} |")
        lines.append("")
    elif target.tools:
        lines.append("Planned tools: " + ", ".join(target.tools))
        lines.append("")
    if target.engine_hints:
        lines.append("Engine hints: " + ", ".join(target.engine_hints))
        lines.append("")
    if target.scan_packs:
        lines.append("In-engine rule packs: " + ", ".join(target.scan_packs))
        lines.append("Run `blackheart scan <path>` for the breadth pass (leads only).")
        lines.append("")
    lines.append("A lead is not a finding. A clean run is not a proof of safety.")
    return "\n".join(lines) + "\n"


def render_json(target: Target, outcomes: Iterable[ExternalOutcome]) -> dict[str, Any]:
    return {**target.as_dict(),
            "outcomes": [outcome.as_dict() for outcome in outcomes]}
