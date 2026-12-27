"""Per-file language detection for any tree.

Detection is by extension first, then by shebang or content, so an old or
misnamed file is still recognised. An unknown file is reported as ``unknown``,
never guessed into a language that has a scanner.
"""

from __future__ import annotations

from pathlib import Path

LANGUAGE_BY_EXT: dict[str, str] = {
    ".sol": "solidity", ".vy": "vyper", ".rs": "rust", ".go": "go",
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".mts": "typescript", ".cts": "typescript",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hxx": "cpp",
    ".move": "move", ".cairo": "cairo",
    ".fc": "ton", ".func": "ton", ".tact": "ton",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".rb": "ruby", ".php": "php", ".cs": "csharp", ".swift": "swift",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".sql": "sql", ".proto": "protobuf",
    ".json": "config", ".toml": "config", ".yaml": "config", ".yml": "config",
    ".ini": "config", ".cfg": "config", ".conf": "config", ".env": "config",
    ".lock": "config", ".mod": "config", ".sum": "config",
    ".md": "doc", ".rst": "doc", ".txt": "doc", ".adoc": "doc",
}

#: Languages that carry production logic. A production file the build cannot
#: open is a named gap, never "clean".
PRODUCTION: frozenset[str] = frozenset({
    "solidity", "vyper", "rust", "go", "python", "javascript", "typescript",
    "c", "cpp", "move", "cairo", "java", "kotlin", "ruby", "php", "csharp",
    "swift", "shell", "sql", "protobuf", "ton",
})

#: Languages this build can open with a scanner. Kept in step with
#: ``blackheart.intake.scan._SCANNERS`` (the authority); a language outside this
#: set is a named gap, never "clean".
SCANNED: frozenset[str] = frozenset({
    "solidity", "vyper", "rust", "go", "python", "javascript", "typescript",
    "java", "php", "csharp", "c", "cpp", "shell", "sql", "protobuf",
})


def detect_language(name: str, text: str) -> str:
    suffix = Path(name).suffix.lower()
    language = LANGUAGE_BY_EXT.get(suffix)
    if language:
        return language
    if not suffix and text.startswith("#!"):
        first = text.splitlines()[0].lower()
        if "python" in first:
            return "python"
        if "node" in first:
            return "javascript"
        if any(token in first for token in ("bash", "/sh", "/zsh")):
            return "shell"
    head = text[:4000].lower()
    if "pragma solidity" in head:
        return "solidity"
    if "@external" in head and "def " in head:
        return "vyper"
    if "#[pallet::" in head or "fn main(" in head or "#[program]" in head:
        return "rust"
    if head.lstrip().startswith("package ") and "func " in head:
        return "go"
    return "unknown"
