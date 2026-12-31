"""The universal scanner: detect languages, apply packs, report coverage.

This is deliberately dependency-free. It does not replace the deep engines
(`ingest`, `interrogate`, `dataflow`, `symbolic`, Slither, ...); it is the
breadth layer that makes sure every production language is at least opened and
every high-signal shape is surfaced as a lead.

The gate is fail-closed: a language carrying production code with no rule pack
is ``UNSUPPORTED`` and the report is ``BLOCKED``. An operator may pass
``--allow-unscanned LANG`` to record an explicit, partial exception -- never a
coverage claim.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Iterable, Iterator

from ..ingest.flags import CandidateFlag
from ..languages import canonical as _canonical
from ..reachability import annotate_flags
from .model import (
    ALLOWED,
    GENERIC,
    SCANNED,
    UNSUPPORTED,
    LanguageCoverage,
    ScanContext,
    ScanReport,
    SuppressedLead,
)
from .infra import INFRA_LANGUAGES, infra_language
from .packs import RULES, SUPPORTED_LANGUAGES
from .triage import triage_flag

#: Extension -> canonical language name. A file with no entry is ignored.
EXTENSIONS: dict[str, str] = {
    ".sol": "Solidity",
    ".vy": "Vyper", ".vyi": "Vyper", ".vyper": "Vyper",
    ".rs": "Rust/Substrate",
    ".py": "Python",
    ".go": "Go",
    ".c": "C/C++", ".h": "C/C++", ".cc": "C/C++", ".cpp": "C/C++",
    ".cxx": "C/C++", ".hpp": "C/C++", ".hxx": "C/C++",
    ".move": "Move",
    ".cairo": "Cairo",
    ".fc": "TON FunC/Tact", ".func": "TON FunC/Tact",
    ".tact": "TON FunC/Tact", ".tolk": "TON FunC/Tact",
    ".js": "JavaScript/TypeScript", ".jsx": "JavaScript/TypeScript",
    ".mjs": "JavaScript/TypeScript", ".cjs": "JavaScript/TypeScript",
    ".ts": "JavaScript/TypeScript", ".tsx": "JavaScript/TypeScript",
    ".java": "Java",
    ".php": "PHP",
    ".rb": "Ruby",
    ".cs": "C#",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell",
    ".sql": "SQL", ".proto": "Protobuf",
    # Detected but without a pack yet: the scan reports them as UNSUPPORTED
    # rather than pretending they were read.
    ".kt": "Kotlin", ".kts": "Kotlin",
    ".swift": "Swift",
    ".scala": "Scala",
    ".dart": "Dart",
    ".ex": "Elixir", ".exs": "Elixir",
    ".pl": "Perl", ".pm": "Perl",
    ".lua": "Lua",
    ".zig": "Zig",
    ".m": "Objective-C", ".mm": "Objective-C",
    # Template/markup engines: the rule pack reads the escaping choice, it does
    # not execute the engine.
    ".html": "HTML/Templates", ".htm": "HTML/Templates",
    ".jinja": "HTML/Templates", ".jinja2": "HTML/Templates", ".j2": "HTML/Templates",
    ".twig": "HTML/Templates", ".erb": "HTML/Templates",
    ".jsp": "HTML/Templates", ".jspx": "HTML/Templates",
    ".cshtml": "HTML/Templates", ".hbs": "HTML/Templates",
    ".ejs": "HTML/Templates", ".pug": "HTML/Templates",
    ".tpl": "HTML/Templates", ".mustache": "HTML/Templates",
    ".vue": "HTML/Templates", ".svelte": "HTML/Templates",
}

#: Dependency, build and VCS directories are not target source.
EXCLUDE_DIRS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "lib",
    "dependencies",
    "target", "dist", "build", "out", "artifacts", "cache", "bin", "obj",
    "__pycache__", ".venv", "venv", "env", ".mypy_cache", ".pytest_cache",
    "coverage", ".next", ".nuxt", ".gradle", ".idea", "Pods", "Carthage",
    ".terraform", ".tox", ".nox",
})

#: Non-production roles. A test fixture or a doc example is not the protocol.
SKIP_ROLES: frozenset[str] = frozenset({
    "test", "tests", "__tests__", "spec", "specs",
    "doc", "docs", "documentation",
    "example", "examples", "sample", "samples",
    "generated", "gen", "autogen",
})

#: Files above this size are skipped (generated bundles, vendored blobs).
MAX_FILE_BYTES = 2 * 1024 * 1024

#: Extensions that are text but not a source language: the generic pack (secrets,
#: debug flags) still runs on them, because a live key in `.env` is a finding.
TEXT_EXTENSIONS: frozenset[str] = frozenset({
    ".txt", ".md", ".markdown", ".rst", ".json", ".json5", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".sql", ".graphql", ".proto", ".tf", ".tfvars", ".hcl",
    ".gradle", ".cmake", ".html", ".htm", ".css", ".scss", ".sass",
    ".less", ".vue", ".svelte",
})

#: Extensionless files that are text and worth the generic pack.
TEXT_FILENAMES: frozenset[str] = frozenset({
    "Dockerfile", "Makefile", "Rakefile", "Gemfile", "Procfile",
    ".env", ".env.local", ".env.production", ".env.development",
    "docker-compose.yml", "docker-compose.yaml",
})


def _walk(root: Path) -> Iterator[tuple[Path, list[str]]]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDE_DIRS and d.casefold() not in SKIP_ROLES
        ]
        yield Path(dirpath), filenames


#: Extension -> a language with no in-engine pack. Detected so the ledger can
#: BLOCK instead of staying silent; never scanned.
DETECT_ONLY_EXTENSIONS: dict[str, str] = {
    ".hs": "Haskell", ".lhs": "Haskell",
    ".ml": "OCaml", ".mli": "OCaml",
    ".fs": "F#", ".fsi": "F#", ".fsx": "F#",
    ".vb": "Visual Basic",
    ".cr": "Crystal",
    ".nim": "Nim",
    ".jl": "Julia",
    ".r": "R",
}


def detect_languages(root: str | os.PathLike[str]) -> dict[str, int]:
    """Count source files by canonical language, pruning noise directories."""
    root = Path(root).expanduser()
    counts: dict[str, int] = {}
    if not root.is_dir():
        return counts
    for dirpath, filenames in _walk(root):
        for name in filenames:
            path = dirpath / name
            suffix = Path(name).suffix.lower()
            language = (EXTENSIONS.get(suffix) or DETECT_ONLY_EXTENSIONS.get(suffix)
                        or infra_language(path))
            if language:
                counts[language] = counts.get(language, 0) + 1
    return dict(sorted(counts.items()))


def iter_files(root: str | os.PathLike[str], language: str) -> Iterator[Path]:
    root = Path(root).expanduser()
    for dirpath, filenames in _walk(root):
        for name in filenames:
            path = dirpath / name
            if EXTENSIONS.get(Path(name).suffix.lower()) == language:
                yield path
            elif language in INFRA_LANGUAGES and infra_language(path) == language:
                yield path


def is_text_file(path: Path) -> bool:
    return path.suffix.lower() in TEXT_EXTENSIONS or path.name in TEXT_FILENAMES


def iter_text_files(root: str | os.PathLike[str]) -> Iterator[Path]:
    """Every text file (source or not) the generic pack should see."""
    root = Path(root).expanduser()
    for dirpath, filenames in _walk(root):
        for name in filenames:
            path = dirpath / name
            if is_text_file(path):
                yield path


def _read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int, int]:
    line_no = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    return line_no, line_start, line_end


_C_STYLE = ("Solidity", "Rust", "Go", "JavaScript", "TypeScript", "Java", "C",
            "C++", "C#", "Kotlin", "Swift", "Scala", "Dart", "PHP", "Zig",
            "Objective-C", "Move", "Cairo")
#: Vyper is C-like in syntax but comments with ``#``, so it belongs here.
_HASH_STYLE = ("Vyper", "Python", "Ruby", "Perl", "Elixir", "Lua", "TON", "FunC")


def blank_comments(text: str, language: str) -> str:
    """Replace comment bodies with spaces, preserving length and line breaks.

    A rule must never match prose: ``* @dev Public functions calling external
    contracts ...`` is documentation, and matching it made one rule fire on
    every doc comment in a tree. Length and newlines are preserved, so a match
    offset and a reported line still point at the real source. String literals
    are left untouched -- a secrets rule reads them on purpose.
    """
    if language in _HASH_STYLE:
        hash_comments = True
    elif language in _C_STYLE:
        hash_comments = False
    else:
        return text
    out = list(text)
    i, n = 0, len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if text.startswith("//", i) and not hash_comments:
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        if text.startswith("/*", i) and not hash_comments:
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        if ch == "#" and hash_comments:
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def _context(text: str, line_start: int, line_end: int, guard_lines: int) -> str:
    """The matched line plus ``guard_lines`` lines before and after it."""
    ctx_start = line_start
    for _ in range(guard_lines):
        if ctx_start == 0:
            break
        prev = text.rfind("\n", 0, ctx_start - 1)
        ctx_start = 0 if prev == -1 else prev + 1
    ctx_end = line_end
    for _ in range(guard_lines):
        if ctx_end >= len(text):
            break
        nxt = text.find("\n", ctx_end + 1)
        ctx_end = len(text) if nxt == -1 else nxt
    return text[ctx_start:ctx_end]


_DECL_AT_RE = re.compile(r"\s*(?:function|def|fn|fun|func|sub|method|void)\b")
_VIS_AT_RE = re.compile(r"\s*(?:external|public|private|internal)\b")
_DECL_BEFORE_RE = re.compile(r"\b(?:function|def|fn|fun|func|sub|method|void)\b")


def _guard_window(
    text: str, match_start: int, line_start: int, line_end: int, guard_lines: int
) -> str:
    """The text a guard is matched in.

    A function's guard is its own modifier (in the signature) or an inline check
    (in the body) -- at or after the declaration, never in the previous function.
    A symmetric window would let a *neighbouring* function's ``onlyOwner``
    suppress an unguarded setter within two lines: a false negative on a High
    rule. So a match that sits in a function signature gets a forward-only
    window; every other match (a body identifier, a state variable) keeps the
    surrounding lines its rule asked for.
    """
    head = text[line_start:match_start]
    word = text[match_start:line_end]
    in_signature = bool(
        _DECL_AT_RE.match(word) or _VIS_AT_RE.match(word) or _DECL_BEFORE_RE.search(head)
    )
    if in_signature:
        ctx_end = line_end
        for _ in range(guard_lines):
            if ctx_end >= len(text):
                break
            nxt = text.find("\n", ctx_end + 1)
            ctx_end = len(text) if nxt == -1 else nxt
        return text[line_start:ctx_end]
    return _context(text, line_start, line_end, guard_lines)


#: Full-line comment markers, per language. Only a line whose first
#: non-whitespace characters are the marker is stripped, which keeps a `*ptr`
#: dereference safe.
_COMMENT_PREFIXES: dict[str, tuple[str, ...]] = {
    "Solidity": ("//", "/*"),
    "Vyper": ("#",),
    "Move": ("//", "/*"),
    "Cairo": ("//", "/*"),
    "JavaScript/TypeScript": ("//", "/*"),
    "Python": ("#",),
    "C/C++": ("//", "/*"),
    "Java": ("//", "/*"),
    "PHP": ("//", "#", "/*"),
    "Ruby": ("#", "=begin", "=end"),
    "C#": ("//", "/*"),
    "Go": ("//", "/*"),
    "Rust/Substrate": ("//", "/*"),
    "TON FunC/Tact": ("//",),
    "Kotlin": ("//", "/*"),
    "Swift": ("//", "/*"),
    "Scala": ("//", "/*"),
    "Dart": ("//", "/*"),
    "Elixir": ("#",),
    "Perl": ("#",),
    "Lua": ("--",),
    "Zig": ("//",),
    "Objective-C": ("//", "/*"),
    # Infrastructure: the comment marker of each kind, so a documented
    # ``# privileged: true`` example is not a lead.
    "Dockerfile": ("#",),
    "Docker Compose": ("#",),
    "Kubernetes": ("#",),
    "Terraform": ("#", "//"),
    "Nginx": ("#",),
    "GitHub Actions": ("#",),
    "Systemd": ("#", ";"),
}


def _strip_full_line_comments(text: str, language: str) -> str:
    """Blank full-line comments while preserving the line count."""
    prefixes = _COMMENT_PREFIXES.get(language)
    if not prefixes:
        return text
    lines = []
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith(prefixes):
            lines.append("\n" if line.endswith("\n") else "")
        else:
            lines.append(line)
    return "".join(lines)


_BRACE_LANGUAGES = frozenset({
    "Solidity", "Rust/Substrate", "Go", "Java", "JavaScript/TypeScript",
    "C/C++", "C#", "Move", "Cairo", "Kotlin", "Swift", "Scala", "Dart", "PHP",
    "Zig", "Objective-C",
})
_INDENT_LANGUAGES = frozenset({"Python", "Ruby"})


def _vyper_body_span(text: str, start: int) -> "str | None":
    """The body of the Vyper function whose decorator ends at ``start``.

    Vyper declares functions at column 0, so the body ends at the next
    top-level decorator, ``def`` or comment. An interface stub has no body, and
    a body is what a "can this be re-entered" question needs.
    """
    lines = text[start:].splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("@")):
        i += 1
    if i < len(lines) and lines[i].lstrip().startswith("def "):
        i += 1
    body_start = i
    while i < len(lines):
        line = lines[i]
        if line and not line[0].isspace() and (
            line.startswith("@") or line.startswith("def ") or line.startswith("#")
        ):
            break
        i += 1
    return "\n".join(lines[body_start:i])


def _brace_body(text: str, start: int) -> "str | None":
    """The brace-delimited body whose opening ``{`` follows ``start``.

    A ``;`` before the first ``{`` means a declaration, not a body (an interface
    method), which returns ``""`` -- a construct with no body cannot be
    re-entered. Strings and comments are skipped so a ``}`` inside one does not
    close the body early.
    """
    open_at = text.find("{", start)
    semi = text.find(";", start)
    if open_at < 0 or (0 <= semi < open_at):
        return ""
    depth = 0
    i = open_at
    while i < len(text):
        ch = text[i]
        if ch in "\"'":
            quote = ch
            i += 1
            while i < len(text) and text[i] != quote:
                i += 2 if text[i] == "\\" else 1
        elif text.startswith("//", i):
            newline = text.find("\n", i)
            if newline < 0:
                return None
            i = newline
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return None
            i = end + 1
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_at:i + 1]
        i += 1
    return None


def _indent_body(text: str, start: int) -> str:
    """The indented block of the ``def`` whose header contains ``start``."""
    newline = text.find("\n", start)
    if newline < 0:
        return ""
    lines = text[newline + 1:].splitlines()
    i = 0
    while i < len(lines) and (
        not lines[i].strip() or lines[i].lstrip().startswith("@")
    ):
        i += 1
    if i < len(lines) and re.match(r"\s*(?:async\s+)?def\s", lines[i]):
        i += 1
    body: list[str] = []
    while i < len(lines):
        line = lines[i]
        if line.strip() and not line[0].isspace():
            break
        body.append(line)
        i += 1
    return "\n".join(body)


def _body_span(text: str, start: int, language: str) -> "str | None":
    """The construct's own body, or ``None`` when the language has no reader.

    ``None`` means "do not filter": a rule is never suppressed because the
    scanner could not read a body it never claimed to read.
    """
    if language == "Vyper":
        return _vyper_body_span(text, start)
    if language in _BRACE_LANGUAGES:
        return _brace_body(text, start)
    if language in _INDENT_LANGUAGES:
        return _indent_body(text, start)
    return None


_DECLARATION_RE = re.compile(
    r"\b(?:function|def|fn|fun|func|sub|method|void)\s+([A-Za-z_]\w*)")


def _body_contains(text: str, decl_start: int, pos: int) -> bool:
    """True when ``pos`` sits inside the brace block that opens after ``decl_start``."""
    open_brace = text.find("{", decl_start)
    if open_brace < 0:
        return False
    if pos < open_brace:
        return True  # the match is in the declaration header, not the body
    depth = 0
    for i in range(open_brace, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return pos < i
    return True


def _declared_name(text: str, pos: int, look_ahead: int = 8) -> str:
    """The name of the function whose header (or decorator) contains ``pos``.

    A decorator names the function below it (Vyper's ``@external``), while a
    wrapped header names it above the visibility keyword (Solidity). The
    forward scan stops at the first line that is neither blank nor a decorator,
    so it can never reach the *next* function.

    Walking backwards to a ``}`` is wrong: an inner ``if`` block closes with one
    too, and a body-level match then reported no function at all. The enclosing
    declaration is the nearest one whose brace block actually contains ``pos``.
    """
    line_start = text.rfind("\n", 0, pos) + 1
    cursor = line_start
    for _ in range(look_ahead + 1):
        line_end = text.find("\n", cursor)
        if line_end < 0:
            line_end = len(text)
        match = _DECLARATION_RE.search(text[cursor:line_end])
        if match:
            return match.group(1)
        stripped = text[cursor:line_end].strip()
        if stripped and not stripped.startswith("@"):
            break
        cursor = line_end + 1
        if cursor >= len(text):
            break
    for match in reversed(list(_DECLARATION_RE.finditer(text, 0, pos))):
        if _body_contains(text, match.start(), pos):
            return match.group(1)
        if len(text) - match.start() > 400_000:
            break
    return ""


def _scan_with_rules(
    text: str, path: str | os.PathLike[str], rules: tuple, language: str = "",
    *, scan_context: "ScanContext | None" = None,
) -> tuple[list[CandidateFlag], list[SuppressedLead]]:
    """Apply one rule set to one file: the leads, plus the leads a guard dropped."""
    flags: list[CandidateFlag] = []
    suppressed: list[SuppressedLead] = []
    name = Path(path).stem
    code = (text if language == GENERIC
            else blank_comments(text, language))
    for rule in rules:
        haystack = text if (rule.match_comments or language == GENERIC) else code
        for match in re.finditer(rule.pattern, haystack, re.M):
            line_no, line_start, line_end = _line_bounds(text, match.start(), match.end())
            evidence = " ".join(text[line_start:line_end].split())[:240]
            if rule.guard:
                context = _guard_window(
                    text, match.start(), line_start, line_end, rule.guard_lines
                )
                if re.search(rule.guard, context, re.M | re.I):
                    suppressed.append(
                        SuppressedLead(
                            rule=rule.name,
                            category=rule.category,
                            path=str(path),
                            line=line_no,
                            guard=rule.guard,
                            evidence=evidence,
                        )
                    )
                    continue
            # The name is reported for every lead, not only for a rule that
            # inspects the body: a lead an operator cannot locate is not a lead.
            function = _declared_name(text, match.start())
            if rule.match_filter is not None and not rule.match_filter(text, match, scan_context):
                suppressed.append(
                    SuppressedLead(
                        rule=rule.name,
                        category=rule.category,
                        path=str(path),
                        line=line_no,
                        guard="match_filter",
                        evidence=evidence,
                    )
                )
                continue
            if rule.body_requires:
                body = _body_span(text, match.start(), language)
                if body is not None and not re.search(
                    rule.body_requires, body, re.M | re.I
                ):
                    suppressed.append(
                        SuppressedLead(
                            rule=rule.name,
                            category=rule.category,
                            path=str(path),
                            line=line_no,
                            guard=rule.body_requires,
                            evidence=evidence,
                        )
                    )
                    continue
            flags.append(
                CandidateFlag(
                    rule=rule.name,
                    category=rule.category,
                    severity_hint=rule.severity,
                    contract=name,
                    function=function,
                    path=str(path),
                    line=line_no,
                    evidence=evidence,
                    rationale=rule.rationale,
                    question=rule.question,
                )
            )
    return flags, suppressed


def scan_text_with_suppressed(
    text: str, path: str | os.PathLike[str], language: str,
    *, context: "ScanContext | None" = None,
) -> tuple[list[CandidateFlag], list[SuppressedLead]]:
    """Like :func:`scan_text`, but also return the leads a guard suppressed.

    Comments are blanked for a language pack so a documented ``// tx.origin``
    example is not a lead. The generic pack still sees the raw text, because a
    key in a comment is still a leak. Blanking runs on the *raw* text: stripping
    only the ``/**`` opener line left the ``*`` body lines looking like code, so
    a doc comment could still fire a rule about declarations.
    """
    if language == GENERIC:
        return _scan_with_rules(text, path, RULES[GENERIC], scan_context=context)
    lang_flags, lang_suppressed = _scan_with_rules(
        text, path, RULES.get(language, ()), language, scan_context=context
    )
    gen_flags, gen_suppressed = _scan_with_rules(
        text, path, RULES[GENERIC], scan_context=context)
    return lang_flags + gen_flags, lang_suppressed + gen_suppressed


def scan_text(text: str, path: str | os.PathLike[str], language: str) -> list[CandidateFlag]:
    """Apply the language pack + generic pack to one file's text."""
    return scan_text_with_suppressed(text, path, language)[0]


def _flag_record(flag: CandidateFlag) -> dict:
    return {
        "rule": flag.rule, "category": flag.category,
        "severity_hint": flag.severity_hint, "contract": flag.contract,
        "function": flag.function, "path": flag.path, "line": flag.line,
        "evidence": flag.evidence, "rationale": flag.rationale,
        "question": flag.question,
    }


def _load_checkpoint(path: Path) -> dict[str, dict]:
    cached: dict[str, dict] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return cached
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue  # a process killed mid-line leaves a partial record
        if isinstance(record, dict) and record.get("path") and record.get("digest"):
            cached[str(record["path"])] = record
    return cached


def _append_checkpoint(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()


def scan_tree(
    root: str | os.PathLike[str],
    *,
    languages: Iterable[str] | None = None,
    allow_unscanned: Iterable[str] = (),
    checkpoint: str | os.PathLike[str] | None = None,
    resume: bool = False,
) -> ScanReport:
    """Scan a tree, returning the coverage ledger and the leads."""
    root_path = Path(root).expanduser()
    wanted = ({_canonical(l) or l for l in languages} if languages else None)
    allowed = {value.casefold() for value in allow_unscanned}
    detected = detect_languages(root_path)
    checkpoint_path = Path(checkpoint).expanduser() if checkpoint else None
    cached = _load_checkpoint(checkpoint_path) if (checkpoint_path and resume) else {}
    if checkpoint_path is not None and not resume:
        checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        checkpoint_path.write_text("", encoding="utf-8")
    reused = 0

    coverage: list[LanguageCoverage] = []
    flags: list[CandidateFlag] = []
    suppressed: list[SuppressedLead] = []
    scanned: list[str] = []
    scanned_files: set[str] = set()
    text_by_path: dict[str, str] = {}

    def scan_one(path: Path, language: str):
        nonlocal reused
        text = _read(path)
        text_by_path[str(path)] = text
        key = str(path.relative_to(root_path))
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        record = cached.get(key)
        if record and record.get("digest") == digest:
            reused += 1
            return ([CandidateFlag(**item) for item in record.get("flags", [])],
                    [SuppressedLead(**item) for item in record.get("suppressed", [])])
        found, dropped = scan_text_with_suppressed(
            text, path, language,
            context=ScanContext(root=root_path, path=path))
        if checkpoint_path is not None:
            _append_checkpoint(checkpoint_path, {
                "path": key,
                "digest": digest,
                "flags": [_flag_record(flag) for flag in found],
                "suppressed": [lead.as_dict() for lead in dropped],
            })
        return found, dropped

    for language, count in detected.items():
        if wanted is not None and language not in wanted:
            continue
        if language not in SUPPORTED_LANGUAGES:
            status = ALLOWED if language.casefold() in allowed else UNSUPPORTED
            reason = (
                "explicitly allowed unscanned (partial coverage, not a clean result)"
                if status == ALLOWED
                else "no in-engine rule pack for this language"
            )
            coverage.append(
                LanguageCoverage(language, count, status, "", reason)
            )
            continue
        for path in iter_files(root_path, language):
            scanned_files.add(str(path))
            found, dropped = scan_one(path, language)
            flags.extend(found)
            suppressed.extend(dropped)
        coverage.append(LanguageCoverage(language, count, SCANNED, language))
        scanned.append(language)

    # The generic pack also runs on text that is not a source language, so a live
    # key in .env or a YAML config is not missed. A `--language` filter keeps the
    # scan scoped to that language's files.
    if wanted is None:
        for path in iter_text_files(root_path):
            if str(path) in scanned_files:
                continue
            if checkpoint_path is not None and path.resolve() == checkpoint_path.resolve():
                continue
            found, dropped = scan_one(path, GENERIC)
            flags.extend(found)
            suppressed.extend(dropped)

    seen: set[tuple[str, str, int]] = set()
    unique: list[CandidateFlag] = []
    for flag in flags:
        key = (flag.rule, flag.path, flag.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(flag)

    unique.sort(key=lambda f: (f.path, f.line, f.rule))

    seen_suppressed: set[tuple[str, str, int]] = set()
    unique_suppressed: list[SuppressedLead] = []
    for lead in suppressed:
        key = (lead.rule, lead.path, lead.line)
        if key in seen_suppressed:
            continue
        seen_suppressed.add(key)
        unique_suppressed.append(lead)
    unique_suppressed.sort(key=lambda s: (s.path, s.line, s.rule))

    triage = tuple(
        triage_flag(
            flag,
            text_by_path.get(flag.path, ""),
            EXTENSIONS.get(Path(flag.path).suffix.lower(), ""),
        )
        for flag in unique
    )
    unique = list(annotate_flags(unique, path_only=True, texts=text_by_path))
    return ScanReport(
        root=str(root_path),
        coverage=tuple(coverage),
        flags=tuple(unique),
        scanned_languages=tuple(sorted(scanned)),
        suppressed=tuple(unique_suppressed),
        triage=triage,
        reused_files=reused,
        checkpoint=str(checkpoint_path) if checkpoint_path else "",
    )
