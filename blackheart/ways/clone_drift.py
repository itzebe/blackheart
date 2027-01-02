"""Clone-drift discovery: a check present in one copy of a function and absent
from a near-identical copy.

A fix is often applied to three of four copies of the same routine. This
technique finds the fourth. It extracts named functions, normalises each to a
token shape (identifiers and numbers become placeholders, so a rename is not a
difference), groups near-duplicates by Jaccard similarity over token shingles,
and reports the copy that lacks a check its twin carries.

It is text-level on purpose, so it reads the same way in Solidity, Python, Go,
Rust, JavaScript, Kotlin and anything else with named functions. A unit is sized
by its signature **and** its body, and a same-name pair is admitted when the
bodies agree once their check lines are set aside, because a dropped check
shortens the body and measuring the bodies with their checks would hide exactly
the pair a dropped check created.

The limits are load-bearing and stated rather than hidden: a function the
extractor cannot delimit (a method without a keyword, a body longer than its read
cap, fewer than a dozen tokens including its signature) is not compared; a check
written differently is a difference in *shape* (an operator or a negation change
is reported, a rename is not); a check commented out with `//`, `#`, `--` or
`/* */` is not a check; and a copy that diverged past the similarity floor is
not a clone. A report is a lead, never a finding.
"""

from __future__ import annotations

import bisect
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .. import source_tree

#: A unit shorter than this (in tokens) is too small to compare meaningfully.
_MIN_TOKENS = 12
_SHINGLE = 3
#: Different names need a much closer body to count as the same routine.
_SAME_NAME_SIMILARITY = 0.55
#: A pair is admitted on its check-stripped bodies only when a real body remains
#: once the checks are set aside; two functions that *are* only their checks
#: carry no shared frame to be a copy of.
_MIN_CHECKLESS_TOKENS = 3
_DIFFERENT_NAME_SIMILARITY = 0.85

_KEYWORDS = frozenset(
    """if else elif for while return break continue require assert revert throw raise panic
    new delete try catch finally function def fn func fun pub public private internal external
    view pure payable virtual override static async await let const var this self super true
    false null nil none import from class struct enum match case switch do in is not and or
    guard check""".split()
)
_CHECK_WORDS = frozenset(
    {"require", "assert", "revert", "throw", "raise", "panic", "if", "return",
     "continue", "break"}
)
_GUARD_NAME = re.compile(
    r"^(?:only[A-Z]\w*|check\w*|ensure\w*|verify\w*|validate\w*|authoriz\w*|"
    r"authoris\w*|hasRole|isOwner|_check\w*)$"
)
_CHECK_LINE_RES = (
    re.compile(r"\brequire\s*\("),
    re.compile(r"\bassert\s*[(!]"),
    re.compile(r"\bassert\s+\w"),
    re.compile(r"\brevert\b"),
    re.compile(r"\bthrow\b"),
    re.compile(r"\braise\s+\w"),
    re.compile(r"\bpanic!\s*\("),
    re.compile(r"\b(?:only[A-Z]\w*)\b"),
    re.compile(r"\b(?:check|ensure|verify|validate|authoriz|authorise|hasRole|isOwner)\w*\s*\("),
    re.compile(r"\bif\b.*\b(?:return|revert|throw|raise|continue|break)\b"),
)
_PY_HEADER = re.compile(r"^(?:if|elif)\b.*:\s*$")
_ABORT = re.compile(r"^(?:return|raise|revert|throw|continue|break)\b")

_HEADERS = (
    ("python", re.compile(r"(?m)^[ \t]*def(?:p|macrop|macrof)?[ \t]+(\w+)[ \t]*\(")),
    ("brace", re.compile(
        r"(?m)^[ \t]*(?:export[ \t]+)?(?:async[ \t]+)?function[ \t]+"
        r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)[ \t]*\(")),
    ("brace", re.compile(r"(?m)^[ \t]*(?:pub[ \t]+)?(?:async[ \t]+)?fn[ \t]+(\w+)[ \t]*[<(]")),
    ("brace", re.compile(r"(?m)^[ \t]*func[ \t]+(?:\([^)\n]*\)[ \t]*)?(\w+)[ \t]*\(")),
    # Move: `fun f(`, and the visibility forms the language actually uses --
    # `public fun`, `public(package) fun`, `public(friend) fun`,
    # `public entry fun`, `entry fun`. Matching only a bare `fun` read none of
    # them, which is why a Move module was invisible to every sibling check.
    ("brace", re.compile(
        r"(?m)^[ \t]*(?:public(?:[ \t]*\([^)\n]*\))?[ \t]+)?"
        r"(?:entry[ \t]+|native[ \t]+|macro[ \t]+)?fun[ \t]+(\w+)[ \t]*[<(]")),
    ("brace", re.compile(r"(?m)^[ \t]*function[ \t]+(\w+)[ \t]*\(")),
    # A modifier-prefixed method (Java, C#, Kotlin, Swift, PHP, Scala). The name is
    # the last identifier before `(`, so `public int withdraw(` reads `withdraw`.
    ("brace", re.compile(
        r"(?m)^[ \t]*(?:public|private|protected|internal|static|final|override|"
        r"virtual|async|synchronized|abstract)(?:[ \t]+[\w<>\[\],\.\?]+)*"
        r"[ \t]+(\w+)[ \t]*\(")),
)

#: the production source suffixes every sibling check walks -- one list, so a
#: check added later cannot read a narrower surface than this one.
CODE_SUFFIXES = _CODE_SUFFIXES = frozenset(
    """.sol .vy .rs .go .py .js .mjs .cjs .ts .tsx .jsx .java .cs .php .rb .kt
    .swift .scala .dart .ex .exs .pl .lua .zig .c .h .cc .cpp .hpp .m .mm .move
    .cairo .func .tact""".split()
)


@dataclass(frozen=True)
class FunctionUnit:
    path: str
    line: int
    name: str
    shingles: frozenset[tuple[str, ...]]
    #: normalised check shape -> the check's own text, so a report can quote it
    checks: dict[str, str]
    tokens: int
    #: the blanked body, so a caller can analyse what the routine actually does
    #: rather than only how it compares to a twin.
    body: str = ""
    #: the same body with every check line removed. A dropped check must not be
    #: the reason its own pair fails the similarity floor, so a same-name pair is
    #: admitted when the bodies agree once the checks are set aside.
    checkless_shingles: frozenset[tuple[str, ...]] = frozenset()
    checkless_tokens: int = 0


@dataclass(frozen=True)
class CloneDrift:
    """One copy of a routine that lacks a check its near-identical twin carries."""

    path: str
    line: int
    name: str
    twin_path: str
    twin_line: int
    twin_name: str
    missing_check: str
    missing_check_shape: str
    similarity: float
    severity: str

    def _twin(self) -> str:
        where = f"{self.twin_path}:{self.twin_line}"
        if self.name == self.twin_name:
            return f"another `{self.twin_name}` at {where}"
        return f"`{self.twin_name}` at {where}"

    def reason(self) -> str:
        return (
            f"{self.name} at {self.path}:{self.line} is a near-identical copy "
            f"(similarity {self.similarity:.2f}) of {self._twin()} but lacks the "
            f"check `{self.missing_check}` its twin carries; a fix applied to one "
            "copy and not the other is a lead, not a finding"
        )

    def to_dict(self) -> dict:
        return {
            "kind": "clone_drift",
            "unit": self.name,
            "location": f"{self.path}:{self.line}",
            "twin": f"{self.twin_name} at {self.twin_path}:{self.twin_line}",
            "missing_check": self.missing_check,
            "missing_check_shape": self.missing_check_shape,
            "similarity": round(self.similarity, 3),
            "severity": self.severity,
            "reason": self.reason(),
        }


@dataclass
class ScanStats:
    files_read: int = 0
    files_skipped: int = 0
    units: int = 0
    pairs: int = 0
    truncated: bool = False
    #: functions the reader saw and could not judge, by reason
    skipped_units: dict[str, int] = field(default_factory=dict)


def _blank(text: str) -> str:
    """Blank string contents and comments while preserving offsets and newlines."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            quote = ch
            out[i] = " "
            i += 1
            while i < n:
                if text[i] == "\\":
                    out[i] = " "
                    i += 1
                    if i < n:
                        out[i] = " "
                        i += 1
                    continue
                if text[i] == quote:
                    out[i] = " "
                    break
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                if i + 1 < n:
                    out[i + 1] = " "
                i += 2
        elif ch == "#" and not (i + 1 < n and text[i + 1] in "[!["):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif (ch == "-" and i + 1 < n and text[i + 1] == "-"
              and (i == 0 or text[i - 1].isspace())):
            # A comment in SQL, Lua, Elixir and Haskell. Requiring whitespace
            # before it keeps a C-family `i--;` from eating the rest of its line.
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        else:
            i += 1
    return "".join(out)


def _tokens(body: str) -> tuple[str, ...]:
    out: list[str] = []
    for token in re.findall(r"[A-Za-z_]\w*|\d+|\S", body):
        if token[0].isalpha() or token[0] == "_":
            out.append(token if token in _KEYWORDS else "I")
        elif token.isdigit():
            out.append("N")
        else:
            out.append(token)
    return tuple(out)


def _shingles(tokens: tuple[str, ...]) -> frozenset[tuple[str, ...]]:
    if len(tokens) <= _SHINGLE:
        return frozenset({tokens}) if tokens else frozenset()
    return frozenset(
        tokens[i:i + _SHINGLE] for i in range(len(tokens) - _SHINGLE + 1)
    )


def _check_shape(line: str) -> str:
    out: list[str] = []
    for token in re.findall(r"[A-Za-z_]\w*|\d+|\S", line):
        if token[0].isalpha() or token[0] == "_":
            if _GUARD_NAME.match(token) or token in _CHECK_WORDS:
                out.append(token)
            else:
                out.append("I")
        elif token.isdigit():
            out.append("N")
        else:
            out.append(token)
    return " ".join(out)


def _next_aborts(lines: list[str], index: int) -> bool:
    base = len(lines[index]) - len(lines[index].lstrip())
    for line in lines[index + 1:]:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        return indent > base and bool(_ABORT.match(line.strip()))
    return False


def _checks(body: str, source: str | None = None
            ) -> tuple[dict[str, str], set[int]]:
    """Normalised check shape -> the check's own text, and the lines they came from.

    ``body`` is the blanked text the matcher reads; ``source`` is the same span
    of the file itself, so the text a report quotes is the line that exists. The
    matched line indices let a caller build the body without its checks, which is
    what the pair-admission score is measured on.
    """
    lines = body.splitlines()
    raw = source.splitlines() if source is not None else lines
    found: dict[str, str] = {}
    matched_lines: set[int] = set()
    for index, line in enumerate(lines):
        text = line.strip()
        if not text:
            continue
        matched = any(pattern.search(text) for pattern in _CHECK_LINE_RES)
        if not matched and _PY_HEADER.match(text):
            matched = _next_aborts(lines, index)
        if not matched:
            continue
        shown = raw[index].strip() if index < len(raw) else text
        found.setdefault(_check_shape(text), shown or text)
        matched_lines.add(index)
    return found, matched_lines


def _braced_body(text: str, start: int, limit: int = 8000
                 ) -> tuple[str, int, int] | None:
    """``(body, start, end)``, ``("", -1, -1)`` when there is none, ``None`` when long.

    A body this reader did not finish is not a body it can judge: comparing a
    truncated function would report every check past the cut as missing.
    """
    opening = text.find("{", start, start + 400)
    if opening < 0:
        return ("", -1, -1)
    depth = 0
    for index in range(opening, min(len(text), opening + limit)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return (text[opening:index + 1], opening, index + 1)
    return None


def _end_body(lines: list[str], index: int) -> tuple[str, int, int] | None:
    """A body terminated by its own ``end`` (Lua, SQL, Elixir), or ``None``.

    The terminator must be no deeper than the header, so a nested ``if ... end``
    inside the function does not end it.
    """
    base = len(lines[index]) - len(lines[index].lstrip())
    for end in range(index + 1, len(lines)):
        stripped = lines[end].strip().rstrip(";")
        if stripped != "end":
            continue
        if len(lines[end]) - len(lines[end].lstrip()) <= base:
            return ("".join(lines[index + 1:end + 1]), index + 1, end + 1)
    return None


def _python_span(lines: list[str], index: int) -> tuple[int, int]:
    base = len(lines[index]) - len(lines[index].lstrip())
    end = index + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and len(line) - len(line.lstrip()) <= base:
            break
        end += 1
    return index + 1, end


def _python_body(lines: list[str], index: int) -> str:
    start, end = _python_span(lines, index)
    return "".join(lines[start:end])


def extract_units(path: str, text: str,
                  skipped: dict[str, int] | None = None) -> list[FunctionUnit]:
    """Named functions in one file, as comparable units.

    ``skipped`` collects the functions the reader saw and could not judge, by
    reason, so a run reports its own denominator instead of hiding it.
    """
    counts: dict[str, int] = {} if skipped is None else skipped

    def _skip(reason: str) -> None:
        counts[reason] = counts.get(reason, 0) + 1

    blank = _blank(text)
    lines = blank.splitlines(keepends=True)
    original_lines = text.splitlines(keepends=True)
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line))
    units: dict[int, FunctionUnit] = {}
    for style, header in _HEADERS:
        for match in header.finditer(blank):
            position = match.start()
            if position in units:
                continue
            if style == "python":
                index = bisect.bisect_right(starts, position) - 1
                body = _python_body(lines, index)
                first, last = _python_span(lines, index)
                source_body = "".join(original_lines[first:last])
                line_no = index + 1
            else:
                index = bisect.bisect_right(starts, position) - 1
                tail = lines[index][match.end() - starts[index]:]
                if ";" in tail.split("{")[0]:
                    continue  # a declaration, not a body
                span = _braced_body(blank, match.end())
                if span is None:
                    _skip("unterminated body")
                    continue
                body, first, last = span
                if first < 0:
                    span = _end_body(lines, index)
                    if span is None:
                        _skip("unterminated body")
                        continue
                    body, first, last = span
                    source_body = "".join(original_lines[first:last])
                else:
                    source_body = text[first:last]
                line_no = index + 1
            if not body.strip():
                continue
            # The signature is part of the unit: a dropped check shortens the
            # body, and sizing the body alone made a small function with its
            # guard removed fall through the floor -- the pair that most needs
            # comparing disappeared with the guard.
            tokens = _tokens(lines[index] + body)
            if len(tokens) < _MIN_TOKENS:
                _skip("fewer than a dozen tokens")
                continue
            checks, check_lines = _checks(body, source_body)
            checkless = _tokens("\n".join(
                line for number, line in enumerate(body.splitlines())
                if number not in check_lines))
            units[position] = FunctionUnit(
                path=path,
                line=line_no,
                name=match.group(1),
                shingles=_shingles(tokens),
                checks=checks,
                body=body,
                tokens=len(tokens),
                checkless_shingles=_shingles(checkless),
                checkless_tokens=len(checkless),
            )
    return list(units.values())


def _similarity(left: FunctionUnit, right: FunctionUnit) -> float:
    union = left.shingles | right.shingles
    if not union:
        return 0.0
    return len(left.shingles & right.shingles) / len(union)


def _checkless_similarity(left: FunctionUnit, right: FunctionUnit) -> float:
    """Jaccard over the bodies with their check lines removed."""
    union = left.checkless_shingles | right.checkless_shingles
    if not union:
        return 0.0
    return len(left.checkless_shingles & right.checkless_shingles) / len(union)


def _severity(check: str) -> str:
    return "high" if any(_GUARD_NAME.match(token) for token in check.split()) else "medium"


def compare(units: list[FunctionUnit], *, min_similarity: float = _SAME_NAME_SIMILARITY,
            ) -> tuple[list[CloneDrift], int]:
    """Report the copy that lacks a check its near-identical twin carries."""
    ordered = sorted(units, key=lambda unit: unit.tokens)
    leads: list[CloneDrift] = []
    pairs = 0
    for index, left in enumerate(ordered):
        for right in ordered[index + 1:]:
            if right.tokens > left.tokens * 2:
                break
            if (left.path, left.line) == (right.path, right.line):
                continue
            pairs += 1
            similarity = _similarity(left, right)
            same_name = left.name == right.name
            floor = (min_similarity if same_name
                     else max(min_similarity, _DIFFERENT_NAME_SIMILARITY))
            # A dropped check shortens the body, so measuring the bodies *with*
            # their checks hides exactly the pair a dropped check created. For a
            # same-name pair, admit it when the bodies agree once the checks are
            # set aside, and keep the fixed floor for differently-named ones.
            if same_name and min(left.checkless_tokens,
                                right.checkless_tokens) >= _MIN_CHECKLESS_TOKENS:
                similarity = max(similarity, _checkless_similarity(left, right))
            if similarity < floor:
                continue
            only_left = set(left.checks) - set(right.checks)
            only_right = set(right.checks) - set(left.checks)
            # Each direction is its own lead: a copy that *replaced* a guard with a
            # different one lacks the twin's check just as a copy that dropped it
            # does, and reporting only the one-sided case hid that.
            directions = []
            if only_left:
                directions.append((right, left, only_left))
            if only_right:
                directions.append((left, right, only_right))
            for unit, twin, missing_set in directions:
                missing = sorted(missing_set)[0]
                leads.append(CloneDrift(
                    path=unit.path, line=unit.line, name=unit.name,
                    twin_path=twin.path, twin_line=twin.line, twin_name=twin.name,
                    missing_check=twin.checks[missing], missing_check_shape=missing,
                    similarity=similarity, severity=_severity(missing),
                ))
    leads.sort(key=lambda lead: (lead.path, lead.line, lead.missing_check))
    return leads, pairs


def scan_tree(root: str | Path, *, min_similarity: float = _SAME_NAME_SIMILARITY,
              max_units: int = 600, max_files: int = 400,
              max_file_bytes: int = 400_000) -> tuple[list[CloneDrift], ScanStats]:
    """Compare near-identical functions across a tree's production files."""
    root_path = Path(root).expanduser()
    stats = ScanStats()
    units: list[FunctionUnit] = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in source_tree.NON_SOURCE_DIRS)
        for name in sorted(filenames):
            if stats.files_read >= max_files:
                stats.truncated = True
                stats.units = len(units)
                leads, pairs = compare(units, min_similarity=min_similarity)
                stats.pairs = pairs
                return leads, stats
            path = Path(dirpath) / name
            if path.suffix.lower() not in _CODE_SUFFIXES:
                continue
            try:
                relative = path.relative_to(root_path)
            except ValueError:
                relative = path
            if not source_tree.is_production_path(relative):
                stats.files_skipped += 1
                continue
            try:
                if path.stat().st_size > max_file_bytes:
                    stats.files_skipped += 1
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                stats.files_skipped += 1
                continue
            stats.files_read += 1
            for unit in extract_units(str(relative), text, stats.skipped_units):
                if len(units) >= max_units:
                    stats.truncated = True
                    break
                units.append(unit)
            if stats.truncated:
                break
        if stats.truncated:
            break
    stats.units = len(units)
    leads, pairs = compare(units, min_similarity=min_similarity)
    stats.pairs = pairs
    return leads, stats
