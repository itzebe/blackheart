"""Arithmetic-guard asymmetry: one path establishes an ordering, its twin does not.

The class this catches is the one a hypothesis-led review misses. Two routines
that must agree -- a repay path and its liquidation twin, a deposit and a
withdrawal, a mint and a burn -- perform the same arithmetic on the same
left-hand operand. One establishes the ordering first (``if (a > b) { a - b }``,
``a.saturating_sub(b)``, ``max(a - b, 0)``); the other subtracts bare. The bare
side underflows: a Move abort, a Rust panic in debug and a wrap in release, a
Solidity wrap below 0.8. Each of those is a denial of service, and none is a
defect the routine's own name suggests.

A lead, never a finding: a guarded twin is evidence that a guard was *intended*,
not proof that the bare side is reachable with an unordered pair.

Universal by construction -- the reader is the tree's own function extractor
(:func:`blackheart.ways.clone_drift.extract_units`), so Move, Rust, Solidity,
Vyper, Go, Python, TypeScript and the rest are judged by the same code.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from blackheart import source_tree
from blackheart.ways import clone_drift
from blackheart.ways.clone_drift import FunctionUnit

#: counters and collection bounds: an ordering between these carries no meaning,
#: so a bare subtraction of one is not this class
_LOOPISH = frozenset({
    "i", "j", "k", "n", "m", "idx", "index", "len", "length", "count", "size",
    "nonce", "cursor", "offset", "pos", "position",
})

_MIN_SIMILARITY = 0.45
_MAX_UNITS = 600
_MAX_FILES = 400
_MAX_FILE_BYTES = 400_000

#: `a - b` and `a / b`, both needing an identifier on each side so a `->` or a
#: literal arithmetic does not become a site
_SITE = re.compile(r"([A-Za-z_]\w*)\s*([-/])\s*([A-Za-z_]\w*)")
#: the guarded spelling of the same operation
_SATURATING = re.compile(
    r"([A-Za-z_]\w*)\s*\.\s*(?:saturating_sub|checked_sub|saturatingSub|checkedSub)"
    r"\s*\(\s*([A-Za-z_]\w*)")
#: an ordering between two quantities
_CMP = re.compile(r"([A-Za-z_]\w*)\s*(>=|<=|>|<)\s*([A-Za-z_]\w*)")
#: a divide-by-zero guard against a literal zero
_ZERO = re.compile(r"([A-Za-z_]\w*)\s*(!=|>|>=)\s*0\b")
#: a saturating clamp around the site
_CLAMP = re.compile(r"(?:\b(?:max|min)\s*\(|math(?:::|\\.)(?:max|min)\s*\()")


@dataclass(frozen=True)
class ArithSite:
    operator: str
    lhs: str
    rhs: str
    line: int
    guarded: bool
    evidence: str


@dataclass(frozen=True)
class ArithAsymmetry:
    """The copy of an operation that lacks the ordering its twin establishes."""

    path: str
    line: int
    name: str
    twin_path: str
    twin_line: int
    twin_name: str
    operator: str
    operand: str
    twin_guard: str
    similarity: float
    severity: str

    def describe(self) -> str:
        where = f"{self.path}:{self.line}"
        twin = f"{self.twin_name} at {self.twin_path}:{self.twin_line}"
        return (
            f"{self.name} at {where}: bare `{self.operand}` where {twin} "
            f"establishes `{self.twin_guard}` first (similarity {self.similarity:.2f})"
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": "arith-guard-asymmetry",
            "path": self.path,
            "line": self.line,
            "name": self.name,
            "twin_path": self.twin_path,
            "twin_line": self.twin_line,
            "twin_name": self.twin_name,
            "operator": self.operator,
            "operand": self.operand,
            "twin_guard": self.twin_guard,
            "similarity": round(self.similarity, 3),
            "severity": self.severity,
        }


@dataclass
class ArithStats:
    files_read: int = 0
    files_skipped: int = 0
    units: int = 0
    pairs: int = 0
    truncated: bool = False
    skipped_units: dict[str, int] = field(default_factory=dict)


def _usable(lhs: str, rhs: str) -> bool:
    return lhs != rhs and lhs not in _LOOPISH and rhs not in _LOOPISH


def _line_of(unit: FunctionUnit, offset: int) -> int:
    return unit.line + unit.body.count("\n", 0, offset)


def _ordered_guard(body: str, offset: int, operator: str, lhs: str, rhs: str) -> str:
    """The guard text that establishes what the bare site leaves unordered."""
    for match in _CMP.finditer(body):
        if match.start() >= offset:
            break
        left, op, right = match.group(1), match.group(2), match.group(3)
        if operator == "-":
            if op in (">", ">=") and left == lhs and right == rhs:
                return match.group(0)
            if op in ("<", "<=") and left == rhs and right == lhs:
                return match.group(0)
        elif op == "!=" and (right == rhs or left == rhs):
            # an ordering of any kind before a division is not a zero check;
            # fall through to the literal-zero test below
            continue
    if operator == "/":
        for match in _ZERO.finditer(body):
            if match.start() >= offset:
                break
            if match.group(1) == rhs:
                return match.group(0)
    return ""


def _clamp_guard(body: str, offset: int) -> str:
    window = body[max(0, offset - 40):offset]
    match = _CLAMP.search(window)
    # quote the clamp itself, not a 40-character window that spans newlines
    return match.group(0).rstrip("( ").strip() if match else ""


def sites(unit: FunctionUnit) -> list[ArithSite]:
    """Every subtraction and division in one routine, with its guard status."""
    body = unit.body
    found: list[ArithSite] = []

    for match in _SATURATING.finditer(body):
        lhs, rhs = match.group(1), match.group(2)
        if _usable(lhs, rhs):
            found.append(ArithSite("-", lhs, rhs, _line_of(unit, match.start()),
                                   True, match.group(0)))

    for match in _SITE.finditer(body):
        lhs, operator, rhs = match.group(1), match.group(2), match.group(3)
        if not _usable(lhs, rhs):
            continue
        guard = _ordered_guard(body, match.start(), operator, lhs, rhs)
        if not guard:
            guard = _clamp_guard(body, match.start())
        found.append(ArithSite(operator, lhs, rhs, _line_of(unit, match.start()),
                               bool(guard), guard))
    return found


def _keyed(unit: FunctionUnit) -> dict[tuple[str, str], list[ArithSite]]:
    out: dict[tuple[str, str], list[ArithSite]] = {}
    for site in sites(unit):
        out.setdefault((site.operator, site.lhs), []).append(site)
    return out


def _jaccard(left: FunctionUnit, right: FunctionUnit) -> float:
    union = left.shingles | right.shingles
    if not union:
        return 0.0
    return len(left.shingles & right.shingles) / len(union)


def _severity(operator: str) -> str:
    return "high" if operator == "-" else "medium"


def _lead(bare_unit: FunctionUnit, bare: ArithSite, twin: FunctionUnit,
          guard: ArithSite, similarity: float) -> ArithAsymmetry:
    return ArithAsymmetry(
        path=bare_unit.path,
        line=bare.line,
        name=bare_unit.name,
        twin_path=twin.path,
        twin_line=twin.line,
        twin_name=twin.name,
        operator=bare.operator,
        operand=f"{bare.lhs} {bare.operator} {bare.rhs}",
        twin_guard=guard.evidence,
        similarity=similarity,
        severity=_severity(bare.operator),
    )


def _pair_leads(left: FunctionUnit, right: FunctionUnit,
                similarity: float) -> list[ArithAsymmetry]:
    leads: list[ArithAsymmetry] = []
    left_keyed, right_keyed = _keyed(left), _keyed(right)
    for key in sorted(left_keyed.keys() & right_keyed.keys()):
        left_sites, right_sites = left_keyed[key], right_keyed[key]
        left_guard = next((s for s in left_sites if s.guarded), None)
        right_guard = next((s for s in right_sites if s.guarded), None)
        left_bare = next((s for s in left_sites if not s.guarded), None)
        right_bare = next((s for s in right_sites if not s.guarded), None)
        if left_guard is not None and right_bare is not None:
            leads.append(_lead(right, right_bare, left, left_guard, similarity))
        if right_guard is not None and left_bare is not None:
            leads.append(_lead(left, left_bare, right, right_guard, similarity))
    return leads


def find_asymmetries(units: list[FunctionUnit],
                     *, min_similarity: float = _MIN_SIMILARITY,
                     ) -> tuple[list[ArithAsymmetry], int]:
    """Compare near-identical routines for an ordering only one of them makes."""
    ordered = sorted(units, key=lambda unit: unit.tokens)
    leads: list[ArithAsymmetry] = []
    pairs = 0
    for index, left in enumerate(ordered):
        for right in ordered[index + 1:]:
            if right.tokens > left.tokens * 2:
                break
            if (left.path, left.line) == (right.path, right.line):
                continue
            pairs += 1
            similarity = _jaccard(left, right)
            if similarity < min_similarity:
                continue
            leads.extend(_pair_leads(left, right, similarity))
    # One row per defect. A bare site pairs with every clone that guards it, and a
    # fixture pair beside its guarded twin reported the same defect three times;
    # the closest twin is kept, and a same-file twin wins a tie because it is the
    # pair the author actually wrote side by side.
    best: dict[tuple[str, int, str, str], ArithAsymmetry] = {}
    for lead in leads:
        key = (lead.path, lead.line, lead.operator, lead.operand)
        current = best.get(key)
        if current is None or (lead.similarity, lead.twin_path == lead.path) > (
                current.similarity, current.twin_path == current.path):
            best[key] = lead
    return sorted(best.values(), key=lambda lead: (lead.path, lead.line)), pairs


def scan_tree(root: str | Path, *, min_similarity: float = _MIN_SIMILARITY,
              max_units: int = _MAX_UNITS, max_files: int = _MAX_FILES,
              max_file_bytes: int = _MAX_FILE_BYTES,
              ) -> tuple[list[ArithAsymmetry], ArithStats]:
    """Compare routines across a tree's production files, in any language."""
    root_path = Path(root).expanduser()
    stats = ArithStats()
    units: list[FunctionUnit] = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in source_tree.NON_SOURCE_DIRS)
        for name in sorted(filenames):
            if stats.files_read >= max_files:
                stats.truncated = True
                leads, pairs = find_asymmetries(units, min_similarity=min_similarity)
                stats.pairs = pairs
                stats.units = len(units)
                return leads, stats
            path = Path(dirpath) / name
            if path.suffix.lower() not in clone_drift.CODE_SUFFIXES:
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
            for unit in clone_drift.extract_units(str(relative), text,
                                                  stats.skipped_units):
                if len(units) >= max_units:
                    stats.truncated = True
                    break
                units.append(unit)
            if stats.truncated:
                break
        if stats.truncated:
            break
    leads, pairs = find_asymmetries(units, min_similarity=min_similarity)
    stats.pairs = pairs
    stats.units = len(units)
    return leads, stats
