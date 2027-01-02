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
    #: a conditional around a call that mentions the operand: a guard this
    #: reader cannot evaluate, which is not the same as no guard at all
    unknown: bool = False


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
    #: ``similar`` when the bodies are near-clones, ``family`` when the pair is
    #: known by its shared operation name and the quantities alone
    basis: str = "similar"

    def describe(self) -> str:
        where = f"{self.path}:{self.line}"
        twin = f"{self.twin_name} at {self.twin_path}:{self.twin_line}"
        why = "" if self.basis == "similar" else ", sibling family"
        return (
            f"{self.name} at {where}: bare `{self.operand}` where {twin} "
            f"establishes `{self.twin_guard}` first (similarity {self.similarity:.2f}{why})"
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
            "basis": self.basis,
        }


@dataclass
class ArithStats:
    files_read: int = 0
    files_skipped: int = 0
    units: int = 0
    pairs: int = 0
    #: sites guarded by a call this reader cannot evaluate -- compared, not judged
    unread_guards: int = 0
    truncated: bool = False
    skipped_units: dict[str, int] = field(default_factory=dict)


def _usable(lhs: str, rhs: str) -> bool:
    return lhs != rhs and lhs not in _LOOPISH and rhs not in _LOOPISH


_CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+")


def _name_tokens(name: str) -> frozenset[str]:
    """The words an identifier is built from."""
    return frozenset(part.lower() for part in _CAMEL.findall(name.replace("_", " "))
                     if part)


def _relates(left: str, right: str) -> bool:
    """The same quantity spelled at two lengths (`amount` / `repay_amount`).

    Containment, not overlap: `reserve_debt` and `debt_amount` share a word and
    are different quantities, so a shared word alone would be a guess.
    """
    if left == right:
        return True
    a, b = _name_tokens(left), _name_tokens(right)
    if not a or not b:
        return False
    small, large = (a, b) if len(a) <= len(b) else (b, a)
    # A single generic word is not an identity: `amount` is contained in
    # `debt_amount`, and `debt` in `debt_to_burn`, and neither pair is the same
    # quantity. Two words and a strict subset are, so `debt_amount` still finds
    # `total_debt_amount`.
    return len(small) >= 2 and small < large


def _family(left: str, right: str) -> bool:
    """Two routines of one operation family (`handle_repay` / `handle_liquidation`)."""
    return any(len(token) >= 4 for token in _name_tokens(left) & _name_tokens(right))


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


_COND = re.compile(r"\b(?:if|require|assert|ensure|unless)\s*!?\s*\(")
_CALLISH = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _paren_args(body: str, open_index: int) -> str:
    depth = 0
    for index in range(open_index, len(body)):
        if body[index] == "(":
            depth += 1
        elif body[index] == ")":
            depth -= 1
            if depth == 0:
                return body[open_index + 1:index]
    return ""


def _unread_guard(body: str, offset: int, lhs: str, rhs: str) -> str:
    """A conditional call over the operand: a guard, but not one this reader judges.

    `if (!is_solvent(debt_amount, debt_interest))` establishes the ordering just
    as a comparison does, and this reader cannot evaluate it. Calling that bare
    would be the false accusation the tool exists not to make.
    """
    for match in _COND.finditer(body[:offset]):
        args = _paren_args(body, match.end() - 1)
        if not args or (lhs not in args and rhs not in args):
            continue
        call = _CALLISH.search(args)
        if call:
            keyword = match.group(0).split("(")[0].strip()
            return f"{keyword} {call.group(1)}(...)"
    return ""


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
        unknown = not guard and bool(_unread_guard(body, match.start(), lhs, rhs))
        found.append(ArithSite(operator, lhs, rhs, _line_of(unit, match.start()),
                               bool(guard), guard, unknown))
    return found


def _jaccard(left: FunctionUnit, right: FunctionUnit) -> float:
    union = left.shingles | right.shingles
    if not union:
        return 0.0
    return len(left.shingles & right.shingles) / len(union)


def _severity(operator: str) -> str:
    return "high" if operator == "-" else "medium"


def _lead(bare_unit: FunctionUnit, bare: ArithSite, twin: FunctionUnit,
          guard: ArithSite, similarity: float, basis: str = "similar") -> ArithAsymmetry:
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
        basis=basis,
    )


def _pair_leads(left: FunctionUnit, right: FunctionUnit,
                left_sites: list[ArithSite], right_sites: list[ArithSite],
                similarity: float, *, both_operands: bool = False,
                basis: str = "similar") -> list[ArithAsymmetry]:
    """Pair a bare site with a twin's guarded site on the same quantity.

    Two identifiers name the same quantity when one is the other's words plus
    more (`debt_amount` / `total_debt_amount`), so a routine that spells it
    differently is not proof that it handles something else.

    ``both_operands`` is the price of pairing on weaker evidence: a sibling
    known only by its name must subtract the same two quantities, while a
    near-clone already shows the same shape and only needs the left-hand one.
    """
    leads: list[ArithAsymmetry] = []
    for site in left_sites:
        for other in right_sites:
            if site.operator != other.operator or not _relates(site.lhs, other.lhs):
                continue
            if both_operands and not _relates(site.rhs, other.rhs):
                continue
            if site.guarded and not other.guarded and not other.unknown:
                leads.append(_lead(right, other, left, site, similarity, basis))
            elif other.guarded and not site.guarded and not site.unknown:
                leads.append(_lead(left, site, right, other, similarity, basis))
    return leads


def find_asymmetries(units: list[FunctionUnit],
                     *, min_similarity: float = _MIN_SIMILARITY,
                     ) -> tuple[list[ArithAsymmetry], int]:
    """Compare routines for an ordering only one of them makes."""
    ordered = sorted(units, key=lambda unit: unit.tokens)
    found = {index: sites(unit) for index, unit in enumerate(ordered)}
    leads: list[ArithAsymmetry] = []
    pairs = 0
    for index, left in enumerate(ordered):
        for offset, right in enumerate(ordered[index + 1:], start=index + 1):
            if right.tokens > left.tokens * 2:
                break
            if (left.path, left.line) == (right.path, right.line):
                continue
            pairs += 1
            similarity = _jaccard(left, right)
            if similarity < min_similarity:
                continue
            leads.extend(_pair_leads(left, right, found[index], found[offset],
                                     similarity))
    # A twin is not always a near-clone. `handle_repay` grows and its
    # liquidation counterpart does not, and a threshold over the bodies then
    # hides exactly the pair the author wrote side by side. In one container the
    # operation family is evidence of its own, but weaker evidence has to be
    # paid for: both operands must be the same quantity, not just the left one.
    by_path: dict[str, list[int]] = {}
    for index, unit in enumerate(ordered):
        by_path.setdefault(unit.path, []).append(index)
    for group in by_path.values():
        for position, first in enumerate(group):
            for second in group[position + 1:]:
                one, two = ordered[first], ordered[second]
                if (one.path, one.line) == (two.path, two.line):
                    continue
                if not _family(one.name, two.name):
                    continue
                pairs += 1
                leads.extend(_pair_leads(one, two, found[first], found[second],
                                         _jaccard(one, two),
                                         both_operands=True, basis="family"))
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


def unread_guards(units: list[FunctionUnit]) -> int:
    """How many sites rest on a guard call this reader cannot evaluate."""
    return sum(1 for unit in units for site in sites(unit) if site.unknown)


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
    stats.unread_guards = unread_guards(units)
    return leads, stats
