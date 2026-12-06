"""Measure how much of a Solidity corpus the statement synthesiser models.

The synthesiser is honest per target: a statement it cannot interpret is
recorded and its operation is marked unmodelled. That honesty is local. This
module turns it into a corpus-level figure -- the fraction of operations the
model can represent -- and a histogram of *why* the rest were rejected, so a
modelling improvement can be measured before and after instead of asserted.

A high rate is a model-coverage figure, never a safety claim: it says the model
can represent more of the code, not that the code is correct.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .imports import build_index, import_closure, read_remappings
from .synthesize import synthesize

#: Directory names skipped by default: tests, mocks, vendored libraries, build output.
DEFAULT_EXCLUDES = (
    "test", "tests", "mock", "mocks", "script", "scripts",
    "lib", "node_modules", "out", "cache", "artifacts",
)

#: The construct that defeated the model, in roadmap priority order.
CATEGORIES = (
    "try-catch", "assembly", "unbounded-loop", "dynamic-bound-loop",
    "ternary", "guard-parse", "condition-parse", "call-initializer",
    "internal-call", "other",
)

#: A typed local declaration with an initializer, e.g. ``IERC20 t = IERC20(a())``.
_LOCAL_DECL = re.compile(
    r"^[A-Za-z_]\w*(?:\s*\[\s*\])?(?:\s+(?:storage|memory|calldata))?\s+"
    r"[A-Za-z_$]\w*\s*=(?!=)")
#: A call statement with no assignment, e.g. ``_deposit(a, b)`` or ``token.f(x)``.
_CALL_STMT = re.compile(r"^(?:[A-Za-z_]\w*\s*\.\s*)*[A-Za-z_]\w*\s*\(")
#: A literal upper bound, e.g. ``i < 8``; such loops are unrolled, so an
#: unmodelled ``while``/``do`` with a literal bound is a different gap.
_LITERAL_BOUND = re.compile(r"<\s*\d+\s*;")


def classify_statement(text: str) -> str:
    """Name the construct that made one statement unmodelled.

    The first matching category wins, in roadmap order, so a ``for`` loop whose
    bound is ``arr.length`` is a dynamic-bound loop even if its body also calls
    a helper.
    """
    s = re.sub(r"\s+", " ", text).strip()
    if s.startswith("try") or re.search(r"\bcatch\b", s):
        return "try-catch"
    if re.search(r"\bassembly\b", s):
        return "assembly"
    # A guard or a branch condition is not a call, even though it contains
    # ``name(``; classifying it as one would point the roadmap at the wrong
    # fix.
    if s.startswith(("require", "assert", "revert")):
        return "guard-parse"
    if s.startswith("if"):
        return "condition-parse"
    if s.startswith(("while", "do")):
        return "dynamic-bound-loop" if _LITERAL_BOUND.search(s) else "unbounded-loop"
    if s.startswith("for"):
        return "dynamic-bound-loop"
    if "?" in s:
        return "ternary"
    if _LOCAL_DECL.match(s):
        return "call-initializer"
    if _CALL_STMT.match(s):
        return "internal-call"
    return "other"


@dataclass(frozen=True)
class SynthesisMetric:
    """The modelling coverage of a corpus, with the reasons for the gap."""

    root: str
    files: int
    contracts: int
    operations: int
    modelled: int
    unmodelled_ops: int
    unmodelled_statements: int
    categories: dict[str, int]
    worst_files: tuple[tuple[str, int, int], ...] = ()
    errors: int = 0
    #: Operations declared by the contract itself, excluding inherited ones.
    #: Resolving imports legitimately grows ``operations`` (a derived contract
    #: exposes its base's external functions), so this is the stable
    #: denominator a before/after comparison must use.
    own_operations: int = 0
    own_modelled: int = 0

    @property
    def rate(self) -> float:
        """Fraction of operations the model can represent (0.0 when empty)."""
        return self.modelled / self.operations if self.operations else 0.0

    @property
    def own_rate(self) -> float:
        """The rate over the contract's own operations only (comparable)."""
        return self.own_modelled / self.own_operations if self.own_operations else 0.0

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files": self.files,
            "contracts": self.contracts,
            "operations": self.operations,
            "modelled": self.modelled,
            "unmodelled_ops": self.unmodelled_ops,
            "unmodelled_statements": self.unmodelled_statements,
            "modelling_rate": round(self.rate, 4),
            "own_operations": self.own_operations,
            "own_modelled": self.own_modelled,
            "own_modelling_rate": round(self.own_rate, 4),
            "categories": dict(
                sorted(self.categories.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
            "worst_files": [
                {"path": path, "modelled": modelled, "operations": total}
                for path, modelled, total in self.worst_files
            ],
            "errors": self.errors,
        }

    def render(self) -> str:
        lines = [f"synthesis modelling metric for {self.root}", ""]
        lines.append(f"  files            {self.files}")
        lines.append(f"  contracts        {self.contracts}")
        lines.append(f"  operations       {self.operations}")
        lines.append(f"  modelled         {self.modelled}")
        lines.append(f"  unmodelled ops   {self.unmodelled_ops}")
        lines.append(f"  modelling rate   {self.rate * 100:5.1f}%")
        lines.append(f"  own ops rate     {self.own_rate * 100:5.1f}%"
                     f"   ({self.own_modelled}/{self.own_operations}, "
                     "excludes inherited)")
        lines.append(f"  unmodelled stmts {self.unmodelled_statements}")
        if self.errors:
            lines.append(f"  scan errors      {self.errors}")
        if self.categories:
            lines.append("")
            lines.append("  unmodelled statements by construct:")
            for name, count in sorted(self.categories.items(),
                                      key=lambda kv: (-kv[1], kv[0])):
                lines.append(f"    {name:20} {count}")
        if self.worst_files:
            lines.append("")
            lines.append("  worst files (unmodelled ops, modelled/total):")
            for path, modelled, total in self.worst_files:
                lines.append(f"    {total - modelled:4d}  {modelled}/{total}  {path}")
        lines.append("")
        lines.append("A rate is a model-coverage figure, never a safety claim.")
        return "\n".join(lines)


def _sol_files(root: Path, excludes: tuple[str, ...]) -> list[Path]:
    files = []
    for path in sorted(root.rglob("*.sol")):
        if any(part in excludes for part in path.parts):
            continue
        files.append(path)
    return files


def measure_synthesis(
    root: str | Path,
    *,
    exclude: Iterable[str] = DEFAULT_EXCLUDES,
    max_files: Optional[int] = None,
    worst: int = 10,
) -> SynthesisMetric:
    """Measure the modelling rate and the unmodelled-construct histogram.

    A file or contract the scanner or synthesiser cannot read is counted in
    ``errors`` and excluded from the rate -- never silently treated as modelled.
    Inheritance is resolved against the other contracts in the same file; a
    cross-file import is a known limit of this measurement, not of the model.
    """
    root_path = Path(root)
    excludes = tuple(exclude)
    files = _sol_files(root_path, excludes)
    if max_files is not None:
        files = files[:max_files]

    categories: dict[str, int] = {}
    per_file: list[tuple[str, int, int]] = []
    contracts = operations = modelled = unmodelled_ops = unmodelled_stmts = errors = 0
    own_operations = own_modelled = 0

    index = build_index(root_path)
    remappings = read_remappings(root_path)
    closure_cache: dict = {}
    for path in files:
        try:
            path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            errors += 1
            continue
        # Resolve inheritance against the file's own import closure, so an
        # inherited helper from a vendored base is modelled instead of invisible.
        registry = import_closure(path, index, closure_cache, remappings)
        surfaces = closure_cache[path]
        file_modelled = file_ops = 0
        for surface in surfaces:
            try:
                _target, report = synthesize(surface, registry=registry)
            except Exception:
                errors += 1
                continue
            contracts += 1
            ops = len(report.modelled_ops) + len(report.unmodelled_ops)
            file_ops += ops
            file_modelled += len(report.modelled_ops)
            operations += ops
            modelled += len(report.modelled_ops)
            unmodelled_ops += len(report.unmodelled_ops)
            own_names = {f.name for f in surface.functions if not f.declaration_only}
            own_modelled += sum(1 for n in report.modelled_ops if n in own_names)
            own_operations += sum(
                1 for n in (*report.modelled_ops, *report.unmodelled_ops)
                if n in own_names)
            for statement in report.unmodelled_statements:
                unmodelled_stmts += 1
                key = classify_statement(statement)
                categories[key] = categories.get(key, 0) + 1
        if file_ops:
            per_file.append((str(path), file_modelled, file_ops))

    per_file.sort(key=lambda item: (item[2] - item[1], item[2]), reverse=True)
    return SynthesisMetric(
        root=str(root_path),
        files=len(files),
        contracts=contracts,
        operations=operations,
        modelled=modelled,
        unmodelled_ops=unmodelled_ops,
        unmodelled_statements=unmodelled_stmts,
        categories=categories,
        worst_files=tuple(per_file[:worst]),
        errors=errors,
        own_operations=own_operations,
        own_modelled=own_modelled,
    )
