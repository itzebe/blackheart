"""A narrow Python token synthesiser.

It models the same shape the JS/TS synthesiser models -- a class that keeps a
``balances`` map and a ``total``, and whose methods move value between accounts
-- because Python source is indentation-structured rather than brace-structured.
The statement grammar is reused from the JS/TS synthesiser after a Python -> JS
normalisation, so the two models cannot drift.

Everything outside the shape is ``UNMODELLED`` and named. It is a reference
model of the accounting shape, not the program: the initial balances are
declared, not read from storage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

from ..invariants.engine import OpSpec
from ..source_tree import relative_skipped
from .js_ts_synth import (
    ACCOUNTS,
    AMOUNT_DOMAIN,
    TokenTarget,
    _parse_method,
    _split_top,
)


_SKIP_DIRS = {"test", "tests", "__pycache__", ".git", "venv", ".venv",
              "site-packages", "build", "dist"}


@dataclass
class PySynthesis:
    target: Optional[TokenTarget] = None
    modelled: tuple[str, ...] = ()
    unmodelled: tuple[tuple[str, str], ...] = ()
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target.name if self.target else "",
            "modelled": list(self.modelled),
            "unmodelled": [{"function": n, "reason": r}
                           for n, r in self.unmodelled],
            "notes": list(self.notes),
        }


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _block(lines: list[str], start: int) -> tuple[list[str], int]:
    """The indented body of the header at ``lines[start]`` and the next index."""
    base = _indent(lines[start])
    i = start + 1
    body: list[str] = []
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if _indent(line) <= base:
            break
        body.append(line)
        i += 1
    return body, i


def _find_classes(text: str) -> Iterator[tuple[str, list[str]]]:
    """Every class in a file: a module may hold a token beside its helper."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^class\s+(\w+)\s*(?:\([^)]*\))?\s*:", line)
        if m:
            body, _ = _block(lines, i)
            yield m.group(1), body


def _find_class(text: str) -> Optional[tuple[str, list[str]]]:
    return next(iter(_find_classes(text)), None)


def _methods(body_lines: list[str]) -> Iterator[tuple[str, str, list[str]]]:
    i = 0
    while i < len(body_lines):
        m = re.match(r"^\s*def\s+(\w+)\s*\(([^)]*)\)\s*:", body_lines[i])
        if not m:
            i += 1
            continue
        method_body, i = _block(body_lines, i)
        yield m.group(1), m.group(2), method_body


def _to_js(method_body: list[str]) -> str:
    """Normalise a Python method body into the JS statement grammar."""
    lines = [line for line in method_body if line.strip()]
    statements: list[str] = []
    i = 0
    while i < len(lines):
        line = re.sub(r"\bself\.", "", lines[i].strip())
        line = re.sub(r"\btotal_?[Ss]upply\b(\s*[-+]?=)", r"total\1", line)
        if not line or line.startswith("#"):
            i += 1
            continue
        if line.startswith("return"):
            i += 1
            continue
        m = re.match(r"^if\s+(.+?):\s*raise\b", line)
        if m:
            statements.append(f"if ({m.group(1)}) throw")
            i += 1
            continue
        m = re.match(r"^if\s+(.+?):\s*$", line)
        if m and i + 1 < len(lines) and lines[i + 1].strip().startswith("raise"):
            statements.append(f"if ({m.group(1)}) throw")
            i += 2
            continue
        m = re.match(r"^assert\s+(.+)$", line)
        if m:
            statements.append(f"require({m.group(1)})")
            i += 1
            continue
        statements.append(line)
        i += 1
    return "; ".join(statements)


_WRITES = re.compile(r"balances\s*\[[^\]]+\]\s*[-+]?=|total\s*[-+]?=")


def _iter_source_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    # Sorted for the same reason as the JS/TS front end: the model, and the
    # composed target's name, must not depend on the host's directory order.
    for path in sorted(root.rglob("*.py")):
        if not relative_skipped(root, path, _SKIP_DIRS):
            yield path


def synthesize_python_all(root: str | Path) -> tuple[PySynthesis, ...]:
    """One synthesis per class in the tree, in sorted-path order."""
    syntheses: list[PySynthesis] = []
    names: dict[str, int] = {}
    for path in _iter_source_files(Path(root).expanduser()):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if "balances" not in text:
            continue
        for class_name, class_body in _find_classes(text):
            if class_name in names:
                names[class_name] += 1
                class_name = f"{class_name}@{path.stem}{names[class_name]}"
            else:
                names[class_name] = 1
            synthesis = _synthesise_class(path, class_name, class_body)
            if synthesis is not None:
                syntheses.append(synthesis)
    return tuple(syntheses)


def synthesize_python(root: str | Path) -> PySynthesis:
    """Build a :class:`TokenTarget` from a Python tree (the first class found).

    A tree with several classes is composed by ``compose_syntheses`` so that a
    vulnerable class does not disappear because another one sorts first.
    """
    found = synthesize_python_all(root)
    if found:
        return found[0]
    synthesis = PySynthesis()
    synthesis.notes.append(
        "no Python class with a balances map and a value-moving method was found")
    return synthesis


def _synthesise_class(path: Path, class_name: str,
                      class_body: list[str]) -> Optional[PySynthesis]:
    synthesis = PySynthesis()
    programs: dict[str, Any] = {}
    ops: list[OpSpec] = []
    modelled: list[str] = []
    unmodelled: list[tuple[str, str]] = []
    for name, raw_params, method_body in _methods(class_body):
        body = _to_js(method_body)
        if not _WRITES.search(body):
            continue
        params = [p.split(":")[0].split("=")[0].strip()
                  for p in _split_top(raw_params, ",") if p.strip()]
        if params and params[0] in ("self", "cls"):
            params = params[1:]
        try:
            program = _parse_method(name, params, body)
        except ValueError as exc:
            unmodelled.append((name, str(exc)))
            continue
        domain: dict[str, list[Any]] = {}
        for param in program.params:
            if param not in program.used:
                continue
            domain[param] = (list(ACCOUNTS) if param in program.accounts
                             else list(AMOUNT_DOMAIN))
        programs[name] = program
        ops.append(OpSpec(name, ["attacker"], domain,
                          description=f"{path}:{class_name}.{name}"))
        modelled.append(name)
    if not ops:
        return None
    synthesis.target = TokenTarget(f"python:{class_name}", programs, tuple(ops))
    synthesis.target.source_path = str(path)
    synthesis.modelled = tuple(modelled)
    synthesis.unmodelled = tuple(unmodelled)
    synthesis.notes.append(
        "reference model of the class's balance accounting; initial "
        "balances are declared (100 per account), not read from storage")
    return synthesis
