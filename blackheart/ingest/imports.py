"""Resolve a Solidity file's imports so its base contracts are not invisible.

``scan_source`` reads one file. A contract that inherits from an imported base
(``contract Vault is ERC4626``) therefore has that base's functions and state
unresolved, and every call to an inherited helper is unmodelled. This module
follows ``import`` statements to build a name -> surface registry for one
file's own import closure, so inheritance resolves against the base the file
actually imports.

Resolution is deliberate, not clever: a relative import resolves against the
importing file, and a bare import resolves by a path suffix under the root (the
shape of a vendored dependency). An import that resolves to nothing, or to
several equally-near files, is left unresolved rather than guessed.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from .solidity import ContractSurface, scan_source

_IMPORT_RE = re.compile(r"""import\s+(?:[^;'"]*?\bfrom\s+)?["']([^"']+)["']""")
#: Strip comments but keep string literals: ``strip_noise`` blanks the literals
#: too, which would erase the very import paths this module needs.
_COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)


def parse_imports(source: str) -> list[str]:
    """The import paths a source file names, in order, without duplicates."""
    seen: list[str] = []
    for path in _IMPORT_RE.findall(_COMMENT_RE.sub("", source)):
        if path not in seen:
            seen.append(path)
    return seen


def build_index(root: str | Path) -> dict[str, list[Path]]:
    """Map every path suffix under ``root`` to the files that end with it."""
    index: dict[str, list[Path]] = {}
    for path in sorted(Path(root).rglob("*.sol")):
        parts = path.parts
        for start in range(len(parts)):
            index.setdefault("/".join(parts[start:]), []).append(path)
    return index


_REMAPPING_RE = re.compile(r"""["']([^"'=\s]+)=([^"'\s]+)["']""")


def read_remappings(root: str | Path) -> dict[str, str]:
    """Prefix remappings declared by ``remappings.txt`` or ``foundry.toml``."""
    root = Path(root)
    remappings: dict[str, str] = {}
    text_file = root / "remappings.txt"
    if text_file.is_file():
        text = text_file.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            prefix, _, target = line.partition("=")
            remappings.setdefault(prefix.strip(), target.strip())
    toml = root / "foundry.toml"
    if toml.is_file():
        text = toml.read_text(encoding="utf-8", errors="replace")
        for prefix, target in _REMAPPING_RE.findall(text):
            remappings.setdefault(prefix, target)
    return remappings


def _remap(import_path: str, remappings: dict[str, str]) -> str:
    """Apply the longest matching prefix; an unmatched path is unchanged."""
    best: Optional[tuple[str, str]] = None
    for prefix, target in remappings.items():
        if import_path.startswith(prefix) and (
                best is None or len(prefix) > len(best[0])):
            best = (prefix, target)
    if best is None:
        return import_path
    return best[1] + import_path[len(best[0]):]


def resolve_import(import_path: str, importer: Path,
                   index: dict[str, list[Path]],
                   remappings: Optional[dict[str, str]] = None
                   ) -> Optional[Path]:
    """Resolve one import; ``None`` when it is missing or genuinely ambiguous."""
    if import_path.startswith((".", "/")):
        candidate = (importer.parent / import_path).resolve()
        return candidate if candidate.is_file() else None
    import_path = _remap(import_path, remappings or {})
    matches = index.get(import_path)
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0]

    importer_parts = importer.parts

    def shared(path: Path) -> int:
        count = 0
        for mine, theirs in zip(path.parts, importer_parts):
            if mine != theirs:
                break
            count += 1
        return count

    ranked = sorted(matches, key=lambda p: (-shared(p), str(p)))
    # Two vendored copies equally near the importer: refuse to guess.
    if shared(ranked[0]) == shared(ranked[1]):
        return None
    return ranked[0]


def import_closure(entry: Path,
                   index: dict[str, list[Path]],
                   cache: Optional[dict[Path, tuple[ContractSurface, ...]]] = None,
                   remappings: Optional[dict[str, str]] = None,
                   ) -> dict[str, ContractSurface]:
    """Name -> surface for ``entry`` and everything it imports, transitively.

    The cache is keyed by path, so a shared dependency is scanned once per
    measurement, not once per importing file.
    """
    cache = cache if cache is not None else {}
    pending = [entry]
    seen: set[Path] = set()
    registry: dict[str, ContractSurface] = {}
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        if path not in cache:
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                cache[path] = ()
                continue
            cache[path] = scan_source(source, str(path))
        for surface in cache[path]:
            registry[surface.name] = surface
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for imported in parse_imports(source):
            target = resolve_import(imported, path, index, remappings)
            if target is not None and target not in seen:
                pending.append(target)
    return registry


def surfaces_of(entry: Path,
                cache: dict[Path, tuple[ContractSurface, ...]]
                ) -> tuple[ContractSurface, ...]:
    """The contracts defined in ``entry`` itself, from a populated cache."""
    return cache.get(entry, ())
