"""Resolve a source tree's imports so the model can read the bases it inherits.

The scanner reads the tree's own contracts; the contracts they inherit
(``Ownable``, ``ERC20Upgradeable``) live under ``lib/`` / ``node_modules`` and
are skipped by the source-tree hygiene. Without them an inherited ``onlyOwner``
reads as an unknown identifier and an inherited ``_mint`` as an unresolved call.
This follows each file's imports through the project's remappings, scans the
imported files and adds their contracts to the resolution registry -- real code,
never an assumption -- and records every import it could not find with the paths
it searched and the command that would fetch it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .solidity import ContractSurface, scan_source

_IMPORT_RE = re.compile(r'import\s+(?:\{[^}]*\}\s+from\s+)?"([^"]+)"\s*;')
_MAX_FILES = 4000

_PACKAGE_REMEDY = {
    "@openzeppelin/contracts-upgradeable": (
        "git submodule update --init lib/openzeppelin-contracts-upgradeable "
        "| npm install @openzeppelin/contracts-upgradeable"),
    "@openzeppelin/contracts": (
        "git submodule update --init lib/openzeppelin-contracts "
        "| npm install @openzeppelin/contracts"),
    "solmate/": "git submodule update --init lib/solmate",
    "forge-std/": "git submodule update --init lib/forge-std",
}

#: Foundry infers these from ``lib/<name>``. Adding them when the target exists
#: lets a standard ``@openzeppelin/...`` import resolve without a hand-written
#: remapping -- the real OZ source is read, never assumed.
_INFERRED_REMAPPINGS = (
    ("@openzeppelin/contracts-upgradeable/",
     "lib/openzeppelin-contracts-upgradeable/contracts/"),
    ("@openzeppelin/contracts/", "lib/openzeppelin-contracts/contracts/"),
    ("@openzeppelin-upgradeable/", "lib/openzeppelin-contracts-upgradeable/contracts/"),
    ("@solmate/", "lib/solmate/src/"),
    ("solmate/", "lib/solmate/src/"),
    ("forge-std/", "lib/forge-std/src/"),
    ("@permit2/", "lib/permit2/src/"),
)


@dataclass(frozen=True)
class DependencyGap:
    """An import the tree names but the resolver could not find on disk."""

    import_path: str
    imported_by: str
    searched: tuple[str, ...]
    remedy: str

    def to_dict(self) -> dict:
        return {
            "import": self.import_path,
            "imported_by": self.imported_by,
            "searched": list(self.searched),
            "remedy": self.remedy,
        }


def read_remappings(root: Path) -> tuple[tuple[str, str], ...]:
    """``(prefix, target)`` pairs from ``remappings.txt`` and ``foundry.toml``."""
    pairs: list[tuple[str, str]] = []
    remap_txt = root / "remappings.txt"
    if remap_txt.is_file():
        for line in remap_txt.read_text(errors="ignore").splitlines():
            line = line.strip().strip('"')
            if "=" in line and not line.startswith("#"):
                prefix, target = line.split("=", 1)
                pairs.append((prefix.strip(), target.strip()))
    toml = root / "foundry.toml"
    if toml.is_file():
        text = toml.read_text(errors="ignore")
        for block in re.findall(r"remappings\s*=\s*\[(.*?)\]", text, re.S):
            for entry in re.findall(r'"([^"]+)"', block):
                if "=" in entry:
                    prefix, target = entry.split("=", 1)
                    pairs.append((prefix.strip(), target.strip()))
    known = {prefix for prefix, _ in pairs}
    for prefix, target in _INFERRED_REMAPPINGS:
        if prefix not in known and (root / target).is_dir():
            pairs.append((prefix, target))
    # Longest prefix first, so a specific remapping wins over a general one.
    pairs.sort(key=lambda pair: -len(pair[0]))
    return tuple(pairs)


def _candidates(import_path: str, importing_file: Path, root: Path,
                remappings: tuple[tuple[str, str], ...],
                libs: tuple[str, ...]) -> list[Path]:
    if import_path.startswith(("./", "../")):
        return [(importing_file.parent / import_path).resolve()]
    out: list[Path] = []
    for prefix, target in remappings:
        if import_path.startswith(prefix):
            out.append((root / (target + import_path[len(prefix):])).resolve())
    for lib in libs:
        out.append((root / lib / import_path).resolve())
    out.append((root / import_path).resolve())
    out.append((root / "src" / import_path).resolve())
    return out


def _remedy(import_path: str) -> str:
    for package, command in _PACKAGE_REMEDY.items():
        if import_path.startswith(package):
            return command
    return "vendor the dependency under lib/ or node_modules (or add a remapping)"


def resolve_dependencies(
        root: str | Path, seeds: Iterable[str], *,
        libs: tuple[str, ...] = ("lib", "node_modules"),
        max_files: int = _MAX_FILES,
) -> tuple[dict[str, ContractSurface], tuple[DependencyGap, ...]]:
    """Scan the seed files and every file they import, transitively.

    Returns the resolved registry (contracts by name) and the imports that could
    not be found. The registry is *additional* to the tree's own scan: it holds
    the inherited bases, so a guard or an internal call can resolve. A dependency
    that is not on disk is a named gap with the command that fetches it -- never a
    guessed contract.
    """
    root_path = Path(root).resolve()
    remappings = read_remappings(root_path)
    registry: dict[str, ContractSurface] = {}
    gaps: list[DependencyGap] = []
    seen: set[Path] = set()
    queue: list[tuple[Path, str]] = [(root_path / seed, "") for seed in seeds]
    scanned = 0
    while queue and scanned < max_files:
        path, imported_by = queue.pop(0)
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        scanned += 1
        try:
            rel = str(resolved.relative_to(root_path))
        except ValueError:
            rel = str(resolved)
        text = resolved.read_text(errors="ignore")
        for surface in scan_source(text, rel):
            registry.setdefault(surface.name, surface)
        for import_path in _IMPORT_RE.findall(text):
            candidates = _candidates(import_path, resolved, root_path,
                                     remappings, libs)
            found = next((c for c in candidates if c.is_file()), None)
            if found is None:
                gaps.append(DependencyGap(
                    import_path=import_path, imported_by=rel,
                    searched=tuple(str(c) for c in candidates),
                    remedy=_remedy(import_path)))
                continue
            queue.append((found, rel))
    return registry, tuple(gaps)


def resolve_tree(root: str | Path, *,
                 libs: tuple[str, ...] = ("lib", "node_modules"),
                 max_files: int = _MAX_FILES
                 ) -> tuple[dict[str, ContractSurface],
                            tuple[DependencyGap, ...]]:
    """Resolve every ``.sol`` file under ``root/src`` (and ``root`` itself)."""
    root_path = Path(root).resolve()
    seeds: list[str] = []
    for base in (root_path / "src", root_path):
        if not base.is_dir():
            continue
        for path in base.rglob("*.sol"):
            rel = str(path.relative_to(root_path))
            if rel not in seeds and not _is_harness(rel):
                seeds.append(rel)
    return resolve_dependencies(root_path, seeds, libs=libs, max_files=max_files)


def _is_harness(rel: str) -> bool:
    parts = rel.lower().split("/")
    return any(part in {"test", "tests", "script", "mock", "mocks",
                        "snapshots", "dev", "broadcast", "lib", "node_modules"}
               for part in parts)
