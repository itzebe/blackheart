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

import json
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


def _vendored_roots(root: Path, toml_text: str) -> list[Path]:
    """Nested project roots a foundry.toml names -- the parent of src/libs/etc."""
    roots: list[Path] = []
    base = root.resolve()

    def add(value: str) -> None:
        cand = Path(value).expanduser()
        cand = cand if cand.is_absolute() else (root / cand)
        parent = cand.parent.resolve()
        if parent != base and parent not in roots:
            roots.append(parent)

    for key in ("src", "test", "script"):
        m = re.search(rf"^\s*{key}\s*=\s*[\"']([^\"']+)[\"']", toml_text, re.M)
        if m:
            add(m.group(1))
    for block in re.findall(r"libs\s*=\s*\[(.*?)\]", toml_text, re.S):
        for entry in re.findall(r'"([^"]+)"', block):
            add(entry)
    return roots


def _abs_remap_target(nroot: Path, target: str) -> str:
    trailing = target.endswith(("/", "\\"))
    resolved = str((nroot / target).resolve())
    return resolved + ("/" if trailing and not resolved.endswith("/") else "")


def _collect_vendored_remaps(nroot: Path, pairs: list[tuple[str, str]]) -> None:
    """Append a vendored root's own remappings with absolute, resolvable targets."""
    remap_txt = nroot / "remappings.txt"
    if remap_txt.is_file():
        for line in remap_txt.read_text(errors="ignore").splitlines():
            line = line.strip().strip('"')
            if "=" in line and not line.startswith("#"):
                prefix, target = line.split("=", 1)
                pairs.append((prefix.strip(), _abs_remap_target(nroot, target.strip())))
    toml = nroot / "foundry.toml"
    if toml.is_file():
        text = toml.read_text(errors="ignore")
        for block in re.findall(r"remappings\s*=\s*\[(.*?)\]", text, re.S):
            for entry in re.findall(r'"([^"]+)"', block):
                if "=" in entry:
                    prefix, target = entry.split("=", 1)
                    pairs.append((prefix.strip(), _abs_remap_target(nroot, target.strip())))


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
    toml_text = toml.read_text(errors="ignore") if toml.is_file() else ""
    if toml_text:
        for block in re.findall(r"remappings\s*=\s*\[(.*?)\]", toml_text, re.S):
            for entry in re.findall(r'"([^"]+)"', block):
                if "=" in entry:
                    prefix, target = entry.split("=", 1)
                    pairs.append((prefix.strip(), target.strip()))
    # A vendored Foundry tree (``src = "vendor/src"``, ``libs = ["vendor/lib"]``)
    # keeps its remappings inside the vendored root, not beside the outer
    # foundry.toml. Reading only the root missed them, so every ``@scope/pkg/...``
    # import in the vendored source stayed unresolved and the tree fell back to
    # the lexer. Targets are made absolute so ``_candidates`` resolves them
    # against the vendored tree, not the outer root.
    for nroot in _vendored_roots(root, toml_text):
        _collect_vendored_remaps(nroot, pairs)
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
    # A vendored dependency sits at the project root, not at the subdirectory an
    # operator profiled: ``model-gaps contracts/spoke-pools`` must still find
    # ``node_modules`` one level up. Only the dependency roots are inherited --
    # a relative import never resolves outside the file's own tree.
    for parent in _ancestor_roots(root):
        for lib in libs:
            out.append((parent / lib / import_path).resolve())
    out.append((root / import_path).resolve())
    out.append((root / "src" / import_path).resolve())
    return out


def _ancestor_roots(root: Path, max_up: int = 4) -> list[Path]:
    ancestors: list[Path] = []
    for parent in root.parents:
        if parent == parent.parent or len(ancestors) >= max_up:
            break
        ancestors.append(parent)
    return ancestors


#: The spec forms that fetch code from somewhere other than a registry. A range
#: (``^1.19.3``) is a registry spec and safe to suggest; these are not, because an
#: install that runs a remote checkout is a supply-chain decision, not a remedy.
_NON_REGISTRY_SPEC_RE = re.compile(
    r"(://|^git|git\+|^file:|^link:|^workspace:|^github:|^npm:|^\.\.?/|^/)")


def _is_registry_spec(spec: str) -> bool:
    return not _NON_REGISTRY_SPEC_RE.search(spec.strip())


def _package_name(import_path: str) -> str:
    parts = import_path.split("/")
    if import_path.startswith("@") and len(parts) >= 2:
        return "/".join(parts[:2])
    return parts[0]


def _declared_packages(root: Path) -> dict[str, str]:
    manifest = root / "package.json"
    if not manifest.is_file():
        return {}
    try:
        data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    declared: dict[str, str] = {}
    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            declared.update({k: v for k, v in block.items() if isinstance(v, str)})
    return declared


def _remedy(import_path: str, root: Path | None = None) -> str:
    """How to make this import resolvable, from the tree's own manifest.

    A generic "vendor it" sends an operator hunting; the manifest already names
    the package and the exact version, so the remedy is the command that installs
    it. A non-registry spec is reported as such and never run.
    """
    package = _package_name(import_path)
    spec = _declared_packages(root).get(package) if root is not None else None
    if spec is not None:
        if not _is_registry_spec(spec):
            return (f"{package}@{spec} is not a registry version (a git/url/file "
                    "spec); it is never installed automatically -- vendor it "
                    "deliberately")
        if root is not None and (root / "node_modules" / package).is_dir():
            return (f"{package}@{spec} is installed but has no {import_path}; the "
                    "package layout differs -- vendor the file or add a remapping")
        return (f'npm install --ignore-scripts --no-save "{package}@{spec}"')
    for known, command in _PACKAGE_REMEDY.items():
        if import_path.startswith(known):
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
                    remedy=_remedy(import_path, root_path)))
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
