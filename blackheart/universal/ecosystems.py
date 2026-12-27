"""Pluggable ecosystem descriptors: how a tree's execution environment is known.

BLACKHEART must work on an environment nobody has told it about. That rules out
a hardcoded `if chain == "solana"` ladder. Instead every environment is a
**descriptor** -- plain data -- and detection scores a tree against the
descriptors it has, without caring which ones exist.

The registry loads, in order:

1. the descriptors shipped with the package (``blackheart/universal/ecosystems``),
2. every ``*.json`` in ``$BLACKHEART_ECOSYSTEMS`` (colon-separated directories),
3. any extra directory a caller passes.

Adding an environment is therefore *adding a JSON file*: no code change, no new
branch in a detector. A descriptor declares what to look for (extensions,
manifests, content signals) and what the environment *is* (VM, storage model,
account model, crypto, proxy shapes, local runtimes). Two honesty rules are
enforced:

* **A signal is evidence, not proof.** Detection returns a score and the exact
  signals that fired. A tree that matches nothing is ``UNKNOWN`` with the raw
  evidence it *did* show -- never silently labelled as the closest guess.
* **A descriptor is a claim.** Its ``verified_at`` and ``docs`` are recorded, and
  a descriptor loaded from an operator directory is marked ``operator`` so a run
  can tell a shipped fact from an operator's addition.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

__all__ = [
    "EcosystemDescriptor",
    "EcosystemMatch",
    "EcosystemRegistry",
    "default_registry",
    "discover_ecosystems",
]

_BUILTIN_DIR = Path(__file__).resolve().parent / "ecosystems"
_ENV_DIRS = "BLACKHEART_ECOSYSTEMS"
#: Directories that are never the target's own source (vendored/build/harness).
_SKIP_DIRS = frozenset({
    "node_modules", ".git", "target", "build", "dist", "out", "cache", "vendor",
    "dependencies", "lib", "test", "tests", "script", "scripts", "mock", "mocks",
    "snapshots", "dev", "__pycache__", ".venv", "venv", "corpus",
})
_MAX_PROBE_BYTES = 200_000


@dataclass(frozen=True)
class EcosystemDescriptor:
    """One execution environment, as data."""

    name: str
    label: str
    kind: str                       # "evm" | "non-evm" | "web" | "other"
    vm: str
    languages: tuple[str, ...] = ()
    extensions: tuple[str, ...] = ()
    manifests: tuple[str, ...] = ()
    #: Regexes matched against production source text (first ~200 KB per file).
    content_signals: tuple[str, ...] = ()
    storage_model: str = ""
    account_model: str = ""
    crypto: tuple[str, ...] = ()
    cross_chain: tuple[str, ...] = ()
    proxy: tuple[str, ...] = ()
    #: Local runtimes that provide real execution for this environment.
    local_env: tuple[str, ...] = ()
    #: Free tools that analyse it (resolved through the toolchain registry).
    tools: tuple[str, ...] = ()
    docs: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    verified_at: str = ""
    origin: str = "package"         # package | operator

    def to_dict(self) -> dict:
        return {
            "name": self.name, "label": self.label, "kind": self.kind,
            "vm": self.vm, "languages": list(self.languages),
            "extensions": list(self.extensions), "manifests": list(self.manifests),
            "content_signals": list(self.content_signals),
            "storage_model": self.storage_model, "account_model": self.account_model,
            "crypto": list(self.crypto), "cross_chain": list(self.cross_chain),
            "proxy": list(self.proxy), "local_env": list(self.local_env),
            "tools": list(self.tools), "docs": list(self.docs),
            "limitations": list(self.limitations), "verified_at": self.verified_at,
            "origin": self.origin,
        }

    @classmethod
    def from_dict(cls, data: dict, *, origin: str = "package") -> "EcosystemDescriptor":
        required = ("name", "label", "kind", "vm")
        missing = [k for k in required if not data.get(k)]
        if missing:
            raise ValueError(f"ecosystem descriptor missing {', '.join(missing)}")
        def _t(key: str) -> tuple[str, ...]:
            value = data.get(key, ())
            if isinstance(value, str):
                return (value,)
            return tuple(str(v) for v in value)
        return cls(
            name=str(data["name"]), label=str(data["label"]), kind=str(data["kind"]),
            vm=str(data["vm"]), languages=_t("languages"), extensions=_t("extensions"),
            manifests=_t("manifests"), content_signals=_t("content_signals"),
            storage_model=str(data.get("storage_model", "")),
            account_model=str(data.get("account_model", "")),
            crypto=_t("crypto"), cross_chain=_t("cross_chain"), proxy=_t("proxy"),
            local_env=_t("local_env"), tools=_t("tools"), docs=_t("docs"),
            limitations=_t("limitations"), verified_at=str(data.get("verified_at", "")),
            origin=origin,
        )


@dataclass
class EcosystemMatch:
    """One ecosystem's score against a tree, with the evidence that produced it."""

    descriptor: EcosystemDescriptor
    score: float = 0.0
    extension_hits: dict[str, int] = field(default_factory=dict)
    manifest_hits: list[str] = field(default_factory=list)
    content_hits: dict[str, int] = field(default_factory=dict)

    @property
    def matched(self) -> bool:
        return bool(self.extension_hits or self.manifest_hits or self.content_hits)

    @property
    def strong(self) -> bool:
        """A manifest or a content signal is evidence; an extension alone is not."""
        return bool(self.manifest_hits or self.content_hits)

    def evidence(self) -> dict:
        return {
            "extensions": dict(self.extension_hits),
            "manifests": list(self.manifest_hits),
            "content_signals": dict(self.content_hits),
            "score": round(self.score, 3),
            "strong": self.strong,
        }

    def to_dict(self) -> dict:
        return {"name": self.descriptor.name, "label": self.descriptor.label,
                "kind": self.descriptor.kind, "vm": self.descriptor.vm,
                "origin": self.descriptor.origin, "evidence": self.evidence()}


class EcosystemRegistry:
    """The descriptors this run knows, loadable and extensible at runtime."""

    def __init__(self, descriptors: Iterable[EcosystemDescriptor] = ()) -> None:
        self._by_name: dict[str, EcosystemDescriptor] = {}
        for d in descriptors:
            self.add(d)

    def add(self, descriptor: EcosystemDescriptor) -> None:
        self._by_name[descriptor.name] = descriptor

    def get(self, name: str) -> Optional[EcosystemDescriptor]:
        return self._by_name.get(name)

    def descriptors(self) -> list[EcosystemDescriptor]:
        return list(self._by_name.values())

    def names(self) -> list[str]:
        return sorted(self._by_name)

    # ------------------------------------------------------------------ #

    @classmethod
    def load(cls, *extra_dirs: str | os.PathLike[str]) -> "EcosystemRegistry":
        """Load package descriptors, then operator directories (operator wins)."""
        reg = cls()
        reg._load_dir(_BUILTIN_DIR, origin="package")
        for raw in os.environ.get(_ENV_DIRS, "").split(os.pathsep):
            if raw.strip():
                reg._load_dir(Path(raw.strip()), origin="operator")
        for extra in extra_dirs:
            if str(extra).strip():
                reg._load_dir(Path(extra), origin="operator")
        return reg

    def _load_dir(self, directory: Path, *, origin: str) -> None:
        if not directory.is_dir():
            return
        for path in sorted(directory.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            items = data if isinstance(data, list) else [data]
            for item in items:
                try:
                    self.add(EcosystemDescriptor.from_dict(item, origin=origin))
                except ValueError:
                    continue

    # ------------------------------------------------------------------ #

    def detect(self, root: str | os.PathLike[str]) -> list[EcosystemMatch]:
        """Score every descriptor against the tree's production source."""
        root_path = Path(root)
        files, manifests = _walk(root_path)
        text_cache: dict[Path, str] = {}
        matches: list[EcosystemMatch] = []
        for descriptor in self.descriptors():
            match = EcosystemMatch(descriptor=descriptor)
            for path in files:
                ext = path.suffix.lower()
                if ext in descriptor.extensions:
                    match.extension_hits[ext] = match.extension_hits.get(ext, 0) + 1
            for manifest in descriptor.manifests:
                if manifest in manifests:
                    match.manifest_hits.append(manifest)
            if descriptor.content_signals:
                for path in files:
                    if path.suffix.lower() not in descriptor.extensions:
                        continue
                    text = text_cache.get(path)
                    if text is None:
                        text = _read_head(path)
                        text_cache[path] = text
                    for signal in descriptor.content_signals:
                        try:
                            if re.search(signal, text):
                                match.content_hits[signal] = (
                                    match.content_hits.get(signal, 0) + 1)
                        except re.error:
                            continue
            match.score = (len(match.extension_hits) * 1.0
                           + len(match.manifest_hits) * 3.0
                           + len(match.content_hits) * 2.0)
            if match.matched:
                matches.append(match)
        matches.sort(key=lambda m: (-m.score, m.descriptor.name))
        return matches


def _read_head(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            return handle.read(_MAX_PROBE_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""


def _walk(root: Path) -> tuple[list[Path], set[str]]:
    """Production files (vendored/harness dirs skipped) and manifest names seen."""
    files: list[Path] = []
    manifests: set[str] = set()
    if root.is_file():
        return [root], {root.name}
    if not root.is_dir():
        return [], set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            manifests.add(name)
            files.append(Path(dirpath) / name)
    return files, manifests


_DEFAULT: Optional[EcosystemRegistry] = None


def default_registry() -> EcosystemRegistry:
    """The process-wide registry (package descriptors + operator directories)."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = EcosystemRegistry.load()
    return _DEFAULT


def discover_ecosystems(root: str | os.PathLike[str], *,
                        registry: Optional[EcosystemRegistry] = None) -> dict:
    """Detect the ecosystems a tree carries, and say what could not be placed.

    Returns a dict with ``matches`` (scored, best first), ``primary`` (the best
    match's name or ``"unknown"``), and ``unplaced_extensions`` -- production
    extensions that no descriptor claimed. An unplaced extension is the honest
    signal that a new descriptor is needed; it is never forced into the closest
    known environment.
    """
    reg = registry or default_registry()
    matches = reg.detect(root)
    claimed: set[str] = set()
    for m in matches:
        claimed.update(m.descriptor.extensions)
    files, _ = _walk(Path(root))
    seen = {p.suffix.lower() for p in files if p.suffix}
    unplaced = sorted(seen - claimed)
    strong = [m for m in matches if m.strong]
    primary = (strong[0].descriptor.name if strong
               else (matches[0].descriptor.name if matches else "unknown"))
    return {
        "primary": primary,
        "strong": [m.descriptor.name for m in strong],
        "matches": [m.to_dict() for m in matches],
        "unplaced_extensions": unplaced,
        "registry": reg.names(),
    }
