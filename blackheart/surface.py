"""Attack-surface mapping.

Identifies entry points and trust boundaries for a target so the objective engine can
bind every objective to real, reachable operations. Two modes:

* **Static source review** (safe, always allowed): a lightweight Solidity source scan
  for ``external``/``public`` functions, modifiers, external calls and value transfers.
* **Declared surface** (for web/API targets): an explicit list supplied by the caller.

The static scan is deliberately shallow and honest: it extracts candidates, it does
not claim to have proven reachability. Reachability is a finding gate, decided later.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any

_FN_RE = re.compile(
    r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*([A-Za-z0-9_ ,]*)",
)
_MODIFIER_RE = re.compile(r"\b(onlyOwner|onlyAdmin|onlyRole|onlyGovernance|requiresAuth|whenNotPaused|nonReentrant)\b")
_EXTERNAL_CALL_RE = re.compile(r"\.(call|delegatecall|staticcall|transfer|transferFrom|send)\s*[\({]")
_VALUE_RE = re.compile(r"(\bmsg\.value\b|\bpayable\b|\{\s*value\s*:|\bvalue\s*:)")


@dataclass
class EntryPoint:
    name: str
    visibility: str
    kind: str  # function | endpoint | operation
    source: str = ""
    line: int = 0
    modifiers: list[str] = field(default_factory=list)
    external_calls: bool = False
    value_transfer: bool = False
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AttackSurface:
    target: str
    entry_points: list[EntryPoint] = field(default_factory=list)
    trust_boundaries: list[str] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "entry_points": [e.to_dict() for e in self.entry_points],
            "trust_boundaries": self.trust_boundaries,
            "assets": self.assets,
        }


def scan_solidity(path: str) -> AttackSurface:
    """Static, read-only extraction of the public/external surface of Solidity files."""
    target = os.path.basename(os.path.dirname(path)) or os.path.basename(path)
    surface = AttackSurface(target=target)
    files: list[str] = []
    if os.path.isdir(path):
        for root, _dirs, names in os.walk(path):
            for n in names:
                if n.endswith(".sol"):
                    files.append(os.path.join(root, n))
    elif path.endswith(".sol"):
        files = [path]

    for f in sorted(files):
        with open(f, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        rel = os.path.relpath(f, path if os.path.isdir(path) else os.path.dirname(path))
        for m in _FN_RE.finditer(text):
            name, params, tail = m.group(1), m.group(2), m.group(3)
            visibility = "public" if "public" in tail or "external" in tail else "internal"
            if "external" in tail:
                visibility = "external"
            elif "internal" not in tail and "private" not in tail:
                visibility = "public"
            if visibility not in ("public", "external"):
                continue
            line = text[: m.start()].count("\n") + 1
            window = text[m.start(): m.start() + 1200]
            mods = sorted(set(_MODIFIER_RE.findall(window)))
            surface.entry_points.append(
                EntryPoint(
                    name=name,
                    visibility=visibility,
                    kind="function",
                    source=rel,
                    line=line,
                    modifiers=mods,
                    external_calls=bool(_EXTERNAL_CALL_RE.search(window)),
                    value_transfer=bool(_VALUE_RE.search(window)),
                    notes=f"params=({params.strip()})",
                )
            )
    if surface.entry_points:
        surface.trust_boundaries = ["user -> contract", "contract -> external call"]
        surface.assets = ["contract funds", "contract state"]
    return surface


def declared_surface(target: str, endpoints: list[dict[str, Any]]) -> AttackSurface:
    """Build a surface from an explicit, caller-supplied endpoint list (web/API)."""
    surface = AttackSurface(target=target)
    for e in endpoints:
        surface.entry_points.append(
            EntryPoint(
                name=e.get("name", e.get("path", "endpoint")),
                visibility=e.get("visibility", "public"),
                kind=e.get("kind", "endpoint"),
                source=e.get("source", ""),
                notes=e.get("notes", ""),
                modifiers=list(e.get("modifiers", [])),
            )
        )
    surface.trust_boundaries = ["client -> server", "caller -> resource"]
    surface.assets = ["protected state", "user data"]
    return surface
