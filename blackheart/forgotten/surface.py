"""The target surface: everything the assumption layer is allowed to read.

An assumption is only worth recording if it can be traced to an artefact. This
module builds one auditable description of a target -- its operations, their
selectors, visibility, guards, state variables, dependencies, initializers,
fallback paths and deployment facts -- from the artefacts BLACKHEART already has:

  * a :class:`~blackheart.statespace.model.SystemModel` (always available for a
    modelled target);
  * optionally parsed Solidity sources
    (:class:`~blackheart.solidity.parser.ParsedSource`: visibility, mutability,
    modifiers, parameter types, line numbers, call sites);
  * optionally a decoded ABI (the interface a deployment actually exposes);
  * optionally a :class:`~blackheart.forgotten.history.DeploymentHistory`.

Three rules hold here, and they are what keep this from being a guess generator:

  1. **Provenance is mandatory.** Every field that came from an artefact names the
     artefact in ``source``; a field nothing established stays empty.
  2. **Unknown is a value.** Whatever could not be read is listed in
     ``unknowns`` -- never silently defaulted. A consumer that needs the missing
     fact must see that it is missing.
  3. **A selector is computed, not invented.** It is the first four bytes of the
     Keccak-256 of the canonical signature, computed with the repository's own
     implementation (:func:`blackheart.deployed.function_selector`), and only
     when every parameter type is known.

Nothing here executes a target or asserts a weakness. It is data about what the
target *is*.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

# Name fragments that mark an operation as legacy. Kept as data so a reviewer can
# see exactly what triggered a "deprecated" classification.
_DEPRECATION_HINTS: tuple[str, ...] = (
    "legacy", "deprecated", "migrate", "migration", "old", "sunset", "obsolete",
    "compat", "rescue", "sweep", "upgradeold",
)

_INIT_HINTS: tuple[str, ...] = (
    "initialize", "initialise", "reinitialize", "reinitialise", "setup",
    "constructor", "bootstrap",
)


def compute_selector(signature: str) -> str:
    """The 4-byte selector as ``0x…``, or "" when it cannot be computed honestly."""
    if not signature:
        return ""
    try:
        from ..deployed import function_selector

        sel = function_selector(signature)
        if not sel:
            return ""
        return sel if sel.startswith("0x") else "0x" + sel
    except Exception:  # noqa: BLE001 -- a selector is a convenience, never a claim
        return ""


@dataclass(frozen=True)
class SurfaceOperation:
    """One callable the target exposes, as an artefact described it."""

    name: str
    entry_point: str = ""
    visibility: str = ""
    mutability: str = ""
    modifiers: tuple[str, ...] = ()
    guard_roles: tuple[str, ...] = ()
    params: tuple[tuple[str, str], ...] = ()
    returns: tuple[str, ...] = ()
    documented: bool = True
    deprecated: bool = False
    source: str = ""

    def signature(self) -> str:
        """The canonical signature when every parameter type is known, else ""."""
        types = [t for t, _ in self.params]
        if any(not t for t in types):
            return ""
        return f"{self.name}({','.join(types)})"

    def selector(self) -> str:
        return compute_selector(self.signature())

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "entry_point": self.entry_point,
            "visibility": self.visibility,
            "mutability": self.mutability,
            "modifiers": list(self.modifiers),
            "guard_roles": list(self.guard_roles),
            "params": [{"type": t, "name": n} for t, n in self.params],
            "returns": list(self.returns),
            "documented": self.documented,
            "deprecated": self.deprecated,
            "signature": self.signature(),
            "selector": self.selector(),
            "source": self.source,
        }


@dataclass(frozen=True)
class SurfaceVariable:
    """A state variable the target declares."""

    name: str
    type: str = ""
    visibility: str = ""
    is_constant: bool = False
    is_immutable: bool = False
    source: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.type,
            "visibility": self.visibility,
            "is_constant": self.is_constant,
            "is_immutable": self.is_immutable,
            "source": self.source,
        }


@dataclass
class TargetSurface:
    """The auditable description of what a target exposes."""

    target: str
    operations: list[SurfaceOperation] = field(default_factory=list)
    state_variables: list[SurfaceVariable] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    trust_boundaries: list[str] = field(default_factory=list)
    has_fallback: bool = False
    has_receive: bool = False
    delegatecall_sites: list[str] = field(default_factory=list)
    initializers: list[str] = field(default_factory=list)
    documented_entry_points: list[str] = field(default_factory=list)
    environment: dict = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)

    # -- lookups --------------------------------------------------------- #

    def operation(self, name: str) -> Optional[SurfaceOperation]:
        for op in self.operations:
            if op.name == name:
                return op
        return None

    def names(self) -> list[str]:
        return [op.name for op in self.operations]

    def selectors(self) -> dict[str, str]:
        """selector -> operation name, for every operation whose selector is known."""
        return {op.selector(): op.name for op in self.operations if op.selector()}

    def undocumented(self) -> list[SurfaceOperation]:
        return [op for op in self.operations if not op.documented]

    def deprecated(self) -> list[SurfaceOperation]:
        return [op for op in self.operations if op.deprecated]

    def mutating(self) -> list[SurfaceOperation]:
        return [op for op in self.operations if op.mutability not in ("view", "pure")]

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "operations": [o.to_dict() for o in self.operations],
            "state_variables": [v.to_dict() for v in self.state_variables],
            "assets": list(self.assets),
            "dependencies": list(self.dependencies),
            "trust_boundaries": list(self.trust_boundaries),
            "has_fallback": self.has_fallback,
            "has_receive": self.has_receive,
            "delegatecall_sites": list(self.delegatecall_sites),
            "initializers": list(self.initializers),
            "documented_entry_points": list(self.documented_entry_points),
            "environment": dict(self.environment),
            "evidence": list(self.evidence),
            "unknowns": list(self.unknowns),
        }


# --------------------------------------------------------------------------- #
# Construction
# --------------------------------------------------------------------------- #

def is_deprecated(name: str, modifiers: Iterable[str] = ()) -> bool:
    low = (name or "").lower()
    if any(h in low for h in _DEPRECATION_HINTS):
        return True
    return any(h in (m or "").lower() for m in modifiers for h in _DEPRECATION_HINTS)


def is_initializer(name: str) -> bool:
    low = (name or "").lower()
    return any(h in low for h in _INIT_HINTS)


def from_model(
    model: Any,
    *,
    parsed_sources: Optional[Iterable[Any]] = None,
    abi: Optional[list[dict]] = None,
    deployment: Any = None,
    environment: Optional[dict] = None,
) -> TargetSurface:
    """Build a :class:`TargetSurface` from the artefacts available for a target.

    ``model`` is a :class:`~blackheart.statespace.model.SystemModel`.
    ``parsed_sources`` are :class:`~blackheart.solidity.parser.ParsedSource`
    objects when source was read. ``abi`` is a decoded ABI list. ``deployment`` is
    a :class:`~blackheart.forgotten.history.DeploymentHistory`. All are optional
    and independent; the surface reports what it could not read.
    """
    surface = TargetSurface(
        target=getattr(model, "target", "target"),
        assets=list(getattr(model, "assets", []) or []),
        dependencies=list(getattr(model, "dependencies", []) or []),
        trust_boundaries=list(getattr(model, "trust_boundaries", []) or []),
        documented_entry_points=list(getattr(model, "authorized_entry_points", []) or []),
        environment=dict(environment or {}),
    )
    surface.evidence.append(f"model:SystemModel@{surface.target}")

    parsed = _index_parsed(parsed_sources, surface)
    declared = set(parsed)

    for op in getattr(model, "operations", []) or []:
        name = op.name
        decl = parsed.get(name)
        documented = (not surface.documented_entry_points) or (name in surface.documented_entry_points)
        modifiers = tuple(getattr(decl, "modifiers", ()) or ())
        surface.operations.append(SurfaceOperation(
            name=name,
            entry_point=getattr(op, "entry_point", "") or name,
            visibility=getattr(decl, "visibility", "") if decl is not None else "",
            mutability=getattr(decl, "mutability", "") if decl is not None else "",
            modifiers=modifiers,
            guard_roles=tuple(getattr(op, "guard_roles", ()) or ()),
            params=tuple(getattr(decl, "params", ()) or ()),
            returns=tuple(getattr(decl, "returns", ()) or ()),
            documented=documented,
            deprecated=is_deprecated(name, modifiers),
            source=(f"source:{decl.line}" if decl is not None
                    else (getattr(op, "source", "") or "model")),
        ))

    known = set(surface.names())
    for name, decl in parsed.items():
        if name in known or name == "constructor":
            continue
        surface.operations.append(SurfaceOperation(
            name=name,
            entry_point=name,
            visibility=getattr(decl, "visibility", ""),
            mutability=getattr(decl, "mutability", ""),
            modifiers=tuple(getattr(decl, "modifiers", ()) or ()),
            params=tuple(getattr(decl, "params", ()) or ()),
            returns=tuple(getattr(decl, "returns", ()) or ()),
            documented=False,
            deprecated=is_deprecated(name, getattr(decl, "modifiers", ()) or ()),
            source=f"source:{decl.line}",
        ))
        known.add(name)

    if abi:
        surface.evidence.append("abi:decoded")
        for entry in abi:
            if not isinstance(entry, dict) or entry.get("type") not in (None, "function"):
                continue
            name = entry.get("name") or ""
            if not name or name in known:
                continue
            params = tuple((i.get("type", ""), i.get("name", ""))
                           for i in entry.get("inputs", []) or [])
            surface.operations.append(SurfaceOperation(
                name=name, entry_point=name, visibility="external",
                mutability=entry.get("stateMutability", ""), params=params,
                returns=tuple(i.get("type", "") for i in entry.get("outputs", []) or []),
                documented=False, deprecated=is_deprecated(name), source="abi",
            ))
            known.add(name)

    surface.has_fallback = "fallback" in known or "fallback" in declared
    surface.has_receive = "receive" in known or "receive" in declared
    surface.initializers = sorted({op.name for op in surface.operations if is_initializer(op.name)})
    surface.delegatecall_sites = _delegatecall_sites(parsed)

    if deployment is not None:
        surface.evidence.append(f"deployment:{getattr(deployment, 'target', '?')}")
        _absorb_deployment(surface, deployment)

    _record_unknowns(surface)
    return surface


def _index_parsed(parsed_sources: Optional[Iterable[Any]],
                  surface: TargetSurface) -> dict[str, Any]:
    """Index parsed function declarations by name; lift state variables."""
    parsed: dict[str, Any] = {}
    for src in parsed_sources or []:
        path = getattr(src, "path", "?")
        surface.evidence.append(f"source:{path}")
        for err in getattr(src, "errors", ()) or ():
            surface.unknowns.append(f"source:{path}: {err}")
        for cdecl in getattr(src, "contracts", []) or []:
            for fn in getattr(cdecl, "functions", []) or []:
                parsed.setdefault(fn.name, fn)   # first declaration wins
            for var in getattr(cdecl, "state_variables", []) or []:
                surface.state_variables.append(SurfaceVariable(
                    name=var.name, type=var.type, visibility=var.visibility,
                    is_constant=getattr(var, "is_constant", False),
                    is_immutable=getattr(var, "is_immutable", False),
                    source=f"source:{path}:{var.line}",
                ))
    return parsed


def _delegatecall_sites(parsed: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for name, decl in parsed.items():
        for callee in getattr(decl, "calls", ()) or ():
            if (callee or "").lower() in ("delegatecall", "callcode"):
                out.append(f"{name}->{callee}")
    return sorted(set(out))


def _absorb_deployment(surface: TargetSurface, deployment: Any) -> None:
    """Fold deployment facts into the surface without inventing any."""
    env = getattr(deployment, "environment", None)
    if isinstance(env, dict):
        for k, v in env.items():
            surface.environment.setdefault(k, v)
    chain_id = getattr(deployment, "chain_id", None)
    if chain_id is not None:
        surface.environment.setdefault("chain_id", chain_id)


def _record_unknowns(surface: TargetSurface) -> None:
    if not surface.operations:
        surface.unknowns.append("no operations could be read from any artefact")
    if not surface.documented_entry_points:
        surface.unknowns.append(
            "no documented entry-point list: 'undocumented' cannot be distinguished "
            "from 'documented but unlisted'")
    if any(op.visibility == "external" and not op.params for op in surface.operations):
        surface.unknowns.append("some external operations have no known parameter types "
                                "(selector not computable)")
    if surface.has_fallback and not surface.has_receive:
        surface.unknowns.append("fallback present but receive absent: payable behaviour unknown")
    if not surface.dependencies:
        surface.unknowns.append("no external dependencies declared (cross-contract "
                                "assumptions cannot be derived)")
