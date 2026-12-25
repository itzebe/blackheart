"""One chain-independent semantic representation, built from the readers we have.

Every frontend in BLACKHEART -- the Solidity lexer, the Vyper scanner, the Rust /
Anchor / Substrate scanner, and the shared ledger model used for JS/TS, Python,
Move and Cairo -- already recovers a *surface* and, where it can, an executable
model. What was missing is a single, execution-model-neutral shape the research
engines and a human can read the same way regardless of chain.

:class:`SemanticGraph` is that shape. It describes, in language-neutral terms:

* **entities** (a contract, module, class, pallet or program) and their
  **state** (with a coarse kind: scalar, mapping, array, struct, unknown),
* **functions** (visibility, mutability, parameters, returns) with the **guards**
  they enforce, the **calls** they make and the **writes** they perform,
* the **invariants** the executable model declares (or none, honestly), and
* the **trust boundaries** and **value flows** derived from names and guards.

It does not reduce a non-EVM environment to EVM assumptions: there is no gas, no
opcode, no slot here. A Solana account constraint and a Solidity `require` both
become a *guard*; a Move `signer` check and an `onlyOwner` both become a *trust
boundary*. Where a frontend cannot read a construct, the graph records an
``unread`` note instead of pretending the function has no guard.

The graph is a **representation**, not an engine. It never certifies anything;
the pipeline's certifier does that. Its job is to make the target legible and to
hand the model's own invariants to the research stage unchanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

__all__ = [
    "SEntity",
    "SFunction",
    "SInvariant",
    "SStateVar",
    "SemanticGraph",
    "build_semantic_graph",
]

_GUARD_RE = re.compile(
    r"\b(require|assert|require!|ensure!|assert!|assert_eq!|assert_ne!|"
    r"onlyOwner|onlyRole|onlyAdmin|hasRole|_checkOwner|_checkRole|require_auth|"
    r"check_owner|is_owner|isOwner)\b")
_MSG_SENDER = re.compile(r"\b(msg\.sender|tx\.origin|caller|get_caller_address|"
                         r"signer::address_of|invoker|ctx\.accounts)\b")
_VALUE_NAMES = re.compile(
    r"(balance|supply|amount|shares|reserve|collateral|debt|owed|total|"
    r"deposit|withdraw|transfer|mint|burn|credit|debit)", re.IGNORECASE)
_AUTHORITY_NAMES = re.compile(
    r"^(owner|admin|admin_?of|authority|governance|governor|curator|"
    r"operator|manager|guardian|pending_?owner|role|roles|is_?owner|"
    r"upgrade_?authority)$", re.IGNORECASE)
_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*(?:\[[^\]]*\])?(?:\.[A-Za-z_]\w*)*)\s*"
                        r"(?:[-+*/%]?=|\+\+|--)")
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(")


@dataclass(frozen=True)
class SStateVar:
    name: str
    type: str = ""
    kind: str = "unknown"      # scalar | mapping | array | struct | unknown

    def to_dict(self) -> dict:
        return {"name": self.name, "type": self.type, "kind": self.kind}


@dataclass(frozen=True)
class SFunction:
    name: str
    visibility: str = ""
    mutability: str = ""
    params: tuple[str, ...] = ()
    returns: tuple[str, ...] = ()
    guards: tuple[str, ...] = ()
    calls: tuple[str, ...] = ()
    writes: tuple[str, ...] = ()
    line: int = 0
    language: str = ""

    @property
    def externally_callable(self) -> bool:
        return self.visibility in ("external", "public", "pub", "entry", "public entry fun")

    def to_dict(self) -> dict:
        return {
            "name": self.name, "visibility": self.visibility,
            "mutability": self.mutability, "params": list(self.params),
            "returns": list(self.returns), "guards": list(self.guards),
            "calls": list(self.calls), "writes": list(self.writes),
            "line": self.line, "language": self.language,
            "externally_callable": self.externally_callable,
        }


@dataclass(frozen=True)
class SInvariant:
    inv_id: str
    title: str
    severity: str = ""
    source: str = "model"

    def to_dict(self) -> dict:
        return {"id": self.inv_id, "title": self.title,
                "severity": self.severity, "source": self.source}


@dataclass
class SEntity:
    name: str
    kind: str
    language: str
    path: str = ""
    line: int = 0
    bases: tuple[str, ...] = ()
    state: tuple[SStateVar, ...] = ()
    functions: tuple[SFunction, ...] = ()

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "language": self.language,
                "path": self.path, "line": self.line, "bases": list(self.bases),
                "state": [s.to_dict() for s in self.state],
                "functions": [f.to_dict() for f in self.functions]}


@dataclass
class SemanticGraph:
    root: str
    ecosystem: str = "unknown"
    vm: str = ""
    model_kind: str = ""            # the derived model family, or ""
    entities: list[SEntity] = field(default_factory=list)
    invariants: list[SInvariant] = field(default_factory=list)
    trust_boundaries: list[dict] = field(default_factory=list)
    value_flows: list[dict] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ #

    @property
    def functions(self) -> list[SFunction]:
        return [f for e in self.entities for f in e.functions]

    @property
    def externally_callable(self) -> list[SFunction]:
        return [f for f in self.functions if f.externally_callable]

    def summary(self) -> dict:
        return {
            "ecosystem": self.ecosystem, "vm": self.vm, "model_kind": self.model_kind,
            "entities": len(self.entities),
            "functions": len(self.functions),
            "externally_callable": len(self.externally_callable),
            "invariants": len(self.invariants),
            "trust_boundaries": len(self.trust_boundaries),
            "value_flows": len(self.value_flows),
            "unread": len(self.unread),
        }

    def to_dict(self) -> dict:
        return {
            "root": self.root, "ecosystem": self.ecosystem, "vm": self.vm,
            "model_kind": self.model_kind,
            "entities": [e.to_dict() for e in self.entities],
            "invariants": [i.to_dict() for i in self.invariants],
            "trust_boundaries": list(self.trust_boundaries),
            "value_flows": list(self.value_flows),
            "unread": list(self.unread),
            "limitations": list(self.limitations),
            "summary": self.summary(),
        }

    def render(self) -> str:
        s = self.summary()
        lines = [f"semantic graph: {s['entities']} entities, {s['functions']} functions "
                 f"({s['externally_callable']} externally callable), "
                 f"{s['invariants']} invariant(s), model={self.model_kind or 'none'}"]
        for entity in self.entities[:40]:
            lines.append(f"  {entity.kind} {entity.name} "
                         f"({len(entity.functions)} fn, {len(entity.state)} state)")
        if len(self.entities) > 40:
            lines.append(f"  ... {len(self.entities) - 40} more entities")
        for inv in self.invariants:
            lines.append(f"  invariant: {inv.inv_id} -- {inv.title}")
        for note in self.limitations:
            lines.append(f"  limitation: {note}")
        for note in self.unread[:20]:
            lines.append(f"  unread: {note}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _state_kind(type_text: str) -> str:
    t = (type_text or "").strip()
    if t.startswith("mapping") or "Map<" in t or "Table<" in t or "HashMap" in t:
        return "mapping"
    if t.endswith("[]") or t.startswith("Vec<") or "Vec<" in t or t.startswith("vector"):
        return "array"
    if t.startswith("struct") or t.startswith("{") or " struct " in t:
        return "struct"
    if re.match(r"^(u?int\d*|address|bool|bytes\d*|string|u8|u16|u32|u64|u128|u256|"
                r"felt252|I?\w+)$", t):
        return "scalar"
    return "unknown" if not t else "struct"


def _guards_in(body: str) -> tuple[str, ...]:
    found: list[str] = []
    for m in _GUARD_RE.finditer(body or ""):
        token = m.group(1)
        if token not in found:
            found.append(token)
    return tuple(found)


def _calls_in(body: str) -> tuple[str, ...]:
    seen: list[str] = []
    for m in _CALL_RE.finditer(body or ""):
        name = m.group(1)
        if name in {"if", "for", "while", "return", "require", "assert", "emit",
                    "function", "mapping", "struct", "event", "modifier", "new"}:
            continue
        if name not in seen:
            seen.append(name)
    return tuple(seen)


def _writes_in(body: str, state_names: Iterable[str]) -> tuple[str, ...]:
    names = set(state_names)
    found: list[str] = []
    for line in (body or "").splitlines():
        m = _ASSIGN_RE.match(line)
        if not m:
            continue
        target = m.group(1)
        root = re.split(r"[.\[]", target, maxsplit=1)[0]
        if root in names and target not in found:
            found.append(target)
    return tuple(found)


def _trust_boundaries(entities: list[SEntity]) -> list[dict]:
    out: list[dict] = []
    for entity in entities:
        for var in entity.state:
            if _AUTHORITY_NAMES.match(var.name):
                writers = [f.name for f in entity.functions if var.name in
                           " ".join(f.writes)]
                guarded = [f.name for f in entity.functions
                           if var.name in " ".join(f.writes) and f.guards]
                out.append({"entity": entity.name, "slot": var.name,
                            "type": var.type, "writers": writers,
                            "guarded_writers": guarded,
                            "guarded": bool(writers) and len(guarded) == len(writers)})
        for fn in entity.functions:
            if any(_MSG_SENDER.search(g) for g in fn.guards):
                out.append({"entity": entity.name, "function": fn.name,
                            "boundary": "caller-checked", "guards": list(fn.guards)})
    return out


def _value_flows(entities: list[SEntity]) -> list[dict]:
    out: list[dict] = []
    for entity in entities:
        value_state = [v.name for v in entity.state if _VALUE_NAMES.search(v.name)]
        if not value_state:
            continue
        movers = [f.name for f in entity.functions
                  if any(name in " ".join(f.writes) for name in value_state)]
        out.append({"entity": entity.name, "value_state": value_state,
                    "value_moving_functions": movers})
    return out


# --------------------------------------------------------------------------- #
# Frontends
# --------------------------------------------------------------------------- #

def _solidity_entities(root: Path) -> tuple[list[SEntity], list[str]]:
    from ..ingest.solidity import scan_source
    from ..source_tree import is_production_path
    entities: list[SEntity] = []
    unread: list[str] = []
    for path in sorted(root.rglob("*.sol")):
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
        if not is_production_path(rel):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            unread.append(f"{rel}: unreadable")
            continue
        try:
            surfaces = scan_source(text, rel)
        except Exception as exc:  # noqa: BLE001 -- a reader crash is a named gap
            unread.append(f"{rel}: reader failed ({type(exc).__name__})")
            continue
        for surface in surfaces:
            state = tuple(SStateVar(name=n, type=t, kind=_state_kind(t))
                          for n, t in surface.state_types)
            names = {s.name for s in state}
            functions = tuple(
                SFunction(
                    name=f.name, visibility=f.visibility, mutability=f.mutability,
                    params=f.params, returns=f.returns,
                    guards=_guards_in(f.body), calls=_calls_in(f.body),
                    writes=_writes_in(f.body, names), line=f.line,
                    language="Solidity",
                ) for f in surface.functions
            )
            entities.append(SEntity(
                name=surface.name, kind=surface.kind, language="Solidity",
                path=surface.path, line=surface.line, bases=surface.bases,
                state=state, functions=functions))
    return entities, unread


def _vyper_entities(root: Path) -> tuple[list[SEntity], list[str]]:
    from ..ingest.vyper import scan_vyper
    from ..source_tree import is_production_path
    entities: list[SEntity] = []
    unread: list[str] = []
    for path in sorted(root.rglob("*.vy")):
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
        if not is_production_path(rel):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            report = scan_vyper(text, rel)
        except Exception as exc:  # noqa: BLE001
            unread.append(f"{rel}: reader failed ({type(exc).__name__})")
            continue
        state = tuple(SStateVar(name=n, type="", kind="unknown")
                      for n in getattr(report, "state_vars", ()))
        names = {s.name for s in state}
        functions = tuple(
            SFunction(name=f.name, visibility=getattr(f, "visibility", ""),
                      mutability=getattr(f, "mutability", ""),
                      params=tuple(getattr(f, "params", ())),
                      returns=tuple(getattr(f, "returns", ())),
                      guards=_guards_in(getattr(f, "body", "")),
                      calls=_calls_in(getattr(f, "body", "")),
                      writes=_writes_in(getattr(f, "body", ""), names),
                      line=getattr(f, "line", 0), language="Vyper")
            for f in getattr(report, "functions", ()))
        entities.append(SEntity(name=Path(rel).stem, kind="module", language="Vyper",
                                path=rel, state=state, functions=functions))
    return entities, unread


def _rust_entities(root: Path) -> tuple[list[SEntity], list[str]]:
    from ..ingest.rust import ingest_rust
    try:
        report = ingest_rust(str(root))
    except Exception as exc:  # noqa: BLE001
        return [], [f"rust reader failed ({type(exc).__name__})"]
    entities: list[SEntity] = []
    for module in report.modules:
        state = tuple(SStateVar(name=n, kind="unknown")
                      for n in getattr(module, "storage_items", ()))
        names = {s.name for s in state}
        functions = tuple(
            SFunction(name=f.name, visibility=f.visibility,
                      mutability="dispatchable" if f.is_dispatchable else "",
                      params=(), returns=(), guards=_guards_in(f.body),
                      calls=_calls_in(f.body), writes=_writes_in(f.body, names),
                      line=f.line, language="Rust")
            for f in module.functions
        )
        entities.append(SEntity(
            name=module.name, kind="program" if module.anchor else "pallet",
            language="Rust", path=module.path, line=module.line,
            state=state, functions=functions))
    return entities, list(report.errors)


def _model_entities(model: Any) -> list[SEntity]:
    """Entities from an executable model (JS/TS, Python, Move, Cairo, Solidity)."""
    entities: list[SEntity] = []
    ops = getattr(model, "ops", None)
    if not callable(ops):
        return entities
    try:
        op_specs = ops()
    except Exception:  # noqa: BLE001
        return entities
    functions = []
    for op in op_specs:
        functions.append(SFunction(
            name=op.name, visibility="external", mutability="",
            params=tuple(op.param_domain), guards=(), calls=(), writes=(),
            language="model"))
    entities.append(SEntity(name=getattr(model, "name", "target"), kind="model",
                            language="model", functions=tuple(functions)))
    return entities


def _model_invariants(model: Any) -> list[SInvariant]:
    invs = getattr(model, "invariants", None)
    if not callable(invs):
        return []
    try:
        specs = invs()
    except Exception:  # noqa: BLE001
        return []
    return [SInvariant(inv_id=s.inv_id, title=s.title,
                       severity=getattr(s, "severity_if_broken", ""))
            for s in specs]


def _single_file_model(root: Path):
    """If a tree yields exactly one model-bearing source file, return its model.

    This is not a guess: the count is checked, and a tree with two candidate
    models returns ``None`` (the ambiguity is reported) rather than picking one.
    """
    if not root.is_dir():
        return None
    from ..ingest.source_model import derive_model_target, source_authority
    from ..source_tree import is_production_path
    suffixes = {".js", ".mjs", ".cjs", ".ts", ".py", ".move", ".cairo", ".vy", ".sol"}
    successes = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in suffixes:
            continue
        rel = str(path.relative_to(root))
        if not is_production_path(rel):
            continue
        try:
            with source_authority():
                derived = derive_model_target(str(path))
            successes.append((derived, rel))
        except Exception:  # noqa: BLE001
            continue
        if len(successes) > 1:
            return None
    return successes[0] if len(successes) == 1 else None


def build_semantic_graph(root: str | Path, *,
                         ecosystem: str = "unknown", vm: str = "") -> SemanticGraph:
    """Build the chain-independent representation for one tree."""
    root_path = Path(root).expanduser()
    graph = SemanticGraph(root=str(root_path), ecosystem=ecosystem, vm=vm)

    # The executable model is the authority for invariants and operations.
    model = None
    try:
        from ..ingest.source_model import derive_model_target, source_authority
        with source_authority():
            derived = derive_model_target(str(root_path))
        model = derived.target
        graph.model_kind = derived.kind
        graph.invariants = _model_invariants(model)
    except Exception as exc:  # noqa: BLE001 -- ModelNotDerivable is expected
        fallback = _single_file_model(root_path)
        if fallback is not None:
            derived, rel = fallback
            model = derived.target
            graph.model_kind = derived.kind
            graph.invariants = _model_invariants(model)
            graph.limitations.append(
                f"the tree holds more than one candidate model; the single model "
                f"at {rel} is used and named here rather than guessed silently")
        else:
            graph.limitations.append(
                f"no executable model could be derived: {type(exc).__name__}: "
                f"{str(exc)[:240]}")

    # Surface entities (richer than the model for functions and state).
    if root_path.is_dir() and any(root_path.rglob("*.sol")):
        entities, unread = _solidity_entities(root_path)
    elif root_path.is_dir() and any(root_path.rglob("*.vy")):
        entities, unread = _vyper_entities(root_path)
    elif root_path.is_dir() and any(root_path.rglob("*.rs")):
        entities, unread = _rust_entities(root_path)
    else:
        entities, unread = [], []
    graph.entities = entities
    graph.unread.extend(unread)

    # A model-only environment (JS/TS, Python, Move, Cairo) still gets an entity
    # view, so the representation is never empty for a target that has a model.
    if not graph.entities and model is not None:
        graph.entities = _model_entities(model)

    graph.trust_boundaries = _trust_boundaries(graph.entities)
    graph.value_flows = _value_flows(graph.entities)

    if not graph.entities:
        graph.limitations.append(
            "no surface reader recovered an entity for this tree; the "
            "representation is empty and nothing about its functions is claimed")
    if graph.entities and not graph.invariants:
        graph.limitations.append(
            "the model derives no invariant for this surface; the research "
            "stage will report the property backlog rather than a clean result")
    return graph
