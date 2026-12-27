"""Typed semantic queries over a tree's own model, composed from what exists.

The capability was already here, spread across `ingest/solidity` (contracts,
functions, state and their types), `ingest/ast_surface` (the compiler AST front),
`ingest/synthesize` (the operation model: guards, writes, calls, locals) and
`ingest/model_gap` (what could not be read). A caller had to know all four to ask
one question. This module is the query layer over them -- **no new engine, no new
parse**: every answer is a fact the synthesiser already derived, or explicitly
labelled as read from the body text when the model could not derive it.

Two honesty rules:

* **Every answer carries its `file:line` and how it was read** -- ``model`` when
  the operation model produced it, ``body`` when only the source text did, and
  ``unmodelled`` when neither could. A query never silently answers "nothing"
  where the model was blind.
* **A type is the declared one**, unwrapped from the mapping/array shape only
  when the caller asks for the element type, because "what is this variable" and
  "what does it hold per key" are different questions and conflating them is how a
  mapping got modelled as a scalar.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

#: Operators that mention a state variable without depending on its value.
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class OperationFacts:
    """What the model knows about one function, with its source position."""

    contract: str
    name: str
    file: str
    line: int
    visibility: str = ""
    mutability: str = ""
    params: tuple[str, ...] = ()
    modelled: bool = True
    guards: tuple[str, ...] = ()
    writes: tuple[str, ...] = ()
    calls: tuple[tuple[str, str], ...] = ()       # (receiver, operation)
    locals: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"contract": self.contract, "function": self.name, "file": self.file,
                "line": self.line, "visibility": self.visibility,
                "mutability": self.mutability, "params": list(self.params),
                "modelled": self.modelled, "guards": list(self.guards),
                "writes": list(self.writes),
                "calls": [list(c) for c in self.calls], "locals": list(self.locals)}


@dataclass(frozen=True)
class Answer:
    """One query result: the value, its evidence, and how it was read."""

    value: str
    file: str
    line: int
    basis: str            # model | body | unmodelled
    detail: str = ""

    def to_dict(self) -> dict:
        return {"value": self.value, "file": self.file, "line": self.line,
                "basis": self.basis, "detail": self.detail}


@dataclass
class SemanticIndex:
    """A tree's contracts, operations and state, queryable by name."""

    root: str = ""
    files: list[str] = field(default_factory=list)
    operations: list[OperationFacts] = field(default_factory=list)
    state_types: dict[str, dict[str, str]] = field(default_factory=dict)
    contracts: dict[str, str] = field(default_factory=dict)      # name -> file
    bodies: dict[tuple[str, str], str] = field(default_factory=dict)
    unreadable: list[dict] = field(default_factory=list)

    # -- construction ------------------------------------------------------ #
    @classmethod
    def build(cls, root: str | Path, *, limit: int = 200) -> "SemanticIndex":
        from . import solidity
        from .synthesize import synthesize

        root = Path(root)
        index = cls(root=str(root))
        if root.is_file():
            paths = [root]
            base = root.parent
        else:
            from ..source_tree import is_production_path

            paths = sorted(p for p in root.rglob("*.sol")
                           if is_production_path(p.relative_to(root)))[:limit]
            base = root
        for path in paths:
            try:
                rel = str(path.relative_to(base))
            except ValueError:
                rel = str(path)
            try:
                surfaces = solidity.scan_source(path.read_text(encoding="utf-8",
                                                              errors="replace"),
                                                path=rel)
            except (OSError, ValueError) as exc:
                index.unreadable.append({"file": rel, "reason": f"unreadable: {exc}"})
                continue
            index.files.append(rel)
            for surface in surfaces:
                if not surface.name:
                    continue
                index.contracts.setdefault(surface.name, rel)
                index.state_types[surface.name] = dict(surface.state_types)
                try:
                    target, _report = synthesize(surface)
                    models = {m.name: m for m in target.op_models()}
                except Exception as exc:  # noqa: BLE001 -- a model bug is a fact here
                    models = {}
                    index.unreadable.append({"file": rel, "contract": surface.name,
                                             "reason": f"synthesis raised {exc}"})
                for fn in surface.functions:
                    model = models.get(fn.name)
                    index.bodies[(surface.name, fn.name)] = fn.body or ""
                    if model is None:
                        index.operations.append(OperationFacts(
                            contract=surface.name, name=fn.name, file=rel,
                            line=fn.line or 0, visibility=fn.visibility,
                            mutability=fn.mutability, params=tuple(fn.params),
                            modelled=False))
                        continue
                    writes: list[str] = []
                    calls: list[tuple[str, str]] = []
                    for step in model.ordered:
                        if hasattr(step, "target") and not getattr(step, "local", False):
                            if step.target and step.target not in writes:
                                writes.append(step.target)
                        else:
                            receiver = getattr(step, "receiver", "")
                            if receiver:
                                calls.append((receiver, getattr(step, "op", "")))
                    index.operations.append(OperationFacts(
                        contract=surface.name, name=fn.name, file=rel,
                        line=fn.line or 0, visibility=fn.visibility,
                        mutability=fn.mutability, params=tuple(fn.params),
                        modelled=model.modelled,
                        guards=tuple(model.guard_text),
                        writes=tuple(writes), calls=tuple(calls),
                        locals=tuple(sorted(getattr(model, "locals", {}) or {}))))
        return index

    # -- queries ----------------------------------------------------------- #
    def writers(self, state: str) -> list[Answer]:
        """Operations that write `state`, from the model."""
        out = [Answer(f"{op.contract}.{op.name}", op.file, op.line, "model")
               for op in self.operations if state in op.writes]
        return self._or_blind(out, state, role="write")

    def readers(self, state: str) -> list[Answer]:
        """Operations whose body or guards mention `state`, with the basis named."""
        out: list[Answer] = []
        for op in self.operations:
            model_read = state in op.writes or any(
                state in guard for guard in op.guards)
            body = self.bodies.get((op.contract, op.name), "")
            if state in body:
                basis = "model" if model_read else "body"
                out.append(Answer(f"{op.contract}.{op.name}", op.file, op.line, basis,
                                  "read from guards/model" if model_read
                                  else "read from the body text only"))
        return self._or_blind(out, state, role="read")

    def callers(self, function: str) -> list[Answer]:
        """Operations that call `function` (one hop, as the model records calls)."""
        out = [Answer(f"{op.contract}.{op.name}", op.file, op.line, "model",
                      f"calls {op_name}")
               for op in self.operations for _recv, op_name in op.calls
               if op_name == function]
        return self._or_blind(out, function, role="call",
                              known=any(op.name == function for op in self.operations))

    def callees(self, function: str) -> list[Answer]:
        out = [Answer(f"{recv}.{op_name}", op.file, op.line, "model")
               for op in self.operations if op.name == function
               for recv, op_name in op.calls]
        return self._or_blind(out, function, role="call out",
                              known=any(op.name == function for op in self.operations))

    def guards(self, function: str) -> list[Answer]:
        """The preconditions the model derived for `function`."""
        out = [Answer(g, op.file, op.line, "model")
               for op in self.operations if op.name == function for g in op.guards]
        modelled = any(op.name == function and op.modelled for op in self.operations)
        if not out:
            op = next((o for o in self.operations if o.name == function), None)
            if op is not None:
                out.append(Answer(
                    "(none derived)", op.file, op.line,
                    "model" if op.modelled else "unmodelled",
                    "the operation models with no guard" if op.modelled
                    else "the operation is unmodelled, so no guard was derived"))
        return self._or_blind(out, function, role="guard", known=modelled)

    def types_of(self, contract: str) -> dict[str, str]:
        return dict(self.state_types.get(contract, {}))

    def unmodelled(self) -> list[dict]:
        return [op.to_dict() for op in self.operations if not op.modelled]

    def query(self, kind: str, name: str) -> list[dict] | dict:
        kinds = {"writers": self.writers, "readers": self.readers,
                 "callers": self.callers, "callees": self.callees,
                 "guards": self.guards}
        if kind == "types":
            return self.types_of(name)
        if kind == "unmodelled":
            return self.unmodelled()
        if kind not in kinds:
            raise ValueError(f"unknown query {kind!r}; expected one of "
                             f"{', '.join(sorted([*kinds, 'types', 'unmodelled']))}")
        return [a.to_dict() for a in kinds[kind](name)]

    def _or_blind(self, answers: list[Answer], name: str, *, role: str,
                  known: Optional[bool] = None) -> list[Answer]:
        """An empty answer is never clean: it names whether the model covered it.

        "Nothing does X" and "this tree does not contain what you named" are
        different answers, and only the first is a fact about the code.
        """
        if answers:
            return answers
        if known:
            op = next(o for o in self.operations if o.name == name)
            return [Answer(f"(no {role} of {name!r} in the model)", op.file, op.line,
                           "model" if op.modelled else "unmodelled",
                           "the operation is modelled; nothing the model records "
                           f"performs this {role}")]
        contract = next((c for c, f in self.contracts.items()
                         if name in self.state_types.get(c, {})), "")
        if contract:
            return [Answer(f"(no {role} of {name!r} in the model)",
                           self.contracts[contract], 0, "model",
                           "the state is declared and nothing the model reads "
                           "touches it")]
        return [Answer(f"(nothing in the model mentions {name!r})", "", 0,
                       "unmodelled",
                       "the name is absent from every modelled surface, so this "
                       "query cannot answer for it")]

    def summary(self) -> dict:
        return {
            "root": self.root,
            "files": len(self.files),
            "contracts": len(self.contracts),
            "operations": len(self.operations),
            "modelled": sum(1 for op in self.operations if op.modelled),
            "unmodelled": sum(1 for op in self.operations if not op.modelled),
            "unreadable": self.unreadable,
        }


def build(root: str | Path, **kw) -> SemanticIndex:
    return SemanticIndex.build(root, **kw)


__all__ = ["Answer", "OperationFacts", "SemanticIndex", "build"]
