"""Emit a Lean 4 obligation from a numeric model, and check it when Lean exists.

The repository is stdlib-only, so Lean is never a dependency. This module does
the two things that keep us on the right side of that rule:

* **emit** -- translate the model and its declared statements into a Lean file a
  human or an agent can discharge. The translation is over the parsed expression
  tree, not the source text, so it is exact for the grammar the model already
  reads. The theorem is emitted with ``sorry`` and a comment saying so: the file
  is an *obligation*, never a proof.
* **check** -- run the emitted file through ``lean`` when the binary resolves
  through the toolchain. Absent Lean is ``UNAVAILABLE``, a compile error is
  ``FAILED``, a file that still contains ``sorry`` is ``OPEN_GOALS``, and only a
  clean compile with no ``sorry`` is ``PROVEN``.

A Lean proof is evidence about the *model*. It becomes a finding only through the
same reproduction, binding, independent-review and policy gates as any other
evidence, and only when the statement passed ``spec audit`` first.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..mathref.expr import _parse
from ..mathref.model import (
    Assign, Branch, Guard, Iterate, MathInvariant, MathModel,
)

PROVEN = "PROVEN"
OPEN_GOALS = "OPEN_GOALS"
FAILED = "FAILED"
UNAVAILABLE = "UNAVAILABLE"

_BINOPS = {"+": "+", "-": "-", "*": "*", "/": "/", "%": "%", "**": "^"}


class EmitError(Exception):
    """The model uses a construct the Lean translation does not cover."""


def _lean_name(name: str) -> str:
    """A Lean identifier: a qualified Solidity name is not one."""
    cleaned = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name)
    return cleaned or "model"


def _lean_expr(node: tuple, *, env: Optional[dict[str, str]] = None) -> str:
    """Translate one parsed expression to a Lean term over ``Nat``."""
    env = env or {}
    kind = node[0]
    if kind == "num":
        return str(node[1])
    if kind == "id":
        name = node[1]
        return env.get(name, name)
    if kind == "neg":
        return f"(0 - {_lean_expr(node[1], env=env)})"
    if kind == "not":
        raise EmitError("boolean negation has no Nat translation")
    if kind == "ternary":
        return (f"(if {_lean_expr(node[1], env=env)} ≠ 0 then "
                f"{_lean_expr(node[2], env=env)} else "
                f"{_lean_expr(node[3], env=env)})")
    if kind == "bin":
        op = node[1]
        left = _lean_expr(node[2], env=env)
        right = _lean_expr(node[3], env=env)
        if op in ("==", "!=", "<", "<=", ">", ">="):
            symbol = {"==": "=", "!=": "≠", "<": "<", "<=": "≤", ">": ">",
                      ">=": "≥"}[op]
            return f"(if {left} {symbol} {right} then 1 else 0)"
        if op in ("&&", "||", "&", "|", "^", "<<", ">>"):
            raise EmitError(f"operator {op!r} has no Nat translation")
        return f"({left} {_BINOPS[op]} {right})"
    if kind == "call":
        name, args = node[1], node[2]
        values = ", ".join(_lean_expr(arg, env=env) for arg in args)
        return f"({name} {values})"
    if kind == "mcall":
        receiver, method, args = node[1], node[2], node[3]
        if isinstance(receiver, tuple) and receiver[0] == "id":
            values = ", ".join([receiver[1]] + [
                _lean_expr(arg, env=env) for arg in args])
            return f"({method} {values})"
        raise EmitError(f"call on a non-identifier receiver: {method}")
    raise EmitError(f"expression kind {kind!r}")


def _lean_statement(inv: MathInvariant) -> str:
    left = _lean_expr(_parse(inv.expr))
    if inv.kind == "rounding":
        right = _lean_expr(_parse(inv.other or inv.expr))
        return f"{left} ≥ {right}" if inv.direction == "up" else f"{left} ≤ {right}"
    right = _lean_expr(_parse(inv.other))
    return f"{left} ≤ {right}"


def emit_lean(model: MathModel, invariants: tuple[MathInvariant, ...] = (),
              *, namespace: str = "Blackheart") -> str:
    """Render the model and its obligations as a Lean 4 file."""
    invariants = invariants or model.invariants
    params = " ".join(p.name for p in model.params) or "unit"
    body: list[str] = []
    for step in model.steps:
        if isinstance(step, Assign):
            body.append(f"  let {step.name} := {_lean_expr(_parse(step.expr))}")
        elif isinstance(step, Guard):
            cond = _lean_expr(_parse(step.cond))
            if step.ret:
                body.append(f"  if {cond} ≠ 0 then return "
                            f"{_lean_expr(_parse(step.ret))}")
            else:
                body.append(f"  if {cond} = 0 then return 0")
        elif isinstance(step, Branch):
            cond = _lean_expr(_parse(step.cond))
            then = "; ".join(
                f"let {s.name} := {_lean_expr(_parse(s.expr))}"
                for s in step.steps if isinstance(s, Assign)) or "pure ()"
            body.append(f"  if {cond} ≠ 0 then ({then}; "
                        f"{_lean_expr(_parse(step.ret)) if step.ret else 'pure ()'})")
        elif isinstance(step, Iterate):
            raise EmitError("an iteration has no Lean translation yet")
        else:
            raise EmitError(f"step {type(step).__name__} has no Lean translation")
    body.append(f"  return {_lean_expr(_parse(model.result))}")
    lines = [
        "/-",
        f"  Obligation emitted by `blackheart proof lean` from {model.name}.",
        f"  provenance: {model.provenance or 'a numeric model'}",
        "",
        "  This is a STATEMENT, not a proof. Every `sorry` below is an open goal:",
        "  discharge it, or treat the statement as unproven.",
        "-/",
        "",
        f"namespace {namespace}",
        "",
    ]
    for helper in model.helpers.values():
        if helper.body:
            args = " ".join(helper.params)
            lines.append(f"def {_lean_name(helper.name)} ({args} : Nat) : Nat :=")
            lines.append(f"  {_lean_expr(_parse(helper.body))}")
            lines.append("")
    lines.append(f"def {_lean_name(model.name)} ({params} : Nat) : Nat := do")
    lines.extend(body)
    lines.append("")
    for inv in invariants:
        statement = _lean_statement(inv)
        theorem = f"{_lean_name(model.name)}_{inv.inv_id.replace('-', '_')}"
        lines.append(f"theorem {theorem} ({params} : Nat) : {statement} := by")
        lines.append("  sorry")
        lines.append("")
    lines.append(f"end {namespace}")
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class LeanCheck:
    status: str
    detail: str
    path: str = ""
    output: str = ""

    @property
    def proven(self) -> bool:
        return self.status == PROVEN

    def line(self) -> str:
        return f"lean {self.status} -- {self.detail}"

    def to_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail, "path": self.path,
                "output": self.output}


def _resolve_lean() -> Optional[str]:
    found = shutil.which("lean")
    if found:
        return found
    from ..engines.solidity.base import resolve_tool
    resolved = resolve_tool("lean")
    return resolved.binary if resolved else None


def check_lean(text: str, *, timeout: int = 120,
               keep: Optional[str] = None) -> LeanCheck:
    """Compile the emitted file, if Lean is installed. Never claims more."""
    binary = _resolve_lean()
    if binary is None:
        return LeanCheck(UNAVAILABLE,
                         "no `lean` on PATH or in the toolchain; the obligation "
                         "was emitted, not checked")
    directory = keep or tempfile.mkdtemp(prefix="blackheart-lean-")
    path = Path(directory) / "Obligation.lean"
    path.write_text(text, encoding="utf-8")
    try:
        run = subprocess.run([binary, str(path)], capture_output=True, text=True,
                             timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return LeanCheck(FAILED, f"lean could not run: {exc}", path=str(path))
    output = (run.stdout + run.stderr).strip()
    if run.returncode != 0:
        return LeanCheck(FAILED, f"lean exited {run.returncode}", path=str(path),
                         output=output[-4000:])
    if "sorry" in output or "declaration uses 'sorry'" in output:
        return LeanCheck(OPEN_GOALS,
                         "the file compiles but the theorem is discharged by "
                         "`sorry`, so nothing is proved", path=str(path),
                         output=output[-4000:])
    return LeanCheck(PROVEN, "lean accepted the file with no open goal",
                     path=str(path), output=output[-4000:])
