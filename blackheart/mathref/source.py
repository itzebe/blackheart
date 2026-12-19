"""Derive a numeric model from a Solidity function body.

The subset is deliberate and printed: local integer declarations, assignments,
``while`` loops whose body is assignments (optionally ending in
``if (cond) break;``), ``require`` guards, and ``if (cond) return expr;``. A
function whose body uses anything else -- inline assembly, a ``for`` with an
index, tuple assignment, an external call -- is **UNMODELLED** with the
statement and its ``file:line``. It is never read as a no-op, because a numeric
model that silently skips a statement reports a residual it never computed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional

from .expr import Helper
from .model import (Assign, Branch, Guard, Iterate, MathInvariant, MathModel,
                    MathParam)

_INT_TYPES = {
    "uint", "uint8", "uint16", "uint24", "uint32", "uint64", "uint128",
    "uint256", "int", "int8", "int16", "int24", "int32", "int64", "int128",
    "int256",
}
_DECL_RE = re.compile(
    r"^(?P<type>[A-Za-z_]\w*)\s+(?:memory\s+|storage\s+)?(?P<name>[A-Za-z_]\w*)"
    r"\s*=\s*(?P<expr>.+)$", re.S)
_ASSIGN_RE = re.compile(r"^(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<expr>.+)$", re.S)
_COMPOUND_RE = re.compile(
    r"^(?P<name>[A-Za-z_]\w*)\s*(?P<op>[+\-*/|&^]|<<|>>)=\s*(?P<expr>.+)$", re.S)
_DECL_BARE_RE = re.compile(r"^(?P<type>[A-Za-z_]\w*)\s+(?P<name>[A-Za-z_]\w*)$")
_CONST_RE = re.compile(
    r"\b(?:uint\d*|int\d*)\s+constant\s+(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>[^;]+);")
_STATE_LITERAL_RE = re.compile(
    r"\b(?:uint\d*|int\d*)\s+(?:(?:public|private|internal|constant|immutable)\s+)*"
    r"(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>[0-9_]+(?:\s*\*\*\s*[0-9_]+)?)\s*;")
_CEIL_BODY_RE = re.compile(
    r"^\(\s*(?P<a>.+?)\s*\+\s*(?P<b>[A-Za-z_]\w*)\s*-\s*1\s*\)\s*/\s*(?P=b)$", re.S)

# -- inline assembly ------------------------------------------------------- #
#: Yul builtins that map to an operator the expression evaluator already reads.
_YUL_BINARY = {
    "add": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%", "exp": "**",
    "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>",
}
#: Yul comparisons return 0/1, so they are emitted as a ternary over the compare.
_YUL_COMPARE = {"lt": "<", "gt": ">", "eq": "=="}
#: Yul builtins with an exact counterpart in the evaluator's builtin table.
_YUL_CALL = {"mulmod", "addmod", "min", "max", "not", "sar"}
_YUL_TOKEN_RE = re.compile(r"\s*(?:(?P<num>0x[0-9a-fA-F_]+|\d[\d_]*)|"
                           r"(?P<id>[A-Za-z_$][\w$]*)|(?P<punct>:=|[(),]))")


class YulUnsupported(Exception):
    """A Yul construct this translator does not read (never treated as a no-op)."""

    def __init__(self, construct: str, detail: str = "") -> None:
        super().__init__(f"{construct} {detail}".strip())
        self.construct = construct
        self.detail = detail


class _YulParser:
    """A minimal Yul expression reader: ``name(arg, ...)``, identifiers, numbers."""

    def __init__(self, text: str, known: set[str]) -> None:
        self.tokens: list[tuple[str, str]] = []
        pos = 0
        while pos < len(text):
            if text[pos:].strip() == "":
                break
            match = _YUL_TOKEN_RE.match(text, pos)
            if match is None:
                raise YulUnsupported("token", text[pos:pos + 20].strip())
            kind = "num" if match.group("num") else ("id" if match.group("id")
                                                     else "punct")
            self.tokens.append((kind, match.group(kind)))
            pos = match.end()
        self.pos = 0
        self.known = known

    def _peek(self) -> Optional[tuple[str, str]]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _eat(self, value: str = "") -> str:
        tok = self._peek()
        if tok is None or (value and tok[1] != value):
            raise YulUnsupported("syntax", f"expected {value!r}")
        self.pos += 1
        return tok[1]

    def expression(self) -> str:
        kind, text = self._peek() or ("", "")
        if kind == "punct" and text == "(":
            self._eat("(")
            inner = self.expression()
            self._eat(")")
            return f"({inner})"
        if kind == "num":
            self._eat()
            return text.replace("_", "")
        if kind == "id":
            self._eat()
            if self._peek() == ("punct", "("):
                return self._call(text)
            if text not in self.known:
                raise YulUnsupported("identifier", text)
            return text
        raise YulUnsupported("syntax", f"unexpected {text!r}")

    def _call(self, name: str) -> str:
        self._eat("(")
        args: list[str] = []
        if self._peek() != ("punct", ")"):
            while True:
                args.append(self.expression())
                if self._peek() != ("punct", ","):
                    break
                self._eat(",")
        self._eat(")")
        if name in _YUL_BINARY and len(args) == 2:
            return f"({args[0]} {_YUL_BINARY[name]} {args[1]})"
        if name in _YUL_COMPARE and len(args) == 2:
            return f"(({args[0]} {_YUL_COMPARE[name]} {args[1]}) ? 1 : 0)"
        if name == "iszero" and len(args) == 1:
            return f"(({args[0]} == 0) ? 1 : 0)"
        if name in _YUL_CALL:
            return f"{name}({', '.join(args)})"
        raise YulUnsupported("call", name)


def _yul_assignments(block: str, known: set[str]) -> list[Assign]:
    """Read a block of ``let x := e`` / ``x := e`` Yul statements.

    Every other Yul construct -- ``for``, ``if``, ``switch``, ``mstore``,
    ``sstore``, a call, a tuple ``let`` -- is named by :class:`YulUnsupported`,
    so the function becomes a gap instead of a model with a missing step.
    """
    statements: list[str] = []
    current: list[str] = []
    depth = 0
    for line in block.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        current.append(stripped)
        depth += stripped.count("(") - stripped.count(")")
        if depth <= 0:
            statements.append(" ".join(current))
            current = []
            depth = 0
    if current:
        statements.append(" ".join(current))
    out: list[Assign] = []
    for statement in statements:
        text = statement.strip().rstrip(";").strip()
        if not text:
            continue
        match = re.match(r"^(?:let\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*:=\s*(?P<expr>.+)$",
                         text, re.S)
        if match is None:
            raise YulUnsupported("statement", text.split()[0])
        name = match.group("name")
        value = _YulParser(match.group("expr"), known).expression()
        known.add(name)
        out.append(Assign(name, value))
    return out


def _normalise_helper(body: str) -> str:
    """A ceiling written as ``(x + y - 1) / y`` is ``divRoundingUp(x, y)``.

    The exact reference must mean the *mathematical* ceiling. Inlining the
    biased formula would make it evaluate ``(x + y - 1) / y`` exactly, which is
    larger than ``x / y`` by almost one, and every ceiling would be reported as
    an algorithm defect instead of a rounding one.
    """
    match = _CEIL_BODY_RE.match(body.strip())
    if match:
        return f"divRoundingUp({match.group('a')}, {match.group('b')})"
    return body


@dataclass(frozen=True)
class ExtractionGap:
    path: str
    line: int
    construct: str
    statement: str

    def label(self) -> str:
        return f"{self.path}:{self.line} [{self.construct}] {self.statement[:90]}"


@dataclass
class SourceModel:
    model: Optional[MathModel]
    gaps: tuple[ExtractionGap, ...] = ()
    contract: str = ""
    function: str = ""
    reason: str = ""
    derived_params: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.model is not None and not self.gaps


def _strip(text: str) -> str:
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return text


def _split_statements(body: str) -> list[str]:
    """Split a body into top-level statements; a ``{...}`` block stays whole."""
    out: list[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(body):
        if ch in "([{":
            depth += 1
            continue
        if ch not in ")]}":
            if ch == ";" and depth == 0:
                text = body[start:i + 1].strip()
                if text:
                    out.append(text)
                start = i + 1
            continue
        depth -= 1
        if ch == "}" and depth == 0:
            text = body[start:i + 1].strip()
            if text.lstrip().startswith(("while", "if", "for", "assembly", "unchecked")):
                out.append(text)
                start = i + 1
    tail = body[start:].strip()
    if tail:
        out.append(tail)
    return out


def _block(text: str) -> Optional[str]:
    """The ``{...}`` block in ``text``, or None."""
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return None


def _condition(text: str) -> str:
    match = re.search(r"\((?P<cond>.*)\)\s*\{", text, re.S)
    if match:
        return match.group("cond").strip()
    match = re.search(r"\((?P<cond>.*)\)", text, re.S)
    return match.group("cond").strip() if match else ""


_ASSIGN_IN_EXPR = re.compile(r"\(\s*(?P<name>[A-Za-z_]\w*)\s*=(?!=)\s*(?P<expr>[^()]+)\)")


def _hoist(cond: str) -> tuple[list[Assign], str, bool]:
    """``(z = x + y) >= x`` -> assigns ``z = x + y`` and the guard ``z >= x``.

    SafeMath writes its check this way in every version, so refusing the shape
    left every ``add``/``sub``/``mul`` unmodelled. Only a parenthesised plain
    assignment is hoisted; anything else leaves ``ok`` False and becomes a named
    gap rather than a guess.
    """
    assigns: list[Assign] = []
    rewritten = cond
    for match in _ASSIGN_IN_EXPR.finditer(cond):
        name, expr = match.group("name"), match.group("expr").strip()
        if "=" in expr or "," in expr:
            return [], cond, False
        assigns.append(Assign(name, expr))
        rewritten = rewritten.replace(match.group(0), name)
    if re.search(r"(?<![=!<>])=(?!=)", rewritten):
        return [], cond, False
    return assigns, rewritten, True


def _line_of(body: str, statement: str, start: int) -> int:
    index = body.find(statement.strip().rstrip(";"))
    if index < 0:
        return start
    return start + body[:index].count("\n")


def _assignments(statements: list[str], path: str, start: int,
                 body: str) -> tuple[list[Assign], list[ExtractionGap]]:
    assigns: list[Assign] = []
    gaps: list[ExtractionGap] = []
    for text in statements:
        clean = text.strip().rstrip(";").strip()
        match = _COMPOUND_RE.match(clean)
        if match:
            op = match.group("op")
            assigns.append(Assign(
                match.group("name"),
                f"({match.group('name')} {op} ({match.group('expr')}))"))
            continue
        match = _DECL_RE.match(clean)
        if match and match.group("type") in _INT_TYPES:
            assigns.append(Assign(match.group("name"), match.group("expr")))
            continue
        match = _DECL_BARE_RE.match(clean)
        if match and match.group("type") in _INT_TYPES:
            # A local declaration without an initialiser is zero in Solidity.
            assigns.append(Assign(match.group("name"), "0"))
            continue
        match = _ASSIGN_RE.match(clean)
        if match and not clean.startswith(("return", "if", "while")):
            assigns.append(Assign(match.group("name"), match.group("expr")))
            continue
        gaps.append(ExtractionGap(path, _line_of(body, clean, start),
                                  "unreadable-inner-statement", clean))
    return assigns, gaps


def _parse_body(body: str, path: str, start_line: int, *,
                known: Optional[set[str]] = None,
                wrap: bool = False) -> tuple[list, str, list[ExtractionGap]]:
    steps: list = []
    gaps: list[ExtractionGap] = []
    result = ""
    known = set(known or ())
    for text in _split_statements(_strip(body)):
        clean = text.strip()
        lowered = clean.rstrip(";").strip()
        if lowered.startswith("while"):
            block = _block(clean)
            if block is None:
                gaps.append(ExtractionGap(path, _line_of(body, clean, start_line),
                                          "unreadable-loop", clean))
                continue
            cond = _condition(clean)
            inner = _split_statements(_strip(block))
            until = f"!({cond})"
            check_after = False
            keep: list[str] = []
            for item in inner:
                stripped = item.strip().rstrip(";").strip()
                if stripped in ("break", "continue"):
                    gaps.append(ExtractionGap(
                        path, _line_of(body, item, start_line),
                        "unreadable-loop-control", stripped))
                    continue
                match = re.match(r"^if\s*\((?P<c>.*)\)\s*\{?\s*break\s*;?\s*\}?$",
                                 stripped, re.S)
                if match:
                    # ``while (true) { ...; if (done) break; }``: the stop
                    # condition is checked after the body, not before it.
                    until, check_after = match.group("c").strip(), True
                    continue
                keep.append(item)
            assigns, inner_gaps = _assignments(keep, path, start_line, body)
            gaps.extend(inner_gaps)
            if assigns:
                steps.append(Iterate(tuple(assigns), until, 255, check_after))
            continue
        if lowered.startswith("assembly"):
            block = _block(clean)
            if block is None:
                gaps.append(ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    "unreadable-assembly", clean))
                continue
            if not block.strip():
                continue
            try:
                steps.extend(_yul_assignments(block, known | _assigned(steps)))
            except YulUnsupported as exc:
                gaps.append(ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    f"inline-assembly-{exc.construct}", clean))
            continue
        if lowered.startswith("unchecked"):
            block = _block(clean)
            if block is None or not wrap:
                gaps.append(ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    "unchecked-block", clean))
                continue
            inner, inner_result, inner_gaps = _parse_body(
                block, path, _line_of(body, clean, start_line),
                known=known, wrap=wrap)
            steps.extend(inner)
            gaps.extend(inner_gaps)
            result = inner_result or result
            continue
        match = re.match(r"^if\s*\((?P<c>.*)\)\s*\{?\s*return\s+(?P<ret>[^;]+);?\s*\}?$",
                         lowered, re.S)
        if match:
            steps.append(Guard(match.group("c").strip(), match.group("ret").strip()))
            continue
        match = re.match(r"^if\s*\((?P<c>.*)\)\s*\{", lowered, re.S)
        if match and _block(clean) is not None:
            inner_steps, inner_result, inner_gaps = _parse_body(
                _block(clean) or "", path, _line_of(body, clean, start_line),
                known=known | _assigned(steps), wrap=wrap)
            if inner_gaps or not inner_steps:
                gaps.extend(inner_gaps or [ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    "unreadable-conditional", clean)])
                continue
            steps.append(Branch(match.group("c").strip(), tuple(inner_steps),
                                inner_result))
            continue
        match = re.match(r"^require\s*\((?P<c>.*)\)$", lowered, re.S)
        if match:
            cond = match.group("c")
            # Drop a revert string argument: ``require(c, "msg")``.
            depth = 0
            cut = len(cond)
            for i, ch in enumerate(cond):
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif ch == "," and depth == 0:
                    cut = i
                    break
            cond = cond[:cut].strip()
            assigns, cond, ok = _hoist(cond)
            if not ok:
                gaps.append(ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    "assignment-in-guard", clean))
                continue
            steps.extend(assigns)
            steps.append(Guard(cond))
            continue
        if lowered.startswith("return"):
            result = lowered[len("return"):].strip().rstrip(";").strip()
            continue
        if lowered.startswith("assembly"):
            gaps.append(ExtractionGap(
                path, _line_of(body, clean, start_line),
                "inline-assembly", clean))
            continue
        if lowered in ("", "break", "continue"):
            if lowered in ("break", "continue"):
                gaps.append(ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    "unreadable-loop-control", lowered))
            continue
        match = _COMPOUND_RE.match(lowered)
        if match:
            op = match.group("op")
            steps.append(Assign(match.group("name"),
                                f"({match.group('name')} {op} ({match.group('expr')}))"))
            continue
        match = _DECL_RE.match(lowered)
        if match and match.group("type") in _INT_TYPES:
            steps.append(Assign(match.group("name"), match.group("expr")))
            continue
        match = _DECL_BARE_RE.match(lowered)
        if match and match.group("type") in _INT_TYPES:
            steps.append(Assign(match.group("name"), "0"))
            continue
        match = _ASSIGN_RE.match(lowered)
        if match:
            steps.append(Assign(match.group("name"), match.group("expr")))
            continue
        gaps.append(ExtractionGap(path, _line_of(body, clean, start_line),
                                  "unreadable-statement", clean))
    return steps, result, gaps


def _assigned(steps: list) -> set[str]:
    names: set[str] = set()
    for step in steps:
        if isinstance(step, Assign):
            names.add(step.name)
        elif isinstance(step, Iterate):
            names.update(assign.name for assign in step.body)
        elif isinstance(step, Branch):
            names.update(_assigned(list(step.steps)))
    return names


UINT_MAX = (1 << 256) - 1


def _default_grid(constants: dict[str, int]) -> tuple[int, ...]:
    """The adversarial corners swept when the operator declared no grid.

    Zero, one, two and three reach the truncation and empty-pool edges; 1e18
    and 1e18+1 are the unit and one-wei-past-it; ``uint256`` max reaches the
    overflow edge. Every numeric constant the contract declares contributes
    ``c-1, c, c+1``, which is where a bound written in the code is tested. The
    grid is *derived from the source*, printed with the result, and still a
    bounded sweep -- a miss is "not found in these inputs", never safety.
    """
    values = {0, 1, 2, 3, 10 ** 6, 10 ** 18, 10 ** 18 + 1, UINT_MAX}
    # Two constants is enough to reach a declared bound from both sides without
    # letting a long constants list crowd out the fixed corners above.
    for constant in list(constants.values())[:2]:
        if 0 < constant <= UINT_MAX:
            values.update({constant - 1, constant, constant + 1})
    return tuple(sorted(v for v in values if 0 <= v <= UINT_MAX))


def _literal(raw: str) -> Optional[int]:
    """A Solidity integer literal, including ``1e18`` (via Decimal, never a float)."""
    text = raw.strip().replace("_", "")
    try:
        return int(text, 0)
    except ValueError:
        pass
    try:
        value = Decimal(text)
    except InvalidOperation:
        return None
    return int(value) if value == value.to_integral_value() else None


def _constants(text: str, extra: Optional[dict[str, int]] = None) -> dict[str, int]:
    out: dict[str, int] = dict(extra or {})
    for match in _CONST_RE.finditer(text):
        value = _literal(match.group("value"))
        if value is not None:
            out[match.group("name")] = value
    # A state variable with a literal initialiser is part of the deployed state
    # (``totalAssets = 1e18 + 1``), and a function reads it without declaring it.
    for match in _STATE_LITERAL_RE.finditer(text):
        value = _literal(match.group("value"))
        if value is not None:
            out.setdefault(match.group("name"), value)
    return out


def _helpers(surface) -> dict[str, Helper]:
    """Same-contract helpers whose body is exactly one ``return <expr>``.

    A ``ceilDiv(x, y)`` written as its own function is the normal way a protocol
    states its rounding. Inlining the formula keeps the exact reference exact:
    evaluating ``(x + y - 1) / y`` as a rational would include the bias and turn
    every ceiling into an "algorithm" defect instead of a rounding one.
    """
    helpers: dict[str, Helper] = {}
    for fn in getattr(surface, "functions", ()):
        if fn.declaration_only:
            continue
        body = _strip(fn.body or "").strip()
        match = re.fullmatch(r"\s*\{?\s*return\s+(?P<expr>[^;]+);\s*\}?\s*", body, re.S)
        if not match:
            continue
        names = tuple(decl.split()[-1] for decl in fn.params if decl.split())
        helpers[fn.name] = Helper(fn.name, names,
                                  _normalise_helper(match.group("expr").strip()))
    return helpers


def extract_function(path: str, function: str, *, contract: str = "",
                     params: Optional[dict[str, tuple[int, ...]]] = None,
                     invariants: tuple[MathInvariant, ...] = (),
                     constants: Optional[dict[str, int]] = None,
                     wrap: bool = False
                     ) -> SourceModel:
    """Read one function into a :class:`MathModel`, or name why it cannot."""
    from ..ingest.solidity import scan_source

    source = Path(path)
    text = source.read_text(encoding="utf-8", errors="replace")
    surfaces = scan_source(text, str(source))
    chosen = None
    fn = None
    for surface in surfaces:
        if contract and surface.name != contract:
            continue
        for candidate in surface.functions:
            if candidate.name == function and not candidate.declaration_only:
                chosen, fn = surface, candidate
                break
        if fn is not None:
            break
    if fn is None or chosen is None:
        return SourceModel(None, (), contract, function,
                           reason=f"function {function!r} not found"
                                  + (f" in contract {contract!r}" if contract else ""))
    declared = []
    for declaration in fn.params:
        words = declaration.replace("memory", " ").replace("calldata", " ").split()
        if len(words) < 2:
            return SourceModel(None, (), chosen.name, function,
                               reason=f"unreadable parameter {declaration!r}")
        declared.append(words[-1])
    constants_table = _constants(text, constants)
    sweep = dict(params or {})
    derived = tuple(name for name in declared if not sweep.get(name))
    if derived:
        grid = _default_grid(constants_table)
        for name in derived:
            sweep[name] = grid
    known = set(declared) | set(constants_table) | {
        decl.split()[-1] for decl in fn.returns if decl.split()}
    steps, result, gaps = _parse_body(fn.body or "", str(source), fn.line,
                                      known=known, wrap=wrap)
    if not result and not any(isinstance(s, Guard) and s.ret for s in steps):
        # A named return (``returns (uint256 z)``) assigns the variable and never
        # writes ``return``; that is how every SafeMath function is spelled.
        assigned = _assigned(steps)
        returned = [decl.split()[-1] for decl in fn.returns if decl.split()]
        named = [name for name in returned if name in assigned]
        if len(named) == 1:
            result = named[0]
        else:
            gaps.append(ExtractionGap(str(source), fn.line, "no-return",
                                      "the function has no readable return"))
    if gaps:
        return SourceModel(None, tuple(gaps), chosen.name, function,
                           reason=gaps[0].label())
    model = MathModel(
        name=f"{chosen.name}.{function}",
        params=tuple(MathParam(name, tuple(sweep[name])) for name in declared),
        constants=constants_table,
        steps=tuple(steps), result=result, invariants=tuple(invariants),
        helpers=_helpers(chosen),
        provenance=(f"{path}:{fn.line} {chosen.name}.{function}"
                    + (f"; derived grid for {', '.join(derived)}" if derived else "")),
        wrap=wrap)
    return SourceModel(model, (), chosen.name, function, derived_params=derived)
