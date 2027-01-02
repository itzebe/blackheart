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

from .expr import Helper, _parse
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
    r"\b(?:uint\d*|int\d*)\s+"
    r"(?:(?:public|private|internal|constant|immutable)\s+)*"
    r"(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>[^;]+);")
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
_YUL_TOKEN_RE = re.compile(
    r"\s*(?:(?P<num>0x[0-9a-fA-F_]+|\d[\d_]*)|"
    r"(?P<id>[A-Za-z_$][\w$]*)|(?P<punct>:=|[(),{};]))")
#: A Yul ``for`` loop is executed at most this many times. A Yul loop is
#: data-dependent by construction, so the bound is part of the model and an
#: iteration that does not stop inside it is reported, never accepted.
_YUL_LOOP_CAP = 256


class YulUnsupported(Exception):
    """A Yul construct this translator does not read (never treated as a no-op)."""

    def __init__(self, construct: str, detail: str = "") -> None:
        super().__init__(f"{construct} {detail}".strip())
        self.construct = construct
        self.detail = detail


def _yul_literal(text: str) -> Optional[int]:
    try:
        return int(text.replace("_", ""), 0)
    except ValueError:
        return None


class _YulParser:
    """A Yul reader: expressions *and* the statements a fixed-point library uses.

    A block of assignments is arithmetic; an ``if`` is a branch, a ``switch`` is
    a branch per case, a ``for`` is a bounded iteration, and ``mstore``/``mload``
    on a constant offset is a local variable (memory as a slot map). Everything
    else -- ``sstore``, ``sload``, ``call``, a tuple ``let`` -- is named by
    :class:`YulUnsupported`, so the function becomes a gap rather than a model
    with a step missing.
    """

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

    # -- tokens ---------------------------------------------------------- #
    def _peek(self, offset: int = 0) -> Optional[tuple[str, str]]:
        index = self.pos + offset
        return self.tokens[index] if index < len(self.tokens) else None

    def _eat(self, value: str = "") -> str:
        tok = self._peek()
        if tok is None or (value and tok[1] != value):
            raise YulUnsupported("syntax", f"expected {value!r}")
        self.pos += 1
        return tok[1]

    # -- expressions ----------------------------------------------------- #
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
        if name == "mload" and len(args) == 1:
            slot = _yul_literal(args[0])
            if slot is None:
                raise YulUnsupported("mload", args[0])
            if f"__mem_{slot}" not in self.known:
                raise YulUnsupported("mload-unwritten", args[0])
            return f"__mem_{slot}"
        if name in _YUL_CALL:
            return f"{name}({', '.join(args)})"
        raise YulUnsupported("call", name)

    # -- statements ------------------------------------------------------ #
    def program(self) -> list:
        """A bare statement list (an ``assembly { ... }`` body, braces stripped)."""
        steps: list = []
        while True:
            self._skip_semicolons()
            if self._peek() is None:
                return steps
            steps.extend(self.statement())

    def block(self) -> list:
        self._skip_semicolons()
        self._eat("{")
        steps: list = []
        while True:
            self._skip_semicolons()
            tok = self._peek()
            if tok is None:
                raise YulUnsupported("syntax", "unterminated block")
            if tok == ("punct", "}"):
                self._eat("}")
                return steps
            steps.extend(self.statement())

    def _skip_semicolons(self) -> None:
        while self._peek() == ("punct", ";"):
            self.pos += 1

    def statement(self) -> list:
        tok = self._peek()
        if tok is None:
            raise YulUnsupported("syntax", "unexpected end of block")
        kind, text = tok
        if kind == "id" and text == "let":
            self._eat("let")
            name = self._eat()
            self._eat(":=")
            value = self.expression()
            self.known.add(name)
            return [Assign(name, value)]
        if kind == "id" and text == "if":
            self._eat("if")
            cond = self.expression()
            inner = self.block()
            if not inner:
                raise YulUnsupported("if", "an empty branch decides nothing")
            return [Branch(cond, tuple(inner))]
        if kind == "id" and text == "switch":
            return [self._switch()]
        if kind == "id" and text == "for":
            return self._for()
        if kind == "punct" and text == "{":
            return self.block()
        if kind == "id" and self._peek(1) == ("punct", ":="):
            name = self._eat()
            self._eat(":=")
            value = self.expression()
            return [Assign(name, value)]
        if kind == "id" and self._peek(1) == ("punct", "("):
            return [self._call_statement()]
        raise YulUnsupported("statement", text)

    def _call_statement(self) -> Assign:
        name = self._eat()
        if name not in ("mstore", "mstore8"):
            raise YulUnsupported("statement", name)
        self._eat("(")
        slot = _yul_literal(self.expression())
        self._eat(",")
        value = self.expression()
        self._eat(")")
        if slot is None:
            raise YulUnsupported("mstore", "a non-constant offset")
        self.known.add(f"__mem_{slot}")
        return Assign(f"__mem_{slot}", value)

    def _switch(self) -> Branch:
        self._eat("switch")
        value = self.expression()
        arms: list[tuple[str, list]] = []
        default: list = []
        while True:
            tok = self._peek()
            if tok is None:
                break
            if tok == ("id", "case"):
                self._eat("case")
                literal = _yul_literal(self._eat())
                if literal is None:
                    raise YulUnsupported("case", "a non-literal value")
                arms.append((str(literal), self.block()))
                continue
            if tok == ("id", "default"):
                self._eat("default")
                default = self.block()
                continue
            break
        if not arms:
            raise YulUnsupported("switch", "no case")
        step: Branch = Branch(f"({value}) == {arms[-1][0]}", tuple(arms[-1][1]),
                              otherwise=tuple(default))
        for literal, body in reversed(arms[:-1]):
            step = Branch(f"({value}) == {literal}", tuple(body),
                          otherwise=(step,))
        return step

    def _for(self) -> list:
        self._eat("for")
        init = self.block()
        cond = self.expression()
        post = self.block()
        body = self.block()
        for step in init + post + body:
            if not isinstance(step, Assign):
                raise YulUnsupported("for", "a loop body this reader cannot bound")
        steps: list = list(init)
        steps.append(Iterate(tuple(list(body) + list(post)), f"!({cond})",
                             _YUL_LOOP_CAP))
        return steps


def _yul_steps(block: str, known: set[str]) -> list:
    """Read a Yul block into model steps (branches, iterations, assignments)."""
    return _YulParser(block, known).program()


_LIB_CALL = re.compile(r"\b(?P<lib>[A-Za-z_]\w*)\.(?P<fn>mulDiv|mulDivRoundingUp|"
                       r"divRoundingUp|divRoundingDown|min|max)\s*\(")
_MULDIV4 = re.compile(
    r"\b(?P<lib>[A-Za-z_]\w*)\.mulDiv\s*\(\s*(?P<a>[^;]+?)\s*,\s*(?P<b>[^;]+?)\s*,"
    r"\s*(?P<d>[^;]+?)\s*,\s*(?P<round>[A-Za-z_.\w]+)\s*\)")


def _normalise_library_calls(text: str) -> str:
    """``Math.mulDiv(a, b, d)`` is the arithmetic library's own name for ``a*b/d``.

    ``mulDiv`` is where DeFi states its rounding, and the evaluator already
    implements it with the library's exact semantics, so the only thing missing
    was the ``Math.`` prefix that made the call an unbound identifier. A call
    whose rounding argument is a *variable* is left alone: the direction is the
    parameter's, and guessing one would invent a model.
    """
    def four(match: re.Match) -> str:
        round_name = match.group("round").lower()
        args = f"{match.group('a')}, {match.group('b')}, {match.group('d')}"
        if round_name.endswith("ceil"):
            return f"mulDivRoundingUp({args})"
        if round_name.endswith("floor"):
            return f"mulDiv({args})"
        return match.group(0)

    text = _MULDIV4.sub(four, text)
    return _LIB_CALL.sub(lambda m: m.group("fn") + "(", text)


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
    #: Signed inputs and locals. The model is unsigned, so a signed parameter is
    #: swept over the non-negative grid only and a signed local makes the run
    #: revert where the value goes negative -- both are printed with the result.
    signed_params: tuple[str, ...] = ()
    signed_locals: tuple[str, ...] = ()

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


def _if_parts(text: str) -> Optional[tuple[str, str]]:
    """``if (cond) rest`` -> ``(cond, rest)``, with balanced parentheses.

    A greedy ``.*`` inside ``\\(...\\)`` reads ``if (a && (b)) x = 1;`` as the
    condition ``a && (b)) x = 1``, so the condition is taken by matching the
    first ``(`` with its own ``)``.
    """
    match = re.match(r"^if\s*\(", text)
    if match is None:
        return None
    depth = 0
    for i in range(match.end() - 1, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[match.end():i].strip(), text[i + 1:].strip()
    return None


_TUPLE_ASSIGN_RE = re.compile(r"^\((?P<lhs>[^()]*)\)\s*=\s*\((?P<rhs>[^()]*)\)$")
_ASSIGN_IN_EXPR = re.compile(r"\(\s*(?P<name>[A-Za-z_]\w*)\s*=(?!=)\s*")
_INCDEC_RE = re.compile(r"^(?P<name>[A-Za-z_]\w*)\s*(?P<op>\+\+|--)$")
_PRE_INCDEC_RE = re.compile(r"^(?P<op>\+\+|--)\s*(?P<name>[A-Za-z_]\w*)$")
_SIGNED_DECL_RE = re.compile(
    r"\bint(?:8|16|24|32|64|128|256)?\s+(?:memory\s+|storage\s+)?"
    r"(?P<name>[A-Za-z_]\w*)\s*[=;]")


def _hoist(cond: str) -> tuple[list[Assign], str, bool]:
    """``(z = x + y) >= x`` -> assigns ``z = x + y`` and the guard ``z >= x``.

    SafeMath writes its check this way in every version, so refusing the shape
    left every ``add``/``sub``/``mul`` unmodelled. Only a parenthesised plain
    assignment is hoisted; anything else leaves ``ok`` False and becomes a named
    gap rather than a guess.
    """
    assigns: list[Assign] = []
    rewritten = cond
    while True:
        match = _ASSIGN_IN_EXPR.search(rewritten)
        if match is None:
            break
        depth = 0
        end = None
        for i in range(match.start(), len(rewritten)):
            if rewritten[i] == "(":
                depth += 1
            elif rewritten[i] == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end is None:
            return [], cond, False
        expr = rewritten[match.end():end].strip()
        if "=" in expr or "," in expr:
            return [], cond, False
        name = match.group("name")
        assigns.append(Assign(name, expr))
        rewritten = rewritten[:match.start()] + name + rewritten[end + 1:]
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
                yul_steps = _yul_steps(block, known | _assigned(steps))
                steps.extend(yul_steps)
                known.update(_assigned(yul_steps))
            except YulUnsupported as exc:
                gaps.append(ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    f"inline-assembly-{exc.construct}", clean))
            continue
        if lowered.startswith("else"):
            rest = lowered[len("else"):].strip()
            if rest.startswith("{") and _block(rest) is not None:
                rest = _block(rest) or ""
            inner_steps, inner_result, inner_gaps = _parse_body(
                rest, path, _line_of(body, clean, start_line),
                known=known | _assigned(steps), wrap=wrap)
            if (inner_gaps or not inner_steps or not steps
                    or not isinstance(steps[-1], Branch)):
                gaps.extend(inner_gaps or [ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    "unreadable-else", clean)])
                continue
            previous = steps[-1]
            steps[-1] = Branch(previous.cond, previous.steps, previous.ret,
                               tuple(inner_steps), inner_result)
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
        parts = _if_parts(lowered)
        if parts is not None and not parts[1].startswith("{"):
            cond, rest = parts
            inner_steps, inner_result, inner_gaps = _parse_body(
                rest, path, _line_of(body, clean, start_line),
                known=known | _assigned(steps), wrap=wrap)
            if inner_gaps or not inner_steps:
                gaps.extend(inner_gaps or [ExtractionGap(
                    path, _line_of(body, clean, start_line),
                    "unreadable-conditional", clean)])
                continue
            steps.append(Branch(cond, tuple(inner_steps), inner_result))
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
        if re.match(r"^revert\b", lowered):
            # `revert CustomError(a, b);` (and a bare `revert;`) aborts the path
            # exactly as a failing guard does. Treating it as unreadable made
            # every function with a custom-error check UNMODELLED.
            steps.append(Guard("0"))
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
        match = _INCDEC_RE.match(lowered) or _PRE_INCDEC_RE.match(lowered)
        if match:
            delta = "1" if match.group("op") == "++" else "- 1"
            steps.append(Assign(match.group("name"),
                                f"({match.group('name')} + {delta})"))
            continue
        match = _TUPLE_ASSIGN_RE.match(lowered)
        if match:
            lhs = [item.strip() for item in match.group("lhs").split(",")]
            rhs = [item.strip() for item in match.group("rhs").split(",")]
            names = lhs + rhs
            if (len(lhs) == len(rhs)
                    and all(re.fullmatch(r"[A-Za-z_]\w*", name) for name in names)
                    and set(rhs) <= (set(lhs) | known)):
                # A swap is a temporary per target, so both writes see the
                # values from before the statement (``(a, b) = (b, a)``).
                for i, value in enumerate(rhs):
                    steps.append(Assign(f"__swap{i}", value))
                for i, name in enumerate(lhs):
                    steps.append(Assign(name, f"__swap{i}"))
                known.update(lhs)
                continue
            gaps.append(ExtractionGap(
                path, _line_of(body, clean, start_line),
                "unreadable-tuple-assignment", clean))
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
            names.update(_assigned(list(step.otherwise)))
    return names


_ENV_MEMBERS = {"msg", "block", "tx", "abi", "address", "type", "this", "super"}


def _base_type(declaration: str) -> str:
    """The bare type of a state declaration, or "" when it is not an integer scalar."""
    text = (declaration or "").strip()
    if not text or "=>" in text or "[" in text:
        return ""
    return text.replace("memory", " ").replace("storage", " ").split()[0]


def _expressions(steps, extra: tuple[str, ...] = ()) -> list[str]:
    """Every expression a step evaluates, including the arms of a branch."""
    out: list[str] = list(extra)
    for step in steps:
        if isinstance(step, Assign):
            out.append(step.expr)
        elif isinstance(step, Guard):
            out.extend([step.cond, step.ret])
        elif isinstance(step, Branch):
            out.extend([step.cond, step.ret, step.otherwise_ret])
            out.extend(_expressions(step.steps))
            out.extend(_expressions(step.otherwise))
        elif isinstance(step, Iterate):
            out.append(step.until)
            out.extend(assign.expr for assign in step.body)
    return [expr for expr in out if expr]


def _identifiers(node, out: set[str]) -> None:
    if isinstance(node, tuple):
        if node and node[0] == "id":
            out.add(node[1])
            return
        for item in node[1:]:
            _identifiers(item, out)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _identifiers(item, out)


def _audit(steps, known: set[str], path: str, line: int,
           extra: tuple[str, ...] = ()) -> list[ExtractionGap]:
    """Fail closed on a name the model cannot bind.

    An unbound identifier used to surface as a ``ModelError`` from ``run_math``
    -- a crash, not a verdict. It is a named gap at extraction now, so the
    function is reported unmodelled with the name that is missing.
    """
    gaps: list[ExtractionGap] = []
    bound = set(known) | _assigned(steps) | _ENV_MEMBERS
    seen: set[str] = set()
    for expr in _expressions(steps, extra):
        try:
            tree = _parse(expr)
        except Exception:  # noqa: BLE001 - an unreadable expression is a gap
            if expr not in seen:
                seen.add(expr)
                gaps.append(ExtractionGap(path, line, "unparseable-expression",
                                          expr))
            continue
        names: set[str] = set()
        _identifiers(tree, names)
        for name in sorted(names - bound - seen):
            seen.add(name)
            gaps.append(ExtractionGap(path, line, "unbound-identifier", name))
    return gaps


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


def _signed_grid(constants: dict[str, int]) -> tuple[int, ...]:
    """The adversarial corners for a signed input: both signs, both edges.

    A signed division truncates *toward zero*, which rounds **up** for a negative
    quotient -- the bug an unsigned sweep cannot see because it never produces a
    negative. The negative corners are what reach it.
    """
    values = {-10 ** 18, -10 ** 6, -3, -2, -1, 0, 1, 2, 3, 10 ** 6, 10 ** 18}
    for constant in list(constants.values())[:2]:
        if 0 < constant <= UINT_MAX:
            values.update({-constant, constant - 1, constant, constant + 1})
    return tuple(sorted(values))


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


def _constant_value(raw: str, known: dict[str, int]) -> Optional[int]:
    """A literal, or a small expression over constants already read.

    TickMath writes ``MAX_TICK = -MIN_TICK`` and every protocol writes
    ``WAD = 10 ** 18``; a literal-only reader leaves both unbound, and a guard
    that reads one then fails at run time instead of being modelled.
    """
    value = _literal(raw)
    if value is not None:
        return value
    if not re.fullmatch(r"[-+*/%() \w]+", raw.strip()):
        return None
    try:
        from .expr import INT, Evaluator
        return Evaluator(mode=INT, constants=known).evaluate(_parse(raw), {})
    except Exception:  # noqa: BLE001 - an unresolvable constant is simply absent
        return None


def _without_bodies(text: str, bodies: list[str]) -> str:
    """The file with every function body removed, so a local is never a constant."""
    for body in bodies:
        if body.strip():
            text = text.replace(body, "", 1)
    return text


def _constants(text: str, extra: Optional[dict[str, int]] = None) -> dict[str, int]:
    out: dict[str, int] = dict(extra or {})
    for _ in range(3):
        # A constant defined over another one resolves once its base is known.
        before = dict(out)
        for match in _CONST_RE.finditer(text):
            value = _constant_value(match.group("value"), out)
            if value is not None:
                out.setdefault(match.group("name"), value)
        # A state variable with a literal initialiser is part of the deployed
        # state (``totalAssets = 1e18 + 1``), and a function reads it without
        # declaring it.
        for match in _STATE_LITERAL_RE.finditer(text):
            value = _constant_value(match.group("value"), out)
            if value is not None:
                out.setdefault(match.group("name"), value)
        if out == before:
            break
    return out


def _state_read_functions(surface, function: str, known: set[str],
                          constants: dict[str, int]) -> list[str]:
    """Zero-argument functions whose value the model cannot compute.

    ``totalAssets()`` returning ``asset.balanceOf(address(this))`` is a live state
    read: its value is whatever the deployment holds, not an expression the model
    can evaluate. It is swept as an input under its own name. A function the model
    *can* inline (``ceilDiv(x, y)``) is left as a helper, so a declared rounding
    stays a rounding instead of becoming an input nobody asserted.
    """
    out: list[str] = []
    vocabulary = set(known) | set(constants) | _ENV_MEMBERS
    for other in getattr(surface, "functions", ()) or ():
        if other.name == function or other.params or other.declaration_only:
            continue
        body = _strip(other.body or "").strip()
        match = re.fullmatch(r"\s*\{?\s*return\s+(?P<expr>[^;]+);\s*\}?\s*", body, re.S)
        if not match:
            continue
        try:
            names: set[str] = set()
            _identifiers(_parse(match.group("expr")), names)
        except Exception:  # noqa: BLE001 -- unreadable is exactly the case to sweep
            out.append(other.name)
            continue
        if names - vocabulary:
            out.append(other.name)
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


_IMPORT_RE = re.compile(
    r"import\s*(?:\{[^}]*\}\s*from\s*)?[\"'](?P<path>[^\"']+)[\"']")


def _imported_constants(source: Path, text: str) -> list[tuple[str, int]]:
    """File-level integer constants declared by a file this one imports."""
    found: list[tuple[str, int]] = []
    for match in _IMPORT_RE.finditer(text):
        relative = match.group("path")
        if not relative.startswith("."):
            continue
        candidate = (source.parent / relative).resolve()
        if not candidate.is_file():
            continue
        try:
            imported = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        table = _constants(imported)
        found.extend(sorted(table.items()))
    return found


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
    bodies = [candidate.body for surface in surfaces
              for candidate in surface.functions if candidate.body]
    constants_table = _constants(_without_bodies(text, bodies), constants)
    # A constant this file *imports* is as readable as one it declares: a
    # protocol keeps `WAD` in its own MathConstants.sol, and an unresolved name
    # made every function that scales by it unmodelled.
    for imported in _imported_constants(source, text):
        constants_table.setdefault(imported[0], imported[1])
    # A name a function declares locally is never a constant, even when the
    # body text did not strip cleanly: a frozen local would be a silent model.
    locals_declared: set[str] = set()
    for body in bodies:
        for line in body.splitlines():
            match = (_DECL_RE.match(line.strip())
                     or _DECL_BARE_RE.match(line.strip()))
            if match and match.group("type") in _INT_TYPES:
                locals_declared.add(match.group("name"))
    for name in locals_declared - set(constants or {}):
        constants_table.pop(name, None)
    sweep = dict(params or {})
    signed_params = tuple(
        name for declaration, name in zip(
            fn.params, [d.replace("memory", " ").split()[-1] for d in fn.params])
        if re.fullmatch(r"int(?:8|16|24|32|64|128|256)?",
                        declaration.replace("memory", " ").split()[0]))
    # The model has one arithmetic domain. It is signed only when *every* integer
    # the function touches is ``int``: a mixed uint/int body would be judged with
    # the wrong wrap and the wrong shift, so it keeps the unsigned domain and the
    # signed names are printed as a declared limit.
    integer_types = {
        declaration.replace("memory", " ").split()[0]
        for declaration in fn.params if declaration.split()}
    integer_types.update(
        match.group("type") for match in _DECL_RE.finditer(fn.body or "")
        if match.group("type") in _INT_TYPES)
    signed_model = bool(integer_types) and all(
        _base_type(typ).startswith("int") for typ in integer_types)
    derived = tuple(name for name in declared if not sweep.get(name))
    if derived:
        grid = _default_grid(constants_table)
        for name in derived:
            sweep[name] = (_signed_grid(constants_table)
                           if signed_model and name in signed_params else grid)
    known = set(declared) | set(constants_table) | {
        decl.split()[-1] for decl in fn.returns if decl.split()}
    # A zero-argument function the arithmetic model cannot inline is a live state
    # read -- ``totalAssets()`` over a token balance is the common one. The caller
    # cannot see its value, so it joins the sweep under its own name instead of
    # resolving to a helper that raises at run time (a crash, not a verdict).
    body = _normalise_library_calls(fn.body or "")
    state_reads = _state_read_functions(chosen, function, known, constants_table)
    for name in state_reads:
        body = re.sub(rf"\b{re.escape(name)}\s*\(\s*\)", name, body)
        known.add(name)
    signed_locals = tuple(
        match.group("name") for match in _SIGNED_DECL_RE.finditer(fn.body or ""))
    steps, result, gaps = _parse_body(body, str(source), fn.line,
                                      known=known, wrap=wrap)
    returned = [decl.split()[-1] for decl in fn.returns if decl.split()]
    if not result and not any(isinstance(s, Guard) and s.ret for s in steps):
        # A named return (``returns (uint256 z)``) assigns the variable and never
        # writes ``return``; that is how every SafeMath function is spelled.
        assigned = _assigned(steps)
        named = [name for name in returned if name in assigned]
        if len(named) == 1:
            result = named[0]
        else:
            gaps.append(ExtractionGap(str(source), fn.line, "no-return",
                                      "the function has no readable return"))
    # Solidity zero-initialises a named return variable, so a body that reads it
    # before writing (``z := add(z, i)`` in Yul) starts from zero.
    seeds = [Assign(name, "0") for name in returned if name not in declared]
    if seeds:
        steps = seeds + steps
    # A state variable the body *reads* is a deployment input, not an unknown.
    # The numeric defect usually lives in the ratio between it and the argument
    # (``assets * totalSupply / totalAssets``), and assuming a value would invent
    # one, so it joins the sweep and the result names it as derived state.
    state_ints = {name: typ for name, typ in getattr(chosen, "state_types", ()) or ()
                  if _base_type(typ) in _INT_TYPES}
    state_inputs: list[str] = [name for name in state_reads
                               if not sweep.get(name)]
    for name in state_inputs:
        sweep[name] = (_signed_grid(constants_table)
                       if signed_model and _base_type(state_ints.get(name, ""))
                       .startswith("int") else _default_grid(constants_table))
    # The result is an expression too: a name the model cannot bind there used to
    # pass extraction and raise at run time, which is a crash, not a verdict.
    for gap in _audit(steps, known | set(constants_table) | set(returned),
                      str(source), fn.line, extra=(result or "",)):
        if gap.construct == "unbound-identifier" and gap.statement in state_ints:
            name = gap.statement
            state_inputs.append(name)
            if not sweep.get(name):
                sweep[name] = _default_grid(constants_table)
            continue
        gaps.append(gap)
    if gaps:
        return SourceModel(None, tuple(gaps), chosen.name, function,
                           reason=gaps[0].label(),
                           signed_params=signed_params,
                           signed_locals=signed_locals)
    model = MathModel(
        name=f"{chosen.name}.{function}",
        params=tuple(MathParam(name, tuple(sweep[name]))
                     for name in tuple(declared) + tuple(state_inputs)),
        constants=constants_table,
        steps=tuple(steps), result=result, invariants=tuple(invariants),
        helpers={name: helper for name, helper in _helpers(chosen).items()
                 if name not in state_reads},
        provenance=(f"{path}:{fn.line} {chosen.name}.{function}"
                    + (f"; derived grid for {', '.join(derived)}" if derived else "")
                    + (f"; state swept as input: {', '.join(state_inputs)}"
                       if state_inputs else "")
                    + ("; signed arithmetic (two's complement)"
                       if signed_model else "")),
        wrap=wrap, signed=signed_model)
    return SourceModel(model, (), chosen.name, function,
                       derived_params=tuple(derived) + tuple(state_inputs),
                       signed_params=signed_params, signed_locals=signed_locals)
