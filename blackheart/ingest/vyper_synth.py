"""Turn a Vyper module into the same executable model Solidity uses.

The scanner in :mod:`blackheart.ingest.vyper` recovers the surface; this module
translates that surface into the Solidity-shaped ``ContractSurface`` the existing
interpreter already understands, then reuses :func:`synthesize` unchanged. That
keeps one model, one certifier and one value engine for both languages.

Translation is deliberately literal: ``self.x`` becomes ``x``, ``assert c`` becomes
``require(c)``, and anything the interpreter cannot read (a ``for`` loop, a raw
call, ``raise``) stays in the body and marks the operation *unmodelled*. No
Vyper construct is silently treated as a no-op.
"""

from __future__ import annotations

import re
from typing import Optional

from .solidity import ContractSurface, FunctionSurface
from .synthesize import SynthesisReport, SynthesizedTarget, synthesize
from .vyper import VyperFunction, scan_vyper, strip_vyper_noise


def _split_top(text: str, sep: str = ",") -> list[str]:
    out: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == sep and depth == 0:
            out.append("".join(current))
            current = []
            continue
        current.append(char)
    if current:
        out.append("".join(current))
    return [part.strip() for part in out if part.strip()]


def _solidity_params(raw: str) -> tuple[str, ...]:
    params: list[str] = []
    for part in _split_top(raw):
        if ":" in part:
            name, typ = part.split(":", 1)
            params.append(f"{typ.strip()} {name.strip()}")
        else:
            params.append(part)
    return tuple(params)


def _find_bracket(text: str, start: int) -> int:
    """Index of the ``]`` that closes the ``[`` at ``start`` (nested aware)."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "[":
            depth += 1
        elif text[i] == "]":
            depth -= 1
            if depth == 0:
                return i
    return -1


_IN_EXPR_RE = re.compile(r"(?P<lhs>[A-Za-z_][\w.\[\]]*)\s+(?P<neg>not\s+)?in\s+\[")


def _expand_in_list(text: str) -> str:
    """Lower every ``x in [a, b]`` / ``x not in [a, b]`` to equality chains.

    Vyper uses the membership form for authorization (``msg.sender in [admin,
    emergency_admin]``), so an unexpanded one loses the guard. The list may hold
    an indexed expression (``gauge_manager[_gauge]``), so the closing bracket is
    matched by depth, not by the first ``]``.
    """
    pos = 0
    while True:
        match = _IN_EXPR_RE.search(text, pos)
        if match is None:
            return text
        # ``for x in [a, b]`` is a loop, not a membership test.
        if text[max(0, match.start() - 6):match.start()].strip().endswith("for"):
            pos = match.end()
            continue
        close = _find_bracket(text, match.end() - 1)
        if close < 0:
            return text
        items = _split_top(text[match.end():close])
        if not items:
            pos = match.end()
            continue
        lhs = match.group("lhs")
        negated = bool(match.group("neg"))
        joiner = " and " if negated else " or "
        op = "!=" if negated else "=="
        replacement = "(" + joiner.join(f"{lhs} {op} {item}" for item in items) + ")"
        text = text[:match.start()] + replacement + text[close + 1:]
        pos = match.start() + len(replacement)



_NOT_IN = "\x00not_in\x00"


def _bool_ops(text: str) -> str:
    """Vyper boolean operators -> the Solidity spelling the model parses.

    ``not in`` is protected first: lowering ``not`` alone turned ``x not in
    admin_list`` into ``x ! in admin_list``, an expression the model then read as
    something else instead of the honest "unmodelled".
    """
    text = re.sub(r"\bnot\s+in\b", _NOT_IN, text)
    text = re.sub(r"\band\b", "&&", text)
    text = re.sub(r"\bor\b", "||", text)
    text = re.sub(r"\bnot\b", "!", text)
    return text.replace(_NOT_IN, "not in")


def _strip_assert(line: str) -> Optional[str]:
    match = re.match(r"assert\s+(.+)$", line)
    if not match:
        return None
    condition = _split_top(match.group(1))[0]
    return f"require({_bool_ops(_expand_in_list(condition))})"


_UNSAFE_RE = re.compile(r"\bunsafe_(add|sub|mul|div)\(")
_UNSAFE_OP = {"add": "+", "sub": "-", "mul": "*", "div": "/"}


def _rewrite_unsafe(text: str) -> str:
    """Lower ``unsafe_add(a, b)`` and friends to the operator the model reads.

    ``unsafe_*`` wraps instead of reverting; the model reads the operator as a
    bounded arithmetic step and records the op as modelled, not as proof the
    wrap path is exact.
    """
    while True:
        match = _UNSAFE_RE.search(text)
        if match is None:
            return text
        open_idx = match.end() - 1
        depth, i = 0, open_idx
        while i < len(text):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if i >= len(text):
            return text
        args = _split_top(text[open_idx + 1:i])
        if len(args) != 2:
            return text
        op = _UNSAFE_OP[match.group(1)]
        text = text[:match.start()] + f"({args[0]} {op} {args[1]})" + text[i + 1:]


#: Vyper's built-in constants. They are values, not identifiers the model can
#: resolve, and leaving them unresolved turned ``require(x != ZERO_ADDRESS)`` --
#: a real zero-address guard -- into a statement the model could not read.
_VYPER_CONSTANTS: dict[str, str] = {
    "ZERO_ADDRESS": "address(0)",
    "EMPTY_BYTES32": "0x" + "00" * 32,
    "MAX_UINT256": str(2**256 - 1),
    "MAX_INT256": str(2**255 - 1),
    "MIN_INT256": str(-(2**255)),
    "MAX_UINT128": str(2**128 - 1),
    "MAX_INT128": str(2**127 - 1),
    "MIN_INT128": str(-(2**127)),
    "MAX_UINT8": "255",
    "MAX_INT8": "127",
    "MIN_INT8": "-128",
}


def _lower_builtins(text: str) -> str:
    text = re.sub(r"\bempty\(\s*address\s*\)", "address(0)", text)
    text = re.sub(r"\bempty\([^()]*\)", "0", text)
    text = re.sub(r"\bmax_value\(\s*uint256\s*\)", str(2**256 - 1), text)
    for name, value in _VYPER_CONSTANTS.items():
        text = re.sub(rf"(?<!\.)\b{name}\b", value, text)
    return _rewrite_unsafe(text)


def _wrap_tuple_target(text: str) -> str:
    """``a, b = expr`` -> ``(a, b) = expr`` so the model binds both returns."""
    depth = 0
    for i, char in enumerate(text):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "=" and depth == 0:
            if (i and text[i - 1] in "=!<>") or (i + 1 < len(text) and text[i + 1] == "="):
                continue
            lhs, rhs = text[:i].strip(), text[i + 1:].strip()
            if "," in lhs and "[" not in lhs and "(" not in lhs:
                return f"({lhs}) = {rhs}"
            return text
    return text


_FOR_RANGE_RE = re.compile(r"for\s+([A-Za-z_]\w*)\s+in\s+range\((.+)\)\s*:\s*$")
_IF_RE = re.compile(r"if\s+(.+?)\s*:\s*$")
_ELIF_RE = re.compile(r"elif\s+(.+?)\s*:\s*$")
_ELSE_RE = re.compile(r"else\s*:\s*$")
_VYPER_LOCAL_RE = re.compile(
    r"^([A-Za-z_]\w*)\s*:\s*([A-Za-z_][\w\[\], ]*?)\s*(?:=\s*(.+))?$")


#: Vyper's ``range(n, bound=N)`` keyword. ``bound`` is the compiler's *upper
#: bound* on the iteration count, not part of the range value: kept verbatim it
#: produced the header ``i < bound=8``, which no reader could parse, so every
#: iteration of every bounded Curve loop became a phantom gap.
_RANGE_BOUND_RE = re.compile(r"\bbound\s*=\s*(.+)$")


def _for_header(match: re.Match) -> Optional[str]:
    """Lower ``for i in range(a, b)`` to the Solidity ``for`` the model unrolls.

    ``range(a, bound=N)`` iterates from ``a`` to the loop's real upper bound,
    which Vyper guarantees is at most ``N``. The header is built from ``N``, so
    the model may run iterations the source would not -- an over-approximation
    in the direction that cannot hide a bug (the unroll is already a declared
    over-approximation of a guarded loop).
    """
    var = match.group(1)
    args = _split_top(match.group(2))
    if args:
        bound_match = _RANGE_BOUND_RE.search(args[-1])
        if bound_match:
            bound_value = bound_match.group(1).strip()
            args = [bound_value] if len(args) == 1 else [args[0], bound_value]
    if len(args) == 1:
        lo, hi = "0", args[0]
    elif len(args) == 2:
        lo, hi = args[0], args[1]
    else:
        return None
    return f"for (uint256 {var} = {lo}; {var} < {hi}; {var}++) {{"


def _emit_block(lines: list[tuple[int, str]], i: int, indent: int) -> tuple[list[str], int]:
    """Emit one indented Vyper block as Solidity-shaped ``{ }`` statements."""
    out: list[str] = []
    while i < len(lines):
        ind, text = lines[i]
        if ind < indent:
            break
        if ind > indent:
            i += 1
            continue
        m_for = _FOR_RANGE_RE.match(text)
        m_if = _IF_RE.match(text)
        m_elif = _ELIF_RE.match(text)
        m_else = _ELSE_RE.match(text)
        if m_for:
            header = _for_header(m_for)
            if header is None:
                out.append(text)
                i += 1
                continue
            out.append(header)
            i += 1
            child = lines[i][0] if i < len(lines) else None
            if child is not None and child > ind:
                body, i = _emit_block(lines, i, child)
                out.extend(body)
            out.append("}")
        elif m_if:
            out.append(f"if ({_expand_in_list(m_if.group(1))}) {{")
            i += 1
            child = lines[i][0] if i < len(lines) else None
            if child is not None and child > ind:
                body, i = _emit_block(lines, i, child)
                out.extend(body)
            out.append("}")
            # Chain elif/else at the same indent by merging the closing brace,
            # so ``if``/``elif``/``else`` becomes ``if (c) { } else if ... { }``.
            while i < len(lines) and lines[i][0] == ind:
                t = lines[i][1]
                me = _ELIF_RE.match(t)
                mel = _ELSE_RE.match(t)
                if me:
                    out[-1] = f"}} else if ({_expand_in_list(me.group(1))}) {{"
                    i += 1
                    child = lines[i][0] if i < len(lines) else None
                    if child is not None and child > ind:
                        body, i = _emit_block(lines, i, child)
                        out.extend(body)
                    out.append("}")
                elif mel:
                    out[-1] = "} else {"
                    i += 1
                    child = lines[i][0] if i < len(lines) else None
                    if child is not None and child > ind:
                        body, i = _emit_block(lines, i, child)
                        out.extend(body)
                    out.append("}")
                else:
                    break
        elif m_elif or m_else:
            out.append(text)
            i += 1
        else:
            out.append(text)
            i += 1
    return out, i


def _logical_lines(source: str) -> list[str]:
    """Join physical lines whose brackets are unbalanced (a multi-line call)."""
    raw = source.splitlines()
    out: list[str] = []
    i = 0
    while i < len(raw):
        line = raw[i]
        if not line.strip():
            out.append(line)
            i += 1
            continue
        indent = len(line) - len(line.lstrip())
        text = line.strip()
        while i + 1 < len(raw) and (text.count("(") != text.count(")")
                                    or text.count("[") != text.count("]")):
            i += 1
            text += " " + raw[i].strip()
        text = re.sub(r",\s*\)", ")", text)
        out.append(" " * indent + text)
        i += 1
    return out


def _unwrap_decl(decl: str) -> str:
    """``public(immutable(uint256))`` -> ``uint256``; ``uint256`` unchanged."""
    text = decl.strip()
    for _ in range(4):
        match = re.fullmatch(r"(?:public|immutable|constant)\s*\((.+)\)", text)
        if not match:
            break
        text = match.group(1).strip()
    return text


def _normalize_type(typ: str) -> str:
    """``DynArray[uint256, N]`` -> ``uint256[]`` so the local-decl regex reads it."""
    match = re.match(r"DynArray\[\s*([A-Za-z_]\w*)\s*,", typ.strip())
    if match:
        return f"{match.group(1)}[]"
    return typ.strip()


_CONSTANT_DECL_RE = re.compile(
    r"^([A-Za-z_]\w*)\s*:\s*constant\s*\([^)]*\)\s*=\s*(.+?)\s*$")


#: An integer-only expression, with Vyper's ``**`` power and its ``/`` (which is
#: integer division on integers -- evaluating it as Python's float division
#: would invent a fraction for a compile-time constant).
_INT_EXPR_RE = re.compile(r"[\d\s+\-*/%()]+")


def _constant_values(source: str) -> dict[str, str]:
    """True ``NAME: constant(T) = <expr>`` values, evaluated to literals.

    A Vyper ``constant`` is compile-time, unlike an ``immutable`` (deployment
    time). Substituting its literal lets an expression like ``x * PRECISION``
    model instead of failing closed on an unresolved identifier.

    Resolved in dependency order, because constants are routinely written in
    terms of each other (``MAX_ALL_COINS = MAX_COINS + 1``) and a one-pass
    reader left every dependent name unresolved. A value that is still not an
    integer expression after substitution is kept verbatim only when it is a
    literal (an address or ``bytes32``); anything else is dropped, never
    guessed.
    """
    raw: dict[str, str] = {}
    for line in strip_vyper_noise(source).splitlines():
        match = _CONSTANT_DECL_RE.match(line.strip())
        if match:
            raw[match.group(1)] = match.group(2).strip()
    values: dict[str, str] = {}
    for _ in range(len(raw) + 1):
        progressed = False
        for name, expr in raw.items():
            if name in values:
                continue
            resolved = expr
            for known, known_value in values.items():
                resolved = re.sub(rf"(?<!\.)\b{known}\b", known_value, resolved)
            if re.fullmatch(r"0x[0-9a-fA-F]+|b\"[^\"]*\"|b'[^']*'", resolved):
                values[name] = resolved
                progressed = True
                continue
            if not _INT_EXPR_RE.fullmatch(resolved) or len(resolved) > 200:
                continue
            try:
                value = eval(  # noqa: S307 - integer-only, no builtins
                    re.sub(r"(?<!/)/(?!/)", "//", resolved), {"__builtins__": {}})
            except Exception:
                continue
            # A constant is read from untrusted source: a tower like
            # ``2 ** 2 ** 64`` would hang the reader, so a value that large is
            # left unresolved (a named gap) instead of computed.
            if isinstance(value, int) and value.bit_length() <= 1024:
                values[name] = str(value)
                progressed = True
        if not progressed:
            break
    return values


def _to_solidity_body(body: str, constants: Optional[dict[str, str]] = None,
                      state_rename: Optional[dict[str, str]] = None) -> str:
    lines: list[tuple[int, str]] = []
    for raw in _logical_lines(body):
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        text = raw.strip()
        if constants:
            for cname, cvalue in constants.items():
                # ``(?<!\.)`` keeps a struct field named like a constant
                # (``pool.FEE_DENOMINATOR``) from becoming ``pool.100``.
                text = re.sub(rf"(?<!\.)\b{re.escape(cname)}\b", cvalue, text)
        if text in ("pass", "..."):
            continue
        if re.match(r"log\s+[A-Za-z_][\w.]*\s*\(", text):
            continue  # a Vyper event (``log Foo(...)`` or ``log IFoo.Foo(...)``) has no state effect
        if state_rename:
            for old, new in state_rename.items():
                text = re.sub(rf"\bself\.{re.escape(old)}\b", new, text)
        text = re.sub(r"\bself\.", "", text)
        # A bare ``self`` in Vyper is the contract address (``address(this)``);
        # it must not be erased, or a ``x not in [self, ...]`` guard loses a check.
        text = re.sub(r"\bself\b", "address(this)", text)
        text = _lower_builtins(text)
        # ``staticcall``/``extcall`` say how Vyper calls, not what the callee
        # does; the model treats both as the call itself.
        text = re.sub(r"\b(?:staticcall|extcall)\s+", "", text)
        text = re.sub(r"\bTrue\b", "true", text)
        text = re.sub(r"\bFalse\b", "false", text)
        text = _expand_in_list(text)
        text = _bool_ops(text)
        # Vyper's ``default_return_value=True`` is a call hint for tokens that
        # return no data; it is not an argument the call takes.
        text = re.sub(r",\s*default_return_value\s*=\s*[^,)]*", "", text)
        assert_form = _strip_assert(text)
        if assert_form is not None:
            text = assert_form
        # Vyper declares a local as ``name: type = value``; the interpreter
        # reads the Solidity spelling ``type name = value``.
        if not text.endswith(":"):
            local = _VYPER_LOCAL_RE.match(text)
            if local is not None:
                name, typ, value = local.group(1), _normalize_type(local.group(2)), local.group(3)
                text = f"{typ} {name}" + (f" = {value.strip()}" if value else "")
            else:
                text = _wrap_tuple_target(text)
        lines.append((indent, text))
    if not lines:
        return ""
    base = min(indent for indent, _ in lines)
    out, _ = _emit_block(lines, 0, base)
    return "; ".join(out)


def _function(fn: VyperFunction, contract: str,
              constants: Optional[dict[str, str]] = None,
              state_rename: Optional[dict[str, str]] = None) -> FunctionSurface:
    decorators = set(fn.decorators)
    visibility = "external" if fn.external else "internal"
    if "@view" in decorators or "@pure" in decorators:
        mutability = "view"
    elif "@payable" in decorators:
        mutability = "payable"
    else:
        mutability = "nonpayable"
    modifiers = ("nonreentrant",) if fn.nonreentrant else ()
    params = _solidity_params(fn.params)
    return FunctionSurface(
        contract=contract,
        name=fn.name,
        signature=f"{fn.name}({', '.join(params)})",
        visibility=visibility,
        mutability=mutability,
        modifiers=modifiers,
        params=params,
        body=_to_solidity_body(fn.body, constants, state_rename),
        line=fn.line,
        # A Vyper ``__init__`` runs at deployment, never for a later caller, so
        # it is not an attacker entry. Modelling it as one let an unprivileged
        # actor "call" the constructor and take the admin slot.
        is_constructor=(fn.name == "__init__"),
    )


def vyper_to_surface(source: str, name: str = "Vyper", path: str = "<vyper>") -> ContractSurface:
    """Recover a ``ContractSurface`` from Vyper source without guessing."""
    report = scan_vyper(source, path)
    constants = _constant_values(source)
    state_vars = list(report.state_vars)
    # ``implements: ERC20`` supplies totalSupply/balanceOf/allowance without a
    # declaration in this file. Without the supply scalar the conservation
    # invariant has nothing to pair, so the pool reads as "nothing to check".
    if re.search(r"^\s*implements\s*:\s*ERC20", source, re.M):
        for inherited in ("totalSupply", "balanceOf", "allowance"):
            if inherited not in state_vars:
                state_vars.append(inherited)
    # ``self.x`` becomes a bare ``x``. When a parameter is also named ``x``
    # (``def set_admin(admin: address): self.admin = admin``), the guard
    # ``msg.sender == self.admin`` would then read the *argument*, and an
    # unprivileged caller could satisfy it. Rename the state slot so the two
    # stay distinct; the slot is one name for the whole contract.
    param_names = {part.split()[-1]
                   for fn in report.functions
                   for part in _solidity_params(fn.params) if part.split()}
    state_rename = {n: f"{n}__state" for n in sorted(set(state_vars) & param_names)}
    functions = tuple(_function(fn, name, constants, state_rename)
                      for fn in report.functions)
    modifiers = ("nonreentrant",) if any(f.nonreentrant for f in report.functions) else ()
    state_vars = [state_rename.get(var, var) for var in state_vars]
    # The declaration text carries the type and the modifiers:
    # ``N_COINS: public(immutable(uint256))``. Keeping only the name threw both
    # away, so ``synthesize`` guessed at mappings and read every immutable as 0.
    state_types: list[tuple[str, str]] = []
    immutables: list[str] = []
    for var, decl in report.state_vars.items():
        renamed = state_rename.get(var, var)
        typ = _unwrap_decl(decl)
        state_types.append((renamed, typ))
        if "immutable" in decl:
            immutables.append(renamed)
    return ContractSurface(
        name=name,
        kind="contract",
        path=path,
        line=1,
        functions=functions,
        state_vars=tuple(state_vars),
        state_types=tuple(state_types),
        immutables=tuple(immutables),
        modifiers_defined=modifiers,
    )


def synthesize_vyper(source: str, name: str = "Vyper",
                     path: str = "<vyper>") -> tuple[SynthesizedTarget, SynthesisReport]:
    """Build the executable model for a Vyper module."""
    return synthesize(vyper_to_surface(source, name=name, path=path))
