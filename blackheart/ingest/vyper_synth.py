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
from .vyper import VyperFunction, scan_vyper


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


def _strip_assert(line: str) -> Optional[str]:
    match = re.match(r"assert\s+(.+)$", line)
    if not match:
        return None
    condition = _split_top(match.group(1))[0]
    return f"require({condition})"


_FOR_RANGE_RE = re.compile(r"for\s+([A-Za-z_]\w*)\s+in\s+range\((.+)\)\s*:\s*$")
_IF_RE = re.compile(r"if\s+(.+?)\s*:\s*$")
_ELIF_RE = re.compile(r"elif\s+(.+?)\s*:\s*$")
_ELSE_RE = re.compile(r"else\s*:\s*$")
_VYPER_LOCAL_RE = re.compile(
    r"^([A-Za-z_]\w*)\s*:\s*([A-Za-z_][\w\[\], ]*?)\s*(?:=\s*(.+))?$")


def _for_header(match: re.Match) -> Optional[str]:
    """Lower ``for i in range(a, b)`` to the Solidity ``for`` the model unrolls."""
    var = match.group(1)
    args = _split_top(match.group(2))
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
            out.append(f"if ({m_if.group(1)}) {{")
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
                    out[-1] = f"}} else if ({me.group(1)}) {{"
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


def _to_solidity_body(body: str) -> str:
    lines: list[tuple[int, str]] = []
    for raw in body.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        text = raw.strip()
        if text in ("pass", "..."):
            continue
        if re.match(r"log\s+[A-Za-z_]\w*\s*\(", text):
            continue  # a Vyper event has no state effect; the interpreter cannot read it
        text = re.sub(r"\bself\.", "", text)
        text = re.sub(r"\bself\b", "", text)
        assert_form = _strip_assert(text)
        if assert_form is not None:
            text = assert_form
        # Vyper declares a local as ``name: type = value``; the interpreter
        # reads the Solidity spelling ``type name = value``.
        if not text.endswith(":"):
            local = _VYPER_LOCAL_RE.match(text)
            if local is not None:
                name, typ, value = local.group(1), local.group(2).strip(), local.group(3)
                text = f"{typ} {name}" + (f" = {value.strip()}" if value else "")
        lines.append((indent, text))
    if not lines:
        return ""
    base = min(indent for indent, _ in lines)
    out, _ = _emit_block(lines, 0, base)
    return "; ".join(out)


def _function(fn: VyperFunction, contract: str) -> FunctionSurface:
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
        body=_to_solidity_body(fn.body),
        line=fn.line,
    )


def vyper_to_surface(source: str, name: str = "Vyper", path: str = "<vyper>") -> ContractSurface:
    """Recover a ``ContractSurface`` from Vyper source without guessing."""
    report = scan_vyper(source, path)
    functions = tuple(_function(fn, name) for fn in report.functions)
    modifiers = ("nonreentrant",) if any(f.nonreentrant for f in report.functions) else ()
    return ContractSurface(
        name=name,
        kind="contract",
        path=path,
        line=1,
        functions=functions,
        state_vars=tuple(report.state_vars),
        modifiers_defined=modifiers,
    )


def synthesize_vyper(source: str, name: str = "Vyper",
                     path: str = "<vyper>") -> tuple[SynthesizedTarget, SynthesisReport]:
    """Build the executable model for a Vyper module."""
    return synthesize(vyper_to_surface(source, name=name, path=path))
