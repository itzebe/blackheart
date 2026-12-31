"""Solidity source ingestion.

Turns a real repository into a machine-derived attack surface so a mission
starts from code instead of a hand-transcribed interface. This is a
lexer-grade scanner, not a compiler: it strips comments and string literals
while preserving byte offsets (so every finding keeps a real ``file:line``),
then walks contract and function blocks by brace matching.

It deliberately claims less than a parser: it can be fooled by exotic syntax.
That is why every downstream flag is a *lead* with its evidence attached, never
a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterator

VISIBILITIES = frozenset({"public", "external", "internal", "private"})
MUTABILITIES = frozenset({"view", "pure", "payable", "nonpayable", "constant"})
_HEADER_NOISE = frozenset(
    {"virtual", "override", "returns", "memory", "calldata", "storage", "indexed"}
)

_CONTRACT_RE = re.compile(
    r"\b(abstract\s+contract|contract|library|interface)\s+([A-Za-z_]\w*)"
    r"([^{;]*)\{"
)
_FUNCTION_RE = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")
#: ``receive()``/``fallback()`` and ``constructor()`` are keywords, not
#: ``function`` declarations. A 0.5+ constructor has no name, so without it the
#: scanner never saw the deployed state's initial values.
_SPECIAL_FUNCTION_RE = re.compile(
    r"\b(receive|fallback|constructor)\s*(?P<paren>\()")
#: A pre-0.6 fallback has no name: ``function () public payable { ... }``.
_UNNAMED_FALLBACK_RE = re.compile(r"\bfunction\s*(?P<paren>\()\s*\)")
#: ``modifier m() virtual {`` and ``modifier m() override(A) {`` are the OZ/EVC
#: spelling: requiring the brace immediately after the parameter list dropped
#: every one of them, so an inherited guard modifier read as "not declared".
_MODIFIER_RE = re.compile(
    r"\bmodifier\s+(?P<name>[A-Za-z_]\w*)\s*(?:\((?P<params>[^)]*)\))?"
    r"(?:\s+(?:virtual|override(?:\s*\([^)]*\))?))*\s*\{")
_STATE_RE = re.compile(
    r"((?:mapping\s*\([^;]*\)|[A-Za-z_][\w\.\[\]]*))\s+"
    r"(?:(?:public|private|internal|external|constant|immutable|override|virtual|transient)\s+)*"
    r"([A-Za-z_]\w*)\s*(?:=[^;]*)?;"
)
#: A state declaration that carries an initialiser, which is part of the
#: contract's deployed state: ``uint256 public rate = 1e18;``. Ignoring it left
#: every such scalar at zero, so a settlement divided by a zero rate and reverted
#: -- a false clean.
_STATE_INIT_RE = re.compile(
    r"(?:(?:mapping\s*\([^;]*\)|[A-Za-z_][\w\.\[\]]*))\s+"
    r"(?:(?:public|private|internal|external|constant|immutable|override|virtual|transient)\s+)*"
    r"([A-Za-z_]\w*)\s*=\s*([^;]+);"
)
_STRUCT_RE = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s*\{")
#: A ``constant`` declared outside every contract (``uint256 constant PRECISION
#: = 1e18;``). Solidity allows it at file scope and an importer reads it by
#: name, so the file that *uses* it never declares it. Anchored at the start of
#: a line so a local declaration inside a body is not mistaken for one.
_FILE_CONST_RE = re.compile(
    r"^[ \t]*(?:uint\d*|int\d*|address|bool|bytes\d*|string)\s+"
    r"(?:(?:public|private|internal)\s+)?constant\s+"
    r"([A-Za-z_]\w*)\s*=\s*([^;]+);",
    re.MULTILINE)
_EVENT_RE = re.compile(r"\bevent\s+([A-Za-z_]\w*)\s*\(")
_STATE_SKIP = frozenset(
    {"event", "error", "using", "import", "pragma", "function", "modifier",
     "constructor", "struct", "enum", "type", "return", "emit", "require",
     "assert", "revert"}
)


@dataclass(frozen=True)
class FunctionSurface:
    contract: str
    name: str
    signature: str
    visibility: str
    mutability: str
    modifiers: tuple[str, ...]
    params: tuple[str, ...]
    body: str
    line: int
    returns: tuple[str, ...] = ()
    #: True for an interface/abstract declaration with no body. It is an external
    #: entry point and must be reported, but it is not an implementation to model.
    declaration_only: bool = False
    #: A pre-0.5 constructor: named after its contract, never an attacker entry.
    is_constructor: bool = False
    #: The ABI-canonical signature (``name(uint8,(address,address))``), or empty
    #: when a parameter is a type this reader cannot spell. ``signature`` keeps
    #: the source spelling (``name(Score,InitParams)``), which is what a reader
    #: wants to see but **not** what a selector is hashed from: an enum is
    #: ``uint8`` and a struct is its member tuple in the ABI.
    canonical_signature: str = ""
    #: The raw modifier tokens, arguments included (``onlyRole(X)``), so an
    #: inlined modifier body can bind its parameters to the invocation.
    modifier_calls: tuple[str, ...] = ()

    @property
    def state_changing(self) -> bool:
        return self.mutability not in ("view", "pure", "constant")

    @property
    def externally_callable(self) -> bool:
        return (not self.is_constructor
                and self.visibility in ("public", "external"))


@dataclass(frozen=True)
class ContractSurface:
    name: str
    kind: str
    path: str
    line: int
    functions: tuple[FunctionSurface, ...] = ()
    state_vars: tuple[str, ...] = ()
    modifiers_defined: tuple[str, ...] = ()
    bases: tuple[str, ...] = ()
    state_types: tuple[tuple[str, str], ...] = ()
    structs: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    #: Structs declared at file scope (``struct X { ... }`` outside any
    #: contract). Solidity allows them, and a contract that names one in
    #: ``abi.decode`` cannot be modelled without the layout.
    file_structs: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    #: Constants declared at file scope (``uint256 constant PRECISION = 1e18;``).
    #: An importer reads them by name, so the contract that uses one does not
    #: declare it and the identifier audit would otherwise call it unknown.
    file_constants: tuple[tuple[str, str], ...] = ()
    #: User-defined value type names declared at file scope
    #: (``type Id is bytes32;``). ``Id.wrap(x)``/``Id.unwrap(x)`` is an identity
    #: conversion of the same value, so the model rewrites it to the value.
    value_types: tuple[str, ...] = ()
    #: Declared enums and their members in declaration order. A member's value
    #: is its index, which is what makes ``Type.Member`` a constant the model
    #: can evaluate instead of an identifier it cannot resolve.
    enums: tuple[tuple[str, tuple[str, ...]], ...] = ()
    #: Declared event names. An event emission has no state effect, so the
    #: interpreter skips it instead of refusing the whole operation.
    events: tuple[str, ...] = ()
    #: Modifier bodies, so a guard modifier can be inlined faithfully instead of
    #: assumed to be an ``onlyOwner``-style check on the owner slot.
    modifier_bodies: tuple[tuple[str, str], ...] = ()
    #: Modifier name -> its declared parameter names (for binding an invocation).
    modifier_params: tuple[tuple[str, tuple[str, ...]], ...] = ()
    #: The ``pragma solidity`` constraint, if the file declares one.
    pragma: str = ""
    #: Import paths the file names (``@openzeppelin/.../Ownable.sol``). A
    #: vendored tree holds many copies of one contract name, and the import is
    #: the only declaration of which copy the source meant.
    imports: tuple[str, ...] = ()
    #: State variable -> its declared initialiser text, when the declaration
    #: carries one. A mapping or a struct has no literal initial state.
    state_inits: tuple[tuple[str, str], ...] = ()
    #: State slots whose value is fixed at deployment (Vyper ``immutable``, and
    #: Solidity ``immutable`` once a reader records it). Nothing in the source
    #: fixes the value, so reading one as zero would invent a deployment state:
    #: it is a declared input of every operation that reads it.
    immutables: tuple[str, ...] = ()
    #: ``using Lib for Type;`` directives. The source names the library an
    #: extension call (``amount.min(x)``) belongs to, so a name two libraries
    #: both define is not ambiguous when the directive picks one.
    using: tuple[tuple[str, str], ...] = ()

    @property
    def has_access_control(self) -> bool:
        """True when the contract defines its own guard vocabulary."""
        return bool(self.modifiers_defined) or any(
            v in ("owner", "admin", "admins", "governance", "authority")
            for v in self.state_vars
        )


@dataclass(frozen=True)
class SurfaceReport:
    root: str
    files: tuple[str, ...] = ()
    contracts: tuple[ContractSurface, ...] = ()
    errors: tuple[str, ...] = field(default_factory=tuple)

    @property
    def functions(self) -> tuple[FunctionSurface, ...]:
        return tuple(f for c in self.contracts for f in c.functions)


def strip_noise(src: str) -> str:
    """Blank comments and string/char literals, preserving length and newlines.

    Offsets stay identical to the original, so ``line_of`` on the stripped text
    matches the real file.
    """
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif c == "/" and nxt == "*":
            out.append(" ")
            out.append(" ")
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(" ")
                out.append(" ")
                i += 2
        elif c in ('"', "'"):
            quote = c
            out.append(quote)
            i += 1
            while i < n and src[i] != quote:
                if src[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append(" ")
                    i += 2
                    continue
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(quote)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def line_of(src: str, index: int) -> int:
    return src.count("\n", 0, index) + 1


def _match_brace(src: str, open_index: int) -> int:
    """Index of the brace closing ``src[open_index]`` (which must be ``{``)."""
    depth = 0
    i = open_index
    n = len(src)
    while i < n:
        c = src[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _match_paren(src: str, open_index: int) -> int:
    depth = 0
    i = open_index
    n = len(src)
    while i < n:
        c = src[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _split_params(raw: str) -> tuple[str, ...]:
    raw = raw.strip()
    if not raw:
        return ()
    parts, depth, start = [], 0, 0
    for i, c in enumerate(raw):
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(raw[start:i])
            start = i + 1
    parts.append(raw[start:])
    return tuple(p.strip() for p in parts if p.strip())


def _param_type(param: str) -> str:
    return param.split()[0] if param.split() else param


def _parse_header(header: str) -> tuple[str, str, tuple[str, ...], tuple[str, ...]]:
    header = re.sub(r"\breturns\s*\([^)]*\)", " ", header)
    tokens = re.findall(
        r"[A-Za-z_]\w*(?:\s*\([^()]*(?:\([^()]*\)[^()]*)*\))?", header)
    visibility = "public"
    mutability = "nonpayable"
    modifiers: list[str] = []
    calls: list[str] = []
    for tok in tokens:
        bare = tok.split("(")[0].strip()
        if bare in VISIBILITIES:
            visibility = bare
        elif bare in MUTABILITIES:
            mutability = bare
        elif bare in _HEADER_NOISE:
            continue
        else:
            modifiers.append(bare)
            calls.append(" ".join(tok.split()))
    return visibility, mutability, tuple(modifiers), tuple(calls)


def _legacy_constructor_pragma(pragma: str) -> bool:
    """True when a pragma admits a pre-0.5 compiler."""
    return bool(re.search(r"(?<![0-9])0\.[0-4](?![0-9])", pragma)
                or re.search(r"<\s*0\.5", pragma))


_PRE_05_HINTS = re.compile(
    r"\bthrow\s*;|\bvar\s+[A-Za-z_]|\bsha3\s*\(|\bsuicide\s*\(|"
    r"\bmsg\.gas\b|\.call\.value\s*\(|\bnow\b|"
    r"\bfunction\s*\(\s*\)\s*(?:public|external|internal|private)?\s*"
    r"(?:payable|view|pure)?\s*\{")


def _looks_pre_05(src: str, contract: str = "") -> bool:
    """A no-pragma source that uses pre-0.5 syntax.

    ``var``/``throw``/``sha3``/``now``/``msg.gas``/``suicide``/``call.value``
    and an unnamed fallback are 0.4-only. A function named after its contract
    is the 0.4 constructor spelling; without a pragma it is the strongest
    signal available, and the explicit ``solc_version`` overrides it.
    """
    if _PRE_05_HINTS.search(src):
        return True
    return bool(contract and re.search(
        rf"\bfunction\s+{re.escape(contract)}\s*\(", src))


def _function_heads(region: str) -> list[tuple[int, str, int, bool]]:
    """Every function head in source order: ``(start, name, paren, unnamed)``.

    ``receive``/``fallback`` and an unnamed legacy fallback are only accepted at
    contract-body level. The same words inside a parameter list are function
    types (``function () external cb``), not entry points.
    """
    heads: list[tuple[int, str, int, bool]] = []
    for m in _FUNCTION_RE.finditer(region):
        heads.append((m.start(), m.group(1), m.end() - 1, False))
    for m in _SPECIAL_FUNCTION_RE.finditer(region):
        heads.append((m.start(), m.group(1), m.start("paren"), False))
    for m in _UNNAMED_FALLBACK_RE.finditer(region):
        heads.append((m.start(), "fallback", m.start("paren"), True))
    heads.sort()
    depths: list[tuple[int, int]] = []
    paren = brace = 0
    for char in region:
        depths.append((paren, brace))
        if char == "(":
            paren += 1
        elif char == ")":
            paren -= 1
        elif char == "{":
            brace += 1
        elif char == "}":
            brace -= 1
    return [head for head in heads
            if head[1] not in ("receive", "fallback")
            or depths[head[0]] == (0, 0)]


def _scan_functions(
    stripped: str, contract: str, body_start: int, body_end: int,
    *, legacy_constructor: bool = False,
) -> Iterator[FunctionSurface]:
    region = stripped[body_start:body_end]
    for start, name, paren_open, unnamed in _function_heads(region):
        paren_open += body_start
        paren_close = _match_paren(stripped, paren_open)
        params = _split_params(stripped[paren_open + 1:paren_close])
        header_start = paren_close + 1
        brace = stripped.find("{", header_start)
        semi = stripped.find(";", header_start)
        declaration_only = brace == -1 or (semi != -1 and semi < brace)
        if unnamed and declaration_only:
            # A function type (``function () external;``) is not a fallback.
            continue
        header_end = semi if declaration_only else brace
        if header_end == -1:
            continue
        header = stripped[header_start:header_end]
        returns_match = re.search(r"\breturns\s*\(([^)]*)\)", header)
        returns = _split_params(returns_match.group(1)) if returns_match else ()
        visibility, mutability, modifiers, modifier_calls = _parse_header(header)
        if (mutability == "nonpayable" and legacy_constructor
                and name in ("fallback", "receive")):
            # A pre-0.5 fallback accepts ether whether or not ``payable`` is
            # written: the keyword only became meaningful in 0.5. The DAO's
            # ``function ()`` is exactly this, and calling it non-payable left
            # the contract unfundable -- no ether in, no payout out, and the 2016
            # reentrancy unreachable for a reason unrelated to the code.
            mutability = "payable"
        body = "" if declaration_only else stripped[brace + 1:_match_brace(stripped, brace)]
        yield FunctionSurface(
            contract=contract,
            name=name,
            signature=f"{name}({','.join(_param_type(p) for p in params)})",
            visibility=visibility,
            mutability=mutability,
            modifiers=modifiers,
            params=params,
            body=body,
            line=line_of(stripped, body_start + start),
            returns=returns,
            declaration_only=declaration_only,
            is_constructor=(not declaration_only
                            and (name == "constructor"
                                 or (legacy_constructor and name == contract))),
            modifier_calls=modifier_calls,
        )


def _restore_strings(stripped: str, src: str, start: int, end: int) -> str:
    """The stripped slice with string-literal contents put back.

    ``strip_noise`` blanks a literal's interior so structural scanning is safe,
    but an initialiser's *value* may be exactly that literal: a role id is
    ``keccak256("ADMIN")`` and the blanked text hashes the wrong string. Offsets
    are identical between the two texts, so the content is read from ``src``
    while comments (also blanked in ``stripped``) stay blank.
    """
    out: list[str] = []
    i = start
    while i < end:
        c = stripped[i]
        if c in ('"', "'"):
            quote = c
            out.append(quote)
            i += 1
            while i < end and stripped[i] != quote:
                out.append(src[i])
                i += 1
            if i < end:
                out.append(quote)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _scan_state_inits(
    stripped: str, body_start: int, body_end: int, src: str = ""
) -> tuple[tuple[str, str], ...]:
    """State variable -> declared initialiser text (mappings excluded)."""
    out: list[tuple[str, str]] = []
    depth = 0
    stmt_start = body_start
    for i in range(body_start, body_end):
        c = stripped[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                stmt_start = i + 1
        elif c == ";" and depth == 0:
            stmt = stripped[stmt_start:i + 1]
            stmt_start_next = i + 1
            head = stmt.strip().split()[0] if stmt.strip() else ""
            if head in _STATE_SKIP or "function" in stmt or "modifier" in stmt:
                stmt_start = stmt_start_next
                continue
            m = _STATE_INIT_RE.search(stmt)
            if m and not m.group(0).lstrip().startswith("mapping"):
                init = m.group(2)
                if src:
                    # The regex ran on the stripped text (its ``[^;]+`` would
                    # stop at a ``;`` inside a restored literal), so only the
                    # captured initialiser is restored, by its own offsets.
                    init = _restore_strings(
                        stripped, src,
                        stmt_start + m.start(2), stmt_start + m.end(2))
                out.append((m.group(1), init.strip()))
            stmt_start = stmt_start_next
        elif c == ";" and depth < 0:
            depth = 0
    return tuple(out)


def _scan_state_vars(stripped: str, body_start: int, body_end: int) -> tuple[str, ...]:
    return tuple(name for name, _typ in _scan_state_types(stripped, body_start, body_end))


def _scan_state_types(
    stripped: str, body_start: int, body_end: int
) -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    depth = 0
    stmt_start = body_start
    for i in range(body_start, body_end):
        c = stripped[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                stmt_start = i + 1
        elif c == ";" and depth == 0:
            stmt = stripped[stmt_start:i + 1]
            stmt_start = i + 1
            head = stmt.strip().split()[0] if stmt.strip() else ""
            if head in _STATE_SKIP or "function" in stmt or "modifier" in stmt:
                continue
            m = _STATE_RE.search(stmt)
            if m:
                out.append((m.group(2), m.group(1).strip()))
        elif c == ";" and depth < 0:
            depth = 0
    return tuple(out)


_ENUM_RE = re.compile(r"\benum\s+([A-Za-z_]\w*)\s*\{")


def _scan_enums(
    stripped: str, body_start: int, body_end: int
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    out: list[tuple[str, tuple[str, ...]]] = []
    region = stripped[body_start:body_end]
    for match in _ENUM_RE.finditer(region):
        open_brace = body_start + match.end() - 1
        close = _match_brace(stripped, open_brace)
        members = tuple(
            part.strip() for part in stripped[open_brace + 1:close].split(",")
            if part.strip())
        out.append((match.group(1), members))
    return tuple(out)


def _file_level_structs(
    stripped: str, spans: list[tuple[int, int]]
) -> tuple[tuple[str, tuple[tuple[str, str], ...]], ...]:
    """Structs declared outside every contract, visible to every contract.

    ``struct Entry { ... }`` at file scope is the dominant modern layout, and
    the scanner only read structs inside a contract body. A positional literal
    (``entries.push(Entry(msg.sender, amount))``) resolves its field names from
    the declared struct, so the whole statement was unmodelled for that layout.
    """
    if not spans:
        return _scan_structs(stripped, 0, len(stripped))
    masked = list(stripped)
    for start, end in spans:
        for i in range(max(start, 0), min(end + 1, len(masked))):
            if masked[i] != "\n":
                masked[i] = " "
    return _scan_structs("".join(masked), 0, len(masked))


def _scan_structs(
    stripped: str, body_start: int, body_end: int
) -> tuple[tuple[str, tuple[tuple[str, str], ...]], ...]:
    out: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    region = stripped[body_start:body_end]
    for match in _STRUCT_RE.finditer(region):
        open_brace = body_start + match.end() - 1
        close = _match_brace(stripped, open_brace)
        fields: list[tuple[str, str]] = []
        inner = stripped[open_brace + 1:close]
        for stmt in inner.split(";"):
            m = _STATE_RE.search(stmt + ";")
            if m:
                fields.append((m.group(2), m.group(1).strip()))
        out.append((match.group(1), tuple(fields)))
    return tuple(out)


def _scan_file_structs(
    stripped: str, spans: list[tuple[int, int]]
) -> tuple[tuple[str, tuple[tuple[str, str], ...]], ...]:
    """Structs declared outside every contract body."""
    out: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    for match in _STRUCT_RE.finditer(stripped):
        if any(start <= match.start() <= end for start, end in spans):
            continue
        open_brace = match.end() - 1
        close = _match_brace(stripped, open_brace)
        fields: list[tuple[str, str]] = []
        for stmt in stripped[open_brace + 1:close].split(";"):
            m = _STATE_RE.search(stmt + ";")
            if m:
                fields.append((m.group(2), m.group(1).strip()))
        out.append((match.group(1), tuple(fields)))
    return tuple(out)


def _scan_file_constants(src: str, stripped: str, spans: list[tuple[int, int]]
                         ) -> tuple[tuple[str, str], ...]:
    """``constant`` declarations outside every contract body.

    The *positions* come from the noise-stripped text and the *value* from the
    source: stripping blanks a string literal's contents, so
    ``string constant TAG = "ETHOS_VOUCH_V2"`` read as ``" "`` -- a value the
    model would then use in place of the real one. Offsets are preserved by the
    stripper, which is what lets the two texts share a span.
    """
    out: list[tuple[str, str]] = []
    for match in _FILE_CONST_RE.finditer(stripped):
        if any(start <= match.start() <= end for start, end in spans):
            continue
        value = src[match.start(2):match.end(2)]
        out.append((match.group(1), " ".join(value.split())))
    return tuple(out)


_VALUE_TYPE_RE = re.compile(r"^[ \t]*type\s+([A-Za-z_]\w*)\s+is\s+[^;]+;",
                             re.MULTILINE)


def _scan_value_types(stripped: str, spans: list[tuple[int, int]]) -> tuple[str, ...]:
    """``type Id is bytes32;`` declared outside every contract body.

    A user-defined value type is a named wrapper over an elementary type: the
    value is the same bytes, so ``T.wrap(x)`` and ``T.unwrap(x)`` are the
    identity and the model reads them as ``x``. Recognised only when the tree
    declares the type -- a name that is not declared stays unknown.
    """
    return tuple(match.group(1) for match in _VALUE_TYPE_RE.finditer(stripped)
                 if not any(start <= match.start() <= end for start, end in spans))


def _file_level_enums(
    stripped: str, spans: list[tuple[int, int]]
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Enums declared outside every contract, visible to the whole file.

    ``enum MidasRequestStatus { ... }`` at file scope is imported by name, so a
    contract in the file compares against it without declaring it. Reading only
    the contract body left every such comparison an unknown identifier.
    """
    if not spans:
        return _scan_enums(stripped, 0, len(stripped))
    masked = list(stripped)
    for start, end in spans:
        for i in range(max(start, 0), min(end + 1, len(masked))):
            if masked[i] != "\n":
                masked[i] = " "
    return _scan_enums("".join(masked), 0, len(masked))


def _scan_events(stripped: str, body_start: int, body_end: int) -> tuple[str, ...]:
    return tuple(m.group(1) for m in _EVENT_RE.finditer(stripped[body_start:body_end]))


_USING_RE = re.compile(r"\busing\s+([A-Za-z_]\w*)\s+for\s+([^;]+);")


def _scan_using(stripped: str, body_start: int,
                body_end: int) -> tuple[tuple[str, str], ...]:
    """Each ``using Lib for Type;`` directive, library and type."""
    return tuple((m.group(1).strip(), m.group(2).strip())
                 for m in _USING_RE.finditer(stripped[body_start:body_end])
                 if m.group(1).strip())


def _scan_modifier_bodies(stripped: str, body_start: int,
                          body_end: int) -> tuple[tuple[str, str], ...]:
    """Capture each modifier's body so a guard modifier can be inlined."""
    bodies: list[tuple[str, str]] = []
    for m in _MODIFIER_RE.finditer(stripped[body_start:body_end]):
        open_brace = body_start + m.end() - 1
        close = _match_brace(stripped, open_brace)
        if close <= open_brace:
            continue
        bodies.append((m.group("name"), stripped[open_brace + 1:close]))
    return tuple(bodies)


def _scan_modifier_params(stripped: str, body_start: int,
                          body_end: int) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Each modifier's declared parameter names, so an invocation binds them.

    ``modifier nonZeroAddress(address addr)`` invoked as
    ``nonZeroAddress(relayer)`` reads ``addr`` inside its body. Inlining the body
    without binding ``addr`` to ``relayer`` made the guard an unknown identifier,
    which marked every function using the modifier unmodelled.
    """
    out: list[tuple[str, tuple[str, ...]]] = []
    for m in _MODIFIER_RE.finditer(stripped[body_start:body_end]):
        names = tuple(
            part.split()[-1] for part in _split_params(m.group("params") or "")
            if part.split())
        out.append((m.group("name"), names))
    return tuple(out)


def _split_params(text: str) -> tuple[str, ...]:
    parts: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(text):
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return tuple(part for part in parts if part)


def _parse_bases(tail: str) -> tuple[str, ...]:
    text = tail.strip()
    # `is` may be followed by a newline: a multi-line base list is the norm in
    # real contracts, and requiring a literal space silently dropped every base.
    m_is = re.match(r"is\b", text)
    if not m_is:
        return ()
    text = text[m_is.end():]
    names: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(text):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "," and depth == 0:
            names.append(text[start:i])
            start = i + 1
    names.append(text[start:])
    out = []
    for item in names:
        m = re.match(r"\s*([A-Za-z_]\w*)", item)
        if m:
            out.append(m.group(1))
    return tuple(out)


_IMPORT_RE = re.compile(
    r"(?m)^[ \t]*import\s+(?:[^;\"\n]*?\bfrom\s+)?[\"']([^\"']+)[\"']\s*;")


_HARNESS_PATH_RE = re.compile(
    r"(?:^|/)(?:test|tests|snapshots|scripts|mock|mocks|dev)(?:/|$)")


def is_harness_path(path: str) -> bool:
    """True for a test, script, mock or snapshot tree."""
    posix = (path or "").replace("\\", "/")
    return bool(_HARNESS_PATH_RE.search(posix)) or posix.endswith(
        (".t.sol", ".s.sol"))


def implementation_score(contract: "ContractSurface") -> tuple:
    """Rank same-named surfaces: production over harness, bodies over declarations.

    One tree can declare the same name twice -- Cream ships a 13-function
    ``Exponential`` stub inside ``PriceOracle/v1PriceOracle.sol`` beside the real
    49-function ``Exponential.sol`` -- and a name-keyed lookup that lets the last
    file win models the stub. Selecting by completeness is a fact about the
    declarations, not a guess: the surface with the bodies is the one the code
    compiles against.
    """
    bodies = [f for f in contract.functions if (f.body or "").strip()]
    return (
        not is_harness_path(getattr(contract, "path", "")),
        len(bodies),
        # A tie in bodies is not a tie in what the name declares: OZ ships
        # ``UUPSUpgradeable`` twice, and the upgradeable copy's extra members are
        # its *empty* initialisers -- so the plain copy tied, won on file order,
        # and ``__UUPSUpgradeable_init()`` became an unknown identifier in every
        # ``initialize``. The copy that declares more of the name is the one a
        # derived contract inherits from.
        len(contract.functions),
        sum(1 for f in bodies if f.externally_callable),
        len(contract.state_vars),
    )


def tree_registry(contracts) -> dict:
    """One surface per name, preferring the declaration that carries the bodies.

    A name can collide across files: an interface stub beside the real contract
    (the DAO ships a ``contract DAO`` in ``simpleWithdrawTrustee.sol``), or a
    small copy of a base inside an unrelated file (Cream declares a 13-function
    ``Exponential`` in ``PriceOracle/v1PriceOracle.sol`` beside the real
    49-function ``Exponential.sol``). A name-keyed lookup that lets the last file
    win models the stub and reports a false clean, so every reader -- the
    synthesiser, the coverage ledger, the model-gap profiler -- selects the same
    surface by the same rule.
    """
    registry: dict = {}
    for contract in contracts or ():
        # A file that declares only constants has no contract to name it, so its
        # stem collides with every other ``Constants.sol`` in the tree (a
        # Foundry project with six vendored libraries has six) and one of them
        # won by implementation score -- losing the target's own constants, which
        # then read as unknown identifiers in every guard that uses one.
        key = (f"@{contract.path}"
               if getattr(contract, "kind", "") == "file" else contract.name)
        current = registry.get(key)
        if (current is None
                or implementation_score(contract) > implementation_score(current)):
            registry[key] = contract
    return registry


def scan_imports(src: str) -> tuple[str, ...]:
    """The import paths a file names, in source order.

    Read from the raw text, anchored at a line start so a commented-out import
    is not one, and string-safe because the path is the literal itself.
    """
    seen: list[str] = []
    for m in _IMPORT_RE.finditer(src):
        if m.group(1) not in seen:
            seen.append(m.group(1))
    return tuple(seen)


def scan_source(src: str, path: str = "<memory>") -> tuple[ContractSurface, ...]:
    if not isinstance(src, str):
        # A mapping (``{path: text}``) or a Path here used to fail inside the
        # stripper with ``KeyError: 0``, which reads as a parser crash rather
        # than the caller error it is.
        raise TypeError(
            f"scan_source expects Solidity source text, got {type(src).__name__}; "
            "pass one file's text and its path")
    stripped = strip_noise(src)
    imports = scan_imports(src)
    pragma_match = re.search(r"pragma\s+solidity\s+([^;]+);", stripped)
    pragma = pragma_match.group(1).strip() if pragma_match else ""
    contracts: list[ContractSurface] = []
    matches = list(_CONTRACT_RE.finditer(stripped))
    spans = [(m.start(), _match_brace(stripped, m.end() - 1)) for m in matches]
    file_structs = _scan_file_structs(stripped, spans)
    file_constants = _scan_file_constants(src, stripped, spans)
    file_enums = _file_level_enums(stripped, spans)
    value_types = _scan_value_types(stripped, spans)
    for m in matches:
        kind = re.sub(r"\s+", " ", m.group(1))
        name = m.group(2)
        open_brace = m.end() - 1
        close = _match_brace(stripped, open_brace)
        legacy_constructor = (_legacy_constructor_pragma(pragma)
                              or (not pragma and _looks_pre_05(stripped, name)))
        functions = tuple(_scan_functions(
            stripped, name, open_brace + 1, close,
            legacy_constructor=legacy_constructor))
        state_types = _scan_state_types(stripped, open_brace + 1, close)
        state_vars = tuple(var for var, _typ in state_types)
        mods = tuple(mm.group(1) for mm in _MODIFIER_RE.finditer(stripped[open_brace + 1:close]))
        contracts.append(
            ContractSurface(
                name=name,
                kind=kind,
                path=path,
                line=line_of(stripped, m.start()),
                functions=functions,
                state_vars=state_vars,
                modifiers_defined=mods,
                bases=_parse_bases(m.group(3)),
                state_types=state_types,
                state_inits=_scan_state_inits(stripped, open_brace + 1, close, src),
                structs=_scan_structs(stripped, open_brace + 1, close),
                file_structs=file_structs,
                file_constants=file_constants,
                value_types=value_types,
                enums=(*_scan_enums(stripped, open_brace + 1, close),
                       *file_enums),
                events=_scan_events(stripped, open_brace + 1, close),
                modifier_params=_scan_modifier_params(
                    stripped, open_brace + 1, close),
                modifier_bodies=_scan_modifier_bodies(
                    stripped, open_brace + 1, close),
                using=_scan_using(stripped, open_brace + 1, close),
                pragma=pragma,
                imports=imports,
            )
        )
    if not contracts and (file_constants or file_structs):
        # A file that declares only file-scope symbols (a constants module such
        # as Solarity's ``Globals.sol``) is still a declaration source: an
        # importer reads those names. It is surfaced with no functions, so it is
        # never offered to the certifier and never ranked as a candidate.
        contracts.append(ContractSurface(
            name=Path(path).stem or "<file>",
            kind="file",
            path=path,
            line=1,
            file_structs=file_structs,
            file_constants=file_constants,
            value_types=value_types,
            enums=file_enums,
            pragma=pragma,
            imports=imports,
        ))
    return canonicalise_signatures(tuple(contracts))


#: Elementary ABI types. A parameter of one of these is spelled the same in the
#: ABI; anything else is a user type and needs the declaration to canonicalise.
_ELEMENTARY_TYPE = re.compile(
    r"^(?:u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152"
    r"|160|168|176|184|192|200|208|216|224|232|240|248|256)?|address|bool"
    r"|bytes(?:[1-9]|[12]\d|3[0-2])?|string|bytes|function)$")

_ABI_ALIASES = {"uint": "uint256", "int": "int256", "byte": "bytes1"}


def is_abi_type(text: str) -> bool:
    """True when ``text`` is already spelled the way the ABI spells it."""
    token = (text or "").strip().split()[0] if (text or "").strip() else ""
    base, _, _ = token.partition("[")
    return bool(_ELEMENTARY_TYPE.match(base))


def _canonical_param(text: str, enums: dict, structs: dict, depth: int = 0,
                     contracts: frozenset = frozenset()) -> str:
    """The ABI spelling of one parameter, or ``""`` when it cannot be spelled.

    An enum is ``uint8`` and a struct is its member tuple; a contract or
    interface reference is ``address``. A name that is none of those and is not
    an elementary type is refused rather than guessed -- it may be a struct
    declared in a file this scan did not open, and a guessed selector is a
    wrong selector.
    """
    token = re.sub(r"\b(?:memory|calldata|storage|payable)\b", " ", text or "")
    token = re.sub(r"\s+", " ", token).strip()
    if not token:
        return ""
    match = re.match(r"^(.*?)\s*((?:\[\d*\])*)$", token)
    base, suffix = match.group(1).strip(), match.group(2) or ""
    if not base or base.startswith(("mapping", "function")):
        return ""
    base = _ABI_ALIASES.get(base, base)
    # A qualified type (``IPermit2.PermitTransferFrom``) is looked up by its own
    # name; the scan keys declarations by simple name.
    if "." in base and base not in enums and base not in structs:
        base = base.rsplit(".", 1)[1]
    if base in enums:
        if enums[base] is None:
            return ""  # two different declarations of this name: refuse to guess
        base = "uint8"
    elif base in structs:
        if depth > 8:
            return ""
        members = structs[base]
        if members is None:
            return ""
        inner = ",".join(_canonical_param(t, enums, structs, depth + 1, contracts)
                         for _, t in members)
        if not members or "()" in inner or inner.endswith(","):
            return ""
        base = f"({inner})"
    elif base in contracts:
        # A contract, interface or library reference is an address in the ABI.
        # This is derivation, not a guess: the name was declared as a type.
        base = "address"
    elif not _ELEMENTARY_TYPE.match(base):
        return ""
    return base + suffix


def canonicalise_signatures(surfaces, contracts=None) -> tuple[ContractSurface, ...]:
    """Fill ``FunctionSurface.canonical_signature`` from the declarations.

    ``scan_source`` applies this per file. A caller that read several files
    should apply it again to the union, so a struct declared in another file
    resolves instead of leaving the signature unresolved.
    """
    # Every contract/interface/library the scan knows is a valid parameter type
    # and spells as ``address``. A caller may pass names read from a wider index
    # (e.g. a vendored dependency's declarations) so a type imported from lib/
    # resolves instead of leaving the signature unresolved.
    type_names = frozenset(contracts or ()) | frozenset(s.name for s in surfaces)
    # A name declared twice with different shapes is ambiguous: a selector built
    # from the wrong declaration is a wrong selector, so it is refused (stored as
    # ``None``) rather than resolved to whichever file was read last.
    enums: dict = {}
    structs: dict = {}
    for surface in surfaces:
        for name, members in surface.enums:
            key, value = name, tuple(members)
            if key in enums and enums[key] != value:
                enums[key] = None
            else:
                enums.setdefault(key, value)
        for name, members in tuple(surface.structs) + tuple(surface.file_structs):
            key, value = name, tuple(members)
            if key in structs and structs[key] != value:
                structs[key] = None
            else:
                structs.setdefault(key, value)
    out = []
    for surface in surfaces:
        functions = []
        changed = False
        for fn in surface.functions:
            if fn.canonical_signature:
                functions.append(fn)
                continue
            parts = [_canonical_param(_param_type(p), enums, structs, 0, type_names)
                     for p in fn.params]
            if not all(parts):
                functions.append(fn)
                continue
            functions.append(replace(
                fn, canonical_signature=f"{fn.name}({','.join(parts)})"))
            changed = True
        out.append(replace(surface, functions=tuple(functions)) if changed else surface)
    return tuple(out)


def ingest(root: str | Path, *, max_files: int = 2000, include_tests: bool = False) -> SurfaceReport:
    """Scan every ``.sol`` file under ``root`` (a file or a directory).

    Test, snapshot, script and mock trees are skipped by default: a lead in a
    test harness is noise, and noise is how a triage sheet stops being read.
    """
    root_path = Path(root)
    errors: list[str] = []
    files: list[str] = []
    contracts: list[ContractSurface] = []

    if root_path.is_file():
        candidates = [root_path]
    else:
        candidates = sorted(root_path.rglob("*.sol"))
    if len(candidates) > max_files:
        errors.append(f"truncated: {len(candidates)} .sol files, scanned {max_files}")
        candidates = candidates[:max_files]

    skip = ("/lib/", "/node_modules/", "/out/", "/cache/", "/.git/")
    if not include_tests:
        skip = skip + (
            "/test/", "/tests/", "/snapshots/", "/scripts/", "/mock/", "/mocks/", "/dev/",
        )
    skipped = 0
    for path in candidates:
        posix = path.as_posix()
        # A skip token is matched against the path *inside* the tree. Matching
        # the absolute path made a root that is itself under ``tests/`` -- or a
        # checkout in ``/tmp/tests-...`` -- skip every file and report an empty
        # surface with no error, which a caller reads as "nothing here".
        relative = posix
        if root_path.is_dir():
            try:
                relative = "/" + path.relative_to(root_path).as_posix()
            except ValueError:
                relative = posix
        elif root_path.is_file():
            # A file named directly is the tree: its own directory is not a filter.
            relative = "/" + path.name
        if any(part in relative for part in skip):
            skipped += 1
            continue
        if not include_tests and (posix.endswith(".t.sol") or posix.endswith(".s.sol")):
            skipped += 1
            continue
        try:
            src = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # pragma: no cover - unreadable file
            errors.append(f"{posix}: {exc}")
            continue
        files.append(posix)
        try:
            contracts.extend(scan_source(src, posix))
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(f"{posix}: {exc}")

    if skipped and not files:
        # An empty surface with no error reads as "the tree is clean". It is not:
        # nothing was opened, and the caller must be able to say so.
        errors.append(
            f"every .sol file under {root_path} ({skipped}) was skipped as a test, "
            f"mock, script or build tree; nothing was read")
    return SurfaceReport(
        root=str(root_path), files=tuple(files), contracts=tuple(contracts), errors=tuple(errors)
    )
