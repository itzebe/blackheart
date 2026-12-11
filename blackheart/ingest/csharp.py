"""C# attack-surface ingestion.

The Solidity, Rust, Go, Java and PHP scanners answer "what can an unprivileged
actor call here?" for their environments. A C# / ASP.NET web service is
another: its reachable surface is a controller action, a public method on an
``[ApiController]``/``ControllerBase`` type, or ``Main`` -- not a Solidity ABI,
a FRAME dispatchable, a Cosmos message or a PHP controller method.

This module is a lexer-grade scanner, not a C# compiler. It recovers namespaces,
classes/interfaces/structs/records/enums, methods with their attributes,
modifiers, parameters, return type and body, and fields. Everything it could not
parse is recorded in ``errors``. A test tree is excluded by default: a test that
calls a service is not an unprivileged entry point of that service.

A flag is a lead, never a finding. The guarded twin must not fire.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from .solidity import line_of

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party",
    "target", "dist", "build", "out", "obj", "bin", "cache", "__pycache__",
    ".venv", "venv", "test", "tests", "generated",
}

_NAMESPACE = re.compile(r"^\s*namespace\s+([\w.]+)\s*[;{]", re.MULTILINE)
_CLASS = re.compile(
    r"\b(class|interface|struct|record|enum)(?:\s+(?:class|struct))?\s+"
    r"([A-Za-z_]\w*)")
_ATTRIBUTE = re.compile(r"\[\s*([A-Za-z_][\w.]*)(?:\s*\((?:[^\[\]]|\[[^\]]*\])*\))?\s*\]")
_CALL = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(")
_IDENT = re.compile(r"[A-Za-z_]\w*")

_MODIFIERS = frozenset({
    "public", "private", "protected", "internal", "static", "readonly", "const",
    "volatile", "async", "abstract", "virtual", "override", "sealed", "extern",
    "unsafe", "partial", "new", "required", "file", "fixed", "scoped", "ref",
    "out", "in", "params", "this", "base",
})
_CONTROL = frozenset({
    "if", "for", "foreach", "while", "switch", "catch", "using", "lock", "try",
    "do", "else", "return", "new", "throw", "case", "yield", "await", "nameof",
    "typeof", "sizeof", "default", "checked", "unchecked", "fixed", "when",
})
_CALL_EXCLUDE = frozenset({
    "if", "for", "foreach", "while", "switch", "catch", "using", "lock", "try",
    "return", "new", "base", "this", "throw", "case", "yield", "await", "nameof",
    "typeof", "sizeof", "default", "checked", "unchecked",
})
_CONTROLLER_ATTRS = frozenset({"ApiController", "Controller", "Route"})


def strip_csharp_noise(src: str) -> str:
    """Blank C# comments and strings, preserving offsets and newlines."""
    out = list(src)
    i, n = 0, len(src)

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        if src.startswith("//", i):
            end = src.find("\n", i)
            end = n if end == -1 else end
            blank(i, end)
            i = end
            continue
        if src.startswith("/*", i):
            end = src.find("*/", i + 2)
            end = n if end == -1 else end + 2
            blank(i, end)
            i = end
            continue
        if src.startswith('"""', i):
            end = src.find('"""', i + 3)
            end = n if end == -1 else end + 3
            blank(i, end)
            i = end
            continue
        # Verbatim / interpolated-verbatim strings: a "" is an escaped quote.
        if src.startswith('$@"', i) or src.startswith('@$"', i):
            j = i + 3
            while j < n:
                if src[j] == '"':
                    if j + 1 < n and src[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
            continue
        if src.startswith('@"', i):
            j = i + 2
            while j < n:
                if src[j] == '"':
                    if j + 1 < n and src[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
            continue
        if src.startswith('$"', i):
            j = i + 2
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            end = min(j + 1, n)
            blank(i, end)
            i = end
            continue
        if src[i] in ('"', "'"):
            quote = src[i]
            j = i + 1
            while j < n and src[j] != quote:
                j += 2 if src[j] == "\\" else 1
            end = min(j + 1, n)
            blank(i, end)
            i = end
            continue
        i += 1
    return "".join(out)


def _match_brace(src: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


def _match_paren(src: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(src)):
        if src[i] == "(":
            depth += 1
        elif src[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


def _split_top(raw: str, sep: str = ",") -> tuple[str, ...]:
    parts: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(raw):
        if c in "([{<":
            depth += 1
        elif c in ")]}>":
            depth -= 1
        elif c == sep and depth == 0:
            parts.append(raw[start:i])
            start = i + 1
    parts.append(raw[start:])
    return tuple(p.strip() for p in parts if p.strip())


def _attribute_names(raw_attributes: tuple[str, ...]) -> tuple[str, ...]:
    names: list[str] = []
    for attribute in raw_attributes:
        inner = attribute.strip()
        if inner.startswith("["):
            inner = inner[1:]
        if inner.endswith("]"):
            inner = inner[:-1]
        name = inner.split("(")[0].strip()
        names.append(name.rsplit(".", 1)[-1])
    return tuple(names)


@dataclass(frozen=True)
class CSharpParameter:
    type: str
    name: str

    def __str__(self) -> str:
        return f"{self.type} {self.name}".strip()


@dataclass(frozen=True)
class CSharpMethod:
    namespace: str
    path: str
    class_name: str
    name: str
    signature: str
    modifiers: tuple[str, ...]
    attributes: tuple[str, ...]
    params: tuple[CSharpParameter, ...]
    returns: str
    body: str
    line: int
    calls: tuple[str, ...]
    class_is_controller: bool = False
    is_constructor: bool = False

    @property
    def visibility(self) -> str:
        for word in ("public", "protected", "private", "internal"):
            if word in self.modifiers:
                return word
        return "private"

    @property
    def is_public(self) -> bool:
        return self.visibility == "public"

    @property
    def attribute_names(self) -> tuple[str, ...]:
        return _attribute_names(self.attributes)

    @property
    def is_handler(self) -> bool:
        return bool(set(self.attribute_names) & {
            "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch",
            "HttpOptions", "HttpHead", "Route", "AcceptVerbs"})

    @property
    def is_entry(self) -> bool:
        if self.is_constructor:
            return False
        if self.is_handler or self.name == "Main":
            return True
        return self.is_public and self.class_is_controller

    @property
    def is_state_changing(self) -> bool:
        if not self.body:
            return False
        if re.search(r"\bthis\.[A-Za-z_]\w*\s*(?:[+\-*/%]?=)", self.body):
            return True
        return re.search(
            r"\.(?:SaveChanges|SaveChangesAsync|Add|AddAsync|AddRange|Remove|"
            r"Update|ExecuteNonQuery|ExecuteUpdate|Insert|Delete)\s*\(",
            self.body) is not None

    @property
    def has_auth_guard(self) -> bool:
        names = set(self.attribute_names)
        if names & {"Authorize", "AuthorizeAttribute", "RequireAuthorization",
                    "Roles", "AllowAnonymous"}:
            return True
        return re.search(
            r"\b(?:User\s*\.\s*Identity\s*\.\s*IsAuthenticated|User\s*\.\s*IsInRole|"
            r"IsAuthenticated|HasPermission|HasRole|IsAuthorized|Authorize\s*\(|"
            r"RequireAuthorization|ClaimsPrincipal)\b",
            self.body) is not None


@dataclass(frozen=True)
class CSharpField:
    class_name: str
    name: str
    type: str
    modifiers: tuple[str, ...]
    attributes: tuple[str, ...]
    line: int
    initializer: str = ""


@dataclass(frozen=True)
class CSharpClass:
    namespace: str
    path: str
    name: str
    kind: str
    header: str
    line: int
    methods: tuple[CSharpMethod, ...] = ()
    fields: tuple[CSharpField, ...] = ()

    @property
    def attributes(self) -> tuple[str, ...]:
        return tuple(m.group(0) for m in _ATTRIBUTE.finditer(self.header))

    @property
    def attribute_names(self) -> tuple[str, ...]:
        return _attribute_names(self.attributes)

    @property
    def is_controller(self) -> bool:
        if set(self.attribute_names) & _CONTROLLER_ATTRS:
            return True
        return re.search(r":\s*[\w.]*(?:ControllerBase|Controller)\b",
                         self.header) is not None


@dataclass(frozen=True)
class CSharpSurfaceReport:
    root: str
    files: tuple[str, ...] = ()
    classes: tuple[CSharpClass, ...] = ()
    errors: tuple[str, ...] = field(default_factory=tuple)

    @property
    def methods(self) -> tuple[CSharpMethod, ...]:
        return tuple(m for c in self.classes for m in c.methods)

    @property
    def entries(self) -> tuple[CSharpMethod, ...]:
        return tuple(m for m in self.methods if m.is_entry)

    @property
    def handlers(self) -> tuple[CSharpMethod, ...]:
        return tuple(m for m in self.methods if m.is_handler)


def _parse_params(raw: str) -> tuple[CSharpParameter, ...]:
    params: list[CSharpParameter] = []
    for part in _split_top(raw):
        clean = _ATTRIBUTE.sub(" ", part)
        name_match = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", clean)
        if name_match is None:
            continue
        name = name_match.group(1)
        before = clean[:name_match.start()].strip()
        tokens = [t for t in before.split() if t not in _MODIFIERS]
        params.append(CSharpParameter(type=" ".join(tokens) or "var", name=name))
    return tuple(params)


def _looks_like_method(header: str) -> bool:
    if "(" not in header:
        return False
    outside = re.sub(r"\([^)]*\)", " ", header)
    if "=" in outside or "=>" in outside:
        return False
    first = _IDENT.search(_ATTRIBUTE.sub(" ", header).strip())
    if first is None:
        return False
    if first.group(0) in _CONTROL or first.group(0) in (
            "class", "interface", "struct", "record", "enum", "new", "namespace"):
        return False
    return True


def _parse_method(header: str, body: str, namespace: str, path: str,
                  class_name: str, offset: int, stripped: str,
                  class_is_controller: bool) -> Optional[CSharpMethod]:
    clean = _ATTRIBUTE.sub(" ", header).strip()
    paren = clean.find("(")
    if paren == -1:
        return None
    close = _match_paren(clean, paren)
    before = clean[:paren].strip()
    name_match = re.search(r"([A-Za-z_]\w*)\s*$", before)
    if name_match is None:
        return None
    name = name_match.group(1)
    if name in _CONTROL:
        return None
    prefix = before[:name_match.start()].strip()
    tokens = prefix.split()
    modifiers = tuple(t for t in tokens if t in _MODIFIERS)
    return_type = " ".join(t for t in tokens if t not in _MODIFIERS)
    attributes = tuple(m.group(0) for m in _ATTRIBUTE.finditer(header))
    calls = tuple(sorted({
        c for c in _CALL.findall(body)
        if c not in _CALL_EXCLUDE and c.split(".")[-1] not in _CALL_EXCLUDE
    }))
    is_constructor = name == class_name and not return_type
    return CSharpMethod(
        namespace=namespace,
        path=path,
        class_name=class_name,
        name=name,
        signature=" ".join(clean.split()),
        modifiers=modifiers,
        attributes=attributes,
        params=_parse_params(clean[paren + 1:close]),
        returns=return_type,
        body=body,
        line=line_of(stripped, offset),
        calls=calls,
        class_is_controller=class_is_controller,
        is_constructor=is_constructor,
    )


def _parse_field(header: str, class_name: str, line: int) -> Optional[CSharpField]:
    clean = _ATTRIBUTE.sub(" ", header).strip()
    if not clean or "(" in clean or "{" in clean:
        return None
    initializer = ""
    if "=" in clean:
        clean, initializer = clean.split("=", 1)
        initializer = initializer.strip()
    clean = clean.strip()
    tokens = [t for t in clean.split() if t not in _MODIFIERS]
    if len(tokens) < 2:
        return None
    name = tokens[-1]
    type_name = " ".join(tokens[:-1])
    return CSharpField(
        class_name=class_name,
        name=name,
        type=type_name,
        modifiers=tuple(t for t in clean.split() if t in _MODIFIERS),
        attributes=tuple(m.group(0) for m in _ATTRIBUTE.finditer(header)),
        line=line,
        initializer=initializer,
    )


def _class_members(stripped: str, raw: str, start: int, end: int, namespace: str,
                   path: str, class_name: str, class_is_controller: bool) -> tuple[
                       tuple[CSharpMethod, ...], tuple[CSharpField, ...]]:
    methods: list[CSharpMethod] = []
    fields: list[CSharpField] = []
    i = start
    seg = start
    while i < end:
        c = stripped[i]
        if c == "{":
            header = stripped[seg:i]
            close = _match_brace(stripped, i)
            if _looks_like_method(header):
                method = _parse_method(header, raw[i + 1:close], namespace,
                                       path, class_name, seg, stripped,
                                       class_is_controller)
                if method is not None:
                    methods.append(method)
            i = close + 1
            seg = i
            continue
        if c == ";":
            field = _parse_field(raw[seg:i], class_name, line_of(stripped, seg))
            if field is not None:
                fields.append(field)
            i += 1
            seg = i
            continue
        i += 1
    return tuple(methods), tuple(fields)


def _scan_classes(stripped: str, raw: str, namespace: str,
                  path: str) -> tuple[CSharpClass, ...]:
    out: list[CSharpClass] = []
    for m in _CLASS.finditer(stripped):
        kind, name = m.group(1), m.group(2)
        brace = stripped.find("{", m.end())
        if brace == -1:
            continue
        semi = stripped.find(";", m.end())
        if semi != -1 and semi < brace:
            continue
        close = _match_brace(stripped, brace)
        previous = max(stripped.rfind(ch, 0, m.start()) for ch in ";}{")
        header = " ".join(stripped[previous + 1:brace].split())
        is_controller = bool(set(_attribute_names(
            tuple(a.group(0) for a in _ATTRIBUTE.finditer(header)))) & _CONTROLLER_ATTRS) \
            or re.search(r":\s*[\w.]*(?:ControllerBase|Controller)\b", header) is not None
        methods, fields = _class_members(stripped, raw, brace + 1, close, namespace,
                                         path, name, is_controller)
        out.append(CSharpClass(
            namespace=namespace,
            path=path,
            name=name,
            kind=kind,
            header=header,
            line=line_of(stripped, m.start()),
            methods=methods,
            fields=fields,
        ))
    return tuple(out)


def _walk(root: Path, include_tests: bool) -> Iterator[Path]:
    for path in sorted(root.rglob("*.cs")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not include_tests and (path.name.endswith("Test.cs")
                                  or path.name.endswith("Tests.cs")):
            continue
        yield path


def ingest_csharp(path: str | Path, *, include_tests: bool = False,
                  max_files: int = 20000) -> CSharpSurfaceReport:
    """Scan a C# file or source tree into a :class:`CSharpSurfaceReport`."""
    root_path = Path(path).expanduser()
    errors: list[str] = []
    files: list[str] = []
    classes: list[CSharpClass] = []

    if root_path.is_file():
        candidates = [root_path]
    elif root_path.is_dir():
        candidates = list(_walk(root_path, include_tests))
    else:
        return CSharpSurfaceReport(root=str(root_path),
                                   errors=(f"path does not exist: {root_path}",))
    if len(candidates) > max_files:
        errors.append(f"truncated: {len(candidates)} .cs files, scanned {max_files}")
        candidates = candidates[:max_files]

    for file_path in candidates:
        try:
            raw = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # pragma: no cover - unreadable file
            errors.append(f"{file_path}: {exc}")
            continue
        stripped = strip_csharp_noise(raw)
        namespace_match = _NAMESPACE.search(stripped)
        namespace = namespace_match.group(1) if namespace_match else ""
        rel = (str(file_path.relative_to(root_path))
               if file_path.is_relative_to(root_path) else str(file_path))
        files.append(rel)
        classes.extend(_scan_classes(stripped, raw, namespace, rel))

    return CSharpSurfaceReport(
        root=str(root_path),
        files=tuple(files),
        classes=tuple(classes),
        errors=tuple(errors),
    )
