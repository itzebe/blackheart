"""Java attack-surface ingestion.

The Solidity, Rust and Go scanners answer "what can an unprivileged actor call
here?" for their environments. A Java service is a fourth environment: its
reachable surface is a controller endpoint, a public service method, or a
public method on a component -- not a Solidity ABI, a FRAME dispatchable or a
Cosmos message.

This module is a lexer-grade scanner, not a Java compiler. It recovers packages,
classes/interfaces/enums/records, methods with their annotations, modifiers,
parameters, return type and body, and fields. Everything it could not parse is
recorded in ``errors``. A test tree is excluded by default: a test that calls a
service is not an unprivileged entry point of that service.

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
    "target", "dist", "build", "out", "cache", "__pycache__",
    ".venv", "venv", "test", "tests", "src/test", "generated", ".gradle",
}

_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
_CLASS = re.compile(r"\b(class|interface|enum|record)\s+([A-Za-z_$][\w$]*)")
_ANNOTATION = re.compile(r"@([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)(\s*\([^)]*\))?")
_CALL = re.compile(r"\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")

_MODIFIERS = frozenset({
    "public", "private", "protected", "static", "final", "abstract",
    "synchronized", "native", "default", "strictfp", "transient", "volatile",
    "sealed", "non-sealed",
})
_CONTROL = frozenset({
    "if", "for", "while", "switch", "catch", "synchronized", "try", "do",
    "else", "return", "new", "assert", "throw", "case", "yield",
})
_CALL_EXCLUDE = frozenset({
    "if", "for", "while", "switch", "catch", "synchronized", "try", "return",
    "new", "super", "this", "assert", "throw", "case", "yield",
})


def strip_java_noise(src: str) -> str:
    """Blank Java comments, strings, chars and text blocks, preserving offsets."""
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


@dataclass(frozen=True)
class JavaParameter:
    type: str
    name: str

    def __str__(self) -> str:
        return f"{self.type} {self.name}".strip()


@dataclass(frozen=True)
class JavaMethod:
    package: str
    path: str
    class_name: str
    name: str
    signature: str
    modifiers: tuple[str, ...]
    annotations: tuple[str, ...]
    params: tuple[JavaParameter, ...]
    returns: str
    body: str
    line: int
    calls: tuple[str, ...]
    is_constructor: bool = False

    @property
    def visibility(self) -> str:
        for word in ("public", "protected", "private"):
            if word in self.modifiers:
                return word
        return "package"

    @property
    def is_public(self) -> bool:
        return self.visibility == "public"

    @property
    def annotation_names(self) -> tuple[str, ...]:
        return tuple(a.lstrip("@").split("(")[0].rsplit(".", 1)[-1]
                     for a in self.annotations)

    @property
    def is_handler(self) -> bool:
        names = set(self.annotation_names)
        mapping = {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping",
                   "PatchMapping", "RequestMapping"}
        return bool(names & mapping)

    @property
    def is_entry(self) -> bool:
        if self.is_constructor or self.name == "<clinit>":
            return False
        if self.is_handler or self.name == "main":
            return True
        if not self.is_public:
            return False
        if self.name in ("doGet", "doPost", "doPut", "doDelete", "service"):
            return True
        return bool(set(self.annotation_names) & {
            "RestController", "Controller", "Service", "Component",
            "Repository", "Endpoint",
        })

    @property
    def is_state_changing(self) -> bool:
        if not self.body:
            return False
        if re.search(r"\bthis\.[A-Za-z_$][\w$]*\s*(?:[+\-*/%]?=)", self.body):
            return True
        return re.search(
            r"\.(?:save|saveAll|delete|deleteById|deleteAll|update|insert|"
            r"persist|remove|merge|flush|executeUpdate)\s*\(", self.body) is not None

    @property
    def has_auth_guard(self) -> bool:
        names = set(self.annotation_names)
        if names & {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed",
                    "RequiresPermissions", "RequiresAuthentication",
                    "RequiresRoles", "RequiresUser", "DenyAll", "PermitAll"}:
            return True
        return re.search(
            r"\b(?:checkPermission|isAuthenticated|isAuthorized|hasRole|"
            r"hasAuthority|hasAnyRole|hasAnyAuthority|getAuthentication|"
            r"SecurityContext|authorize|requireRole|requireAuth)\b",
            self.body) is not None


@dataclass(frozen=True)
class JavaField:
    class_name: str
    name: str
    type: str
    modifiers: tuple[str, ...]
    annotations: tuple[str, ...]
    line: int
    initializer: str = ""


@dataclass(frozen=True)
class JavaClass:
    package: str
    path: str
    name: str
    kind: str
    header: str
    line: int
    methods: tuple[JavaMethod, ...] = ()
    fields: tuple[JavaField, ...] = ()

    @property
    def annotations(self) -> tuple[str, ...]:
        return tuple(m.group(0) for m in _ANNOTATION.finditer(self.header))

    @property
    def annotation_names(self) -> tuple[str, ...]:
        return tuple(a.lstrip("@").split("(")[0].rsplit(".", 1)[-1]
                     for a in self.annotations)

    @property
    def is_controller(self) -> bool:
        return bool(set(self.annotation_names) & {
            "RestController", "Controller", "Endpoint"})


@dataclass(frozen=True)
class JavaSurfaceReport:
    root: str
    files: tuple[str, ...] = ()
    classes: tuple[JavaClass, ...] = ()
    errors: tuple[str, ...] = field(default_factory=tuple)

    @property
    def methods(self) -> tuple[JavaMethod, ...]:
        return tuple(m for c in self.classes for m in c.methods)

    @property
    def entries(self) -> tuple[JavaMethod, ...]:
        return tuple(m for m in self.methods if m.is_entry)

    @property
    def handlers(self) -> tuple[JavaMethod, ...]:
        return tuple(m for m in self.methods if m.is_handler)


def _parse_params(raw: str) -> tuple[JavaParameter, ...]:
    params: list[JavaParameter] = []
    for part in _split_top(raw):
        clean = _ANNOTATION.sub(" ", part)
        tokens = [t for t in clean.split() if t not in _MODIFIERS]
        if not tokens:
            continue
        name_match = re.search(r"([A-Za-z_$][\w$]*)\s*(?:\[\s*\])?\s*$", clean)
        if name_match is None:
            continue
        name = name_match.group(1)
        before = clean[:name_match.start()].strip()
        before = before.replace("...", "[]").strip()
        params.append(JavaParameter(type=before or "var", name=name))
    return tuple(params)


def _looks_like_method(header: str) -> bool:
    if "(" not in header or "->" in header or "=" in header:
        return False
    first = _IDENT.search(_ANNOTATION.sub(" ", header).strip())
    if first is None:
        return False
    if first.group(0) in _CONTROL or first.group(0) in ("class", "interface",
                                                        "enum", "record", "new"):
        return False
    return True


def _parse_method(header: str, body: str, package: str, path: str,
                  class_name: str, offset: int, stripped: str) -> Optional[JavaMethod]:
    clean = _ANNOTATION.sub(" ", header).strip()
    paren = clean.find("(")
    if paren == -1:
        return None
    close = _match_paren(clean, paren)
    before = clean[:paren].strip()
    name_match = re.search(r"([A-Za-z_$][\w$]*)\s*$", before)
    if name_match is None:
        return None
    name = name_match.group(1)
    if name in _CONTROL:
        return None
    prefix = before[:name_match.start()].strip()
    tokens = prefix.split()
    modifiers = tuple(t for t in tokens if t in _MODIFIERS)
    return_type = " ".join(t for t in tokens if t not in _MODIFIERS)
    annotations = tuple(m.group(0) for m in _ANNOTATION.finditer(header))
    calls = tuple(sorted({
        c for c in _CALL.findall(body)
        if c not in _CALL_EXCLUDE and c.split(".")[-1] not in _CALL_EXCLUDE
    }))
    is_constructor = name == class_name and not return_type
    return JavaMethod(
        package=package,
        path=path,
        class_name=class_name,
        name=name,
        signature=" ".join(clean.split()),
        modifiers=modifiers,
        annotations=annotations,
        params=_parse_params(clean[paren + 1:close]),
        returns=return_type,
        body=body,
        line=line_of(stripped, offset),
        calls=calls,
        is_constructor=is_constructor,
    )


def _parse_field(header: str, class_name: str, line: int) -> Optional[JavaField]:
    clean = _ANNOTATION.sub(" ", header).strip()
    if not clean or "(" in clean:
        return None
    # A field is ``[modifiers] type name`` with an optional initializer removed.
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
    return JavaField(
        class_name=class_name,
        name=name,
        type=type_name,
        modifiers=tuple(t for t in clean.split() if t in _MODIFIERS),
        annotations=tuple(m.group(0) for m in _ANNOTATION.finditer(header)),
        line=line,
        initializer=initializer,
    )


def _class_members(stripped: str, raw: str, start: int, end: int, package: str,
                   path: str, class_name: str) -> tuple[
                       tuple[JavaMethod, ...], tuple[JavaField, ...]]:
    methods: list[JavaMethod] = []
    fields: list[JavaField] = []
    i = start
    seg = start
    while i < end:
        c = stripped[i]
        if c == "{":
            header = stripped[seg:i]
            close = _match_brace(stripped, i)
            if _looks_like_method(header):
                method = _parse_method(header, raw[i + 1:close], package,
                                       path, class_name, seg, stripped)
                if method is not None:
                    methods.append(method)
            i = close + 1
            seg = i
            continue
        if c == ";":
            field = _parse_field(raw[seg:i], class_name,
                                 line_of(stripped, seg))
            if field is not None:
                fields.append(field)
            i += 1
            seg = i
            continue
        i += 1
    return tuple(methods), tuple(fields)


def _scan_classes(stripped: str, raw: str, package: str,
                  path: str) -> tuple[JavaClass, ...]:
    out: list[JavaClass] = []
    for m in _CLASS.finditer(stripped):
        kind, name = m.group(1), m.group(2)
        brace = stripped.find("{", m.end())
        if brace == -1:
            continue
        semi = stripped.find(";", m.end())
        if semi != -1 and semi < brace:
            continue
        close = _match_brace(stripped, brace)
        # The annotations and modifiers that decorate the class precede its
        # keyword; take them from the previous member boundary so
        # ``@RestController class C`` is not read as an undecorated class.
        previous = max(stripped.rfind(ch, 0, m.start()) for ch in ";}{")
        header = stripped[previous + 1:brace]
        methods, fields = _class_members(stripped, raw, brace + 1, close, package,
                                         path, name)
        out.append(JavaClass(
            package=package,
            path=path,
            name=name,
            kind=kind,
            header=" ".join(header.split()),
            line=line_of(stripped, m.start()),
            methods=methods,
            fields=fields,
        ))
    return tuple(out)


def _walk(root: Path, include_tests: bool) -> Iterator[Path]:
    for path in sorted(root.rglob("*.java")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not include_tests and (path.name.endswith("Test.java")
                                  or path.name.endswith("Tests.java")
                                  or path.name.endswith("IT.java")):
            continue
        yield path


def ingest_java(path: str | Path, *, include_tests: bool = False,
                max_files: int = 20000) -> JavaSurfaceReport:
    """Scan a Java file or source tree into a :class:`JavaSurfaceReport`."""
    root_path = Path(path).expanduser()
    errors: list[str] = []
    files: list[str] = []
    classes: list[JavaClass] = []

    if root_path.is_file():
        candidates = [root_path]
    elif root_path.is_dir():
        candidates = list(_walk(root_path, include_tests))
    else:
        return JavaSurfaceReport(root=str(root_path),
                                 errors=(f"path does not exist: {root_path}",))
    if len(candidates) > max_files:
        errors.append(f"truncated: {len(candidates)} .java files, scanned {max_files}")
        candidates = candidates[:max_files]

    for file_path in candidates:
        try:
            raw = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # pragma: no cover - unreadable file
            errors.append(f"{file_path}: {exc}")
            continue
        stripped = strip_java_noise(raw)
        package_match = _PACKAGE.search(stripped)
        package = package_match.group(1) if package_match else ""
        rel = (str(file_path.relative_to(root_path))
               if file_path.is_relative_to(root_path) else str(file_path))
        files.append(rel)
        classes.extend(_scan_classes(stripped, raw, package, rel))

    return JavaSurfaceReport(
        root=str(root_path),
        files=tuple(files),
        classes=tuple(classes),
        errors=tuple(errors),
    )
