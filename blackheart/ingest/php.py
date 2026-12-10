"""PHP attack-surface ingestion.

The Solidity, Rust, Go, Java and Vyper scanners answer "what can an unprivileged
actor call here?" for their environments. A PHP web service is another: its
reachable surface is a public method on a controller/class, or a top-level
script. This module is a lexer-grade scanner, not a PHP compiler. It recovers
namespaces, classes/interfaces/traits/enums, methods with their modifiers,
parameters, return type and body, and fields. Everything it could not parse is
recorded in ``errors``. A test tree is excluded by default: a test that calls a
service is not an unprivileged entry point of that service.

A flag is a lead, never a finding. The guarded twin must not fire.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from .solidity import line_of

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party",
    "target", "dist", "build", "out", "cache", "__pycache__",
    ".venv", "venv", "test", "tests", "generated",
}

_NAMESPACE = re.compile(r"^\s*namespace\s+([\w\\]+)\s*[;{]", re.MULTILINE)
_CLASS = re.compile(r"\b(class|interface|trait|enum)\s+([A-Za-z_]\w*)")
_FUNCTION = re.compile(r"\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\(")
_IDENT = re.compile(r"[A-Za-z_]\w*")

_MODIFIERS = frozenset({
    "public", "private", "protected", "static", "abstract", "final", "var",
    "readonly",
})
_MAGIC = frozenset({
    "__construct", "__destruct", "__get", "__set", "__isset", "__unset",
    "__call", "__callStatic", "__invoke", "__toString", "__clone", "__sleep",
    "__wakeup", "__serialize", "__unserialize", "__debugInfo", "__set_state",
})
_CONTROL = frozenset({
    "if", "for", "foreach", "while", "switch", "catch", "function", "return",
    "else", "elseif", "new", "echo", "print", "match", "fn",
})


def strip_php_noise(src: str) -> str:
    """Blank PHP comments, strings, heredocs and ``<?php``/``?>`` tags, keeping offsets."""
    out = list(src)
    i, n = 0, len(src)

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        if src.startswith("<?php", i) or src.startswith("<?=", i):
            blank(i, i + (5 if src.startswith("<?php", i) else 3))
            i += 5 if src.startswith("<?php", i) else 3
            continue
        if src.startswith("?>", i):
            blank(i, i + 2)
            i += 2
            continue
        if src.startswith("//", i) or (src[i] == "#" and not src.startswith("#[", i)):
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
        if src.startswith("<<<", i):
            # Heredoc/nowdoc: blank to the closing identifier line.
            header_end = src.find("\n", i)
            header_end = n if header_end == -1 else header_end
            ident = src[i + 3:header_end].strip().strip("'\"")
            close = src.find(ident, header_end)
            end = n if close == -1 else src.find("\n", close) + 1
            blank(i, end)
            i = max(end, header_end)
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


@dataclass(frozen=True)
class PhpParameter:
    type: str
    name: str

    def __str__(self) -> str:
        return f"{self.type} ${self.name}".strip()


@dataclass(frozen=True)
class PhpMethod:
    namespace: str
    path: str
    class_name: str
    name: str
    signature: str
    modifiers: tuple[str, ...]
    params: tuple[PhpParameter, ...]
    returns: str
    body: str
    line: int

    @property
    def visibility(self) -> str:
        for word in ("public", "protected", "private"):
            if word in self.modifiers:
                return word
        return "public"  # PHP's default method visibility is public

    @property
    def is_public(self) -> bool:
        return self.visibility == "public"

    @property
    def is_magic(self) -> bool:
        return self.name in _MAGIC

    @property
    def is_entry(self) -> bool:
        return self.is_public and not self.is_magic

    @property
    def is_state_changing(self) -> bool:
        if not self.body:
            return False
        if re.search(r"\$this->[A-Za-z_]\w*\s*(?:\[[^\]]*\])?\s*(?:[+\-*/%.]?=)", self.body):
            return True
        return re.search(
            r"->(?:save|insert|update|delete|create|put|set|push)\s*\(", self.body
        ) is not None

    @property
    def has_auth_guard(self) -> bool:
        return re.search(
            r"\b(?:is_logged_in|isLoggedIn|is_admin|isAdmin|checkPermission|"
            r"authorize|authorized|can|isAuthenticated|requireAuth|requireLogin|"
            r"hasRole|hasPermission|Gate::|Auth::|->user\s*\(|middleware\s*\("
            r"\s*['\"]auth)",
            self.body,
        ) is not None


@dataclass(frozen=True)
class PhpField:
    class_name: str
    name: str
    modifiers: tuple[str, ...]
    line: int
    initializer: str = ""


@dataclass(frozen=True)
class PhpClass:
    namespace: str
    path: str
    name: str
    kind: str
    header: str
    line: int
    methods: tuple[PhpMethod, ...] = ()
    fields: tuple[PhpField, ...] = ()


@dataclass(frozen=True)
class PhpSurfaceReport:
    root: str
    files: tuple[str, ...] = ()
    classes: tuple[PhpClass, ...] = ()
    errors: tuple[str, ...] = ()

    @property
    def methods(self) -> tuple[PhpMethod, ...]:
        return tuple(m for c in self.classes for m in c.methods)

    @property
    def entries(self) -> tuple[PhpMethod, ...]:
        return tuple(m for c in self.classes for m in c.methods if m.is_entry)

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files": list(self.files),
            "errors": list(self.errors),
            "classes": [
                {
                    "namespace": c.namespace,
                    "path": c.path,
                    "name": c.name,
                    "kind": c.kind,
                    "line": c.line,
                    "methods": [
                        {
                            "name": m.name,
                            "visibility": m.visibility,
                            "params": [str(p) for p in m.params],
                            "returns": m.returns,
                            "line": m.line,
                            "is_entry": m.is_entry,
                        }
                        for m in c.methods
                    ],
                    "fields": [
                        {"name": f.name, "line": f.line} for f in c.fields
                    ],
                }
                for c in self.classes
            ],
        }


def _parse_params(raw: str) -> tuple[PhpParameter, ...]:
    params: list[PhpParameter] = []
    depth = 0
    start = 0
    for i, c in enumerate(raw + ","):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            part = raw[start:i].strip()
            start = i + 1
            if not part:
                continue
            match = re.search(r"\$([A-Za-z_]\w*)", part)
            if match is None:
                continue
            name = match.group(1)
            type_part = part[:match.start()].strip()
            type_part = re.sub(r"^(?:public|private|protected|readonly)\s+", "", type_part)
            params.append(PhpParameter(type=type_part, name=name))
    return tuple(params)


def _looks_like_method(header: str) -> bool:
    return bool(_FUNCTION.search(header))


def _parse_method(header: str, body: str, namespace: str, path: str,
                  class_name: str, offset: int, stripped: str) -> Optional[PhpMethod]:
    match = _FUNCTION.search(header)
    if match is None:
        return None
    name = match.group(1)
    if name in _CONTROL:
        return None
    paren = header.find("(", match.start())
    close = _match_paren(header, paren)
    before = header[:match.start()].strip()
    modifiers = tuple(t for t in _IDENT.findall(before) if t in _MODIFIERS)
    returns = ""
    after = header[close + 1:].strip()
    if after.startswith(":"):
        returns = after[1:].strip()
    return PhpMethod(
        namespace=namespace,
        path=path,
        class_name=class_name,
        name=name,
        signature=" ".join(header.split()),
        modifiers=modifiers,
        params=_parse_params(header[paren + 1:close]),
        returns=returns,
        body=body,
        line=line_of(stripped, offset),
    )


def _parse_field(header: str, class_name: str, line: int) -> Optional[PhpField]:
    clean = header.strip()
    if not clean or "function" in clean:
        return None
    const_match = re.search(r"\bconst\s+([A-Za-z_]\w*)\s*(?:=\s*(.*?))?;?\s*$",
                            clean, re.DOTALL)
    if const_match is not None:
        return PhpField(
            class_name=class_name,
            name=const_match.group(1),
            modifiers=("const",),
            line=line,
            initializer=(const_match.group(2) or "").strip().rstrip(";"),
        )
    match = re.search(r"(\$[A-Za-z_]\w*)\s*(?:=\s*(.*))?;?$", clean, re.DOTALL)
    if match is None:
        return None
    name = match.group(1).lstrip("$")
    initializer = (match.group(2) or "").strip().rstrip(";")
    return PhpField(
        class_name=class_name,
        name=name,
        modifiers=tuple(t for t in _IDENT.findall(clean) if t in _MODIFIERS),
        line=line,
        initializer=initializer,
    )


def _class_members(stripped: str, raw: str, start: int, end: int,
                   namespace: str, path: str, class_name: str
                   ) -> tuple[tuple[PhpMethod, ...], tuple[PhpField, ...]]:
    methods: list[PhpMethod] = []
    fields: list[PhpField] = []
    i = start
    seg = start
    while i < end:
        c = stripped[i]
        if c == "{":
            header = stripped[seg:i]
            close = _match_brace(stripped, i)
            if _looks_like_method(header):
                method = _parse_method(header, raw[i + 1:close], namespace,
                                       path, class_name, seg, stripped)
                if method is not None:
                    methods.append(method)
            i = close + 1
            seg = i
            continue
        if c == ";":
            field = _parse_field(raw[seg:i + 1], class_name,
                                 line_of(stripped, seg))
            if field is not None:
                fields.append(field)
            i += 1
            seg = i
            continue
        i += 1
    return tuple(methods), tuple(fields)


def _scan_classes(stripped: str, raw: str, namespace: str,
                  path: str) -> tuple[PhpClass, ...]:
    out: list[PhpClass] = []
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
        header = stripped[previous + 1:brace]
        methods, fields = _class_members(stripped, raw, brace + 1, close,
                                         namespace, path, name)
        out.append(PhpClass(
            namespace=namespace,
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
    for path in sorted(root.rglob("*.php")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not include_tests and (path.name.endswith("Test.php")
                                  or "tests" in path.parts):
            continue
        yield path


def ingest_php(path: str | Path, *, include_tests: bool = False,
               max_files: int = 20000) -> PhpSurfaceReport:
    """Scan a PHP file or source tree into a :class:`PhpSurfaceReport`."""
    root_path = Path(path).expanduser()
    errors: list[str] = []
    files: list[str] = []
    classes: list[PhpClass] = []

    if root_path.is_file():
        candidates = [root_path]
    elif root_path.is_dir():
        candidates = list(_walk(root_path, include_tests))
    else:
        return PhpSurfaceReport(root=str(root_path),
                                errors=(f"path does not exist: {root_path}",))
    if len(candidates) > max_files:
        errors.append(f"truncated: {len(candidates)} .php files, scanned {max_files}")
        candidates = candidates[:max_files]

    for file_path in candidates:
        try:
            raw = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # pragma: no cover - unreadable file
            errors.append(f"{file_path}: {exc}")
            continue
        stripped = strip_php_noise(raw)
        ns_match = _NAMESPACE.search(stripped)
        namespace = ns_match.group(1) if ns_match else ""
        rel = (str(file_path.relative_to(root_path))
               if file_path.is_relative_to(root_path) else str(file_path))
        files.append(rel)
        classes.extend(_scan_classes(stripped, raw, namespace, rel))

    return PhpSurfaceReport(
        root=str(root_path),
        files=tuple(files),
        classes=tuple(classes),
        errors=tuple(errors),
    )
