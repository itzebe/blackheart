"""Cairo / Starknet ingestion: a fourth environment the EVM engines cannot read.

Cairo is not Solidity with different keywords. State lives behind
``self.x.read()`` / ``self.x.write(v)``, entry points are declared by
``#[external(v0)]`` or by an ``#[abi(embed_v0)]`` impl, and a Starknet contract
is a ``#[starknet::contract] mod``. A Solidity lexer pointed at it produces a
confident, empty surface, which is worse than refusing.

This scanner reads the subset it understands and flags what it sees. Every flag
is a lead with its line, never a finding, and the guarded twin must stay clean.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from ..objectives import _OBJECTIVE_CATALOG
from .solidity import strip_noise

SEVERITIES = ("info", "low", "medium", "high")

_CONTRACT_RE = re.compile(
    r"#\[starknet::contract\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*\{")
_COMPONENT_RE = re.compile(
    r"#\[starknet::component\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*\{")
_STORAGE_RE = re.compile(
    r"#\[storage\]\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+Storage\s*\{")
_FN_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)\s*\(")
#: An impl whose functions are entry points: `#[abi(embed_v0)] impl` or the
#: older `#[external(v0)] impl` form.
_ENTRY_IMPL_RE = re.compile(
    r"#\[(?:abi\(embed_v0\)|external(?:\([^)]*\))?)\]\s*"
    r"(?:pub(?:\([^)]*\))?\s+)?impl\b")

#: State slots whose write is a privilege change, not ordinary accounting.
PRIVILEGED_SLOTS = (
    "owner", "admin", "governance", "authority", "pending_owner",
    "implementation", "class_hash",
)


@dataclass(frozen=True)
class CairoFunction:
    name: str
    attributes: tuple[str, ...]
    params: str
    returns: str
    body: str
    line: int
    evidence: str
    external: bool = False
    constructor: bool = False
    l1_handler: bool = False

    def writes_state(self) -> bool:
        return re.search(r"self\.[A-Za-z_]\w*\.write\s*\(", self.body) is not None

    def writes(self, name: str) -> bool:
        return re.search(rf"self\.{re.escape(name)}\.write\s*\(", self.body) is not None

    def reads_caller(self) -> bool:
        return "get_caller_address" in self.body

    def guarded(self) -> bool:
        """True only when the caller is actually read *and* checked."""
        return self.reads_caller() and re.search(
            r"\b(?:assert!?|panic!)\s*\(", self.body) is not None


@dataclass
class CairoContract:
    name: str
    line: int
    functions: list[CairoFunction] = field(default_factory=list)
    state_vars: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "line": self.line,
            "state_vars": dict(self.state_vars),
            "functions": [
                {"name": f.name, "external": f.external,
                 "constructor": f.constructor, "l1_handler": f.l1_handler,
                 "line": f.line}
                for f in self.functions
            ],
        }


@dataclass
class CairoSurfaceReport:
    path: str
    contracts: list[CairoContract] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def functions(self) -> tuple[CairoFunction, ...]:
        return tuple(f for c in self.contracts for f in c.functions)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "contracts": [c.to_dict() for c in self.contracts],
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class CairoFlag:
    rule: str
    category: str
    severity_hint: str
    function: str
    path: str
    line: int
    evidence: str
    rationale: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule, "category": self.category,
            "severity_hint": self.severity_hint, "function": self.function,
            "location": f"{self.path}:{self.line}", "evidence": self.evidence,
            "rationale": self.rationale,
        }


def strip_cairo_noise(source: str) -> str:
    """Blank comments and string/short-string literals, preserving offsets.

    Cairo's short-string literal uses the same quote character Solidity's char
    literal does, so the shared single-pass scanner handles both quote styles and
    both comment forms. A two-regex version (strings first, then comments) would
    let an apostrophe in a comment — "don't" — swallow the code after it.
    """
    return strip_noise(source)


def _brace_body(text: str, open_index: int) -> tuple[str, int]:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_index + 1:i], i
    return text[open_index + 1:], len(text) - 1


def _paren_end(text: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _split_top(text: str, sep: str = ",") -> tuple[str, ...]:
    parts: list[str] = []
    depth = 0
    start = 0
    for i, char in enumerate(text):
        if char in "([{<":
            depth += 1
        elif char in ")]}>":
            depth -= 1
        elif char == sep and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return tuple(part.strip() for part in parts if part.strip())


def _attributes_before(body: str, pos: int) -> tuple[str, ...]:
    """Collect the attribute block above a function, skipping blanked comments.

    ``pos`` is the index of the ``fn`` keyword, which may be preceded by a
    visibility on the same line (``pub fn``); the scan starts at the beginning of
    that line so ``pub`` does not hide the attribute above it.
    """
    attrs: list[str] = []
    line_start = body.rfind("\n", 0, pos) + 1
    prefix = body[line_start:pos].strip()
    cursor = line_start if re.fullmatch(r"(?:pub(?:\([^)]*\))?)?", prefix) else pos
    for _ in range(12):
        j = cursor
        while j > 0 and body[j - 1] in " \t\r\n":
            j -= 1
        start = body.rfind("\n", 0, j) + 1
        line = body[start:j].strip()
        if not line:
            if attrs:
                cursor = start
                continue
            break
        if line.startswith("#["):
            attrs.append(line)
            cursor = start
            continue
        break
    return tuple(reversed(attrs))


def _in_entry_impl(body: str, pos: int) -> bool:
    for match in _ENTRY_IMPL_RE.finditer(body):
        brace = body.find("{", match.end())
        semi = body.find(";", match.end())
        # `impl X = Component::Impl<ContractState>;` embeds a component and has no
        # block of its own; treating the next `{` as its body would mark unrelated
        # functions as external.
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        _, end = _brace_body(body, brace)
        if match.start() < pos < end:
            return True
    return False


def _parse_storage(body: str, contract: CairoContract) -> None:
    match = _STORAGE_RE.search(body)
    if not match:
        return
    fields, _ = _brace_body(body, match.end() - 1)
    for raw in _split_top(fields, ","):
        if ":" not in raw:
            continue
        name, typ = raw.split(":", 1)
        contract.state_vars[name.strip()] = typ.strip()


def _parse_module(name: str, body: str, base: int, text: str,
                  line: int) -> CairoContract:
    contract = CairoContract(name=name, line=line)
    _parse_storage(body, contract)
    source_lines = text.splitlines()
    for match in _FN_RE.finditer(body):
        fn_name = match.group(1)
        open_paren = match.end() - 1
        close_paren = _paren_end(body, open_paren)
        brace = body.find("{", close_paren)
        semi = body.find(";", close_paren)
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # a trait/interface declaration has no body to model
        params = body[open_paren + 1:close_paren]
        returns = body[close_paren + 1:brace].strip().lstrip("->").strip()
        fn_body, _ = _brace_body(body, brace)
        attributes = _attributes_before(body, match.start())
        if any(a.startswith("#[test") or "cfg(test)" in a for a in attributes):
            continue
        if fn_name.startswith("test_"):
            continue
        absolute = base + match.start()
        fn_line = text[:absolute].count("\n") + 1
        evidence = source_lines[fn_line - 1].strip() if fn_line - 1 < len(source_lines) else ""
        external = (
            any(a.startswith("#[external") or a.startswith("#[l1_handler")
                or a.startswith("#[constructor") for a in attributes)
            or _in_entry_impl(body, match.start())
        )
        contract.functions.append(CairoFunction(
            name=fn_name,
            attributes=attributes,
            params=params,
            returns=returns,
            body=fn_body,
            line=fn_line,
            evidence=evidence,
            external=external,
            constructor=any(a.startswith("#[constructor") for a in attributes),
            l1_handler=any(a.startswith("#[l1_handler") for a in attributes),
        ))
    return contract


def scan_cairo(source: str, path: str = "<memory>") -> CairoSurfaceReport:
    """Recover Starknet contracts, their storage slots and their functions.

    A file with no ``#[starknet::contract]`` module is a library/trait file, not
    a failure: it yields no contracts and no error. The caller decides whether an
    empty tree is a miss (``cairo_to_surface`` raises; the CLI reports it once).
    """
    report = CairoSurfaceReport(path=path)
    text = strip_cairo_noise(source)
    for match in _CONTRACT_RE.finditer(text):
        body, _ = _brace_body(text, match.end() - 1)
        line = text[:match.start()].count("\n") + 1
        report.contracts.append(
            _parse_module(match.group(1), body, match.end(), text, line))
    return report


def evaluate_cairo(report: CairoSurfaceReport) -> list[CairoFlag]:
    """Turn the surface into category-linked leads."""
    flags: list[CairoFlag] = []

    def add(rule: str, category: str, severity: str, fn: CairoFunction,
            rationale: str) -> None:
        if category not in _OBJECTIVE_CATALOG:
            raise ValueError(f"cairo rule {rule!r} maps to unknown category {category!r}")
        flags.append(CairoFlag(rule, category, severity, fn.name, report.path,
                               fn.line, fn.evidence, rationale))

    for contract in report.contracts:
        for fn in contract.functions:
            if not fn.external or fn.constructor:
                continue
            privileged = [slot for slot in PRIVILEGED_SLOTS if fn.writes(slot)]
            if privileged and not fn.guarded():
                add("cairo-unguarded-privileged-write", "access-control", "high", fn,
                    f"{fn.name} writes self.{privileged[0]} without checking the caller")
            if "replace_class_syscall" in fn.body and not fn.guarded():
                add("cairo-unprotected-upgrade", "access-control", "high", fn,
                    f"{fn.name} replaces the class with no caller check")
            if (fn.l1_handler and fn.writes_state()
                    and "from_address" in fn.params
                    and not re.search(r"\b(?:assert!?|panic!)\s*\([^;]*from_address",
                                      fn.body)):
                add("cairo-l1-handler-unchecked-sender", "cross-chain-replay", "high", fn,
                    f"{fn.name} handles an L1 message without binding from_address")
            if ("call_contract_syscall" in fn.body or "Dispatcher" in fn.body):
                # Only a bare argument is an attacker-chosen target; `self.x.read()`
                # and a getter call are not, and are left unflagged rather than
                # guessed to be unsafe.
                target_is_param = re.search(
                    r"contract_address\s*:\s*(?!self\b)([a-z_]\w*)\s*(?=[,}\)])",
                    fn.body) is not None
                allow_listed = re.search(
                    r"\b(?:assert!?|panic!)\s*\([^;]*contract_address", fn.body) is not None
                if target_is_param and not allow_listed:
                    add("cairo-untrusted-call-target", "cross-contract", "medium", fn,
                        f"{fn.name} calls a target taken from an argument with no allow-list")
            if ".unwrap()" in fn.body:
                add("cairo-unwrap-dos", "denial-of-service", "low", fn,
                    f"{fn.name} unwraps a fallible result; a failure panics the call")

        uses_owner = any(
            re.search(r"self\.(?:owner|admin)\b", fn.body)
            for fn in contract.functions)
        has_init = any(fn.constructor or fn.l1_handler for fn in contract.functions)
        if uses_owner and not has_init:
            # A module-level lead, anchored on the module line rather than on an
            # arbitrary function that happens to read the slot.
            anchor = CairoFunction("<module>", (), "", "", "", contract.line, "")
            add("cairo-ownerless-init", "access-control", "info", anchor,
                "self.owner is used but no constructor assigns it")
    return flags


def cairo_as_dict(report: CairoSurfaceReport, flags: Iterable[CairoFlag]) -> dict:
    return {"surface": report.to_dict(), "flags": [f.as_dict() for f in flags]}


def render_cairo_markdown(report: CairoSurfaceReport,
                          flags: Iterable[CairoFlag]) -> str:
    lines = [f"# Cairo surface: {report.path}", ""]
    if report.errors:
        lines += ["## Errors", "", *[f"- {e}" for e in report.errors], ""]
    for contract in report.contracts:
        lines += [f"## `{contract.name}` (line {contract.line})", ""]
        lines += ["### Storage", ""]
        lines += [f"- `{name}: {typ}`" for name, typ in contract.state_vars.items()] \
            or ["- none"]
        lines += ["", "### Functions", ""]
        for fn in contract.functions:
            tag = ("constructor" if fn.constructor else
                   "l1_handler" if fn.l1_handler else
                   "external" if fn.external else "internal")
            lines.append(f"- `{fn.name}({fn.params})` [{tag}]")
        lines.append("")
    lines += ["## Candidate leads (a lead, not a finding)", ""]
    lines += [f"- **{f.rule}** [{f.category}] {report.path}:{f.line} — {f.rationale}"
              for f in flags] or ["- none"]
    return "\n".join(lines) + "\n"
