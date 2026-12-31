"""Universal reachability triage for leads, across every language BLACKHEART reads.

A lead is a *remote* risk only when an unprivileged, remote actor can reach the
flagged code with attacker-influenced input. The identical dangerous shape in a
client SDK, in code that reads node-written state, or behind an explicit bound is
not remote. This module is the one vocabulary and the one algorithm; each language
supplies a thin adapter that projects its own surface onto :class:`Callable`.

Vocabulary (the same labels every layer uses):

* ``REMOTE``      -- reachable, by a reverse call path, from an entry point an
                     ordinary remote caller can drive;
* ``CLIENT_SDK``  -- lives in an SDK / client / wallet / test / mock / vendor tree
                     the server or deployed contract does not run;
* ``DB_INTERNAL`` -- reads internal/persisted state (DB, config, cache, store), so
                     the dangerous value is not attacker-supplied;
* ``BOUNDED``     -- the dangerous value is bounded at the site (an honest check);
* ``NO_ENTRY``    -- not shown reachable from any entry point (library-only / dead);
* ``UNKNOWN``     -- the surface did not provide enough to decide (never a silent
                     ``REMOTE``).

Precedence when classifying a callable:
``BOUNDED`` > ``CLIENT_SDK`` > ``DB_INTERNAL`` > ``REMOTE`` > ``NO_ENTRY``.

A label is triage metadata. A lead is never a finding.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Iterable, Optional, Sequence

REMOTE = "REMOTE"
CLIENT_SDK = "CLIENT_SDK"
DB_INTERNAL = "DB_INTERNAL"
BOUNDED = "BOUNDED"
NO_ENTRY = "NO_ENTRY"
UNKNOWN = "UNKNOWN"

#: Sort weight: a remote lead outranks an otherwise-equal local one; an honest
#: (bounded) decoder and an unreachable library function rank lowest.
REACHABILITY_RANK = {REMOTE: 0, "": 1, UNKNOWN: 1, NO_ENTRY: 2, DB_INTERNAL: 3, CLIENT_SDK: 4, BOUNDED: 5}

#: Directory names whose whole purpose is a client / off-chain / test library the
#: server or deployed contract does not run. Matched as a path *segment* so a
#: relative ``tests/...`` and an absolute ``.../test/...`` both count, while a word
#: like ``latest/`` never matches ``test``.
_CLIENT_DIRS = frozenset({
    "test", "tests", "testdata", "mock", "mocks", "spec", "specs", "fixtures",
    "fixture", "harness", "harnesses", "script", "scripts", "node_modules",
    "vendor", "__tests__", "sdk", "wallet", "clientsdk",
})
#: Substrings that are unambiguous client/tooling markers in a path.
_CLIENT_SUBSTR = ("sdkapi/", "/sdk/", "walletdb", "rpcclient", "spvwallet",
                  "mobileapi", "lightwallet", "/client/", ".pb.go", ".mock.")
#: Directory names that hold internal / persisted state (not attacker-supplied).
_INTERNAL_DIRS = frozenset({
    "db", "database", "chainio", "chainstate", "store", "storage", "cache",
    "config", "leveldb", "bbolt",
})
_INTERNAL_SUBSTR = ("chainio", "database", "blockdb", "leveldb", "bbolt",
                    "chainstate", "db.go")

_INTERNAL_CALL = re.compile(
    r"\b(?:db|ldb|bucket|store|storage|cache|blockStore|blockIndex|dbTx|database)\s*\.\s*"
    r"(?:Get|Put|Fetch|Read|View|Update|Delete|Load|Save)\b"
    r"|\bdbFetch\b|\bdbPut\b|\bdbGet\b|\bFetch(?:Block|Txo|Ring)\w*\b"
)
_BOUND_MAKE = re.compile(r"make\s*\(\s*\[\][^,]*,\s*([A-Za-z_]\w*)")
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


@dataclass(frozen=True)
class Callable:
    """A language-neutral view of one function/method the scanner recovered.

    ``calls`` holds the call expressions the surface already resolved; when a
    surface exposes none, the engine derives them from ``body`` by name, so the
    same reverse-reachability applies to every language.
    """

    name: str
    path: str = ""
    owner: str = ""
    line: int = 0
    body: str = ""
    calls: tuple[str, ...] = ()
    is_entry: bool = False

    def key(self) -> tuple:
        return (self.path, self.line, self.name, self.owner)


def _derive_calls(body: str, names: set[str]) -> tuple[str, ...]:
    if not body:
        return ()
    found = {m.group(1) for m in _CALL_RE.finditer(body) if m.group(1) in names}
    return tuple(sorted(found))


class ReachGraph:
    """Reverse call index (callee -> callers) over a set of callables."""

    def __init__(self, callables: Sequence[Callable]) -> None:
        self._by_key: dict[tuple, Callable] = {}
        self._name_to_keys: dict[str, set[tuple]] = defaultdict(set)
        for c in callables:
            key = c.key()
            self._by_key[key] = c
            self._name_to_keys[c.name].add(key)
        names = set(self._name_to_keys)
        self._callers: dict[tuple, set[tuple]] = defaultdict(set)
        for c in callables:
            caller = c.key()
            calls = c.calls if c.calls else _derive_calls(c.body, names)
            for expression in calls:
                callee = expression.rsplit(".", 1)[-1]
                for callee_key in self._name_to_keys.get(callee, ()):
                    if callee_key != caller:
                        self._callers[callee_key].add(caller)

    def reachable_from_entry(self, c: Callable, *, max_depth: int = 10) -> bool:
        if c.is_entry:
            return True
        seen = {c.key()}
        frontier = [c.key()]
        for _ in range(max_depth):
            next_frontier: list[tuple] = []
            for key in frontier:
                for caller_key in self._callers.get(key, ()):
                    if caller_key in seen:
                        continue
                    seen.add(caller_key)
                    caller = self._by_key.get(caller_key)
                    if caller is not None and caller.is_entry:
                        return True
                    next_frontier.append(caller_key)
            if not next_frontier:
                break
            frontier = next_frontier
        return False


def _has_bound(c: Callable) -> bool:
    m = _BOUND_MAKE.search(c.body or "")
    if not m:
        return False
    var = re.escape(m.group(1))
    return re.search(rf"if\s+{var}\s*>\s*[^;{{\n]{{1,48}}\{{", c.body) is not None


def _segments(path: str) -> list[str]:
    return [p for p in (path or "").replace("\\", "/").lower().split("/") if p]


def _is_client_path(path: str) -> bool:
    low = (path or "").replace("\\", "/").lower()
    if any(tok in low for tok in _CLIENT_SUBSTR):
        return True
    return any(seg in _CLIENT_DIRS for seg in _segments(path)[:-1])


def _is_internal_path(path: str) -> bool:
    low = (path or "").replace("\\", "/").lower()
    if any(tok in low for tok in _INTERNAL_SUBSTR):
        return True
    return any(seg in _INTERNAL_DIRS for seg in _segments(path)[:-1])


def _is_internal(c: Callable) -> bool:
    return _is_internal_path(c.path) or _INTERNAL_CALL.search(c.body or "") is not None


def classify(c: Callable, graph: ReachGraph) -> str:
    """Label one callable. Precedence: BOUNDED > CLIENT_SDK > DB_INTERNAL > REMOTE > NO_ENTRY."""
    if _has_bound(c):
        return BOUNDED
    if _is_client_path(c.path):
        return CLIENT_SDK
    if _is_internal(c):
        return DB_INTERNAL
    return REMOTE if graph.reachable_from_entry(c) else NO_ENTRY


_MINIFIED_LINE = 2000
_MINIFIED_MEAN = 500
# A *registration* names a module (``angular.module("app", [])``); a bundle that
# merely ships the framework contains the same identifier without a name, so the
# quoted-name form is what separates an application from the library it loads.
_APP_PATTERNS = (r"angular\.module\(\s*[\"']", r"vue\.createapp\(",
                 r"react\.createelement\(", r"new vue\(")
_LIB_MARKERS = ("define.amd", "module.exports", ".prototype.", "license")


def looks_minified(text: str) -> bool:
    """A bundle is minified when its lines are enormous (one line is the norm)."""
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return False
    if max(len(ln) for ln in lines) > _MINIFIED_LINE:
        return True
    return sum(len(ln) for ln in lines) / len(lines) > _MINIFIED_MEAN


def vendor_bundle_signature(text: str) -> bool:
    """True for a minified third-party library, false for the app's own bundle.

    The distinction is what a minified file *registers*: a framework app calls
    ``angular.module(...).directive(...)`` and is the target's own code with an
    unresolved entry, while a shipped library only exports (``define.amd``,
    ``module.exports``) and is not an entry point of the target at all.
    """
    low = (text or "").lower()
    if not looks_minified(low):
        return False
    if any(re.search(pattern, low) for pattern in _APP_PATTERNS):
        return False
    return any(marker in low for marker in _LIB_MARKERS)


def classify_path(path: str, text: Optional[str] = None) -> str:
    """Path-only triage for a lead with no callable (e.g. a text-rule scan lead).

    Honest by construction: it returns ``CLIENT_SDK`` / ``DB_INTERNAL`` only when
    the path proves it, ``NO_ENTRY`` when the *content* proves a minified vendor
    bundle (a shipped library's internals are nobody's entry point), and
    ``UNKNOWN`` otherwise -- a path alone cannot prove a line is reachable from a
    remote entry point, and ``UNKNOWN`` is never a silent clean.
    """
    if _is_client_path(path):
        return CLIENT_SDK
    if _is_internal_path(path):
        return DB_INTERNAL
    if text and vendor_bundle_signature(text):
        return NO_ENTRY
    return UNKNOWN


def annotate_flags(flags: Iterable, callables: Optional[Sequence[Callable]] = None, *,
                   path_only: bool = False, texts: Optional[dict[str, str]] = None):
    """Return ``flags`` with ``reachability`` set (frozen dataclasses are replaced).

    With ``callables`` the per-function engine decides (REMOTE / NO_ENTRY included);
    without them (or ``path_only``) the path-only classifier is used.
    """
    flags = list(flags)
    if path_only or callables is None:
        seen = texts or {}
        return tuple(
            replace(f, reachability=classify_path(getattr(f, "path", ""),
                                                  seen.get(getattr(f, "path", ""))))
            for f in flags)

    graph = ReachGraph(callables)
    by_loc: dict[tuple, Callable] = {}
    for c in callables:
        by_loc.setdefault((c.path, c.name), c)
        if c.owner:
            by_loc.setdefault((c.path, f"{c.owner}.{c.name}"), c)

    def _find(flag) -> Optional[Callable]:
        path = getattr(flag, "path", "")
        fn = getattr(flag, "function", "")
        contract = getattr(flag, "contract", "")
        for key in ((path, fn), (path, f"{contract}.{fn}" if contract else fn),
                    (path, fn.rsplit(".", 1)[-1])):
            if key in by_loc:
                return by_loc[key]
        return next((c for c in callables if c.path == path and c.name == fn), None)

    annotated = []
    for flag in flags:
        found = _find(flag)
        annotated.append(replace(
            flag, reachability=classify(found, graph) if found is not None else UNKNOWN))
    return tuple(annotated)


# ---------------------------------------------------------------------------
# Adapters: project each language's recovered surface onto Callable.
#
# They are duck-typed (no import of the scanners) so there is no import cycle:
# ``blackheart.ingest.*`` imports this module, never the other way round.
# ---------------------------------------------------------------------------

def _go_entry(f) -> bool:
    name = f.name.lower()
    return bool(getattr(f, "is_handler", False) or getattr(f, "is_consensus", False)
                or getattr(f, "is_http_handler", False) or f.name == "main"
                or name.startswith(("handle", "serve", "onmessage", "processmessage")))


def callables_from_go(report) -> list[Callable]:
    return [Callable(name=f.name, path=f.path, owner=f.receiver, line=f.line,
                     body=f.body, calls=tuple(getattr(f, "calls", ())), is_entry=_go_entry(f))
            for f in report.functions]


def callables_from_java(report) -> list[Callable]:
    out = []
    for m in report.methods:
        entry = bool(getattr(m, "is_entry", False) or getattr(m, "is_handler", False)
                     or m.name in ("main", "Main"))
        out.append(Callable(name=m.name, path=m.path, owner=m.class_name, line=m.line,
                            body=m.body, calls=tuple(getattr(m, "calls", ())), is_entry=entry))
    return out


def callables_from_csharp(report) -> list[Callable]:
    out = []
    for m in report.methods:
        entry = bool(getattr(m, "is_entry", False) or getattr(m, "is_handler", False)
                     or getattr(m, "class_is_controller", False) and getattr(m, "is_public", False)
                     or m.name in ("Main",))
        out.append(Callable(name=m.name, path=m.path, owner=m.class_name, line=m.line,
                            body=m.body, calls=tuple(getattr(m, "calls", ())), is_entry=entry))
    return out


def callables_from_php(report) -> list[Callable]:
    return [Callable(name=m.name, path=m.path, owner=m.class_name, line=m.line,
                     body=m.body, calls=(), is_entry=bool(getattr(m, "is_entry", False)))
            for m in report.methods]


def callables_from_rust(report) -> list[Callable]:
    out = []
    for mod in report.modules:
        for f in mod.functions:
            out.append(Callable(name=f.name, path=mod.path, owner=getattr(f, "enclosing_impl", ""),
                                line=f.line, body=f.body, calls=(),
                                is_entry=bool(getattr(f, "is_dispatchable", False) or f.name == "main")))
    return out


def callables_from_contract_surface(surface) -> list[Callable]:
    """A Solidity surface: external/public functions are the entry points."""
    out = []
    for fn in surface.functions:
        out.append(Callable(name=fn.name, path=surface.path, owner=surface.name, line=fn.line,
                            body=fn.body, calls=(),
                            is_entry=bool(getattr(fn, "externally_callable", False))))
    return out


def callables_from_vyper(report) -> list[Callable]:
    return [Callable(name=f.name, path=report.path, line=f.line, body=f.body, calls=(),
                     is_entry=bool(getattr(f, "external", False)))
            for f in report.functions]


def _rows_from_flags(flags) -> list[dict]:
    return [{"function": f.function, "path": f.path, "line": f.line,
             "rule": getattr(f, "rule", ""), "reachability": getattr(f, "reachability", "")}
            for f in flags]


def triage_tree(path, language: Optional[str] = None) -> tuple[str, list[dict]]:
    """Triage every flagged item in a tree, for any language ingest supports.

    Returns ``(language, rows)`` where each row is ``{function, path, line, rule,
    reachability}``. Fail-closed: an unsupported or undetectable language raises
    ``ValueError`` (the CLI turns it into exit 2), never a clean empty result.
    """
    from pathlib import Path
    from . import ingest as ingest_pkg

    root = Path(path).expanduser()
    lang = (language or ingest_pkg.detect_language(str(root))).lower()
    if lang == "go":
        return lang, _rows_from_flags(ingest_pkg.evaluate_go(ingest_pkg.ingest_go(root)))
    if lang == "rust":
        return lang, _rows_from_flags(ingest_pkg.evaluate_rust(ingest_pkg.ingest_rust(root)))
    if lang == "java":
        return lang, _rows_from_flags(ingest_pkg.evaluate_java(ingest_pkg.ingest_java(root)))
    if lang == "csharp":
        return lang, _rows_from_flags(ingest_pkg.evaluate_csharp(ingest_pkg.ingest_csharp(root)))
    if lang == "php":
        return lang, _rows_from_flags(ingest_pkg.evaluate_php(ingest_pkg.ingest_php(root)))
    if lang == "vyper":
        rows: list[dict] = []
        files = [root] if root.is_file() else sorted(root.rglob("*.vy"))
        for f in files:
            report = ingest_pkg.scan_vyper(f.read_text(encoding="utf-8", errors="replace"), str(f))
            rows += _rows_from_flags(ingest_pkg.evaluate_vyper(report))
        return lang, rows
    if lang == "solidity":
        solidity_report = ingest_pkg.ingest(root)
        rows = []
        for surface in getattr(solidity_report, "contracts", ()):
            callables = callables_from_contract_surface(surface)
            graph = ReachGraph(callables)
            for c in callables:
                rows.append({"function": c.name, "path": surface.path, "line": c.line,
                             "rule": "", "reachability": classify(c, graph)})
        return lang, rows
    raise ValueError(f"reachability triage does not support language {lang!r}")
