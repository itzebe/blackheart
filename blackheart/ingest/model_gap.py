"""A construct-aware profile of what the model cannot read.

``coverage_for_contract`` reports *which* statement is unmodelled (file:line),
but not *what construct* it is, so it cannot say what to model next. This
classifies every unmodelled statement into a named construct, counts it, and
maps it to the objective categories it blinds -- the model's own backlog,
ranked by the bug classes it would unblind.

A construct is a *lead about the model*, never a finding: a gap is code the
model does not read, so a class it lists is a blind spot, not a claim that a bug
is there.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

#: Objective categories (from ``objectives._OBJECTIVE_CATALOG``) a construct
#: blinds while the model cannot read it. ``("*",)`` blinds every class, so it
#: ranks first: a model that cannot read the construct is blind to everything
#: behind it.
CONSTRUCT_BLINDS: dict[str, tuple[str, ...]] = {
    "inline-assembly": ("*",),
    "unknown-identifier": ("*",),
    "unknown-guard-identifier": (
        "access-control", "auth-bypass", "privilege-escalation"),
    "unresolved-internal-call": (
        "accounting-manipulation", "asset-theft", "unbacked-debt"),
    "unmodelled-helper-call": (
        "accounting-manipulation", "asset-theft", "unbacked-debt"),
    "safeerc20-library-call": (
        "asset-theft", "silent-transfer-failure", "accounting-manipulation"),
    "raw-call": ("asset-theft", "access-control", "storage-collision"),
    "membership-guard": ("access-control", "auth-bypass"),
    "bytes-literal": ("signature-bypass", "replay-forgery"),
    "type-expression": ("rounding-precision", "decimals-mismatch"),
    "value-array-local": ("accounting-manipulation", "asset-theft"),
    "value-array-write": ("accounting-manipulation", "state-inconsistency"),
    "loop-bound-keyword": ("denial-of-service", "accounting-manipulation"),
    "unbounded-loop": ("denial-of-service", "accounting-manipulation"),
    "assignment-in-condition": ("accounting-manipulation", "access-control"),
    "struct-literal-write": ("accounting-manipulation", "state-inconsistency"),
    "delete-nested-mapping": ("accounting-manipulation", "access-control"),
    "return-of-unresolved-call": ("accounting-manipulation",),
    "opaque-deployment-value": ("accounting-manipulation", "asset-theft"),
    "try-catch": ("accounting-manipulation", "denial-of-service"),
    "break-continue": ("denial-of-service", "accounting-manipulation"),
    "other": ("*",),
}

#: The SafeERC20 wrappers whose *library* form is ``safeTransfer(token, ...)``.
_SAFE_ERC20 = (
    "safeTransferFrom", "safeTransfer", "safeApprove", "forceApprove",
    "safeIncreaseAllowance", "safeDecreaseAllowance")


#: A Solidity/Vyper elementary type, as it appears when the parser hands an
#: expression through as an identifier (``convert(x, uint256)``, ``empty(bytes32)``).
_TYPE_TOKENS = frozenset({
    "address", "bool", "bytes", "string", "byte",
    "bytes1", "bytes2", "bytes4", "bytes8", "bytes16", "bytes32",
    "int", "int8", "int16", "int32", "int64", "int128", "int256",
    "uint", "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
})

#: A local whose declared type is a value array: ``uint256[] fees = 0``,
#: ``uint256[2] amounts = [...]``, ``uint8[] types = base.asset_types``. The
#: model refuses these on purpose -- binding the elements to zeros would invent
#: values -- so the profile names the shape instead of leaving it unclassified.
_VALUE_ARRAY_LOCAL_RE = re.compile(
    r"^[A-Za-z_]\w*\s*(?:\[\s*\d*\s*\])+\s+[A-Za-z_]\w*\s*=")

#: A list literal written anywhere (``pool[i].coins = [_a, _b]``).
_LIST_LITERAL_RE = re.compile(r"=\s*\[")

#: A membership test: ``require(msg.sender in admins)``, ``x not in [a, b]``.
_MEMBERSHIP_RE = re.compile(r"(?:^|\W)(?:not\s+)?in\s+(?:\[|[A-Za-z_(])")

#: The low-level calls a Vyper/Solidity body can make to a target it chooses.
_RAW_CALLS = ("raw_call", "raw_log", "delegatecall", "staticcall", "callcode")

#: Statement keywords that look like a call because they take parentheses.
_KEYWORDS = (
    "if ", "require", "assert", "revert", "emit", "return", "else", "while",
    "for ", "delete", "throw", "break", "continue")


def _unknown_identifier(statement: str) -> Optional[str]:
    """The identifier an ``unknown identifier(s)`` reason names, if any."""
    match = re.search(r"unknown identifier\(s\)\s*([A-Za-z_]\w*)", statement)
    return match.group(1) if match else None


def unknown_identifier(statement: str) -> Optional[str]:
    """The identifier an ``unknown identifier(s)`` reason names, if any."""
    return _unknown_identifier(statement)


def classify_statement(statement: str) -> str:
    """Name the construct an unmodelled statement uses, or ``"other"``.

    Conservative by design: a statement whose shape is not recognised is
    ``"other"`` (which blinds every class), never a guessed construct -- the
    profile must not overstate what it knows. ``other`` should therefore be
    empty on a real tree: a bucket nobody can act on is a backlog item with no
    name, so a shape that recurs is added here as a rule, not left to guesswork.
    """
    s = (statement or "").strip()
    if not s:
        return "other"
    if s.startswith("guard:"):
        return "unknown-guard-identifier"
    if s.startswith("deployment value"):
        # A deployment-time value (a Vyper ``immutable``) the model cannot
        # represent: an empty array would skip the loop the deployment runs.
        return "opaque-deployment-value"
    if s.startswith(_SAFE_ERC20):
        return "safeerc20-library-call"
    if "declared but not modelled" in s or "which the model could not read" in s:
        return "unmodelled-helper-call"
    if s.startswith(("for ", "while ", "do ", "if ")) and "bound=" in s:
        # Vyper's ``range(a, bound=N)`` annotation is not a value: kept, it made
        # the header unreadable and every iteration a phantom gap (the unroll
        # records it as ``if (k < bound=N)``).
        return "loop-bound-keyword"
    if s.startswith(("for ", "while ", "do ")):
        return "unbounded-loop"
    if s.startswith("break") or s.startswith("continue"):
        return "break-continue"
    if s.startswith("try ") or " catch " in s:
        return "try-catch"
    if "assembly" in s:
        return "inline-assembly"
    ident = _unknown_identifier(s)
    if ident is not None:
        # A bytes literal (``b"..."``) tokenises as the identifier ``b``; a type
        # name is what ``convert``/``empty`` leave behind.
        if ident == "b":
            return "bytes-literal"
        if ident in _TYPE_TOKENS:
            return "type-expression"
        return "unknown-identifier"
    if s.startswith("return"):
        return "return-of-unresolved-call"
    if s.startswith("delete"):
        return "delete-nested-mapping"
    if s.startswith(_RAW_CALLS):
        return "raw-call"
    if _MEMBERSHIP_RE.search(s) and (s.startswith("require") or s.startswith("assert")):
        return "membership-guard"
    if _VALUE_ARRAY_LOCAL_RE.match(s):
        return "value-array-local"
    if _LIST_LITERAL_RE.search(s):
        return "value-array-write"
    if s.startswith("_") and "(" in s:
        return "unresolved-internal-call"
    if re.match(r"^[A-Za-z_]\w*\s*\(", s) and not s.startswith(_KEYWORDS):
        # A bare call in statement position (``upkeep_oracles(xp, amp, D)``):
        # the callee's body is what the model could not read.
        return "unresolved-internal-call"
    if "[" in s and "=" in s and "(" in s:
        return "struct-literal-write"
    if re.match(r"^\([^()]*\)\s*=", s):
        # A tuple destructure the model could not resolve (e.g. a tuple of
        # ``abi.decode`` results into a struct field and a local): the AST front
        # reads the tuple type and Slither names it. Named so it is not ``other``.
        return "tuple-destructure"
    if re.match(r"^[A-Za-z_]\w*\.[A-Za-z_]\w*\s*=[^=]", s) and "(" in s:
        # ``swap.amountOut = ISwapRouterV3(router).exactInput(...)``: an external
        # call (an unmodelled DEX interaction) whose opaque return is written to a
        # struct field. The result is a bounded input, not a value the model can
        # derive; named so the blind spot is actionable rather than ``other``.
        return "struct-field-from-call"
    return "other"


@dataclass(frozen=True)
class ConstructGap:
    construct: str
    count: int
    blinds: tuple[str, ...]
    examples: tuple[str, ...]
    functions: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "construct": self.construct,
            "count": self.count,
            "blinds": list(self.blinds),
            "examples": list(self.examples),
            "functions": list(self.functions),
        }


@dataclass(frozen=True)
class ModelGapProfile:
    statement_gaps: int
    functions_modelled: int
    functions_total: int
    gaps: tuple[ConstructGap, ...]
    next_construct: str
    next_blinds: tuple[str, ...]
    resolved_dependencies: int = 0
    dependency_gaps: tuple[dict, ...] = ()
    #: Reachable operations the model could not cover even when no *statement*
    #: was rejected -- a call to an unmodelled helper, a guard it cannot read. A
    #: clean statement surface is not a complete model, so the profiler says so.
    unmodelled_functions: int = 0
    unmodelled_reasons: tuple[tuple[str, int], ...] = ()

    def verdict_line(self) -> str:
        if self.gaps:
            return (
                f"{self.statement_gaps} unmodelled statement(s) across "
                f"{len(self.gaps)} construct(s); model next: {self.next_construct} "
                f"(unblinds {', '.join(self.next_blinds)})")
        if self.unmodelled_functions:
            top = self.unmodelled_reasons[0][0] if self.unmodelled_reasons else "unrecorded"
            return (
                f"no unmodelled statement in the reachable surface, but "
                f"{self.unmodelled_functions} operation(s) are unmodelled "
                f"(top reason: {top}); a clean statement surface is not a "
                f"complete model")
        if self.functions_total and self.functions_modelled == 0:
            # Zero modelled operations means the profile read no reachable
            # surface, so "no unmodelled statement" would be a clean claim over
            # code the model never opened. A tree of libraries and interfaces is
            # exactly this shape, and it sorts first alphabetically.
            return (
                f"NOTHING MODELLED -- 0 of {self.functions_total} operation(s) "
                f"modelled; the profile did not read a reachable surface, so "
                f"this is not a clean result")
        if not self.functions_total:
            # No contract was opened at all (an empty tree, or a language this
            # profiler does not read). "No unmodelled statement" over zero code
            # is the worst possible claim: a clean verdict about nothing.
            return (
                "NOTHING PROFILED -- 0 operation(s) were read from this tree; "
                "this is not a clean result")
        return "no unmodelled statement in the reachable surface"

    def to_dict(self) -> dict:
        return {
            "statement_gaps": self.statement_gaps,
            "functions_modelled": self.functions_modelled,
            "functions_total": self.functions_total,
            "unmodelled_functions": self.unmodelled_functions,
            "unmodelled_reasons": [list(r) for r in self.unmodelled_reasons],
            "next_construct": self.next_construct,
            "next_blinds": list(self.next_blinds),
            "gaps": [g.to_dict() for g in self.gaps],
            "resolved_dependencies": self.resolved_dependencies,
            "dependency_gaps": list(self.dependency_gaps),
        }


def profile_gaps(gaps: Iterable[dict], *,
                 functions: Iterable = (),
                 dependency_gaps: Iterable = (),
                 resolved_dependencies: int = 0) -> ModelGapProfile:
    """Rank a ledger's unmodelled statements by the bug classes they blind."""
    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    funcs: dict[str, set[str]] = {}
    total = 0
    for gap in gaps:
        if gap.get("kind") != "statement":
            continue
        construct = classify_statement(gap.get("statement", ""))
        counts[construct] = counts.get(construct, 0) + 1
        total += 1
        ex = examples.setdefault(construct, [])
        if len(ex) < 3:
            ex.append(str(gap.get("statement", ""))[:100])
        funcs.setdefault(construct, set()).add(str(gap.get("function", "")))
    rows = [
        ConstructGap(
            construct=construct, count=count,
            blinds=CONSTRUCT_BLINDS.get(construct, ("*",)),
            examples=tuple(examples[construct]),
            functions=tuple(sorted(funcs[construct]))[:6])
        for construct, count in counts.items()
    ]
    # Rank by the number of bug classes the construct blinds, then frequency.
    rows.sort(key=lambda r: (-len(r.blinds), -r.count, r.construct))
    fn_list = list(functions)
    modelled = sum(1 for f in fn_list if getattr(f, "status", "") == "MODELLED")
    # An interface declaration has no body, so it is not a model gap: count only
    # the reachable operations whose *code* the model could not cover.
    unmodelled = [
        f for f in fn_list
        if getattr(f, "status", "") == "UNMODELLED"
        and "interface declaration has no body"
        not in (getattr(f, "reason", "") or "")]
    reason_counts: dict[str, int] = {}
    for f in unmodelled:
        reason = (getattr(f, "reason", "") or "unrecorded").strip()
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
    unmodelled_reasons = tuple(
        sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3])
    dep_dicts = tuple(
        g.to_dict() if hasattr(g, "to_dict") else dict(g) for g in dependency_gaps)
    return ModelGapProfile(
        statement_gaps=total,
        functions_modelled=modelled,
        functions_total=len(fn_list),
        gaps=tuple(rows),
        next_construct=rows[0].construct if rows else "",
        next_blinds=rows[0].blinds if rows else (),
        resolved_dependencies=resolved_dependencies,
        dependency_gaps=dep_dicts,
        unmodelled_functions=len(unmodelled),
        unmodelled_reasons=unmodelled_reasons)


def profile_coverage(coverage) -> ModelGapProfile:
    """Profile one contract's coverage ledger."""
    return profile_gaps(coverage.gaps, functions=coverage.functions)


@dataclass(frozen=True)
class TreeProfile:
    """One pass over a tree: the ledger, the functions, the registry it used."""

    gaps: tuple[dict, ...]
    functions: tuple = ()
    profiled: tuple[str, ...] = ()
    registry: dict = field(default_factory=dict)
    dependency_gaps: tuple = ()
    resolved_dependencies: int = 0
    fetch_report: object = None
    #: Contracts the tree carries but the profile did not open, because a bound
    #: was reached. A profile that silently drops them reads as clean over code
    #: it never read, which is the worst defect this repository can have.
    skipped_contracts: tuple[str, ...] = ()
    total_contracts: int = 0

    @property
    def truncated(self) -> bool:
        return bool(self.skipped_contracts)

    def profile(self) -> ModelGapProfile:
        return profile_gaps(self.gaps, functions=self.functions,
                            dependency_gaps=self.dependency_gaps,
                            resolved_dependencies=self.resolved_dependencies)


def _scan_registry(files: dict[str, str]) -> dict:
    """One surface per name, preferring the declaration that carries the bodies.

    A tree can declare one name twice -- a stub beside the real contract -- and
    letting the last file win modelled the stub. ``tree_registry`` is the one
    rule every reader shares.
    """
    from .solidity import scan_source, tree_registry
    from .vyper_synth import vyper_to_surface

    surfaces = []
    skipped: list[str] = []
    for rel, text in files.items():
        if rel.lower().endswith(".vy"):
            # A Vyper module has no ``contract`` keyword for the Solidity lexer
            # to read, so without this the whole Vyper tree profiled as empty --
            # "no unmodelled statement" from a file that was never opened.
            try:
                surface = vyper_to_surface(text, name=Path(rel).stem, path=rel)
            except Exception as exc:  # noqa: BLE001 - a bad module is a gap
                # Never silent: a module that could not be read is a named gap,
                # not a file that quietly vanished from the profile.
                skipped.append(f"{rel}: {type(exc).__name__}: {exc}")
                continue
            if surface.functions:
                surfaces.append(surface)
            continue
        surfaces.extend(scan_source(text, rel))
    if skipped:
        import sys
        print("model-gaps: unreadable module(s): " + "; ".join(skipped[:5]),
              file=sys.stderr)
    return tree_registry(surfaces)


def profile_tree_detail(path: str, *, contract: str = "", limit: int = 20,
                        resolve_deps: bool = True,
                        fetch_deps: bool = False) -> TreeProfile:
    """The raw material behind ``profile_tree``: gaps, functions and the registry.

    Kept separate so a consumer that needs the surfaces (a selector, a parameter
    list) does not re-run the whole tree and drift from the profile. With
    ``fetch_deps`` the tree's pinned git submodules are materialised first (see
    :mod:`blackheart.ingest.fetch_deps`), so ``resolve_deps`` can read the real
    dependency instead of reporting an unresolved import.
    """
    from ..control import load_source_tree
    from .model_coverage import coverage_for_contract
    from .synthesize import synthesize

    fetch_report = None
    if fetch_deps:
        try:
            from .fetch_deps import fetch_dependencies
            fetch_report = fetch_dependencies(path)
        except Exception:  # noqa: BLE001 - a fetch failure must not sink the profile
            fetch_report = None
    files = load_source_tree(path, suffixes=(".sol", ".vy"))
    registry = _scan_registry(files)
    tree_names = sorted(registry)
    resolved_count = 0
    dep_gaps: tuple = ()
    if resolve_deps:
        try:
            from .import_resolve import resolve_tree
            resolved, dep_gaps = resolve_tree(path)
            for name, resolved_surface in resolved.items():
                registry.setdefault(name, resolved_surface)
            resolved_count = len(resolved)
        except Exception:  # noqa: BLE001 - resolution must not sink the profile
            dep_gaps = ()
    names = [contract] if contract else (
        tree_names if limit <= 0 else tree_names[:limit])
    skipped = tuple(n for n in tree_names if n not in set(names))
    gaps: list[dict] = []
    functions: list = []
    profiled: list[str] = []
    for name in names:
        surface = registry.get(name)
        if surface is None:
            continue
        try:
            target, report = synthesize(surface, registry=registry)
            cov = coverage_for_contract(surface, report, target, tree=registry)
        except Exception:  # noqa: BLE001 - one contract's failure is not the tree's
            continue
        gaps.extend(cov.gaps)
        functions.extend(cov.functions)
        profiled.append(name)
    return TreeProfile(gaps=tuple(gaps), functions=tuple(functions),
                       profiled=tuple(profiled), registry=registry,
                       dependency_gaps=tuple(dep_gaps),
                       resolved_dependencies=resolved_count,
                       fetch_report=fetch_report,
                       skipped_contracts=skipped,
                       total_contracts=len(tree_names))


def profile_tree(path: str, *, contract: str = "", limit: int = 20,
                 resolve_deps: bool = True, fetch_deps: bool = False
                 ) -> tuple[ModelGapProfile, tuple[str, ...]]:
    """Profile a source tree's unmodelled constructs, bounded at ``limit``.

    With ``resolve_deps`` the tree's imports are followed into ``lib/`` /
    ``node_modules`` through the project's remappings, so an inherited guard or
    internal call resolves from the *real* dependency instead of reading as a gap.
    With ``fetch_deps`` the tree's pinned git submodules are materialised first.
    """
    detail = profile_tree_detail(path, contract=contract, limit=limit,
                                 resolve_deps=resolve_deps, fetch_deps=fetch_deps)
    return detail.profile(), detail.profiled
