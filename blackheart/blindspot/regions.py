"""The functions a source model cannot read, named so they can still be fuzzed."""

from __future__ import annotations

from dataclasses import dataclass

from ..ingest.model_gap import classify_statement, profile_tree_detail

#: A function the statement parser rejected outright carries no statement gap,
#: so it would otherwise be invisible to the targeting pass.
FUNCTION_CONSTRUCT = "unmodelled-function"


@dataclass(frozen=True)
class BlindRegion:
    contract: str
    function: str
    constructs: tuple[str, ...]
    statements: tuple[str, ...]
    path: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "function": self.function,
            "constructs": list(self.constructs),
            "statements": list(self.statements),
            "path": self.path,
            "line": self.line,
        }

    def label(self) -> str:
        return f"{self.contract}.{self.function}"


def blind_regions(path: str, *, contract: str = "", limit: int = 200,
                  resolve_deps: bool = True,
                  detail=None) -> tuple[BlindRegion, ...]:
    """Every function whose body the model could not fully read.

    Grouped per function so a campaign targets the entry point, not a line: a
    function with one unread statement still executes, and its calldata is what
    an attacker controls.
    """
    if detail is None:
        detail = profile_tree_detail(path, contract=contract, limit=limit,
                                     resolve_deps=resolve_deps)
    functions = {
        (name, fn.name): fn
        for name, surface in getattr(detail, "registry", {}).items()
        for fn in getattr(surface, "functions", ())
    }
    rows: dict[tuple[str, str], dict] = {}
    for gap in detail.gaps:
        kind = gap.get("kind")
        if kind not in ("statement", "function"):
            continue
        name = str(gap.get("contract") or "")
        function = str(gap.get("function") or gap.get("name") or "")
        if not function:
            continue
        if kind == "function" and gap.get("status") != "UNMODELLED":
            continue
        surface_fn = functions.get((name, function))
        row = rows.setdefault((name, function), {
            "constructs": set(), "statements": [],
            "path": str(gap.get("path") or ""), "line": int(gap.get("line") or 0),
            "visibility": str(gap.get("visibility") or
                              getattr(surface_fn, "visibility", "") or ""),
        })
        if kind == "statement":
            statement = str(gap.get("statement") or "")
            row["constructs"].add(classify_statement(statement))
            if statement and len(row["statements"]) < 3:
                row["statements"].append(statement[:160])
        else:
            row["constructs"].add(FUNCTION_CONSTRUCT)
            reason = str(gap.get("reason") or "")
            if reason and not row["statements"]:
                row["statements"].append(reason[:160])
    out: list[BlindRegion] = []
    for (name, function), row in sorted(rows.items()):
        surface_fn = functions.get((name, function))
        # Only an entry point is a target: an internal helper is reached through
        # the external function that calls it, which the ledger already marks
        # unmodelled, so seeding calldata for the helper itself would be noise.
        if row["visibility"] not in ("external", "public"):
            continue
        if getattr(surface_fn, "declaration_only", False):
            continue
        out.append(BlindRegion(
            contract=name, function=function,
            constructs=tuple(sorted(row["constructs"])),
            statements=tuple(row["statements"]),
            path=row["path"], line=row["line"]))
    return tuple(out)
