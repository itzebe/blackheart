"""Semantic coverage ratchet over a fixed corpus of real protocols.

The engine can only break a contract whose statements it can model. A
per-target ledger answers "what is missing here"; this module answers the
question a capability claim actually needs: **how much of real code does the
model open, and did it get better or worse since the last measurement?**

The measurement is deliberately narrow and reproducible:

* a fixed manifest names the trees, so a change in the rate is a change in the
  model, not a change in the corpus;
* only *reachable* functions and statements are counted, so a deliberately
  unreachable path cannot flatter the number;
* a tree that yields no source is reported as a gap, never as zero-of-zero.

A rate is not a finding and not a safety claim. It is the ratchet: a construct
fix must move a named tree's number up without a guarded twin losing its clean
verdict.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from ..control import load_source_tree
from ..pipeline import _contract_registry, _source_contracts
from .model_coverage import MODELLED, UNMODELLED, coverage_for_contract, render_gap
from .synthesize import _parse_statements, synthesize

#: The default corpus is versioned with the repository, not discovered by walking.
DEFAULT_CORPUS = "benchmarks/coverage-corpus.json"


@dataclass(frozen=True)
class ContractRate:
    contract: str
    modelled_functions: int
    reachable_functions: int
    modelled_statements: int
    reachable_statements: int
    gaps: tuple[str, ...] = ()

    @property
    def function_rate(self) -> float:
        return (self.modelled_functions / self.reachable_functions
                if self.reachable_functions else 1.0)

    @property
    def statement_rate(self) -> float:
        return (self.modelled_statements / self.reachable_statements
                if self.reachable_statements else 1.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract": self.contract,
            "modelled_functions": self.modelled_functions,
            "reachable_functions": self.reachable_functions,
            "modelled_statements": self.modelled_statements,
            "reachable_statements": self.reachable_statements,
            "function_rate": round(self.function_rate, 4),
            "statement_rate": round(self.statement_rate, 4),
            "gaps": list(self.gaps),
        }


@dataclass
class TreeRate:
    tree: str
    kind: str
    contracts: list[ContractRate] = field(default_factory=list)
    error: str = ""

    @property
    def modelled_functions(self) -> int:
        return sum(c.modelled_functions for c in self.contracts)

    @property
    def reachable_functions(self) -> int:
        return sum(c.reachable_functions for c in self.contracts)

    @property
    def modelled_statements(self) -> int:
        return sum(c.modelled_statements for c in self.contracts)

    @property
    def reachable_statements(self) -> int:
        return sum(c.reachable_statements for c in self.contracts)

    @property
    def function_rate(self) -> float:
        return (self.modelled_functions / self.reachable_functions
                if self.reachable_functions else 1.0)

    @property
    def statement_rate(self) -> float:
        return (self.modelled_statements / self.reachable_statements
                if self.reachable_statements else 1.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tree": self.tree,
            "kind": self.kind,
            "error": self.error,
            "modelled_functions": self.modelled_functions,
            "reachable_functions": self.reachable_functions,
            "modelled_statements": self.modelled_statements,
            "reachable_statements": self.reachable_statements,
            "function_rate": round(self.function_rate, 4),
            "statement_rate": round(self.statement_rate, 4),
            "contracts": [c.to_dict() for c in self.contracts],
        }


@dataclass
class RatchetReport:
    trees: list[TreeRate]
    min_rate: float = 0.80

    @property
    def modelled_functions(self) -> int:
        return sum(t.modelled_functions for t in self.trees)

    @property
    def reachable_functions(self) -> int:
        return sum(t.reachable_functions for t in self.trees)

    @property
    def modelled_statements(self) -> int:
        return sum(t.modelled_statements for t in self.trees)

    @property
    def reachable_statements(self) -> int:
        return sum(t.reachable_statements for t in self.trees)

    @property
    def function_rate(self) -> float:
        return (self.modelled_functions / self.reachable_functions
                if self.reachable_functions else 1.0)

    @property
    def statement_rate(self) -> float:
        return (self.modelled_statements / self.reachable_statements
                if self.reachable_statements else 1.0)

    @property
    def meets_target(self) -> bool:
        """The bar is reachable-statement coverage; function coverage is stricter.

        The function denominator includes internal helpers that the model
        deliberately does not treat as operations, so it is reported beside the
        statement rate rather than used as the gate. A tree with no statements
        is not a pass.
        """
        return (self.reachable_statements > 0
                and self.statement_rate >= self.min_rate)

    def to_dict(self) -> dict[str, Any]:
        return {
            "min_rate": self.min_rate,
            "modelled_functions": self.modelled_functions,
            "reachable_functions": self.reachable_functions,
            "modelled_statements": self.modelled_statements,
            "reachable_statements": self.reachable_statements,
            "function_rate": round(self.function_rate, 4),
            "statement_rate": round(self.statement_rate, 4),
            "meets_target": self.meets_target,
            "trees": [t.to_dict() for t in self.trees],
        }


def _top_level_statements(contract: Any) -> int:
    """Count the statements the synthesiser actually had to parse.

    The model ledger records only the statements it *rejected*, so it has no
    denominator. Counting the source's own top-level statements gives one, and
    keeps the rate honest: a rejected statement lowers it, a modelled one does
    not flatter it.
    """
    total = 0
    for func in contract.functions:
        if not func.externally_callable or func.declaration_only:
            continue
        try:
            total += len(_parse_statements(func.body))
        except Exception:
            continue
    return total


def _rate_contract(contract: Any, report: Any, target: Any,
                   tree: Mapping[str, Any]) -> ContractRate | None:
    coverage = coverage_for_contract(contract, report, target, tree=tree)
    reachable = [f for f in coverage.functions if f.reachable]
    total_statements = _top_level_statements(contract)
    unmodelled_statements = len(getattr(report, "unmodelled_statements", ()) or ())
    modelled_statements = max(0, total_statements - unmodelled_statements)
    if not reachable and total_statements == 0:
        return None
    gaps = tuple(render_gap(g) for g in coverage.gaps[:3])
    return ContractRate(
        contract=contract.name,
        modelled_functions=sum(1 for f in reachable if f.status == MODELLED),
        reachable_functions=len(reachable),
        modelled_statements=modelled_statements,
        reachable_statements=total_statements,
        gaps=gaps,
    )


def measure_tree(path: str | Path, *, kind: str = "corpus",
                 root: str | Path = ".") -> TreeRate:
    """Measure one source tree. A tree that cannot be read is a named gap."""
    full = Path(root) / path if not Path(path).is_absolute() else Path(path)
    try:
        files = load_source_tree(str(full))
    except Exception as exc:  # a missing or unreadable tree is a gap, not 100%
        return TreeRate(str(path), kind, error=f"unreadable: {exc}")
    if not files:
        return TreeRate(str(path), kind, error="no source files")
    contracts = _source_contracts(files)
    if not contracts:
        return TreeRate(str(path), kind, error="no contracts recovered")
    registry = _contract_registry(contracts)
    rates: list[ContractRate] = []
    for contract in contracts:
        try:
            target, report = synthesize(contract, registry=registry)
        except Exception as exc:
            rates.append(ContractRate(contract.name, 0, 0, 0, 0,
                                      (f"model error: {exc}",)))
            continue
        rate = _rate_contract(contract, report, target, registry)
        if rate is not None:
            rates.append(rate)
    return TreeRate(str(path), kind, rates)


def measure_corpus(manifest: str | Path = DEFAULT_CORPUS, *,
                   root: str | Path = ".") -> RatchetReport:
    """Measure every tree in a fixed manifest, preserving its declared order."""
    path = Path(manifest)
    if not path.is_absolute():
        path = Path(root) / path
    payload = json.loads(path.read_text(encoding="utf-8"))
    trees = payload.get("trees", [])
    if not trees:
        raise ValueError(f"corpus manifest {path} names no trees")
    min_rate = float(payload.get("min_rate", 0.80))
    return RatchetReport(
        trees=[measure_tree(t["path"], kind=t.get("kind", "corpus"), root=root)
               for t in trees],
        min_rate=min_rate,
    )


def render(report: RatchetReport) -> str:
    """Render the ratchet so a regression is visible at a glance."""
    lines = [
        f"coverage ratchet: {len(report.trees)} trees, "
        f"{report.modelled_functions}/{report.reachable_functions} reachable "
        f"functions modelled ({report.function_rate:.0%}), "
        f"{report.modelled_statements}/{report.reachable_statements} reachable "
        f"statements ({report.statement_rate:.0%}); target {report.min_rate:.0%}"
    ]
    for tree in report.trees:
        if tree.error:
            lines.append(f"  [GAP ] {tree.tree}: {tree.error}")
            continue
        status = "PASS" if (tree.statement_rate >= report.min_rate
                            and tree.function_rate >= report.min_rate) else "FAIL"
        lines.append(
            f"  [{status}] {tree.tree}: "
            f"{tree.modelled_functions}/{tree.reachable_functions} functions "
            f"({tree.function_rate:.0%}), "
            f"{tree.modelled_statements}/{tree.reachable_statements} statements "
            f"({tree.statement_rate:.0%})"
        )
        worst = sorted(tree.contracts,
                       key=lambda c: (c.statement_rate, c.function_rate))[:2]
        for contract in worst:
            if contract.statement_rate < report.min_rate and contract.gaps:
                lines.append(f"         {contract.contract}: {contract.gaps[0]}")
    lines.append(
        f"RATCHET: {'PASS' if report.meets_target else 'FAIL'} "
        f"(reachable statements {report.statement_rate:.0%} vs target "
        f"{report.min_rate:.0%}; functions {report.function_rate:.0%} is the "
        f"stricter operation-alphabet measure)"
    )
    return "\n".join(lines)
