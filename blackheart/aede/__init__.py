"""AEDE -- the universal automatic adversarial research loop, one entry point.

A freshly ingested codebase runs the whole pipeline with **no manual vulnerability-
class selection**::

    intake -> stack / tool gaps -> formulate (8 levers, original) -> algebraic
    relations (6 families, original) -> experiments -> refinement -> verdict ->
    coverage -> diversity -> persistence

Adds no engine: every step delegates to a tested module and the result carries that
module's own verdict. Load-bearing rules:

* **Original hypotheses, not signatures** -- the hypotheses come from the target's
  *structure* (the eight ``formulate`` levers and the six ``relations.algebra``
  families derived from observed behaviour), never from a name in a comment.
* **A bounded negative is never "clean"** -- ``FALSIFIED`` only with a reproduced
  sequence; else ``HELD`` (not found inside the bound), ``LEADS_ONLY`` (untestable
  leads), ``INCOMPLETE`` (a model gap) or ``BLIND`` (no executable model).
* **Coverage travels with the verdict** -- ``coverage`` carries the modelled/total
  denominator so "nothing found" is a statement about what was read.
* **Universal** -- the model dispatch is the tree's (``source_model``), so Solidity,
  Vyper, Rust/Anchor, JS/TS and Python are falsified by the same code; a stack with
  no executable model is ``BLIND`` with its leads named untestable.
* **Graceful degradation** -- a missing tool or reviewer is a named gap, never a
  crash and never a silent pass.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

FALSIFIED = "FALSIFIED"
HELD = "HELD"
LEADS_ONLY = "LEADS_ONLY"
INCOMPLETE = "INCOMPLETE"
BLIND = "BLIND"


@dataclass
class AedeResult:
    """The artifact of one automatic research run over a codebase."""

    source: str
    language: str = ""
    tier: str = BLIND
    model: str = ""
    stack: dict[str, Any] = field(default_factory=dict)
    tool_gaps: list[dict] = field(default_factory=list)
    levers: dict[str, int] = field(default_factory=dict)
    algebraic: list[str] = field(default_factory=list)
    broken: list[str] = field(default_factory=list)
    experiments: list[dict] = field(default_factory=list)
    refinement: dict[str, Any] = field(default_factory=dict)
    coverage: dict[str, Any] = field(default_factory=dict)
    tool_report: dict[str, Any] = field(default_factory=dict)
    coverage_gap: list[str] = field(default_factory=list)
    verdict: str = BLIND
    blind_spots: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def diversity(self) -> int:
        """Distinct hypothesis sources that produced a testable claim -- the eight
        levers plus the six algebraic families actually derived."""
        return len(self.levers) + len({_family(r) for r in self.algebraic})

    @property
    def coverage_fraction(self) -> float | None:
        modelled = self.coverage.get("modelled")
        total = self.coverage.get("total")
        if not total:
            return None
        return modelled / total

    def to_dict(self) -> dict:
        return {
            "source": self.source, "language": self.language, "tier": self.tier,
            "model": self.model, "stack": dict(self.stack),
            "tool_gaps": list(self.tool_gaps), "levers": dict(self.levers),
            "algebraic": list(self.algebraic), "broken": list(self.broken),
            "experiments": list(self.experiments), "refinement": dict(self.refinement),
            "coverage": dict(self.coverage), "tool_report": dict(self.tool_report),
            "coverage_gap": list(self.coverage_gap), "verdict": self.verdict,
            "diversity": self.diversity,
            "coverage_fraction": self.coverage_fraction,
            "blind_spots": list(self.blind_spots), "note": self.note,
        }

    def render(self) -> str:
        cov = self.coverage_fraction
        cov_line = (f"{self.coverage.get('modelled', 0)}/{self.coverage.get('total', 0)}"
                    f" ({cov:.0%})" if cov is not None else "n/a")
        lines = [f"aede: {self.source} -- {self.verdict}",
                 f"  language {self.language or 'unknown'} | model {self.model or 'none'}"
                 f" | tier {self.tier}",
                 f"  levers {dict(sorted(self.levers.items()))} | algebraic "
                 f"{len(self.algebraic)} | broken {len(self.broken)} | diversity "
                 f"{self.diversity}",
                 f"  coverage {cov_line}"]
        for experiment in self.experiments:
            lines.append(f"  EXPERIMENT {experiment.get('relation', '')}: "
                         f"{' -> '.join(experiment.get('sequence', []))}")
        if self.tool_gaps:
            lines.append("  tool gaps: " + ", ".join(
                str(g.get("language", g.get("name", "?"))) for g in self.tool_gaps[:8]))
        if self.coverage_gap:
            lines.append("  coverage gap (no executable model): " +
                         ", ".join(self.coverage_gap))
        if self.tool_report.get("status"):
            lines.append(f"  tools: {self.tool_report['status']}"
                         + (f" (installed {self.tool_report['installed']})"
                            if self.tool_report.get("installed") else ""))
        if self.refinement:
            lines.append(f"  refinement: {self.refinement.get('status', '')} "
                         f"@depth {self.refinement.get('depth', '')}")
        if self.blind_spots:
            lines.append("  blind spots:")
            lines.extend(f"    - {s}" for s in self.blind_spots)
        if self.note:
            lines.append(f"  note: {self.note}")
        lines.append("  a research run produces leads about the model, never findings")
        return "\n".join(lines)


def _family(rel_id: str) -> str:
    return rel_id.split(":", 1)[0] if ":" in rel_id else rel_id


def _stack_summary(root: str) -> dict:
    from ..toolchain.detect import detect_stack

    try:
        report = detect_stack(root)
        langs = list(getattr(report, "security_relevant_languages", []) or [])
        return {"languages": langs, "primary": langs[0] if langs else "",
                "complete": bool(getattr(report, "complete", False))}
    except Exception as exc:  # noqa: BLE001 -- detection failing is a named gap
        return {"error": f"{type(exc).__name__}: {exc}"}


def _tool_gaps(root: str, *, install: bool = False,
               runner: Any = None) -> tuple[list[dict], dict]:
    """The tools the detected stack still needs.

    A **plan** by default; with ``install`` (explicit consent) the missing tools are
    installed through the pinned installers and the report says which landed. The
    resolver still decides, so a command that exited zero but left the tool missing is
    reported as a gap.
    """
    try:
        from ..toolchain.autoprovision import provision

        report = provision(root, install=install, runner=runner)
        return [dict(g) for g in report.get("remaining", [])], dict(report)
    except Exception as exc:  # noqa: BLE001
        return [], {"error": f"{type(exc).__name__}: {exc}"}


def _coverage(target: Any, report: Any) -> dict:
    ledger = getattr(report, "coverage", None)
    if isinstance(ledger, dict):
        return dict(ledger)
    return {"complete": getattr(report, "complete", None)}


def run_aede(path: str, *, contract: str = "", depth: int = 3,
             budget: int = 200_000, refine: bool = True,
             memory: Any = None, install_tools: bool = False,
             tool_runner: Any = None) -> AedeResult:
    """Run the whole automatic research loop over one codebase.

    ``refine`` re-runs a stopped target at ``depth + 1`` -- a miss inside the bound is
    escalated once, never treated as a proof of safety.
    """
    from ..formulate import formulate
    from ..relations.algebra import derive_algebraic_relations
    from ..relations.discover import discover
    from ..toolchain.detect import detect_stack

    result = AedeResult(source=path)
    result.stack = _stack_summary(path)
    result.tool_gaps, result.tool_report = _tool_gaps(
        path, install=install_tools, runner=tool_runner)

    report = formulate(source=path, contract=contract, depth=depth,
                       budget=budget, widen=2)
    result.language = getattr(report, "language", "") or result.stack.get("primary", "")
    result.tier = getattr(report, "tier", BLIND)
    result.model = getattr(report, "model", "")
    result.levers = dict(report.levers)
    result.verdict = getattr(report, "status", BLIND)
    result.blind_spots.extend(report.blind_spots)
    result.note = getattr(report, "note", "")
    for hypothesis in getattr(report, "found", []):
        lever = getattr(hypothesis, "lever", None)
        result.experiments.append({
            "relation": lever.value if lever is not None else "lever",
            "sequence": list(getattr(hypothesis, "sequence", []) or []),
            "kind": "lever",
        })
    if result.tier == BLIND:
        return result

    target = getattr(report, "target", None)
    if target is None:
        result.verdict = BLIND
        return result

    # 6. The six algebraic families -- the new original-hypothesis source.
    try:
        relations, _note = derive_algebraic_relations(target)
    except Exception as exc:  # noqa: BLE001
        relations = []
        result.blind_spots.append(f"algebraic derivation failed: {type(exc).__name__}")
    result.algebraic = [r.rel_id for r in relations]
    if relations:
        try:
            discovery = discover(target, relations=relations, max_depth=depth,
                                 max_states=budget)
        except Exception as exc:  # noqa: BLE001
            discovery = None
            result.blind_spots.append(f"algebraic search failed: {type(exc).__name__}")
        if discovery is not None:
            for verdict in discovery.verdicts:
                if getattr(verdict, "status", "") == "CANDIDATE":
                    relation = verdict.relation
                    result.broken.append(relation.rel_id)
                    result.experiments.append({
                        "relation": relation.rel_id,
                        "sequence": [f"{a}:{_short(o)}" for a, o in verdict.sequence],
                        "kind": "algebraic",
                    })
            result.coverage = _coverage(target, discovery)

    # The coverage gap: production languages the loop could not execute.
    executable = result.stack.get("languages") or []
    if result.language:
        result.coverage_gap = [lang for lang in executable if lang != result.language]
    elif executable:
        result.coverage_gap = list(executable)

    # 7. Verdict: a reproduced sequence (lever or algebraic) falsifies; else honest.
    if result.broken or any(e["kind"] == "lever" for e in result.experiments):
        result.verdict = FALSIFIED
    elif result.levers:
        result.verdict = HELD
    else:
        result.verdict = LEADS_ONLY
    if result.coverage.get("complete") is False and result.verdict != FALSIFIED:
        result.verdict = INCOMPLETE

    # 8. Refinement: a stopped target is escalated once to a deeper bound.
    if refine and result.verdict in (HELD, INCOMPLETE, LEADS_ONLY):
        deeper = formulate(source=path, contract=contract, depth=depth + 1,
                           budget=budget, widen=2)
        found_deep = list(getattr(deeper, "found", []))
        result.refinement = {"status": getattr(deeper, "status", ""),
                             "depth": depth + 1, "found": len(found_deep)}
        if found_deep:
            result.verdict = FALSIFIED
            for hypothesis in found_deep:
                lever = getattr(hypothesis, "lever", None)
                result.experiments.append({
                    "relation": lever.value if lever is not None else "lever",
                    "sequence": list(getattr(hypothesis, "sequence", []) or []),
                    "kind": "lever-refined",
                })

    # 9. Persistence: record the run so the next session continues from it.
    if memory is not None:
        try:
            _persist(memory, result)
        except Exception as exc:  # noqa: BLE001
            result.blind_spots.append(f"memory not persisted: {type(exc).__name__}")

    if not result.levers and not result.algebraic:
        result.blind_spots.append(
            "no hypothesis source (lever or family) could be derived from this target")
    return result


def _short(operation: str) -> str:
    return operation.split(".")[-1] if "." in operation else operation


def _persist(memory: Any, result: AedeResult) -> None:
    record = getattr(memory, "record", None) or getattr(memory, "add", None)
    if record is None:
        return
    for relation in result.broken:
        record({"kind": "aede-relation", "relation": relation,
                "source": result.source, "verdict": result.verdict})


__all__ = ["AedeResult", "run_aede", "FALSIFIED", "HELD", "LEADS_ONLY",
           "INCOMPLETE", "BLIND"]
