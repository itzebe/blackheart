"""The continuous-learning pipeline (mission Parts 3, 4, 5, 6).

One object -- :class:`ResearchPipeline` -- that wires the pieces together so a
research cycle actually *learns*:

    retrieve prior memory  ->  route to the best-measured models  ->
    run the adversarial pipeline  ->  persist the outcome  ->
    feed measured performance back into routing for the next cycle

The feedback edge is the point: after a benchmark, the router consults the
measured per-role accuracy instead of the documented prior, so a later cycle
routes to whichever model actually performed best. Everything is deterministic
given the same fixtures, and every step is recorded so the CLI can explain *why* a
model was chosen and what memory was used.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..llm import LLMClient, ModelRouter, load_config
from ..llm.accounting import AuditLog, UsageLedger
from .adversarial import AdversarialResearch, Reproducer, ResearchRun
from .benchmark import ModelBenchmark, ModelScore, ModelRunner, compare
from .memory import EvolvingMemory, KnowledgeKind


@dataclass
class CycleReport:
    target: str
    routing: dict = field(default_factory=dict)
    memory_used: list[dict] = field(default_factory=list)
    memory_withheld: list[dict] = field(default_factory=list)
    run: dict = field(default_factory=dict)
    verdict: str = ""
    simulated: bool = True
    independent_models: bool = False

    def to_dict(self) -> dict:
        return {
            "target": self.target, "routing": self.routing,
            "memory_used": self.memory_used, "memory_withheld": self.memory_withheld,
            "run": self.run, "verdict": self.verdict, "simulated": self.simulated,
            "independent_models": self.independent_models,
        }


class ResearchPipeline:
    def __init__(
        self,
        *,
        workdir: str | Path = "research/private/evolve",
        config=None,
        client: Optional[LLMClient] = None,
        memory: Optional[EvolvingMemory] = None,
        measured: Optional[dict] = None,
        allow_simulation: bool = True,
    ) -> None:
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.config = config or load_config()
        self.ledger = UsageLedger(self.workdir / "usage.jsonl")
        self.audit = AuditLog(self.workdir / "external-requests.jsonl")
        self.client = client or LLMClient(
            self.config, ledger=self.ledger, audit=self.audit,
            allow_simulation=allow_simulation,
        )
        self.memory = memory or EvolvingMemory(self.workdir, "research")
        self.measured: dict = measured or {}

    # ------------------------------------------------------------------ #
    def router(self, *, allow_paid: bool = False) -> ModelRouter:
        """A router that consults measured performance and recorded latency."""
        latency = self._latency_from_ledger()
        benchmarks = _as_router_benchmarks(self.measured)
        return ModelRouter(self.config, benchmarks=benchmarks,
                           budgets=self.client.budgets, latency=latency,
                           allow_paid=allow_paid)

    def _latency_from_ledger(self) -> dict:
        means: dict[str, list[float]] = {}
        for e in self.ledger.events():
            if e.get("ok") and not e.get("simulated"):
                means.setdefault(f"{e['provider']}/{e['model']}", []).append(
                    float(e.get("latency_s", 0.0)))
        return {k: sum(v) / len(v) for k, v in means.items() if v}

    # ------------------------------------------------------------------ #
    def cycle(
        self,
        *,
        target: str,
        target_context: str,
        target_revision: str = "",
        authorization_ref: str = "",
        scope_reference: str = "",
        in_scope: Optional[bool] = None,
        duplicate_known: Optional[bool] = None,
        authorization_gate_passed: Optional[bool] = None,
        reproducer: Optional[Reproducer] = None,
        classification=None,
        max_hypotheses: int = 3,
    ) -> CycleReport:
        from ..llm.models import DataClassification

        classification = classification or DataClassification.INTERNAL

        # 1. Retrieve prior memory, honouring revision/authorization guards.
        retrieval = self.memory.retrieve(
            target=target,
            current_revision=target_revision or None,
            authorization_ref=authorization_ref or None,
        )
        prior_knowledge = [
            {"entry_id": e.entry_id, "kind": e.kind, "summary": e.summary,
             "durable": bool(e.is_durable())}
            for e in retrieval.entries
        ]
        report = CycleReport(
            target=target,
            memory_used=[{"entry_id": e.entry_id, "kind": e.kind, "summary": e.summary}
                         for e in retrieval.entries],
            memory_withheld=retrieval.withheld,
        )

        # 2. Route the research roles.
        router = self.router()
        report.routing = {
            role: router.route(role, classification=classification,
                               context_tokens=len(target_context) // 4).to_dict()
            for role in ("hypothesis-generator", "source-code-investigator",
                         "false-positive-challenger")
        }

        # 3. Adversarial research.
        research = AdversarialResearch(self.client, router, memory=self.memory)
        run: ResearchRun = research.run(
            target=target, target_context=target_context,
            target_revision=target_revision, authorization_ref=authorization_ref,
            scope_reference=scope_reference, in_scope=in_scope,
            duplicate_known=duplicate_known, authorization_gate_passed=authorization_gate_passed,
            reproducer=reproducer, classification=classification,
            max_hypotheses=max_hypotheses,
            prior_knowledge=prior_knowledge,
        )
        report.run = run.to_dict()
        report.verdict = run.verdict
        report.simulated = run.simulated
        report.independent_models = run.independent_models
        return report

    # ------------------------------------------------------------------ #
    def benchmark(self, runners: dict[str, ModelRunner]) -> list[ModelScore]:
        """Run the model benchmark and record the results for routing feedback."""
        bench = ModelBenchmark()
        scores = [bench.evaluate(r, name=name) for name, r in runners.items()]
        ranked = compare(scores)
        # Feed the measured results back into routing.
        for s in scores:
            self.measured[s.model] = {
                "hypothesis-generator": s.hypothesis_precision,
                "false-positive-challenger": 1.0 - s.false_positive_rate,
                "source-code-investigator": s.hypothesis_precision,
                "overall": round(
                    0.4 * s.hypothesis_precision + 0.3 * s.gate_compliance
                    + 0.3 * (1.0 - s.false_positive_rate), 4),
            }
            self.memory.record(
                _model_performance_entry(s)
            )
        return ranked

    # ------------------------------------------------------------------ #
    def usage(self) -> dict:
        return self.ledger.summary()

    def memory_summary(self) -> dict:
        return self.memory.summary()


def _as_router_benchmarks(measured: dict) -> dict:
    out: dict = {}
    for key, per_role in measured.items():
        out[key] = {f"role:{r}": v for r, v in per_role.items() if r != "overall"}
        if "overall" in per_role:
            out[key]["overall"] = per_role["overall"]
    return out


def _model_performance_entry(score: ModelScore):
    from .memory import KnowledgeEntry, KnowledgeProvenance

    return KnowledgeEntry(
        entry_id=f"model-performance:{score.model}",
        kind=KnowledgeKind.EXPERIMENTAL_OBSERVATION.value,
        category="model-performance",
        target=score.model,
        summary=(f"benchmark: precision={score.hypothesis_precision:.3f} "
                 f"fp_rate={score.false_positive_rate:.3f} "
                 f"gate={score.gate_compliance:.3f}"),
        confidence="medium" if not score.simulated else "low",
        provenance=KnowledgeProvenance(
            source="model" if not score.simulated else "fixture",
            simulated=score.simulated),
        tags=["benchmark", "routing"],
    )
