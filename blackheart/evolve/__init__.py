"""Evolving research memory (mission Part 5).

This package extends BLACKHEART's existing research memory
(:mod:`blackheart.research`) with a *typed* knowledge store that keeps the four
epistemic levels strictly apart:

  * ``PROVEN_FACT``            -- a deterministic local observation (a harness run,
                                  a fuzzer counterexample) reproducible on demand.
  * ``EXPERIMENTAL_OBSERVATION`` -- a single run result, informative but not yet
                                  reproduced.
  * ``INDEPENDENTLY_VERIFIED`` -- a conclusion an independent verifier reached from
                                  the evidence.
  * ``MODEL_HYPOTHESIS``       -- text an LLM produced. This is a *lead*, never
                                  security knowledge.

The one hard rule (mission Part 5, Engineering Constitution §3): an unverified
model statement must never become permanent security knowledge. Only
``PROVEN_FACT`` and ``INDEPENDENTLY_VERIFIED`` entries are returned by
:meth:`EvolvingMemory.durable_knowledge`, and even those are withheld when their
target revision or authorization context no longer matches the present -- so an
old memory can never silently override current source, a new revision, or a
revoked scope.

Every entry carries provenance, target/version context, confidence, timestamps,
and evidence references.
"""

from __future__ import annotations

from .memory import (
    CATEGORIES,
    KnowledgeEntry,
    KnowledgeKind,
    KnowledgeProvenance,
    EvolvingMemory,
    RetrievalResult,
)
from .adversarial import (
    AdversarialResearch,
    CandidateHypothesis,
    Challenge,
    ReproductionResult,
    ResearchRun,
    Verdict,
)
from .benchmark import (
    BenchmarkTask,
    ClientRunner,
    FixtureRunner,
    ModelBenchmark,
    ModelScore,
    build_corpus,
    compare,
    regression_check,
)
from .improve import (
    PROTECTED_PATHS,
    RoutingBenchmark,
    SelfImprovementEngine,
)
from .pipeline import CycleReport, ResearchPipeline
from .reproduce import LocalReproducer

__all__ = [
    "KnowledgeKind", "KnowledgeEntry", "KnowledgeProvenance", "EvolvingMemory",
    "RetrievalResult", "CATEGORIES",
    "AdversarialResearch", "CandidateHypothesis", "Challenge", "ReproductionResult",
    "ResearchRun", "Verdict",
    "BenchmarkTask", "ClientRunner", "FixtureRunner", "ModelBenchmark", "ModelScore",
    "build_corpus", "compare", "regression_check",
    "PROTECTED_PATHS", "RoutingBenchmark", "SelfImprovementEngine",
    "CycleReport", "ResearchPipeline", "LocalReproducer",
]
