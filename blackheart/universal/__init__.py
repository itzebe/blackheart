"""Universal, self-configuring, autonomous research intake.

BLACKHEART already had the engines: the certifier, the value engine, the
independent verifier, the bounty gate, the source pipeline, the toolchain
provisioner, the environment adapters, the language registry and the scanner. What
it did not have was a single layer that takes *an arbitrary published programme*,
works out what it is, gets the tools, builds any missing integration, and starts
research -- without the operator hand-configuring a chain.

This package is that layer. It **adds no search engine**; it composes the tested
ones and closes the five gaps that stood between "a program URL" and "research
running":

* :mod:`.ingest` -- any programme details in, one immutable, provenance-carrying
  engagement record out, with a fail-closed decision.
* :mod:`.ecosystems` -- environments as **data**, so a new chain is a JSON
  descriptor, not a code change.
* :mod:`.discovery` -- what the target *is*: VM, languages, build, storage,
  accounts, crypto, proxies, local runtimes, and the tools that are missing.
* :mod:`.toolchain` -- plan, install through pinned recipes, verify by
  re-resolution, record a manifest, reuse it, roll it back.
* :mod:`.adapters` -- turn a documented interface into a working backend, and
  trust it only after real reference-behaviour checks pass.
* :mod:`.semantics` -- one chain-independent representation for every frontend.
* :mod:`.store` -- versioned, chained capability memory so a second engagement
  reuses the first.
* :mod:`.run` -- the one command, with resume and per-engagement isolation.

The doctrine of the whole layer is the repository's: a lead is never a finding, a
bounded negative is never clean, a generated adapter is never trusted because it
compiles, and nothing is reported that a command did not actually produce.
"""

from __future__ import annotations

from .adapters import (
    AdapterBuildResult,
    AdapterDescriptor,
    AdapterFactory,
    GeneratedAdapter,
    descriptor_from_dict,
    load_descriptors,
)
from .discovery import TechnologyReport, ToolRequirement, discover_technology
from .ecosystems import (
    EcosystemDescriptor,
    EcosystemMatch,
    EcosystemRegistry,
    default_registry,
    discover_ecosystems,
)
from .gaps import CapabilityGap, GapReport, analyse_gaps, render_gaps
from .ingest import (
    EngagementDecision,
    IngestBundle,
    ingest_bundle,
    load_bundle,
    render_decision,
)
from .record import (
    AUTHORIZATION_STATUSES,
    Confidence,
    EngagementRecord,
    ScopeItem,
    SourceRef,
    merge_scope,
)
from .run import PHASES, UniversalResult, UniversalRunner, default_root
from .semantics import (
    SEntity,
    SFunction,
    SInvariant,
    SStateVar,
    SemanticGraph,
    build_semantic_graph,
)
from .store import CapabilityRecord, CapabilityStore
from .toolchain import ToolchainBuild, ToolchainBuilder, default_install_root

__all__ = [
    "AUTHORIZATION_STATUSES",
    "AdapterBuildResult",
    "AdapterDescriptor",
    "AdapterFactory",
    "CapabilityGap",
    "CapabilityRecord",
    "CapabilityStore",
    "Confidence",
    "EcosystemDescriptor",
    "EcosystemMatch",
    "EcosystemRegistry",
    "EngagementDecision",
    "EngagementRecord",
    "GapReport",
    "GeneratedAdapter",
    "IngestBundle",
    "PHASES",
    "SEntity",
    "SFunction",
    "SInvariant",
    "SStateVar",
    "ScopeItem",
    "SemanticGraph",
    "SourceRef",
    "TechnologyReport",
    "ToolRequirement",
    "ToolchainBuild",
    "ToolchainBuilder",
    "UniversalResult",
    "UniversalRunner",
    "analyse_gaps",
    "build_semantic_graph",
    "default_install_root",
    "default_registry",
    "default_root",
    "descriptor_from_dict",
    "discover_ecosystems",
    "discover_technology",
    "ingest_bundle",
    "load_bundle",
    "load_descriptors",
    "merge_scope",
    "render_decision",
    "render_gaps",
]
