"""Manipulation ideation: how a protocol can be made to release value.

The package is a lead source, never a finding engine. It composes the
catalog, the surface matcher, the chain composer and the plan layer; every
output is a hypothesis with a probe, and none is promoted without evidence.
"""

from .catalog import (
    BY_FAMILY,
    BY_ID,
    CATALOG,
    FAMILIES,
    MANIPULATION_DOCTRINE,
    ManipulationPrimitive,
    validate_catalog,
)
from .chains import Chain, COMPOSES, compose_chains
from .finding import plan_to_finding_records, write_plan_findings
from .match import (
    LEAD,
    UNTESTABLE,
    Candidate,
    ManipulationReport,
    match_contract,
    match_contracts,
    resolve_oracle_consumers,
)
from .plan import HONESTY, ManipulationPlan, build_plan
from .prober import (
    HONESTY as PROBE_HONESTY,
    ProbeRun,
    probe_template,
    render_probe,
    run_probe,
)
from .model import (
    ModelResult,
    ModelRun,
    ModelTarget,
    model_source,
    run_model,
)

__all__ = [
    "BY_FAMILY",
    "BY_ID",
    "CATALOG",
    "COMPOSES",
    "Candidate",
    "Chain",
    "FAMILIES",
    "HONESTY",
    "LEAD",
    "MANIPULATION_DOCTRINE",
    "ManipulationPlan",
    "ManipulationPrimitive",
    "ManipulationReport",
    "ModelResult",
    "ModelRun",
    "ModelTarget",
    "PROBE_HONESTY",
    "ProbeRun",
    "UNTESTABLE",
    "build_plan",
    "compose_chains",
    "match_contract",
    "match_contracts",
    "model_source",
    "plan_to_finding_records",
    "probe_template",
    "render_probe",
    "resolve_oracle_consumers",
    "run_model",
    "run_probe",
    "validate_catalog",
    "write_plan_findings",
]
