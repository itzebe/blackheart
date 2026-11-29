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
from .match import (
    LEAD,
    UNTESTABLE,
    Candidate,
    ManipulationReport,
    match_contract,
    match_contracts,
)
from .plan import HONESTY, ManipulationPlan, build_plan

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
    "UNTESTABLE",
    "build_plan",
    "compose_chains",
    "match_contract",
    "match_contracts",
    "validate_catalog",
]
