"""Top-tool parity ledger and cross-engine corroboration.

This package adds no vulnerability search engine. It answers two questions the
existing modules could not answer together:

* which capability of each top security tool does BLACKHEART already cover, and
  with which module (or is it an honest gap)?
* when several engines report the same lead, do independent engines actually
  agree, and does a refutation exist?

Corroboration is the edge no single tool has: a lead is promoted only when at
least two independent engines agree and at least one is dynamic. A same-engine
replay is one engine, never two.
"""

from .catalog import (
    CAPABILITIES,
    TOP_TOOLS,
    Capability,
    catalog_payload,
    render_catalog,
)
from .corroborate import Corroboration, Signal, corroborate, dumps

__all__ = [
    "CAPABILITIES",
    "TOP_TOOLS",
    "Capability",
    "Corroboration",
    "Signal",
    "catalog_payload",
    "corroborate",
    "dumps",
    "render_catalog",
]
