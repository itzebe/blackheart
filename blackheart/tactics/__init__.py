"""Learned attack tactics: read from public sources, matched, and composed.

The corpus is how BLACKHEART gets better over time without a human installing
anything: ``tactics ingest`` reads public registries, catalogues and write-ups,
extracts a tactic only when the document carries a mechanism, a distinctive
signal and a modelled objective class, and merges it by content fingerprint.
``tactics compose`` records new ``A then B`` tactics from what is already known.

Nothing here is an engine and nothing here is a finding: a tactic is a lead with
a probe, and only a certified witness becomes evidence.
"""

from .compose import COMPOSES, MAX_COMPOSED, Match, compose, match_text, match_tree
from .corpus import DEFAULT_CORPUS, MergeReport, TacticCorpus, default_corpus_path
from .extract import (
    CATEGORY_HINTS,
    MECHANISM_SIGNALS,
    category_for,
    extract,
    from_audit_report,
    from_catalogue,
    from_finding,
    from_incident_headings,
    from_incident_table,
    from_markdown,
    from_registry_entry,
    from_table_catalogue,
    signals_for,
)
from .feeds import FEEDS, CACHED, FRESH, NOT_MODIFIED, SOURCE_UNAVAILABLE, Feed, IngestReport, ingest
from .model import (
    FAMILIES,
    PROPOSED,
    RETIRED,
    STATUSES,
    TACTIC_DOCTRINE,
    UNMAPPED,
    USABLE,
    Provenance,
    Tactic,
    make_tactic,
    status_of,
)

__all__ = [
    "CACHED", "CATEGORY_HINTS", "COMPOSES", "DEFAULT_CORPUS", "FAMILIES", "FEEDS",
    "FRESH", "Feed", "IngestReport", "MECHANISM_SIGNALS", "MAX_COMPOSED", "Match",
    "MergeReport", "NOT_MODIFIED", "PROPOSED", "Provenance", "RETIRED",
    "SOURCE_UNAVAILABLE", "STATUSES", "TACTIC_DOCTRINE", "Tactic", "TacticCorpus",
    "UNMAPPED", "USABLE", "category_for", "compose", "default_corpus_path", "extract",
    "from_audit_report", "from_catalogue", "from_finding", "from_incident_headings",
    "from_incident_table", "from_markdown",
    "from_registry_entry", "from_table_catalogue", "ingest", "make_tactic", "match_text",
    "match_tree", "signals_for", "status_of",
]
