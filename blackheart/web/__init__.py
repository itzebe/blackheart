"""Read-only web probing and crawling: turn a static web lead into a reproducible observation.

The prober sends read-only GETs and reuses the central authorization gate
(:func:`blackheart.authz.assert_authorized`), so an out-of-scope or private asset
is refused before any request. The crawler discovers endpoints and parameters on
the same origin. A probe result is a lead, never a finding; ``triage_web`` records
the six pre-report questions.
"""

from .collaborator import CollaboratorHit, CollaboratorServer, LocalCollaborator, RemoteCollaborator
from .crawl import CrawlResult, crawl
from .impact import ImpactEvidence, changed_fields, classify_change, impact_evidence, victim_impact
from .js_runtime import JsCapture, capture_js_endpoints, ensure_browser
from .probe import WebProbe, WebProbeResult, probe_web
from .triage import WebTriage, triage_web

__all__ = [
    "CollaboratorHit", "CollaboratorServer", "CrawlResult", "ImpactEvidence", "JsCapture",
    "LocalCollaborator", "RemoteCollaborator", "WebProbe", "WebProbeResult", "WebTriage",
    "capture_js_endpoints", "crawl", "impact_evidence", "probe_web", "triage_web", "victim_impact",
]
