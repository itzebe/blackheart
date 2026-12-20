"""Read-only web probing and crawling: turn a static web lead into a reproducible observation.

The prober sends read-only GETs and reuses the central authorization gate
(:func:`blackheart.authz.assert_authorized`), so an out-of-scope or private asset
is refused before any request. The crawler discovers endpoints and parameters on
the same origin. :class:`ActiveProbe` adds the few requests that are not a plain
GET (one stored payload, a two-identity object read, one introspection query),
each behind the same gate and an explicit opt-in. A probe result is a lead, never
a finding; ``triage_web`` records the six pre-report questions and
``finding_from_web_result`` gives it a findings-repository record.
"""

from .active import ActiveProbe
from .collaborator import CollaboratorHit, CollaboratorServer, LocalCollaborator, RemoteCollaborator
from .congruence import Congruence, CongruenceReport, CongruenceResult, congruence
from .crawl import CrawlResult, crawl
from .impact import ImpactEvidence, changed_fields, classify_change, impact_evidence, victim_impact
from .js_runtime import JsCapture, capture_js_endpoints, ensure_browser
from .probe import WebProbe, WebProbeResult, probe_web
from .scan import WebScanResult, web_scan
from .record import (
    WEB_TRUTH_STATUS,
    WebRecordResult,
    finding_from_web_result,
    record_web_results,
    web_service_truth,
)
from .triage import WebTriage, triage_web

__all__ = [
    "ActiveProbe", "CollaboratorHit", "Congruence", "CongruenceReport", "CongruenceResult", "CollaboratorServer", "CrawlResult", "ImpactEvidence",
    "JsCapture", "LocalCollaborator", "RemoteCollaborator", "WEB_TRUTH_STATUS", "WebProbe",
    "WebProbeResult", "WebRecordResult", "WebTriage", "capture_js_endpoints", "crawl",
    "finding_from_web_result", "impact_evidence", "probe_web", "record_web_results",
    "congruence", "triage_web", "victim_impact", "web_service_truth", "WebScanResult", "web_scan",
]

