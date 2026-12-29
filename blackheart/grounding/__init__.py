"""The grounding gate: no claim is believed, every claim is resolved.

BLACKHEART's doctrine already says a guess is never a finding. This package makes
that mechanical for the statements an agent or a model *writes*: a claim must
name an artifact (a file and line, a symbol, a verbatim quote, a command, an
engine, an objective category, an attack class, a test, a finding, an evidence id,
a recorded metric) and the artifact must agree with the claim.

Four outcomes, one of which is a pass: ``GROUNDED``, ``UNGROUNDED`` (the artifact
does not exist), ``CONTRADICTED`` (it exists and says something else), and
``UNVERIFIABLE`` (it cannot be checked from here -- never counted as grounded).

The gate is used in three places:

* :func:`blackheart.review.logic.review_logic` grounds every model proposal's
  symbol, line and quoted code against the file the model was actually shown;
* :func:`blackheart.hypothesis.llm.propose` grounds an entry point against the
  supplied source excerpt;
* ``blackheart ground`` audits a claims document, a Markdown report or a finding
  record, and exits non-zero when anything is false or absent;
* ``blackheart ground --self`` audits the repository's *own* documentation set
  (:mod:`blackheart.grounding.selfaudit`), so a hallucinated path, test or
  command cannot land in the files the next agent reads.
"""

from __future__ import annotations

from .selfaudit import SelfAudit, audit_repository, documentation_paths
from .audit import (
    CONTRADICTED,
    GROUNDED,
    UNGROUNDED,
    UNVERIFIABLE,
    ClaimResult,
    GroundingReport,
    audit_claim,
    audit_claims,
    audit_text,
    claims_from_text,
    dumps,
    ground_reference,
    merge_reports,
    require_grounded,
)
from .claims import CLAIM_KINDS, FORBIDDEN_CONCLUSION_WORDS, Claim, parse_claims
from .records import (
    confirm_with_grounding,
    ground_record,
    parse_source_ref,
    record_claims,
    record_grounding_summary,
)
from .narrative import (
    CONTRADICTED_VERDICT,
    UNRESOLVED_CLAIM,
    UNSUPPORTED_VERDICT,
    VERDICT_FAMILIES,
    VERDICT_PHRASES,
    VERDICT_WORDS,
    NarrativeFinding,
    NarrativeReport,
    ground_narrative,
    ground_report_file,
    render_section,
)
from .resolve import GroundTruth, GroundingError

__all__ = [
    "CLAIM_KINDS",
    "CONTRADICTED",
    "CONTRADICTED_VERDICT",
    "NarrativeFinding",
    "NarrativeReport",
    "UNRESOLVED_CLAIM",
    "UNSUPPORTED_VERDICT",
    "VERDICT_FAMILIES",
    "VERDICT_PHRASES",
    "VERDICT_WORDS",
    "ground_narrative",
    "ground_report_file",
    "render_section",
    "Claim",
    "ClaimResult",
    "FORBIDDEN_CONCLUSION_WORDS",
    "GROUNDED",
    "GroundTruth",
    "GroundingError",
    "GroundingReport",
    "UNGROUNDED",
    "UNVERIFIABLE",
    "audit_claim",
    "audit_claims",
    "audit_text",
    "claims_from_text",
    "confirm_with_grounding",
    "dumps",
    "ground_record",
    "ground_reference",
    "merge_reports",
    "parse_claims",
    "parse_source_ref",
    "record_claims",
    "record_grounding_summary",
    "require_grounded",
]
