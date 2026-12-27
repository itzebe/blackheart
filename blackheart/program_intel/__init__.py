"""Universal program intelligence.

Programs publish scope, severity, payout, and restriction rules in incompatible
formats. This package normalizes them into one internal shape **without discarding
a program's specific rules**, preserves provenance and integrity, and makes the
policy version-aware so a change can trigger reassessment.

  * :mod:`~blackheart.program_intel.policy` -- :class:`NormalizedPolicy`,
    :class:`ScopeEntry`, :class:`ClassRule`, and the version-aware
    :class:`PolicyVersionLog`. The minimum payable band is derived from *this
    program's* policy, never a universal threshold.
  * :mod:`~blackheart.program_intel.normalize` -- a conservative, format-tolerant
    parser that records what it could not establish as an *uncertainty* rather than
    inventing it.
  * :mod:`~blackheart.program_intel.eligibility` -- the bridge that feeds a
    program's class rules into the coverage engine as an eligibility predicate,
    passing "unknown" through as unknown.
  * :mod:`~blackheart.program_intel.known` -- the program's own known issues as a
    corpus that can be checked *before* work starts, and
    :mod:`~blackheart.program_intel.preflight` -- the step that reads the
    program's documents and builds that corpus. A mission does not start until
    the preflight is ``READY``.

This complements, and does not replace, :mod:`blackheart.bounty` (the existing
payability evaluator that works on a single finding). The two share the same
principles: four separate axes, provenance first, no universal severity threshold.
"""

from __future__ import annotations

from .eligibility import PolicyEligibility
from .known import (
    KNOWN_THRESHOLD,
    POSSIBLY_THRESHOLD,
    KnownIssue,
    KnownIssueCorpus,
    KnownMatch,
    Verdict,
    extract_known_issues,
)
from .normalize import PolicyNormalizer
from .preflight import (
    BLOCKED_NO_DOCUMENTS,
    BLOCKED_UNREACHABLE,
    READY,
    READY_NO_KNOWN_ISSUES,
    PreflightReport,
    corpus_path_for,
    html_to_text,
    load_corpus,
)
from .preflight import preflight as run_preflight
from .policy import (
    AssetClass,
    Band,
    ClassRule,
    NormalizedPolicy,
    PolicyChange,
    PolicyVersionLog,
    ScopeEntry,
    coerce_band,
)
from .scope_binding import ScopeBinding, bind_policy

__all__ = [
    "AssetClass",
    "Band",
    "ClassRule",
    "NormalizedPolicy",
    "PolicyChange",
    "PolicyEligibility",
    "PolicyNormalizer",
    "PolicyVersionLog",
    "ScopeEntry",
    "coerce_band",
    "ScopeBinding",
    "bind_policy",
    "KnownIssue",
    "KnownIssueCorpus",
    "KnownMatch",
    "Verdict",
    "extract_known_issues",
    "KNOWN_THRESHOLD",
    "POSSIBLY_THRESHOLD",
    "PreflightReport",
    "run_preflight",
    "load_corpus",
    "corpus_path_for",
    "READY",
    "READY_NO_KNOWN_ISSUES",
    "BLOCKED_NO_DOCUMENTS",
    "BLOCKED_UNREACHABLE",
]
