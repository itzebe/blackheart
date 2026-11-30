"""Universal, dependency-free, fail-closed rule scanning.

The scanner opens every production language it has a pack for, surfaces
high-signal shapes as ``CandidateFlag`` leads, and reports a coverage ledger
that refuses to call an unopened language clean.

It adds no engine: the deep passes remain ``ingest``, ``interrogate``,
``dataflow``, ``symbolic``, ``assure`` and the external tools in ``arsenal``.
A lead is never a finding.

    >>> from blackheart.scan import scan_tree
    >>> report = scan_tree("path/to/repo")
    >>> report.verdict in {"SCANNED", "PARTIAL", "BLOCKED"}
    True
"""

from .engine import (
    EXTENSIONS,
    detect_languages,
    iter_files,
    scan_text,
    scan_text_with_suppressed,
    scan_tree,
)
from .model import (
    ALLOWED,
    GENERIC,
    SCANNED,
    UNSUPPORTED,
    CandidateFlag,
    LanguageCoverage,
    ScanReport,
    ScanRule,
    SuppressedLead,
)
from .packs import RULES, SUPPORTED_LANGUAGES, all_rules, rules_for
from .sarif import to_sarif
from .triage import DISPOSITIONS, Triage, triage_flag

__all__ = [
    "ALLOWED",
    "GENERIC",
    "SCANNED",
    "UNSUPPORTED",
    "CandidateFlag",
    "DISPOSITIONS",
    "EXTENSIONS",
    "LanguageCoverage",
    "RULES",
    "SUPPORTED_LANGUAGES",
    "ScanReport",
    "ScanRule",
    "SuppressedLead",
    "Triage",
    "all_rules",
    "detect_languages",
    "iter_files",
    "rules_for",
    "scan_text",
    "scan_text_with_suppressed",
    "scan_tree",
    "to_sarif",
    "triage_flag",
]
