"""One rule-id vocabulary for every SARIF-producing engine.

Semgrep and CodeQL both emit SARIF whose rule ids are the engine's own naming
(``py/incomplete-url-substring-sanitization``, ``python.django.security...``,
``sol-reentrancy``). The orchestrator correlates findings across engines by
attack category, so the mapping from a rule id to a category has to be shared:
two maps would drift, and a finding would change category when it moved from one
engine to the other.

A rule id that matches nothing stays ``static-analysis`` -- a guessed category
would invent a correlation that the evidence does not support.
"""

from __future__ import annotations

import re

#: Rule-id fragments -> a BLACKHEART attack category. Matched as whole
#: lower-case substrings; the first hit wins.
RULE_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("reentrancy", "reentrancy"),
    ("delegatecall", "access-control"),
    ("tx-origin", "access-control"),
    ("suicidal", "access-control"),
    ("missing-zero-check", "access-control"),
    ("arbitrary-send", "access-control"),
    ("command-injection", "command-injection"),
    ("command-line-injection", "command-injection"),
    ("shell-true", "command-injection"),
    ("subprocess", "command-injection"),
    ("sql-injection", "sql-injection"),
    ("sqli", "sql-injection"),
    ("xss", "xss"),
    ("ssrf", "ssrf"),
    ("request-forgery", "ssrf"),
    ("url-substring", "ssrf"),
    ("open-redirect", "open-redirect"),
    ("path-injection", "path-traversal"),
    ("path-traversal", "path-traversal"),
    ("zip-slip", "path-traversal"),
    ("deserial", "deserialization"),
    ("csrf", "csrf"),
    ("redirect", "open-redirect"),
    ("code-injection", "injection"),
    ("template-injection", "injection"),
    ("log-injection", "injection"),
    ("ldap-injection", "injection"),
    ("xpath-injection", "injection"),
    ("regex-injection", "injection"),
    ("injection", "injection"),
    ("hardcoded", "hardcoded-secret"),
    ("secret", "hardcoded-secret"),
    ("credentials", "hardcoded-secret"),
    ("md5", "weak-crypto"),
    ("sha1", "weak-crypto"),
    ("weak-crypto", "weak-crypto"),
    ("weak-cryptographic", "weak-crypto"),
    ("insecure-randomness", "weak-crypto"),
    ("insecure-hash", "weak-crypto"),
    ("overflow", "arithmetic"),
    ("underflow", "arithmetic"),
    ("unchecked", "silent-transfer-failure"),
    ("uninitialized", "uninitialized-state"),
    ("clear-text-logging", "information-disclosure"),
    ("stack-trace-exposure", "information-disclosure"),
)

_CWE_TAG = re.compile(r"CWE-(\d{1,4})", re.IGNORECASE)


def category_for(rule_id: str) -> str:
    """The attack category a rule id names, or ``static-analysis``."""
    text = rule_id.lower()
    for fragment, category in RULE_CATEGORIES:
        if fragment in text:
            return category
    return "static-analysis"


def cwe_for(rule_meta: dict) -> str:
    """The CWE a rule declares (``properties.cwe`` or a ``CWE-n`` tag)."""
    properties = rule_meta.get("properties") or {}
    if not isinstance(properties, dict):
        return ""
    candidates = []
    cwe = properties.get("cwe")
    if cwe is not None:
        candidates.append(str(cwe))
    tags = properties.get("tags")
    if isinstance(tags, list):
        candidates.extend(str(t) for t in tags)
    for value in candidates:
        match = _CWE_TAG.search(value)
        if match:
            return f"CWE-{int(match.group(1))}"
    return ""


__all__ = ["RULE_CATEGORIES", "category_for", "cwe_for"]
