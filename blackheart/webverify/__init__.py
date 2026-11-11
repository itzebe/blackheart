"""Deterministic web verification — the false-positive killer.

A candidate finding is a *lead* until an independent, non-AI oracle reproduces it
against the target and a deterministic signal fires. This package pairs the
per-class oracles in :mod:`blackheart.webverify.oracles` with the triage rules in
:mod:`blackheart.webverify.triage`, and exposes one entry point that a discovery
agent, the swarm coordinator or CI can all call:

    verify_finding(finding, scope_checker=None, fetcher=None) -> VerifyResult

``validate_finding`` additionally applies the triage kill-signals and the
chain-required table, so a lead is only stamped ``confirmed`` when an oracle
fired AND no kill-signal applies.

Capability provenance
---------------------
Adapted from the Agentic-Bug-Hunter project's ``bughunter/tools/verifiers/`` and
``bughunter/tools/validate_core.py`` (MIT licence,
https://github.com/awarexone/Agentic-Bug-Hunter). See ``docs/INTEGRATIONS.md``.
"""

from __future__ import annotations

from .oracles import (
    VerifyResult,
    verify_auth_bypass,
    verify_idor,
    verify_oob,
    verify_open_redirect,
    verify_sensitive_file,
    verify_sqli,
)
from .triage import chain_required_for, kill_reason, requires_two_identity_proof

# canonical class -> verify callable
REGISTRY = {
    "open-redirect": verify_open_redirect,
    "sensitive-file": verify_sensitive_file,
    "auth-bypass": verify_auth_bypass,
    "sqli": verify_sqli,
    "idor": verify_idor,
    "ssrf": verify_oob,
    "xxe": verify_oob,
    "rce": verify_oob,
    "log4shell": verify_oob,
}

# alias -> canonical class (lowercased, punctuation-insensitive)
_ALIASES = {
    "open redirect": "open-redirect",
    "openredirect": "open-redirect",
    "redirect": "open-redirect",
    "sensitive file": "sensitive-file",
    "sensitive file exposure": "sensitive-file",
    "info disclosure": "sensitive-file",
    "information disclosure": "sensitive-file",
    "exposure": "sensitive-file",
    "source-leak": "sensitive-file",
    "source leak": "sensitive-file",
    "auth bypass": "auth-bypass",
    "authentication bypass": "auth-bypass",
    "broken access control": "auth-bypass",
    "broken access": "auth-bypass",
    "bac": "auth-bypass",
    "forced browsing": "auth-bypass",
    "sql injection": "sqli",
    "sql-injection": "sqli",
    "blind sqli": "sqli",
    "bola": "idor",
    "insecure direct object reference": "idor",
    "broken object level authorization": "idor",
    "reflected xss": "xss",
    "stored xss": "xss",
    "dom xss": "xss",
    "cross-site scripting": "xss",
    "cross site scripting": "xss",
    "server-side request forgery": "ssrf",
    "server side request forgery": "ssrf",
    "xml external entity": "xxe",
    "command injection": "rce",
    "os command injection": "rce",
    "remote code execution": "rce",
    "log4j": "log4shell",
}


def normalize_class(name: str) -> str:
    """Map a free-form vuln name onto a canonical class (``""`` if none)."""
    if not name:
        return ""
    key = " ".join(str(name).strip().lower().replace("_", " ").replace("-", " ").split())
    # direct canonical (with hyphens) check first
    hyphened = key.replace(" ", "-")
    if hyphened in REGISTRY:
        return hyphened
    return _ALIASES.get(key, "")


def known_classes() -> list[str]:
    """The canonical classes this library can verify."""
    return sorted(REGISTRY)


def verify_finding(finding: dict, scope_checker=None, fetcher=None) -> VerifyResult:
    """Run the oracle for a finding's class. Returns a *skipped* result for an
    unknown class (never a false confirmation)."""
    canon = normalize_class(finding.get("vuln_class") or finding.get("vuln_type") or "")
    if not canon or canon not in REGISTRY:
        return VerifyResult(
            confirmed=False,
            vuln_class=canon or "unknown",
            oracle="no verifier registered for this class",
            skipped=True,
            error=f"no verifier for class {canon!r}",
        )
    return REGISTRY[canon](finding, scope_checker=scope_checker, fetcher=fetcher)


def validate_finding(finding: dict, scope_checker=None, fetcher=None) -> dict:
    """Verify a finding and apply the triage rules.

    Returns a dict with:
      - ``status``: ``"validated_finding"`` (oracle fired, no kill-signal),
        ``"scanner_hit"`` (oracle did not fire or a kill-signal applies), or
        ``"needs_chain"`` (a chain-required class without ``chain_proven``).
      - ``confirmed``: the oracle verdict (bool).
      - ``verify``: the oracle result as a dict.
      - ``kill_reason``: the triage reason, if any.
      - ``chain_required``: the impact a chain must prove, if any.
    """
    canon = normalize_class(finding.get("vuln_class") or finding.get("vuln_type") or "")
    result = verify_finding(finding, scope_checker=scope_checker, fetcher=fetcher)

    kill = kill_reason(finding, canon)
    chain = chain_required_for(canon)

    if kill:
        status = "scanner_hit"
    elif chain and not finding.get("chain_proven"):
        status = "needs_chain"
    elif result.confirmed:
        status = "validated_finding"
    else:
        status = "scanner_hit"

    return {
        "vuln_class": canon,
        "status": status,
        "confirmed": bool(result.confirmed and not kill and status == "validated_finding"),
        "verify": result.to_dict(),
        "kill_reason": kill,
        "chain_required": chain,
        "requires_two_identity_proof": requires_two_identity_proof(canon),
    }


__all__ = [
    "REGISTRY",
    "VerifyResult",
    "known_classes",
    "normalize_class",
    "validate_finding",
    "verify_auth_bypass",
    "verify_finding",
    "verify_idor",
    "verify_oob",
    "verify_open_redirect",
    "verify_sensitive_file",
    "verify_sqli",
]
