"""Deterministic triage rules — the kill-signal and chain-required tables.

These rules encode the "what is NOT a finding" knowledge that separates a
reportable bug from a scanner hit. They operate purely on fields the caller
supplies on the finding dict, so a finding that lacks a field is simply not
killed by that rule. A rule that fires returns a kill reason string; ``None``
means the rule did not fire.

Capability provenance
---------------------
Adapted from the Agentic-Bug-Hunter project's ``bughunter/tools/validate_core.py``
and ``skills/triage-validation/SKILL.md`` (MIT licence,
https://github.com/awarexone/Agentic-Bug-Hunter). See ``docs/INTEGRATIONS.md``.
"""

from __future__ import annotations

# Classes that are only valid once a chain to real impact is proven. The caller
# signals a proven chain with ``finding["chain_proven"] = True``.
CHAIN_REQUIRED: dict[str, str] = {
    "open-redirect": "OAuth redirect_uri -> auth-code/token theft (ATO)",
    "cors": "credentialed request that exfiltrates user PII",
    "csrf": "sensitive action (funds transfer, email/password change, delete)",
    "host-header": "password-reset email that uses the injected host",
    "self-xss": "CSRF that triggers it on a victim",
    "subdomain-takeover": "OAuth redirect_uri or cookie scope on the taken-over host",
    "graphql-introspection": "auth-bypass mutation or IDOR reachable via the schema",
}

# Auth-class findings must prove cross-identity access.
AUTH_CLASSES = {"idor", "auth-bypass", "ato"}


def _kill_cors_no_creds(f: dict, canon: str) -> str | None:
    if canon != "cors" and "cors" not in str(f.get("vuln_class", "")).lower():
        return None
    # CORS wildcard/reflection is informational without credentialed exfil.
    if f.get("acao") in ("*", None) and not f.get("acac"):
        return "CORS without Access-Control-Allow-Credentials:true — no credentialed exfil"
    if not f.get("pii_exfiltrated"):
        return "CORS reflection without proof of PII exfiltration"
    return None


def _kill_nuclei_info(f: dict, canon: str) -> str | None:
    sev = str(f.get("nuclei_severity") or "").lower()
    if sev == "info":
        return "nuclei info-severity match — version detection, not exploitation"
    return None


def _kill_ssrf_dns_only(f: dict, canon: str) -> str | None:
    if canon != "ssrf":
        return None
    proto = str(f.get("oob_protocol") or "").lower()
    if proto == "dns" and not f.get("internal_data"):
        return "SSRF DNS callback only — no internal service data returned"
    return None


_KILL_SIGNALS = [_kill_cors_no_creds, _kill_nuclei_info, _kill_ssrf_dns_only]


def kill_reason(finding: dict, canon: str) -> str | None:
    """Return the first kill reason that fires for a finding, or ``None``.

    ``canon`` is the canonical vulnerability class (see
    :func:`blackheart.webverify.normalize_class`).
    """
    for rule in _KILL_SIGNALS:
        reason = rule(finding, canon)
        if reason:
            return reason
    return None


def chain_required_for(canon: str) -> str | None:
    """Return the chain-to-impact requirement for a class, or ``None``."""
    return CHAIN_REQUIRED.get(canon)


def requires_two_identity_proof(canon: str) -> bool:
    """True for classes that must prove cross-identity access."""
    return canon in AUTH_CLASSES
