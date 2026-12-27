"""A frontend domain's DNS posture: DNSSEC, CAA, and the records it resolves to.

A dApp's frontend is a DNS name. If the zone is not signed, a resolver
compromise can point it anywhere; if no CAA record restricts issuance, any CA
can mint a certificate for it. The check asks a DNS-over-HTTPS resolver and
reports what it sees. It is an observation, not proof of a hijack: a signed zone
can still have a compromised registrar, and an unsigned zone is common.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Callable

from . import BLOCKED, LEAD, NO_LEADS, CheckResult, Lead, result

DOH = "https://cloudflare-dns.com/dns-query"


def doh_query(name: str, rtype: str, timeout: float = 8.0) -> dict:
    url = f"{DOH}?name={name}&type={rtype}"
    request = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode())


def inspect_dns(domain: str,
                resolve: Callable[[str, str], dict] | None = None) -> CheckResult:
    """Observe A/AAAA, CAA and the AD (validated) bit for ``domain``."""
    query = resolve or doh_query
    try:
        addresses = query(domain, "A")
        caa = query(domain, "CAA")
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        return result("dns-integrity", BLOCKED, detail={"error": str(exc)})
    leads: list[Lead] = []
    a_records = [r.get("data") for r in addresses.get("Answer") or []
                 if r.get("type") == 1]
    aaaa_records = [r.get("data") for r in addresses.get("Answer") or []
                    if r.get("type") == 28]
    if not a_records and not aaaa_records:
        leads.append(Lead("dns:no-address",
                          "the domain resolves to no address",
                          {"status": addresses.get("Status")}, "medium"))
    if not addresses.get("AD"):
        leads.append(Lead(
            "dns:no-dnssec",
            "the validating resolver did not mark the answer as authenticated (no DNSSEC)",
            {"status": addresses.get("Status")}, "medium"))
    if not (caa.get("Answer") or []):
        leads.append(Lead(
            "dns:no-caa",
            "the domain publishes no CAA record, so any certificate authority may "
            "issue for it",
            {"status": caa.get("Status")}, "low"))
    status = LEAD if leads else NO_LEADS
    return result("dns-integrity", status, leads,
                  detail={"a": a_records, "aaaa": aaaa_records,
                          "ad": bool(addresses.get("AD"))})
