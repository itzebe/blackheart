"""Token metadata is off-chain content, so it must be bound to its hash.

A token's name, symbol and image live behind a URI. If nothing compares the
fetched content to a hash the contract commits to, the content can be swapped
(an IPFS gateway, a mutable URL, a compromised pinning service) and every
frontend shows the attacker's metadata. The check compares the content's
SHA-256 to the hash it is given; a token that commits to no hash is
``BLOCKED``, because there is nothing to check it against.
"""

from __future__ import annotations

import hashlib

from . import BLOCKED, LEAD, NO_LEADS, CheckResult, Lead, result


def sha256_hex(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def verify_metadata(declared_hash: str, content: bytes) -> CheckResult:
    """Compare ``content`` to ``declared_hash`` (hex, optional ``0x``)."""
    declared = (declared_hash or "").strip().lower().removeprefix("0x")
    if len(declared) != 64:
        return result("metadata-integrity", BLOCKED,
                      detail={"reason": "no 32-byte hash to check the content against",
                              "declared": declared})
    actual = sha256_hex(content)
    leads: list[Lead] = []
    if actual != declared:
        leads.append(Lead(
            "metadata:tampered",
            "the fetched metadata does not hash to the value the token commits to",
            {"declared": declared, "actual": actual, "bytes": len(content)}, "high"))
    status = LEAD if leads else NO_LEADS
    return result("metadata-integrity", status, leads,
                  detail={"declared": declared, "actual": actual})
