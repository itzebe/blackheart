"""Bind a published policy's address scope to a target.

A policy URL is not a scope. Morpheus, for example, says only the addresses in
Appendix A are in scope; a repository scan is not a submission candidate until
the address is in that list. This module extracts the addresses and chain names
it can prove, preserves every ambiguity, and refuses to treat an unparsed list
as open scope.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

ADDRESS_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
CHAIN_NAMES = {
    "ethereum": 1, "mainnet": 1, "eth": 1,
    "base": 8453, "arbitrum": 42161, "optimism": 10, "op mainnet": 10,
    "polygon": 137, "bsc": 56, "binance smart chain": 56,
    "avalanche": 43114, "zircuit": 48900, "fraxtal": 252,
    "linea": 59144, "scroll": 534352, "blast": 81457,
}


@dataclass(frozen=True)
class ScopeBinding:
    source: str = ""
    addresses: tuple[str, ...] = ()
    chains: tuple[int, ...] = ()
    excluded_addresses: tuple[str, ...] = ()
    appendix_required: bool = False
    uncertainties: tuple[str, ...] = ()

    @property
    def has_address_scope(self) -> bool:
        return bool(self.addresses)

    @property
    def verified(self) -> bool:
        return self.has_address_scope and not self.uncertainties

    def allows(self, address: str, chain_id: Optional[int] = None) -> tuple[bool, str]:
        normalized = address.strip()
        if not ADDRESS_RE.fullmatch(normalized):
            return False, f"{address!r} is not a 20-byte EVM address"
        if normalized.lower() in {a.lower() for a in self.excluded_addresses}:
            return False, "address is explicitly excluded"
        if not self.addresses:
            return False, "policy has no verified address scope"
        if normalized.lower() not in {a.lower() for a in self.addresses}:
            return False, "address is not in the policy's address scope"
        if chain_id is not None and self.chains and chain_id not in self.chains:
            return False, f"chain {chain_id} is not in the policy's chain scope"
        return True, "address is in the verified policy scope"

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "addresses": list(self.addresses),
            "chains": list(self.chains),
            "excluded_addresses": list(self.excluded_addresses),
            "appendix_required": self.appendix_required,
            "has_address_scope": self.has_address_scope,
            "verified": self.verified,
            "uncertainties": list(self.uncertainties),
        }


def _addresses(text: str) -> tuple[str, ...]:
    seen: list[str] = []
    for match in ADDRESS_RE.findall(text):
        if match.lower() not in {a.lower() for a in seen}:
            seen.append(match)
    return tuple(seen)


def _chains(text: str) -> tuple[int, ...]:
    lower = text.lower()
    found: list[int] = []
    for name, chain_id in CHAIN_NAMES.items():
        if re.search(rf"\b{re.escape(name)}\b", lower) and chain_id not in found:
            found.append(chain_id)
    for match in re.finditer(r"\bchain\s*(?:id)?\s*[:#]?\s*(\d+)\b", lower):
        chain_id = int(match.group(1))
        if chain_id not in found:
            found.append(chain_id)
    return tuple(found)


def _appendix_text(text: str) -> str:
    match = re.search(r"appendix\s*a\b", text, flags=re.IGNORECASE)
    if not match:
        return ""
    return text[match.end():]


def bind_policy(text: str, *, source: str = "") -> ScopeBinding:
    """Extract the address/chain scope and state what could not be parsed."""
    if not isinstance(text, str):
        raise TypeError("policy text must be a string")
    uncertainties: list[str] = []
    appendix = _appendix_text(text)
    appendix_required = bool(appendix) or bool(
        re.search(r"only\s+the\s+addresses", text, flags=re.IGNORECASE))
    scope_text = appendix if appendix else text
    addresses = _addresses(scope_text)
    if appendix_required and not addresses:
        uncertainties.append(
            "the policy requires Appendix A addresses but no address list was parsed")
    if not addresses and not appendix_required:
        uncertainties.append("no address list was found in the policy text")
    excluded = _addresses(
        "\n".join(line for line in text.splitlines()
                  if re.search(r"out of scope|excluded|not in scope", line,
                               flags=re.IGNORECASE)))
    chains = _chains(scope_text)
    if not chains:
        uncertainties.append("no chain identifier was found in the policy text")
    return ScopeBinding(
        source=source, addresses=addresses, chains=chains,
        excluded_addresses=excluded, appendix_required=appendix_required,
        uncertainties=tuple(uncertainties),
    )


__all__ = ["ScopeBinding", "bind_policy", "ADDRESS_RE"]
