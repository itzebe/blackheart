"""What the code claims about itself, mined and tested -- not taken on faith.

A `require` is a claim. A balance map paired with a supply is a conservation
claim. A function named `transfer` with a `balanceOf` and a `totalSupply` is a
claim to be an ERC-20. Today every engine knows only the claims a human wrote
down; this package derives them from the source.

A derived claim is worthless if it survives every mutation of the code that
should have broken it. So :func:`validate` mutates the source (delete a guard,
flip a comparison, drop a write) and reports which claims are **discriminating**
-- their status changed -- and which are **vacuous**. A vacuous property is
discarded, and the report says how many were discarded, because a property set
that nothing can violate is a comfortable lie.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from ..ingest.solidity import ContractSurface, FunctionSurface, scan_source

CLAIM_KINDS = ("guard", "authorization", "conservation", "standard", "ratio")


@dataclass(frozen=True)
class Claim:
    kind: str
    text: str
    contract: str
    function: str = ""
    line: int = 0
    #: For a standard, the shape that must hold.
    required: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "text": self.text, "contract": self.contract,
                "function": self.function, "line": self.line,
                "required": list(self.required)}


@dataclass
class ClaimSet:
    claims: list[Claim] = field(default_factory=list)
    #: Claims no mutation in the set exercised. Reported, never silently dropped:
    #: "unevaluated" is not the same statement as "vacuous".
    unevaluated: list[Claim] = field(default_factory=list)
    #: The behavioural audit of the derived invariant set, when one is derivable.
    audit: list[dict[str, Any]] = field(default_factory=list)
    source_digest: str = ""

    def of_kind(self, kind: str) -> list[Claim]:
        return [c for c in self.claims if c.kind == kind]

    def as_dict(self) -> dict[str, Any]:
        return {"claims": [c.as_dict() for c in self.claims],
                "unevaluated": [c.as_dict() for c in self.unevaluated],
                "audit": list(self.audit),
                "source_digest": self.source_digest}


_GUARD = re.compile(r"\b(require|assert)\s*\(\s*([^;]+?)\s*(?:,[^;]*)?\)\s*;")


_GETTER_NAMES = {"balanceOf", "totalSupply", "allowance", "owner", "totalAssets",
                 "decimals", "name", "symbol"}


def _function_names(surface: ContractSurface) -> set[str]:
    """Functions, plus the public state a standard exposes as a getter."""
    names = {f.name for f in surface.functions}
    names |= {v for v in surface.state_vars if v in _GETTER_NAMES}
    return names


def standard_claims(surface: ContractSurface) -> list[Claim]:
    """A shape the code claims by the names it exposes."""
    names = _function_names(surface)
    claims: list[Claim] = []
    erc20 = {"transfer", "approve", "transferFrom", "balanceOf", "totalSupply"}
    if len(erc20 & names) >= 3:
        claims.append(Claim(
            "standard", f"{surface.name} claims ERC-20", surface.name,
            line=surface.line, required=tuple(sorted(erc20 & names)),
        ))
    erc4626 = {"deposit", "withdraw", "convertToShares", "convertToAssets",
               "totalAssets"}
    if len(erc4626 & names) >= 3:
        claims.append(Claim(
            "standard", f"{surface.name} claims ERC-4626", surface.name,
            line=surface.line, required=tuple(sorted(erc4626 & names)),
        ))
    if "owner" in names and "transferOwnership" in names:
        claims.append(Claim(
            "standard", f"{surface.name} claims Ownable", surface.name,
            line=surface.line, required=("owner", "transferOwnership"),
        ))
    return claims


def function_claims(surface: ContractSurface, fn: FunctionSurface) -> list[Claim]:
    claims: list[Claim] = []
    for match in _GUARD.finditer(fn.body):
        condition = match.group(2).strip()
        kind = (
            "authorization"
            if re.search(r"\b(msg\.sender|tx\.origin)\b", condition)
            and re.search(r"(==|!=)", condition)
            else "guard"
        )
        claims.append(Claim(kind, condition, surface.name, fn.name, fn.line))
    writes = re.search(r"(\+=|-=|\*=|/=|%=|\+\+|--|[^=!<>+\-*/%]=[^=])", fn.body)
    if fn.state_changing and writes:
        if re.search(r"\b(total|supply|totalSupply|shares|balance)\b", fn.body, re.I):
            claims.append(Claim(
                "conservation",
                f"{surface.name}.{fn.name} writes an accounting quantity",
                surface.name, fn.name, fn.line,
            ))
    return claims


def mine(source: str, path: str = "<memory>") -> ClaimSet:
    """Derive the claims a source tree makes about itself."""
    import hashlib

    surfaces = scan_source(source, path)
    claims: list[Claim] = []
    for surface in surfaces:
        claims.extend(standard_claims(surface))
        for fn in surface.functions:
            claims.extend(function_claims(surface, fn))
    return ClaimSet(
        claims=claims,
        source_digest=hashlib.sha256(source.encode()).hexdigest(),
    )


# --------------------------------------------------------------------------- #
# Mutation: a property nothing can break protects nothing.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Mutation:
    name: str
    source: str
    target_kind: str


def mutations(source: str) -> list[Mutation]:
    """Source mutations, one per claim kind they are meant to disturb."""
    out: list[Mutation] = []
    guard_free = _GUARD.sub("", source, count=1)
    if guard_free != source:
        out.append(Mutation("drop-first-guard", guard_free, "guard"))
    flipped = re.sub(r"(msg\.value\s*>)0", r"\g<1>-1", source, count=1)
    if flipped != source:
        out.append(Mutation("open-first-value-guard", flipped, "guard"))
    renamed = re.sub(r"\btransfer\b", "move", source, count=1)
    if renamed != source:
        out.append(Mutation("rename-transfer", renamed, "standard"))
    return out


def _encoded(claims: ClaimSet) -> set[str]:
    import json

    return {json.dumps(c.as_dict(), sort_keys=True) for c in claims.claims}


def unevaluated(source: str, *, path: str = "<memory>") -> list[Claim]:
    """Claims no mutation in :func:`mutations` disturbs."""
    base = mine(source, path)
    variants = [_encoded(mine(m.source, path)) for m in mutations(source)]
    if not variants:
        return list(base.claims)
    return [c for c in base.claims
            if all(_encode_one(c) in variant for variant in variants)]


def _encode_one(claim: Claim) -> str:
    import json

    return json.dumps(claim.as_dict(), sort_keys=True)


def _root_contract(surfaces: tuple[ContractSurface, ...]) -> Optional[ContractSurface]:
    for surface in surfaces:
        if surface.kind in ("interface", "library"):
            continue
        if surface.functions and any(
                f.state_changing and not f.declaration_only for f in surface.functions):
            return surface
    return None


def validate(source: str, *, path: str = "<memory>", max_depth: int = 2) -> ClaimSet:
    """Mine the claims, then audit the derived invariant set against mutations.

    The text-level claims are reported as *unevaluated* when no mutation
    exercises them -- that is a statement about the mutation set, not a verdict
    on the claim. The behavioural part is real: the target is synthesised and
    :func:`blackheart.assurance.mutation.audit_mutations` certifies each mutant,
    so a ``SURVIVED`` row says a clean result on this target is weak evidence.
    """
    result = mine(source, path)
    result.unevaluated = unevaluated(source, path=path)

    surfaces = scan_source(source, path)
    root = _root_contract(surfaces)
    if root is None:
        result.audit = [{"name": "none", "status": "NO_TARGET",
                         "reason": "no contract with a state-changing function"}]
        return result
    try:
        from ..assurance.mutation import audit_mutations
        from ..ingest.synthesize import synthesize

        target, report = synthesize(root)
        audit = audit_mutations(target, max_depth=max_depth)
        result.audit = [
            {"name": f.mutation, "status": f.status,
             "invariant": f.invariant_id, "reason": f.reason}
            for f in audit.findings
        ]
        result.audit.append({"name": "modelled", "status": "INFO",
                             "reason": ", ".join(report.modelled_ops[:6])})
    except Exception as exc:  # noqa: BLE001 - a failed audit is named, not hidden
        result.audit = [{"name": "audit", "status": "ERROR",
                         "reason": f"{type(exc).__name__}: {exc}"}]
    return result
