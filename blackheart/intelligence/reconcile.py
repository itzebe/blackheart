"""Deployed-bytecode reconciliation: is our source the source that is running?

A fork campaign reasons about the *source it was given*, but a fork executes the
*bytecode that is actually deployed*. When the two disagree, every conclusion is
suspect: the engine may model a function the deployed contract does not have, or
miss one it does. Mission 11 hit this directly -- the deployed ``sfrxETH``
reverts with the custom selector ``0x49f4cf9c``, which is not the ``SyncError()``
selector (``0x792cfce4``) that this source revision defines.

This module answers one question with evidence rather than assumption:

    Does the deployed bytecode match the artifact built from this source?

It compares, in order of strength:

  1. **Exact code hash** -- the deployed runtime code and the compiled artifact
     are byte-for-byte identical. The strongest possible statement.
  2. **Metadata-stripped code hash** -- the CBOR metadata trailer (which embeds a
     source hash, compiler version and settings) is removed from both and the
     remainder compared. This survives a metadata-only difference.
  3. **Selector coverage** -- the selectors actually reachable in the deployed
     dispatch table are checked against the ABI the source declares. This does
     not prove equality, but it *proves a mismatch* when a selector the source
     promises is absent, and it explains a mystery selector like ``0x49f4cf9c``
     by showing it is present in the deployed code and absent from our ABI.

Nothing here claims equality from a selector check alone: the verdict vocabulary
keeps "exact match", "metadata-only difference", "selector mismatch" and
"unknown" distinct, and never reports a match it did not verify.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Optional

# Verdicts, ordered from strongest evidence to weakest.
MATCH_EXACT = "MATCH_EXACT"
MATCH_METADATA_STRIPPED = "MATCH_METADATA_STRIPPED"
MISMATCH_SELECTORS = "MISMATCH_SELECTORS"
MISMATCH_CODE = "MISMATCH_CODE"
UNKNOWN = "UNKNOWN"

#: CBOR metadata trailer marker (the length is the two bytes before ``a264``).
_METADATA_MARKER = "a264697066735822"
#: ``PUSH2`` opcode -- what precedes the two metadata-length bytes.
_PUSH2 = "61"


def _strip_hex_prefix(s: str) -> str:
    s = s or ""
    return s[2:] if s.startswith("0x") else s


def strip_metadata(bytecode_hex: str) -> str:
    """Remove the Solidity CBOR metadata trailer from runtime bytecode.

    The trailer is ``...<len:2 bytes><cbor>`` where the CBOR starts with
    ``a2 64 69 70 66 73 58 22`` (``{"ipfs": <34-byte multihash>``). We locate the
    marker and cut from the ``PUSH2 <len>`` that introduces it. If the marker is
    absent the input is returned unchanged -- a missing trailer is not an error,
    it just means the code has no embedded metadata.
    """
    code = _strip_hex_prefix(bytecode_hex).lower()
    idx = code.find(_METADATA_MARKER)
    if idx < 0:
        return code
    # two bytes of length immediately precede the CBOR
    start = idx - 4
    if start < 2 or code[start - 2:start] != _PUSH2:
        return code
    return code[:start - 2]


def code_hash(bytecode_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(_strip_hex_prefix(bytecode_hex) or "")).hexdigest()


def selectors_in_bytecode(bytecode_hex: str) -> set[str]:
    """Extract the 4-byte selectors reachable in a runtime dispatch table.

    Solidity's dispatcher is a chain of ``PUSH4 <selector>`` compares. Scanning
    for every ``63`` (PUSH4) opcode is approximate -- a ``PUSH4`` may also appear
    in a constant -- but it is the standard, dependency-free heuristic and it
    errs toward *finding* selectors, which is the safe direction for a mismatch
    check: it will not invent an absence. Constant ``PUSH4`` false positives are
    filtered by requiring the following byte to be ``14`` (``EQ``) or ``80``
    (``DUP1``) or ``57`` (``JUMPI``) nearby.
    """
    code = _strip_hex_prefix(bytecode_hex).lower()
    found: set[str] = set()
    for m in re.finditer(r"63([0-9a-f]{8})", code):
        sel = m.group(1)
        after = code[m.end():m.end() + 2]
        if after in ("14", "80", "57", "11", "90", "91"):
            found.add(sel)
    return found


@dataclass
class BytecodeReconciliation:
    """The evidence-backed verdict on source-vs-deployed."""

    contract: str
    address: str = ""
    verdict: str = UNKNOWN
    deployed_bytes: int = 0
    artifact_bytes: int = 0
    deployed_code_hash: str = ""
    artifact_code_hash: str = ""
    stripped_match: bool = False
    abi_selectors: int = 0
    missing_selectors: list[str] = field(default_factory=list)   # in ABI, absent on chain
    extra_selectors: list[str] = field(default_factory=list)     # on chain, absent from ABI
    notes: list[str] = field(default_factory=list)

    @property
    def agrees(self) -> bool:
        return self.verdict in (MATCH_EXACT, MATCH_METADATA_STRIPPED)

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "address": self.address,
            "verdict": self.verdict,
            "agrees": self.agrees,
            "deployed_bytes": self.deployed_bytes,
            "artifact_bytes": self.artifact_bytes,
            "deployed_code_hash": self.deployed_code_hash,
            "artifact_code_hash": self.artifact_code_hash,
            "stripped_match": self.stripped_match,
            "abi_selectors": self.abi_selectors,
            "missing_selectors": sorted(self.missing_selectors),
            "extra_selectors": sorted(self.extra_selectors),
            "notes": list(self.notes),
        }


def abi_selectors(abi: list, method_identifiers: Optional[dict] = None) -> dict[str, str]:
    """Map 4-byte selector -> signature for every function in an ABI.

    Selectors are keccak256, which the stdlib does not provide, so we do **not**
    compute them. When the caller supplies a compiled artifact's
    ``methodIdentifiers`` (signature -> selector, produced by solc) we use that;
    otherwise we return nothing rather than inventing a sha256 digest that would
    be wrong. An empty map means "we could not check selectors", never "no
    selectors exist".
    """
    if method_identifiers:
        return {sel.lower().removeprefix("0x"): sig
                for sig, sel in method_identifiers.items()}
    return {}


def selector_for(signature: str) -> str:
    raise NotImplementedError(
        "keccak256 is not available in the stdlib; supply selectors from a "
        "compiled artifact's methodIdentifiers instead of computing them"
    )


def reconcile(*, contract: str, deployed_hex: str, artifact_hex: str,
              abi: Optional[list] = None, method_identifiers: Optional[dict] = None,
              address: str = "") -> BytecodeReconciliation:
    """Compare deployed runtime code against a compiled artifact.

    ``deployed_hex`` and ``artifact_hex`` are *runtime* (deployed) bytecode, not
    creation bytecode -- comparing a creation blob to runtime code would always
    mismatch and tell us nothing.
    """
    rec = BytecodeReconciliation(contract=contract, address=address)
    dep = _strip_hex_prefix(deployed_hex)
    art = _strip_hex_prefix(artifact_hex)
    rec.deployed_bytes = len(dep) // 2
    rec.artifact_bytes = len(art) // 2
    if not dep:
        rec.verdict = UNKNOWN
        rec.notes.append("no deployed bytecode available")
        return rec
    rec.deployed_code_hash = code_hash(dep)
    rec.artifact_code_hash = code_hash(art)

    if dep == art:
        rec.verdict = MATCH_EXACT
        rec.notes.append("deployed runtime code is byte-for-byte the artifact")
    else:
        if strip_metadata(dep) == strip_metadata(art) and strip_metadata(art):
            rec.verdict = MATCH_METADATA_STRIPPED
            rec.stripped_match = True
            rec.notes.append("codes match after removing the CBOR metadata trailer")

    # Selector coverage -- proves a mismatch even when hashes differ for reasons
    # we cannot fully explain (different compiler, different settings, patched).
    if method_identifiers:
        abi_sels = abi_selectors(abi, method_identifiers)
        rec.abi_selectors = len(abi_sels)
        on_chain = selectors_in_bytecode(dep)
        rec.missing_selectors = [f"{s}:{sig}" for s, sig in abi_sels.items()
                                 if s not in on_chain]
        rec.extra_selectors = sorted(on_chain - set(abi_sels))
        if rec.missing_selectors and rec.verdict == UNKNOWN:
            rec.verdict = MISMATCH_SELECTORS
            rec.notes.append(
                f"{len(rec.missing_selectors)} artifact selector(s) are absent from "
                "the deployed code")
        elif rec.verdict == UNKNOWN and art:
            rec.verdict = MISMATCH_CODE
            rec.notes.append("code differs and no metadata-only explanation was found")
    elif rec.verdict == UNKNOWN and art:
        rec.verdict = MISMATCH_CODE
        rec.notes.append("code differs; no selector table was supplied to check further")
    return rec
