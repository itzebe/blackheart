"""Proxy detection from the bytecode, not from storage.

A proxy is where the interesting authority lives: whoever can write the
implementation slot controls every function the proxy exposes. Detecting the
proxy shape from the *bytecode constants* answers that without an RPC, and it
answers it for a component that has no verified source.

Recognised shapes:

  * **EIP-1167 minimal proxy** -- the 45-byte clone, with the implementation
    address embedded in the code;
  * **EIP-1967** -- the implementation/admin/beacon slots as ``PUSH32`` constants;
  * **EIP-1822 (UUPS)** -- the ``PROXIABLE`` slot;
  * **ZeppelinOS legacy** -- the ``org.zeppelinos.proxy.implementation`` slot,
    computed here rather than typed.

A slot constant in the code proves the *shape*, not that the proxy is protected.
That is what :mod:`blackheart.reverse.findings` asks next: is a write to the slot
dominated by a caller check?

Honest limit: a proxy whose slots are computed rather than pushed as constants
(e.g. assembled from a base slot plus an offset) is ``UNKNOWN``, never ``NONE``.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..deployed import keccak256
from ..deployed_selectors import _decode_code, _strip_metadata, disassemble

MINIMAL_PROXY_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
MINIMAL_PROXY_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")

EIP1967_IMPLEMENTATION = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1967_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
EIP1822_PROXIABLE = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"
ZEPPELINOS_IMPLEMENTATION = "0x" + keccak256(
    b"org.zeppelinos.proxy.implementation").hex()
ZEPPELINOS_ADMIN = "0x" + keccak256(b"org.zeppelinos.proxy.admin").hex()

KNOWN = "KNOWN"
UNKNOWN = "UNKNOWN"
NONE = "NONE"


@dataclass(frozen=True)
class ProxyFacts:
    kind: str
    #: Slot constants found in the code (hex), in a stable order.
    slots: tuple[str, ...] = ()
    #: The embedded implementation for a minimal proxy, else "".
    embedded_implementation: str = ""
    delegatecall: bool = False
    evidence: tuple[str, ...] = ()
    #: What this detection cannot see.
    limit: str = ""

    @property
    def is_proxy(self) -> bool:
        return self.kind not in (NONE, UNKNOWN)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "is_proxy": self.is_proxy,
            "slots": list(self.slots),
            "embedded_implementation": self.embedded_implementation,
            "delegatecall": self.delegatecall,
            "evidence": list(self.evidence),
            "limit": self.limit,
        }


def detect_proxy(code: str | bytes) -> ProxyFacts:
    """Classify the proxy shape of runtime bytecode."""
    raw = _decode_code(code)
    body, _ = _strip_metadata(raw)
    evidence: list[str] = []

    if body.startswith(MINIMAL_PROXY_PREFIX) and MINIMAL_PROXY_SUFFIX in body:
        start = len(MINIMAL_PROXY_PREFIX)
        address = body[start:start + 20]
        return ProxyFacts(
            kind="EIP-1167",
            embedded_implementation="0x" + address.hex(),
            delegatecall=True,
            evidence=("code starts with the EIP-1167 clone prefix",
                      f"embedded implementation 0x{address.hex()}"),
            limit="a clone has no admin; the implementation's own authority is "
                  "a separate component",
        )

    pushes = {operand.hex() for _, op, operand in disassemble(body)
              if op == 0x7F and operand is not None}  # PUSH32
    slots: list[str] = []
    for slot, label in ((EIP1967_IMPLEMENTATION[2:], "EIP-1967 implementation"),
                        (EIP1967_ADMIN[2:], "EIP-1967 admin"),
                        (EIP1967_BEACON[2:], "EIP-1967 beacon"),
                        (EIP1822_PROXIABLE[2:], "EIP-1822 PROXIABLE"),
                        (ZEPPELINOS_IMPLEMENTATION[2:], "ZeppelinOS implementation"),
                        (ZEPPELINOS_ADMIN[2:], "ZeppelinOS admin")):
        if slot in pushes:
            slots.append("0x" + slot)
            evidence.append(f"{label} slot pushed as a constant")

    has_delegatecall = any(op == 0xF4 for _, op, _ in disassemble(body))
    if slots:
        kind = "EIP-1967" if any("EIP-1967" in e for e in evidence) else "EIP-1822"
        if any("ZeppelinOS" in e for e in evidence) and kind == "EIP-1822" and \
                not any("EIP-1822" in e for e in evidence):
            kind = "ZeppelinOS"
        return ProxyFacts(
            kind=kind,
            slots=tuple(slots),
            delegatecall=has_delegatecall,
            evidence=tuple(evidence),
            limit="a slot constant proves the shape, not that a caller check "
                  "dominates the write to it",
        )

    if has_delegatecall:
        return ProxyFacts(
            kind=UNKNOWN,
            delegatecall=True,
            evidence=("DELEGATECALL present with no recognised slot constant",),
            limit="a computed slot (base + offset) is not visible as a constant",
        )

    return ProxyFacts(kind=NONE, delegatecall=False,
                      evidence=("no proxy prefix, slot constant or DELEGATECALL",),
                      limit="")
