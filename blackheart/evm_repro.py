"""Reproduce an attack from a declarative bytecode spec on blackheart's own EVM.

This is a *distinct engine* (``bytecode-interpreter``) from the declarative model
(``statespace``/``pipeline``). It runs compiled bytecode on :mod:`blackheart.evmworld`,
so an agreement with the model cannot be explained by a shared bug in the model —
that is what makes it usable as an independent verifier's cross-check.

A spec is data — named accounts, deployments, calls, and assertions — and the verdict
is one of ``REPRODUCED`` / ``FAIL`` / ``UNMODELED``. It is a reproduction, never a
finding: a passing spec proves the bytecode did the thing, not that the thing is a
vulnerability.

Spec shape (JSON)::

    {
      "name": "optional label",
      "accounts": {"owner": "0x1000", "attacker": "0x9000"},
      "deploy":   [{"name": "bank", "init_code": "0x...", "args": "0x..."}],
      "calls":    [{"from": "owner", "to": "bank", "calldata": "0x", "value": "1000"}],
      "assertions": [
        {"kind": "call_succeeded", "index": 1},
        {"kind": "native_balance_at_least", "account": "attacker", "amount": "1000"},
        {"kind": "balance_of_at_least", "token": "usdc", "account": "attacker", "amount": "2000"}
      ]
    }
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .evmworld import World, Machine, _keccak256

ENGINE = "evmworld"
SEMANTICS = "bytecode-interpreter"
_BALANCE_OF = _keccak256(b"balanceOf(address)")[:4]
_GAS = 30_000_000


@dataclass
class ReproResult:
    """The outcome of running a bytecode spec on evmworld."""

    status: str  # REPRODUCED | FAIL | UNMODELED
    reason: str = ""
    detail: dict = field(default_factory=dict)
    engine: str = ENGINE
    semantics: str = SEMANTICS

    @property
    def reproduced(self) -> bool:
        return self.status == "REPRODUCED"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "reason": self.reason,
            "engine": self.engine,
            "semantics": self.semantics,
            "detail": self.detail,
        }


def _to_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    s = str(value).strip()
    return int(s, 16) if s.startswith("0x") else int(s, 10)


def _addr(name_or_hex: Any, named: dict[str, int]) -> int:
    if isinstance(name_or_hex, str) and name_or_hex in named:
        return named[name_or_hex]
    return _to_int(name_or_hex)


def _hex_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    s = str(value).strip()
    if s.startswith("0x"):
        s = s[2:]
    return bytes.fromhex(s)


def reproduce(spec: dict, *, env: Optional[dict[str, int]] = None) -> ReproResult:
    """Deploy ``spec``'s contracts and run its calls on evmworld; evaluate assertions.

    ``REPRODUCED`` only when every assertion holds; ``FAIL`` when one does not; an
    unreadable spec, a failed deployment or an unknown assertion is ``UNMODELED``.
    """
    if not isinstance(spec, dict):
        return ReproResult("UNMODELED", reason="spec must be a dict")

    named: dict[str, int] = {}
    world = World()
    for name, bal in (spec.get("accounts") or {}).items():
        # The address is derived from the name (deterministic, decoupled from balance)
        # so an account can hold zero native balance and still be called.
        named_addr = int.from_bytes(_keccak256(str(name).encode("utf-8"))[:20], "big")
        named[name] = named_addr
        world.account(named_addr).balance = _to_int(bal)

    machine = Machine(world, env=env or {"chainid": 1, "number": 1, "timestamp": 1})
    deployer = spec.get("deployer")
    fallback = next(iter(named.values()), 0x1000)
    caller_addr = (named.get(deployer) or fallback) if deployer else fallback

    for item in spec.get("deploy") or []:
        try:
            init = _hex_bytes(item["init_code"]) + _hex_bytes(item.get("args") or "0x")
        except Exception as exc:  # noqa: BLE001
            return ReproResult("UNMODELED", reason=f"deploy {item.get('name')!r}: {exc}")
        # Fund at deploy: _create transfers value, whereas a top-level message_call
        # does not (only the CALL opcode moves value inside execution).
        deploy_value = _to_int(item.get("value") or 0)
        addr, res = machine._create(caller=caller_addr, storage_address=caller_addr,
                                    init_code=init, value=deploy_value, gas=_GAS, depth=0,
                                    static=False, salt=None)
        if not res.succeeded or addr is None:
            return ReproResult("UNMODELED",
                               reason=f"deploy {item.get('name')!r} failed: {res.halt}")
        named[item["name"]] = addr

    call_results = []
    for i, call in enumerate(spec.get("calls") or []):
        try:
            frm = _addr(call["from"], named)
            to = _addr(call["to"], named)
            calldata = _hex_bytes(call.get("calldata") or "0x")
        except Exception as exc:  # noqa: BLE001
            return ReproResult("UNMODELED", reason=f"call {i}: {exc}")
        call_results.append(machine.message_call(
            caller=frm, to=to, calldata=calldata,
            value=_to_int(call.get("value") or 0), gas=_GAS))

    for a in spec.get("assertions") or []:
        kind = a.get("kind")
        if kind == "call_succeeded":
            idx = int(a["index"])
            if idx >= len(call_results) or not call_results[idx].succeeded:
                return ReproResult("FAIL", reason=f"call {idx} did not succeed",
                                   detail={"calls_succeeded": [c.succeeded for c in call_results]})
        elif kind == "native_balance_at_least":
            acct = _addr(a["account"], named)
            have = world.account(acct).balance
            if have < _to_int(a["amount"]):
                return ReproResult("FAIL",
                                   reason=f"{a['account']} native balance {have} < {a['amount']}")
        elif kind == "balance_of_at_least":
            token = _addr(a["token"], named)
            acct = _addr(a["account"], named)
            r = machine.message_call(caller=0, to=token,
                                     calldata=_BALANCE_OF + acct.to_bytes(32, "big"), gas=_GAS)
            have = int.from_bytes(r.return_data[:32], "big") if len(r.return_data) >= 32 else 0
            if have < _to_int(a["amount"]):
                return ReproResult("FAIL",
                                   reason=f"{a['account']} token balance {have} < {a['amount']}")
        else:
            return ReproResult("UNMODELED", reason=f"unknown assertion kind {kind!r}")

    return ReproResult("REPRODUCED",
                       detail={"calls_succeeded": [c.succeeded for c in call_results]})
