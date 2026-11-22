"""Differential fuzzing of two compiled runtime bytecodes.

The vulnerable and guarded contracts are the same protocol at two revisions. This
module deploys each runtime code into the concrete EVM world, runs the same
calldata against both, and reports where they disagree -- an outcome difference
(revert vs success), a storage difference, or a return-data difference.

It is a *differential* tool: a divergence is a lead that one revision behaves
differently, not proof that either is wrong. The guarded twin is the control, so a
divergence is only interesting when the guarded side is the one that refuses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from .evmworld import Account, TxResult, World, execute_message

DEFAULT_ADDRESS = 0xC0DE
DEFAULT_CALLER = 0xA11CE


@dataclass
class Divergence:
    calldata: str
    kind: str  # outcome | state | return
    vulnerable: dict
    guarded: dict

    def to_dict(self) -> dict:
        return {"calldata": self.calldata, "kind": self.kind,
                "vulnerable": dict(self.vulnerable), "guarded": dict(self.guarded)}


@dataclass
class BytecodeDiff:
    checked: int = 0
    identical: int = 0
    divergences: list[Divergence] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return bool(self.divergences)

    def to_dict(self) -> dict:
        return {"checked": self.checked, "identical": self.identical,
                "divergences": [d.to_dict() for d in self.divergences]}


def calldata_words(values: Iterable[int]) -> list[bytes]:
    """Encode each integer as one 32-byte ABI word."""
    return [int(v).to_bytes(32, "big") for v in values]


def run_bytecode(
    code: bytes,
    calldata: bytes = b"",
    *,
    address: int = DEFAULT_ADDRESS,
    caller: int = DEFAULT_CALLER,
    value: int = 0,
    storage: Optional[dict[int, int]] = None,
    env: Optional[dict[str, int]] = None,
) -> TxResult:
    """Deploy ``code`` at ``address`` and run one top-level message."""
    world = World({address: Account(code=bytes(code), storage=dict(storage or {}))})
    return execute_message(world, caller=caller, to=address, calldata=calldata,
                           value=value, env=env)


def _summary(result: TxResult) -> dict:
    return {
        "succeeded": result.succeeded,
        "halt": str(result.halt),
        "return_data": "0x" + result.return_data.hex(),
        "state_diff": result.state_diff,
    }


def _same(left: dict, right: dict) -> bool:
    return (left["succeeded"] == right["succeeded"]
            and left["state_diff"] == right["state_diff"]
            and left["return_data"] == right["return_data"])


def differential_fuzz(
    vulnerable: bytes,
    guarded: bytes,
    calldatas: Iterable[bytes],
    *,
    storage: Optional[dict[int, int]] = None,
    env: Optional[dict[str, int]] = None,
) -> BytecodeDiff:
    """Run every calldata against both revisions and report disagreements."""
    report = BytecodeDiff()
    for calldata in calldatas:
        left = _summary(run_bytecode(vulnerable, calldata, storage=storage, env=env))
        right = _summary(run_bytecode(guarded, calldata, storage=storage, env=env))
        report.checked += 1
        if _same(left, right):
            report.identical += 1
            continue
        if left["succeeded"] != right["succeeded"]:
            kind = "outcome"
        elif left["state_diff"] != right["state_diff"]:
            kind = "state"
        else:
            kind = "return"
        report.divergences.append(Divergence("0x" + calldata.hex(), kind, left, right))
    return report
