"""Prove a lift before anyone believes it.

A decompiler that is 95% right produces 100% wrong findings. So a lifted program
is not trusted because it looks plausible: the same runtime code is executed
twice -- once by the IR interpreter and once by :mod:`blackheart.evmworld`, a full
independent EVM -- on generated calldata, and the two must agree on the return
data, the revert, and every storage slot that moved.

A function whose lift disagrees, or that needs an opcode the interpreter refuses,
is ``UNVERIFIED`` or ``UNSUPPORTED``, and no finding may cite it. A function that
agrees on every sample is ``VERIFIED`` for that sample set, which is a tested
claim about behaviour, not a proof of equivalence -- the report says so.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Optional

from .. import evmworld
from . import Program
from .interp import Unsupported, run as ir_run
from .lift import lift


@dataclass
class FunctionLift:
    selector: str
    samples: int = 0
    agreements: int = 0
    mismatches: list[dict[str, Any]] = field(default_factory=list)
    unsupported: str = ""
    error: str = ""
    reached_body: bool = False
    #: The lift's effect summary must be at least as wide as what the machine
    #: actually did: a write observed and no write lifted is an incomplete lift.
    lift_incomplete: str = ""
    observed_writes: list[int] = field(default_factory=list)
    observed_calls: int = 0

    @property
    def verified(self) -> bool:
        return (self.samples > 0 and self.reached_body and not self.mismatches
                and not self.unsupported and not self.error
                and not self.lift_incomplete)

    def as_dict(self) -> dict[str, Any]:
        return {
            "selector": self.selector,
            "samples": self.samples,
            "agreements": self.agreements,
            "verified": self.verified,
            "reached_body": self.reached_body,
            "lift_incomplete": self.lift_incomplete,
            "observed_writes": [str(w) for w in self.observed_writes],
            "observed_calls": self.observed_calls,
            "unsupported": self.unsupported,
            "error": self.error,
            "mismatches": self.mismatches[:5],
        }


@dataclass
class LiftReport:
    digest: str
    dispatch: str
    functions: list[FunctionLift] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def verified(self) -> int:
        return sum(1 for f in self.functions if f.verified)

    @property
    def unverified(self) -> int:
        return sum(1 for f in self.functions if not f.verified)

    def as_dict(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "dispatch": self.dispatch,
            "functions": len(self.functions),
            "verified": self.verified,
            "unverified": self.unverified,
            "notes": list(self.notes),
            "per_function": [f.as_dict() for f in self.functions],
        }


def _storage(model: dict[int, int]) -> dict[int, int]:
    return {int(k): int(v) & ((1 << 256) - 1) for k, v in model.items() if v}


def _compare(code: bytes, calldata: bytes, value: int = 0
             ) -> tuple[Optional[dict[str, Any]], str, str, bool, dict[str, Any]]:
    """Run both engines. Returns ``(mismatch, unsupported, error, reached_body, observed)``.

    ``reached_body`` is True only when the IR run completed without reverting, so
    a sample set that only exercises the guard's revert path is reported as
    shallow rather than counted as a verification.
    """
    try:
        mine = ir_run(code, calldata=calldata, value=value)
    except Unsupported as exc:
        return None, f"{exc.op}", "", False, {}
    except Exception as exc:  # noqa: BLE001 - an interpreter crash is a reported gap
        return None, "", f"ir interpreter: {type(exc).__name__}: {exc}", False, {}

    address = 0xBEEF
    world = evmworld.World({address: evmworld.Account(code=code)})
    try:
        theirs = evmworld.execute_message(
            world, caller=0xCAFE, to=address, calldata=calldata, value=value,
            gas=5_000_000,
        )
    except Exception as exc:  # noqa: BLE001
        return None, "", f"evmworld: {type(exc).__name__}: {exc}", False, {}

    their_storage = _storage(world.accounts[address].storage)
    my_storage = _storage(mine.storage)
    observed = {
        "writes": sorted(set(their_storage) | set(my_storage)),
        "calls": len(theirs.frame.children),
    }
    if mine.reverted != (not theirs.succeeded):
        return {
            "calldata": "0x" + calldata.hex(),
            "field": "revert",
            "ir": mine.reverted,
            "evm": not theirs.succeeded,
        }, "", "", not mine.reverted, observed
    if mine.return_data != theirs.return_data:
        return {
            "calldata": "0x" + calldata.hex(),
            "field": "return_data",
            "ir": "0x" + mine.return_data.hex(),
            "evm": "0x" + theirs.return_data.hex(),
        }, "", "", not mine.reverted, observed
    if my_storage != their_storage:
        keys = sorted(set(my_storage) | set(their_storage))
        return {
            "calldata": "0x" + calldata.hex(),
            "field": "storage",
            "ir": {str(k): my_storage.get(k, 0) for k in keys},
            "evm": {str(k): their_storage.get(k, 0) for k in keys},
        }, "", "", not mine.reverted, observed
    return None, "", "", not mine.reverted, observed


#: The argument corners a guard is most likely to accept. A uniformly random
#: word almost never satisfies a balance check, so a random-only sampler would
#: agree on the revert path and never touch the body -- verification theatre.
_ARG_CORNERS = (0, 1, 2, (1 << 256) - 1, 10**18)


def _sample(rng: random.Random, selector: Optional[str], index: int) -> tuple[bytes, int]:
    value = 0 if index % 3 else 1
    if selector is None:
        return bytes(rng.getrandbits(8) for _ in range(4)) + bytes(
            rng.getrandbits(8) for _ in range(4 * 8)), 0
    words = b"".join(
        _ARG_CORNERS[(index + i) % len(_ARG_CORNERS)].to_bytes(32, "big")
        for i in range(8)
    )
    if index % 2:
        words = b"".join(rng.getrandbits(256).to_bytes(32, "big") for _ in range(8))
    return bytes.fromhex(selector) + words, value


def verify_lift(code: bytes, *, samples: int = 12, seed: int = 7,
                program: Optional[Program] = None) -> LiftReport:
    """Compare the lifted IR's behaviour with the deployed machine."""
    program = program or lift(code)
    report = LiftReport(digest=program.digest, dispatch=program.dispatch)
    rng = random.Random(seed)
    selectors: list[Optional[str]] = [
        f.selector for f in program.functions.values() if f.selector]
    if not selectors:
        report.notes.append(
            "no selector recovered: the runtime entry is verified as one unit")
        selectors = [None]

    lifted = {f.selector: f for f in program.functions.values() if f.selector}
    for selector in selectors:
        entry = FunctionLift(selector=selector or "fallback")
        lifted_fn = lifted.get(selector) if selector else program.functions.get("fallback")
        for index in range(max(1, samples)):
            calldata, value = _sample(rng, selector, index)
            mismatch, unsupported, error, reached, observed = _compare(
                code, calldata, value)
            if unsupported:
                entry.unsupported = unsupported
                break
            if error:
                entry.error = error
                break
            entry.samples += 1
            entry.reached_body = entry.reached_body or reached
            for slot in observed.get("writes", []):
                if slot not in entry.observed_writes:
                    entry.observed_writes.append(slot)
            entry.observed_calls = max(entry.observed_calls,
                                       int(observed.get("calls", 0)))
            if mismatch is None:
                entry.agreements += 1
            else:
                entry.mismatches.append(mismatch)
        if lifted_fn is not None:
            lifted_writes = [e for e in lifted_fn.effects() if e.kind == "write"]
            lifted_calls = [e for e in lifted_fn.effects() if e.kind == "call"]
            if entry.observed_writes and not lifted_writes:
                entry.lift_incomplete = (
                    "the machine wrote storage and the lift recovered no write: "
                    + ", ".join(str(w) for w in entry.observed_writes[:4]))
            elif entry.observed_calls and not lifted_calls:
                entry.lift_incomplete = (
                    "the machine made an external call and the lift recovered none")
        report.functions.append(entry)

    if any(f.mismatches for f in report.functions):
        report.notes.append(
            "a mismatch means the lift and the machine disagree: "
            "the lifted body is not usable evidence")
    if any(f.unsupported for f in report.functions):
        report.notes.append(
            "an unsupported opcode makes the body UNMODELLED, never verified")
    if any(f.samples and not f.reached_body and not f.unsupported
           for f in report.functions):
        report.notes.append(
            "a sample set that never completed a call only proves the guard's "
            "revert path agrees; that function is shallow, not verified")
    return report
