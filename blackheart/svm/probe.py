"""Ask a program what it does, read-only, and report the answer honestly.

A probe is a simulation: no signature is verified, no transaction is sent, and
nothing on chain changes. That makes it the cheapest honest way to test a
behavioural claim -- and it is why the result carries exactly one of four
verdicts, with the raw logs attached so the verdict can be checked.

``PASS`` is not a finding. It is an observation that the program accepted the
instruction and produced the result the study predicted.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .rpc import SvmRpc, SvmRpcError
from .wire import AccountMeta, Instruction, WireError, b58decode, b58encode, serialize_transaction

PASS = "PASS"
FAIL = "FAIL"
BLOCKED = "BLOCKED"
INCOMPLETE = "INCOMPLETE"

VERDICTS = (PASS, FAIL, BLOCKED, INCOMPLETE)


class ProbeSpecError(ValueError):
    """The probe spec could not be turned into a transaction."""


@dataclass(frozen=True)
class ProbeResult:
    verdict: str
    detail: str
    error: object = None
    logs: tuple[str, ...] = ()
    return_data: bytes | None = None
    account_map: dict = field(default_factory=dict)
    units_consumed: int | None = None

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"unknown verdict {self.verdict!r}")

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict, "detail": self.detail,
            "error": self.error, "logs": list(self.logs),
            "return_data": b58encode(self.return_data) if self.return_data else None,
            "units_consumed": self.units_consumed,
            "accounts": self.account_map.get("accounts", []),
        }


def instruction_from_dict(payload: dict) -> Instruction:
    try:
        accounts = tuple(
            AccountMeta(
                pubkey=item["pubkey"],
                is_signer=bool(item.get("is_signer", False)),
                is_writable=bool(item.get("is_writable", False)),
            )
            for item in payload.get("accounts", [])
        )
        data = b58decode(payload.get("data", "")) if payload.get("data") else b""
        return Instruction(program_id=payload["program"], accounts=accounts, data=data)
    except (KeyError, WireError) as exc:
        raise ProbeSpecError(f"bad instruction spec: {exc}") from exc


def probe(spec: dict, rpc_url: str | None) -> ProbeResult:
    """Simulate the spec's instructions in order and classify the outcome.

    Two instructions in one transaction are the useful case: the second reads
    the state the first produced, which is how a state transition is observed
    without sending anything.
    """
    try:
        instructions = tuple(instruction_from_dict(ix) for ix in spec.get("instructions", []))
        payer = spec["payer"]
        if not instructions:
            raise ProbeSpecError("the spec has no instructions")
        transaction, account_map = serialize_transaction(instructions, payer, "1" * 32)
    except (ProbeSpecError, WireError, KeyError) as exc:
        return ProbeResult(BLOCKED, f"cannot build the transaction: {exc}")

    if not rpc_url:
        return ProbeResult(BLOCKED, "no RPC endpoint; nothing was simulated", account_map=account_map)

    rpc = SvmRpc(rpc_url)
    try:
        blockhash = rpc.blockhash()
        transaction, account_map = serialize_transaction(instructions, payer, blockhash)
        value = rpc.simulate(transaction)
    except (SvmRpcError, WireError) as exc:
        return ProbeResult(BLOCKED, f"the endpoint could not run the probe: {exc}",
                           account_map=account_map)

    logs = tuple(value.get("logs") or ())
    units = value.get("unitsConsumed")
    error = value.get("err")
    return_data = None
    payload = value.get("returnData") or {}
    if payload.get("data"):
        raw, encoding = payload["data"]
        return_data = b58decode(raw) if encoding == "base58" else _b64(raw)

    if error is not None:
        return ProbeResult(FAIL, _explain(error, logs), error=error, logs=logs,
                           return_data=return_data, account_map=account_map,
                           units_consumed=units)
    if units is None:
        return ProbeResult(INCOMPLETE,
                           "the endpoint returned no execution: the probe did not run",
                           logs=logs, account_map=account_map)
    return ProbeResult(PASS, f"executed in {units} compute units", logs=logs,
                       return_data=return_data, account_map=account_map,
                       units_consumed=units)


def _b64(text: str) -> bytes:
    import base64

    return base64.b64decode(text)


def _explain(error: object, logs: tuple[str, ...]) -> str:
    """Prefer the program's own words over the runtime's code."""
    for line in logs:
        if "Error Message:" in line:
            return line.split("Error Message:", 1)[1].strip()
        if "Error Code:" in line:
            return line.strip()
    return f"program returned {error}"


__all__ = ["PASS", "FAIL", "BLOCKED", "INCOMPLETE", "ProbeResult", "probe",
           "instruction_from_dict", "ProbeSpecError"]
