"""SVM (Solana) on-chain probing: study, falsify, then ask the program.

Reading an account proves nothing about behaviour. This package closes that gap
without an SDK and without touching the chain: it builds instructions by hand,
simulates them read-only, and -- before any of that -- studies the target and
tries to disprove the hypothesis, refusing to probe anything it could not test.
"""

from .accounts import AccountError, AltTable, CpiContext, decode_cpi_contexts, resolve_contexts
from .probe import BLOCKED, FAIL, INCOMPLETE, PASS, ProbeResult, ProbeSpecError, probe
from .rpc import SvmRpc, SvmRpcError
from .study import (
    REFUTED, SURVIVED, UNTESTABLE, StudyClaim, StudyError, StudyReport,
    require_studied, study,
)
from .wire import AccountMeta, Instruction, WireError, b58decode, b58encode, serialize_transaction

__all__ = [
    "AccountError", "AltTable", "CpiContext", "decode_cpi_contexts", "resolve_contexts",
    "BLOCKED", "FAIL", "INCOMPLETE", "PASS", "ProbeResult", "ProbeSpecError", "probe",
    "SvmRpc", "SvmRpcError",
    "REFUTED", "SURVIVED", "UNTESTABLE", "StudyClaim", "StudyError", "StudyReport",
    "require_studied", "study",
    "AccountMeta", "Instruction", "WireError", "b58decode", "b58encode",
    "serialize_transaction",
]
