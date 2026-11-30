"""The historical-corpus reproduction cases, as declarative specs.

These are the three documented classes in ``harnesses/historical-corpus``
(reentrancy, access control, signature replay), expressed as data so the test
is generated instead of hand-written. The witness is the attack sequence; the
control is the patched contract, which must reject the same sequence.
"""

from __future__ import annotations

from pathlib import Path

from .spec import Assertion, Call, Fund, ReproCase

SOURCE = (
    Path(__file__).resolve().parents[2]
    / "harnesses" / "historical-corpus" / "src" / "Historical.sol"
)

CASES: tuple[ReproCase, ...] = (
    ReproCase(
        case_id="reentrancy",
        title="Reentrancy (The DAO class): withdraw pays before it debits",
        source=str(SOURCE),
        vulnerable="VulnerableBank",
        control="SafeBank",
        vulnerable_harness="ReentrancyAttacker",
        control_harness="SafeBankAttacker",
        funds=(
            Fund("address(0xBEEF)", "5 ether"),
            Fund("address(this)", "1 ether"),
        ),
        setup=(
            Call("target", "deposit()", caller="address(0xBEEF)", value="5 ether"),
        ),
        attack=(Call("harness", "attack()", value="1 ether"),),
        vulnerable_assertions=(
            Assertion("gt", "address(harness).balance", "1 ether",
                      "reentrancy did not profit"),
            Assertion("lt", "address(target).balance", "5 ether",
                      "bank was not drained"),
        ),
        control_assertions=(
            Assertion("eq", "address(target).balance", "5 ether",
                      "patched bank must stay solvent"),
        ),
        control_revert_at=0,
        notes="the attacker's re-entrant withdraw hits a zeroed balance and reverts",
    ),
    ReproCase(
        case_id="access-control",
        title="Access control (Parity class): an ungated privileged setter",
        source=str(SOURCE),
        vulnerable="VulnerableRegistry",
        control="SafeRegistry",
        attack=(
            Call("target", "setProtectedValue(uint256)", ("0",), caller="address(0xBAD)"),
        ),
        vulnerable_assertions=(
            Assertion("eq", "target.protectedValue()", "0",
                      "attacker changed protected state"),
        ),
        control_assertions=(
            Assertion("eq", "target.protectedValue()", "1000",
                      "protected state unchanged"),
        ),
        control_revert_at=0,
        control_revert_reason="not owner",
    ),
    ReproCase(
        case_id="permit-replay",
        title="Signature replay (ERC-2612 class): no single-use nonce",
        source=str(SOURCE),
        vulnerable="VulnerablePermit",
        control="SafePermit",
        attack=(
            Call("target", "permit(address,address,uint256)",
                 ("address(0xA11CE)", "address(0x5EED)", "100")),
            Call("target", "permit(address,address,uint256)",
                 ("address(0xA11CE)", "address(0x5EED)", "100")),
        ),
        control_attack=(
            Call("target", "permit(address,address,uint256,bytes32)",
                 ("address(0xA11CE)", "address(0x5EED)", "100", 'keccak256("sig-1")')),
            Call("target", "permit(address,address,uint256,bytes32)",
                 ("address(0xA11CE)", "address(0x5EED)", "100", 'keccak256("sig-1")')),
        ),
        vulnerable_assertions=(
            Assertion("eq", "target.allowance(address(0x5EED))", "200",
                      "permit replayed to double the allowance"),
        ),
        control_assertions=(
            Assertion("eq", "target.allowance(address(0x5EED))", "100",
                      "allowance honoured exactly once"),
        ),
        control_revert_at=1,
        control_revert_reason="signature already used",
    ),
)

_BY_ID = {case.case_id: case for case in CASES}


def case(case_id: str) -> ReproCase:
    """Look up a corpus case by id."""
    try:
        return _BY_ID[case_id]
    except KeyError as exc:
        known = ", ".join(sorted(_BY_ID))
        raise KeyError(f"unknown case {case_id!r}; known: {known}") from exc
