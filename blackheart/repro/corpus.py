"""The historical-corpus reproduction cases, as declarative specs.

These are the three documented classes in ``harnesses/historical-corpus``
(reentrancy, access control, signature replay), expressed as data so the test
is generated instead of hand-written. The witness is the attack sequence; the
control is the patched contract, which must reject the same sequence.
"""

from __future__ import annotations

from pathlib import Path

from .spec import Assertion, Call, Deploy, Fund, Import, ReproCase

SOURCE = (
    Path(__file__).resolve().parents[2]
    / "harnesses" / "historical-corpus" / "src" / "Historical.sol"
)

#: A second, independent harness: a real paired vault with a hostile token.
ADVERSARIAL = (
    Path(__file__).resolve().parents[2] / "harnesses" / "adversarial" / "src"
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
    ReproCase(
        case_id="reentrancy-adversarial",
        title="Reentrancy (second harness): a hostile token re-enters withdraw",
        source="",
        vulnerable="VulnerableVault",
        control="SafeVault",
        imports=(
            Import("token/AdversarialERC20.sol",
                   str(ADVERSARIAL / "token" / "AdversarialERC20.sol"),
                   ("AdversarialERC20",)),
            Import("vault/VulnerableVault.sol",
                   str(ADVERSARIAL / "vault" / "VulnerableVault.sol"),
                   ("VulnerableVault",)),
            Import("vault/SafeVault.sol",
                   str(ADVERSARIAL / "vault" / "SafeVault.sol"),
                   ("SafeVault",)),
            Import("attack/ReentrancyAttacker.sol",
                   str(ADVERSARIAL / "attack" / "ReentrancyAttacker.sol"),
                   ("ReentrancyAttacker",)),
        ),
        deploys=(
            Deploy("token", "AdversarialERC20", ("0",)),
            Deploy("vault", "{target}", ("token",)),
            Deploy("atk", "ReentrancyAttacker"),
        ),
        setup=(
            Call("token", "mint(address,uint256)",
                 ("address(0xBEEF)", "900 ether")),
            Call("token", "approve(address,uint256)",
                 ("address(vault)", "900 ether"), caller="address(0xBEEF)"),
            Call("vault", "deposit(uint256)", ("900 ether",),
                 caller="address(0xBEEF)"),
            Call("token", "mint(address,uint256)",
                 ("address(0xA11CE)", "100 ether")),
            Call("token", "transfer(address,uint256)",
                 ("address(atk)", "100 ether"), caller="address(0xA11CE)"),
        ),
        attack=(
            Call("atk", "attack(address,AdversarialERC20,uint256)",
                 ("address(vault)", "token", "100 ether")),
            Call("atk", "drain(address)", ("address(0xA11CE)",)),
        ),
        vulnerable_assertions=(
            Assertion("gt", "token.balanceOf(address(0xA11CE))", "100 ether",
                      "reentrancy did not profit"),
            Assertion("lt", "token.balanceOf(address(vault))", "900 ether",
                      "vault was not drained"),
        ),
        control_assertions=(
            Assertion("eq", "token.balanceOf(address(vault))", "900 ether",
                      "safe vault keeps the victim's funds"),
        ),
        notes="the same attack and hostile token; the guarded twin only reorders effects",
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
