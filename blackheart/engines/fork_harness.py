"""Generate a fork harness for an already-deployed contract from its ABI.

A source harness needs the project's constructor and dependency tree. A live
target already has a deployment, so the useful generic test is simpler: fork the
chain, call every state-changing selector as an unprivileged actor, and assert
that the privileged getters did not move. It is a lead generator, not a proof:
a passing call is not a vulnerability and a reverting call is not safety.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class ForkHarness:
    contract: str
    address: str
    chain_id: int
    solidity: str
    tested: tuple[str, ...]
    skipped: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "contract": self.contract, "address": self.address,
            "chain_id": self.chain_id, "tested": list(self.tested),
            "skipped": list(self.skipped), "notes": list(self.notes),
            "solidity_len": len(self.solidity),
        }


def _signature(entry: dict) -> str:
    name = str(entry.get("name") or "")
    inputs = entry.get("inputs") or []
    return f"{name}({','.join(str(i.get('type') or '') for i in inputs)})"


def _arg(typ: str) -> str:
    if typ.startswith("uint") or typ.startswith("int"):
        return "0"
    if typ == "address":
        return "address(0xBEEF)"
    if typ == "bool":
        return "false"
    if typ == "bytes":
        return 'hex""'
    if typ.startswith("bytes"):
        return f"{typ}(0)"
    if typ == "string":
        return '""'
    if typ.endswith("[]"):
        return "new " + typ[:-2] + "[](0)"
    return "0"


def _external_functions(abi: Iterable[dict]) -> list[dict]:
    out: list[dict] = []
    for entry in abi:
        if not isinstance(entry, dict) or entry.get("type") != "function":
            continue
        if entry.get("stateMutability") in ("view", "pure"):
            continue
        if not entry.get("name"):
            continue
        out.append(entry)
    return out


def generate_fork_harness(
    abi: Iterable[dict], *, address: str, chain_id: int = 1,
    contract: str = "Target", rpc_env: str = "RPC_URL",
) -> ForkHarness:
    if not address.startswith("0x") or len(address) != 42:
        raise ValueError("a 20-byte target address is required")
    functions = _external_functions(abi)
    if not functions:
        raise ValueError("the ABI exposes no state-changing functions")
    tested: list[str] = []
    blocks: list[str] = []
    for index, entry in enumerate(functions):
        sig = _signature(entry)
        args = ", ".join(_arg(str(i.get("type") or "")) for i in entry.get("inputs") or [])
        name = str(entry.get("name") or f"fn{index}")
        safe = "".join(c if c.isalnum() or c == "_" else "_" for c in name)
        if safe[0].isdigit():
            safe = "f_" + safe
        tested.append(sig)
        blocks.append(
            f"    function test_call_{index}_{safe}() public {{\n"
            f"        vm.prank(ATTACKER);\n"
            f"        (bool ok, bytes memory ret) = TARGET.call(\n"
            f"            abi.encodeWithSignature(\"{sig}\"{', ' + args if args else ''})\n"
            f"        );\n"
            f"        ok;\n"
            f"        ret;\n"
            f"        _assert_privileged_unchanged();\n"
            f"    }}\n"
        )
    source = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Test}} from "forge-std/Test.sol";

/// @dev Generated from the deployed ABI. A call that does not move owner or
/// totalSupply is a negative, not a proof of safety.
contract {contract}ForkHarness is Test {{
    address constant TARGET = {address};
    address constant ATTACKER = address(0xBEEF);
    uint256 constant CHAIN_ID = {chain_id};

    address internal ownerBefore;
    uint256 internal supplyBefore;

    function setUp() public {{
        vm.createSelectFork(vm.envString("{rpc_env}"));
        if (block.chainid != CHAIN_ID) {{
            // The fork must be the chain the address was verified on.
            revert("wrong chain");
        }}
        ownerBefore = _owner();
        supplyBefore = _supply();
    }}

    function _owner() internal view returns (address value) {{
        (bool ok, bytes memory data) = TARGET.staticcall(abi.encodeWithSignature("owner()"));
        if (ok && data.length >= 32) value = abi.decode(data, (address));
    }}

    function _supply() internal view returns (uint256 value) {{
        (bool ok, bytes memory data) = TARGET.staticcall(abi.encodeWithSignature("totalSupply()"));
        if (ok && data.length >= 32) value = abi.decode(data, (uint256));
    }}

    function _assert_privileged_unchanged() internal {{
        if (ownerBefore != address(0)) assertEq(_owner(), ownerBefore, "owner moved");
        if (supplyBefore != 0) assertEq(_supply(), supplyBefore, "supply moved");
    }}

{''.join(blocks)}
}}
"""
    skipped = tuple(
        f"{_signature(e)}: view/pure, not called"
        for e in abi if isinstance(e, dict) and e.get("type") == "function"
        and e.get("stateMutability") in ("view", "pure")
    )
    return ForkHarness(contract=contract, address=address, chain_id=chain_id,
                       solidity=source, tested=tuple(tested), skipped=skipped,
                       notes=("a passing unprivileged call is not a vulnerability",
                              "a reverting call is not safety"))


__all__ = ["ForkHarness", "generate_fork_harness"]
