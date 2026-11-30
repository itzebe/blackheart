"""Render a :class:`~blackheart.repro.spec.ReproCase` into a Foundry test.

The generated project needs no ``forge-std``: the test declares only the
cheatcodes it uses, against the hevm cheat address, so the same renderer works
inside :func:`blackheart.symbolic.poc_runner.run_poc_text`'s ``libs = []``
project.

Two tests are produced per case: ``test_<id>_vulnerable`` expects the witness to
succeed and the assertions to hold; ``test_<id>_control`` expects the same
sequence to be rejected by the patched contract at ``control_revert_at``.
"""

from __future__ import annotations

import re
from pathlib import Path

from .spec import Assertion, Call, ReproCase, _signature_types

_OP = {"gt": ">", "ge": ">=", "eq": "==", "lt": "<", "le": "<=", "ne": "!="}

#: Only value types are cast. A contract-typed parameter (``AdversarialERC20``)
#: takes the contract variable itself, not a conversion.
_VALUE_TYPE = re.compile(r"^(address|bool|string|bytes\d*|u?int\d*)$")

_VM = """\
interface Vm {
    function deal(address who, uint256 amount) external;
    function prank(address sender) external;
    function expectRevert() external;
    function expectRevert(bytes calldata revertData) external;
}
"""


def _typed_arg(arg: str, typ: str) -> str:
    """Cast a value-type argument so an overload resolves exactly."""
    if not _VALUE_TYPE.match(typ):
        return arg
    prefix = f"{typ}("
    if arg.startswith(prefix) and arg.endswith(")"):
        return arg
    return f"{typ}({arg})"


def _call_expr(handle: str, call: Call) -> str:
    name = call.signature.split("(", 1)[0]
    types = _signature_types(call.signature)
    args = ", ".join(_typed_arg(arg, typ) for arg, typ in zip(call.args, types))
    value = f"{{value: {call.value}}}" if call.value else ""
    return f"{handle}.{name}{value}({args})"


def _emit_call(handle: str, call: Call) -> str:
    line = f"{_call_expr(handle, call)};"
    if call.caller:
        return f"        vm.prank({call.caller});\n        {line}"
    return f"        {line}"


def _emit_assertion(assertion: Assertion) -> str:
    return (
        f'        require({assertion.left} {_OP[assertion.op]} {assertion.right}, '
        f'"{assertion.message}");'
    )


def _render_side(
    case: ReproCase,
    *,
    contract: str,
    harness: str,
    address: str = "",
    calls: tuple[Call, ...],
    revert_at: int,
    revert_reason: str,
    assertions: tuple[Assertion, ...],
) -> str:
    if case.deploys:
        lines: list[str] = []
        for deploy in case.deploys:
            resolved = contract if deploy.contract == "{target}" else deploy.contract
            lines.append(
                f"        {resolved} {deploy.var} = new {resolved}("
                f"{', '.join(deploy.args)});"
            )
            if case.zero_deployed_balances and deploy.zero_balance:
                lines.append(f"        vm.deal(address({deploy.var}), 0);")
    elif address:
        # `payable(...)` is required when the contract has a payable fallback,
        # and is accepted for one that does not, so it is the universal cast.
        lines = [
            f"        {contract} target = {contract}(payable({address}));"
        ]
    else:
        lines = [f"        {contract} target = new {contract}();"]
        if case.zero_deployed_balances:
            # On a fork the CREATE address can already hold ETH; zero it so a
            # balance assertion is exact. Never do this to an attached address.
            lines.append("        vm.deal(address(target), 0);")
    if harness:
        lines.append(f"        {harness} harness = new {harness}(target);")
        if case.zero_deployed_balances:
            lines.append("        vm.deal(address(harness), 0);")
    for fund in case.funds:
        lines.append(f"        vm.deal({fund.address}, {fund.amount});")
    for call in case.setup:
        lines.append(_emit_call(call.role, call))
    for index, call in enumerate(calls):
        if index == revert_at:
            reason = f'bytes("{revert_reason}")' if revert_reason else ""
            lines.append(f"        vm.expectRevert({reason});")
        lines.append(_emit_call(call.role, call))
        if index == revert_at:
            break
    for assertion in assertions:
        lines.append(_emit_assertion(assertion))
    return "\n".join(lines)


def render_case(case: ReproCase) -> str:
    """Return a complete Foundry test file for ``case``."""
    if case.imports:
        imports = "\n".join(
            f'import {{{", ".join(item.names)}}} from "../src/{item.dest}";'
            for item in case.imports
        )
    else:
        needed = [case.vulnerable, case.control,
                  case.vulnerable_harness, case.control_harness]
        names = ", ".join(dict.fromkeys(name for name in needed if name))
        imports = f'import {{{names}}} from "../src/{Path(case.source).name}";'
    vulnerable_body = _render_side(
        case,
        contract=case.vulnerable,
        harness=case.vulnerable_harness,
        address=case.vulnerable_address,
        calls=case.attack,
        revert_at=-1,
        revert_reason="",
        assertions=case.vulnerable_assertions,
    )
    control_body = _render_side(
        case,
        contract=case.control,
        harness=case.control_harness,
        address=case.control_address,
        calls=case.effective_control_attack,
        revert_at=case.control_revert_at,
        revert_reason=case.control_revert_reason,
        assertions=case.control_assertions,
    )
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by BLACKHEART from a declarative reproduction spec -- do not edit.
// test_{case.test_id}_vulnerable must pass on the vulnerable contract;
// test_{case.test_id}_control must pass on the patched control (the exploit is
// rejected there). A pass is a reproduction, not a priced finding.

{imports}

{_VM}
contract BlackheartReproTest {{
    Vm private constant vm =
        Vm(address(bytes20(uint160(uint256(keccak256("hevm cheat code"))))));

    receive() external payable {{}}

    function test_{case.test_id}_vulnerable() public {{
{vulnerable_body}
    }}

    function test_{case.test_id}_control() public {{
{control_body}
    }}
}}
"""
