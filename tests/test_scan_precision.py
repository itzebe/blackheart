"""Precision of the universal scanner, measured on a real third-party tree.

Two defects were found by scanning Across Protocol v6.1.2: a rule fired on
NatSpec prose ("* @dev Public functions calling external contracts ...") and a
lead reported no function at all because the name was only computed for rules
that inspect the body. Both made a real report unreadable, so both are pinned
here.
"""

from __future__ import annotations

from blackheart.scan.engine import blank_comments
from blackheart.scan.engine import scan_text_with_suppressed


def _scan(source: str):
    flags, _ = scan_text_with_suppressed(source, "Target.sol", "Solidity")
    return flags


def test_a_doc_comment_mentioning_public_functions_is_not_a_lead():
    source = """
// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract Quiet {
    /// @dev Public functions calling external contracts do not guard against
    /// reentrancy here; this sentence is documentation, not code.
    function ok() external view returns (uint256) {
        return 1;
    }
}
"""
    assert [f for f in _scan(source) if f.rule == "sol-call-out-no-guard"] == []


def test_a_block_comment_cannot_fire_a_rule():
    source = """
pragma solidity 0.8.20;
contract Quiet {
    /* external payable override { */
    /* .call{value: 1}(""); x = 1; */
    function ok() external view returns (uint256) { return 2; }
}
"""
    assert [f for f in _scan(source) if f.rule == "sol-call-out-no-guard"] == []


def test_blanking_preserves_length_and_leaves_strings_alone():
    text = 'a = 1; // Public x\n/* @dev Public */\ns = "http://example.com/key";\n'
    blanked = blank_comments(text, "Solidity")
    assert len(blanked) == len(text)
    assert blanked.count("\n") == text.count("\n")
    assert '"http://example.com/key"' in blanked  # a secrets rule reads strings


def test_a_body_level_lead_names_its_own_function():
    source = """
pragma solidity 0.8.20;
contract Calls {
    function first(uint256 n) external {
        n = n + 1;
    }

    function second(address target, bytes calldata data) external {
        if (target != address(0)) {
            (bool ok, ) = target.delegatecall(data);
            require(ok, "failed");
        }
    }
}
"""
    flags = [f for f in _scan(source) if f.rule == "sol-delegatecall"]
    assert flags, "the delegatecall must still be reported"
    assert {f.function for f in flags} == {"second"}


def test_a_wrapped_signature_names_its_function():
    source = """
pragma solidity 0.8.20;
contract Calls {
    uint256 public seen;

    function relay(
        address target,
        bytes calldata data
    ) external payable {
        (bool ok, ) = target.call{value: msg.value}(data);
        require(ok);
        seen = seen + 1;
    }
}
"""
    flags = [f for f in _scan(source) if f.rule == "sol-call-out-no-guard"]
    assert flags
    assert {f.function for f in flags} == {"relay"}


def test_a_file_level_constant_has_no_function_and_says_so():
    source = """
pragma solidity 0.8.20;
library Lib {
    bytes32 internal constant H = keccak256(abi.encodePacked("A", "B"));
}
"""
    flags = [f for f in _scan(source) if f.rule == "sol-encodepacked-collision"]
    assert flags
    assert all(f.function == "" for f in flags)


def test_reading_a_fill_status_is_not_writing_it():
    """``==`` must not be read as an assignment.

    ``if (fillStatuses[h] == Filled) revert RelayFilled();`` is the *guard* that
    stops a replay; a pattern that matched the first ``=`` of ``==`` reported it
    as an unguarded write on SpokePool, which is the opposite of the truth.
    """
    guarded = """
pragma solidity 0.8.20;
contract Spoke {
    mapping(bytes32 => uint256) public fillStatuses;
    function fill(bytes32 h) external {
        if (fillStatuses[h] == uint256(1)) revert();
        fillStatuses[h] = uint256(1);
    }
}
"""
    assert [f for f in _scan(guarded) if f.rule == "sol-fill-status-unguarded"] == []


def test_an_unguarded_fill_write_is_still_a_lead():
    source = """
pragma solidity 0.8.20;
contract Spoke {
    mapping(bytes32 => uint256) public fillStatuses;
    function fill(bytes32 h) external {
        fillStatuses[h] = uint256(1);
        payable(msg.sender).transfer(1);
    }
}
"""
    flags = [f for f in _scan(source) if f.rule == "sol-fill-status-unguarded"]
    assert flags and flags[0].function == "fill"


def test_a_non_payable_multicall_cannot_reuse_msg_value():
    """Solidity reverts on ``msg.value != 0`` for a non-payable function.

    Across's ``MultiCaller.multicall`` is the Uniswap V3 shape and is not
    payable, so "one payment counted once per entry" is impossible there; the
    rule reported it anyway.
    """
    source = """
pragma solidity 0.8.20;
contract MultiCaller {
    function multicall(bytes[] calldata data) external returns (bytes[] memory) {
        bytes[] memory results = new bytes[](data.length);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory result) = address(this).delegatecall(data[i]);
            require(ok);
            results[i] = result;
        }
        return results;
    }
}
"""
    assert [f for f in _scan(source) if f.rule == "sol-multicall-msgvalue"] == []


def test_a_payable_multicall_is_still_a_lead():
    source = """
pragma solidity 0.8.20;
contract Router {
    function multicall(bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
}
"""
    flags = [f for f in _scan(source) if f.rule == "sol-multicall-msgvalue"]
    assert flags and flags[0].function == "multicall"


# --- SaabFi small-loans-v2: timestamp gating vs recording, `restricted` guard -
# 67 generic leads (~all noise) on a carefully-guarded protocol:
#  * sol-timestamp-dependence fired on 58 *recordings* of block.timestamp
#    (defaults, model stamps, event args) -- benign; it must fire on a gated
#    decision only.
#  * sol-call-out-no-guard missed OZ AccessManaged's `restricted`, flagging 4
#    privileged setters as the unprivileged surface.

def _callout_fires(modifier: str) -> bool:
    source = f"""
pragma solidity 0.8.20;
interface B{{function setThing(uint)external;function getX()external;}}
contract A{{
    uint t; B o;
    function f(uint v)
        external
        {modifier}
    {{
        o.getX();
        o.setThing(v);
        t += 1;
    }}
}}
"""
    return any(f.rule == "sol-call-out-no-guard" for f in _scan(source))


def test_timestamp_recording_is_not_a_lead():
    src = "pragma solidity 0.8.20; contract A{ uint t; function f() external { t = block.timestamp; } }"
    assert not any(f.rule == "sol-timestamp-dependence" for f in _scan(src))


def test_timestamp_event_argument_is_not_a_lead():
    src = "pragma solidity 0.8.20; contract A{ event E(uint); function f() external { emit E(block.timestamp); } }"
    assert not any(f.rule == "sol-timestamp-dependence" for f in _scan(src))


def test_timestamp_gated_require_is_a_lead():
    src = "pragma solidity 0.8.20; contract A{ uint d; function f() external { require(block.timestamp > d); } }"
    assert any(f.rule == "sol-timestamp-dependence" for f in _scan(src))


def test_timestamp_gated_if_is_a_lead():
    src = "pragma solidity 0.8.20; contract A{ uint d; function f() external { if (block.timestamp >= d) { d = 0; } } }"
    assert any(f.rule == "sol-timestamp-dependence" for f in _scan(src))


def test_unguarded_call_then_write_is_a_lead():
    assert _callout_fires("") is True


def test_restricted_call_then_write_is_not_a_lead():
    assert _callout_fires("restricted") is False


def test_nonreentrant_call_then_write_is_not_a_lead():
    assert _callout_fires("nonReentrant") is False


def test_onlyowner_call_then_write_is_not_a_lead():
    assert _callout_fires("onlyOwner") is False
