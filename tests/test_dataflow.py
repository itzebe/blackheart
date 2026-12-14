"""The SSA-lite taint pass must find unprivileged flows and respect guards."""

from __future__ import annotations

from blackheart.dataflow import analyse_source


VAULT = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balances;

    function withdraw(address to, uint256 amount) external {
        (bool ok,) = to.call{value: amount}("");
        require(ok);
    }

    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    function safeSetOwner(address newOwner) external {
        require(msg.sender == owner);
        owner = newOwner;
    }
}
"""


def test_attacker_parameter_reaches_an_external_call_and_a_state_write():
    result = analyse_source({"Vault.sol": VAULT}, contract_name="Vault")
    flows = result.to_dict()["flows"]
    assert result.ssa_nodes > 0
    assert any(f["sink"] == "to.call" and f["unprivileged"] for f in flows)
    assert any(f["sink"] == "owner" and f["function"] == "setOwner"
               and f["unprivileged"] for f in flows)
    assert any(f["sink"] == "owner" and f["function"] == "safeSetOwner"
               and not f["unprivileged"] for f in flows)


def test_taint_propagates_through_an_internal_call():
    source = """
contract Inner {
    address public owner;
    function outer(address x) external { inner(x); }
    function inner(address y) internal { owner = y; }
    function guarded(address x) external {
        require(msg.sender == owner);
        inner(x);
    }
}
"""
    result = analyse_source({"Inner.sol": source}, contract_name="Inner")
    unprivileged = result.to_dict()["unprivileged_flows"]
    assert any(f["path"] and f["path"][0] == "Inner.outer" for f in unprivileged)
    assert all(f["path"][0] != "Inner.guarded" for f in unprivileged)


def test_an_unmapped_function_is_never_invented():
    result = analyse_source({"Vault.sol": VAULT}, contract_name="Vault")
    assert result.contracts == ["Vault"]
    assert result.functions == 3


def test_array_of_struct_member_write_is_parsed_not_dropped():
    source = """
contract Pools {
    struct Pool { uint256 amount; }
    Pool[] public pools;
    function set(uint256 i, uint256 a) external { pools[i].amount = a; }
}
"""
    result = analyse_source({"Pools.sol": source}, contract_name="Pools")
    assert result.ssa_nodes > 0
    assert result.to_dict()["unsupported"] == []


BLOCKS = """
contract Blocks {
    address public owner;
    uint256 public total;

    function uncheckedWrite(address x) external {
        unchecked { owner = x; }
    }

    function tryCatchWrite(address x, address t) external {
        try ITarget(t).ping() {
            total = 1;
        } catch {
            owner = x;
        }
    }
}
interface ITarget { function ping() external returns (uint256); }
"""


def test_unchecked_and_try_blocks_are_traversed_not_crashed():
    # Regression: _parse_statements emits ("unchecked", body) and
    # ("try", call, body, catches). _block must handle both shapes instead of
    # unpacking every non-simple item as a 4-tuple ``if`` (which raised
    # ValueError: not enough values to unpack on any real tree with these).
    result = analyse_source({"Blocks.sol": BLOCKS}, contract_name="Blocks")
    flows = result.to_dict()["flows"]
    assert any(f["sink"] == "owner" and f["function"] == "uncheckedWrite"
               for f in flows), "taint must flow through an unchecked block"
    assert any(f["sink"] == "owner" and f["function"] == "tryCatchWrite"
               for f in flows), "taint must flow through a try/catch body"


GUARDS = """
contract Guards {
    address public trusted;
    address public blocked;
    address public owner;

    function viaIfRevert(address v) external {
        if (msg.sender != trusted) revert();
        owner = v;
    }

    function ifRevertExclusion(address v) external {
        if (msg.sender == blocked) revert();
        owner = v;
    }

    function requireExclusion(address v) external {
        require(msg.sender != blocked);
        owner = v;
    }
}
"""


def test_if_revert_guard_is_recognised_with_the_right_direction():
    result = analyse_source({"Guards.sol": GUARDS}, contract_name="Guards")
    flows = result.to_dict()["flows"]
    # `if (msg.sender != trusted) revert` -> only trusted: a guard.
    via = [f for f in flows if f["function"] == "viaIfRevert"]
    assert via, "the write after the if-revert guard must be a flow"
    assert all(f["guarded"] for f in via), "if (msg.sender != X) revert is a guard"
    # The opposite directions mean "anyone except X" and must NOT be guarded:
    # marking them guarded would hide an attacker-reachable flow.
    excl = [f for f in flows if f["function"] in ("ifRevertExclusion", "requireExclusion")]
    assert excl, "the exclusion functions must produce flows"
    assert all(not f["guarded"] for f in excl), (
        "if (msg.sender == X) revert / require(msg.sender != X) is not a guard")


MODIFIER_GUARD = """
contract Mods {
    address public operator;
    address public owner;

    modifier onlyOperator() {
        if (msg.sender != operator) revert();
        _;
    }

    function execute(address v) external onlyOperator {
        owner = v;
    }
}
"""


def test_custom_only_modifier_body_is_recognised_as_a_guard():
    result = analyse_source({"Mods.sol": MODIFIER_GUARD}, contract_name="Mods")
    flows = result.to_dict()["flows"]
    ex = [f for f in flows if f["function"] == "execute"]
    assert ex, "the write behind onlyOperator must be a flow"
    assert all(f["guarded"] for f in ex), (
        "a custom modifier whose body is `if (msg.sender != X) revert` is a guard")


TARGET_WHITELIST = """
contract Router {
    address public allowedTargets;
    address public lastTarget;

    function swap(address swapTarget, bytes calldata data) external {
        if (!allowedTargets.contains(swapTarget)) revert();
        (bool ok,) = swapTarget.call(data);
        require(ok);
    }
}
"""


def test_a_whitelisted_call_target_is_flagged_target_validated():
    result = analyse_source({"Router.sol": TARGET_WHITELIST}, contract_name="Router")
    flows = result.to_dict()["flows"]
    calls = [f for f in flows if f["sink"] == "swapTarget.call"]
    assert calls, "the swapTarget.call must be a flow"
    assert all(f["target_validated"] for f in calls), (
        "a call whose target passed X.contains(target) is target-validated")


def test_an_unvalidated_call_target_is_not_target_validated():
    src = """
contract R {
    function swap(address swapTarget, bytes calldata data) external {
        (bool ok,) = swapTarget.call(data);
        require(ok);
    }
}
"""
    result = analyse_source({"R.sol": src}, contract_name="R")
    calls = [f for f in result.to_dict()["flows"] if f["sink"] == "swapTarget.call"]
    assert calls and all(not f["target_validated"] for f in calls), (
        "an unvalidated target must not be flagged target-validated")
