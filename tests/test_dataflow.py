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


TOKEN_SINK = """
contract Pool {
    IERC20 token;
    address owner;

    function pull(address to, uint256 amount) external {
        token.transferFrom(msg.sender, to, amount);
    }

    function sweep(address to, uint256 amount) external {
        require(msg.sender == owner);
        token.transfer(to, amount);
    }

    function burn() external {
        token.transfer(address(0), 1);
    }
}
"""


def test_a_member_call_carries_its_arguments_into_the_taint():
    """`token.transfer(to, n)` is the DeFi sink shape; its arguments must be read.

    The call-statement regex captures receiver, operation, options and arguments
    in that order; reading the options group as the argument list silently
    dropped every token/CPI argument, which made every such sink look clean.
    """
    result = analyse_source({"Pool.sol": TOKEN_SINK}, contract_name="Pool")
    edges = result.to_dict()["call_edges"]
    pull = next(e for e in edges if e["function"] == "pull")
    assert pull["args"] == ["msg.sender", "to", "amount"]
    assert "param:pull:amount" in pull["arg_taint"]
    flows = result.to_dict()["flows"]
    assert any(f["function"] == "pull" and f["unprivileged"] for f in flows)
    assert any(f["function"] == "sweep" and f["guarded"] for f in flows)
    assert not any(f["function"] == "burn" for f in flows)


def test_access_control_modifiers_are_resolved():
    """A modifier gate is a guard: by known name (restricted) or by an in-tree
    body that checks msg.sender (onlyKeeper). A non-auth modifier (nonReentrant)
    must NOT hide the flow."""
    source = """
contract Mods {
    address public owner;
    address public keeper;
    uint256 public value;
    uint256 private locked;

    modifier restricted() { _; }
    modifier onlyKeeper() { require(msg.sender == keeper); _; }
    modifier nonReentrant() { require(locked == 0); locked = 1; _; locked = 0; }

    function a(address n) external restricted { owner = n; }
    function b(address n) external onlyKeeper { owner = n; }
    function c(address n) external nonReentrant { owner = n; }
}
"""
    flows = analyse_source({"Mods.sol": source}, contract_name="Mods").to_dict()["flows"]
    def for_fn(fn):
        return [f for f in flows if f["function"] == fn and f["sink"] == "owner"]
    assert for_fn("a") and all(f["guarded"] for f in for_fn("a"))       # known name
    assert for_fn("b") and all(f["guarded"] for f in for_fn("b"))       # in-tree body
    assert for_fn("c") and any(f["unprivileged"] for f in for_fn("c"))  # not auth


def test_a_guard_helper_gates_its_caller():
    """A function that calls a guard helper (_checkOwner) is guarded; the helper
    itself carries the require, so the caller must inherit it."""
    source = """
contract Helper {
    address public owner;
    function setOwner(address n) external { _checkOwner(); owner = n; }
    function setOwnerOpen(address n) external { owner = n; }
    function _checkOwner() internal view { require(msg.sender == owner); }
}
"""
    flows = analyse_source({"Helper.sol": source}, contract_name="Helper").to_dict()["flows"]
    def for_fn(fn):
        return [f for f in flows if f["function"] == fn and f["sink"] == "owner"]
    assert for_fn("setOwner") and all(f["guarded"] for f in for_fn("setOwner"))
    assert for_fn("setOwnerOpen") and any(f["unprivileged"] for f in for_fn("setOwnerOpen"))


def test_tuple_destructuring_is_parsed_not_dropped():
    """(a, b) = (x, y) - a struct-field swap - must bind both sides, not be
    left in the unsupported bucket."""
    source = """
contract Tuple {
    struct S { address owner; uint256 amount; }
    S public s;
    function set(address o, uint256 a) external { (s.owner, s.amount) = (o, a); }
}
"""
    result = analyse_source({"Tuple.sol": source}, contract_name="Tuple")
    # The destructuring is parsed rather than dropped; before the fix it landed
    # in `unsupported` and the field writes were invisible.
    assert not result.unsupported
