"""A link is resolved through the declarations a project imports.

A token declared as an OZ type (``ERC20BurnableUpgradeable``) carries its ERC20
core in a base that lives in a dependency. The dependency is read as a
*declaration* -- never composed as a target -- so without it the receiver's
declared type looks like a non-token, ``safeTransferFrom`` is not recognised as
the library wrapper, and the edge is recorded unresolved. The link inference now
reads the same declarations the synthesiser does.
"""

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.toolchain.enforce import self_test_authority

#: The dependency: read for types, never composed.
DEPENDENCY = """
abstract contract ERC20Base {
    function transfer(address to, uint256 amount) external virtual returns (bool);
    function transferFrom(address from, address to, uint256 amount) external virtual returns (bool);
    function balanceOf(address who) external view virtual returns (uint256);
}

abstract contract BurnableToken is ERC20Base {
    function burn(uint256 amount) external virtual;
}
"""

#: The tree: a bank whose token is declared as the dependency's abstract type.
PROJECT = """
import {BurnableToken} from "dep/BurnableToken.sol";

contract Token is BurnableToken {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external override returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
    function transferFrom(address from, address to, uint256 amount) external override returns (bool) {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
    function burn(uint256 amount) external override {
        balanceOf[msg.sender] -= amount;
    }
}

contract Bank {
    BurnableToken public token;
    mapping(address => uint256) public entries;

    constructor(BurnableToken _token) { token = _token; }

    function deposit(uint256 amount) external {
        token.safeTransferFrom(msg.sender, address(this), amount);
        entries[msg.sender] += amount;
    }

    function pay(uint256 amount) external {
        token.safeTransfer(msg.sender, amount);
    }
}
"""


def _surfaces(source: str):
    return {c.name: c for c in scan_source(source, "T.sol")}


def test_safe_transfer_from_links_to_transfer_from_through_a_declaration():
    project = _surfaces(PROJECT)
    declarations = _surfaces(DEPENDENCY)
    with self_test_authority("test"):
        protocol, report = build_protocol(
            project, declarations=declarations, infer_links=True, roots=("Bank",))
    edges = {(link.caller, link.caller_op, link.callee, link.callee_op)
             for link in protocol.links}
    assert ("Bank", "deposit", "Token", "transferFrom") in edges, sorted(edges)
    assert ("Bank", "pay", "Token", "transfer") in edges, sorted(edges)
    assert not any(op in ("safeTransferFrom", "safeTransfer") for _, _, _, op in edges), edges
    assert "BurnableToken" not in protocol.targets, sorted(protocol.targets)


def test_without_the_declaration_the_edge_keeps_the_wrapper_name():
    project = _surfaces(PROJECT)
    with self_test_authority("test"):
        protocol, report = build_protocol(
            project, infer_links=True, roots=("Bank",))
    edges = {(link.caller, link.caller_op, link.callee, link.callee_op)
             for link in protocol.links}
    assert ("Bank", "deposit", "Token", "safeTransferFrom") in edges, sorted(edges)


def test_a_using_extension_on_a_struct_typed_receiver_is_a_library_call():
    """``using Lib for Lib.Struct`` extends a struct; ``s.f(x)`` is ``Lib.f(s, x)``.

    The receiver's type is a struct (``Lib.Struct``), not an elementary value, so
    the ``using`` rewrite skipped it and the call was modelled as an *external*
    call -- the library's effects were silently dropped (a false model, worse
    than a gap). It is a library call when the receiver's type is the owning
    library's own struct (``longTermOrders.performLongTermSwap(...)`` in Frax).
    """
    from blackheart.ingest.synthesize import synthesize

    src = """
pragma solidity ^0.8.19;
library OrdersLib {
    struct Orders { uint256 total; }
    function add(Orders storage self, uint256 x) internal { self.total += x; }
}
contract Pair {
    using OrdersLib for OrdersLib.Orders;
    OrdersLib.Orders internal orders;
    function addOrder(uint256 x) external { orders.add(x); }
}
"""
    surfaces = {c.name: c for c in scan_source(src, "P.sol")}
    target, _ = synthesize(surfaces["Pair"], registry=surfaces)
    op = target._op_models["addOrder"]
    # ``orders.add(x)`` runs the library body (a state write), not an external call.
    assert not [c for c in getattr(op, "calls", ())
                if getattr(c, "receiver", "") == "orders"]
    assert op.modelled
