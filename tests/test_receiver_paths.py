"""A call through an inherited, struct-field or getter receiver is still a link.

The DAO's ledger read 33 reachable items outside the model because the receiver
resolver only looked at the caller's own state variables. Every one of these
forms names code that *is* in the tree, so the honest ledger links it instead of
calling it unknown -- and a receiver that genuinely names no code stays a gap.
"""

from __future__ import annotations

from blackheart.ingest.callgraph import declared_receiver_type
from blackheart.ingest.model_coverage import MODELLED, coverage_for_contract
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

TOKEN = """
contract Token {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}
"""


def _tree(*sources: str) -> dict:
    contracts = {}
    for index, source in enumerate(sources):
        for surface in scan_source(source, f"Source{index}.sol"):
            contracts[surface.name] = surface
    return contracts


def _edges(tree: dict, contract: str):
    surface = tree[contract]
    target, report = synthesize(surface, registry=tree)
    return coverage_for_contract(surface, report, target, tree=tree).call_edges


def test_an_inherited_contract_typed_state_variable_resolves():
    tree = _tree(TOKEN, """
contract Base {
    Token public token;
}
contract Child is Base {
    function move(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
}
""")
    edges = [e for e in _edges(tree, "Child") if e.caller_op == "move"]
    assert edges, "the call through the inherited state variable was not recorded"
    assert edges[0].status == "LINKED", edges[0].to_dict()
    assert edges[0].callee == "Token"


def test_an_inherited_address_payment_is_not_an_unknown_external_call():
    tree = _tree("""
contract Base {
    address payable public payee;
}
contract Child is Base {
    function pay() external {
        payee.send(1);
    }
}
""")
    edges = [e for e in _edges(tree, "Child") if e.caller_op == "pay"]
    assert edges, "the native payment was not recorded"
    assert edges[0].status == MODELLED, edges[0].to_dict()
    assert edges[0].kind == "native-transfer"


def test_a_struct_field_receiver_resolves_through_the_declared_types():
    tree = _tree(TOKEN, """
contract Registry {
    struct Slot {
        Token target;
    }
    Slot[] public slots;
    function poke(uint256 index, uint256 amount) external {
        slots[index].target.transfer(msg.sender, amount);
    }
}
""")
    edges = [e for e in _edges(tree, "Registry") if e.caller_op == "poke"]
    assert edges, "the call through the struct field was not recorded"
    assert edges[0].status == "LINKED", edges[0].to_dict()
    assert edges[0].callee == "Token"
    assert declared_receiver_type("slots[index].target", tree["Registry"], tree) == "Token"


def test_a_getter_receiver_resolves_to_the_getters_declared_type():
    tree = _tree(TOKEN, """
contract Client {
    Token public token;
    function poke(uint256 amount) external {
        token().transfer(msg.sender, amount);
    }
}
""")
    edges = [e for e in _edges(tree, "Client") if e.caller_op == "poke"]
    assert edges, "the call through the getter was not recorded"
    assert edges[0].status == "LINKED", edges[0].to_dict()
    assert edges[0].callee == "Token"


def test_a_value_only_call_to_a_contract_without_a_fallback_is_a_payment():
    tree = _tree("""
contract Sinkless {
    uint256 public got;
}
contract Payer {
    Sinkless public sinkless;
    function pay() external payable {
        sinkless.call.value(msg.value)();
    }
}
""")
    edges = [e for e in _edges(tree, "Payer") if e.caller_op == "pay"]
    assert edges, "the value-only call was not recorded"
    assert edges[0].status == MODELLED, edges[0].to_dict()


def test_a_value_only_call_to_a_contract_with_a_fallback_stays_a_gap():
    tree = _tree("""
contract Sink {
    uint256 public got;
    function() external payable {
        got += msg.value;
    }
}
contract Payer {
    Sink public sink;
    function pay() external payable {
        sink.call.value(msg.value)();
    }
}
""")
    edges = [e for e in _edges(tree, "Payer") if e.caller_op == "pay"]
    assert edges, "the value-only call was not recorded"
    # The fallback is real code the model does not run as an operation: the
    # edge is a declared link, and a link is a gap until a composition models it.
    assert edges[0].status != MODELLED, edges[0].to_dict()


def test_a_receiver_that_names_no_code_stays_an_unknown_call():
    tree = _tree("""
contract Caller {
    function poke(address target) external {
        target.call("");
    }
}
""")
    edges = [e for e in _edges(tree, "Caller") if e.caller_op == "poke"]
    assert edges, "the low-level call was not recorded"
    assert edges[0].status != MODELLED, edges[0].to_dict()
    assert declared_receiver_type("target", tree["Caller"], tree) == ""


def test_a_token_transfer_is_not_mistaken_for_a_native_payment():
    # ``transfer`` is both an ether payment and an ERC20 call. The receiver's
    # declared type decides: a token typed in the tree keeps its link, so the
    # guarded vault's ``asset.transfer`` stays a resolvable call, not a payment.
    tree = _tree(TOKEN, """
contract Vault {
    Token public asset;
    function withdraw(uint256 amount) external {
        asset.transfer(msg.sender, amount);
    }
}
""")
    edges = [e for e in _edges(tree, "Vault") if e.caller_op == "withdraw"]
    assert edges, "the token transfer was not recorded"
    assert edges[0].status == "LINKED", edges[0].to_dict()
    assert edges[0].callee == "Token"


def test_a_getter_read_is_not_a_call_edge():
    # ``token.totalSupply()`` reads the token; a read cannot change state, so it
    # is not an edge the state search must model.
    tree = _tree(TOKEN, """
contract Reader {
    Token public token;
    uint256 public seen;
    function poke() external {
        seen = token.totalSupply();
    }
}
""")
    surface = tree["Reader"]
    target, report = synthesize(surface, registry=tree)
    coverage = coverage_for_contract(surface, report, target, tree=tree)
    assert coverage.complete, coverage.block_message()


def test_a_struct_field_native_payment_is_modelled_in_a_composition():
    from blackheart.ingest.protocol import build_protocol

    tree = _tree("""
contract Payroll {
    struct Entry {
        address payable payee;
        uint256 amount;
    }
    Entry[] public entries;
    function poke(uint256 index) external {
        entries[index].payee.send(entries[index].amount);
    }
}
""")
    protocol, _report = build_protocol(tree, infer_links=True)
    coverage = protocol.model_coverage
    assert coverage["complete"] is True, coverage.get("gaps")
