"""Inferred cross-contract links are leads, resolved only when unambiguous."""

from __future__ import annotations

from blackheart.ingest.callgraph import infer_calls
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source

SOURCE = """
contract Token {
    function mint(address to, uint amount) external {}
}
contract Vault {
    function deposit(uint amount) external { token.mint(msg.sender, amount); }
    function deploy() external { new Helper(); }
}
contract Helper { function ping() external {} }
"""


def _contracts(src: str = SOURCE):
    return {c.name: c for c in scan_source(src, "Protocol.sol")}


def test_a_unique_receiver_function_infers_a_link():
    graph = infer_calls(_contracts())
    edges = {(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges}
    assert ("Vault", "deposit", "Token", "mint") in edges
    assert graph.deployments[0]["contract"] == "Helper"


def test_an_explicit_receiver_type_resolves_even_when_the_name_is_unknown():
    source = """
    contract Token { function mint(address to, uint amount) external {} }
    contract Vault {
        function deposit(address token, uint amount) external {
            Token(token).mint(msg.sender, amount);
        }
    }
    """
    graph = infer_calls(_contracts(source))
    assert [(e.caller, e.callee, e.callee_op) for e in graph.edges] == [
        ("Vault", "Token", "mint")]


def test_an_ambiguous_receiver_is_reported_not_guessed():
    source = """
    contract A { function mint(address to, uint amount) external {} }
    contract B { function mint(address to, uint amount) external {} }
    contract Vault {
        function deposit(uint amount) external { token.mint(msg.sender, amount); }
    }
    """
    graph = infer_calls(_contracts(source))
    assert graph.edges == ()
    assert graph.unresolved
    assert "cannot be resolved" in graph.unresolved[0]["reason"]


def test_build_protocol_can_use_inferred_links():
    target, report = build_protocol(_contracts(), infer_links=True)
    assert ("Vault", "deposit", "Token", "mint") in {
        (l.caller, l.caller_op, l.callee, l.callee_op) for l in report.links}
    assert report.callgraph["edges"]
    assert "Vault.deposit" in {op.name for op in target.ops()}


def test_slither_dot_graph_recovers_compiler_edges_and_drops_internal_calls():
    from blackheart.ingest.callgraph import parse_slither_call_graph
    dot = '''strict digraph {
subgraph cluster_14_B {
label = "B"
"14_bump" [label="bump"]
}subgraph cluster_30_A {
label = "A"
"30_go" [label="go"]
}subgraph cluster_solidity {
label = "[Solidity]"
}
"30_go" -> "14_bump"
"30_go" -> "30_go"
}'''
    edges = parse_slither_call_graph(dot)
    assert [(e.caller, e.caller_op, e.callee, e.callee_op, e.kind) for e in edges] == [
        ("A", "go", "B", "bump", "compiler")]


def test_an_interface_typed_receiver_resolves_to_its_single_implementation():
    source = """
    interface IOracle { function get() external view returns (uint256); }
    contract Oracle is IOracle {
        function get() external view returns (uint256) { return 1; }
    }
    contract Vault {
        IOracle public oracle;
        function read() external { oracle.get(); }
    }
    """
    graph = infer_calls(_contracts(source))
    assert [(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges] == [
        ("Vault", "read", "Oracle", "get")]


def test_an_ambiguous_interface_receiver_is_reported_with_both_candidates():
    source = """
    interface IOracle { function get() external view returns (uint256); }
    contract A is IOracle { function get() external view returns (uint256) { return 1; } }
    contract B is IOracle { function get() external view returns (uint256) { return 2; } }
    contract Vault {
        IOracle public oracle;
        function read() external { oracle.get(); }
    }
    """
    graph = infer_calls(_contracts(source))
    assert graph.edges == ()
    assert any("ambiguous interface/base IOracle" in item["reason"]
               and "A, B" in item["reason"] for item in graph.unresolved)


def test_environment_members_are_not_receivers():
    source = """
    contract Bank {
        mapping(address => uint256) public owed;
        function withdraw() external {
            (bool ok, ) = msg.sender.call{value: owed[msg.sender]}("");
            require(ok);
            payable(msg.sender).transfer(1);
            require(tx.origin != address(0));
        }
    }
    """
    graph = infer_calls(_contracts(source))
    assert graph.edges == ()
    assert graph.unresolved == ()


def test_a_state_variable_type_resolves_the_receiver():
    source = """
    contract Bank { function withdraw() external {} }
    contract Attacker {
        Bank public bank;
        function attack() external { bank.withdraw(); }
    }
    """
    graph = infer_calls(_contracts(source))
    assert [(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges] == [
        ("Attacker", "attack", "Bank", "withdraw")]


def test_a_receiver_call_inside_an_internal_helper_is_attributed_to_the_caller():
    # ``splitDAO`` calls ``withdrawRewardFor``, which calls ``rewardAccount.payOut``.
    # A body-only scan misses the link; the inference follows the internal helper.
    source = """
    contract Account { function payOut(address to, uint amount) external {} }
    contract Bank {
        Account rewardAccount;
        function withdrawRewardFor(address who) internal { rewardAccount.payOut(who, 1); }
        function splitDAO() external { withdrawRewardFor(msg.sender); }
    }
    """
    graph = infer_calls(_contracts(source))
    edges = {(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges}
    assert ("Bank", "splitDAO", "Account", "payOut") in edges


def test_a_proxy_delegator_links_the_implementation_same_named_function():
    """``impl.delegatecall(msg.data)`` inside ``skim`` dispatches the
    implementation's ``skim`` -- not a ``delegatecall`` op (which does not exist
    on the implementation). Linking the op made the delegator's entry points a
    false edge instead of composing the real body.
    """
    source = """
    contract Impl {
        address owner;
        function skim(address to) external { require(msg.sender == owner); }
    }
    contract Delegator {
        Impl implementation;
        function skim(address to) external {
            (bool ok,) = implementation.delegatecall(msg.data);
            require(ok);
        }
    }
    """
    graph = infer_calls(_contracts(source))
    edges = {(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges}
    assert ("Delegator", "skim", "Impl", "skim") in edges
    assert not any(e.callee_op == "delegatecall" for e in graph.edges)


def test_a_delegate_link_runs_the_callee_in_the_callers_storage():
    """A proxy delegator and its implementation share one storage, so a delegated
    body must read the *delegator's* state, not the implementation's own -- else
    the composition models a different contract's slots. The seam is exercised on
    the link directly; the delegator's own ``delegatecall`` body is still a hole.
    """
    source = """
    contract Impl {
        address owner;
        function skim(address to) external { require(msg.sender == owner); }
    }
    contract Delegator {
        address owner;
        Impl implementation;
        function skim(address to) external {
            (bool ok,) = implementation.delegatecall(msg.data);
            require(ok);
        }
    }
    """
    target, report = build_protocol(_contracts(source), infer_links=True, name="p")
    link = next(l for l in report.links
                if l.caller == "Delegator" and l.callee == "Impl")
    assert link.delegate is True

    owned = target.reset()
    owned["Delegator"]["owner"] = "attacker"
    owned["Impl"]["owner"] = "someone_else"
    assert target._execute_link(link, owned, "attacker", {"to": "attacker"}).status == "RETURNED"
    assert owned["Impl"]["owner"] == "someone_else"  # the implementation's own storage is untouched

    only_impl = target.reset()
    only_impl["Delegator"]["owner"] = "someone_else"
    only_impl["Impl"]["owner"] = "attacker"
    assert target._execute_link(link, only_impl, "attacker", {"to": "attacker"}).status == "REVERTED"


def test_a_delegator_body_dispatches_to_the_implementation_end_to_end():
    """The delegator's own ``impl.delegatecall(msg.data)`` body must reach the
    implementation's same-named function, run in the delegator's storage, with
    ``msg.sender`` preserved (the original caller, not the delegator). A full
    ``step`` through ``Delegator.skim`` therefore succeeds only when the
    delegator owns, and reverts when only the implementation owns.
    """
    source = """
    contract Impl {
        address owner;
        function skim(address to) external { require(msg.sender == owner); }
    }
    contract Delegator {
        address owner;
        Impl implementation;
        function skim(address to) external {
            (bool ok,) = implementation.delegatecall(msg.data);
            require(ok);
        }
    }
    """
    target, _ = build_protocol(_contracts(source), infer_links=True, name="p")

    owned = target.reset()
    owned["Delegator"]["owner"] = "attacker"
    owned["Impl"]["owner"] = "someone_else"
    target.step(owned, "Delegator.skim", "attacker", {"to": "attacker"})
    assert target.last_outcome == "COMPLETED"
    assert owned["Impl"]["owner"] == "someone_else"  # delegated body used the delegator's slot

    only_impl = target.reset()
    only_impl["Delegator"]["owner"] = "someone_else"
    only_impl["Impl"]["owner"] = "attacker"
    target.step(only_impl, "Delegator.skim", "attacker", {"to": "attacker"})
    assert target.last_outcome == "REVERTED"


def test_a_local_declared_with_a_contract_type_resolves_its_call():
    """``CToken cToken = CToken(addr); cToken.getAccountSnapshot()``.

    The scanner's surface has no local table, so the declared type is read from
    the body. Compound's ``exitMarket`` is exactly this shape; without it the
    call was an external gap and the Comptroller could never be modelled.
    """
    source = """
    contract CToken {
        function getAccountSnapshot(address a)
            external returns (uint, uint, uint, uint) {}
    }
    contract Comptroller {
        function exitMarket(address cTokenAddress) external {
            CToken cToken = CToken(cTokenAddress);
            cToken.getAccountSnapshot(msg.sender);
        }
    }
    """
    graph = infer_calls(_contracts(source))
    assert [(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges] == [
        ("Comptroller", "exitMarket", "CToken", "getAccountSnapshot")]


def test_a_parameter_typed_as_a_contract_resolves_its_call():
    """``require(newComptroller.isComptroller())`` names the parameter's type.

    The receiver is a parameter, not a state variable; the declared parameter
    type is the code that runs. Cream's ``_setComptroller`` is this shape.
    """
    source = """
    contract Comptroller {
        function isComptroller() external view returns (bool) { return true; }
    }
    contract CToken {
        function setComptroller(Comptroller newComptroller) external {
            require(newComptroller.isComptroller(), "invalid Comptroller");
        }
    }
    """
    graph = infer_calls(_contracts(source))
    assert [(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges] == [
        ("CToken", "setComptroller", "Comptroller", "isComptroller")]


def test_a_local_of_an_unknown_type_stays_a_gap():
    """An unknown local type is never guessed into a callee."""
    source = """
    contract Vault {
        function f(address addr) external {
            Unknown u = Unknown(addr);
            u.mint(msg.sender);
        }
    }
    """
    graph = infer_calls(_contracts(source))
    assert graph.edges == ()
    assert graph.unresolved


def test_an_abstract_base_that_implements_the_op_resolves_its_own_body():
    """Two markets exist, but neither overrides ``snapshot``: the base runs.

    ``CToken`` is abstract and implements ``getAccountSnapshot``; ``CErc20`` and
    ``CEther`` inherit it. A call through ``CToken`` runs the base body, so it is
    not ambiguous just because two concrete markets exist.
    """
    source = """
    abstract contract Base {
        function snapshot(address a) external view returns (uint) { return 1; }
    }
    contract A is Base { function ping() external {} }
    contract B is Base { function ping() external {} }
    contract Caller {
        function f(address x) external { Base(x).snapshot(msg.sender); }
    }
    """
    graph = infer_calls(_contracts(source))
    assert [(e.caller, e.caller_op, e.callee, e.callee_op) for e in graph.edges] == [
        ("Caller", "f", "Base", "snapshot")]


def test_a_concrete_override_keeps_the_base_call_ambiguous():
    """An override means the base body is not the code that always runs."""
    source = """
    abstract contract Base {
        function snapshot(address a) external view virtual returns (uint) { return 1; }
    }
    contract A is Base {
        function snapshot(address a) external view override returns (uint) { return 2; }
    }
    contract B is Base { function ping() external {} }
    contract Caller {
        function f(address x) external { Base(x).snapshot(msg.sender); }
    }
    """
    graph = infer_calls(_contracts(source))
    assert not [e for e in graph.edges if e.caller_op == "f"]
    assert any("ambiguous" in u["reason"] for u in graph.unresolved)
