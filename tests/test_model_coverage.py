"""A clean search over an incomplete model is not a clean target."""

from __future__ import annotations

from dataclasses import replace

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.hunt.orchestrator import HuntConfig, hunt
from blackheart.ingest.model_coverage import (
    EXTERNAL, MODELLED, UNMODELLED, UNREACHABLE, coverage_for_contract,
    protocol_coverage)
from blackheart.ingest.protocol import Link, build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import PipelineConfig, PipelineResult, run_source_pipeline

GOOD = """
contract Good {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
}
"""

REACHABLE_GAP = """
contract Gap {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function weird(uint256 x) external { assembly { let y := x } }
}
"""

UNREACHABLE_GAP = """
contract Quiet {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function unused(uint256 x) internal { assembly { let y := x } }
}
"""

INTERNAL_GAP = """
contract InternalGap {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external { _add(msg.sender, amount); }
    function _add(address who, uint256 amount) internal {
        while (amount > 0) { amount--; }
        balanceOf[who] += amount;
        totalSupply += amount;
    }
}
"""

MODELLED_HELPER = """
contract ModelledHelper {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external { _add(msg.sender, amount); }
    function _add(address who, uint256 amount) internal {
        balanceOf[who] += amount;
        totalSupply += amount;
    }
}
"""

PURE_HELPER = """
contract PureHelper {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function CALLER() internal view returns (address) { return msg.sender; }
    function donate(uint256 amount) external {
        address who = CALLER();
        balanceOf[who] -= amount;
    }
}
"""


def _contract(source: str, name: str):
    contracts = scan_source(source, f"{name}.sol")
    return next(c for c in contracts if c.name == name)


def _coverage(source: str, name: str):
    contract = _contract(source, name)
    target, report = synthesize(contract)
    return target, report, coverage_for_contract(contract, report, target)


def test_complete_model_is_complete():
    _target, _report, cov = _coverage(GOOD, "Good")
    assert cov.complete is True
    assert cov.gaps == []
    assert cov.summary["modelled_functions"] == 1


def test_a_target_that_declares_no_ledger_is_not_called_complete():
    contract = _contract(GOOD, "Good")
    target, report = synthesize(contract)
    target.model_coverage = {}
    from blackheart.ingest.model_coverage import coverage_for_target

    cov = coverage_for_target(target)
    assert cov.available is False
    assert cov.complete is False
    assert "absent measurement" in " ".join(cov.notes)


def test_reachable_unmodelled_function_is_a_named_gap():
    target, report, cov = _coverage(REACHABLE_GAP, "Gap")
    assert cov.complete is False
    assert report.model_coverage["complete"] is False
    assert target.model_coverage["complete"] is False
    names = {gap.get("name") for gap in cov.gaps if gap["kind"] == "function"}
    assert "weird" in names
    assert any(gap["path"].endswith("Gap.sol") and gap["line"] > 0 for gap in cov.gaps)


def test_unreachable_unmodelled_function_does_not_block_a_clean_result():
    _target, _report, cov = _coverage(UNREACHABLE_GAP, "Quiet")
    assert cov.complete is True
    assert any(f.name == "unused" and not f.reachable and f.status == "UNREACHABLE"
               for f in cov.functions)


def test_reachable_internal_helper_is_a_gap_and_a_bad_call_edge():
    _target, _report, cov = _coverage(INTERNAL_GAP, "InternalGap")
    assert cov.complete is False
    helper = next(f for f in cov.functions if f.name == "_add")
    assert helper.reachable and helper.status == "UNMODELLED"
    edge = next(e for e in cov.call_edges if e.caller_op == "deposit")
    assert edge.callee_op == "_add"
    assert edge.status == "UNMODELLED"


def test_a_modelled_state_changing_helper_is_inlined_not_a_gap():
    # ``apply_ordered`` runs ``_add``'s effects inside ``deposit``'s frame, so a
    # helper the synthesizer models is inside the model, not a gap. Only an
    # unmodelled helper (the previous test) stays a gap.
    _target, _report, cov = _coverage(MODELLED_HELPER, "ModelledHelper")
    assert cov.complete is True
    helper = next(f for f in cov.functions if f.name == "_add")
    assert helper.status == "MODELLED", helper.reason


def test_a_resolved_pure_helper_is_not_a_gap():
    _target, _report, cov = _coverage(PURE_HELPER, "PureHelper")
    donate = next(f for f in cov.functions if f.name == "donate")
    assert donate.status == "MODELLED", donate.reason
    assert not any(g["kind"] == "function" and g.get("name") == "donate"
                   for g in cov.gaps)


def test_certifier_refuses_to_call_an_incomplete_alphabet_clean():
    target, _report, _cov = _coverage(REACHABLE_GAP, "Gap")
    cert = certify(target, CertifyConfig(max_depth=2, price_findings=False))
    assert cert.broke is False
    assert "INCOMPLETE MODEL COVERAGE" in cert.verdict_line()
    assert cert.model_coverage["complete"] is False


def test_hunt_never_reports_a_clean_target_when_the_model_is_incomplete():
    target, _report, _cov = _coverage(REACHABLE_GAP, "Gap")
    result = hunt(target, HuntConfig(
        stages=("search", "certify"), strategies=("random",),
        random_runs=20, certify_depth=2, certify_max_sequences=2_000,
    ))
    assert result.candidates == []
    assert "INCOMPLETE MODEL COVERAGE" in result.verdict_line()
    assert result.model_coverage["complete"] is False


def test_protocol_link_resolves_an_external_edge_only_when_the_callee_is_modelled():
    source = """
contract Token {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}
contract Vault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    Token internal token;
    function deposit(uint256 amount) external {
        token.transfer(msg.sender, amount);
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
}
"""
    contracts = {c.name: c for c in scan_source(source, "Protocol.sol")}
    target, report = build_protocol(
        contracts,
        links=(Link("Vault", "deposit", "Token", "transfer"),),
        name="protocol",
    )
    cov = target.model_coverage
    assert cov["complete"] is True, cov
    assert report.model_coverage["complete"] is True
    assert target.fresh_instance().model_coverage["complete"] is True

    unresolved, _report = build_protocol(contracts, links=(), name="protocol")
    assert unresolved.model_coverage["complete"] is False
    # The receiver's declared type is a contract in the tree, so the edge is a
    # declared link the composition *could* model -- but with no link supplied
    # it stays a named gap, never a clean model.
    assert any(edge["status"] == "LINKED"
               for edge in unresolved.model_coverage["call_edges"])


def test_source_pipeline_returns_incomplete_not_no_violation_for_a_gap(tmp_path):
    path = tmp_path / "Gap.sol"
    path.write_text(REACHABLE_GAP, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Gap", max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "INCOMPLETE", result.to_dict()
    assert "model coverage incomplete" in result.verdict_line().lower()
    assert result.model_coverage["complete"] is False


def test_source_pipeline_guarded_twin_stays_clean(tmp_path):
    path = tmp_path / "Guarded.sol"
    path.write_text(GOOD, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Good", max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "NO_VIOLATION", result.to_dict()
    assert result.model_coverage["complete"] is True


def test_an_interface_declaration_with_a_concrete_implementation_is_not_a_gap():
    source = """
interface IOracle { function get() external view returns (uint256); }
contract Oracle is IOracle {
    uint256 public answer;
    function get() external view returns (uint256) { return answer + 7; }
}
contract Consumer {
    IOracle public oracle;
    uint256 public seen;
    function read() external { seen = oracle.get(); }
}
"""
    contracts = {c.name: c for c in scan_source(source, "Protocol.sol")}
    target, report = build_protocol(contracts, infer_links=True, name="protocol")
    assert report.model_coverage["complete"] is True, report.model_coverage
    assert target.model_coverage["complete"] is True
    assert not any(
        gap.get("contract") == "IOracle" and gap.get("name") == "get"
        for gap in target.model_coverage["gaps"]
    )


def test_an_actor_callback_is_modelled_not_an_external_gap():
    source = """
    contract Bank {
        mapping(address => uint256) public owed;
        uint256 public total;
        function deposit() external payable { owed[msg.sender] += msg.value; total += msg.value; }
        function withdraw() external {
            uint256 amount = owed[msg.sender];
            (bool ok, ) = msg.sender.call{value: amount}("");
            require(ok);
            owed[msg.sender] = 0;
        }
    }
    """
    contract = _contract(source, "Bank")
    target, report = synthesize(contract)
    coverage = coverage_for_contract(contract, report, target)
    gaps = [gap for gap in coverage.gaps if gap["status"] == EXTERNAL]
    assert gaps == [], gaps
    assert [edge.kind for edge in coverage.call_edges] == ["actor-callback"]
    assert any("actor" in note.lower() for note in coverage.notes)


def test_a_delegatecall_to_an_unknown_receiver_stays_a_gap():
    source = """
    contract Proxy {
        function run(address impl) external {
            (bool ok, ) = impl.delegatecall("");
            require(ok);
        }
    }
    """
    contract = _contract(source, "Proxy")
    target, report = synthesize(contract)
    coverage = coverage_for_contract(contract, report, target)
    assert any(gap["status"] == EXTERNAL and gap["callee_op"] == "delegatecall"
               for gap in coverage.gaps)


def test_a_gap_line_names_what_the_gap_is():
    from blackheart.ingest.model_coverage import render_gap

    edge = render_gap({"kind": "external", "caller": "Bank", "caller_op": "withdraw",
                       "callee": "token", "callee_op": "transfer",
                       "reason": "unresolved in a single-contract ledger"})
    assert edge.startswith("Bank.withdraw -> token.transfer")
    assert edge.endswith("unresolved in a single-contract ledger")

    statement = render_gap({"kind": "statement", "path": "C.sol", "line": 4,
                            "function": "b", "statement": "assembly { let y := x }",
                            "reason": "statement outside the modelled subset"})
    assert statement.startswith("C.sol:4 b: assembly { let y := x }")


LINKED_TREE = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    function deposit(uint256 amount) external { balanceOf[msg.sender] += amount; }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balanceOf[msg.sender] -= amount;
    }
}

contract Attacker {
    Bank public bank;
    function attack() external { bank.deposit(1); bank.withdraw(1); }
    receive() external payable { bank.withdraw(1); }
}
"""


def test_a_declared_link_is_resolvable_not_unknown():
    """A call through a state variable of contract type names the contract it reaches."""
    from blackheart.ingest.model_coverage import LINKED

    source = LINKED_TREE
    contracts = scan_source(source, "Linked.sol")
    tree = {c.name: c for c in contracts}
    contract = tree["Attacker"]
    target, report = synthesize(contract, registry=tree)
    cov = coverage_for_contract(contract, report, target, tree=tree)

    edges = [e for e in cov.call_edges if e.reachable]
    assert edges, "the attacker's calls must appear as call edges"
    assert all(e.status == LINKED for e in edges), [e.status for e in edges]
    assert {e.callee for e in edges} == {"Bank"}
    assert all("protocol composition models the call" in e.reason for e in edges)
    # A single-contract search still cannot move the bank's state: honest.
    assert not cov.complete
    assert any("Attacker -> Bank" in note for note in cov.notes)


def test_a_link_gap_names_the_edge_it_could_not_cross():
    """The gap line must name the resolved contract, not an anonymous call."""
    from blackheart.ingest.model_coverage import LINKED, render_gap

    line = render_gap({"kind": "link", "status": LINKED, "caller": "Attacker",
                       "caller_op": "attack", "callee": "Bank", "callee_op": "withdraw",
                       "reason": "the protocol composition models the call"})
    assert line.startswith("Attacker.attack -> Bank.withdraw")
    assert line.endswith("the protocol composition models the call")


def test_a_receiver_type_outside_the_tree_is_not_a_link():
    """An unknown contract type is an unresolved external call, not a resolution."""
    from blackheart.ingest.model_coverage import EXTERNAL

    source = LINKED_TREE
    contracts = scan_source(source, "Linked.sol")
    tree = {c.name: c for c in contracts}
    contract = tree["Attacker"]
    target, report = synthesize(contract, registry=tree)
    cov = coverage_for_contract(contract, report, target, tree={"Attacker": contract})
    assert all(e.status == EXTERNAL for e in cov.call_edges if e.reachable)


def test_an_interface_in_the_tree_is_not_a_composition_link():
    """A declaration has no body to compose, so the call stays unresolved."""
    from blackheart.ingest.model_coverage import EXTERNAL

    source = """
interface IToken { function transfer(address to, uint256 amount) external returns (bool); }

contract Vault {
    IToken public token;
    function pay(address to, uint256 amount) external { token.transfer(to, amount); }
}
"""
    tree = {c.name: c for c in scan_source(source, "I.sol")}
    contract = tree["Vault"]
    target, report = synthesize(contract, registry=tree)
    cov = coverage_for_contract(contract, report, target, tree=tree)
    assert [e.status for e in cov.call_edges if e.reachable] == [EXTERNAL]


VIRTUAL_DISPATCH = """
contract Base {
    function pay(address to, uint256 amount) public virtual {}
}

contract Vault is Base {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function pay(address to, uint256 amount) public override {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function run(address to) public {
        Base(address(this)).pay(to, 1);
    }
}
"""


def test_a_call_through_a_base_type_is_named_as_a_gap_not_modelled_away():
    """A lone contract cannot model virtual dispatch, and says so.

    ``Base(address(this)).pay(to, 1)`` dispatches on *this* object, so it runs
    ``Vault.pay`` -- a state change the single-contract model does not apply
    (the callee surface is not part of the model). Pin the fail-closed
    behaviour: the ledger must report ``INCOMPLETE MODEL COVERAGE`` with the
    call named, never a clean search.
    """
    target, report, cov = _coverage(VIRTUAL_DISPATCH, "Vault")
    assert cov.complete is False
    gaps = [gap for gap in cov.gaps if gap["callee_op"] == "pay"]
    assert gaps, cov.gaps
    assert gaps[0]["status"] == EXTERNAL
    # The model normalises the receiver to the caller object, so the gap names
    # ``this``; what it must never do is drop the call and report a clean model.
    assert gaps[0]["callee"] == "this"
    assert "protocol composition" in gaps[0]["reason"]


def test_the_composition_runs_virtual_self_dispatch_on_the_caller():
    """``Base(address(this)).pay`` is the caller's own override, and it moves state.

    A composition holds both surfaces, so the receiver resolves to the caller at
    run time. The ledger marks the edge ``virtual-self-dispatch`` and the
    operation's effect is applied -- asserted, not assumed, so a regression that
    resolves the call to the empty base body (or drops it as a link) fails here.
    """
    surfaces = {surface.name: surface for surface in scan_source(VIRTUAL_DISPATCH, "Vault.sol")}
    target, report = build_protocol(surfaces, infer_links=True, roots=("Vault",))
    assert not [link for link in target.links if link.callee_op == "pay"], (
        "a self-dispatch is not a protocol link")
    assert any("virtual self-dispatch" in note for note in report.notes)

    cov = protocol_coverage(target.targets, target.links)
    assert cov.complete, cov.gaps
    edge = next(edge for edge in cov.call_edges if edge.callee_op == "pay")
    assert edge.status == "MODELLED"
    assert edge.kind == "virtual-self-dispatch"

    state = target.reset()
    target.step(state, "Vault.run", "attacker", {"to": "attacker"})
    assert target.last_outcome == "COMPLETED", target.unmodelled_calls
    flat = target.value_snapshot(state)
    assert flat["Vault.balanceOf"] == {"attacker": 1}
    assert flat["Vault.totalSupply"] == 1


def test_a_public_state_variable_getter_is_not_a_gap():
    """The compiler generates a getter for a public state variable.

    The surface carries it as a declaration, so it used to be reported as
    "interface declaration has no body" and left every upgradeable contract
    permanently INCOMPLETE -- ``distributor()`` and ``isMigrationOver()`` on a
    real deposit pool were five of its nine gaps.
    """
    source = """
pragma solidity ^0.8.20;
contract Pool {
    uint256 public total;
    bool public isMigrationOver;
    function bump() external { total += 1; }
}
"""
    contracts = scan_source(source, "T.sol")
    contract = next(c for c in contracts if c.name == "Pool")
    getter = replace(
        next(f for f in contract.functions if f.name == "bump"),
        name="total", signature="total()", body="", declaration_only=True)
    declared = replace(
        next(f for f in contract.functions if f.name == "bump"),
        name="missing", signature="missing()", body="", declaration_only=True)
    contract = replace(contract, functions=contract.functions + (getter, declared))
    tree = {contract.name: contract}
    target, report = synthesize(contract, registry=tree)
    coverage = coverage_for_contract(contract, report, target, tree=tree)
    by_name = {item.name: item for item in coverage.functions}
    assert by_name["total"].status == MODELLED, by_name["total"].reason
    assert by_name["missing"].status == UNMODELLED
    assert by_name["missing"].reason == "interface declaration has no body"


def test_a_base_copy_is_measured_where_its_modifiers_resolve():
    """``Up.upgrade`` is ``onlyOwner``; ``onlyOwner`` lives in ``Auth``, which
    only the derived ``App`` inherits. Measuring ``Up`` alone reports a gap for
    a guard it cannot resolve -- the same code is modelled in ``App``, so the
    base copy must not be a reachable gap of the composition."""
    source = """
pragma solidity ^0.8.20;
contract Auth {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
}
contract Up {
    uint256 public total;
    function upgrade() external onlyOwner { total = 1; }
}
contract App is Auth, Up {}
"""
    contracts = {c.name: c for c in scan_source(source, "T.sol")}
    target, _ = build_protocol(contracts, infer_links=True, name="App")
    coverage = protocol_coverage(target.targets, target.links)
    by_key = {(item.contract, item.name): item for item in coverage.functions}
    assert by_key[("App", "upgrade")].status == MODELLED
    base = by_key[("Up", "upgrade")]
    assert base.status == UNREACHABLE, base.reason
    assert "inherited by App" in base.reason


def test_an_unreachable_statement_is_not_a_gap():
    """Only an ``UNMODELLED`` statement is a gap.

    A statement of a function measured in its derived contract is
    ``UNREACHABLE`` here, and counting it kept a fully modelled protocol at
    ``INCOMPLETE MODEL COVERAGE`` for a guard the derived contract resolves.
    """
    source = """
pragma solidity ^0.8.20;
contract Auth {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
}
contract Up {
    uint256 public total;
    function upgrade() external onlyOwner { total = 1; }
}
contract App is Auth, Up {}
"""
    contracts = {c.name: c for c in scan_source(source, "T.sol")}
    target, _ = build_protocol(contracts, infer_links=True, name="App")
    coverage = protocol_coverage(target.targets, target.links)
    assert all(gap["kind"] != "statement" for gap in coverage.gaps), coverage.gaps


def test_a_complete_model_names_the_real_blocker():
    """``INCOMPLETE`` with a complete model is not a coverage failure.

    The verdict used to say ``INCOMPLETE MODEL COVERAGE`` for any incomplete
    run, so a fully modelled protocol with an untested belief was reported as a
    model gap -- the wrong diagnosis, and the one the operator would act on.
    """
    result = PipelineResult(address="0x0", chain_id=1, status="INCOMPLETE",
                            reasons=["belief is UNTESTED: 181 claim(s)"],
                            model_coverage={"complete": True, "gaps": []})
    assert result.verdict_line().startswith("INCOMPLETE: ")
    assert "MODEL COVERAGE" not in result.verdict_line()
    gapped = PipelineResult(address="0x0", chain_id=1, status="INCOMPLETE",
                            reasons=["reachable model gaps remain"],
                            model_coverage={"complete": False,
                                            "gaps": [{"kind": "function"}]})
    assert gapped.verdict_line().startswith("INCOMPLETE MODEL COVERAGE: ")
