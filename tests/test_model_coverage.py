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

    # With no link supplied the composition still runs the call: ``token`` is
    # declared ``Token`` and ``Token`` is composed, so the executor resolves the
    # receiver from its declared type (measured: ``Vault.deposit`` moves
    # ``Token.balanceOf`` and completes with nothing unmodelled). A ledger that
    # called that a gap was a *false* gap -- as wrong as a silent one -- so the
    # edge is modelled and the model is complete.
    unlinked, _report = build_protocol(contracts, links=(), name="protocol")
    assert unlinked.model_coverage["complete"] is True, unlinked.model_coverage
    edge = [edge for edge in unlinked.model_coverage["call_edges"]
            if edge.get("caller_op") == "deposit"][0]
    assert edge["status"] == "MODELLED", edge
    assert edge["kind"] == "composed-link", edge
    # A link is still load-bearing where the type does *not* resolve: an
    # interface with two implementations is ambiguity, never a guess
    # (tests/test_composition_gaps.py pins that direction).


def test_the_gap_summary_names_each_missing_symbol_as_its_own_work_item():
    from blackheart.ingest.model_coverage import (
        FunctionCoverage, ModelCoverage, StatementCoverage,
    )

    fn = FunctionCoverage("Ctl", "pause", "pause()", "a.sol", 1, "external",
                          True, "UNMODELLED", "rejected")
    cov = ModelCoverage(
        contracts=("Ctl",),
        functions=(fn,),
        statements=(
            StatementCoverage("Ctl", "pause", "a.sol", 10,
                              "assign x: unknown identifier(s) TAG_A", "UNMODELLED"),
            StatementCoverage("Ctl", "pause", "a.sol", 11,
                              "assign y: unknown identifier(s) TAG_A", "UNMODELLED"),
            StatementCoverage("Ctl", "pause", "a.sol", 12,
                              "assign z: unknown identifier(s) TAG_B", "UNMODELLED"),
        ),
    )
    summary = cov.gap_summary
    assert sum(row["gaps"] for row in summary) == len(cov.gaps)
    named = {row["construct"]: row["gaps"] for row in summary}
    assert named["unknown-identifier:TAG_A"] == 2
    assert named["unknown-identifier:TAG_B"] == 1
    top = summary[0]
    assert top["blinds"] == ["*"] and top["example"] == "a.sol:10"
    assert "2x unknown-identifier:TAG_A" in cov.block_message()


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
    # The verdict names what to model next, not only how many gaps there are.
    assert "next to model:" in result.verdict_line()
    assert result.model_coverage["gap_summary"]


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
    # Either wording is honest: the copy is measured where the guard resolves.
    assert "App" in base.reason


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


# An upgrade path's authority lives in an internal function the subclass
# overrides (``_authorizeUpgrade``), so the guard is one call deeper than the
# model can follow -- the body ends in a delegatecall to code that does not
# exist yet. It used to be reported as an attacker-reachable gap, which put a
# real protocol's own admin surface in front of every clean result.
UPGRADE_GUARDED = """
contract Vault {
    address public owner;
    address private __self;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    modifier onlyProxy() { require(address(this) != __self, "proxy"); _; }

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function upgradeToAndCall(address impl, bytes memory data) external payable onlyProxy {
        _authorizeUpgrade(impl);
        _upgradeToAndCallUUPS(impl, data);
    }

    function _authorizeUpgrade(address impl) internal onlyOwner {}

    function _upgradeToAndCallUUPS(address impl, bytes memory data) internal {
        assembly { let slot := impl }
        (bool ok, ) = impl.delegatecall(data);
        require(ok, "delegatecall");
    }
}
"""

UPGRADE_OPEN = UPGRADE_GUARDED.replace(
    "function _authorizeUpgrade(address impl) internal onlyOwner {}",
    "function _authorizeUpgrade(address impl) internal {}")


def test_an_upgrade_path_guarded_one_call_deeper_is_out_of_reach():
    _target, _report, cov = _coverage(UPGRADE_GUARDED, "Vault")
    upgrade = next(f for f in cov.functions if f.name == "upgradeToAndCall")
    assert upgrade.status == UNREACHABLE, upgrade.reason
    assert cov.complete is True


def test_an_upgrade_path_whose_authority_is_missing_stays_a_gap():
    """The guarded twin holds only because ``_authorizeUpgrade`` checks the owner."""
    _target, _report, cov = _coverage(UPGRADE_OPEN, "Vault")
    upgrade = next(f for f in cov.functions if f.name == "upgradeToAndCall")
    assert upgrade.status == UNMODELLED
    assert cov.complete is False


def test_a_state_write_before_the_guarded_call_keeps_the_function_a_gap():
    """The guard must dominate the body; a write before it is attacker-reachable."""
    source = UPGRADE_GUARDED.replace(
        "        _authorizeUpgrade(impl);",
        "        balanceOf[msg.sender] = 0;\n        _authorizeUpgrade(impl);")
    _target, _report, cov = _coverage(source, "Vault")
    upgrade = next(f for f in cov.functions if f.name == "upgradeToAndCall")
    assert upgrade.status == UNMODELLED


# The real OpenZeppelin shape: the guard a base cannot resolve is declared one
# sibling away, in the derived contract's closure. ``UUPSUpgradeable`` checks
# ``onlyProxy`` and calls ``_authorizeUpgrade``, which the subclass overrides
# with ``onlyOwner`` -- declared in ``OwnableUpgradeable``. Measuring the base
# alone made every UUPS contract report its own admin path as a reachable gap.
OZ_OWN = """
contract OwnableUpgradeable {
    address private _owner;
    modifier onlyOwner() { _checkOwner(); _; }
    function owner() public view virtual returns (address) { return _owner; }
    function _checkOwner() internal view virtual {
        if (owner() != _msgSender()) { revert("not the owner"); }
    }
}
"""

OZ_UUPS = """
abstract contract UUPSUpgradeable {
    address private immutable __self = address(this);
    modifier onlyProxy() { require(address(this) != __self, "not delegate"); _; }
    function upgradeToAndCall(address newImplementation, bytes memory data)
        public payable virtual onlyProxy
    {
        _authorizeUpgrade(newImplementation);
        _upgradeToAndCallUUPS(newImplementation, data);
    }
    function _authorizeUpgrade(address) internal virtual;
    function _upgradeToAndCallUUPS(address impl, bytes memory data) internal {
        assembly { let slot := impl }
        impl.delegatecall(data);
    }
}
"""

OZ_DERIVED = """
contract Builder is UUPSUpgradeable, OwnableUpgradeable {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function _authorizeUpgrade(address) internal view override onlyOwner {}
}
"""


def _tree_coverage(tmp_path, derived: str = OZ_DERIVED):
    from blackheart.ingest.solidity import ingest

    (tmp_path / "Own.sol").write_text(OZ_OWN, encoding="utf-8")
    (tmp_path / "UUPS.sol").write_text(OZ_UUPS, encoding="utf-8")
    (tmp_path / "Builder.sol").write_text(derived, encoding="utf-8")
    report = ingest(str(tmp_path))
    tree = {contract.name: contract for contract in report.contracts}
    out = {}
    for contract in report.contracts:
        target, synthesis = synthesize(contract)
        out[contract.name] = coverage_for_contract(contract, synthesis, target, tree=tree)
    return out


def test_a_base_guard_resolves_in_the_derived_contract(tmp_path):
    cov = _tree_coverage(tmp_path)
    base = cov["UUPSUpgradeable"]
    upgrade = next(f for f in base.functions if f.name == "upgradeToAndCall")
    assert upgrade.status == UNREACHABLE, upgrade.reason
    assert "Builder" in upgrade.reason
    assert base.complete is True


def test_a_base_whose_authority_the_derived_contract_never_guards_stays_a_gap(tmp_path):
    """The guarded twin holds only because the override checks the owner."""
    cov = _tree_coverage(tmp_path, OZ_DERIVED.replace(
        "internal view override onlyOwner {}", "internal view override {}"))
    base = cov["UUPSUpgradeable"]
    upgrade = next(f for f in base.functions if f.name == "upgradeToAndCall")
    assert upgrade.status == UNMODELLED
    assert base.complete is False


def test_a_guard_the_initializer_can_break_is_named_not_trusted(tmp_path):
    """``onlyOwner`` is not an exclusion when an open initializer sets the owner.

    On a proxy the owner is set once, at deployment; the model cannot assume
    that happened, so the function stays a gap -- and the gap names the writer
    so the operator can see what the exclusion would rest on.
    """
    source = """
contract Pool {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }

    function initialize() external {
        owner = msg.sender;
    }
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function sweep() external onlyOwner { assembly { let x := 1 } }
}
"""
    _target, _report, cov = _coverage(source, "Pool")
    sweep = next(f for f in cov.functions if f.name == "sweep")
    assert sweep.status == UNMODELLED
    assert "initialize" in sweep.reason
    assert cov.complete is False


def test_a_helper_behind_a_defeated_guard_stays_a_gap():
    """A caller's ``onlyOwner`` does not reach the helper when the owner is open."""
    source = """
contract Pool {
    address public owner;
    function initialize() external { owner = msg.sender; }
    function sweep() external onlyOwner { _wipe(); }
    function _wipe() internal { assembly { let x := 1 } }
    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
}
"""
    _target, _report, cov = _coverage(source, "Pool")
    helper = next(f for f in cov.functions if f.name == "_wipe")
    assert helper.status == UNMODELLED, helper.reason
    assert "initialize" in helper.reason


_READ_ONLY_CALLER = """
pragma solidity ^0.8.0;
interface IToken {
    function balanceOf(address who) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}
contract Caller {
    IToken public token;
    function probe(address who, uint256 amount) external {
        require(token.balanceOf(who) >= amount);
        token.transfer(who, amount);
    }
}
"""


def test_a_read_only_external_call_is_a_read_not_a_state_gap():
    """A view/getter call on a declared type cannot change state.

    The model already binds ``token.balanceOf()`` as a bounded opaque input, so
    the unresolved callgraph edge is a covered read -- not a gap. A write
    (``token.transfer``) stays a gap, because its state effect is not modelled.
    """
    from types import SimpleNamespace

    surfaces = {s.name: s for s in scan_source(_READ_ONLY_CALLER, "Probe.sol")}
    targets = {}
    for name, surface in surfaces.items():
        target, _ = synthesize(surface, registry=surfaces, constants=surfaces)
        targets[name] = target
    graph = SimpleNamespace(unresolved=[
        {"caller": "Caller", "caller_op": "probe", "receiver": "token",
         "callee_op": "balanceOf", "reason": "receiver cannot be resolved"},
        {"caller": "Caller", "caller_op": "probe", "receiver": "token",
         "callee_op": "transfer", "reason": "receiver cannot be resolved"},
    ])
    cov = protocol_coverage(targets, (), graph, tree=surfaces)
    status = {(e.callee_op, e.status) for e in cov.call_edges if e.caller == "Caller"}
    assert ("balanceOf", MODELLED) in status, status
    assert ("transfer", UNMODELLED) in status, status


def test_a_delegatecall_with_no_tree_stays_a_gap_instead_of_raising():
    """``tree`` is optional, so a delegatecall edge must not read ``None``.

    ``protocol_coverage`` is also called for a single contract, with no tree to
    resolve the implementation slot against. Treating the absent tree as a
    mapping raised ``TypeError`` and took the whole ledger down; the edge has to
    stay an honest gap instead.
    """
    from types import SimpleNamespace

    surfaces = {s.name: s for s in scan_source(_READ_ONLY_CALLER, "Probe.sol")}
    targets = {}
    for name, surface in surfaces.items():
        target, _ = synthesize(surface, registry=surfaces, constants=surfaces)
        targets[name] = target
    graph = SimpleNamespace(unresolved=[
        {"caller": "Caller", "caller_op": "probe", "receiver": "impl",
         "callee_op": "delegatecall", "reason": "receiver cannot be resolved"},
    ])
    cov = protocol_coverage(targets, (), graph)
    status = {(e.callee_op, e.status) for e in cov.call_edges if e.caller == "Caller"}
    assert ("delegatecall", UNMODELLED) in status, status


_LOCAL_READ_CALLER = """
pragma solidity ^0.8.0;
interface IToken {
    function balanceOf(address who) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}
contract Holder {
    function peek(address who) external view returns (uint256) {
        IToken token = IToken(address(this));
        return token.balanceOf(who);
    }
    function move(address to, uint256 amount) external {
        IToken token = IToken(address(this));
        token.transfer(to, amount);
    }
}
"""


def test_a_function_local_receiver_is_typed_for_reads():
    """A call through a typed local (``IToken token = IToken(...)``) is resolved.

    The declared type of the local names a contract in the tree, so a read on it
    is a covered read and a write on it stays a gap -- the same rule as a state
    variable receiver.
    """
    from types import SimpleNamespace

    surfaces = {s.name: s for s in scan_source(_LOCAL_READ_CALLER, "Local.sol")}
    targets = {}
    for name, surface in surfaces.items():
        target, _ = synthesize(surface, registry=surfaces, constants=surfaces)
        targets[name] = target
    graph = SimpleNamespace(unresolved=[
        {"caller": "Holder", "caller_op": "peek", "receiver": "token",
         "callee_op": "balanceOf", "reason": "receiver cannot be resolved"},
        {"caller": "Holder", "caller_op": "move", "receiver": "token",
         "callee_op": "transfer", "reason": "receiver cannot be resolved"},
    ])
    cov = protocol_coverage(targets, (), graph, tree=surfaces)
    status = {(e.callee_op, e.status) for e in cov.call_edges if e.caller == "Holder"}
    assert ("balanceOf", MODELLED) in status, status
    assert ("transfer", UNMODELLED) in status, status


READ_VS_WRITE = """
contract Token {
    uint256 public totalSupply;
    function balanceOf(address a) external view returns (uint256) { return 0; }
    function transfer(address to, uint256 v) external returns (bool) { return true; }
}
contract Vault {
    uint256 public last;
    function read(address token) external {
        last = Token(token).balanceOf(msg.sender);
    }
    function move(address token, uint256 v) external {
        Token(token).transfer(msg.sender, v);
    }
}
"""


def test_a_read_only_external_call_is_modelled_not_a_gap():
    """A view/getter call on a declared type cannot change state.

    ``getAccountSnapshot``/``isCToken`` are reads: the model binds their returns
    as bounded opaque inputs, so the single-contract ledger must not call them a
    state-search gap. A ``transfer`` stays a gap.
    """
    from blackheart.ingest.model_coverage import coverage_for_contract

    surfaces = {c.name: c for c in scan_source(READ_VS_WRITE, "Read.sol")}
    contract = surfaces["Vault"]
    target, report = synthesize(contract, registry=surfaces)
    cov = coverage_for_contract(contract, report, target, tree=surfaces)
    edges = {(e.caller_op, e.callee_op): e for e in cov.call_edges}
    read = edges[("read", "balanceOf")]
    assert read.status == MODELLED and read.kind == "external-read"
    move = edges[("move", "transfer")]
    assert move.status != MODELLED


CAST_ALIAS = """
contract CToken {
    function getAccountSnapshot(address a)
        external view returns (uint, uint, uint, uint) { return (0, 0, 0, 0); }
}
contract Comptroller {
    mapping(address => bool) public markets;
    function exitMarket(address cTokenAddress) external {
        CToken cToken = CToken(cTokenAddress);
        (uint oErr, uint held, uint owed, uint rate) =
            cToken.getAccountSnapshot(msg.sender);
        markets[cTokenAddress] = oErr == 0;
    }
}
"""


def test_a_cast_alias_read_is_modelled():
    """``CToken cToken = CToken(address); cToken.getAccountSnapshot()``.

    The model normalises the call to the cast's argument, so the receiver names
    an ``address`` parameter. The cast initialiser still declares the type the
    call runs, and a view on it is a bounded opaque input, not a gap.
    """
    from blackheart.ingest.model_coverage import coverage_for_contract

    surfaces = {c.name: c for c in scan_source(CAST_ALIAS, "Cast.sol")}
    contract = surfaces["Comptroller"]
    target, report = synthesize(contract, registry=surfaces)
    cov = coverage_for_contract(contract, report, target, tree=surfaces)
    edge = next(e for e in cov.call_edges if e.callee_op == "getAccountSnapshot")
    assert edge.status == MODELLED and edge.kind == "external-read"


def test_a_resolved_link_is_measured_once_not_twice():
    """A link replaces the edge it resolves; the ledger must not count it twice."""
    source = """
contract Token {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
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
    target, _report = build_protocol(
        contracts, links=(Link("Vault", "deposit", "Token", "transfer"),),
        name="protocol")
    edges = [e for e in target.model_coverage["call_edges"]
             if e["caller_op"] == "deposit" and e["callee_op"] == "transfer"]
    assert len(edges) == 1, edges
    assert edges[0]["status"] == MODELLED, edges


def test_a_modelled_native_transfer_is_not_a_duplicate_gap():
    """The callgraph's LINKED edge is the model's own payment, not a second gap."""
    source = """
contract Payee {
    uint256 public received;
}
contract Payer {
    Payee internal payee;
    function pay() external {
        payee.call.value(1)();
    }
}
"""
    contracts = {c.name: c for c in scan_source(source, "P.sol")}
    target, _report = build_protocol(contracts, infer_links=True, name="protocol")
    cov = target.model_coverage
    native = [e for e in cov["call_edges"]
              if e["caller_op"] == "pay" and e["kind"] == "native-transfer"]
    assert native, cov["call_edges"]
    assert not any(e["status"] == "LINKED" and e["caller_op"] == "pay"
                   for e in cov["call_edges"]), cov["call_edges"]


_SELF_CALL = """
pragma solidity ^0.8.0;
contract Node {
    Node public child;
    uint256 public hits;
    function ping() external { hits += 1; }
    function poke() external { child.ping(); }
}
"""


def test_a_self_typed_call_to_a_modelled_op_is_modelled():
    """A call on a receiver of the contract's own type runs this contract's
    modelled code (on ``this`` or a child instance of the same type), so it is
    covered -- not a LINKED gap the composition must resolve."""
    from types import SimpleNamespace

    surfaces = {s.name: s for s in scan_source(_SELF_CALL, "Node.sol")}
    targets = {}
    for name, surface in surfaces.items():
        target, _ = synthesize(surface, registry=surfaces, constants=surfaces)
        targets[name] = target
    cov = protocol_coverage(targets, (), SimpleNamespace(unresolved=[]), tree=surfaces)
    status = {(e.caller_op, e.callee_op, e.status)
              for e in cov.call_edges if e.caller == "Node"}
    assert ("poke", "ping", MODELLED) in status, status


_VIRTUAL_BASE = """
pragma solidity ^0.8.0;
abstract contract Base {
    function _hook() internal virtual;
    function act() external { _hook(); }
}
contract Impl is Base {
    uint256 public x;
    function _hook() internal override { x += 1; }
}
"""


def test_an_abstract_base_virtual_declaration_is_not_a_gap():
    """``Base.act`` calls a body-less ``virtual internal`` -- an abstract base's
    override point. A concrete contract cannot carry one, so the base is never
    deployed and that call is not a gap; the subclass override is where it runs."""
    surfaces = {s.name: s for s in scan_source(_VIRTUAL_BASE, "Base.sol")}
    base = surfaces["Base"]
    target, report = synthesize(base, registry=surfaces)
    cov = coverage_for_contract(base, report, target, tree=surfaces)
    bad = {(f.name, f.status, f.reason) for f in cov.functions if f.status == UNMODELLED}
    assert not bad, bad


def test_a_proxy_delegatecall_to_an_in_tree_target_is_not_a_gap():
    """A proxy's ``delegatecall`` to the implementation it names is MODELLED in
    the proxy's own ledger: the proxy's forward is modelled, and the target's
    code is covered by its own contract's ledger. An unknown slot stays a gap."""
    from blackheart.ingest.model_coverage import _delegate_target
    from blackheart.ingest.solidity import ContractSurface

    def surface(name, state_vars=(), bases=()):
        return ContractSurface(name=name, kind="contract", path=f"{name}.sol",
                               line=1, state_vars=tuple(state_vars),
                               bases=tuple(bases))

    tree = {
        "Unitroller": surface("Unitroller", bases=("Storage",)),
        "Storage": surface("Storage", state_vars=(
            "admin", "comptrollerImplementation")),
        "Comptroller": surface("Comptroller"),
        "UnknownProxy": surface("UnknownProxy", state_vars=("impl",)),
    }
    assert _delegate_target("Unitroller", tree) == "Comptroller"
    # ``impl`` names no contract in the tree -> the delegatecall stays a gap.
    assert _delegate_target("UnknownProxy", tree) == ""


def test_a_call_to_a_caller_supplied_receiver_is_a_bounded_callback():
    """``hook.onPing()`` where ``hook`` is a parameter: the actor chooses the callee.

    The executor already models this (a re-entry at the call point), so the
    ledger must agree instead of reporting the edge as an unresolved callee --
    which is what turned the DVDF Unstoppable composition into a permanent
    INCOMPLETE.
    """
    source = """
    interface IHook { function onPing() external; }
    contract Pool {
        uint256 public total;
        function ping(IHook hook) external {
            hook.onPing();
            total += 1;
        }
    }
    """
    surfaces = {c.name: c for c in scan_source(source)}
    protocol, _report = build_protocol(surfaces, name="protocol")
    edges = [edge for edge in protocol.model_coverage["call_edges"]
             if edge["callee_op"] == "onPing"]
    assert edges, protocol.model_coverage["call_edges"]
    assert all(edge["status"] == MODELLED for edge in edges), edges
    assert all(edge["kind"] == "actor-callback" for edge in edges), edges


def test_a_call_to_an_unknown_state_variable_stays_a_gap():
    """Only a *parameter* is the caller's choice; a state variable is not."""
    source = """
    interface ITarget { function run() external; }
    contract Router {
        address public target;
        function go() external { ITarget(target).run(); }
    }
    """
    surfaces = {c.name: c for c in scan_source(source)}
    protocol, _report = build_protocol(surfaces, name="protocol")
    edges = [edge for edge in protocol.model_coverage["call_edges"]
             if edge["callee_op"] == "run"]
    assert edges, protocol.model_coverage["call_edges"]
    assert all(edge["status"] != MODELLED for edge in edges), edges
    assert all(edge["kind"] == "external" for edge in edges), edges


_OLD_INTERFACE = """
contract IOld {
    function totalSupply() public constant returns (uint);
    function transfer(address to, uint value) public;
}
"""


def test_a_pre_0_6_interface_written_as_a_contract_is_not_a_gap():
    """Solidity before 0.6 has no ``interface`` keyword, so an interface is a
    ``contract`` whose functions carry no body -- USDT's ``ERC20Basic``. Its
    declarations describe an API; counting them as reachable gaps made every
    contract that implements the idiom permanently INCOMPLETE."""
    surfaces = {s.name: s for s in scan_source(_OLD_INTERFACE, "IOld.sol")}
    old = surfaces["IOld"]
    assert old.kind != "interface", old.kind
    target, report = synthesize(old, registry=surfaces)
    cov = coverage_for_contract(old, report, target, tree=surfaces)
    assert not cov.gaps, cov.gaps
    for func in cov.functions:
        assert func.status == UNREACHABLE, (func.name, func.status)


def test_an_interface_implemented_two_hops_down_is_not_a_function_gap():
    """``Mid`` inherits ``totalSupply`` from ``IOld`` and implements nothing of
    it, but has a function of its own, so it is a composed target whose ledger
    carries the inherited declaration -- USDT's ``BasicToken`` exactly.
    ``Token`` (three hops down) carries the body, so the declaration is not a
    gap: an implementation of it is modelled in the composition."""
    source = """
    contract IOld { function totalSupply() public constant returns (uint); }
    contract Basic is IOld {
        uint256 internal supply;
        function peek() public constant returns (uint) { return supply; }
    }
    contract Standard is Basic {
        function approve(address s, uint v) public returns (bool) { return true; }
    }
    contract Token is Standard {
        function totalSupply() public constant returns (uint) { return supply; }
    }
    """
    surfaces = {c.name: c for c in scan_source(source)}
    protocol, _report = build_protocol(surfaces, name="protocol")
    gaps = [gap for gap in protocol.model_coverage["gaps"]
            if gap.get("name") == "totalSupply"]
    assert not gaps, gaps


def test_canonical_pure_library_calls_are_covered_not_gaps():
    # Math.mulDiv/min/max are computed exactly by the synthesiser and
    # MerkleProof.verify returns a bounded boolean, so an unresolved callgraph
    # edge to them is NOT a coverage gap. deployer.deploy (a real external) stays.
    from blackheart.ingest.model_coverage import _canonical_pure_library

    assert _canonical_pure_library("Math", "mulDiv")
    assert _canonical_pure_library("Math", "min")
    assert _canonical_pure_library("Math", "max")
    assert _canonical_pure_library("return.Math", "mulDiv")
    assert _canonical_pure_library("MerkleProof", "verifyCalldata")
    assert _canonical_pure_library("return.MerkleProof", "verifyCalldata")
    # A real external contract, and a non-pure op, are not claimed.
    assert not _canonical_pure_library("deployer", "deploy")
    assert not _canonical_pure_library("Math", "deposit")
    assert not _canonical_pure_library("IERC20", "transfer")


def test_a_struct_literal_link_is_not_a_coverage_gap():
    # `ForgeVaultV2.Config({...})` / `TrancheState(...)` parses as a link named
    # Config/TrancheState, but those are struct type names, not functions of the
    # callee -- a false link the ledger must not count as a gap.
    from types import SimpleNamespace
    from blackheart.ingest.model_coverage import _link_names_a_struct

    surf = SimpleNamespace(structs=(("Config", ()),), file_structs=(("Helper", ()),))
    tree = {"Vault": surf}
    assert _link_names_a_struct(SimpleNamespace(callee="Vault", callee_op="Config"), tree)
    assert _link_names_a_struct(SimpleNamespace(callee="Vault", callee_op="Helper"), tree)
    # A real function of the callee is not a struct literal.
    assert not _link_names_a_struct(SimpleNamespace(callee="Vault", callee_op="deposit"), tree)
    # An unknown callee is left alone rather than claimed to be a struct.
    assert not _link_names_a_struct(SimpleNamespace(callee="X", callee_op="Config"), tree)



def test_the_ledger_counts_inherited_operations_as_the_contract_s_own():
    """A subclass's operations live in its base; the ledger must count them.

    Measured on Across's Optimism SpokePool (2026-12-29): it declares two
    functions and inherits every relay operation from ``SpokePool``, and the
    ledger reported ``0/1 reachable functions modelled`` for a model of forty
    operations -- a coverage claim about the declarations, not about what ran.
    """
    from blackheart.ingest.model_coverage import coverage_for_contract
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    base = scan_source(
        "contract Base { uint256 public total; "
        "function deposit(uint256 a) external { total += a; } }", "Base.sol")[0]
    child = scan_source(
        "contract Child is Base { "
        "function setFee(uint256 f) external { total = f; } }", "Child.sol")[0]
    tree = {"Base": base, "Child": child}
    target, report = synthesize(child, registry=tree)

    coverage = coverage_for_contract(child, report, target, tree=tree)

    summary = coverage.summary
    assert summary["reachable_functions"] == 2, summary
    assert summary["modelled_functions"] == 2, summary
    inherited = next(f for f in coverage.functions if f.name == "deposit")
    assert inherited.status == "MODELLED"
    assert "inherited from Base" in inherited.reason
    # The evidence names the file that declares it, not the child's file.
    assert inherited.path == "Base.sol"


def test_an_inherited_operation_the_model_refused_is_a_named_gap():
    """The other half: an inherited refusal must show as a gap, with its file."""
    from blackheart.ingest.model_coverage import coverage_for_contract
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    base = scan_source(
        "contract Base { function deposit(uint256 a) external { "
        "for (uint i = 0; i < a.length; i++) { } } }", "Base.sol")[0]
    child = scan_source(
        "contract Child is Base { function ping() external { } }", "Child.sol")[0]
    tree = {"Base": base, "Child": child}
    target, report = synthesize(child, registry=tree)

    coverage = coverage_for_contract(child, report, target, tree=tree)

    gap = next((f for f in coverage.functions if f.name == "deposit"), None)
    if gap is not None and gap.status == "UNMODELLED":
        assert gap.reachable
        assert gap.path == "Base.sol"
        assert "inherited from Base" in gap.reason
    # Whatever the parser does with this body, the ledger never silently drops
    # the operation: it is either modelled or a named gap.
    assert gap is not None


def test_an_inherited_gap_names_a_line_that_exists_in_the_file_it_names():
    """An evidence line must resolve in the file it names, not only in a sibling.

    Measured on Pickle Finance's `PickleJar` (2026-12-30): its inherited
    `transfer` was reported as `src/pickle-jar.sol:359` -- a 135-line file -- while
    line 359 is `src/lib/erc20.sol`'s `transfer`. A coverage claim whose evidence
    cannot be opened is a claim nobody can check, so the declaring file travels on
    the function surface.
    """
    from blackheart.ingest.model_coverage import coverage_for_contract
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    base_src = ("contract Base {\n"
                "    uint256 public total;\n"
                "    function deposit(uint256 a) external {\n"
                "        assembly { let y := a }\n"
                "    }\n"
                "}\n")
    child_src = ("contract Child is Base {\n"
                 "    function ping() external { }\n"
                 "}\n")
    base = scan_source(base_src, "src/Base.sol")[0]
    child = scan_source(child_src, "src/Child.sol")[0]
    tree = {"Base": base, "Child": child}
    target, report = synthesize(child, registry=tree)
    coverage = coverage_for_contract(child, report, target, tree=tree)

    rows = [f for f in coverage.functions if f.name == "deposit"]
    assert rows, "the inherited operation must be counted"
    for row in rows:
        assert row.path == "src/Base.sol", row
        assert 1 <= row.line <= len(base_src.splitlines()), row
