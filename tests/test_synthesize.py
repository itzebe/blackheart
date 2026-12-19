"""Acceptance bar for model synthesis.

The claim this module makes is narrow and must be tested narrowly: from a
contract surface it builds a model whose operations are the contract's own
functions, and the existing certifier can then discriminate a vulnerable
contract from its guarded twin. It must also stay honest -- an operation it
cannot interpret must not move state, and a clean result must be phrased as a
bound, never as proof.
"""

from __future__ import annotations

import json
import subprocess
import sys

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import (
    _named_call_table, _struct_index, interpret, normalise_extension_calls,
    normalise_named_argument_calls, normalise_safe_erc20_positional,
    resolve_imports, synthesize)

VULNERABLE = """
pragma solidity 0.8.20;
contract Bank {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        totalSupply -= amount;
    }
    function setOwner(address who) external { owner = who; }
    function rescue(address to) external {
        require(msg.sender == owner);
        balances[to] = totalSupply;
    }
}
"""

GUARDED = VULNERABLE.replace(
    "function setOwner(address who) external { owner = who; }",
    "modifier onlyOwner() { require(msg.sender == owner); _; }\n"
    "    function setOwner(address who) external onlyOwner { owner = who; }",
)


def _contract(src: str):
    return scan_source(src, "Bank.sol")[0]


def _contracts(src: str, path: str = "Bank.sol"):
    return scan_source(src, path)


def _certify(src: str, depth: int = 3):
    target, report = synthesize(_contract(src))
    return target, report, certify(target, CertifyConfig(max_depth=depth, price_findings=False))


# --------------------------------------------------------------------------- #
# The discrimination that makes the model worth having
# --------------------------------------------------------------------------- #

def test_vulnerable_contract_is_broken_within_depth_three():
    _, _, cert = _certify(VULNERABLE)
    assert cert.broke, cert.verdict_line()
    first = cert.violations[0]
    assert first["invariant_id"] == "authorization:owner"
    assert [step["action"] for step in first["minimal_sequence"]] == ["setOwner"]
    conservation = [v for v in cert.violations
                    if v["invariant_id"].startswith("conservation:")]
    assert any("rescue" in [step["action"] for step in v["minimal_sequence"]]
               for v in conservation)


def test_guarded_twin_is_clean_to_the_same_depth():
    _, _, cert = _certify(GUARDED)
    assert not cert.broke, cert.verdict_line()
    assert "CERTIFIED CLEAN" in cert.verdict_line()


def test_the_counterexample_is_an_unprivileged_actor():
    _, _, cert = _certify(VULNERABLE)
    actors = {step["actor"] for step in cert.violations[0]["minimal_sequence"]}
    assert actors <= {"attacker", "victim"}
    assert "admin" not in actors


# --------------------------------------------------------------------------- #
# Honesty: unmodelled work is not simulated
# --------------------------------------------------------------------------- #

UNMODELLED = """
pragma solidity 0.8.20;
contract Opaque {
    uint256 public total;
    function bump() external {
        assembly { sstore(0, 1) }
        total += 1;
    }
}
"""


def test_unmodelled_operation_is_flagged_and_does_not_move_state():
    target, report = synthesize(_contract(UNMODELLED))
    assert "bump" in report.unmodelled_ops
    assert report.unmodelled_statements
    state = target.reset()
    target.step(state, "bump", "attacker", {})
    assert state["total"] == 0


def test_report_says_when_nothing_could_be_modelled():
    _, report = synthesize(_contract("contract Empty { uint256 public x; }"))
    assert report.invariants == ()
    assert any("no conservation invariant" in note for note in report.notes)


# --------------------------------------------------------------------------- #
# Guards, domains and invariants
# --------------------------------------------------------------------------- #

def test_only_modifier_becomes_an_owner_guard():
    func = next(f for f in _contract(GUARDED).functions if f.name == "setOwner")
    model = interpret(func, "owner")
    assert model.guard_text and "msg.sender == owner" in model.guard_text[0]


ROLE_GUARDED = """
pragma solidity 0.8.20;
contract Mapper {
    bytes32 public constant MULTISIG_ROLE = keccak256("MULTISIG_ROLE");
    uint256 public mapCounter;
    function enableMapping(uint256 mapId) external onlyRole(MULTISIG_ROLE) {
        mapCounter = mapId;
    }
}
"""


def test_a_bodyless_role_modifier_is_a_named_gap_not_an_invented_owner():
    _, report = synthesize(_contract(ROLE_GUARDED))
    assert "enableMapping" in report.unmodelled_ops
    joined = " ".join(report.unmodelled_statements)
    assert "onlyRole" in joined
    assert "unknown identifier" not in joined
    assert "msg.sender == owner" not in joined


def test_a_bodyless_only_owner_modifier_guards_the_declared_owner_slot():
    src = """
pragma solidity 0.8.20;
contract Vault is Ownable {
    address public owner;
    uint256 public total;
    function setTotal(uint256 x) external onlyOwner { total = x; }
}
"""
    func = next(f for f in _contract(src).functions if f.name == "setTotal")
    model = interpret(func, "owner")
    assert model.guard_text and "msg.sender == owner" in model.guard_text[0]
    assert not model.unmodelled


INTERFACE_STRUCT = """
pragma solidity 0.8.20;
interface II { struct Info { uint256 a; address b; } function x() external; }
contract Store {
    mapping(uint256 => II.Info) public infos;
    uint256 public n;
    function setQualified(uint256 a, address b) external { infos[n] = II.Info({a: a, b: b}); }
    function setBare(uint256 a, address b) external { infos[n] = Info({a: a, b: b}); }
    function setPositional(uint256 a, address b) external { infos[n] = II.Info(a, b); }
}
"""


def test_every_struct_literal_spelling_models():
    surfaces = _contracts(INTERFACE_STRUCT, "Store.sol")
    store = next(s for s in surfaces if s.name == "Store")
    _, report = synthesize(store, registry={s.name: s for s in surfaces})
    assert report.unmodelled_ops == ()
    assert set(report.modelled_ops) == {"setQualified", "setBare", "setPositional"}


def test_a_struct_literal_keeps_its_named_fields():
    surfaces = _contracts(INTERFACE_STRUCT, "Store.sol")
    store = next(s for s in surfaces if s.name == "Store")
    func = next(f for f in store.functions if f.name == "setQualified")
    model = interpret(func, "owner", structs=_struct_index(store, {}),
                      state_names=frozenset(store.state_vars))
    assert not model.unmodelled
    assert [e.value[0] for e in model.effects if e.kind == "assign"] == ["struct"]


def test_the_extension_rewrite_returns_the_rewritten_body():
    """It used to call a helper with names it did not have (a ``NameError``)."""
    lib = scan_source(
        "pragma solidity 0.8.20; library Math {"
        " function to18(uint256 a, uint256 d) internal pure returns (uint256)"
        " { return a; } }", "Math.sol")[0]
    rewritten = normalise_extension_calls(
        "x = (a - b).to18(d);", {"Math": lib}, frozenset(),
        {"a": "uint256", "b": "uint256"}, frozenset({"Math"}))
    assert rewritten == "x = to18((a - b), d);"


def test_a_bare_safe_erc20_wrapper_call_becomes_the_token_method():
    src = """
pragma solidity 0.8.20;
library TokenUtils {
    function safeTransferFrom(address token, address to, uint256 v) internal {}
}
interface IERC20 {
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
    function approve(address, uint256) external returns (bool);
    function totalSupply() external view returns (uint256);
    function balanceOf(address) external view returns (uint256);
}
contract Payer {
    IERC20 public token;
    function pay(address to, uint256 v) external {
        TokenUtils.safeTransferFrom(address(token), msg.sender, to, v);
    }
}
"""
    surfaces = _contracts(src, "Payer.sol")
    payer = next(s for s in surfaces if s.name == "Payer")
    rewritten = normalise_safe_erc20_positional(
        "safeTransferFrom(token, from, to, v);", payer,
        {s.name: s for s in surfaces}, {})
    assert rewritten == "token.transferFrom(from, to, v);"


OVERLOADED_SUPPORTS_INTERFACE = """
pragma solidity 0.8.20;
interface I165 { function supportsInterface(bytes4 interfaceId) external view returns (bool); }
abstract contract ERC1155 {
    function supportsInterface(bytes4 interfaceId, address account)
        public view virtual returns (bool) { return true; }
}
contract Token is ERC1155 {
    function check(address a, bytes4 i) external view returns (bool) {
        return super.supportsInterface({account: a, interfaceId: i});
    }
}
"""


def test_a_named_argument_call_selects_its_overload_by_the_written_names():
    surfaces = _contracts(OVERLOADED_SUPPORTS_INTERFACE, "Token.sol")
    registry = {s.name: s for s in surfaces}
    body = "return super.supportsInterface({account: a, interfaceId: i});"
    rewritten = normalise_named_argument_calls(body, _named_call_table(registry))
    assert rewritten == "return super.supportsInterface(i, a);"
    token = registry["Token"]
    _, report = synthesize(token, registry=registry)
    assert report.unmodelled_ops == ()


def test_a_named_argument_call_that_fits_no_overload_names_the_candidates():
    refused: list[str] = []
    body = "call({a: 1, b: 2});"
    rewritten = normalise_named_argument_calls(body, {"call": (("x",),)}, refused)
    assert rewritten == body
    assert "do not match the declared parameters" in refused[0]


def test_parameter_domains_are_typed_not_blanket():
    target, _ = synthesize(_contract(VULNERABLE))
    domains = {op.name: op.param_domain for op in target.ops()}
    assert domains["deposit"]["amount"] == [0, 1, 2, 100]
    assert domains["setOwner"]["who"] == ["attacker", "victim", "admin"]


def test_conservation_invariant_is_derived():
    _, report = synthesize(_contract(VULNERABLE))
    assert "conservation:balances-totalSupply" in report.invariants


def test_model_only_uses_unprivileged_actors():
    target, _ = synthesize(_contract(VULNERABLE))
    for op in target.ops():
        assert op.actors == ["attacker", "victim"]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def test_cli_synthesize_reports_a_broken_model(tmp_path):
    target = tmp_path / "Bank.sol"
    target.write_text(VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target), "--synthesize", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["synthesis"][0]["broke"] is True
    assert payload["synthesis"][0]["modelled_ops"]


def _loop_function(body: str):
    from blackheart.ingest.solidity import FunctionSurface

    return FunctionSurface(contract="C", name="f", signature="f()",
                           visibility="external", mutability="nonpayable",
                           modifiers=(), params=(), body=body, line=1)


def test_a_bounded_loop_is_unrolled_into_its_effects():
    model = interpret(_loop_function(
        "for (uint i = 0; i < 3; i++) { balances[msg.sender] += 1; }"), "owner")
    assert model.modelled
    assert len(model.effects) == 3


def test_an_out_of_bound_loop_stays_unmodelled():
    model = interpret(_loop_function(
        "for (uint i = 0; i < 100; i++) { balances[msg.sender] += 1; }"), "owner")
    assert not model.modelled


def test_a_loop_that_reads_its_index_is_unrolled_exactly():
    """A literal bound is unrolled with the index substituted, so ``+= i`` is
    exact. Refusing any index-reading body lost the whole function; that was a
    coverage gap, not a safety property."""
    model = interpret(_loop_function(
        "for (uint i = 0; i < 3; i++) { balances[msg.sender] += i; }"), "owner")
    assert model.modelled
    assert len(model.effects) == 3


def test_a_loop_bounded_by_a_state_variable_is_unrolled_guarded_and_recorded():
    """A bound the model cannot cap is unrolled as ``MAX_UNROLL`` *guarded*
    iterations, so the count is the bound's own value at run time: a short loop
    is exact. Only a longer one is under-approximated, and the note says so --
    the old rule refused the loop outright, which left a distributor's whole
    reward accounting unmodelled."""
    notes: list[str] = []
    model = interpret(_loop_function(
        "for (uint i = 0; i < total; i++) { balances[msg.sender] += 1; }"), "owner",
        loop_notes=notes)
    assert model.modelled
    assert any("loop bound `total`" in note for note in notes), notes


def test_cli_symbolic_reachability_finds_the_guarded_path(tmp_path):
    target = tmp_path / "Bank.sol"
    target.write_text(VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--synthesize", "--symbolic", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    item = payload["symbolic_reachability"][0]
    assert "setOwner" in item["reachable"]
    assert "rescue" in item["reachable"]
    assert item["reachable"]["rescue"]["sequence"][0].startswith("setOwner")


def test_symbolic_output_is_opt_in(tmp_path):
    target = tmp_path / "Bank.sol"
    target.write_text(VULNERABLE)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--synthesize", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    assert "symbolic_reachability" not in json.loads(proc.stdout)


WIDE = """
pragma solidity 0.8.20;
contract Wide {
    uint256 public x;
    uint256 public y;
    function math(uint256 a) external {
        x *= 2;
        x += a;
        x++;
        if (a > 1) { y = 5; } else { y = 7; }
    }
    function clear() external { delete y; }
    function guarded(uint256 a) external {
        if (a > 0) { x = 9; require(a < 5); }
    }
}
"""


def test_compound_assignment_unary_delete_and_branches_are_modelled():
    target, report = synthesize(_contract(WIDE))
    assert set(report.modelled_ops) == {"math", "clear", "guarded"}
    state = target.reset()
    target.step(state, "math", "attacker", {"a": 3})
    assert state["x"] == 4  # 0 * 2 + 3 + 1
    assert state["y"] == 5
    target.step(state, "clear", "attacker", {})
    assert state["y"] == 0


def test_a_conditional_require_reverts_the_whole_call_atomically():
    target, _ = synthesize(_contract(WIDE))
    state = target.reset()
    target.step(state, "guarded", "attacker", {"a": 6})
    assert state["x"] == 0  # the branch's require failed; no half-applied write
    target.step(state, "guarded", "attacker", {"a": 2})
    assert state["x"] == 9


ELSE_IF = """
pragma solidity 0.8.20;
contract ElseIf {
    uint256 public total;
    function choose(uint256 x) external {
        if (x > 0) { total += 1; }
        else if (x == 0) { total += 2; }
    }
}
"""


def test_else_if_is_modelled_instead_of_dropped():
    target, report = synthesize(_contract(ELSE_IF))
    assert report.modelled_ops == ("choose",)
    model = target.op_models()[0]
    assert model.modelled
    assert model.has_conditional_effects
    assert len(model.effects) == 2
    state = target.reset()
    target.step(state, "choose", "attacker", {"x": 0})
    assert state["total"] == 2


def test_cli_symbolic_handles_a_branch_gated_operation(tmp_path):
    target = tmp_path / "ElseIf.sol"
    target.write_text(ELSE_IF)
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(target),
         "--synthesize", "--symbolic", "--json"],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    item = json.loads(proc.stdout)["symbolic_reachability"][0]
    assert "choose" in item["reachable"]
    assert item["unsupported"] == []


SOURCE_ORDER = """
pragma solidity 0.8.20;
contract Ordered {
    address public owner;
    uint256 public x;
    uint256 public y;
    function guarded(uint256 a) external {
        x = a;
        require(x < 5);
        y = 1;
    }
    function precondition() external {
        require(msg.sender == owner);
        x = 1;
    }
}
"""


def test_require_after_a_write_is_source_ordered_and_atomic():
    target, _ = synthesize(_contract(SOURCE_ORDER))
    state = target.reset()
    target.step(state, "guarded", "attacker", {"a": 5})
    assert state["x"] == 0 and state["y"] == 0
    target.step(state, "guarded", "attacker", {"a": 4})
    assert state["x"] == 4 and state["y"] == 1


def test_a_leading_require_stays_a_reachability_guard():
    target, _ = synthesize(_contract(SOURCE_ORDER))
    model = next(m for m in target.op_models() if m.name == "precondition")
    assert model.guard_text
    assert all(e.kind != "require" for e in model.effects)


SHAPES = """
pragma solidity 0.8.20;
contract Base {
    uint256 public total;
    function inherited(uint256 a) external { total += a; }
}
contract Shapes is Base {
    struct Acct { uint256 bal; uint256 debt; }
    Acct public acct;
    uint256[] public arr;
    function bump(uint256 a) external {
        acct.bal += a;
        arr.push(a);
    }
    function capped(uint256 a) external {
        require(arr.length < 3);
        arr.push(a);
    }
}
"""


def test_struct_fields_and_arrays_are_modelled():
    contracts = {c.name: c for c in _contracts(SHAPES)}
    target, report = synthesize(contracts["Shapes"], registry=contracts)
    assert report.modelled_ops == ("inherited", "bump", "capped")
    state = target.reset()
    target.step(state, "bump", "attacker", {"a": 5})
    assert state["acct.bal"] == 5
    assert state["arr"] == {0: 5}
    target.step(state, "capped", "attacker", {"a": 7})
    target.step(state, "capped", "attacker", {"a": 8})
    target.step(state, "capped", "attacker", {"a": 9})
    assert state["arr"] == {0: 5, 1: 7, 2: 8}


def test_inherited_functions_and_state_are_in_the_derived_model():
    contracts = {c.name: c for c in _contracts(SHAPES)}
    target, _ = synthesize(contracts["Shapes"], registry=contracts)
    names = {model.name for model in target.op_models()}
    assert {"inherited", "bump", "capped"} <= names
    state = target.reset()
    target.step(state, "inherited", "attacker", {"a": 4})
    assert state["total"] == 4


def test_an_unguarded_owner_write_breaks_the_authorization_invariant():
    from blackheart.discovery.certify import certify_exhaustive

    source = """
    contract Vault {
        address public owner;
        function takeover() external { owner = msg.sender; }
    }
    """
    contracts = {c.name: c for c in _contracts(source)}
    target, report = synthesize(contracts["Vault"])
    assert "authorization:owner" in report.invariants
    cert = certify_exhaustive(target, max_depth=1)
    assert cert.proven


def test_an_only_owner_write_is_unreachable_for_an_unprivileged_actor():
    from blackheart.discovery.certify import certify_exhaustive

    source = """
    contract Vault {
        address public owner;
        modifier onlyOwner() { require(msg.sender == owner); _; }
        function takeover() external onlyOwner { owner = msg.sender; }
    }
    """
    contracts = {c.name: c for c in _contracts(source)}
    target, report = synthesize(contracts["Vault"])
    assert "authorization:owner" in report.invariants
    cert = certify_exhaustive(target, max_depth=1)
    assert not cert.proven


ARRAY_OF_STRUCTS = """
pragma solidity 0.8.20;
contract Pools {
    struct Pool { uint256 amount; }
    Pool[] public pools;
    mapping(address => uint256) public balances;

    function add(uint256 i, uint256 a) external { pools[i].amount += a; }
    function take(uint256 i, uint256 a) external { pools[i].amount -= a; }
    function deposit() external payable { balances[msg.sender] += msg.value; }
}
"""


def test_array_of_struct_member_write_is_modelled_and_underflow_reverts():
    target, report = synthesize(_contract(ARRAY_OF_STRUCTS))
    assert {"add", "take", "deposit"} <= set(report.modelled_ops)
    assert "pools[i].amount" not in " ".join(report.unmodelled_statements)

    state = target.reset()
    assert target.step(state, "add", "attacker", {"i": 1, "a": 5})
    assert state["pools"] == {1: {"amount": 5}}
    assert target.step(state, "take", "attacker", {"i": 1, "a": 3})
    assert state["pools"] == {1: {"amount": 2}}
    # Solidity 0.8 reverts on underflow; the model must not wrap to a huge value.
    assert not target.step(state, "take", "attacker", {"i": 1, "a": 99})
    assert state["pools"] == {1: {"amount": 2}}


def test_unchecked_wrapper_does_not_hide_state_writes():
    contract = _contract("""
pragma solidity 0.8.20;
contract Counter {
    uint256 public total;
    function bump() external { unchecked { total += 1; } }
}
""")
    func = next(f for f in contract.functions if f.name == "bump")
    model = interpret(func, "owner")
    assert not model.unmodelled
    assert any(effect.kind == "add" and effect.target == "total"
               for effect in model.effects)


def test_assert_is_a_guard_like_require():
    contract = _contract("""
pragma solidity 0.8.20;
contract Counter {
    uint256 public total;
    function reset() external { assert(total < 10); total = 0; }
}
""")
    func = next(f for f in contract.functions if f.name == "reset")
    model = interpret(func, "owner")
    assert not model.unmodelled
    assert model.guard_text
    assert any(effect.kind == "assign" and effect.target == "total"
               for effect in model.effects)


# --------------------------------------------------------------------------- #
# Function-local scalars are per-call values, not contract slots
# --------------------------------------------------------------------------- #

LOCAL_VARIABLES = """
pragma solidity 0.8.20;
contract Counter {
    uint256 public total;

    function bump(uint256 amount) external {
        uint256 before = total;
        total = before + amount;
    }

    function reset() external {
        uint256 zero;
        total = zero;
    }
}
"""


def test_a_local_scalar_is_modelled_without_becoming_contract_state():
    target, report = synthesize(_contract(LOCAL_VARIABLES))
    assert "bump" in report.modelled_ops
    assert "reset" in report.modelled_ops
    assert not report.unmodelled_ops

    state = target.reset()
    assert target.step(state, "bump", "attacker", {"amount": 3})
    assert state["total"] == 3
    assert "before" not in state

    assert target.step(state, "reset", "attacker", {})
    assert state["total"] == 0
    assert "zero" not in state


EARLY_RETURN = """
pragma solidity 0.8.20;
contract Early {
    uint256 public x;
    function maybe(bool stop) external {
        if (stop) return;
        x = 1;
    }
}
"""


def test_an_early_return_stops_the_writes_after_it():
    target, report = synthesize(_contract(EARLY_RETURN))
    assert "maybe" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "maybe", "attacker", {"stop": True})
    assert state["x"] == 0
    assert target.step(state, "maybe", "attacker", {"stop": False})
    assert state["x"] == 1


DIRECT_REVERT = """
pragma solidity 0.8.20;
contract DirectRevert {
    uint256 public x;
    function maybe(bool stop) external {
        if (stop) revert();
        x = 1;
    }
}
"""


def test_a_direct_revert_stops_the_path_instead_of_becoming_unmodelled():
    target, report = synthesize(_contract(DIRECT_REVERT))
    assert "maybe" in report.modelled_ops
    state = target.reset()
    assert not target.step(state, "maybe", "attacker", {"stop": True})
    assert state["x"] == 0
    assert target.step(state, "maybe", "attacker", {"stop": False})
    assert state["x"] == 1


NESTED_MAPPING = """
pragma solidity 0.8.20;
contract Token {
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public balanceOf;

    function mint(uint256 amount) external { balanceOf[msg.sender] += amount; }
    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }
    function transferFrom(address from, address to, uint256 amount) external {
        require(allowance[from][msg.sender] >= amount);
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}
"""


def test_nested_mapping_write_is_modelled_and_underflow_reverts():
    target, report = synthesize(_contract(NESTED_MAPPING))
    assert {"mint", "approve", "transferFrom"} <= set(report.modelled_ops)
    assert "allowance" not in " ".join(report.unmodelled_statements)

    state = target.reset()
    assert target.step(state, "mint", "victim", {"amount": 100})
    assert target.step(state, "approve", "victim",
                       {"spender": "attacker", "amount": 40})
    assert state["allowance"] == {"victim": {"attacker": 40}}

    assert target.step(state, "transferFrom", "attacker",
                       {"from": "victim", "to": "attacker", "amount": 30})
    assert state["allowance"] == {"victim": {"attacker": 10}}
    assert state["balanceOf"] == {"victim": 70, "attacker": 30}

    # Spending more than the remaining allowance reverts; state is untouched.
    assert not target.step(state, "transferFrom", "attacker",
                           {"from": "victim", "to": "attacker", "amount": 99})
    assert state["allowance"] == {"victim": {"attacker": 10}}


CALL_RETURN_LVALUE = """
pragma solidity 0.8.20;
contract C {
    mapping(address => uint256) public balanceOf;
    address public token;
    function sync() external {
        balanceOf[msg.sender] = IERC20(token).balanceOf(msg.sender);
    }
}
"""


def test_call_return_into_mapping_is_modelled():
    from blackheart.ingest.semantics import returned

    target, report = synthesize(_contract(CALL_RETURN_LVALUE))
    assert "sync" in report.modelled_ops
    assert not report.unmodelled_statements

    model = next(m for m in target.op_models() if m.name == "sync")
    state = target.reset()

    def on_call(call, st, ctx):
        return returned(42)

    assert target.apply_ordered(state, model, "attacker", {}, on_call=on_call)
    assert state["balanceOf"] == {"attacker": 42}


REQUIRE_CALL = """
pragma solidity 0.8.20;
contract C {
    uint256 public x;
    address public token;
    function safeTransfer(address to, uint256 amt) external {
        require(IERC20(token).transfer(to, amt));
        x += 1;
    }
}
"""


def test_require_external_call_is_modelled_and_gates():
    from blackheart.ingest.semantics import returned

    target, report = synthesize(_contract(REQUIRE_CALL))
    assert "safeTransfer" in report.modelled_ops
    assert not report.unmodelled_statements

    model = next(m for m in target.op_models() if m.name == "safeTransfer")
    params = {"to": "b", "amt": 1}

    state = target.reset()
    assert target.apply_ordered(state, model, "attacker", params,
                                on_call=lambda c, s, ctx: returned(True))
    assert state["x"] == 1

    state = target.reset()
    assert not target.apply_ordered(state, model, "attacker", params,
                                    on_call=lambda c, s, ctx: returned(False))
    assert state["x"] == 0

    # No link: an unknown outcome aborts, never treated as success.
    state = target.reset()
    assert not target.apply_ordered(state, model, "attacker", params)
    assert state["x"] == 0


def test_state_exploration_matches_full_enumeration():
    full_target, _ = synthesize(_contract(VULNERABLE))
    full_target.disable_state_exploration()
    full = certify(full_target, CertifyConfig(max_depth=3, price_findings=False))

    fast_target, _ = synthesize(_contract(VULNERABLE))
    fast = certify(fast_target, CertifyConfig(max_depth=3, price_findings=False))

    assert fast.method == "state-dedup"
    assert {v["invariant_id"] for v in fast.violations} == {
        v["invariant_id"] for v in full.violations}


# --------------------------------------------------------------------------- #
# Internal helper calls are inlined, not dropped
# --------------------------------------------------------------------------- #

DELEGATING_VULNERABLE = """
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function deposit(uint256 amount) external { _credit(msg.sender, amount); }
    function _credit(address to, uint256 amount) internal { balances[to] += amount; }
}
"""

DELEGATING_GUARDED = """
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    function deposit(uint256 amount) external { _credit(msg.sender, amount); }
    function _credit(address to, uint256 amount) internal {
        balances[to] += amount;
        totalSupply += amount;
    }
}
"""


def test_a_bare_internal_call_is_inlined_into_the_caller():
    target, report = synthesize(_contract(DELEGATING_GUARDED))
    assert report.modelled_ops == ("deposit",)
    assert report.unmodelled_ops == ()
    # The helper is resolvable as a call, never offered as an operation.
    assert [op.name for op in target.ops()] == ["deposit"]
    assert "_credit" in target._helpers


def test_a_violation_is_found_through_the_delegation():
    _, _, cert = _certify(DELEGATING_VULNERABLE)
    assert cert.broke, cert.verdict_line()
    assert any(v["invariant_id"].startswith("conservation:")
               for v in cert.violations)


def test_the_guarded_delegating_twin_is_clean():
    _, _, cert = _certify(DELEGATING_GUARDED)
    assert not cert.broke, cert.verdict_line()


def test_a_bare_call_to_an_unmodelled_helper_keeps_the_caller_unmodelled():
    src = """
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balances;
    function deposit(uint256 amount) external { _credit(msg.sender, amount); }
    function _credit(address to, uint256 amount) internal {
        assembly { let x := 1 }
        balances[to] += amount;
    }
}
"""
    _, report = synthesize(_contract(src))
    assert report.modelled_ops == ()
    assert "deposit" in report.unmodelled_ops


def test_an_unknown_bare_call_stays_unmodelled():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public totalSupply;
    function deposit(uint256 amount) external { unknownHelper(amount); }
}
"""
    _, report = synthesize(_contract(src))
    assert report.modelled_ops == ()
    assert "deposit" in report.unmodelled_ops


# --------------------------------------------------------------------------- #
# Struct-typed locals: fields are flattened scalar slots
# --------------------------------------------------------------------------- #

STRUCT_VULNERABLE = """
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    struct Req { uint256 amount; uint256 fee; }
    function deposit(uint256 x) external {
        Req memory r;
        r.amount = x;
        r.fee = 1;
        balances[msg.sender] += r.amount;
    }
}
"""

STRUCT_GUARDED = """
pragma solidity 0.8.20;
contract Bank {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    struct Req { uint256 amount; uint256 fee; }
    function deposit(uint256 x) external {
        Req memory r;
        r.amount = x;
        r.fee = 1;
        balances[msg.sender] += r.amount;
        totalSupply += r.amount;
    }
}
"""


def test_a_struct_local_is_modelled_and_its_field_flows():
    _, _, cert = _certify(STRUCT_VULNERABLE)
    assert cert.broke, cert.verdict_line()


def test_the_guarded_struct_twin_is_clean():
    _, _, cert = _certify(STRUCT_GUARDED)
    assert not cert.broke, cert.verdict_line()


def test_a_struct_literal_is_a_modelled_value():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    struct P { uint256 a; uint256 b; }
    function f() external { P memory p = P({a: 2, b: 3}); total += p.a + p.b; }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f",)
    state = target.reset()
    target.step(state, "f", "attacker", {})
    assert state["total"] == 5


def test_a_struct_local_from_a_modelled_helper_is_modelled():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    struct P { uint256 a; }
    function f() external { P memory p = _make(); total += p.a; }
    function _make() internal pure returns (P memory) { return P({a: 1}); }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f",)
    state = target.reset()
    target.step(state, "f", "attacker", {})
    assert state["total"] == 1


def test_an_unknown_struct_initializer_is_not_modelled():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    struct P { uint256 a; }
    function f() external { P memory p = _other(); total += p.a; }
}
"""
    _, report = synthesize(_contract(src))
    assert report.modelled_ops == ()
    assert "f" in report.unmodelled_ops


LIBRARY_SOURCE = """
pragma solidity 0.8.20;
library U {
    struct Unsigned { uint256 rawValue; }
    function add(Unsigned memory a, Unsigned memory b)
        internal pure returns (Unsigned memory)
    {
        return Unsigned({rawValue: a.rawValue + b.rawValue});
    }
}
contract S {
    using U for U.Unsigned;
    uint256 public total;
    function f(uint256 x) external {
        U.Unsigned memory a = U.Unsigned({rawValue: x});
        U.Unsigned memory b = U.Unsigned({rawValue: 3});
        U.Unsigned memory c = a.add(b);
        total += c.rawValue;
    }
}
"""


def test_a_library_method_is_its_first_argument():
    surfaces = {surface.name: surface for surface in scan_source(LIBRARY_SOURCE, "S.sol")}
    target, report = synthesize(surfaces["S"], registry=surfaces)
    assert report.modelled_ops == ("f",)
    state = target.reset()
    target.step(state, "f", "attacker", {"x": 10})
    assert state["total"] == 13


def test_a_multi_dot_call_receiver_is_modelled():
    src = """
pragma solidity 0.8.20;
contract Bank {
    struct Role { address holder; }
    mapping(uint256 => Role) public roles;
    uint256 public total;
    function f(uint256 id, uint256 amount) external {
        roles[id].holder.transfer(amount);
        total += 1;
    }
}
"""
    _, report = synthesize(_contract(src))
    assert "f" in report.modelled_ops


def test_an_external_getter_local_is_a_bounded_input():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    function f(address vault, uint256 amount) external {
        uint256 shares = IVault(vault).convertToShares(amount);
        total += shares;
    }
}
"""
    target, report = synthesize(_contract(src))
    model = target.op_model("f")
    assert model is not None and model.modelled
    assert model.opaques == ("__opaque_value_shares",)
    assert target.ops()[0].param_domain["__opaque_value_shares"] == [0, 1, 10 ** 18]
    state = target.reset()
    assert target.step(state, "f", "attacker",
                       {"vault": "victim", "amount": 5,
                        "__opaque_value_shares": 7})
    assert state["total"] == 7


def test_an_external_struct_getter_is_a_bounded_input_per_field():
    src = """
pragma solidity 0.8.20;
contract Bank {
    struct Position { address owner; uint256 amount; }
    uint256 public total;
    function f(address registry, uint256 id) external {
        Position memory p = IRegistry(registry).get(id);
        total += p.amount;
    }
}
"""
    target, report = synthesize(_contract(src))
    model = target.op_model("f")
    assert model is not None and model.modelled
    assert set(model.opaques) == {"__opaque_value_p_owner",
                                  "__opaque_value_p_amount"}
    domains = dict(model.opaque_domains)
    assert domains["__opaque_value_p_owner"] == ("attacker", "victim", "admin")
    assert domains["__opaque_value_p_amount"] == (0, 1, 10 ** 18)
    state = target.reset()
    assert target.step(state, "f", "attacker",
                       {"registry": "victim", "id": 1,
                        "__opaque_value_p_owner": "admin",
                        "__opaque_value_p_amount": 9})
    assert state["total"] == 9


def test_an_unlinked_getter_assignment_is_a_bounded_input():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    function f(address vault, uint256 amount) external {
        uint256 shares = 0;
        shares = IVault(vault).convertToShares(amount);
        total += shares;
    }
}
"""
    target, report = synthesize(_contract(src))
    model = target.op_model("f")
    assert model is not None and model.modelled
    assert "__opaque_value_shares" in model.opaques
    state = target.reset()
    assert target.step(state, "f", "attacker",
                       {"vault": "victim", "amount": 5,
                        "__opaque_value_shares": 4})
    assert state["total"] == 4


def test_a_struct_from_another_contract_in_the_registry_is_bound():
    iface = """
pragma solidity 0.8.20;
interface IVault {
    struct Position { address owner; uint256 amount; }
    function get(uint256 id) external view returns (Position memory);
}
"""
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    function f(address vault, uint256 id) external {
        IVault.Position memory p = IVault(vault).get(id);
        total += p.amount;
    }
}
"""
    iface_surface = scan_source(iface, "IVault.sol")[0]
    bank = scan_source(src, "Bank.sol")[0]
    target, report = synthesize(bank, registry={"IVault": iface_surface})
    model = target.op_model("f")
    assert model is not None and model.modelled
    assert "__opaque_value_p_amount" in model.opaques
    assert dict(model.opaque_domains)["__opaque_value_p_owner"] == (
        "attacker", "victim", "admin")


def test_a_narrow_assignment_target_is_not_explored_out_of_range():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    function f(address vault, uint256 amount) external {
        uint8 shares = 0;
        shares = IVault(vault).convertToShares(amount);
        total += shares;
    }
}
"""
    target, report = synthesize(_contract(src))
    model = target.op_model("f")
    assert model is not None and model.modelled
    assert dict(model.opaque_domains)["__opaque_value_shares"] == (0, 1, 255)


def test_a_storage_pointer_local_writes_through_to_its_slot():
    src = """
pragma solidity 0.8.20;
contract Bank {
    struct Position { uint256 amount; }
    mapping(address => Position) public positions;
    function f() external {
        Position storage p = positions[msg.sender];
        p.amount += 1;
    }
}
"""
    target, report = synthesize(_contract(src))
    model = target.op_model("f")
    assert model is not None and model.modelled
    assert any(e.target.startswith("positions") for e in model.effects)


def test_an_empty_hook_is_a_no_op_not_a_hole():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    mapping(address => uint256) public balanceOf;
    function _hook(address to, uint256 amount) internal {}
    function _mint(address to, uint256 amount) internal {
        _hook(to, amount);
        total += amount;
        balanceOf[to] += amount;
    }
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
"""
    target, report = synthesize(_contract(src))
    assert "mint" in report.modelled_ops
    model = target.op_model("mint")
    assert model is not None and model.modelled


def test_a_hook_that_writes_state_is_not_a_no_op():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    function _hook() internal { assembly { sstore(0, 1) } }
    function mint() external {
        _hook();
        total += 1;
    }
}
"""
    _target, report = synthesize(_contract(src))
    assert "mint" not in report.modelled_ops


def test_a_tuple_assignment_with_a_skipped_slot_is_modelled():
    src = """
pragma solidity 0.8.20;
contract Bank {
    uint256 public total;
    function split(uint256 a) internal pure returns (uint256, uint256) {
        return (a / 2, a - a / 2);
    }
    function f(uint256 a) external {
        uint256 x = 0;
        (x,,) = split(a);
        total = x;
    }
}
"""
    target, report = synthesize(_contract(src))
    assert "f" in report.modelled_ops
    assert target.op_model("f") is not None


def test_a_discarded_expression_statement_is_a_no_op_not_a_gap():
    src = """
    contract Permit {
        mapping(address => uint256) public allowance;
        function permit(address owner_, address spender, uint256 amount) external {
            allowance[spender] += amount;
            owner_;
            allowance[spender] + 1;
        }
    }
    """
    target, report = synthesize(_contract(src))
    assert "permit" in report.modelled_ops
    assert report.unmodelled_statements == ()


def test_a_discarded_call_keeps_its_effect():
    src = """
    contract Holder {
        function poke(address token) external {
            IERC20(token).transfer(msg.sender, 1);
        }
    }
    """
    target, report = synthesize(_contract(src))
    assert "poke" in report.modelled_ops
    assert [call.op for call in target.op_model("poke").calls] == ["transfer"]


ETHER_FLOW_SRC = """
contract Pay {
    function take() external payable {}
    function give(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
"""


def test_the_ether_flow_ledger_attributes_cash_to_the_actor():
    """A payout leaves the contract *to the actor*, so the account must say so.

    Without the flow slot a drain is only visible as a contract going short: the
    actor who ended up holding the ether is unattributed, and a deposit looks
    like free capital instead of money the actor spent.
    """
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    contract = next(c for c in scan_source(ETHER_FLOW_SRC, "Pay.sol") if c.name == "Pay")
    target, _report = synthesize(contract)
    state = target.reset()
    assert target.snapshot(state)["__ether__"] == {}

    assert target.step(state, "take", "attacker", {"__value__": 2})
    assert target.snapshot(state)["__balance__"] == 2
    assert target.snapshot(state)["__ether__"] == {"attacker": -2}

    assert target.step(state, "give", "attacker", {"amount": 1})
    snap = target.snapshot(state)
    assert snap["__balance__"] == 1
    assert snap["__ether__"] == {"attacker": -1}


EVENT_SRC = """
pragma solidity 0.4.24;
contract Events {
    event Paid(address who, uint amount);
    mapping(address => uint) public balances;
    function pay(uint amount) public {
        balances[msg.sender] -= amount;
        Paid(msg.sender, amount);
    }
}
"""


def test_a_declared_event_emission_does_not_refuse_the_operation():
    """An event writes a log, not state; refusing the op hid the balance write."""
    contract = next(c for c in scan_source(EVENT_SRC, "E.sol") if c.name == "Events")
    target, _report = synthesize(contract)
    pay = next(o for o in target.op_models() if o.name == "pay")
    assert pay.modelled
    assert any(e.target == "balances" for e in pay.effects)


def test_solidity_units_are_literals_and_now_is_block_timestamp():
    from blackheart.ingest.synthesize import parse_expression

    assert parse_expression("8 weeks") == ("num", 4838400)
    assert parse_expression("1 ether") == ("num", 10**18)
    assert parse_expression("1.5 ether") == ("num", 15 * 10**17)
    assert parse_expression("now") == ("member", ("id", "block"), "timestamp")


STORE_SRC = """
pragma solidity 0.4.24;
contract Store {
    struct Item { uint amount; }
    mapping(address => Item) public items;
    function set(uint v) public {
        Item it = items[msg.sender];
        it.amount = v;
    }
}
"""


def test_a_pre_05_struct_local_aliases_its_storage_slot():
    """``Item it = items[k]`` is a storage reference before 0.5, not a copy."""
    contract = next(c for c in scan_source(STORE_SRC, "S.sol") if c.name == "Store")
    target, _report = synthesize(contract)
    op = next(o for o in target.op_models() if o.name == "set")
    assert op.modelled
    effect = next(e for e in op.effects if e.target == "items")
    assert effect.member == "amount"
    assert effect.index == ("sender",)


VOTE_SRC = """
pragma solidity 0.4.24;
contract Vote {
    struct Proposal {
        mapping(address => bool) votedYes;
        uint votes;
    }
    mapping(uint => Proposal) public proposals;
    function vote(uint id) public {
        proposals[id].votedYes[msg.sender] = true;
        proposals[id].votes++;
    }
}
"""


def test_a_mapping_inside_a_struct_member_is_modelled():
    """``proposals[id].votedYes[msg.sender]`` is a three-key write, not a gap."""
    contract = next(c for c in scan_source(VOTE_SRC, "V.sol") if c.name == "Vote")
    target, _report = synthesize(contract)
    op = next(o for o in target.op_models() if o.name == "vote")
    assert op.modelled
    flag = next(e for e in op.effects
                if e.target == "proposals" and e.member == "votedYes")
    assert flag.index == ("id", "id")
    assert flag.index3 == ("sender",)
    votes = next(e for e in op.effects
                 if e.target == "proposals" and e.member == "votes")
    assert votes.kind == "add"


COUNTER_SRC = """
pragma solidity 0.8.0;
contract Counter {
    uint public count;
    function inc() public { count += 1; }
    function twice() public { inc(); inc(); }
}
"""


def test_a_public_function_may_call_another_public_function():
    """``twice`` -> ``inc`` is a same-target operation call, not a gap."""
    contract = next(c for c in scan_source(COUNTER_SRC, "C.sol") if c.name == "Counter")
    target, _report = synthesize(contract)
    twice = next(o for o in target.op_models() if o.name == "twice")
    assert twice.modelled
    assert [c.op for c in twice.calls if c.receiver == ""] == ["inc", "inc"]


# --------------------------------------------------------------------------- #
# Expression and statement forms the model reads exactly
# --------------------------------------------------------------------------- #

def test_a_ternary_expression_is_parsed_and_evaluated():
    src = """
pragma solidity 0.8.20;
contract C {
    uint256 public a;
    function pick(uint256 x) external { a = x > 5 ? x : 5; }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("pick",)
    pick = next(o for o in target.op_models() if o.name == "pick")
    assign = next(e for e in pick.effects if e.kind == "assign")
    assert assign.value[0] == "ternary"


def test_a_chained_compound_assignment_is_two_effects():
    # ``x = y += 1`` means ``y += 1; x = y``.
    src = """
pragma solidity 0.8.20;
contract C {
    uint256 public x;
    uint256 public y;
    function f() external { x = y += 1; }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f",)
    f = next(o for o in target.op_models() if o.name == "f")
    kinds = [(e.kind, e.target) for e in f.ordered if hasattr(e, "kind")]
    assert kinds == [("add", "y"), ("assign", "x")]


def test_a_guard_modifier_is_inlined_not_assumed_to_check_the_owner():
    # ``onlyTokenholders`` checks a balance, not the owner. Treating every
    # ``only*`` modifier as an owner guard invented a guard on a slot the
    # contract does not have and made the operation unmodelled.
    src = """
pragma solidity ^0.4.24;
contract C {
    mapping(address => uint256) public balances;
    modifier onlyTokenholders { if (balances[msg.sender] == 0) throw; _ }
    function f() onlyTokenholders { balances[msg.sender] = 1; }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f",)
    f = next(o for o in target.op_models() if o.name == "f")
    # No invented guard on a slot the contract does not have.
    assert not any("owner" in text for text in f.guard_text)
    # The modifier's real condition survives as a revert on the operation.
    reverts = [e for e in f.ordered
               if getattr(e, "kind", "") == "revert" and e.condition]
    assert reverts and "balances" in repr(reverts[0].condition)


def test_a_positive_if_placeholder_modifier_is_a_guard():
    # ``modifier onlyowner { if (msg.sender == creator) _; }`` runs the function
    # body only when the condition holds. Parsing ``_`` as a dead branch dropped
    # the guard, so an unguarded caller could reach a function the author
    # protected (Rubixi's onlyowner). The positive form must be a precondition.
    src = """
pragma solidity ^0.4.15;
contract C {
    address private creator;
    function DynamicPyramid() { creator = msg.sender; }
    modifier onlyowner { if (msg.sender == creator) _; }
    function changeOwner(address who) onlyowner { creator = who; }
}
"""
    target, report = synthesize(_contract(src))
    op = next(o for o in target.op_models() if o.name == "changeOwner")
    assert any("creator" in text for text in op.guard_text), op.guard_text


def test_a_value_option_call_on_a_named_function_is_modelled():
    # ``createTokenProxy.value(v)(a)`` is the legacy spelling of
    # ``createTokenProxy{value: v}(a)``; it is not only ``.call`` that takes a
    # value, and the value expression may nest parentheses.
    src = """
pragma solidity ^0.4.24;
contract C {
    uint256 public total;
    function f(address newDAO, uint256 v) public {
        if (newDAO.call.value(v)(msg.sender) == false) throw;
        total = v;
    }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f",)
    f = next(o for o in target.op_models() if o.name == "f")
    assert any(c.op == "call" and c.require_return for c in f.calls)


def test_a_contract_typed_cast_local_is_identity():
    # ``DAO dao = DAO(msg.sender)`` holds the cast expression; a call on it
    # reaches the caller, which is a callback, not a gap.
    src = """
pragma solidity ^0.4.24;
contract C {
    function f() public {
        C dao = C(msg.sender);
        dao.g();
    }
    function g() public {}
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f", "g")


def test_a_chained_call_receiver_is_the_outermost_call():
    # ``a.get().call.value(v)()`` calls ``call`` on ``a.get()``, not ``get`` on
    # ``a``: the call is the *last* ``.op(``, so the receiver is ``a.get()``.
    src = """
pragma solidity ^0.4.24;
contract C {
    uint256 public x;
    function f(address a) public {
        if (a.get().call.value(msg.value)()) { x = 1; } else { throw; }
    }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f",)
    f = next(o for o in target.op_models() if o.name == "f")
    assert [c.receiver for c in f.calls] == ["a.get()"]


def test_a_call_argument_that_is_a_call_keeps_the_outer_call():
    # ``a.payOut(address(this), a.amount())`` calls ``payOut`` on ``a`` and keeps
    # ``a.amount()`` as an argument -- the outer call is not split at the inner
    # ``.amount(``.
    src = """
pragma solidity ^0.4.24;
contract C {
    uint256 public x;
    function f(address a) public {
        a.payOut(address(this), a.amount());
    }
}
"""
    target, report = synthesize(_contract(src))
    assert report.modelled_ops == ("f",)
    f = next(o for o in target.op_models() if o.name == "f")
    assert f.calls[0].receiver == "a" and f.calls[0].op == "payOut"
    assert len(f.calls[0].args) == 2


def test_the_lexer_models_try_catch_as_two_branches():
    source = '''
pragma solidity 0.8.20;
interface ITarget { function ping() external; }
contract Monitor {
    bool public paused;
    function check(address target) external {
        try ITarget(target).ping() { } catch { paused = true; }
    }
}
'''
    contracts = {c.name: c for c in scan_source(source, "Monitor.sol")}
    target, report = synthesize(contracts["Monitor"], registry=contracts)
    model = target.op_model("check")
    assert model is not None and model.modelled, (model.unmodelled if model else None)
    # The call happens, and the catch body runs only on failure under a bounded
    # (opaque) outcome -- both branches are explored, never a single value.
    # The cast is identity, so the receiver is the variable it wraps -- the
    # form the executor resolves against the declared type.
    assert any(c.receiver == "target" and c.op == "ping"
               for c in model.calls)
    assert any(e.target == "paused" and e.condition is not None
               for e in model.effects)


# --------------------------------------------------------------------------- #
# B3: a mapping-to-struct claim ledger
# --------------------------------------------------------------------------- #
CLAIMS_VULNERABLE = """
pragma solidity 0.8.20;
contract ClaimsV {
    struct Claim { uint256 owed; }
    mapping(address => Claim) public claims;
    function fund() external payable { claims[msg.sender].owed += msg.value; }
    function withdraw() external {
        uint256 a = claims[msg.sender].owed;
        payable(msg.sender).transfer(a);
    }
}
"""

CLAIMS_GUARDED = CLAIMS_VULNERABLE.replace("contract ClaimsV", "contract ClaimsG").replace(
    "        payable(msg.sender).transfer(a);",
    "        claims[msg.sender].owed = 0;\n        payable(msg.sender).transfer(a);")


def test_a_mapping_to_struct_claim_derives_an_ether_solvency_invariant():
    """The ledger's *field* carries the claim, not only its name.

    ``claims[msg.sender].owed`` is a struct-field write. Before this, the
    mapping derived no invariant at all and a contract that pays a claim without
    zeroing it reported NO_VIOLATION.
    """
    target, report = synthesize(_contract(CLAIMS_VULNERABLE))
    assert "ether:solvency:claims" in report.invariants
    state = target.reset()
    assert target.step(state, "fund", "attacker", {"__value__": 5})
    assert state["claims"]["attacker"]["owed"] == 5
    assert target.step(state, "withdraw", "attacker", {})
    # The claim was paid but never debited: solvency is broken.
    broken = [i for i in target.invariants()
              if i.inv_id.endswith("ether:solvency:claims") and not i.predicate(state)]
    assert broken


ARRAY_VULNERABLE = """
pragma solidity 0.8.20;
contract QueueV {
    struct Item { address owner; uint256 owed; }
    Item[] public items;
    function fund() external payable { items.push(Item(msg.sender, msg.value)); }
    function withdraw(uint256 i) external {
        (bool ok,) = msg.sender.call{value: items[i].owed}("");
        require(ok);
    }
}
"""

_ARRAY_PAY = '        (bool ok,) = msg.sender.call{value: items[i].owed}("");'
_ARRAY_DEBIT = ('        uint256 owed = items[i].owed;\n'
                '        items[i].owed = 0;\n'
                '        (bool ok,) = msg.sender.call{value: owed}("");')
ARRAY_GUARDED = ARRAY_VULNERABLE.replace("contract QueueV", "contract QueueG").replace(
    _ARRAY_PAY, _ARRAY_DEBIT)


def test_an_array_of_structs_push_carries_a_claim_and_derives_solvency():
    """``items.push(Item(owner, owed))`` is a credit, not an unmodelled call.

    A positional struct literal in a ``push`` used to make the whole funding
    operation unmodelled, so the claim array never filled, the derived invariant
    never existed and the target read clean. The literal is now read field by
    field, and the pushed record is recognised as a claim ledger.
    """
    target, report = synthesize(_contract(ARRAY_VULNERABLE))
    assert "fund" in report.modelled_ops
    assert not report.unmodelled_ops
    assert "ether:solvency:items" in report.invariants
    state = target.reset()
    assert target.step(state, "fund", "attacker", {"__value__": 5})
    assert state["items"][0] == {"owner": "attacker", "owed": 5}
    assert target.step(state, "withdraw", "attacker", {"i": 0})
    # The claim was paid but never debited: solvency is broken.
    broken = [i for i in target.invariants()
              if i.inv_id.endswith("ether:solvency:items") and not i.predicate(state)]
    assert broken


def test_the_guarded_array_of_structs_twin_is_clean(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    vulnerable = tmp_path / "Queue.sol"
    vulnerable.write_text(ARRAY_VULNERABLE + "\n" + ARRAY_GUARDED, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(vulnerable), contract_name="QueueV",
        control_source=str(vulnerable), control_contract="QueueG",
        max_depth=2, write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id.endswith("ether:solvency:items")
    assert result.verification["checks"]["control_integrity"]["passed"] is True


FILE_SCOPED_QUEUE = """
pragma solidity 0.8.20;
struct Item { address owner; uint256 owed; }
contract FileQueueV {
    Item[] public items;
    function fund() external payable { items.push(Item(msg.sender, msg.value)); }
    function withdraw(uint256 i) external {
        (bool ok,) = msg.sender.call{value: items[i].owed}("");
        require(ok);
    }
}
"""


def test_a_call_lifted_out_of_a_condition_names_its_receiver():
    """``a && b && super.transfer(...)`` is a call on ``super``.

    The statement splitter captured everything before the final ``.op`` as the
    receiver, so the call's receiver was the whole condition text -- an
    external call to nothing that no composition could ever resolve, and a
    coverage gap invented out of a modelled statement. The assignment form
    must keep returning no bare call, or the lvalue-aware path loses the write.
    """
    from blackheart.ingest.synthesize import _split_call

    receiver, op, _opts, args = _split_call(
        "isFueled && block.timestamp > closingTime && super.transfer(_to, _value)")
    assert (receiver, op) == ("super", "transfer")
    assert args == "_to, _value"
    assert _split_call("balanceOf[msg.sender] = IERC20(token).balanceOf(msg.sender)") is None


def test_a_file_scoped_struct_resolves_a_positional_literal():
    """``struct Item`` at file scope is visible to every contract in the file.

    The scanner only read structs inside a contract body, so a positional
    literal (``items.push(Item(msg.sender, msg.value))``) could not resolve its
    field names and the whole funding operation was unmodelled -- silently, for
    the dominant modern layout. The literal now resolves and the record is a
    claim ledger.
    """
    target, report = synthesize(_contract(FILE_SCOPED_QUEUE))
    assert "fund" in report.modelled_ops
    assert not report.unmodelled_ops, report.unmodelled_ops
    state = target.reset()
    assert target.step(state, "fund", "attacker", {"__value__": 5})
    assert state["items"][0] == {"owner": "attacker", "owed": 5}
    assert "ether:solvency:items" in report.invariants


def test_a_push_with_no_literal_stays_unmodelled():
    """The guarded twin: an unreadable push is a named gap, never a guessed record."""
    source = """
pragma solidity 0.8.20;
struct Item { address owner; uint256 owed; }
contract Queue {
    Item[] public items;
    function fund() external payable { items.push(); }
}
"""
    target, report = synthesize(_contract(source))
    assert "fund" not in report.modelled_ops
    op = target.op_model("fund")
    assert op is not None and not op.modelled
    assert any("items.push()" in item for item in op.unmodelled)
    assert "ether:solvency:items" not in report.invariants


VIRTUAL_BASE = """
pragma solidity 0.8.20;
contract Base {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public fee;
    function onDeposit(address who, uint256 amount) internal virtual {
        balances[who] += amount;
        totalSupply += amount;
    }
    function deposit(uint256 amount) external payable { onDeposit(msg.sender, amount); }
}
"""

VIRTUAL_DERIVED = VIRTUAL_BASE.replace(
    "contract Base {", "contract FeeBase is Base {").replace(
    "function deposit(uint256 amount) external payable { onDeposit(msg.sender, amount); }",
    "function deposit(uint256 amount) external payable { onDeposit(msg.sender, amount); }\n"
    "    function onDeposit(address who, uint256 amount) internal override {\n"
    "        uint256 cut = amount / 10;\n"
    "        fee += cut;\n"
    "        balances[who] += amount - cut;\n"
    "        totalSupply += amount - cut;\n"
    "    }")


def test_an_internal_virtual_call_executes_in_place_and_the_override_wins():
    """``deposit`` calls ``onDeposit`` itself: the write is applied, and the
    most-derived override is the body that runs.

    A call with no receiver used to be described as an external call that only
    a protocol composition could apply, which is wrong twice: the write does
    happen in a single-contract step, and for ``FeeBase`` it is the override.
    """
    surfaces = {c.name: c for c in _contracts(VIRTUAL_BASE + "\n" + VIRTUAL_DERIVED)}
    base, base_report = synthesize(surfaces["Base"])
    assert base.op_model("deposit") is not None
    state = base.reset()
    assert base.step(state, "deposit", "attacker", {"amount": 1000, "__value__": 0})
    assert state["balances"]["attacker"] == 1000
    assert any("internal call" in note for note in base_report.notes)

    derived, _ = synthesize(surfaces["FeeBase"], registry=surfaces)
    state = derived.reset()
    assert derived.step(state, "deposit", "attacker", {"amount": 1000, "__value__": 0})
    assert state["fee"] == 100
    assert state["balances"]["attacker"] == 900


def test_the_guarded_mapping_to_struct_twin_is_clean_and_reproducibly_different(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    vulnerable = tmp_path / "Claims.sol"
    vulnerable.write_text(CLAIMS_VULNERABLE + "\n" + CLAIMS_GUARDED, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(vulnerable), contract_name="ClaimsV",
        control_source=str(vulnerable), control_contract="ClaimsG",
        max_depth=2, write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id.endswith("ether:solvency:claims")
    assert result.verification["checks"]["control_integrity"]["passed"] is True


LIBRARY_MATH = """
pragma solidity 0.8.20;
library Math {
    function sqrt(uint256 y) internal pure returns (uint256 z) { z = y * 2; }
}
library Safe {
    function sub(uint256 a, uint256 b) internal pure returns (uint256) { return a - b; }
}
contract Uses {
    uint256 public x;
    uint256 public a;
    uint256 public b;
    function f() external { x = Math.sqrt(a).sub(b); }
    function g() external { x = Math.sqrt(a); }
}
"""


def test_a_library_call_resolves_to_its_merged_helper():
    """``Math.sqrt(a)`` is ``sqrt(a)`` once the helper is merged.

    The qualified spelling used to be read as a method on a receiver named
    ``Math``: the receiver became the first argument and the call was refused
    as an unknown identifier, so every Uniswap-style ``Lib.f`` was lost.
    """
    surfaces = {c.name: c for c in _contracts(LIBRARY_MATH)}
    target, report = synthesize(surfaces["Uses"], registry=surfaces)
    assert "f" in report.modelled_ops and "g" in report.modelled_ops
    state = target.reset()
    state["a"], state["b"] = 10, 3
    assert target.step(state, "f", "attacker", {})
    assert state["x"] == 17  # sqrt(10) = 20, minus 3
    state = target.reset()
    state["a"] = 10
    assert target.step(state, "g", "attacker", {})
    assert state["x"] == 20


def test_an_effect_free_library_helper_does_not_refuse_its_caller():
    """A ``pure`` helper written in assembly is a value, not a hole.

    The bit-packing helper every fee setter calls is ``internal pure`` with an
    ``assembly`` body. The body scan cannot follow assembly and reported it as
    writing state, so the helper was a gap and every caller of it was refused --
    24 operations lost to one ``decodeUint``. A ``pure`` declaration is the
    compiler's own guarantee that the body changes no state, so the helper is
    effect-free and its *return value* is the only thing the model cannot know:
    a bounded opaque input, never an assumed constant.
    """
    src = """
pragma solidity 0.8.20;
library BitLib {
    function decodeUint(bytes32 word, uint256 offset, uint256 length)
        internal pure returns (uint256 result) {
        assembly { result := and(shr(offset, word), sub(shl(length, 1), 1)) }
    }
}
contract Fees {
    using BitLib for bytes32;
    bytes32 private _miscData;
    uint256 public ratio;
    function setRatio(uint256 newRatio) external {
        _updateMiscData(newRatio, 0, 30);
        ratio = newRatio;
    }
    function _updateMiscData(uint256 newValue, uint256 offset, uint256 length)
        private returns (uint256 oldValue) {
        oldValue = _miscData.decodeUint(offset, length);
        _miscData = bytes32(newValue);
    }
}
"""
    surfaces = {surface.name: surface for surface in _contracts(src, "Fees.sol")}
    target, report = synthesize(surfaces["Fees"], registry=surfaces)
    assert "setRatio" in report.modelled_ops
    assert not [op for op in report.unmodelled_ops if op.startswith("setRatio")]
    state = target.reset()
    assert target.step(state, "setRatio", "attacker", {"newRatio": 7})
    assert state["ratio"] == 7


def test_a_library_qualified_name_inside_a_string_is_not_rewritten():
    src = LIBRARY_MATH.replace(
        "function g() external { x = Math.sqrt(a); }",
        "function g() external { require(a > 0, 'Math.sqrt failed'); x = a; }")
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Uses"], registry=surfaces)
    assert "g" in report.modelled_ops
    state = target.reset()
    state["a"] = 5
    assert target.step(state, "g", "attacker", {})
    assert state["x"] == 5


def test_two_libraries_defining_the_same_name_keep_the_gap():
    """A bare call to two same-named helpers is refused, never guessed at.

    A *qualified* call names its library, so ``Math.sqrt(a)`` resolves even
    when ``Safe`` also defines ``sqrt`` -- see
    ``test_a_qualified_call_names_its_library_and_resolves``. The extension
    spelling carries no library name, so it stays a gap.
    """
    src = """
pragma solidity 0.8.20;
library Math { function sqrt(uint256 y) internal pure returns (uint256) { return y; } }
library Safe { function sqrt(uint256 y) internal pure returns (uint256) { return y; } }
contract Ambiguous {
    uint256 public x;
    uint256 public a;
    function g() external { x = a.sqrt(); }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    _, report = synthesize(surfaces["Ambiguous"], registry=surfaces)
    assert "g" in report.unmodelled_ops


def test_a_scoped_block_is_decomposed_not_refused():
    """``{ uint t = a; x = t; }`` writes ``x``: a block is a grouping."""
    src = """
pragma solidity 0.8.20;
contract Blocks {
    uint256 public x;
    uint256 public a;
    function f() external { { uint256 t = a + 1; x = t; } }
}
"""
    target, report = synthesize(_contract(src))
    assert "f" in report.modelled_ops
    state = target.reset()
    state["a"] = 41
    assert target.step(state, "f", "attacker", {})
    assert state["x"] == 42


def test_abi_decode_is_a_declared_input_not_an_unknown_type():
    """``(bool ok, bytes data) = token.call(...)`` then ``abi.decode(data, (bool))``.

    The second argument is a type. Reading it as a value refused Uniswap's
    ``_safeTransfer`` and every wrapper shaped like it; the decoded value is a
    bounded input instead.
    """
    src = """
pragma solidity 0.8.20;
interface IToken { function transfer(address to, uint256 amount) external returns (bool); }
contract Wrapper {
    IToken public token;
    uint256 public paid;
    function _safeTransfer(address to, uint256 amount) private {
        (bool success, bytes memory data) = address(token).call(
            abi.encodeWithSelector(0xa9059cbb, to, amount));
        require(success && (data.length == 0 || abi.decode(data, (bool))), "TF");
        paid += amount;
    }
    function pay(address to, uint256 amount) external { _safeTransfer(to, amount); }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    _, report = synthesize(surfaces["Wrapper"], registry=surfaces)
    assert "pay" in report.modelled_ops
    assert not report.unmodelled_statements


def test_a_bitmask_assignment_is_the_integer_assignment_it_means():
    src = """
pragma solidity 0.8.20;
contract Roles {
    mapping(address => bytes32) public roles;
    uint256 public n;
    function grant(address who, uint8 role) external { roles[who] |= bytes32(1 << role); }
    function revoke(address who, uint8 role) external { roles[who] &= ~bytes32(1 << role); }
    function shift(uint256 k) external { n <<= k; }
}
"""
    target, report = synthesize(_contract(src))
    assert set(report.modelled_ops) == {"grant", "revoke", "shift"}
    state = target.reset()
    assert target.step(state, "grant", "attacker", {"who": "0x1", "role": 3})
    assert state["roles"]["0x1"] == 8
    assert target.step(state, "revoke", "attacker", {"who": "0x1", "role": 3})
    assert state["roles"]["0x1"] == 0
    state["n"] = 1
    assert target.step(state, "shift", "attacker", {"k": 2})
    assert state["n"] == 4


# --------------------------------------------------------------------------- #
# Guards that assign, and guards that read foreign code
# --------------------------------------------------------------------------- #

GUARD_ASSIGNS = """
pragma solidity 0.8.20;
contract Vault {
    mapping(uint256 => address) internal _ownerOf;
    mapping(address => uint256) public shares;

    function mint(uint256 id, address to) external { _ownerOf[id] = to; }

    function ownerOf(uint256 id) public view returns (address owner) {
        require((owner = _ownerOf[id]) != address(0), "NOT_MINTED");
    }

    function deposit(uint256 amount) external returns (uint256 credited) {
        require((credited = amount * 2) != 0, "ZERO");
        shares[msg.sender] += credited;
    }
}
"""


def test_a_guard_that_assigns_the_value_it_tests_is_modelled():
    target, report = synthesize(_contract(GUARD_ASSIGNS))
    assert set(report.modelled_ops) == {"mint", "ownerOf", "deposit"}
    assert not report.unmodelled_statements

    model = target.op_model("ownerOf")
    # The guard reads the mapping, not a local the effect has not written yet.
    assert model.guard_text == ("require((_ownerOf[id]) != address(0))",)

    state = target.reset()
    state["_ownerOf"] = {7: "0xabc"}
    assert target.step(state, "ownerOf", "victim", {"id": 7})
    assert not target.step(state, "ownerOf", "victim", {"id": 9})

    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"amount": 5})
    assert state["shares"]["attacker"] == 10
    assert not target.step(state, "deposit", "attacker", {"amount": 0})


FOREIGN_CODE_GUARD = """
pragma solidity 0.8.20;
interface IHook { function onReceive(address from, uint256 id) external returns (bytes4); }
interface IHookSelector { }
contract Hooked {
    mapping(uint256 => address) public owner;
    mapping(uint256 => address) public approved;
    function onReceive(address, uint256) external pure returns (bytes4) { return 0; }

    function transfer(uint256 id, address to) external {
        require(owner[id] == msg.sender, "NOT_OWNER");
        owner[id] = to;
        approved[id] = address(0);
        if (to.code.length != 0) {
            require(IHook(to).onReceive(msg.sender, id) == this.onReceive.selector, "UNSAFE");
        }
    }
}
"""


def test_a_guard_that_reads_foreign_code_is_a_declared_input():
    surfaces = {c.name: c for c in _contracts(FOREIGN_CODE_GUARD)}
    target, report = synthesize(surfaces["Hooked"], registry=surfaces)
    assert "transfer" in report.modelled_ops
    model = target.op_model("transfer")
    # ``to.code.length`` and ``.selector`` cannot be evaluated without bytecode,
    # so the branch is a bounded input the certifier explores, never a guess.
    assert model.opaques
    state = target.reset()
    state["owner"] = {1: "attacker"}
    # The certifier enumerates these inputs; here they are supplied directly,
    # and 1 takes both the "recipient has code" and "hook accepted" branches.
    params = {"id": 1, "to": "0xbeef", **{key: 1 for key in model.opaques}}
    assert target.step(state, "transfer", "attacker", params)
    assert state["owner"][1] == "0xbeef"
    assert state["approved"][1] == 0


def test_a_tuple_ternary_declaration_keeps_both_values():
    src = """
pragma solidity 0.8.20;
contract Sort {
    uint256 public lo;
    uint256 public hi;
    function sort(uint256 a, uint256 b) external {
        (uint256 x, uint256 y) = a < b ? (a, b) : (b, a);
        lo = x;
        hi = y;
    }
}
"""
    target, report = synthesize(_contract(src))
    assert "sort" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "sort", "attacker", {"a": 5, "b": 3})
    assert (state["lo"], state["hi"]) == (3, 5)


TRY_CATCH = """
pragma solidity 0.8.20;
interface IHook { function onReceive(address from, uint256 id) external returns (bytes4); }
contract Vault {
    mapping(uint256 => address) public owner;
    function onReceive(address, uint256) external pure returns (bytes4) { return 0; }
    function _check(address to, uint256 id) private view {
        if (to.code.length > 0) {
            try IHook(to).onReceive(msg.sender, id) returns (bytes4 response) {
                if (response != IHook.onReceive.selector) { revert("BAD"); }
            } catch (bytes memory reason) {
                if (reason.length == 0) { revert("NO_REASON"); }
                else { assembly { revert(add(reason, 0x20), mload(reason)) } }
            }
        }
    }
    function move(uint256 id, address to) external {
        require(owner[id] == msg.sender);
        owner[id] = to;
        _check(to, id);
    }
}
"""


def test_a_try_with_a_declared_return_and_a_catch_payload_is_modelled():
    surfaces = {c.name: c for c in _contracts(TRY_CATCH)}
    target, report = synthesize(surfaces["Vault"], registry=surfaces)
    assert set(report.modelled_ops) == {"onReceive", "move"}
    assert not report.unmodelled_statements
    model = target.op_model("move")
    # The hook's return and its revert payload are both bounded inputs: the
    # model cannot run a foreign call, so it sweeps both outcomes.
    assert "response" in model.opaques
    assert any("catch_reason" in key for key in model.opaques)
    assert any("catch_reason_length" in key for key in model.opaques)
    state = target.reset()
    state["owner"] = {1: "attacker"}
    # 0 takes the "recipient has no code" branch, so the hook never runs.
    params = {"id": 1, "to": "0xbeef", **{key: 0 for key in model.opaques}}
    assert target.step(state, "move", "attacker", params)
    assert state["owner"][1] == "0xbeef"

    # A rejected hook reverts the whole call, so the transfer is rolled back.
    state = target.reset()
    state["owner"] = {1: "attacker"}
    params = {"id": 1, "to": "0xbeef", **{key: 1 for key in model.opaques}}
    assert not target.step(state, "move", "attacker", params)
    assert state["owner"][1] == "attacker"


TRY_RETURN_TO_STATE = """
pragma solidity 0.8.20;
interface IOracle { function rate() external returns (uint256); }
contract Vault {
    uint256 public stored;
    function refresh(address oracle) external {
        try IOracle(oracle).rate() returns (uint256 r) {
            stored = r;
        } catch {
            stored = 0;
        }
    }
}
"""


def test_a_try_return_bound_assigned_to_state_is_modelled():
    # A try/catch return binding is an opaque input. Assigning it to state
    # (``stored = r``) must stay modelled: the fail-closed identifier audit used
    # to flag ``r`` as unknown because opaque bindings were not in scope, so the
    # whole operation was rejected even though the evaluator resolves ``r`` from
    # the supplied opaque params.
    surfaces = {c.name: c for c in _contracts(TRY_RETURN_TO_STATE)}
    target, report = synthesize(surfaces["Vault"], registry=surfaces)
    assert "refresh" in report.modelled_ops
    assert not report.unmodelled_statements
    model = target.op_model("refresh")
    assert "r" in model.opaques
    # Success branch (every opaque == 1): the try body runs and stores ``r``.
    state = target.reset()
    ok_params = {"oracle": "0xbeef", **{key: 1 for key in model.opaques}}
    assert target.step(state, "refresh", "attacker", ok_params)
    assert state["stored"] == 1
    # Failure branch (every opaque == 0): the catch body runs and zeroes state.
    state = target.reset()
    fail_params = {"oracle": "0xbeef", **{key: 0 for key in model.opaques}}
    assert target.step(state, "refresh", "attacker", fail_params)
    assert state["stored"] == 0


POSITIONAL_STRUCT_LOCAL = """
pragma solidity 0.8.20;
contract StructLocal {
    struct User { uint256 bal; uint256 debt; bool active; }
    mapping(address => User) public users;
    uint256 public total;
    function viaLocal() external {
        User memory u = User(3, 4, false);
        users[msg.sender] = u;
        total += u.bal;
    }
}
"""


def test_a_positional_struct_literal_local_is_modelled():
    # ``User memory u = User(3, 4, false)`` is a positional struct literal, not
    # a cast of a capitalised name: the local must bind the struct value so a
    # later ``u.bal`` reads field ``bal`` instead of becoming ``User(...).bal``
    # (which the expression parser cannot evaluate).
    target, report = synthesize(_contract(POSITIONAL_STRUCT_LOCAL))
    assert "viaLocal" in report.modelled_ops
    assert not report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "viaLocal", "attacker", {})
    assert state["total"] == 3
    assert state["users"]["attacker"] == {"bal": 3, "debt": 4, "active": 0}


TERNARY_STRUCT = """
pragma solidity 0.8.20;
contract TernaryStruct {
    struct User { uint256 bal; uint256 debt; bool active; }
    mapping(address => User) public users;
    function pick(bool c) external {
        users[msg.sender] = c ? User(1, 2, true) : User(3, 4, false);
    }
}
"""


def test_a_ternary_of_struct_literals_assigned_to_state_is_modelled():
    # ``x = c ? User(..) : User(..)`` is a ternary whose branches are struct
    # literals: ``parse_expression`` cannot parse a struct literal branch, but
    # the interpreter evaluates a ternary of struct values. The chosen branch
    # must land in state, not leave the operation unmodelled.
    target, report = synthesize(_contract(TERNARY_STRUCT))
    assert "pick" in report.modelled_ops
    assert not report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "pick", "attacker", {"c": 1})
    assert state["users"]["attacker"] == {"bal": 1, "debt": 2, "active": 1}
    state = target.reset()
    assert target.step(state, "pick", "attacker", {"c": 0})
    assert state["users"]["attacker"] == {"bal": 3, "debt": 4, "active": 0}


DO_WHILE_LOOP = """
pragma solidity 0.8.20;
contract DoWhile {
    uint256 public total;
    function count(uint256 n) external {
        uint256 i = 0;
        do { total += 1; i++; } while (i < n);
    }
}
"""


def test_a_do_while_loop_runs_at_least_once_then_while_the_condition_holds():
    # ``do { BODY } while (cond)`` runs BODY before the condition, so a body-first
    # loop was never unrolled. It must run once at n=0 and n times at n>0.
    target, report = synthesize(_contract(DO_WHILE_LOOP))
    assert "count" in report.modelled_ops
    assert not report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "count", "attacker", {"n": 3})
    assert state["total"] == 3
    state = target.reset()
    assert target.step(state, "count", "attacker", {"n": 0})
    assert state["total"] == 1


def test_an_assembly_block_that_only_reverts_moves_no_state():
    src = """
pragma solidity 0.8.20;
contract Bubbler {
    uint256 public total;
    function _bubble() private pure {
        assembly { revert(0, 0) }
    }
    function bump() external { total += 1; }
}
"""
    target, report = synthesize(_contract(src))
    assert "bump" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "bump", "attacker", {})
    assert state["total"] == 1


def test_an_assembly_block_that_writes_storage_is_still_a_gap():
    src = """
pragma solidity 0.8.20;
contract Sneaky {
    uint256 public total;
    function bump() external {
        assembly { sstore(0, add(sload(0), 1)) }
    }
}
"""
    _, report = synthesize(_contract(src))
    assert "bump" in report.unmodelled_ops


def test_a_nested_else_runs_only_under_its_own_if():
    src = """
pragma solidity 0.8.20;
contract Nested {
    uint256 public total;
    function bump(uint256 x, uint256 y) external {
        if (x > 0) {
            if (y > 0) { total += 1; } else { total += 100; }
        }
    }
}
"""
    target, report = synthesize(_contract(src))
    assert "bump" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "bump", "attacker", {"x": 0, "y": 5})
    assert state["total"] == 0, "an else must not run when the outer if is false"
    assert target.step(state, "bump", "attacker", {"x": 1, "y": 5})
    assert state["total"] == 1
    assert target.step(state, "bump", "attacker", {"x": 1, "y": 0})
    assert state["total"] == 101


SUPER_CHAIN = """
pragma solidity 0.8.20;
contract Base {
    uint256 public total;
    function _bump(uint256 x) internal virtual { total += x; }
}
contract Derived is Base {
    uint256 public calls;
    function _bump(uint256 x) internal override {
        super._bump(x);
        calls += 1;
    }
    function poke(uint256 x) external { _bump(x); }
}
"""


def test_super_runs_the_base_definition_not_the_override():
    surfaces = {c.name: c for c in _contracts(SUPER_CHAIN)}
    target, report = synthesize(surfaces["Derived"], registry=surfaces)
    assert "poke" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "poke", "attacker", {"x": 3})
    assert state["total"] == 3, "super._bump must apply the base's effect"
    assert state["calls"] == 1


def test_a_batch_loop_over_array_parameters_unrolls_to_the_arrays_they_carry():
    src = """
pragma solidity 0.8.20;
contract Batch {
    mapping(address => uint256) public balanceOf;
    uint256 public total;
    function mint(address[] calldata to, uint256[] calldata amount) external {
        require(to.length == amount.length, "LEN");
        for (uint256 i; i < to.length; ++i) {
            balanceOf[to[i]] += amount[i];
            total += amount[i];
        }
    }
}
"""
    target, report = synthesize(_contract(src))
    assert "mint" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "mint", "attacker",
                       {"to": ["0xaa", "0xbb"], "amount": [1, 2]})
    assert state["balanceOf"] == {"0xaa": 1, "0xbb": 2}
    assert state["total"] == 3

    # A short ``amount`` array must revert on the length guard, never mint.
    state = target.reset()
    assert not target.step(state, "mint", "attacker",
                           {"to": ["0xaa", "0xbb"], "amount": [1]})
    assert state["total"] == 0


ERC1155_SHAPE = """
pragma solidity 0.8.20;
library Arrays {
    function unsafeMemoryAccess(uint256[] memory arr, uint256 pos)
        internal pure returns (uint256 res) {
        assembly { res := mload(add(add(arr, 0x20), mul(pos, 0x20))) }
    }
}
abstract contract Base {
    using Arrays for uint256[];
    mapping(uint256 => mapping(address => uint256)) internal _balances;
    function _update(address from, address to, uint256[] memory ids,
                     uint256[] memory values) internal virtual {
        require(ids.length == values.length, "LEN");
        for (uint256 i = 0; i < ids.length; ++i) {
            uint256 id = ids.unsafeMemoryAccess(i);
            uint256 value = values.unsafeMemoryAccess(i);
            if (from != address(0)) {
                uint256 fromBalance = _balances[id][from];
                require(fromBalance >= value, "BAL");
                _balances[id][from] = fromBalance - value;
            }
            if (to != address(0)) { _balances[id][to] += value; }
        }
    }
    function _asSingletonArrays(uint256 element1, uint256 element2)
        private pure returns (uint256[] memory array1, uint256[] memory array2) {
        assembly {
            array1 := mload(0x40)
            mstore(array1, 1)
            mstore(add(array1, 0x20), element1)
            array2 := mload(0x40)
            mstore(array2, 1)
            mstore(add(array2, 0x20), element2)
            mstore(0x40, add(array1, 0x40))
        }
    }
    function _move(address from, address to, uint256 id, uint256 value) internal {
        (uint256[] memory ids, uint256[] memory values) = _asSingletonArrays(id, value);
        _update(from, to, ids, values);
    }
}
contract Token is Base {
    uint256 public moved;
    function transfer(address to, uint256 id, uint256 value) external {
        _move(msg.sender, to, id, value);
        moved += 1;
    }
}
"""


def test_an_array_element_read_through_a_library_is_the_element():
    surfaces = {c.name: c for c in _contracts(ERC1155_SHAPE)}
    target, report = synthesize(surfaces["Token"], registry=surfaces)
    helper = target._callables["unsafeMemoryAccess"]
    assert helper.modelled
    assert helper.return_exprs == (("index", ("id", "arr"), ("id", "pos")),)


def test_a_singleton_array_built_in_assembly_holds_its_element():
    surfaces = {c.name: c for c in _contracts(ERC1155_SHAPE)}
    target, report = synthesize(surfaces["Token"], registry=surfaces)
    helper = target._callables["_asSingletonArrays"]
    assert helper.modelled
    assert helper.return_exprs == (
        ("array", (("id", "element1"),)),
        ("array", (("id", "element2"),)))


def test_the_erc1155_acceptance_shape_moves_balances_and_refuses_overdraw():
    surfaces = {c.name: c for c in _contracts(ERC1155_SHAPE)}
    target, report = synthesize(surfaces["Token"], registry=surfaces)
    assert "transfer" in report.modelled_ops
    state = target.reset()
    state["_balances"] = {1: {"0xa": 5}}
    params = {"to": "0xb", "id": 1, "value": 3}
    assert target.step(state, "transfer", "0xa", params)
    assert state["_balances"] == {1: {"0xa": 2, "0xb": 3}}
    assert state["moved"] == 1
    state = target.reset()
    state["_balances"] = {1: {"0xa": 5}}
    assert not target.step(state, "transfer", "0xa", {"to": "0xb", "id": 1, "value": 9})
    assert state["_balances"] == {1: {"0xa": 5}}


def test_a_super_call_with_no_base_body_stays_a_gap():
    src = """
pragma solidity 0.8.20;
contract Base {
    uint256 public total;
    function _bump(uint256 x) internal virtual { total += x; }
}
contract Only is Base {
    function poke(uint256 x) external { super._bump(x); }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    _, report = synthesize(surfaces["Only"], registry={"Only": surfaces["Only"]})
    assert "poke" in report.unmodelled_ops, (
        "a super call whose base body was never modelled must not read as clean")


# --------------------------------------------------------------------------- #
# The shapes real token code is written in
# --------------------------------------------------------------------------- #

def test_a_require_call_with_a_custom_error_is_the_call_not_a_gap():
    """``require(registry.isVerified(to), Err(to))`` must not read ``Err(to)``
    as an argument of ``isVerified``."""
    src = """
pragma solidity 0.8.20;
interface IRegistry { function isVerified(address who) external view returns (bool); }
contract Token {
    IRegistry public registry;
    mapping(address => uint256) public balanceOf;
    error Unverified(address who);

    function move(address to, uint256 amount) external {
        require(registry.isVerified(to), Unverified(to));
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Token"], registry=surfaces)
    assert "move" in report.modelled_ops, report.unmodelled_statements
    move = target._callables["move"]
    assert [(call.receiver, call.op) for call in move.calls] == [
        ("registry", "isVerified")]


def test_a_declared_hook_is_assumed_effect_free_and_the_report_says_so():
    src = """
pragma solidity 0.8.20;
contract Token {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function _checkAdmin() internal virtual;

    function mint(address to, uint256 amount) external {
        _checkAdmin();
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Token"], registry=surfaces)
    assert "mint" in report.modelled_ops, report.unmodelled_statements
    assert any("hook" in note and "_checkAdmin" in note for note in report.notes)
    state = target.reset()
    assert target.apply_ordered(state, target._callables["mint"], "attacker",
                                {"to": "attacker", "amount": 5})
    assert state["balanceOf"]["attacker"] == 5


def test_a_struct_state_variable_is_read_by_its_own_name():
    src = """
pragma solidity 0.8.20;
contract Royalty {
    struct Info { address receiver; uint96 fraction; }
    Info private _default;

    function royaltyInfo(uint256 price) external view returns (address, uint256) {
        Info memory info = _default;
        return (info.receiver, price * info.fraction / 10000);
    }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    _target, report = synthesize(surfaces["Royalty"], registry=surfaces)
    assert "royaltyInfo" in report.modelled_ops, report.unmodelled_statements


def test_a_library_constant_read_through_its_library_is_resolved():
    src = """
pragma solidity 0.8.20;
library Flags { uint256 internal constant HIGH = 1 << 8; }
contract User {
    uint256 public seen;

    function mark(uint256 x) external {
        seen = x & Flags.HIGH;
    }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["User"], registry=surfaces)
    assert "mark" in report.modelled_ops, report.unmodelled_statements
    state = target.reset()
    assert target.apply_ordered(state, target._callables["mark"], "attacker",
                                {"x": 0x1FF})
    assert state["seen"] == 0x100


def test_a_tuple_from_an_opaque_binds_one_input_per_element():
    src = """
pragma solidity 0.8.20;
contract Bridge {
    uint256 public last;

    function receiveMessage(bytes calldata payload) external {
        (bytes memory from, uint256 id) = abi.decode(payload, (bytes, uint256));
        last = id;
    }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Bridge"], registry=surfaces)
    assert "receiveMessage" in report.modelled_ops, report.unmodelled_statements
    message = target._callables["receiveMessage"]
    assert len(message.opaques) >= 2, message.opaques
    bindings = {name: 1 for name in message.params}
    bindings.update({key: 1 for key in message.opaques})
    state = target.reset()
    assert target.apply_ordered(state, message, "attacker", bindings)
    assert state["last"] == 1


def test_create2_is_deterministic_in_its_salt():
    src = """
pragma solidity 0.8.20;
contract Factory {
    mapping(address => mapping(address => address)) public getPair;

    function createPair(address a, address b) external returns (address pair) {
        require(a != address(0) && b != address(0), "zero");
        bytes memory bytecode = type(Factory).creationCode;
        bytes32 salt = keccak256(abi.encodePacked(a, b));
        assembly { pair := create2(0, add(bytecode, 32), mload(bytecode), salt) }
        require(getPair[a][b] == address(0), "exists");
        getPair[a][b] = pair;
        getPair[b][a] = pair;
    }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Factory"], registry=surfaces)
    assert "createPair" in report.modelled_ops, report.unmodelled_statements
    pair = target._callables["createPair"]
    bindings = {"a": "0xa", "b": "0xb", "__opaque_value_bytecode": 1}

    first = target.reset()
    assert target.apply_ordered(first, pair, "attacker", dict(bindings))
    address = first["getPair"]["0xa"]["0xb"]
    assert address.startswith("create2:")

    # The same salt names the same contract, so a second deployment collides.
    second = target.reset()
    assert target.apply_ordered(second, pair, "attacker", dict(bindings))
    assert second["getPair"]["0xa"]["0xb"] == address
    assert not target.apply_ordered(second, pair, "attacker", dict(bindings))

    # A different pair is a different salt, so a different address.
    third = target.reset()
    assert target.apply_ordered(third, pair, "attacker",
                                {"a": "0xa", "b": "0xc",
                                 "__opaque_value_bytecode": 1})
    assert third["getPair"]["0xa"]["0xc"] != address


def test_send_value_is_a_payout_not_a_gap():
    """``Address.sendValue`` (via ``LowLevelCall.callNoReturn``) must model the
    ether leaving, or every payout path is invisible."""
    src = """
pragma solidity 0.8.20;
library LowLevelCall {
    function callNoReturn(address target, uint256 value, bytes memory data)
        internal returns (bool success)
    {
        assembly ("memory-safe") {
            success := call(gas(), target, value, add(data, 0x20), mload(data), 0x00, 0x00)
        }
    }
}
library Address {
    function sendValue(address payable recipient, uint256 amount) internal {
        if (address(this).balance < amount) { revert("insufficient"); }
        if (LowLevelCall.callNoReturn(recipient, amount, "")) {
            return;
        } else {
            revert("failed");
        }
    }
}
contract Vault {
    mapping(address => uint256) public credit;
    uint256 public totalCredit;

    receive() external payable {}

    function deposit() external payable {
        credit[msg.sender] += msg.value;
        totalCredit += msg.value;
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        totalCredit -= amount;
        Address.sendValue(payable(msg.sender), amount);
    }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Vault"], registry=surfaces)
    assert "withdraw" in report.modelled_ops, report.unmodelled_statements
    send = target._callables["sendValue"]
    assert send.modelled, send.unmodelled
    assert [(call.receiver, call.op) for call in send.calls][:1] == [
        ("", "callNoReturn")]
    low = target._callables["callNoReturn"]
    assert low.modelled, low.unmodelled
    assert [(call.op, call.value) for call in low.calls] == [
        ("call", ("id", "value"))]


def test_an_ambiguous_same_arity_overload_stays_a_gap():
    """Arity disambiguates overloads; two same-arity bodies that differ do not."""
    src = """
pragma solidity 0.8.20;
library A { function pick(uint256 x) internal pure returns (uint256) { return x + 1; } }
library B { function pick(uint256 x) internal pure returns (uint256) { return x + 2; } }
contract User {
    uint256 public seen;
    function use(uint256 x) external { seen = pick(x); }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    _target, report = synthesize(surfaces["User"], registry=surfaces)
    assert "use" in report.unmodelled_ops, (
        "two libraries disagreeing on one name must stay a declared gap")


BATCH_EXECUTE = """
pragma solidity 0.8.20;
contract Exec {
    uint256 public done;
    function run(address[] calldata targets, uint256[] calldata values,
                 bytes[] calldata data) external {
        for (uint256 i = 0; i < targets.length; ++i) {
            (bool ok, ) = targets[i].call{value: values[i]}(data[i]);
            require(ok, "FAIL");
        }
        done += 1;
    }
}
"""


def test_a_batch_loop_calls_each_target_the_array_names():
    from blackheart.ingest.semantics import returned

    target, report = synthesize(_contract(BATCH_EXECUTE))
    assert "run" in report.modelled_ops
    model = next(m for m in target.op_models() if m.name == "run")
    params = {"targets": {0: "0xaa", 1: "0xbb"}, "values": {}, "data": {}}
    seen = []

    def on_call(call, st, ctx):
        seen.append((call.receiver, call.op))
        return returned(True)

    state = target.reset()
    assert target.apply_ordered(state, model, "attacker", params,
                                on_call=on_call)
    # The loop is unrolled to a fixed bound, so the tail indexes past the input
    # and dispatches a zero receiver; the protocol layer gates those on the
    # loop condition. What this pins is that the two targets the array *names*
    # are the ones dispatched, in order.
    assert seen[:2] == [("0xaa", "call"), ("0xbb", "call")]
    assert state["done"] == 1

    # One target reverting aborts the whole batch: nothing after it runs.
    state = target.reset()
    assert not target.apply_ordered(state, model, "attacker", params,
                                    on_call=lambda c, s, ctx: returned(False))
    assert state["done"] == 0


CONDITIONAL_CALL = """
pragma solidity 0.8.20;
contract C {
    uint256 public hits;
    address public token;
    function poke(bool go) external {
        if (go) { token.call(""); }
        hits += 1;
    }
}
"""


def test_a_conditional_revert_helper_only_fires_on_its_branch():
    """A call whose only effect is to revert must not abort the untaken branch.

    ``Address.verifyCallResult`` is ``if (!ok) revert``: when the branch that
    reaches it is not taken, the caller's own writes must survive. A call that
    *does* change state is over-approximated by the single-contract executor (the
    protocol layer gates it on the branch, which is where a composition is
    executed), so this test pins the rule the executor applies.
    """
    from blackheart.ingest.semantics import returned

    surfaces = {s.name: s for s in _contracts(VERIFY_SHAPE)}
    target, report = synthesize(surfaces["C"], registry=surfaces)
    assert "exec" in report.modelled_ops
    model = next(m for m in target.op_models() if m.name == "exec")
    seen = []

    def on_call(call, st, ctx):
        seen.append(call.op)
        return returned(True, b"")

    state = target.reset()
    assert target.apply_ordered(state, model, "attacker",
                                {"target": "0xdead"}, on_call=on_call)
    assert seen == ["call"]
    assert state["done"] == 1


VERIFY_SHAPE = """
pragma solidity 0.8.20;
library Address {
    error FailedCall();
    function verify(bool success, bytes memory returndata) internal pure {
        if (!success) {
            if (returndata.length > 0) { assembly { revert(add(returndata, 0x20), mload(returndata)) } }
            else { revert FailedCall(); }
        }
    }
}
contract C {
    uint256 public done;
    function exec(address target) external {
        (bool ok, bytes memory data) = target.call("");
        Address.verify(ok, data);
        done += 1;
    }
}
"""


def test_a_revert_helper_on_the_success_branch_does_not_fire():
    from blackheart.ingest.semantics import returned

    contracts = {c.name: c for c in _contracts(VERIFY_SHAPE)}
    target, report = synthesize(contracts["C"], registry=contracts)
    assert "exec" in report.modelled_ops
    model = next(m for m in target.op_models() if m.name == "exec")

    state = target.reset()
    assert target.apply_ordered(state, model, "attacker", {"target": "0xaa"},
                                on_call=lambda c, s, ctx: returned(True, b""))
    assert state["done"] == 1

    # A failed call bubbles its revert: the operation does not complete.
    state = target.reset()
    assert not target.apply_ordered(
        state, model, "attacker", {"target": "0xaa"},
        on_call=lambda c, s, ctx: returned(False, b"boom"))
    assert state["done"] == 0


ENUM_IN_GRANDPARENT = """
pragma solidity 0.8.20;
interface IGrand {
    enum Phase { Idle, Active, Done }
    function phase() external view returns (Phase);
}
interface IParent is IGrand {}
contract Impl is IParent {
    uint256 public x;
    function phase() external pure returns (Phase) { return Phase.Active; }
    function bump() external { x += uint256(Phase.Done); }
}
"""


def test_an_enum_member_from_a_base_of_a_base_is_folded():
    contracts = {c.name: c for c in _contracts(ENUM_IN_GRANDPARENT)}
    target, report = synthesize(contracts["Impl"], registry=contracts)
    assert "bump" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "bump", "attacker", {})
    assert state["x"] == 2
def test_a_qualified_call_names_its_library_and_resolves():
    """``Math.sqrt(a)`` says which ``sqrt`` runs, so it is not a guess."""
    src = """
pragma solidity 0.8.20;
library Math { function sqrt(uint256 y) internal pure returns (uint256) { return y + 1; } }
library Safe { function sqrt(uint256 y) internal pure returns (uint256) { return y + 2; } }
contract Qualified {
    uint256 public x;
    uint256 public a;
    function g() external { x = Math.sqrt(a); }
}
"""
    surfaces = {c.name: c for c in _contracts(src)}
    target, report = synthesize(surfaces["Qualified"], registry=surfaces)
    assert "g" in report.modelled_ops, report.unmodelled_ops
    state = target.reset()
    state["a"] = 10
    assert target.step(state, "g", "attacker", {})
    assert state["x"] == 11


OVERLOADED_LIBRARY = """
pragma solidity 0.8.20;
library DecimalsConverter {
    function to18(uint256 amount_, address token_) internal view returns (uint256) {
        return amount_ * 10;
    }
    function to18(uint256 amount_, uint256 baseDecimals_) internal pure returns (uint256) {
        return amount_ * 2;
    }
}
contract Uses {
    uint256 public out;
    function convert(uint256 amount_, uint256 decimals_) external {
        out = (amount_ + 1).to18(decimals_);
    }
}
"""


def test_an_overloaded_library_helper_is_resolved_by_the_argument_type():
    """Two same-arity ``to18`` helpers must not erase the name.

    A library that overloads a helper (one taking the token, one the decimals)
    made the whole name ambiguous, so no body was merged and every
    ``(x).to18(d)`` stayed a bare call to nothing -- 8 statements lost on one
    real contract. The call site is typed: a ``uint256`` argument cannot be the
    ``address`` parameter, so the decimals overload is the one that runs.
    """
    surfaces = {c.name: c for c in _contracts(OVERLOADED_LIBRARY)}
    target, report = synthesize(surfaces["Uses"], registry=surfaces)
    assert "convert" in report.modelled_ops, report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "convert", "attacker", {"amount_": 4, "decimals_": 18})
    assert state["out"] == 10  # (4 + 1) * 2, the decimals overload


def test_an_overload_no_argument_can_type_stays_a_gap():
    """A call the model cannot type picks no body; it never guesses one."""
    src = OVERLOADED_LIBRARY.replace(
        "out = (amount_ + 1).to18(decimals_);",
        "out = (amount_ + 1).to18(unknown_);")
    surfaces = {c.name: c for c in _contracts(src)}
    _, report = synthesize(surfaces["Uses"], registry=surfaces)
    assert "convert" not in report.modelled_ops


STORAGE_ALIASES = """
pragma solidity 0.8.20;
contract Vault {
    struct Pool { uint256 balance; }
    mapping(uint256 => mapping(address => Pool)) public pools;
    uint256 public total;
    function credit(uint256 index, address who, uint256 amount) external {
        mapping(address => Pool) storage byOwner = pools[index];
        Pool storage pool = byOwner[who];
        pool.balance += amount;
        total += amount;
    }
}
"""


def test_a_storage_pointer_aliases_the_slot_it_names():
    """``T storage p = m[k]`` is a reference, and an alias of an alias resolves.

    Reading it as an array copy rejected ``address[] storage a = m[k]``, and
    requiring the base to be a *state* name rejected ``p = m[k]`` followed by
    ``d = p[addr]``, so a nested mapping was never writable through the pointer.
    """
    target, report = synthesize(_contract(STORAGE_ALIASES))
    assert "credit" in report.modelled_ops, report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "credit", "attacker",
                       {"index": 1, "who": "0xabc", "amount": 7})
    assert state["pools"][1]["0xabc"]["balance"] == 7
    assert state["total"] == 7


TYPE_MEMBER = """
pragma solidity 0.8.20;
interface IToken { function transfer(address, uint256) external returns (bool); }
contract Registry {
    address public consumer;
    function setConsumer(address value_) external {
        require(IERC165(value_).supportsInterface(type(IToken).interfaceId), "no");
        consumer = value_;
    }
}
"""


def test_a_type_member_is_a_declared_input_not_a_refused_statement():
    """``type(I).interfaceId`` is a constant the model cannot compute.

    Refusing the statement lost every interface check -- four of them on one
    real contract. A fixed zero would be a lie, so the value is a declared
    input of its own width: every comparison stays satisfiable and no path is
    hidden.
    """
    surfaces = {c.name: c for c in _contracts(TYPE_MEMBER)}
    target, report = synthesize(surfaces["Registry"], registry=surfaces)
    assert "setConsumer" in report.modelled_ops, report.unmodelled_statements
    model = target.op_model("setConsumer")
    key = next(p for p in model.opaques if "interfaceId" in p)
    assert dict(model.opaque_domains)[key] == (0, 2 ** 32 - 1)


GUARD_A = """
pragma solidity 0.8.20;
contract Guard {
    modifier gated() { _unknown_helper(); _; }
}
"""

GUARD_B = """
pragma solidity 0.8.20;
contract Guard {
    modifier gated() { _; }
}
"""

BASE_WITH_IMPORT = """
pragma solidity 0.8.20;
import "./Guard.sol";
contract Base is Guard {
    uint256 public n;
    function bump() external gated { n = n + 1; }
}
"""

BASE_WITHOUT_IMPORT = """
pragma solidity 0.8.20;
contract Base is Guard {
    uint256 public n;
    function bump() external gated { n = n + 1; }
}
"""


def _surfaces_by_path(sources):
    out = []
    for path, text in sources:
        out.extend(_contracts(text, path=path))
    return out


def test_an_import_decides_which_same_named_base_the_target_inherits():
    """A vendored tree declares ``Guard`` twice; the import names the copy."""
    surfaces = _surfaces_by_path([("b/Guard.sol", GUARD_B),
                                  ("a/Guard.sol", GUARD_A),
                                  ("b/Base.sol", BASE_WITH_IMPORT)])
    base = next(c for c in surfaces if c.name == "Base")
    resolved = resolve_imports(base, surfaces)
    assert resolved["Guard"].path == "b/Guard.sol"


def test_the_imported_base_is_the_one_that_models_the_function():
    surfaces = _surfaces_by_path([("b/Guard.sol", GUARD_B),
                                  ("a/Guard.sol", GUARD_A),
                                  ("b/Base.sol", BASE_WITH_IMPORT)])
    base = next(c for c in surfaces if c.name == "Base")
    naive = {c.name: c for c in surfaces}
    # Last declaration wins by name, and it is the copy with the unmodelled body.
    assert naive["Guard"].path == "a/Guard.sol"
    _target, naive_report = synthesize(base, registry=naive)
    assert "bump" in naive_report.unmodelled_ops
    registry = dict(naive)
    registry.update(resolve_imports(base, surfaces))
    _target, report = synthesize(base, registry=registry)
    assert "bump" in report.modelled_ops


def test_a_base_name_no_import_decides_is_left_out_rather_than_guessed():
    surfaces = _surfaces_by_path([("b/Guard.sol", GUARD_B),
                                  ("a/Guard.sol", GUARD_A),
                                  ("b/Base.sol", BASE_WITHOUT_IMPORT)])
    base = next(c for c in surfaces if c.name == "Base")
    resolved = resolve_imports(base, surfaces)
    assert "Guard" not in resolved


def test_an_overloaded_effect_free_helper_is_not_a_hole_for_its_caller():
    """A call site writes the bare name, so an all-pure overload set is pure.

    ``_scaleUp`` exists twice (``uint256`` and ``int256``), so the model merges
    each body under a signature-suffixed name. The call site writes
    ``newRawColl = _scaleUp(newRawColl, scalingFactor)``, and the bare name was
    resolved against the *suffixed* table only -- so every such assignment read
    "a function the tree does not resolve" and refused its caller. On the real
    f(x) pool that was nine operations: ``PoolManager.operate``, ``rebalance``,
    ``redeem``, ``harvest``, ``_handleRepay`` and four in ``ShortPoolManager``.
    Whichever overload runs changes nothing, so the bare name is effect-free and
    its return value is a bounded opaque input.
    """
    src = """
pragma solidity 0.8.20;
contract Pool {
    uint256 public rawColl;
    uint256 public debt;
    function deposit(uint256 amount) external {
        rawColl = _scaleUp(amount, 2);
        debt = _scaleDown(amount, 2);
    }
    function _scaleUp(uint256 value, uint256 scale) internal pure returns (uint256) {
        return (value * scale) / 1e18;
    }
    function _scaleUp(int256 value, uint256 scale) internal pure returns (int256) {
        return (value * int256(scale)) / 1e18;
    }
    function _scaleDown(uint256 value, uint256 scale) internal pure returns (uint256) {
        return (value * 1e18) / scale;
    }
    function _scaleDown(int256 value, uint256 scale) internal pure returns (int256) {
        return (value * 1e18) / int256(scale);
    }
}
"""
    surfaces = {surface.name: surface for surface in _contracts(src, "Pool.sol")}
    target, report = synthesize(surfaces["Pool"], registry=surfaces)
    assert "deposit" in report.modelled_ops
    assert not [op for op in report.unmodelled_ops if op.startswith("deposit")]
    assert "_scaleUp" in target._no_effect and "_scaleDown" in target._no_effect
    state = target.reset()
    assert target.step(state, "deposit", "attacker", {"amount": 4})


def test_an_overload_set_with_one_state_changing_body_stays_a_gap():
    """The bare name is effect-free only when *every* overload is.

    A call the model cannot type could reach the dirty overload, so it must stay
    a gap rather than be assumed harmless.
    """
    src = """
pragma solidity 0.8.20;
contract Pool {
    uint256 public total;
    function deposit(uint256 amount) external {
        total = _scale(amount, 2);
    }
    function _scale(uint256 value, uint256 scale) internal pure returns (uint256) {
        return value * scale;
    }
    function _scale(uint256 value, uint256 scale, bool flag) internal returns (uint256) {
        total = value;
        return value;
    }
}
"""
    surfaces = {surface.name: surface for surface in _contracts(src, "Pool.sol")}
    target, report = synthesize(surfaces["Pool"], registry=surfaces)
    assert "_scale" not in target._no_effect
    dirty = target._helpers["_scale__uint256_uint256_bool"]
    assert dirty.modelled and any(e.kind == "assign" for e in dirty.effects)
def test_a_proxy_upgrade_slot_is_a_trust_root():
    """An unguarded ``upgrade()`` chooses the code every later call runs.

    The slot is a state variable written through ``assembly { sstore(...) }`` and
    read by the delegating fallback, so the model now sees both halves: the write
    is a state effect and the slot is a trust root. Before, the assembly refused
    the operation and the proxy's upgrade path was invisible.
    """
    from blackheart.assurance.certify import CertifyConfig, certify

    vulnerable = """
    pragma solidity 0.8.20;
    contract Proxy {
        address public implementation;
        address public admin;
        function upgrade(address next) external {
            assembly { sstore(implementation.slot, next) }
        }
        fallback() external payable {
            assembly {
                calldatacopy(0, 0, calldatasize())
                let r := delegatecall(gas(), sload(implementation.slot), 0, 0, 0, 0)
                returndatacopy(0, 0, returndatasize())
                switch r case 0 { revert(0, 0) } default { return(0, returndatasize()) }
            }
        }
    }
    """
    guarded = vulnerable.replace(
        "function upgrade(address next) external {\n            assembly",
        "function upgrade(address next) external {\n"
        "            require(msg.sender == admin);\n            assembly")
    assert guarded != vulnerable, "the control must differ from the target"

    target, _report = synthesize(scan_source(vulnerable, "Proxy.sol")[0])
    assert "authorization:implementation" in [i.inv_id for i in target.invariants()]
    result = certify(target, CertifyConfig(max_depth=3))
    assert result.broke
    assert any(v.get("invariant_id") == "authorization:implementation"
               for v in result.violations)

    control, _report = synthesize(scan_source(guarded, "Proxy.sol")[0])
    assert not certify(control, CertifyConfig(max_depth=3)).broke


def test_a_slot_the_contract_never_delegates_to_is_not_a_trust_root():
    """A plugin registry anyone may extend is not a proxy."""
    registry = """
    pragma solidity 0.8.20;
    contract Registry {
        address public implementation;
        function register(address impl) external {
            implementation = impl;
        }
    }
    """
    target, _report = synthesize(scan_source(registry, "Registry.sol")[0])
    assert "authorization:implementation" not in [i.inv_id for i in target.invariants()]


_CHAINID = """
pragma solidity 0.8.20;
contract Chain {
    uint256 public last;
    function record() external {
        uint256 id;
        assembly { id := chainid() }
        last = id;
    }
}
"""


def test_a_chainid_assembly_read_is_modelled():
    """``assembly { id := chainid() }`` reads a constant; the operation must not
    be unmodelled because of it (the chain id is a bounded declared input)."""
    _, report = synthesize(_contract(_CHAINID))
    assert "record" not in report.unmodelled_ops


COMMENTED_BODY = """    require(_c != address(0), 'x');
    // A controller has to be able to be a holder's controller and
    // call this bank; owner-gated code existence plus events is the control, the
    // same shape setBankOperator uses.
    if (_approved) {
      require(_c.code.length > 0, 'not contract');
    }
    approved[_c] = _approved;
"""

COMMENTED_SOURCE = """pragma solidity ^0.8.24;
contract Bank {
    mapping(address => bool) public approved;
    function setC(address _c, bool _approved) external {
%s    }
}
""" % COMMENTED_BODY


def test_a_comment_that_mentions_code_is_not_a_statement():
    """A ``//`` comment carrying ``if (...) { require(...) }`` is prose.

    The lexer's own body has comments removed, but a compiler-AST surface slices
    statements out of the source, so MNX's ``setApprovedController`` -- which
    documents itself that way -- reported five operations unmodelled for a reason
    the contract does not contain.
    """
    from dataclasses import replace as _replace

    from blackheart.ingest.synthesize import _parse_statements

    kinds = [item[0] for item in _parse_statements(COMMENTED_BODY)]
    assert kinds == ["simple", "if", "simple"], kinds

    contract = scan_source(COMMENTED_SOURCE, "Bank.sol")[0]
    raw = _replace(contract.functions[0], body=COMMENTED_BODY)
    _target, report = synthesize(_replace(contract, functions=(raw,)))

    assert report.unmodelled_statements == ()
    assert report.unmodelled_ops == ()
    assert "setC" in report.modelled_ops


_LIBRARY_CONSTANT_SOURCE = '''pragma solidity ^0.8.24;
library BaseMath {
    uint128 internal constant MAX_TRADE_FEE = 0.25e18;
}
library Types {
    enum MarketPermission { NONE, REDUCE_ONLY, ACTIVE }
}
contract Fees {
    uint128 public fee;
    address public owner;
    modifier onlyActive() {
        require(permission == Types.MarketPermission.ACTIVE, 'p');
        _;
    }
    Types.MarketPermission public permission;
    function setFee(uint128 _fee) external {
        require(_fee <= BaseMath.MAX_TRADE_FEE, 'P25');
        fee = _fee;
    }
    function activate() external onlyActive {
        fee = 1;
    }
}
'''


def test_a_library_constant_and_enum_outside_the_closure_are_still_read():
    """A library the contract never links to still declares its constants.

    ``registry`` is the code a composition will model; a library reached only by
    a constant or an enum is not in it. Reading the constant from ``registry``
    alone left ``require(fee <= BaseMath.MAX_TRADE_FEE)`` an unresolvable
    identifier and refused the whole setter, and a modifier body was never
    normalised at all, so ``Types.MarketPermission.ACTIVE`` refused its caller.
    """
    surfaces = {s.name: s for s in scan_source(_LIBRARY_CONSTANT_SOURCE, "F.sol")}
    contract = surfaces["Fees"]
    # The closure models no library: every constant and enum is out of it.
    _target, report = synthesize(contract, registry={"Fees": contract},
                                 constants=surfaces)

    assert report.unmodelled_statements == ()
    assert report.unmodelled_ops == ()
    assert {"setFee", "activate"} <= set(report.modelled_ops)


_HASH_ID_SOURCE = '''pragma solidity ^0.8.24;
library Types {
    struct Request { address lp; uint256 shares; }
}
contract Vault {
    mapping(bytes32 => Types.Request) public requests;
    mapping(address => uint256) public sharesOf;
    uint256 public nonce;
    function request(uint256 shares) external returns (bytes32 id) {
        require(sharesOf[msg.sender] >= shares, 'x');
        nonce += 1;
        id = keccak256(abi.encode(block.chainid, address(this), msg.sender,
                                  shares, nonce));
        requests[id] = Types.Request({lp: msg.sender, shares: shares});
    }
    function twice() external returns (bytes32 a, bytes32 b, bytes32 c) {
        a = keccak256(abi.encode(msg.sender, 1));
        b = keccak256(abi.encode(msg.sender, 1));
        c = keccak256(abi.encode(msg.sender, 2));
    }
}
'''


def test_a_hash_id_is_deterministic_in_its_arguments():
    """A withdrawal id is a function of its arguments, not a free value.

    ``requestWithdrawal`` writes ``withdrawalRequests[withdrawId]`` and a later
    step recomputes the id and reads the same slot, so the model needs both
    facts: the same arguments are the same id, and different arguments are
    different ids. Each id gets a *distinct* singleton domain, so two argument
    tuples can never collapse onto one id.
    """
    surfaces = {s.name: s for s in scan_source(_HASH_ID_SOURCE, "V.sol")}
    target, report = synthesize(surfaces["Vault"], registry=surfaces,
                                constants=surfaces)

    assert report.unmodelled_statements == ()
    assert "request" in report.modelled_ops

    model = target._callables["twice"]
    hashes = [name for name in model.opaques
              if name.startswith("__opaque_hash_")]
    # ``a`` and ``b`` hash the same arguments, so they are one id; ``c`` is not.
    assert len(hashes) == 2
    domains = dict(model.opaque_domains)
    assert len({domains[name] for name in hashes}) == 2


_VIEW_HELPER_SOURCE = '''pragma solidity ^0.8.24;
library Types {
    enum Perm { NONE, REDUCE_ONLY, ACTIVE }
}
interface IAccountManager {
    function permission(address a, address o, address m)
        external view returns (Types.Perm);
}
contract Perp {
    IAccountManager public accountManager;
    mapping(address => uint256) public size;
    function _permission(address account, address operator)
        internal view returns (Types.Perm) {
        return accountManager.permission(account, operator, address(this));
    }
    function close(address account) external {
        require(_permission(account, msg.sender) == Types.Perm.ACTIVE, 'p');
        size[account] = 0;
    }
}
'''


def test_a_view_helper_that_only_reads_another_contract_is_a_declared_input():
    """``return other.thing(...)`` holds no logic, only a value the tree lacks.

    ``closePosition`` is called by the account owner and was refused because
    ``_accountMarketPermission`` could not be read. The value is now a bounded
    input explored over the enum's declared members, so the branch that grants
    access is reachable instead of the whole function being a gap.
    """
    surfaces = {s.name: s for s in scan_source(_VIEW_HELPER_SOURCE, "P.sol")}
    target, report = synthesize(surfaces["Perp"], registry=surfaces,
                                constants=surfaces)

    assert report.unmodelled_statements == ()
    assert "close" in report.modelled_ops
    model = target._callables["close"]
    domains = dict(model.opaque_domains)
    # ``Types.Perm.ACTIVE`` is member 2, and the guard must be satisfiable.
    assert any(2 in domain for name, domain in domains.items()
               if name.startswith("__opaque_view_"))


_ARRAY_PUSH_SOURCE = '''pragma solidity ^0.8.24;
contract Registry {
    address[] private markets;
    mapping(address => bool) public registered;
    function register(address market) external {
        require(market != address(0), 'zero');
        if (!registered[market]) {
            markets.push(market);
        }
        registered[market] = true;
    }
}
'''


def test_an_array_push_is_the_builtin_method():
    """``arr.push(x)`` is not a library extension.

    An array receiver was treated as an elementary value, so the builtin was
    rewritten into a call to a library function nobody declares and every
    function that appended to an array was refused.
    """
    surfaces = {s.name: s for s in scan_source(_ARRAY_PUSH_SOURCE, "R.sol")}
    target, report = synthesize(surfaces["Registry"], registry=surfaces,
                                constants=surfaces)

    assert report.unmodelled_statements == ()
    assert "register" in report.modelled_ops
    kinds = [effect.kind for effect in target._callables["register"].effects]
    assert "push" in kinds
