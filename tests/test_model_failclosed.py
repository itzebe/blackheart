"""A modelled operation must never be silently downgraded to a no-op.

The failure this file pins down: ``initialised = true`` used to parse as an
identifier read, evaluation raised, and the engine treated the raise as "this
operation did not apply" -- the same signal a failing guard produces. A real
unprotected initializer then produced a clean verdict. Fail-closed means an
operation the model cannot execute is *unmodelled*, which is a coverage gap the
verdict has to declare.
"""

from __future__ import annotations


from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.scan import scan_text


def _synthesize(src: str, contract: str | None = None):
    contracts = scan_source(src, "T.sol")
    if contract is not None:
        contracts = [c for c in contracts if c.name == contract]
    assert len(contracts) == 1, [c.name for c in contracts]
    target, report = synthesize(contracts[0])
    return report, target


def _certify(src: str, depth: int = 2):
    report, target = _synthesize(src)
    return report, certify(target, CertifyConfig(max_depth=depth, price_findings=False))


# --------------------------------------------------------------------------- #
# The false negative: a bool literal in the same body
# --------------------------------------------------------------------------- #

UNGUARDED_INITIALIZER = """
pragma solidity ^0.8.24;
contract C {
    address public admin;
    bool private initialised;
    function initialize(address a) external { admin = a; initialised = true; }
}
"""

GUARDED_INITIALIZER = """
pragma solidity ^0.8.24;
contract C {
    address public admin;
    bool private initialised;
    function initialize(address a) external {
        require(msg.sender == admin);
        admin = a;
        initialised = true;
    }
}
"""


def test_a_bool_literal_initializer_is_a_witness():
    _report, cert = _certify(UNGUARDED_INITIALIZER)
    assert cert.broke, cert.verdict_line()
    assert "authorization:admin" in {v["invariant_id"] for v in cert.violations}


def test_the_guarded_twin_stays_clean():
    _report, cert = _certify(GUARDED_INITIALIZER)
    assert not cert.broke, cert.verdict_line()


def test_a_bool_literal_is_not_read_as_an_identifier():
    _report, target = _synthesize(UNGUARDED_INITIALIZER)
    model = target.op_model("initialize")
    assert model is not None and model.modelled
    values = [effect.value for effect in model.effects]
    assert ("id", "true") not in values


# --------------------------------------------------------------------------- #
# Fail closed: an unresolvable read marks the operation unmodelled
# --------------------------------------------------------------------------- #

# An enum member used to be this example. It is now *resolved* -- its value is
# its declaration index -- and so is a file-level constant the tree carries. The
# fail-closed example is therefore a name whose declaration the tree does *not*
# carry (an unresolved import). The principle under test is the same one; only
# the example moved.
UNRESOLVABLE_WRITE = """
pragma solidity ^0.8.24;
// LIMIT lives in a file the tree does not carry (an unresolved import), so the
// model cannot read its declaration. A declaration the tree *does* carry -- a
// file-level constant in this file or in a sibling -- is readable and is not a
// gap; see test_a_file_level_constant_is_read_from_its_declaration.
contract E {
    uint256 public state;
    address public admin;
    function go() external { state = LIMIT; admin = msg.sender; }
}
"""


def test_an_unresolvable_reference_marks_the_operation_unmodelled():
    report, _target = _synthesize(UNRESOLVABLE_WRITE)
    assert "go" in report.unmodelled_ops
    assert "go" not in report.modelled_ops
    assert any("LIMIT" in statement for statement in report.unmodelled_statements)


def test_an_unmodelled_operation_is_a_declared_coverage_gap():
    report, _target = _synthesize(UNRESOLVABLE_WRITE)
    coverage = report.model_coverage
    assert coverage["available"] is True
    assert coverage["complete"] is False
    assert coverage["summary"]["unmodelled_functions"] >= 1
    assert any("go" in gap.get("function", "") or "go" in str(gap)
               for gap in coverage["gaps"]), coverage["gaps"]


def test_the_reference_audit_leaves_environment_reads_alone():
    src = """
pragma solidity ^0.8.24;
contract T {
    uint256 public last;
    address public owner;
    function touch() external { last = block.timestamp; owner = msg.sender; }
}
"""
    report, _target = _synthesize(src)
    assert "touch" in report.modelled_ops


# --------------------------------------------------------------------------- #
# Old code: conservation pairs a balance mapping with a plain `total`
# --------------------------------------------------------------------------- #

LEGACY_BALANCES = """
pragma solidity ^0.4.24;
contract OldToken {
    mapping(address => uint256) public balances;
    uint256 public total;
    function deposit() public payable { balances[msg.sender] += msg.value; total += msg.value; }
    function transfer(address to, uint256 amount) public {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
}
"""


def test_a_plain_total_pairs_with_a_balances_mapping():
    _report, target = _synthesize(LEGACY_BALANCES)
    ids = {inv.inv_id for inv in target.invariants()}
    assert "conservation:balances-total" in ids


def test_the_pre_08_underflow_on_that_pair_is_a_witness():
    _report, cert = _certify(LEGACY_BALANCES)
    ids = {v["invariant_id"] for v in cert.violations}
    assert "overflow:no-wrap" in ids
    assert "conservation:balances-total" in ids


# --------------------------------------------------------------------------- #
# Old code: the 0.4-era low-level call syntax is a lead
# --------------------------------------------------------------------------- #

def test_a_legacy_call_value_is_a_low_level_call_lead():
    src = (
        "pragma solidity ^0.4.24;\n"
        "contract C { function f() public { if (!msg.sender.call.value(1)()) { throw; } } }\n"
    )
    names = {flag.rule for flag in scan_text(src, "C.sol", "Solidity")}
    assert "sol-low-level-call" in names


def test_a_legacy_call_gas_value_chain_is_a_lead():
    src = (
        "pragma solidity ^0.4.24;\n"
        "contract C { function f() public { msg.sender.call.gas(5000).value(1)(); } }\n"
    )
    names = {flag.rule for flag in scan_text(src, "C.sol", "Solidity")}
    assert "sol-low-level-call" in names


def test_a_modern_brace_call_is_still_a_lead():
    src = (
        "pragma solidity ^0.8.24;\n"
        "contract C { function f() public { (bool ok,) = msg.sender.call{value: 1}(\"\"); ok; } }\n"
    )
    names = {flag.rule for flag in scan_text(src, "C.sol", "Solidity")}
    assert "sol-low-level-call" in names


def test_a_plain_transfer_is_not_a_low_level_call():
    src = (
        "pragma solidity ^0.8.24;\n"
        "contract C { function f(address payable to) public { to.transfer(1); } }\n"
    )
    names = {flag.rule for flag in scan_text(src, "C.sol", "Solidity")}
    assert "sol-low-level-call" not in names


def test_a_named_return_parameter_is_in_scope():
    src = """
pragma solidity ^0.8.24;
contract V {
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = assets * 2;
        totalSupply += shares;
        balanceOf[msg.sender] += shares;
    }
}
"""
    report, _target = _synthesize(src)
    assert "deposit" in report.modelled_ops


# --------------------------------------------------------------------------- #
# A declaration is readable: a file-level constant the tree carries
# --------------------------------------------------------------------------- #

FILE_CONSTANT = """
pragma solidity ^0.8.24;
uint256 constant PRECISION = 10 ** 25;
contract V {
    uint256 public rate;
    function set(uint256 x) external { rate = x * PRECISION / 1e18; }
}
"""


def test_a_file_level_constant_is_read_from_its_declaration():
    report, target = _synthesize(FILE_CONSTANT)
    assert "set" in report.modelled_ops
    assert target.seed.get("PRECISION") == 10 ** 25


def test_a_constant_in_a_sibling_file_is_read_by_name():
    constants = "pragma solidity ^0.8.24;\nuint256 constant PRECISION = 10 ** 25;\n"
    use = """
pragma solidity ^0.8.24;
import {PRECISION} from "./Globals.sol";
contract V {
    uint256 public rate;
    function set(uint256 x) external { rate = x * PRECISION; }
}
"""
    surfaces = {}
    for text, name in ((constants, "Globals.sol"), (use, "V.sol")):
        for contract in scan_source(text, name):
            surfaces[contract.name] = contract
    target, report = synthesize(surfaces["V"], registry=surfaces)
    assert "set" in report.modelled_ops, report.unmodelled_statements
    assert target.seed.get("PRECISION") == 10 ** 25


def test_an_sstore_of_a_named_state_variable_is_a_state_write():
    """``assembly { sstore(impl, next) }`` writes the variable the source names.

    A modern proxy stores its implementation in a packed slot through assembly.
    Refusing the block left the operation unmodelled, so a proxy upgrade path was
    invisible to every strategy. The slot must be *named*: a literal slot is not
    a variable the model can map, so it stays a declared gap.
    """
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    source = """
    pragma solidity 0.8.20;
    contract Proxy {
        address public implementation;
        uint256 public fee;
        function setImpl(address next) external {
            assembly { sstore(implementation, next) }
        }
        function setFee(uint256 v) external {
            assembly { sstore(fee.slot, v) }
        }
        function literalSlot(uint256 v) external {
            assembly { sstore(0, v) }
        }
        function slotAndCall(uint256 v) external {
            assembly { sstore(0, v) call(gas(), 0, 0, 0, 0, 0, 0) }
        }
    }
    """
    surface = scan_source(source, "Proxy.sol")[0]
    target, _report = synthesize(surface)
    named = target.op_model("setImpl")
    assert named.modelled, named.unmodelled
    assert [(e.kind, e.target, e.local) for e in named.effects] == [
        ("assign", "implementation", False)]
    assert target.op_model("setFee").modelled
    # A literal slot is a slot the model cannot name, and a call in the same block
    # is state the model cannot see: both fail closed.
    assert not target.op_model("literalSlot").modelled
    assert not target.op_model("slotAndCall").modelled


def test_a_gap_names_the_identifier_it_could_not_read():
    """A count of unmodelled operations is not actionable; the cause is.

    An identifier declared outside the tree (a dependency's file-level constant)
    silently unmodels every operation that reads it. The report has to name the
    identifier, because that is what an operator fixes -- fetching the tree's
    dependencies -- and a bare count reads as a model limitation.
    """
    report, _ = _synthesize(
        """
        pragma solidity ^0.8.20;

        contract Gap {
            mapping(address => uint256) public deposits;

            function _credit(uint256 amount) internal {
                deposits[msg.sender] = deposits[msg.sender] + amount * PRECISION;
            }

            function deposit(uint256 amount) external {
                _credit(amount);
            }
        }
        """,
        "Gap",
    )
    causes = [note for note in report.notes if "root cause" in note]
    assert causes, report.notes
    assert "unknown identifier PRECISION" in causes[0], causes[0]
    assert any("fetch" in note for note in report.notes), report.notes


def test_a_state_changing_helper_called_from_an_expression_is_a_gap():
    """``p.child = helper()`` where ``helper`` changes state cannot be evaluated.

    An expression is evaluated in the caller's frame, so only a view/pure helper
    resolves there. The DAO's ``splitDAO`` writes
    ``p.splitData[0].newDAO = createNewDAO(_curator)`` and ``createNewDAO``
    returns ``new DAO(...)``; the operation read as modelled and then reverted at
    that step with "unknown function", which is the silent direction. A call in
    statement position (``x = helper();`` on its own line) is ordered and runs,
    so it stays modelled, and so does a call whose only use is the return value.
    """
    source = """
    pragma solidity 0.8.20;
    contract C {
        struct P { address child; uint256 amount; }
        P public p;
        uint256 public made;
        function bump() internal returns (address) {
            made += 1;
            return address(this);
        }
        function viewOf() internal view returns (address) { return address(this); }
        function writesFromExpression() public { p.child = bump(); }
        function writesFromStatement() public {
            address child = bump();
            p.child = child;
        }
        function writesView() public { p.child = viewOf(); }
        function returnsHelper() public returns (address) { return bump(); }
    }
    """
    surface = [c for c in scan_source(source, "C.sol") if c.name == "C"][0]
    target, _report = synthesize(surface)
    expression = target.op_model("writesFromExpression")
    assert not expression.modelled
    assert any("bump" in reason for reason in expression.unmodelled), expression.unmodelled
    assert target.op_model("writesFromStatement").modelled
    assert target.op_model("writesView").modelled
    # A value the *caller* needs is refused where it is used, so the operation
    # that only returns it stays modelled.
    assert target.op_model("returnsHelper").modelled
