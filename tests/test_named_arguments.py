"""Three modern-Solidity constructs, each with the failure it must not cause.

The measured gap this closes is concrete: on `whitechain-labs/bridge-contracts`
(`Bridge`, 20 external functions) the model covered 6 before and 10 after, and
the constructs below were what blocked the rest.

* a **named-argument call** (`f({a: x, b: y})`) names the callee's parameters, so
  its order is the declaration's, not the written one;
* a **modifier invocation with arguments** (`nonZeroAddress(relayer)`) must bind
  the modifier's own parameter names, or its guard reads an unknown identifier;
* **SafeERC20** (`token.safeTransfer(to, value)`) is the ERC-20 transfer with a
  revert-on-false, so it moves the same value the model already tracks.

Every one of them is fail-closed: a call whose order cannot be derived leaves the
operation unmodelled and says why, and a mis-parsed invocation is not guessed at.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _synthesize(source: str, name: str = ""):
    surfaces = scan_source(source, "T.sol")
    registry = {surface.name: surface for surface in surfaces}
    if name:
        surface = registry[name]
    else:
        surface = next(s for s in surfaces if s.kind != "interface")
    return synthesize(surface, registry=registry)


VULNERABLE = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        _payout({ amount: amount, to: msg.sender });
    }

    function _payout(address to, uint256 amount) internal {
        balanceOf[to] -= amount;
    }
}
"""

GUARDED = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function withdraw(uint256 amount) external {
        _payout({ amount: amount, to: msg.sender });
    }

    function _payout(address to, uint256 amount) internal {
        balanceOf[to] -= amount;
        totalSupply -= amount;
    }
}
"""


def test_a_named_argument_call_is_read_in_the_callee_order():
    target, report = _synthesize(VULNERABLE)
    assert "withdraw" in report.modelled_ops
    op = target.op_model("withdraw")
    assert op is not None
    call = next(c for c in op.calls if c.op == "_payout")
    # Written `{amount, to}`, declared `(address to, uint256 amount)`.
    assert call.args == (("sender",), ("id", "amount"))


def test_the_named_argument_pair_is_a_guarded_twin():
    """The same call, one line different: the model must find one and not the other."""
    vulnerable, report = _synthesize(VULNERABLE)
    assert "withdraw" in report.modelled_ops
    assert "withdraw" in vulnerable.op_model("withdraw").name

    guarded, guarded_report = _synthesize(GUARDED)
    assert "withdraw" in guarded_report.modelled_ops

    from blackheart.discovery.certify import certify_exhaustive

    vulnerable_result = certify_exhaustive(vulnerable, max_depth=2, max_states=20000)
    guarded_result = certify_exhaustive(guarded, max_depth=2, max_states=20000)
    assert vulnerable_result.witness, (
        "a payout that debits no supply must break conservation")
    assert vulnerable_result.invariant_id.startswith("conservation")
    assert not guarded_result.witness, (
        "the guarded twin must not produce a counterexample")


def test_a_modifier_argument_is_bound_to_the_invocation():
    source = """
contract Gated {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    modifier nonZeroAddress(address addr) {
        require(addr != address(0), "zero");
        _;
    }

    function credit(address to, uint256 amount) external nonZeroAddress(to) {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}
"""
    target, report = _synthesize(source)
    assert "credit" in report.modelled_ops
    op = target.op_model("credit")
    assert op is not None
    guard = " ".join(op.guard_text)
    # The modifier's own parameter name must not survive the binding.
    assert "addr !=" not in guard, guard
    assert "to != address(0)" in guard, guard


def test_an_inherited_modifier_argument_is_bound_too():
    """`onlyRole(X)` is declared on a base contract; the binding must follow it."""
    source = """
contract Access {
    modifier onlyRole(bytes32 role) {
        _checkRole(role);
        _;
    }
    function _checkRole(bytes32 role) internal view virtual {}
}

contract Gated is Access {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    bytes32 public constant MINTER = keccak256("MINTER");

    function mint(address to, uint256 amount) external onlyRole(MINTER) {
        balanceOf[to] += amount;
        totalSupply += amount;
    }
}
"""
    surfaces = scan_source(source, "T.sol")
    registry = {surface.name: surface for surface in surfaces}
    gated = registry["Gated"]
    target, report = synthesize(gated, registry=registry)
    op = target.op_model("mint")
    assert op is not None
    call = next(c for c in op.calls if c.op == "_checkRole")
    # The modifier body reads `role`; the invocation supplies MINTER.
    assert call.args == (("id", "MINTER"),)


def test_safe_transfer_is_the_token_transfer_it_wraps():
    source = """
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract Payer {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    IERC20 public token;

    function pay(address to, uint256 amount) external {
        token.safeTransfer({ to: to, value: amount });
        balanceOf[msg.sender] -= amount;
    }
}
"""
    target, report = _synthesize(source)
    assert "pay" in report.modelled_ops
    op = target.op_model("pay")
    assert op is not None
    call = next(c for c in op.calls if c.op == "transfer")
    assert call.args == (("id", "to"), ("id", "amount"))


def test_an_unresolvable_named_argument_call_is_unmodelled_and_named():
    source = """
contract Opaque {
    mapping(address => uint256) public balanceOf;
    function f(address to, uint256 amount) external {
        unknownLibrary.doThing({ to: to, amount: amount });
        balanceOf[to] = amount;
    }
}
"""
    target, report = _synthesize(source)
    assert "f" in report.unmodelled_ops
    assert target.op_model("f") is not None
    assert target.op_model("f").modelled is False


def test_a_mismatched_named_argument_call_is_refused_not_guessed():
    source = """
contract Mismatch {
    mapping(address => uint256) public balanceOf;
    function pay(address to, uint256 amount) internal { balanceOf[to] += amount; }
    function f(address to, uint256 amount) external {
        pay({ to: to, wrong: amount });
    }
}
"""
    _target, report = _synthesize(source)
    assert "f" in report.unmodelled_ops
    assert any("do not match the declared parameters" in note for note in report.notes)


def test_a_named_argument_block_never_becomes_a_struct_literal():
    """`Foo({a: 1})` is a value, not a call: the rewrite must leave it alone."""
    source = """
contract S {
    struct P { uint256 a; uint256 b; }
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function f() external {
        P memory p = P({ a: 1, b: 2 });
        balanceOf[msg.sender] += p.a;
        totalSupply += p.a;
    }
}
"""
    _target, report = _synthesize(source)
    assert "f" in report.modelled_ops


def test_an_unresolvable_privilege_guard_blocks_rather_than_passes():
    """A guard the model cannot evaluate must never read as satisfied.

    This is the false-positive that matters most: if an unmodelled `hasRole`
    became a declared input, an unprivileged actor could mint. The guard is a
    call whose outcome is unknown, and the certifier must find no witness.
    """
    source = """
contract Auth {
    mapping(bytes32 => mapping(address => bool)) internal roles;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    bytes32 constant ROLE = 0x01;

    function hasRole(bytes32 role, address account) public view returns (bool) {
        assembly { let x := 1 }
        return roles[role][account];
    }

    function mint(uint256 amount) external {
        require(hasRole(ROLE, msg.sender), "no");
        balanceOf[msg.sender] += amount;
    }
}
"""
    from blackheart.discovery.certify import certify_exhaustive

    target, _report = _synthesize(source, "Auth")
    result = certify_exhaustive(target, max_depth=2, max_states=20000)
    assert not result.witness, (
        "an unmodelled privilege guard must block the operation, not become an "
        "input the attacker can satisfy")


def test_a_safe_erc20_named_call_whose_library_is_in_the_tree_is_the_token_transfer():
    """SafeERC20's own declaration names the amount `value` and takes the token
    first, so no declared parameter list equals the written names. The alias's
    names are the call's order, and the wrapper is the token's `transferFrom`."""
    source = """
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

library SafeERC20 {
    function safeTransferFrom(IERC20 token, address from, address to, uint256 value) internal {
        token.transferFrom(from, to, value);
    }
}

contract Puller {
    using SafeERC20 for IERC20;

    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    address public sink;

    function pull(uint256 amount, address stablecoin) external {
        IERC20(stablecoin).safeTransferFrom({ from: msg.sender, to: sink, value: amount });
        balanceOf[msg.sender] += amount;
    }
}
"""
    target, report = _synthesize(source, "Puller")
    assert "pull" in report.modelled_ops, report.notes
    op = target.op_model("pull")
    assert op is not None and op.modelled
    call = next(c for c in op.calls if c.op == "transferFrom")
    assert call.args == (("sender",), ("id", "sink"), ("id", "amount")), call.args


def test_a_bytes_cast_of_a_fresh_value_is_modelled():
    """`string(new bytes(0))` is an empty-bytes argument, not an unknown call."""
    source = """
contract Burner {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function burnTo(address dst, uint256 amount) external {
        bridge(amount, address(0), string(new bytes(0)), 0);
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }

    function bridge(uint256 amount, address ethDestination, string memory otherDestination, uint256 chainId)
        public
    {
        if (chainId == 0 && ethDestination != address(0)) revert();
    }
}
"""
    _target, report = _synthesize(source)
    assert "burnTo" in report.modelled_ops, report.notes
