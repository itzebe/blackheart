"""Acceptance bar: two silent wrong models on real code are wrong no more.

Both defects came from the same place -- a name used as a key -- and both are
worse than a gap, because a gap is reported and a wrong model is believed.

1. **An inherited overload.** Cream declares ``Exponential`` as a *contract* (a
   base, not a library) with four ``add_`` overloads, and ``TokenErrorReporter``
   adds a fifth carrying an error message. ``OpModel`` is keyed by name, so the
   last one won and ``add_(uint256,uint256)`` executed the body of
   ``add_(uint256,uint256,string)``: a different value, silently. A merged
   *library* helper was already renamed to its signature suffix; an inherited
   one was not.

2. **A name declared twice in one tree.** Cream ships a 13-function
   ``Exponential`` inside ``PriceOracle/v1PriceOracle.sol`` beside the real
   49-function ``Exponential.sol``. A registry that let the last file win
   modelled the stub, so the money market's arithmetic resolved to nothing and
   ``CToken`` read 17 of 52 functions unmodelled.

The measurement that follows: Cream's concrete money-market contracts model
every operation, and a guarded twin still never fires.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source, tree_registry
from blackheart.ingest.synthesize import synthesize

BASE_WITH_OVERLOADS = """
pragma solidity 0.8.20;

contract Arithmetic {
    function add_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b;
    }
    function add_(uint256 a, uint256 b, string memory why) internal pure returns (uint256) {
        require(b < 1000, why);
        return a + b + 1;
    }
    function sub_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a - b;
    }
}

contract Market is Arithmetic {
    uint256 public total;

    function accrue(uint256 amount) external {
        total = add_(total, amount);
    }
}
"""

STRUCT_OVERLOADS = """
pragma solidity 0.8.20;

contract Exp {
    struct Exp { uint256 mantissa; }
    struct Double { uint256 mantissa; }

    uint256 internal constant expScale = 1e18;

    function mul_(Exp memory a, uint256 b) internal pure returns (Exp memory) {
        return Exp({mantissa: a.mantissa * b / expScale});
    }
    function mul_(Double memory a, uint256 b) internal pure returns (Double memory) {
        return Double({mantissa: a.mantissa * b});
    }
    function truncate(Exp memory a) internal pure returns (uint256) {
        return a.mantissa;
    }
    function truncate(Double memory a) internal pure returns (uint256) {
        return a.mantissa * 2;
    }
}

contract Vault is Exp {
    uint256 public rate = 3e18;
    uint256 public scaled;

    function accrue(uint256 blockDelta) external {
        scaled = truncate(mul_(Exp({mantissa: rate}), blockDelta));
    }
}
"""

REAL_EXPONENTIAL = """
pragma solidity 0.8.20;

contract Exponential {
    function scale(uint256 a) internal pure returns (uint256) {
        return a * 2;
    }
    function add_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b;
    }
    function sub_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a - b;
    }
    function mul_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a * b;
    }
}
"""

# The stub a real tree really carried: the same name, fewer bodies, and a
# different answer, so modelling it is visible in the value.
STUB_EXPONENTIAL = """
pragma solidity 0.8.20;

contract Exponential {
    function scale(uint256 a) internal pure returns (uint256) {
        return a * 2;
    }
    function add_(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b + 100;
    }
}
"""

CONSUMER = """
pragma solidity 0.8.20;

contract Market is Exponential {
    uint256 public total;

    function accrue(uint256 amount) external {
        total = add_(total, amount);
    }
}
"""


def _surfaces(src: str, path: str = "Market.sol"):
    return scan_source(src, path)


def test_an_inherited_overload_keeps_its_own_body():
    """``add_(total, amount)`` is the two-argument addition, not the guarded one."""
    surfaces = {c.name: c for c in _surfaces(BASE_WITH_OVERLOADS)}
    target, report = synthesize(surfaces["Market"], registry=surfaces)
    assert "accrue" in report.modelled_ops, report.unmodelled_statements

    helpers = getattr(target, "_helpers", {}) or {}
    assert "add___uint256_uint256" in helpers
    assert "add___uint256_uint256_string" in helpers
    assert all(model.modelled for model in helpers.values())

    state = target.reset()
    assert target.step(state, "accrue", "attacker", {"amount": 7})
    # The guarded overload returns a + b + 1; the plain one returns a + b.
    assert state["total"] == 7


def test_an_overload_with_an_extra_parameter_is_not_offered_to_a_two_arg_call():
    """The three-argument body is unreachable from a two-argument call site."""
    surfaces = {c.name: c for c in _surfaces(BASE_WITH_OVERLOADS)}
    target, _report = synthesize(surfaces["Market"], registry=surfaces)
    models = {m.name: m for m in target.op_models()}
    helpers = getattr(target, "_helpers", {}) or {}
    plain = helpers["add___uint256_uint256"]
    assert len(plain.params) == 2
    assert len(helpers["add___uint256_uint256_string"].params) == 3
    assert models["accrue"].modelled


def test_two_struct_overloads_are_told_apart_by_their_struct():
    """``Exp`` and ``Double`` share arity and shape; only the struct differs.

    Both are structs, and before the struct table reached the overload selector
    both read as the ``address`` family, so the call was ambiguous and stayed a
    gap. ``truncate`` doubles a ``Double`` and passes an ``Exp`` through, so the
    value says which body ran.
    """
    surfaces = {c.name: c for c in _surfaces(STRUCT_OVERLOADS)}
    target, report = synthesize(surfaces["Vault"], registry=surfaces)
    assert "accrue" in report.modelled_ops, report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "accrue", "attacker", {"blockDelta": 2})
    # Exp: 3e18 * 2 / 1e18 = 6, and truncate(Exp) passes the mantissa through.
    # The Double path would have skipped the division and then doubled: 12.
    assert state["scaled"] == 6


def test_a_tree_that_declares_one_name_twice_models_the_one_with_the_bodies():
    """The stub is not allowed to win because its file was scanned last."""
    stub = _surfaces(STUB_EXPONENTIAL, "PriceOracle/v1PriceOracle.sol")
    real = _surfaces(REAL_EXPONENTIAL, "Exponential.sol")
    consumer = _surfaces(CONSUMER, "Market.sol")

    # File order is what used to decide it: the stub sorts last, so it won.
    registry = tree_registry([*consumer, *real, *stub])
    assert registry["Exponential"].path == "Exponential.sol"
    assert len(registry["Exponential"].functions) == len(
        scan_source(REAL_EXPONENTIAL, "Exponential.sol")[0].functions)

    target, report = synthesize(registry["Market"], registry=registry)
    assert "accrue" in report.modelled_ops, report.unmodelled_statements
    state = target.reset()
    assert target.step(state, "accrue", "attacker", {"amount": 5})
    assert state["total"] == 5  # the stub's body would have returned 105


def test_the_profiler_reads_the_real_surface_too():
    """``model-gaps`` and the synthesiser share one registry rule."""
    from blackheart.ingest import model_gap

    registry = model_gap._scan_registry(
        {"PriceOracle/v1PriceOracle.sol": STUB_EXPONENTIAL,
         "Exponential.sol": REAL_EXPONENTIAL})
    assert registry["Exponential"].path == "Exponential.sol"


# A tuple target that is a struct path -- Compound's own
# ``(oErr, vars.cTokenBalance, ...) = asset.getAccountSnapshot(account)``.
TUPLE_STRUCT_TARGET = """
pragma solidity 0.8.20;

interface ILens {
    function markets(address cToken) external view returns (bool, uint256);
}

contract Market {
    struct Vars { uint256 balance; uint256 borrow; }
    Vars vars;
    ILens lens;
    uint256 public total;
    bool public listed;

    function snapshot() external {
        (bool isListed, uint256 balance) = ILens(lens).markets(address(this));
        vars.balance = balance;
        listed = isListed;
        total += vars.balance;
    }
}
"""


def test_a_tuple_target_that_is_a_struct_path_is_modelled():
    """The values are declared inputs, and the write lands on the struct field."""
    surfaces = {c.name: c for c in _surfaces(TUPLE_STRUCT_TARGET)}
    target, report = synthesize(surfaces["Market"], registry=surfaces)
    assert "snapshot" in report.modelled_ops, report.unmodelled_statements

    op = next(model for model in target.op_models() if model.name == "snapshot")
    assert op.opaques == ("__opaque_value_isListed", "__opaque_value_balance"), op.opaques
    domains = dict(op.opaque_domains)
    assert all(len(domains[key]) > 1 for key in op.opaques)
    balance_key = next(key for key in op.opaques if "balance" in key)
    state = target.reset()
    assert target.step(state, "snapshot", "attacker",
                       {"__opaque_value_isListed": 1,
                        balance_key: 7})
    # The write landed on the struct field the path names, and ``total`` is
    # exactly that field -- not a zero the model assumed.
    assert state["vars.balance"] == 7
    assert state["total"] == 7
    assert state["listed"] == 1
