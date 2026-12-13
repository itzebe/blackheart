"""Real Solidity shapes the model used to refuse, and now reads.

Four gaps, each found on live code (Across SpokePool/HubPool) and each general:

* a **multi-line base list** was parsed as zero bases, so every inherited
  function vanished from the model (``_safeTransfer``, the whole OZ surface);
* a **struct-typed parameter** was a number the certifier could not build, so
  every function taking a calldata struct was unmodelled;
* a **parenthesised ternary** was rejected by the expression parser;
* a **struct literal with a side-effecting field** (``id: next++``) was refused.

The bar is the same as everywhere else: the vulnerable shape must be modelled,
and the guarded twin must not be turned into a finding.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import parse_expression, synthesize


def _target(src: str, name: str):
    contracts = scan_source(src, "T.sol")
    registry = {c.name: c for c in contracts}
    surface = next(c for c in contracts if c.name == name)
    target, report = synthesize(surface, registry=registry)
    return target, report


# --------------------------------------------------------------------------- #
# A base declared on the next line
# --------------------------------------------------------------------------- #

MULTILINE_BASES = """
pragma solidity ^0.8.24;
abstract contract Base {
    uint256 internal total;
    function _bump(uint256 x) internal { total += x; }
}
contract Child is
    Base
{
    function add(uint256 x) external { _bump(x); }
}
"""


def test_a_multiline_base_list_is_recorded():
    surfaces = {c.name: c for c in scan_source(MULTILINE_BASES, "T.sol")}
    assert surfaces["Child"].bases == ("Base",)


def test_an_inherited_helper_is_modelled():
    target, report = _target(MULTILINE_BASES, "Child")
    assert "add" in report.modelled_ops
    model = target.op_model("add")
    assert model is not None and model.modelled
    # The inherited helper is resolved and actually runs.
    state = target.reset()
    assert target.step(state, "add", "attacker", {"x": 3})
    assert state["total"] == 3


# --------------------------------------------------------------------------- #
# A struct-typed parameter
# --------------------------------------------------------------------------- #

STRUCT_PARAM = """
pragma solidity ^0.8.24;
contract Vault {
    struct Order { address payer; uint256 amount; }
    mapping(address => uint256) public credit;
    function take(Order memory o) external { credit[o.payer] += o.amount; }
}
"""


def test_a_struct_parameter_is_expanded_into_field_inputs():
    target, report = _target(STRUCT_PARAM, "Vault")
    assert "take" in report.modelled_ops
    model = target.op_model("take")
    assert model is not None
    assert dict(model.struct_params)["o"]
    assert {"o_payer", "o_amount"} <= set(model.params)


def test_a_struct_parameter_write_lands_under_its_field_value():
    target, _ = _target(STRUCT_PARAM, "Vault")
    state = target.reset()
    ok = target.step(state, "take", "attacker",
                     {"o_payer": "0xabc", "o_amount": 7})
    assert ok
    assert state["credit"]["0xabc"] == 7


# --------------------------------------------------------------------------- #
# A parenthesised ternary
# --------------------------------------------------------------------------- #

PAREN_TERNARY = """
pragma solidity ^0.8.24;
contract C {
    uint256 public x;
    function f(bool b) external { x = b ? 2 : (x == 1 ? 1 : 0); }
}
"""


def test_a_parenthesised_ternary_parses():
    assert parse_expression("a ? 2 : (b == 1 ? 1 : 0)")[0] == "ternary"


def test_a_parenthesised_ternary_is_modelled():
    _, report = _target(PAREN_TERNARY, "C")
    assert "f" in report.modelled_ops


# --------------------------------------------------------------------------- #
# A struct local copied from a struct field
# --------------------------------------------------------------------------- #

STRUCT_PROJECTION = """
pragma solidity ^0.8.24;
contract C {
    struct Inner { uint256 v; }
    struct Outer { Inner inner; }
    mapping(uint256 => uint256) public m;
    function f(Outer memory o) external { Inner memory i = o.inner; m[1] += i.v; }
}
"""


def test_a_struct_field_copied_into_a_local_is_modelled():
    _, report = _target(STRUCT_PROJECTION, "C")
    assert "f" in report.modelled_ops


# --------------------------------------------------------------------------- #
# A struct literal whose field increments a counter
# --------------------------------------------------------------------------- #

LITERAL_SIDE_EFFECT = """
pragma solidity ^0.8.24;
contract C {
    struct P { uint256 id; uint256 amt; }
    uint256 public next;
    mapping(uint256 => uint256) public rec;
    function f(uint256 a) external {
        P memory p = P({id: next++, amt: a});
        rec[p.id] = p.amt;
    }
}
"""


def test_a_struct_literal_post_increment_uses_the_old_value_and_counts():
    target, report = _target(LITERAL_SIDE_EFFECT, "C")
    assert "f" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "f", "attacker", {"a": 5})
    assert state["next"] == 1
    assert state["rec"][0] == 5


# --------------------------------------------------------------------------- #
# abi.decode of a declared struct: the caller chose the bytes
# --------------------------------------------------------------------------- #

FILE_LEVEL_STRUCT = """
pragma solidity ^0.8.24;
struct Filler { uint256 chainId; address who; }
contract C {
    uint256 public seen;
    function take(bytes calldata data) external {
        Filler memory f = abi.decode(data, (Filler));
        seen = f.chainId;
    }
}
"""


def test_a_file_level_struct_is_scanned_and_indexed():
    contracts = scan_source(FILE_LEVEL_STRUCT, "T.sol")
    assert dict(contracts[0].file_structs)["Filler"]


def test_a_decoded_struct_becomes_one_actor_input_per_field():
    target, report = _target(FILE_LEVEL_STRUCT, "C")
    assert "take" in report.modelled_ops
    model = target.op_model("take")
    key = next(p for p in model.opaques if p.endswith("chainId"))
    params = {p: 0 for p in model.opaques}
    params[key] = 9
    state = target.reset()
    assert target.step(state, "take", "attacker", params)
    assert state["seen"] == 9


NESTED_DECODE = """
pragma solidity ^0.8.24;
contract C {
    struct Inner { uint256 v; }
    struct Outer { Inner inner; uint256 n; }
    uint256 public out;
    function take(bytes calldata d) external {
        Outer memory o = abi.decode(d, (Outer));
        out = o.inner.v + o.n;
    }
}
"""


def test_a_nested_struct_decodes_with_its_own_layout():
    target, report = _target(NESTED_DECODE, "C")
    assert "take" in report.modelled_ops
    model = target.op_model("take")
    inner = next(p for p in model.opaques if p.endswith("inner_v"))
    outer = next(p for p in model.opaques if p.endswith("_n"))
    params = {p: 0 for p in model.opaques}
    params[inner] = 4
    params[outer] = 6
    state = target.reset()
    assert target.step(state, "take", "attacker", params)
    assert state["out"] == 10


def test_an_undecodable_array_field_refuses_the_decode():
    source = """
    pragma solidity ^0.8.24;
    contract C {
        struct Bag { uint256[] items; }
        uint256 public seen;
        function take(bytes calldata d) external {
            Bag memory b = abi.decode(d, (Bag));
            seen = b.items.length;
        }
    }
    """
    _, report = _target(source, "C")
    assert "take" not in report.modelled_ops


# --------------------------------------------------------------------------- #
# A comparison whose right side is a call is a guard, not a call on the left
# --------------------------------------------------------------------------- #

GUARD_COMPARISON = """
pragma solidity ^0.8.24;
interface IG { function exec() external view returns (address); }
contract C {
    IG public gateway;
    uint256 public x;
    function f() external {
        if (msg.sender != gateway.exec()) revert();
        x = 1;
    }
}
"""


def test_a_comparison_against_a_call_is_not_parsed_as_a_call_on_the_left():
    target, report = _target(GUARD_COMPARISON, "C")
    assert "f" in report.modelled_ops
    model = target.op_model("f")
    assert not any(" " in call.receiver for call in model.calls)
    reverted = [e for e in model.effects if e.kind == "revert"]
    assert reverted, "the guard must survive as a revert condition"
    assert reverted[0].condition[0] == "bin"
    assert reverted[0].condition[1] == "!="
