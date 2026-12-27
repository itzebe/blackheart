"""Array parameters, local arrays and bounded loops in the synthesiser.

These are the constructs that made real contracts (Compound's ``enterMarkets``,
``claimComp``) unmodelled: an array parameter was flattened to a scalar, so
``users[i]`` and ``users.length`` could not be read; a local ``new T[](n)`` had
no frame; and a loop over a runtime length was refused. Each is now modelled
with a sound bound -- a loop is unrolled only when its bound is provably within
the model's array bound, and a bound it cannot cap stays unmodelled rather than
being silently unrolled short.
"""
from blackheart.ingest.solidity import FunctionSurface, scan_source
from blackheart.ingest.synthesize import interpret, synthesize


def _target(src: str):
    contracts = {c.name: c for c in scan_source(src, "T.sol")}
    name = next(iter(contracts))
    target, report = synthesize(contracts[name], registry=contracts)
    return target, report


def _loop_function(body: str):
    return FunctionSurface(contract="C", name="f", signature="f()",
                           visibility="external", mutability="nonpayable",
                           modifiers=(), params=(), body=body, line=1)


ARRAY_LOOP = """
contract Tag {
    mapping(address => uint256) public balances;
    function tag(address[] calldata users) external {
        for (uint256 i = 0; i < users.length; i++) { balances[users[i]] = 1; }
    }
}
"""


def test_an_array_parameter_is_a_bounded_list_not_a_scalar():
    target, _ = _target(ARRAY_LOOP)
    domain = {op.name: op.param_domain for op in target.ops()}["tag"]
    assert domain["users"] == [[], ["attacker"], ["attacker", "victim"]]


def test_a_loop_over_an_array_parameter_is_modelled_and_exact():
    target, _ = _target(ARRAY_LOOP)
    model = target.op_model("tag")
    assert model.modelled
    state = target.reset()
    assert target.apply_ordered(state, model, "attacker",
                                {"users": ["attacker", "victim"]})
    assert state["balances"] == {"attacker": 1, "victim": 1}
    # An empty array runs the loop zero times.
    empty = target.reset()
    assert target.apply_ordered(empty, model, "attacker", {"users": []})
    assert empty["balances"] == {}


LOCAL_ARRAY = """
contract Fill {
    mapping(address => uint256) public balances;
    function fill(uint256 n) external {
        uint256[] memory r = new uint256[](n);
        for (uint256 i = 0; i < n; i++) { r[i] = i + 1; }
        balances[msg.sender] = r[0];
    }
}
"""


def test_a_local_array_is_modelled_in_the_frame():
    target, _ = _target(LOCAL_ARRAY)
    model = target.op_model("fill")
    assert model.modelled
    state = target.reset()
    assert target.apply_ordered(state, model, "attacker", {"n": 2})
    assert state["balances"] == {"attacker": 1}


def test_a_local_array_bound_caps_the_parameter_domain():
    """``n`` sizes the array and the loop, so its domain is capped to the array
    bound: the model never requests an array larger than it holds."""
    target, _ = _target(LOCAL_ARRAY)
    domain = {op.name: op.param_domain for op in target.ops()}["fill"]
    assert domain["n"] == [0, 1, 2]
    assert target.op_model("fill").bounded_params == frozenset({"n"})


def test_a_loop_bounded_by_a_state_variable_is_unrolled_guarded_and_recorded():
    """A bound the model cannot cap is unrolled as guarded iterations -- the
    count is the bound's own value at run time -- and the bound is named in the
    notes so a long loop is never read as complete."""
    notes: list[str] = []
    model = interpret(_loop_function(
        "for (uint i = 0; i < total; i++) { balances[msg.sender] += 1; }"), "owner",
        loop_notes=notes)
    assert model.modelled
    assert any("loop bound `total`" in note for note in notes), notes


CAST_LOCAL_IN_LOOP = """
contract Walk {
    mapping(address => uint256) public hits;
    function walk(address[] calldata who) external {
        for (uint256 i = 0; i < who.length; i++) {
            Walk self = Walk(who[i]);
            self.bump();
        }
    }
    function bump() external { hits[msg.sender] += 1; }
}
"""


def test_a_cast_local_redeclared_each_iteration_does_not_leak_its_alias():
    """The contract-cast local ``self`` is re-declared every unrolled iteration.
    A stale alias from the previous iteration used to rewrite the declaration
    itself (``self`` -> ``who[0]``), corrupting it; the alias is reset first."""
    target, _ = _target(CAST_LOCAL_IN_LOOP)
    model = target.op_model("walk")
    assert model.modelled
    assert not any("who[" in statement and "=" in statement
                   for statement in model.unmodelled)
