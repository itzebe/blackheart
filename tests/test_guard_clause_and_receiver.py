"""Three cross-contract modelling fixes, each with a guarded twin.

1. **Guard clause** -- ``if (cond) { ...; return; } throw;``: the trailing
   ``throw`` is the implicit ``else`` and must be conditional on ``!cond``. It
   used to be applied unconditionally, so a function written this way always
   reverted (``TokenCreation.createTokenProxy``).
2. **State-held receiver** -- a call through a struct-member address the live
   state holds (``slot.target.ping()``) runs that contract, resolved from the
   value, never guessed.
3. **msg.value to a legacy callee** -- a pre-0.5 callee reads ``msg.value``
   without ``payable``; a call that carries ether must bind it.
"""
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import apply_seed, synthesize
from blackheart.toolchain.enforce import self_test_authority


def _contracts(src: str):
    return {c.name: c for c in scan_source(src, "T.sol")}


def _compose(src: str, roots: tuple[str, ...]):
    contracts = _contracts(src)
    with self_test_authority("p"):
        return build_protocol(contracts, infer_links=True, name="P", roots=roots)[0]


GUARD_CLAUSE = """
contract G {
    uint256 public x;
    function f(bool ok) external {
        if (ok) { x = 1; return; }
        throw;
    }
}
"""


def test_a_trailing_throw_after_a_returning_if_is_the_implicit_else():
    contracts = _contracts(GUARD_CLAUSE)
    target, _ = synthesize(contracts["G"], registry=contracts)
    model = target.op_model("f")
    assert model.modelled
    # ok=True: the body runs and returns; the trailing throw must not fire.
    taken = target.reset()
    assert target.apply_ordered(taken, model, "attacker", {"ok": True})
    assert taken["x"] == 1
    # ok=False: the body is skipped and the trailing throw reverts.
    skipped = target.reset()
    assert not target.apply_ordered(skipped, model, "attacker", {"ok": False})
    assert skipped["x"] == 0


DYNAMIC_RECEIVER = """
contract B {
    uint256 public n;
    function ping() external returns (uint256) { n += 1; return n; }
}
contract A {
    struct Slot { B target; }
    Slot public slot;
    function setTarget(address x) external { slot.target = B(x); }
    function ping() external { slot.target.ping(); }
}
"""


def test_a_receiver_held_in_a_struct_member_resolves_to_that_contract():
    target = _compose(DYNAMIC_RECEIVER, ("A", "B"))
    state = target.reset()
    apply_seed(state["A"], {"slot.target": "B"})
    target.step(state, "A.ping", "attacker", {})
    assert target.last_outcome == "COMPLETED", target.unmodelled_calls
    assert state["B"]["n"] == 1


VALUE_CALL = """
contract Callee {
    uint256 public seen;
    function take() external { seen = msg.value; }
}
contract Caller {
    Callee public c;
    function pay(uint256 v) external { c.take.value(v)(); }
}
"""


def test_a_call_that_carries_ether_binds_msg_value_in_a_legacy_callee():
    target = _compose(VALUE_CALL, ("Caller", "Callee"))
    state = target.reset()
    apply_seed(state["Caller"], {"c": "Callee", "__balance__": 100})
    target.step(state, "Caller.pay", "attacker", {"v": 7})
    assert target.last_outcome == "COMPLETED", target.unmodelled_calls
    assert state["Callee"]["seen"] == 7


VALUE_ONLY = """
contract Sink {
    uint256 public n;
    function bump() external { n += 1; }
}
contract Src {
    Sink public sink;
    function pay(uint256 v) external { sink.call.value(v)(); }
}
"""


def test_a_value_only_low_level_call_is_a_payment_not_a_callee_function():
    # ``sink.call.value(v)()`` sends ether and runs only Sink's ether intake.
    # It must not be resolved as the non-existent ``Sink.call`` (a gap that
    # blocked the DAO's ``extraBalance.call.value(...)()``).
    target = _compose(VALUE_ONLY, ("Src", "Sink"))
    state = target.reset()
    apply_seed(state["Src"], {"sink": "Sink", "__balance__": 100})
    target.step(state, "Src.pay", "attacker", {"v": 5})
    assert target.last_outcome == "COMPLETED", target.unmodelled_calls
    assert state["Sink"]["n"] == 0


ETHER_BALANCE = """
contract Bank {
    function deposit() external payable {}
}
contract Holder {
    uint256 public x;
    Bank public bank;
    function read() external { x = bank.balance; }
}
"""


def test_a_contract_typed_state_vars_balance_reads_its_ether():
    # ``bank.balance`` reads the composed contract's ether, not the caller's
    # own slot (the DAO's ``rewardAccount.balance`` was a gap).
    target = _compose(ETHER_BALANCE, ("Holder", "Bank"))
    state = target.reset()
    apply_seed(state["Holder"], {"bank": "Bank"})
    state["Bank"]["__balance__"] = 42
    target.step(state, "Holder.read", "attacker", {})
    assert target.last_outcome == "COMPLETED", target.unmodelled_calls
    assert state["Holder"]["x"] == 42
