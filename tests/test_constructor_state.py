"""The deployed state is what the constructor wrote, not the declaration alone.

The model never runs a constructor, so before this a slot the constructor filled
sat at zero: a call through a created contract resolved to nothing (the silent
direction), a literal threshold guard reverted, and a parameter the deployment
chose could only ever be zero. Each is now read from the source and classified
-- created, literal, parameter, authority, unread -- and only the first three
reach the state.
"""
from __future__ import annotations

from pathlib import Path

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.source_model import derive_model_target
from blackheart.ingest.synthesize import _constructor_state, synthesize
from blackheart.toolchain.enforce import self_test_authority

HERE = Path(__file__).parent / "fixtures" / "constructor_state"
SOURCE = (HERE / "Factory.sol").read_text()


def _surface(name: str):
    return next(c for c in scan_source(SOURCE, "Factory.sol") if c.name == name)


def _composed():
    with self_test_authority("constructor-state"):
        return derive_model_target(str(HERE), contract="Factory").target


def test_the_scanner_sees_a_modern_constructor():
    """``constructor()`` is a keyword: without it a 0.5+ constructor is invisible."""
    factory = _surface("Factory")
    ctor = [f for f in factory.functions if f.is_constructor]
    assert [f.name for f in ctor] == ["constructor"]
    assert "deadline = _deadline" in ctor[0].body


def test_each_constructor_assignment_is_classified():
    state = _constructor_state(_surface("Factory"))
    assert state.created == {"ledger": "Ledger"}
    assert state.params == {"fee": "_fee", "deadline": "_deadline"}
    assert state.authorities == ("owner",)
    assert state.unread == ("unreadable = block.number * 2",)


def test_a_call_through_a_created_contract_resolves():
    """``ledger.credit(...)`` moves the created contract's own state."""
    target = _composed()
    assert target.targets["Factory"].seed["ledger"] == "__new__Ledger@Factory:ledger"
    state = target.reset()
    target.step(state, "Factory.deposit", "attacker", {"amount": 2})
    assert state["Ledger@Factory:ledger"]["balances"] == {"attacker": 2}
    assert state["Ledger@Factory:ledger"]["total"] == 2


def test_a_constructor_parameter_is_a_deployment_input_the_search_chooses():
    """The deadline is never assumed: both sides of its guard are reachable."""
    target = _composed()
    spec = next(o for o in target.ops() if o.name == "Factory.settle")
    assert "__deploy__deadline" in spec.param_domain
    # The guard lives in a helper (``isOpen()``); the deployment value still
    # reaches it, and it is a fact about the deployment, so it persists.
    open_state = target.reset()
    target.step(open_state, "Factory.settle", "attacker",
                {"__block_timestamp__": 1, "__deploy__deadline": 2592001})
    assert open_state["Factory"]["deadline"] == 2592001
    assert open_state["Factory"]["fee"] == 0
    closed_state = target.reset()
    target.step(closed_state, "Factory.settle", "attacker",
                {"__block_timestamp__": 31536001, "__deploy__deadline": 1})
    assert closed_state["Factory"]["deadline"] == 0  # the guard reverted the write


def test_an_authority_slot_is_never_seeded():
    """A guessed deployment value must not hand an unprivileged actor a privilege."""
    target = _composed()
    assert "owner" not in target.targets["Factory"].seed
    state = target.reset()
    assert state["Factory"]["owner"] != "attacker"
    target.step(state, "Factory.setOwner", "attacker", {"next": "attacker"})
    assert state["Factory"]["owner"] == "attacker"


def test_an_unread_constructor_assignment_is_a_named_gap():
    _, report = synthesize(_surface("Factory"))
    gap = [n for n in report.notes if "cannot evaluate" in n]
    assert gap and "unreadable = block.number * 2" in gap[0]
    assert "owner" in " ".join(n for n in report.notes if "authority" in n)


def test_the_composed_model_composes_the_created_contract():
    """A composed tree seeds the created type and names the dependency it keeps."""
    target = _composed()
    assert "Ledger" in target.targets
    _, report = synthesize(_surface("Factory"))
    assert any("this model does not compose" in n and "ledger = new Ledger" in n
               for n in report.notes)
