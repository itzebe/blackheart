"""A tuple storage-pointer target binds a slot, not a value (Euler's module storage).

Euler's modules obtain their storage from a separate ``Storage`` contract through
a helper that returns *storage pointers*::

    (, AssetStorage storage assetStorage,,) = CALLER();
    assetStorage.users[account].balance += amount;
    assetStorage.totalBalances += amount;

The single form ``X storage y = expr`` already aliased ``y`` to the namespaced
slot ``__ns_X`` (OZ v5's ``$``). The *tuple* form fell back to an opaque local, so
``assetStorage.users[a].balance`` was an opaque read and the operation moved
nothing. It now aliases the tuple's storage-pointer target the same way, so the
writes land in real ``__ns_AssetStorage`` state (seeded on reset), not nowhere.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

_SOURCE = """
pragma solidity 0.8.20;
contract Mod {
    struct UserAsset { uint112 balance; }
    struct AssetStorage { uint112 totalBalances; mapping(address => UserAsset) users; }
    mapping(uint => AssetStorage) assets;
    function CALLER() internal view returns (uint, AssetStorage storage, AssetStorage storage, AssetStorage storage) {
        return (0, assets[0], assets[0], assets[0]);
    }
    function deposit(address account, uint112 amount) external {
        (, AssetStorage storage assetStorage,,) = CALLER();
        assetStorage.users[account].balance += amount;
        assetStorage.totalBalances += amount;
    }
}
"""


def _target():
    surfaces = {c.name: c for c in scan_source(_SOURCE, "M.sol")}
    target, _report = synthesize(surfaces["Mod"], registry=surfaces)
    return target


def test_the_tuple_storage_pointer_aliases_to_its_namespace():
    target = _target()
    deposit = target.op_model("deposit")
    assert deposit.modelled
    # Both writes are on the namespaced slot, not an opaque local.
    targets = {e.target for e in deposit.effects if e.kind == "add"}
    assert "__ns_AssetStorage" in targets
    assert "__ns_AssetStorage.totalBalances" in targets


def test_the_namespace_is_seeded_from_the_struct_fields():
    assert _target().reset().get("__ns_AssetStorage") == {"totalBalances": 0, "users": {}}


def test_a_write_through_the_pointer_lands_in_real_state():
    target = _target()
    deposit = target.op_model("deposit")
    state = target.reset()
    assert target.apply_ordered(state, deposit, "attacker",
                                {"account": "attacker", "amount": 5}, frame_out={}) is True
    assert state["__ns_AssetStorage"]["users"]["attacker"]["balance"] == 5
    # One slot, one spelling: the total is a member of the same namespace, so it
    # lands beside the ledger. Writing it as a flat dotted key created a second
    # copy the readers of the struct never saw.
    assert state["__ns_AssetStorage"]["totalBalances"] == 5
    assert "__ns_AssetStorage.totalBalances" not in state


_THREADED = """
pragma solidity 0.8.20;
contract Mod {
    struct UserAsset { uint112 balance; }
    struct AssetStorage { uint112 totalBalances; mapping(address => UserAsset) users; }
    mapping(uint => AssetStorage) assets;
    function CALLER() internal view returns (uint, AssetStorage storage, AssetStorage storage, AssetStorage storage) {
        return (0, assets[0], assets[0], assets[0]);
    }
    function increaseBalance(AssetStorage storage assetStorage, address account, uint112 amount) internal {
        assetStorage.users[account].balance += amount;
        assetStorage.totalBalances += amount;
    }
    function deposit(address account, uint112 amount) external {
        (, AssetStorage storage assetStorage,,) = CALLER();
        increaseBalance(assetStorage, account, amount);
    }
    function getBalance(address account) external view returns (uint) {
        (, AssetStorage storage assetStorage,,) = CALLER();
        return assetStorage.users[account].balance;
    }
}
"""


def test_a_helper_that_takes_the_pointer_mutates_the_callers_state():
    """The pointer is an *argument* to the helper: Euler's ``deposit`` calls
    ``increaseBalance(assetStorage, ...)``. The helper's write through its
    ``AssetStorage storage`` parameter must land in the caller's slot."""
    from blackheart.ingest.synthesize import _eval

    surfaces = {c.name: c for c in scan_source(_THREADED, "M.sol")}
    target, _report = synthesize(surfaces["Mod"], registry=surfaces)
    deposit = target.op_model("deposit")
    assert deposit.modelled
    state = target.reset()
    assert target.apply_ordered(state, deposit, "attacker",
                                {"account": "attacker", "amount": 7}, frame_out={}) is True
    assert state["__ns_AssetStorage"]["users"]["attacker"]["balance"] == 7
    assert state["__ns_AssetStorage"]["totalBalances"] == 7
    getter = target.op_model("getBalance")
    read = _eval(getter.return_expr, state, "attacker", {"account": "attacker"},
                 {"locals": {}, "params": {}, "struct_locals": frozenset()})
    assert read == 7, "a getter reading through the pointer sees the helper's write"
