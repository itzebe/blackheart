"""CREATE in evmworld must actually run the constructor and keep its return as runtime.

Regression for a real defect: ``Machine._create`` called the constructor against an
account whose code was never set, so the account stayed codeless, the call was a no-op,
and nothing deployed (any contract created via CREATE was empty). Found while running an
independent reproduction on evmworld.
"""
from blackheart.evmworld import World, Machine


def _machine():
    world = World()
    world.account(0x1000).balance = 10**18
    return world, Machine(world)


def test_create_runs_the_constructor_and_keeps_its_return_as_runtime():
    world, machine = _machine()
    # constructor: SSTORE(0, 42); MSTORE8(0, 0x00); RETURN(0, 1)  -> 1-byte runtime 0x00
    init = bytes.fromhex("602a600055600060005360016000f3")
    addr, res = machine._create(caller=0x1000, storage_address=0x1000, init_code=init,
                                value=0, gas=100_000, depth=0, static=False, salt=None)
    assert res.succeeded and addr is not None
    assert world.account(addr).storage.get(0) == 42   # the constructor ran
    assert world.account(addr).code == b"\x00"        # runtime = the constructor's return


def test_failed_constructor_deploys_no_code():
    world, machine = _machine()
    init = bytes.fromhex("60006000fd")                # REVERT(0, 0)
    addr, res = machine._create(caller=0x1000, storage_address=0x1000, init_code=init,
                                value=0, gas=100_000, depth=0, static=False, salt=None)
    assert not res.succeeded
    assert addr is None
