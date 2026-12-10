"""An unmodelled, effect-free helper's return is a bounded input, not a gap."""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import ADDRESS_DOMAIN, synthesize

SOURCE = """
pragma solidity 0.8.0;
contract Opaque {
    mapping(address => uint) public ledger;
    function helper() internal pure returns (address a, address b) {
        assembly { a := caller() b := origin() }
    }
    function spend(uint amount) external {
        (address who,) = helper();
        ledger[who] -= amount;
    }
}
"""


def test_an_opaque_helper_return_is_modelled_and_applied():
    contract = next(c for c in scan_source(SOURCE, "Opaque.sol")
                    if c.name == "Opaque")
    target, _ = synthesize(contract)
    op = next(o for o in target.op_models() if o.name == "spend")
    assert op.modelled
    keys = [key for key in op.opaques if "who" in key]
    assert keys
    state = target.reset()
    state["ledger"] = {actor: 10 for actor in ADDRESS_DOMAIN}
    params = {"amount": 1}
    for key, domain in op.opaque_domains:
        params[key] = domain[0]
    assert target.apply_ordered(state, op, "attacker", params)
    who = params[keys[0]]
    assert state["ledger"][who] == 9
