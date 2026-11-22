"""Multi-contract composition: a call in one contract can move another's state."""

from __future__ import annotations

from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.protocol import Link, build_protocol
from blackheart.ingest.solidity import scan_source

TOKEN = """
contract Token {
    mapping(address => uint) balance;
    uint totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
"""

VAULT = """
contract Vault {
    mapping(address => uint) shares;
    uint totalShares;
    function deposit(uint amount) external { shares[msg.sender] += amount; totalShares += amount; }
}
"""


def _surfaces():
    token = scan_source(TOKEN, "Token.sol")[0]
    vault = scan_source(VAULT, "Vault.sol")[0]
    return {"Token": token, "Vault": vault}


def test_a_declared_cross_contract_link_carries_a_violation():
    protocol, report = build_protocol(
        _surfaces(), links=(Link("Vault", "deposit", "Token", "mint"),))
    assert protocol.to_dict()["contracts"] == ["Token", "Vault"]
    assert {op.name for op in protocol.ops()} == {"Token.mint", "Vault.deposit"}
    assert any(i.inv_id.startswith("Token:conservation:") for i in protocol.invariants())
    cert = certify_exhaustive(protocol, max_depth=2)
    assert cert.proven
    assert cert.invariant_id.startswith("Token:conservation:")


def test_without_the_link_the_other_contract_is_not_moved():
    protocol, _ = build_protocol(_surfaces())
    state = protocol.reset()
    protocol.step(state, "Vault.deposit", "attacker", {"amount": 5})
    assert state["Token"]["totalSupply"] == 0
    assert state["Vault"]["totalShares"] == 5


def test_a_link_moves_the_callee_state():
    protocol, _ = build_protocol(
        _surfaces(), links=(Link("Vault", "deposit", "Token", "mint"),))
    state = protocol.reset()
    protocol.step(state, "Vault.deposit", "attacker", {"amount": 5})
    assert state["Token"]["totalSupply"] == 0  # this Token's mint is the broken twin
    assert state["Token"]["balance"]["attacker"] == 5


def test_an_unknown_link_is_reported_not_silently_ignored():
    _, report = build_protocol(
        _surfaces(), links=(Link("Vault", "deposit", "Missing", "mint"),))
    assert any("unknown contract" in note for note in report.notes)


def test_a_fresh_protocol_instance_has_independent_substates():
    protocol, _ = build_protocol(_surfaces())
    state = protocol.reset()
    fresh = protocol.fresh_instance()
    fresh_state = fresh.reset()
    state["Token"]["totalSupply"] = 99
    assert fresh_state["Token"]["totalSupply"] == 0
