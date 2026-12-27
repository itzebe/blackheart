"""The fork executor: ABI encoding (deterministic) and a live anvil run.

The unit tests need no network. The live tests fork mainnet and are marked
``slow``; they skip when ``anvil`` or an RPC endpoint is unavailable. WETH is the
target because ``deposit()`` is payable and its ``transfer`` is exactly additive,
so the adapter's correctness is unambiguous on real bytecode.
"""

from __future__ import annotations

import json

import pytest

from blackheart.metamorphic import MetamorphicConfig, NO_DIVERGENCE
from blackheart.metamorphic.fork import (
    AnvilFork,
    encode_call,
    load_spec,
    mapping_slot,
    resolve_anvil,
    run_fork_spec,
    _resolve_rpc,
)

#: The pinned block every live case forks at. The RPC is resolved *for this
#: block* (archive state), not for the head: a provider that serves only `latest`
#: forks fine at head and dies at a pinned height.
BLOCK = 26622158
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
ATTACKER = "0x1111111111111111111111111111111111111111"
VICTIM = "0x2222222222222222222222222222222222222222"
DOLA = "0x865377367054516e17014ccded1e7d814edc9ce4"
SDOLA = "0xb45ad160634c528cc3d2926d9807104fa3157305"
INV = "0x41d5d79431a913c4ae7d69a668ecdfe5ff9dfb68"
SINV = "0x08d23468A467d2bb86FaE0e32F247A26C7E2e994"


# --------------------------------------------------------------------------- #
# Deterministic: ABI encoding and storage keys
# --------------------------------------------------------------------------- #

def test_encode_call_matches_the_known_selectors():
    body = encode_call("balanceOf(address)", [("address", ATTACKER)])
    assert body.startswith("0x70a08231")  # balanceOf(address)
    assert len(body) == 10 + 64

    dep = encode_call("deposit(uint256,address)", [("uint256", 10**18), ("address", ATTACKER)])
    assert dep.startswith("0x6e553f65")  # deposit(uint256,address)
    assert len(dep) == 10 + 128
    # uint256 1e18 is 0xde0b6b3a7640000 (15 hex digits), left-padded to a word
    assert dep[10:74] == "0" * 49 + "de0b6b3a7640000"


def test_a_refused_fork_reports_the_nodes_own_words(tmp_path):
    """A fork that dies must say why, not "did not become ready".

    anvil's stderr was sent to ``DEVNULL``, so a provider refusing archive state
    ("Archive requests require a personal token"), a block the node does not have,
    or a port already in use all surfaced as the same four words. The child's own
    message is now part of the error.
    """
    fake = tmp_path / "anvil"
    fake.write_text(
        "#!/bin/sh\n"
        "echo 'Error: failed to create genesis' >&2\n"
        "echo '- Archive requests require a personal token' >&2\n"
        "exit 1\n",
        encoding="utf-8")
    fake.chmod(0o755)
    fork = AnvilFork("http://127.0.0.1:1", block=26622158, anvil_bin=str(fake))
    with pytest.raises(RuntimeError) as caught:
        fork.start()
    message = str(caught.value)
    assert "anvil did not become ready" in message
    assert "failed to create genesis" in message
    assert "Archive requests require a personal token" in message


def test_mapping_slot_matches_cast_index():
    # The DOLA balanceOf mapping is slot 6; this is cast index address <holder> 6.
    assert mapping_slot("0x1d02f2841afa3cc20435a8c804c24deac5f30dfa", 6) == (
        "0x4a4ab70a442db0f423a3b413801e3c6f85b456ecfb34ff3f3bfcc7e0b16efe82")


def _weth_spec(path):
    path.write_text(json.dumps({
        "name": "WETH transfer split-additivity",
        "block": BLOCK,
        "address": WETH,
        "actors": {"attacker": ATTACKER, "victim": VICTIM},
        "setup": [
            {"type": "set_balance", "account": "attacker", "amount": "10000000000000000000"},
            {"type": "set_balance", "account": "victim", "amount": "10000000000000000000"},
            {"type": "call", "from": "attacker", "to": WETH, "signature": "deposit()",
             "args": [], "value": "1000000000000000000"},
            {"type": "call", "from": "victim", "to": WETH, "signature": "deposit()",
             "args": [], "value": "1000000000000000000"},
        ],
        "ops": [{"name": "transfer", "signature": "transfer(address,uint256)",
                 "params": [["to", "address"], ["amount", "uint256"]],
                 "amount": "amount", "values": ["100000000000000000"]}],
        "readers": [{"name": "balance", "signature": "balanceOf(address)", "arg": "actor"}],
    }))


def _rpc_or_skip(block: int = BLOCK):
    if resolve_anvil() is None:
        pytest.skip("anvil is not installed")
    try:
        return _resolve_rpc(None, block)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"no RPC endpoint with archive state: {exc}")


# --------------------------------------------------------------------------- #
# Live: the adapter executes a real call and the relations run on it
# --------------------------------------------------------------------------- #

@pytest.mark.slow
def test_a_fork_step_moves_real_state(tmp_path):
    rpc = _rpc_or_skip()
    spec_path = tmp_path / "weth.json"
    _weth_spec(spec_path)
    fork = AnvilFork(rpc, block=BLOCK)
    fork.start()
    try:
        target = load_spec(str(spec_path), fork)
        target.prepare()
        target.reset()
        before = target.snapshot({})["balance"]
        # deposit() wrapped one ether; the address may carry mainnet dust, so the
        # absolute balance is >= 1e18 and the delta is what the transfer proves.
        assert before["attacker"] >= 10**18
        target.step({}, "transfer", "attacker",
                    {"to": "victim", "amount": 4 * 10**17})
        after = target.snapshot({})["balance"]
        assert after["attacker"] == before["attacker"] - 4 * 10**17
        assert after["victim"] == before["victim"] + 4 * 10**17
    finally:
        fork.stop()


@pytest.mark.slow
def test_the_relations_run_on_a_real_contract(tmp_path):
    rpc = _rpc_or_skip()
    spec_path = tmp_path / "weth.json"
    _weth_spec(spec_path)
    report = run_fork_spec(str(spec_path), MetamorphicConfig(max_plans=20), rpc=rpc)
    assert report.verdict == NO_DIVERGENCE, report.render()
    assert any("bounded relation set" in n for n in report.notes)


def _round_trip(rpc, vault, token, slot):
    fork = AnvilFork(rpc, block=BLOCK)
    fork.start()
    try:
        fork.impersonate(ATTACKER)
        fork.set_balance(ATTACKER, 10**20)
        fork.set_storage(token, mapping_slot(ATTACKER, slot), 10**21)
        fork.send(ATTACKER, token, encode_call(
            "approve(address,uint256)", [("address", vault), ("uint256", 10**21)]))
        # Freeze time: without it a vault accrues yield between the deposit and
        # the redeem block and the round trip reads as a dust gain.
        fork.rpc("anvil_setBlockTimestampInterval", [0])
        before = int(fork.call(token, encode_call("balanceOf(address)", [("address", ATTACKER)])), 16)
        fork.send(ATTACKER, vault, encode_call(
            "deposit(uint256,address)", [("uint256", 10**18), ("address", ATTACKER)]))
        shares = int(fork.call(vault, encode_call("balanceOf(address)", [("address", ATTACKER)])), 16)
        fork.send(ATTACKER, vault, encode_call(
            "redeem(uint256,address,address)",
            [("uint256", shares), ("address", ATTACKER), ("address", ATTACKER)]))
        after = int(fork.call(token, encode_call("balanceOf(address)", [("address", ATTACKER)])), 16)
        return after - before
    finally:
        fork.stop()


@pytest.mark.slow
def test_a_vault_round_trip_does_not_gain_with_frozen_time():
    rpc = _rpc_or_skip()
    for name, vault, token, slot in (
            ("sDOLA", SDOLA, DOLA, 6), ("sINV", SINV, INV, 4)):
        delta = _round_trip(rpc, vault, token, slot)
        assert delta <= 0, f"{name} round trip gained {delta} wei with time frozen"
