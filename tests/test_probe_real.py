"""End-to-end: the probe runs REAL compiled mainnet bytecode (WETH9) offline.

The runtime bytecode is committed as a fixture (tests/fixtures/weth9_runtime.hex) so this
test needs no network. WETH9 is a small, stable, open-source mainnet contract; if evmworld
can execute it, the probe is not limited to hand-assembled fixtures.
"""

import pathlib

from blackheart.probe import probe

_HEX = pathlib.Path(__file__).parent / "fixtures" / "weth9_runtime.hex"


def test_probe_executes_real_weth9_runtime_bytecode():
    code = bytes.fromhex(_HEX.read_text().strip())
    assert len(code) > 2000
    res = {r.selector: r for r in probe(code, ["0xd0e30db0", "0x2e1a7d4d"])}
    # deposit() and withdraw(0) reach a non-reverting terminal state on real compiled code.
    assert res["0xd0e30db0"].outcome == "SUCCESS"
    assert res["0x2e1a7d4d"].outcome == "SUCCESS"
    # is_lead = a non-reverting unprivileged reach: a LEAD to look at, NOT a finding.
    assert res["0xd0e30db0"].is_lead is True


def test_representative_args_gate_an_argument_guarded_function():
    code = bytes.fromhex(_HEX.read_text().strip())
    zero = probe(code, ["0x2e1a7d4d"])[0]                                # withdraw(0)
    real = probe(code, ["0x2e1a7d4d"], args=(1).to_bytes(32, "big"))[0]  # withdraw(1), zero balance
    assert zero.outcome == "SUCCESS" and zero.is_lead is True
    assert real.outcome != "SUCCESS" and real.is_lead is False
