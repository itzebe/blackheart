"""A try/catch with a returns binding is modelled when the call is modellable."""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

TRY = """
interface IERC20 { function transfer(address, uint) external returns (bool); }
contract A {
    uint total; IERC20 token;
    function f() external {
        try token.transfer(msg.sender, 1) returns (bool ok) { total += 1; }
        catch { total += 2; }
    }
}
"""


def test_try_with_returns_is_modelled():
    c = next(x for x in scan_source(TRY, "A.sol") if x.kind == "contract")
    _t, r = synthesize(c)
    assert r.modelled_ops == ("f",)
    assert not r.unmodelled_ops
