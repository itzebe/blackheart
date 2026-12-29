"""``catch Error(string memory err)`` / ``catch Panic(uint256 code)`` bind their reason.

``_parse_try`` stripped a bare ``catch (bytes memory reason)`` clause but never the
*named-error* form, where the binding lives inside the error type's parentheses
(``catch Error(string memory err)``). A body that reads the reason -- Euler V1's
``revert(string(abi.encodePacked("e/risk/uniswap/", err)))`` -- was refused with
"unknown identifier err", which took the whole function down. The inner clause
(``string memory err``) is now extracted and bound as a bounded input, exactly as
the bare ``catch (...)`` path already did.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

ERROR_REASON_READ = """
pragma solidity 0.8.20;

contract T {
    uint256 public x;

    function g() external {}

    function f() external {
        try this.g() {}
        catch Error(string memory err) {
            revert(string(abi.encodePacked("e/risk/uniswap/", err)));
        }
    }
}
"""

PANIC_CODE = """
pragma solidity 0.8.20;

contract P {
    uint256 public x;

    function g() external {}

    function f() external {
        try this.g() {}
        catch Panic(uint256 code) {
            x = code;
        }
    }
}
"""


def _syn(source: str, name: str):
    surfaces = {c.name: c for c in scan_source(source, f"{name}.sol")}
    return synthesize(surfaces[name], registry=surfaces)


def test_catch_error_reason_is_bound_and_the_body_models():
    target, report = _syn(ERROR_REASON_READ, "T")
    assert report.unmodelled_statements == ()
    f = next(model for model in target.op_models() if model.name == "f")
    assert f.modelled


def test_catch_panic_code_is_bound_and_the_body_models():
    target, report = _syn(PANIC_CODE, "P")
    assert report.unmodelled_statements == ()
    f = next(model for model in target.op_models() if model.name == "f")
    assert f.modelled
