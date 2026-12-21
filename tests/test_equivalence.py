"""Semantic equivalence adds selector evidence to a bytecode match."""

from __future__ import annotations

import json
import subprocess

from blackheart.ingest.equivalence import (
    check_equivalence, selector_from_signature, selectors_in_bytecode,
)

FILES = {"Vault.sol": "contract Vault { function transfer(address,uint256) external {} }"}
TRANSFER = selector_from_signature("transfer(address,uint256)")
MINT = selector_from_signature("mint(address,uint256)")


def _payload(abi):
    return {"contracts": {"src/Vault.sol:Vault": {
        "abi": json.dumps(abi), "bin": "00", "bin-runtime": "63" + TRANSFER + "00",
    }}}


def _runner(payload):
    def run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
    return run


def _abi(name, types):
    return [{"type": "function", "name": name,
             "inputs": [{"type": t} for t in types]}]


def test_a_matching_selector_is_equivalent():
    report = check_equivalence(
        FILES, bytes.fromhex("63" + TRANSFER + "00"), compiler="/bin/true",
        runner=_runner(_payload(_abi("transfer", ["address", "uint256"]))))
    assert report.status == "EQUIVALENT"
    assert TRANSFER in report.deployed_selectors
    assert not report.missing_in_deployment


def test_a_source_selector_the_deployment_does_not_dispatch_is_reported():
    report = check_equivalence(
        FILES, bytes.fromhex("63" + TRANSFER + "00"), compiler="/bin/true",
        runner=_runner(_payload(_abi("mint", ["address", "uint256"]))))
    assert report.status == "SELECTOR_MISMATCH"
    assert report.missing_in_deployment == [MINT]


def test_selector_scan_is_a_heuristic_not_a_proof():
    assert selectors_in_bytecode(bytes.fromhex("63" + TRANSFER + "00")) == {TRANSFER}
    assert selectors_in_bytecode(b"\x00\x01") == set()


def _semantic_payload(abi, layout=None, ast=None):
    payload = _payload(abi)
    if layout is not None:
        payload["contracts"]["src/Vault.sol:Vault"]["storage-layout"] = layout
    if ast is not None:
        payload["sources"] = {"src/Vault.sol": {"AST": ast}}
    return payload


def test_a_storage_layout_difference_is_reported():
    layout = {"storage": [{"label": "owner", "slot": "0", "offset": 0, "type": "t_address"}]}
    expected = {"storage": [{"label": "owner", "slot": "1", "offset": 0, "type": "t_address"}]}
    report = check_equivalence(
        FILES, bytes.fromhex("63" + TRANSFER + "00"), compiler="/bin/true",
        runner=_runner(_semantic_payload(_abi("transfer", ["address", "uint256"]), layout)),
        expected_storage_layout=expected)
    assert report.status == "LAYOUT_MISMATCH"
    assert report.layout_match is False


def test_an_ast_difference_is_reported_and_an_equal_ast_passes():
    ast = {"nodeType": "SourceUnit", "nodes": [{"nodeType": "PragmaDirective",
                                                 "name": "solidity", "value": "^0.8.20"}]}
    payload = _semantic_payload(_abi("transfer", ["address", "uint256"]), ast=ast)
    same = check_equivalence(
        FILES, bytes.fromhex("63" + TRANSFER + "00"), compiler="/bin/true",
        runner=_runner(payload), expected_ast=ast)
    assert same.status == "EQUIVALENT"
    assert same.ast_match is True
    different = {"nodeType": "SourceUnit", "nodes": [{"nodeType": "PragmaDirective",
                                                       "name": "solidity", "value": "^0.7.0"}]}
    report = check_equivalence(
        FILES, bytes.fromhex("63" + TRANSFER + "00"), compiler="/bin/true",
        runner=_runner(payload), expected_ast=different)
    assert report.status == "AST_MISMATCH"
    assert report.ast_match is False


def test_selectors_from_abi_expands_nested_tuples():
    """A tuple inside a tuple must expand to its canonical signature.

    Permit2's ``permit`` nests a struct inside a struct; expanding only one
    level computes a different (wrong) selector and the deployment is reported
    as not dispatching a function it dispatches.
    """
    from blackheart.ingest.equivalence import selectors_from_abi

    abi = [{"type": "function", "name": "permit", "inputs": [
        {"type": "address"},
        {"type": "tuple", "components": [
            {"type": "tuple", "components": [
                {"type": "address"}, {"type": "uint160"},
                {"type": "uint48"}, {"type": "uint48"}]},
            {"type": "address"}, {"type": "uint256"}]},
        {"type": "bytes"}]}]
    want = selector_from_signature(
        "permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)")
    assert selectors_from_abi(abi) == {want}

    arr = [{"type": "function", "name": "lockdown", "inputs": [
        {"type": "tuple[]", "components": [
            {"type": "address"}, {"type": "address"}]}]}]
    assert selectors_from_abi(arr) == {selector_from_signature("lockdown((address,address)[])")}


def test_dispatches_by_selector_recognises_the_solc_idiom():
    from blackheart.ingest.equivalence import dispatches_by_selector

    # CALLDATALOAD; PUSH1 0xe0; SHR -- how solc reads the 4-byte selector
    assert dispatches_by_selector(bytes.fromhex("3560e01c"))
    # hand-crafted PUSH4 + STOP has no dispatcher idiom
    assert not dispatches_by_selector(bytes.fromhex("63" + TRANSFER + "00"))
    # the idiom inside a PUSH32 immediate is data, not an opcode
    assert not dispatches_by_selector(bytes.fromhex("7f" + "3560e01c" + "00" * 28))


def test_a_many_function_sorted_dispatcher_binds_equivalent():
    """A large contract uses solc's sorted binary-search dispatcher, so the
    smallest selector is reached by an LT fall-through and is never a PUSH4.
    A byte-identical recompile must still read EQUIVALENT, not SELECTOR_MISMATCH.
    """
    import pytest as _pytest
    from blackheart.ingest.solc import compile_sources
    from blackheart.ingest.equivalence import (
        check_equivalence, selectors_from_abi, selectors_in_bytecode)

    fns = "\n".join(
        f"function g{i}(uint256 a, address b, bytes32 c) external returns (uint256)"
        f" {{ return a + {i}; }}" for i in range(60))
    src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n"
           "contract Many {\n" + fns + "\n}")
    settings = dict(compiler="0.8.20", via_ir=True, optimizer=True,
                    optimizer_runs=200, bytecode_hash="none")
    out = compile_sources({"Many.sol": src}, **settings)
    if not out.ok:
        _pytest.skip("solc 0.8.20 not available")
    rt = bytes.fromhex((out.artifacts["Many"].runtime_bytecode or "").replace("0x", ""))
    if not (selectors_from_abi(out.artifacts["Many"].abi) - selectors_in_bytecode(rt)):
        _pytest.skip("this solc does not use a sorted dispatcher for 60 functions")
    report = check_equivalence({"Many.sol": src}, rt, **settings)
    assert report.status == "EQUIVALENT"
    assert report.missing_in_deployment == []


#: A solc-shaped dispatcher for one function, plus a custom-error selector that
#: is only ever written to memory -- the shape OZ 5's `Ownable` produces.
_DISPATCHER_WITH_ERROR_DATA = bytes.fromhex(
    "600035" "60e0" "1c"            # CALLDATALOAD(0) >> 224
    "80" "638da5cb5b" "14"          # DUP1; PUSH4 owner(); EQ
    "601d" "57"                     # PUSH1 0x1d; JUMPI
    "63118cdaa7"                    # PUSH4 OwnableUnauthorizedAccount(address)
    "6000" "52" "6004" "601c" "fd"  # mstore; revert(0x1c, 4)
    "5b" "00"                       # JUMPDEST; STOP
)


def test_an_error_selector_is_not_counted_as_a_dispatched_function():
    """A four-byte constant the dispatcher never compares against is data.

    Counting every PUSH4 made a runtime with the tree's own six functions read
    as carrying six extra selectors (OZ custom errors, `Panic(uint256)`, and a
    `0x63` byte inside pushed data).
    """
    assert selectors_in_bytecode(_DISPATCHER_WITH_ERROR_DATA) == {"8da5cb5b"}
