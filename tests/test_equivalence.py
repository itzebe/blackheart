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
