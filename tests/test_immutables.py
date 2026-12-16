"""An immutable is code: reproduce the constructor or say you did not.

A plain recompile zeroes an immutable, so the byte comparison fails. The failure
must be named `IMMUTABLES_UNRECONCILED` with the variable names, never a generic
mismatch, and supplying the constructor arguments must resolve it by running the
constructor on the IR interpreter.
"""

from __future__ import annotations

import json
import subprocess
import pytest

from blackheart.ingest.equivalence import check_equivalence
from blackheart.ingest.immutables import declared_immutables, runtime_after_constructor

SOURCE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Vault {
    address public immutable owner;
    uint256 public immutable fee;
    constructor(address owner_, uint256 fee_) { owner = owner_; fee = fee_; }
    function setFee(uint256) external {}
}
"""

HAS_SOLC = subprocess.run(["which", "solc"], capture_output=True).returncode == 0


def test_immutables_are_named_per_file():
    found = declared_immutables({"Vault.sol": SOURCE})
    assert found == {"Vault.sol": ["fee", "owner"]}


def test_a_source_without_immutables_is_reported_empty():
    assert declared_immutables({"A.sol": "contract A { uint256 public x; }"}) == {}


def test_the_constructor_returns_runtime_code_from_its_arguments():
    # returns its own calldata as the runtime code
    creation = bytes([0x60, 0x00, 0x35, 0x60, 0x00, 0x52,
                      0x60, 0x20, 0x60, 0x00, 0xF3])
    runtime, reason = runtime_after_constructor(creation, b"\x11" * 32)
    assert runtime == b"\x11" * 32 and reason == ""


def test_a_constructor_that_reverts_is_refused_with_its_reason():
    runtime, reason = runtime_after_constructor(bytes([0x60, 0x00, 0x60, 0x00, 0xFD]))
    assert runtime == b"" and "reverted" in reason


@pytest.mark.skipif(not HAS_SOLC, reason="solc is not installed")
def test_the_constructor_reproduces_a_real_immutable_runtime():
    proc = subprocess.run(["solc", "--combined-json", "bin,bin-runtime", "-"],
                          input=SOURCE, capture_output=True, text=True)
    if proc.returncode != 0:
        pytest.skip(f"solc failed: {proc.stderr[:200]}")
    artifact = next(iter(json.loads(proc.stdout)["contracts"].values()))
    args = (0xBEEF).to_bytes(32, "big") + (7).to_bytes(32, "big")
    runtime, reason = runtime_after_constructor(bytes.fromhex(artifact["bin"]), args)
    assert runtime, reason
    assert runtime.hex() != artifact["bin-runtime"], (
        "the deployed runtime must differ from the template: that is the immutable")


@pytest.mark.skipif(not HAS_SOLC, reason="solc is not installed")
def test_equivalence_needs_the_constructor_arguments_and_says_so():
    proc = subprocess.run(["solc", "--combined-json", "bin,bin-runtime", "-"],
                          input=SOURCE, capture_output=True, text=True)
    if proc.returncode != 0:
        pytest.skip(f"solc failed: {proc.stderr[:200]}")
    artifact = next(iter(json.loads(proc.stdout)["contracts"].values()))
    args = (0xBEEF).to_bytes(32, "big") + (7).to_bytes(32, "big")
    deployed, _ = runtime_after_constructor(bytes.fromhex(artifact["bin"]), args)

    without = check_equivalence({"Vault.sol": SOURCE}, deployed, compiler="solc")
    assert without.status == "IMMUTABLES_UNRECONCILED"
    assert "owner" in without.detail and "fee" in without.detail
    assert not without.equivalent

    with_args = check_equivalence({"Vault.sol": SOURCE}, deployed, compiler="solc",
                                  constructor_args=args)
    assert with_args.status in ("EQUIVALENT", "EXACT") or with_args.binding.get(
        "status") in ("EXACT", "METADATA_ONLY"), with_args.detail


def test_the_constructor_reads_the_block_chain_id_from_env():
    # CHAINID; MSTORE(0); RETURN(0, 32) -- an immutable computed from block.chainid
    creation = bytes([0x46, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3])
    runtime, reason = runtime_after_constructor(creation, b"", env={"chainid": 1})
    assert runtime == (1).to_bytes(32, "big") and reason == ""
    # Without the deployed chain id it reads zero -- the value only reproduces
    # when the real block context is supplied.
    zero, _ = runtime_after_constructor(creation, b"")
    assert zero == b"\x00" * 32


def test_the_constructor_reads_the_deployed_address():
    # ADDRESS; MSTORE(0); RETURN(0, 32) -- an immutable computed from address(this)
    creation = bytes([0x30, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3])
    runtime, _ = runtime_after_constructor(creation, b"", address=0x1234)
    assert runtime == (0x1234).to_bytes(32, "big")
