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


def _one_compiler(tmp_path) -> str:
    """The binary *both* sides of an equivalence check will use.

    A host with several solc releases installed has a `solc` on PATH that need
    not be the one the resolver picks (the newest installed release satisfying
    the pragma), and then the "deployed" artifact and the recompile differ at
    byte 13 for a reason that has nothing to do with the source. The check is
    one evidence chain, so the artifact is compiled here with the resolved
    binary as well.
    """
    from blackheart.ingest.solc import resolve_compiler_for_tree

    resolved, _why = resolve_compiler_for_tree(tmp_path, {"Vault.sol": SOURCE})
    assert resolved, "no compiler satisfies the fixture's pragma"
    return resolved[1]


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
def test_equivalence_needs_the_constructor_arguments_and_says_so(tmp_path):
    binary = _one_compiler(tmp_path)
    proc = subprocess.run([binary, "--combined-json", "bin,bin-runtime", "-"],
                          input=SOURCE, capture_output=True, text=True)
    if proc.returncode != 0:
        pytest.skip(f"solc failed: {proc.stderr[:200]}")
    artifact = next(iter(json.loads(proc.stdout)["contracts"].values()))
    args = (0xBEEF).to_bytes(32, "big") + (7).to_bytes(32, "big")
    deployed, _ = runtime_after_constructor(bytes.fromhex(artifact["bin"]), args)

    without = check_equivalence({"Vault.sol": SOURCE}, deployed, compiler=binary)
    assert without.status == "IMMUTABLES_UNRECONCILED"
    assert "owner" in without.detail and "fee" in without.detail
    assert not without.equivalent

    with_args = check_equivalence({"Vault.sol": SOURCE}, deployed, compiler=binary,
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


def test_a_masked_comparison_binds_code_that_differs_only_in_immutable_ranges():
    """solc reports where the constructor writes immutables; mask those bytes.

    Without this, every source that declares an immutable is
    ``IMMUTABLES_UNRECONCILED`` unless the deployment's constructor arguments
    are recovered -- so a real verified contract could never be bound.
    """
    from blackheart.ingest.equivalence import masked_runtime_binding

    recompiled = bytes.fromhex("60006000600060006000")
    deployed = bytes.fromhex("6000600060aa60006000")  # bytes 4-6 are an immutable
    references = {"7": [{"start": 4, "length": 2}]}
    binding = masked_runtime_binding(recompiled, deployed, references)
    assert binding.bound, binding.detail
    assert binding.status == "IMMUTABLES_MASKED"


def test_a_difference_outside_the_immutable_ranges_still_blocks():
    from blackheart.ingest.equivalence import masked_runtime_binding

    recompiled = bytes.fromhex("60006000600060006000")
    deployed = bytes.fromhex("60ff600060aa60006000")  # byte 1 differs, not masked
    binding = masked_runtime_binding(
        recompiled, deployed, {"7": [{"start": 4, "length": 2}]})
    assert not binding.bound
    assert "outside" in binding.detail


def test_a_masked_comparison_ignores_the_differing_metadata_tail():
    """The CBOR metadata tail is not code, so a masked compare must strip it.

    A real deployment's metadata hash differs from a local rebuild (remappings
    change it), so masking the immutable ranges alone still left the two
    bytecodes unequal at the tail and reported a false ``MISMATCH`` -- the bug
    that made ``deployment bind --source`` block a contract that is byte-equal
    apart from its immutables. The masked comparison strips the tail first,
    exactly as ``bind_runtime`` does; a difference outside the ranges still
    blocks (``test_a_difference_outside_the_immutable_ranges_still_blocks``).
    """
    import struct

    from blackheart.ingest.equivalence import masked_runtime_binding

    body = bytes.fromhex("60006000600060006000")
    deployed_body = bytearray(body)
    deployed_body[4:6] = b"\xaa\xbb"  # an immutable slot the constructor fills
    meta = lambda tag: b"\xa1" + bytes([tag]) + b"\x82\x00\x01" + struct.pack(">H", 5)
    recompiled = body + meta(2)  # local rebuild: zero slots + its own metadata
    deployed = bytes(deployed_body) + meta(3)  # deployment: value + different metadata
    references = {"7": [{"start": 4, "length": 2}]}
    binding = masked_runtime_binding(recompiled, deployed, references)
    assert binding.bound, binding.detail
    assert binding.status == "IMMUTABLES_MASKED"


def test_a_masked_comparison_needs_a_range_and_matching_lengths():
    from blackheart.ingest.equivalence import masked_runtime_binding

    assert not masked_runtime_binding(b"\x60\x00", b"\x60\x00", {}).bound
    assert not masked_runtime_binding(
        b"\x60\x00", b"\x60\x00\x00", {"7": [{"start": 0, "length": 1}]}).bound


def _with_meta(code: bytes, word: bytes) -> bytes:
    meta = b"\xa1" + word
    return code + meta + len(meta).to_bytes(2, "big")


def test_a_masked_comparison_ignores_the_metadata_tail_too():
    """A bundle rebuilt at different paths differs only in the CBOR tail.

    The tail is the compiler input, not the source, so a source that also has
    immutables must still bind: masking the ranges alone left every real
    Sourcify bundle ``IMMUTABLES_UNRECONCILED`` because the IPFS hash differed.
    """
    from blackheart.ingest.equivalence import masked_runtime_binding

    code = bytes.fromhex("6000600060006000")
    recompiled = _with_meta(code, b"solc\x00\x00")
    deployed = _with_meta(code[:4] + b"\xaa\xbb" + code[6:], b"ipfs\x01\x02")
    binding = masked_runtime_binding(recompiled, deployed,
                                     {"7": [{"start": 4, "length": 2}]})
    assert binding.bound, binding.detail
    assert binding.status == "IMMUTABLES_MASKED"
    assert "metadata tail ignored" in binding.detail


def test_metadata_does_not_hide_a_real_code_difference():
    from blackheart.ingest.equivalence import masked_runtime_binding

    code = bytes.fromhex("6000600060006000")
    recompiled = _with_meta(code, b"solc\x00\x00")
    deployed = _with_meta(b"\x60\xff" + code[2:], b"ipfs\x01\x02")
    binding = masked_runtime_binding(recompiled, deployed,
                                     {"7": [{"start": 4, "length": 2}]})
    assert not binding.bound
    assert "outside" in binding.detail
