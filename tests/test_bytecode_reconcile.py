"""Mission 11 §4: deployed-bytecode reconciliation (offline tests).

The live proof -- that the real Frax contracts do not match this source revision
-- lives in the network-gated real-target tests. These tests pin the *logic* of
the comparison so a verdict can never be produced from a wrong selector table.
"""

from __future__ import annotations

import pytest

from blackheart.intelligence.reconcile import (
    MATCH_EXACT,
    MATCH_METADATA_STRIPPED,
    MISMATCH_CODE,
    MISMATCH_SELECTORS,
    UNKNOWN,
    abi_selectors,
    code_hash,
    reconcile,
    selector_for,
    selectors_in_bytecode,
    strip_metadata,
)

# a real solc-produced table fragment (keccak selectors, not sha256)
_METHOD_IDS = {
    "owner()": "8da5cb5b",
    "submit()": "2021b1ea",
    "acceptOwnership()": "3509f080",
}


def test_strip_metadata_removes_cbor_trailer():
    # 61 00 20 <cbor marker...>  => the PUSH2 length + CBOR is cut
    code = "6001" + "61" + "000e" + "a2646970667358220000000000000000"
    assert strip_metadata(code) == "6001"


def test_strip_metadata_without_trailer_is_identity():
    assert strip_metadata("60016002") == "60016002"


def test_exact_match_when_bytes_are_identical():
    code = "60016002"
    rec = reconcile(contract="X", deployed_hex=code, artifact_hex=code)
    assert rec.verdict == MATCH_EXACT
    assert rec.agrees


def test_metadata_only_difference_is_reported_as_such():
    body = "60016002"
    dep = body + "61" + "000e" + "a264697066735822aaaaaaaaaaaaaaaa"
    art = body + "61" + "000e" + "a264697066735822bbbbbbbbbbbbbbbb"
    rec = reconcile(contract="X", deployed_hex=dep, artifact_hex=art)
    assert rec.verdict == MATCH_METADATA_STRIPPED
    assert rec.agrees


def test_different_code_with_shared_selectors_is_a_code_mismatch():
    # deployed and artifact share every selector the table declares, so the only
    # explanation for the differing bytes is a code difference, not a selector one.
    table = {"owner()": "8da5cb5b"}
    dep = "63" + "8da5cb5b" + "14" + "6001"
    art = "63" + "8da5cb5b" + "14" + "60026003"
    rec = reconcile(contract="X", deployed_hex=dep, artifact_hex=art,
                    method_identifiers=table)
    assert rec.verdict == MISMATCH_CODE
    assert not rec.agrees
    assert rec.missing_selectors == []


def test_absent_selector_is_a_selector_mismatch():
    # deployed has owner() only; the artifact also promises submit()/acceptOwnership()
    dep = "63" + "8da5cb5b" + "14" + "6001"
    art = "63" + "8da5cb5b" + "14" + "6002"
    rec = reconcile(contract="X", deployed_hex=dep, artifact_hex=art,
                    method_identifiers=_METHOD_IDS)
    assert rec.verdict == MISMATCH_SELECTORS
    assert {m.split(":")[0] for m in rec.missing_selectors} == {"2021b1ea", "3509f080"}


def test_no_selector_table_means_no_selector_claim():
    """Without a real keccak table we must not invent selectors."""
    assert abi_selectors([{"type": "function", "name": "owner", "inputs": []}]) == {}
    dep = "6001"
    rec = reconcile(contract="X", deployed_hex=dep, artifact_hex="6002",
                    abi=[{"type": "function", "name": "owner", "inputs": []}])
    assert rec.verdict == MISMATCH_CODE
    assert rec.abi_selectors == 0


def test_selector_for_refuses_to_fake_keccak():
    with pytest.raises(NotImplementedError):
        selector_for("owner()")


def test_selectors_in_bytecode_finds_push4_compare():
    # PUSH4 <sel> EQ
    code = "63" + "8da5cb5b" + "14" + "6001"
    assert "8da5cb5b" in selectors_in_bytecode(code)


def test_missing_deployed_code_is_unknown_not_a_match():
    rec = reconcile(contract="X", deployed_hex="0x", artifact_hex="6001")
    assert rec.verdict == UNKNOWN
    assert not rec.agrees


def test_code_hash_is_stable():
    assert code_hash("0x6001") == code_hash("6001")
