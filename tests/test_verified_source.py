"""Verified-source attestation must compare what it claims and never overclaim.

Two builds of identical logic differ only in compiler metadata, so a bytecode
comparison that does not strip it reports a false mismatch; and an address with no
verified source is a gap, never a pass. These tests pin both, plus the storage
layout diff, without any network.
"""

from __future__ import annotations

from blackheart.verified_source import (
    attest,
    compare_runtime,
    compare_storage_layout,
    strip_metadata,
)
from blackheart.watch.source import SourceBundle


def _with_metadata(code: bytes, marker: bytes = b"\x00\x01") -> bytes:
    metadata = bytes([0xA2]) + marker
    return code + metadata + len(metadata).to_bytes(2, "big")


def test_strip_metadata_removes_a_cbor_section():
    code = bytes.fromhex("6001600255")
    assert strip_metadata(_with_metadata(code)) == code


def test_strip_metadata_leaves_code_without_metadata_untouched():
    code = bytes.fromhex("6001600255")
    assert strip_metadata(code) == code


def test_compare_runtime_matches_two_builds_that_differ_only_in_metadata():
    code = bytes.fromhex("6001600255")
    a = _with_metadata(code, b"\x11\x22")
    b = _with_metadata(code, b"\x33\x44")
    result = compare_runtime(a, b)
    assert result.match
    assert result.compiled_len == len(code)


def test_compare_runtime_detects_a_real_difference():
    result = compare_runtime(bytes.fromhex("6001"), bytes.fromhex("6002"))
    assert not result.match
    assert "differ" in result.reason


def test_compare_runtime_refuses_an_empty_side():
    result = compare_runtime(b"", bytes.fromhex("6001"))
    assert not result.match
    assert "empty" in result.reason


def test_storage_layout_reports_moves_adds_and_removals():
    old = [
        {"label": "owner", "slot": 0, "offset": 0, "type": "address"},
        {"label": "total", "slot": 1, "offset": 0, "type": "uint256"},
        {"label": "legacy", "slot": 2, "offset": 0, "type": "uint256"},
    ]
    new = [
        {"label": "owner", "slot": 0, "offset": 0, "type": "address"},
        {"label": "total", "slot": 2, "offset": 0, "type": "uint256"},
        {"label": "added", "slot": 3, "offset": 0, "type": "bool"},
    ]
    changes = {d.label: d.change for d in compare_storage_layout(old, new)}
    assert changes == {"total": "moved", "legacy": "removed", "added": "added"}


def test_attest_reports_verified_source():
    class FakeClient:
        def fetch(self, chain_id, address):
            return SourceBundle(chain_id=chain_id, address=address, ok=True,
                                status="verified", files={"src/A.sol": "contract A {}"},
                                compiler_version="0.8.24")

    result = attest(1, "0xABC", client=FakeClient())
    assert result.verified
    assert result.files == ["src/A.sol"]
    assert result.compiler == "0.8.24"


def test_attest_reports_unverified_as_a_gap():
    class FakeClient:
        def fetch(self, chain_id, address):
            return SourceBundle(chain_id=chain_id, address=address,
                                status="not_verified", error="no source")

    result = attest(1, "0xABC", client=FakeClient())
    assert not result.verified
    assert result.status == "not_verified"


def test_attest_reports_a_raising_transport_as_error():
    class BrokenClient:
        def fetch(self, chain_id, address):
            raise RuntimeError("socket closed")

    result = attest(1, "0xABC", client=BrokenClient())
    assert result.status == "error"
    assert "socket closed" in result.reason


def test_default_recompiler_forwards_via_ir(monkeypatch):
    """The deployment's via-IR setting must reach the compiler, not be dropped."""
    from blackheart.ingest import solc as solc_mod

    seen: dict = {}

    def fake_compile(files, **kwargs):
        seen.update(kwargs)
        return type("Outcome", (), {
            "ok": True,
            "runtimes": lambda self: {"A": bytes.fromhex("6000")},
        })()

    monkeypatch.setattr(solc_mod, "compile_sources", fake_compile)
    recompile = solc_mod.default_recompiler(bytes.fromhex("6000"), via_ir=True)
    assert recompile({"A.sol": "contract A {}"}, "0.8.18") == bytes.fromhex("6000")
    assert seen["via_ir"] is True


def test_bind_verified_source_forwards_bundle_via_ir(monkeypatch):
    """A verified bundle built with viaIR must be recompiled with --via-ir."""
    from blackheart.ingest import solc as solc_mod
    from blackheart.ingest.verified import bind_verified_source
    from blackheart.verified_source import Attestation

    seen: dict = {}

    def fake_default(*args, **kwargs):
        seen.update(kwargs)
        return lambda files, compiler: bytes.fromhex("6000")

    monkeypatch.setattr(solc_mod, "immutable_runtimes", lambda *args, **kwargs: {})
    monkeypatch.setattr(solc_mod, "default_recompiler", fake_default)
    bundle = SourceBundle(
        chain_id=1, address="0x" + "11" * 20, ok=True, status="verified",
        files={"A.sol": "contract A {}"}, compiler="0.8.18",
        compiler_version="0.8.18", via_ir=True)
    attestation = Attestation(
        1, "0x" + "11" * 20, "verified", bundle=bundle,
        files=["A.sol"], compiler="0.8.18")
    bind_verified_source(attestation, bytes.fromhex("6000"))
    assert seen["via_ir"] is True



def test_bind_runtime_masks_immutable_references():
    """Constructor-set immutables must not make a correct source look wrong."""
    from blackheart.ingest.verified import bind_runtime

    compiled = bytes.fromhex("6000") + bytes(2) + bytes.fromhex("6000")
    deployed = bytes.fromhex("6000") + bytes.fromhex("1122") + bytes.fromhex("6000")
    assert bind_runtime(compiled, deployed).status == "MISMATCH"
    binding = bind_runtime(compiled, deployed, mask=[(2, 2)])
    assert binding.status == "EXACT"
    assert binding.immutables == 1
    assert "immutable" in binding.detail


def test_bind_verified_source_uses_immutable_build(monkeypatch):
    """The auto path must use solc's immutable map and the bundle's settings."""
    from blackheart.ingest import solc as solc_mod
    from blackheart.ingest.verified import bind_verified_source
    from blackheart.verified_source import Attestation

    seen: dict = {}
    compiled = bytes.fromhex("6000") + bytes(2) + bytes.fromhex("6000")
    deployed = bytes.fromhex("6000") + bytes.fromhex("1122") + bytes.fromhex("6000")

    def fake_immutable(files, compiler, **kwargs):
        seen.update(kwargs)
        return {"A": (compiled, ((2, 2),))}

    monkeypatch.setattr(solc_mod, "immutable_runtimes", fake_immutable)
    bundle = SourceBundle(
        chain_id=1, address="0x" + "11" * 20, ok=True, status="verified",
        files={"A.sol": "contract A {}"}, compiler="0.8.18",
        compiler_version="0.8.18", via_ir=True, optimizer=True,
        optimizer_runs=1660, evm_version="paris")
    attestation = Attestation(
        1, "0x" + "11" * 20, "verified", bundle=bundle,
        files=["A.sol"], compiler="0.8.18")
    binding = bind_verified_source(attestation, deployed)
    assert binding.status == "EXACT", binding.detail
    assert binding.immutables == 1
    assert seen["via_ir"] is True
    assert seen["optimizer_runs"] == 1660
    assert seen["evm_version"] == "paris"


def test_immutable_runtimes_reads_reference_ranges(monkeypatch):
    """Standard JSON ``immutableReferences`` become runtime byte ranges."""
    import json
    import subprocess

    from blackheart.ingest import solc as solc_mod

    monkeypatch.setattr(solc_mod, "_resolve_compiler",
                        lambda requested, entries: ("solc", "/usr/bin/solc"))
    monkeypatch.setattr(solc_mod, "_solc_version", lambda path: (0, 8, 18))
    payload = {"contracts": {"A.sol": {"A": {"evm": {"deployedBytecode": {
        "object": "0x600011223344",
        "immutableReferences": {"7": [{"start": 2, "length": 2}]},
    }}}}}}

    def fake_run(cmd, **kwargs):
        assert "--standard-json" in cmd
        assert kwargs.get("input")
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps(payload), stderr="")

    builds = solc_mod.immutable_runtimes(
        {"A.sol": "contract A {}"}, "0.8.18", runner=fake_run)
    assert builds["A"][0] == bytes.fromhex("600011223344")
    assert builds["A"][1] == ((2, 2),)

