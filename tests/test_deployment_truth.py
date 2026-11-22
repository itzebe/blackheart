"""Deployment truth never upgrades bytecode-only to verified source."""

from __future__ import annotations

from types import SimpleNamespace

from blackheart.deployed import DeployedContract
from blackheart.ingest.truth import truth_for_deployment
from blackheart.verified_source import Attestation


def _deployed(**kwargs):
    base = dict(address="0xabc", chain_id=1, block_number=10, code="0x6000",
                code_sha256="abc", code_size=2, is_contract=True, verified=True)
    base.update(kwargs)
    return DeployedContract(**base)


def _att(status="verified", files=("Vault.sol",)):
    bundle = SimpleNamespace(fingerprint=lambda: "fp") if status == "verified" else None
    return Attestation(1, "0xabc", status, bundle=bundle, files=list(files),
                       compiler="0.8.20")


def test_no_code_is_unverified_or_unavailable():
    assert truth_for_deployment(_deployed(verified=False)).status == "UNVERIFIED"
    assert truth_for_deployment(
        _deployed(verified=False, limitations=["RPC unavailable"])).status == "UNAVAILABLE"


def test_real_code_without_source_is_bytecode_only():
    truth = truth_for_deployment(_deployed(), attestation=_att("not_verified"))
    assert truth.status == "BYTECODE_ONLY"
    assert not truth.has_verified_source
    assert any("no verified source" in item for item in truth.limitations)


def test_verified_source_is_recorded_with_its_fingerprint():
    truth = truth_for_deployment(_deployed(), attestation=_att())
    assert truth.status == "SOURCE_VERIFIED"
    assert truth.source_fingerprint == "fp"
    assert truth.source_compiler == "0.8.20"


def test_a_proxy_can_be_implementation_verified():
    truth = truth_for_deployment(
        _deployed(proxy=True, proxy_kind="eip1967", implementation="0xdef"),
        attestation=_att("not_verified"), implementation_attestation=_att())
    assert truth.status == "IMPLEMENTATION_VERIFIED"
    assert truth.implementation == "0xdef"
    assert truth.implementation_source_status == "verified"
