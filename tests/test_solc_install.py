"""Tests for the pinned solc release installer.

The installer exists so a verified deployment can be bound to its source without
a human installing a compiler. It must be honest: the download is verified against
the registry's own SHA-256 before it is made executable, an unknown version is a
failure, and a hash mismatch installs nothing.

No test reaches the network: the downloader is injected.
"""

from __future__ import annotations

import hashlib
import json

import pytest

import blackheart.toolchain.solc_install as si
from blackheart.ingest import solc as ingest_solc

FAKE_BINARY = b"\x7fELF--not-really-solc--"


@pytest.fixture(autouse=True)
def _isolated_svm(tmp_path, monkeypatch):
    """The installer exposes a compiler to Foundry; keep that inside the test."""
    monkeypatch.setenv("SVM_HOME", str(tmp_path / "svm"))


def _manifest(version: str = "0.4.19", payload: bytes = FAKE_BINARY,
              sha: str | None = None) -> dict:
    return {
        "path": "solc-linux-amd64-v0.4.19+commit.c4cbbb05",
        "platform": si.platform_key(),
        "builds": [{
            "path": f"solc-{si.platform_key()}-v{version}+commit.c4cbbb05",
            "version": version,
            "sha256": sha if sha is not None else hashlib.sha256(payload).hexdigest(),
            "keccak256": "0x" + "00" * 32,
        }],
    }


def _downloader(manifest: dict, payload: bytes = FAKE_BINARY, urls: list | None = None):
    def fetch(url: str, timeout: int) -> bytes:
        if urls is not None:
            urls.append(url)
        if url.endswith("list.json"):
            return json.dumps(manifest).encode()
        return payload

    return fetch


def test_a_release_is_downloaded_verified_and_installed(tmp_path, monkeypatch):
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))
    manifest = _manifest()
    urls: list[str] = []
    path = si.install_solc("0.4.19", downloader=_downloader(manifest, urls=urls),
                           verify_binary=False)
    assert path.parent == tmp_path / "bin"
    assert path.name == "solc-0.4.19"
    assert path.read_bytes() == FAKE_BINARY
    assert path.stat().st_mode & 0o111, "an installed compiler must be executable"
    assert any(u.endswith("/list.json") for u in urls)
    assert any(u.endswith("solc-linux-amd64-v0.4.19+commit.c4cbbb05") for u in urls)


def test_a_hash_mismatch_installs_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))
    manifest = _manifest(sha="0" * 64)
    with pytest.raises(si.SolcInstallError, match="sha256 mismatch"):
        si.install_solc("0.4.19", downloader=_downloader(manifest), verify_binary=False)
    assert not (tmp_path / "bin" / "solc-0.4.19").exists()


def test_an_unknown_version_is_an_honest_failure(tmp_path, monkeypatch):
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))
    with pytest.raises(si.SolcInstallError, match="not in the registry manifest"):
        si.install_solc("9.9.9", downloader=_downloader(_manifest()),
                        verify_binary=False)


def test_an_unreachable_registry_is_a_failure_not_a_crash(tmp_path, monkeypatch):
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))

    def broken(url: str, timeout: int) -> bytes:
        raise OSError("connection refused")

    path, why = si.ensure_solc("0.4.19", downloader=broken)
    assert path == "" and "connection refused" in why


def test_the_install_policy_is_on_by_default_and_can_be_disabled(monkeypatch):
    monkeypatch.delenv(si.POLICY_ENV, raising=False)
    assert si.install_policy() is True
    monkeypatch.setenv(si.POLICY_ENV, "off")
    assert si.install_policy() is False
    monkeypatch.setenv(si.POLICY_ENV, "0")
    assert si.install_policy() is False


def test_ensure_solc_returns_the_path_or_the_reason(tmp_path, monkeypatch):
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))
    # A runnable stub: ``install_solc`` verifies the installed binary's own
    # ``--version`` before it is accepted.
    stub = b"#!/bin/sh\necho 'solc, the solidity compiler commandline interface'\necho 'Version: 0.4.19+commit.c4cbbb05'\n"
    path, why = si.ensure_solc(
        "0.4.19", downloader=_downloader(_manifest(payload=stub), payload=stub))
    assert why == "" and path.endswith("solc-0.4.19")
    path, why = si.ensure_solc("9.9.9", downloader=_downloader(_manifest()))
    assert path == "" and "9.9.9" in why


def test_a_missing_compiler_is_installed_when_the_policy_allows(tmp_path, monkeypatch):
    """The pragma resolver fetches the exact version instead of blocking."""
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))
    monkeypatch.setenv(si.POLICY_ENV, "on")
    manifest = _manifest()
    monkeypatch.setattr(si, "fetch_manifest", lambda *a, **k: manifest)
    monkeypatch.setattr(si, "_get", _downloader(manifest))

    installed = si.install_solc("0.4.19", downloader=si._get, verify_binary=False)
    # The resolver scans the install dir by name, so the installed binary resolves.
    monkeypatch.setattr(ingest_solc, "_solc_dirs", lambda: [tmp_path / "bin"])
    monkeypatch.setattr(ingest_solc, "_path_solc", lambda: None)
    files = {"A.sol": "pragma solidity 0.4.19;\ncontract A {}\n"}
    resolved, reason = ingest_solc._resolve_pragma_compiler(files, ["A.sol"])
    assert resolved == ("solc", str(installed)), reason


def test_the_policy_off_keeps_no_compiler_and_does_not_download(tmp_path, monkeypatch):
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))
    monkeypatch.setenv(si.POLICY_ENV, "off")
    called = {"downloads": 0}

    def _no_download(*a, **k):
        called["downloads"] += 1
        raise AssertionError("nothing may be downloaded when the policy is off")

    monkeypatch.setattr(si, "_get", _no_download)
    monkeypatch.setattr(ingest_solc, "_solc_dirs", lambda: [tmp_path / "bin"])
    monkeypatch.setattr(ingest_solc, "_path_solc", lambda: None)
    monkeypatch.setattr(ingest_solc, "find_compiler", lambda: None)
    files = {"A.sol": "pragma solidity 0.4.19;\ncontract A {}\n"}
    resolved, reason = ingest_solc._resolve_pragma_compiler(files, ["A.sol"])
    assert resolved is None
    assert "not installed" in reason
    assert called["downloads"] == 0


def test_the_installed_compiler_is_exposed_to_foundry(tmp_path, monkeypatch):
    """``forge`` resolves a pinned solc through svm, not through PATH.

    A host where the compiler was installed and verified still failed
    ``forge test --offline`` with "can't install missing solc 0.8.26 in offline
    mode", because svm had never heard of it.
    """
    monkeypatch.setenv(si.HOME_ENV, str(tmp_path / "bin"))
    path = si.install_solc("0.4.19", downloader=_downloader(_manifest()),
                           verify_binary=False)
    linked = tmp_path / "svm" / "0.4.19" / "solc-0.4.19"
    assert linked.exists()
    assert linked.resolve() == path.resolve()
    assert linked.read_bytes() == FAKE_BINARY
