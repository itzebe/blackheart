"""A toolchain the safety floor refuses to curl|bash installs from its verified release.

The remote-only toolchains (scarb, starknet-foundry, aptos, sui) used to need
BLACKHEART_ALLOW_REMOTE_INSTALLER because their only installer was a shell pipe.
`blackheart.toolchain.release` fetches the pinned official archive over HTTPS,
verifies its SHA-256 against the release's own digest, extracts it and links the
binary -- so they self-provision with no shell pipe and no consent gate. These
tests are hermetic: a fake archive and an injected downloader, no network.
"""

from __future__ import annotations

import hashlib
import io
import tarfile

import blackheart.toolchain.release as _release
from blackheart.toolchain.release import (
    RELEASE_ALIASES,
    RELEASE_DOWNLOADS,
    ReleaseSpec,
    install_release,
    platform_key,
)


def _fake_archive(binary: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = f"#!/bin/sh\necho {binary}-ok\n".encode()
        info = tarfile.TarInfo(f"pkg/{binary}")
        info.size = len(data)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _spec(binary: str, sha: str) -> ReleaseSpec:
    return ReleaseSpec("fake-release", "owner/repo", "v1.2.3", binary, "tar",
                       {platform_key(): ("fake.tar.gz", sha)})


def _install_fake(monkeypatch, tmp_path, *, sha: str):
    archive = _fake_archive("fakebin")
    spec = _spec("fakebin", sha or hashlib.sha256(archive).hexdigest())
    monkeypatch.setitem(RELEASE_DOWNLOADS, "fake-release", spec)
    bin_root = tmp_path / "bin"

    def downloader(_url, dest, _timeout):
        dest.write_bytes(archive)

    result = install_release(
        "fake-release", downloader=downloader,
        resolver=lambda name: str(bin_root / name) if name == "fakebin" else None,
        bin_root=bin_root)
    return result, bin_root


def test_a_verified_release_is_downloaded_extracted_and_linked(monkeypatch, tmp_path):
    result, bin_root = _install_fake(monkeypatch, tmp_path, sha="")
    assert result["installed"], result
    linked = bin_root / "fakebin"
    assert linked.exists(), "the binary was not linked into the install root"
    assert "sha256" in result["command"]


def test_a_sha_mismatch_is_a_documented_failure_not_an_install(monkeypatch, tmp_path):
    result, bin_root = _install_fake(
        monkeypatch, tmp_path, sha="0" * 64)
    assert result["installed"] is False
    assert "SHA-256 mismatch" in result["reason"], result
    assert not (bin_root / "fakebin").exists()


def test_a_platform_with_no_release_is_named(monkeypatch, tmp_path):
    spec = ReleaseSpec("fake-release", "owner/repo", "v1", "fakebin", "tar", {})
    monkeypatch.setitem(RELEASE_DOWNLOADS, "fake-release", spec)
    result = install_release("fake-release", bin_root=tmp_path / "bin",
                             downloader=lambda *a: None)
    assert result["installed"] is False
    assert "no release for this platform" in result["reason"], result


def test_a_starknet_foundry_alias_resolves_to_one_spec():
    assert RELEASE_ALIASES.get("starknet foundry") == "snforge"
    assert "snforge" in RELEASE_DOWNLOADS


def test_command_for_reports_a_verified_release_not_a_curl_pipe():
    from blackheart.toolchain.ensure import _command_for

    for tool in ("scarb", "snforge", "aptos", "sui"):
        command, description = _command_for(tool)
        assert command is not None, tool
        assert command[0] == "<release>", (tool, command)
        assert "verified release" in description, (tool, description)
        assert "curl" not in description.lower()


def test_install_routes_a_release_tool_to_the_release_installer(monkeypatch):
    import blackheart.toolchain.ensure as ensure_mod

    seen = {}

    def fake_install_release(tool, **kwargs):
        seen["tool"] = tool
        return {"installed": True, "command": "verified release x", "binary": "/x/scarb",
                "reason": "", "attempts": []}

    monkeypatch.setattr("blackheart.toolchain.release.install_release",
                        fake_install_release)
    report = ensure_mod._install("scarb", resolver=lambda name: None)
    assert seen["tool"] == "scarb"
    assert report["installed"] is True


def test_clippy_falls_back_to_the_distro_package_without_rustup(monkeypatch):
    from blackheart.toolchain.ensure import _command_for

    monkeypatch.delenv("BLACKHEART_ALLOW_REMOTE_INSTALLER", raising=False)
    monkeypatch.setattr("blackheart.toolchain.ensure.shutil.which",
                        lambda _name: None)
    command, description = _command_for("clippy")
    assert command is not None
    assert "rust-clippy" in command, command
    assert "apt-get" in command, command
