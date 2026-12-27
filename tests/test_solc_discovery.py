"""A compiler the host can run must be found, wherever it lives.

`_iter_solc_binaries` scanned the svm/solc-select layouts and one level below
each directory, so a package-installed ``solc`` sitting directly in a PATH
directory was invisible: the pipeline reported ``NO_COMPILER`` on a machine
where ``solc --version`` worked, which hides a model the host could build.
"""

from __future__ import annotations

import os
import stat

import blackheart.ingest.solc as solc


def _fake_solc(directory, name="solc", version="0.8.26"):
    path = directory / name
    path.write_text(f"#!/bin/sh\necho 'Version: {version}+commit.8a97fa7a.Linux.g++'\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def test_a_bare_solc_in_a_scanned_directory_is_found(tmp_path, monkeypatch):
    _fake_solc(tmp_path)
    monkeypatch.setattr(solc, "_solc_dirs", lambda: [tmp_path])
    monkeypatch.setattr(solc, "_path_solc", lambda: None)
    versions = solc._installed_solc_versions()
    assert ((0, 8, 26), tmp_path / "solc") in versions


def test_a_versioned_solc_keeps_its_name_version(tmp_path, monkeypatch):
    _fake_solc(tmp_path, "solc-0.4.26", "0.4.26")
    monkeypatch.setattr(solc, "_solc_dirs", lambda: [tmp_path])
    monkeypatch.setattr(solc, "_path_solc", lambda: None)
    assert solc._versioned_solc("0.4.26") == str(tmp_path / "solc-0.4.26")


def test_the_resolver_path_is_consulted(tmp_path, monkeypatch):
    binary = _fake_solc(tmp_path, "solc-real", "0.7.6")
    monkeypatch.setattr(solc, "_solc_dirs", lambda: [])
    monkeypatch.setattr(solc, "_path_solc", lambda: binary)
    assert ((0, 7, 6), binary) in solc._installed_solc_versions()


def test_an_unexecutable_binary_is_ignored(tmp_path, monkeypatch):
    path = tmp_path / "solc"
    path.write_text("not executable")
    os.chmod(path, 0o644)
    monkeypatch.setattr(solc, "_solc_dirs", lambda: [tmp_path])
    monkeypatch.setattr(solc, "_path_solc", lambda: None)
    assert solc._installed_solc_versions() == []
