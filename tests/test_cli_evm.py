"""The EVM commands are wired to the tested engines, not to new logic."""

from __future__ import annotations

import json

from blackheart.cli import main


def _window() -> bytes:
    return bytes([
        0x60, 0x00, 0x35, 0x61, 0x02, 0xEE, 0x10,
        0x60, 0x00, 0x35, 0x61, 0x03, 0x20, 0x10, 0x15, 0x16,
        0x60, 0x14, 0x57, 0x00, 0x5B,
        0x60, 0x00, 0x60, 0x00, 0xFD,
    ])


def _guarded() -> bytes:
    return bytes([
        0x60, 0x00, 0x35, 0x61, 0x03, 0x20, 0x10,
        0x60, 0x0B, 0x57, 0x00, 0x5B,
        0x60, 0x00, 0x60, 0x00, 0xFD,
    ])


_BRANCH = bytes([0x60, 0x00, 0x35, 0x60, 0x07, 0x57, 0x00, 0x5B, 0x00])


def _write(tmp_path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text)
    return str(path)


def test_symbolic_evm_reports_a_reverted_path(tmp_path, capsys):
    code = _write(tmp_path, "window.hex", _window().hex())
    rc = main(["symbolic-evm", code, "--input", "cd0=0..1000"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["reverted"] >= 1
    assert payload["paths_detail"]


def test_evm_diff_reports_the_window_divergence(tmp_path, capsys):
    vulnerable = _write(tmp_path, "v.hex", _window().hex())
    guarded = _write(tmp_path, "g.hex", _guarded().hex())
    rc = main(["evm-diff", vulnerable, guarded, "--words", "751"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["divergences"]


def test_evm_fuzz_covers_both_sides_of_a_branch(tmp_path, capsys):
    code = _write(tmp_path, "branch.hex", _BRANCH.hex())
    rc = main(["evm-fuzz", code, "--iterations", "100", "--seed", "1"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert 6 in payload["covered"]
    assert 7 in payload["covered"]


def test_verified_model_models_a_decompiled_surface(tmp_path, capsys):
    text = _write(tmp_path, "decompiled.txt",
                  "function transfer(address,uint256) external\n")
    rc = main(["verified-model", "1", "0x0000000000000000000000000000000000000000",
               "--decompiled", text])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["status"] == "UNMODELLED"
    assert payload["binding"]["source"] == "decompiled"
