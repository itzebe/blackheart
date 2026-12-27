"""Acceptance bar for the Abelian P2P txo-parser fuzzer.

Environment-gated: needs the Go toolchain, liboqs and a local abec checkout.
When present it must run cleanly (no panics) on correctly-sized random scripts.
A non-makeslice panic would be a novel unauthenticated P2P node crash and fails
this test.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = ROOT / "harnesses" / "abelian-txofuzz"
ABEC = pathlib.Path("/workspace/targets/abelian/abec")
_GO = shutil.which("go") or (
    "/workspace/toolchain/go-sdk/bin/go"
    if pathlib.Path("/workspace/toolchain/go-sdk/bin/go").exists() else None
)


@pytest.mark.skipif(_GO is None or not (ABEC / "go.mod").exists(),
                    reason="Go toolchain / local abec source not present")
def test_txo_parser_does_not_panic_on_crafted_scripts():
    env = os.environ.copy()
    env["PATH"] = str(pathlib.Path(_GO).parent) + os.pathsep + env.get("PATH", "")
    proc = subprocess.run(
        [_GO, "run", "."], cwd=HARNESS, capture_output=True, text=True, env=env,
        timeout=900,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    assert proc.returncode == 0, out[-3000:]
    assert "0 NOVEL panics" in out, out[-2000:]
