"""Acceptance bar for the Abelian transfer-soundness mutation harness.

The harness is environment-gated: it needs the Go toolchain, a built liboqs and a
local pqringctx checkout, none of which exist in CI. When they are absent the
test skips; when they are present it must prove that a tampered transfer
transaction is rejected. A skip is not a pass.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = ROOT / "harnesses" / "abelian-soundness" / "run.py"
SOURCE = pathlib.Path("/workspace/targets/abelian/pqringctx")
_GO = shutil.which("go") or (
    "/workspace/toolchain/go-sdk/bin/go"
    if pathlib.Path("/workspace/toolchain/go-sdk/bin/go").exists() else None
)


@pytest.mark.skipif(_GO is None or not SOURCE.exists(),
                    reason="Go toolchain / local Abelian source not present")
def test_tampered_transfer_transaction_is_rejected():
    env = os.environ.copy()
    env["GO_BIN"] = _GO
    proc = subprocess.run(
        ["python3", str(HARNESS), str(SOURCE)],
        capture_output=True, text=True, env=env, timeout=1800,
    )
    assert proc.returncode == 0, (proc.stdout[-4000:] + proc.stderr[-2000:])
    assert "SOUNDNESS OK" in proc.stdout
