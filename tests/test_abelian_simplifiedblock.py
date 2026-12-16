"""Acceptance bar for the Abelian MsgSimplifiedBlock DoS reproduction.

Environment-gated: it needs the Go toolchain and a local abec checkout (the
harness module `replace`s abec to /workspace/targets/abelian/abec). Skips
otherwise. When it runs it must show the verifier crashing on a crafted
txCount, i.e. the unbounded allocation is real.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = ROOT / "harnesses" / "abelian-simplifiedblock"
ABEC = pathlib.Path("/workspace/targets/abelian/abec")
_GO = shutil.which("go") or (
    "/workspace/toolchain/go-sdk/bin/go"
    if pathlib.Path("/workspace/toolchain/go-sdk/bin/go").exists() else None
)


@pytest.mark.skipif(_GO is None or not (ABEC / "go.mod").exists(),
                    reason="Go toolchain / local abec source not present")
def test_simplified_block_unbounded_txcount_crashes():
    env = os.environ.copy()
    env["PATH"] = str(pathlib.Path(_GO).parent) + os.pathsep + env.get("PATH", "")
    proc = subprocess.run(
        [_GO, "run", "."], cwd=HARNESS, capture_output=True, text=True, env=env,
        timeout=900,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    assert "REPRODUCED" in out, out[-3000:]
    assert "makeslice: len out of range" in out, out[-3000:]
