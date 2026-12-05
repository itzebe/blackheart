"""Run a rendered pallet ``cargo test`` in a throwaway crate.

The harness is model-level (a standalone ``Model``, not a ``frame_support``
mock runtime), but ``cargo test`` genuinely compiles and runs it when cargo is
installed. Without cargo the answer is ``UNAVAILABLE``, never a false pass.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .pallet_cargo import render_pallet_cargo_test

CARGO_MANIFEST = """[package]
name = "blackheart_repro"
version = "0.1.0"
edition = "2021"

[lib]
path = "src/lib.rs"
"""


def _cargo() -> str | None:
    from ..engines.solidity.base import resolve_tool

    tool = resolve_tool("cargo")
    if tool is not None:
        return tool.binary
    return shutil.which("cargo")


def run_pallet_cargo(source_path: str, sequence: list[dict],
                     invariant_id: str, real: bool = False) -> dict[str, Any]:
    if real:
        from .pallet_cargo import render_frame_support_template

        pallet = Path(source_path).stem
        try:
            source = Path(source_path).read_text(encoding="utf-8")
        except OSError:
            source = None
        return {"status": "TEMPLATE", "kind": "frame_support_template",
                "harness": render_frame_support_template(pallet, sequence, source)}
    cargo = _cargo()
    if cargo is None:
        return {"status": "UNAVAILABLE", "kind": "model",
                "reason": "cargo is not installed"}
    harness = render_pallet_cargo_test(source_path, sequence, invariant_id)
    if not harness:
        return {"status": "UNMODELLED", "kind": "model",
                "reason": "no Total/Balances accounting shape"}
    with tempfile.TemporaryDirectory() as tmp:
        crate = Path(tmp)
        (crate / "src").mkdir()
        (crate / "Cargo.toml").write_text(CARGO_MANIFEST, encoding="utf-8")
        (crate / "src" / "lib.rs").write_text(harness, encoding="utf-8")
        try:
            proc = subprocess.run([cargo, "test", "--quiet"], cwd=crate,
                                  capture_output=True, text=True, timeout=180)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "ERROR", "kind": "model", "reason": str(exc)}
        output = (proc.stdout + proc.stderr)[-4000:]
        if proc.returncode == 0:
            return {"status": "PASS", "kind": "model", "output": output}
        return {"status": "FAIL", "kind": "model", "output": output}
