#!/usr/bin/env python3
"""Run the Abelian MLP transfer soundness mutation harness.

Copies a pqringctx tree to a temporary directory, drops an in-package Go test
that generates a valid transfer transaction and tampers with it, and asserts the
verifier rejects every tamper. Read-only against the source: the tree is copied,
never modified. Requires the Go toolchain and a built liboqs (see
docs/ABELIAN.md); without them the pytest wrapper skips.

Exit 0 = every tamper rejected (sound); 1 = a tamper was accepted (soundness
failure); 2 = the harness did not run cleanly.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

DEFAULT_SOURCE = "/workspace/targets/abelian/pqringctx"


def main(argv: list[str]) -> int:
    source = pathlib.Path(argv[1] if len(argv) > 1 else DEFAULT_SOURCE)
    if not (source / "go.mod").exists():
        print(f"no pqringctx module at {source}", file=sys.stderr)
        return 2
    here = pathlib.Path(__file__).resolve().parent
    harness = (here / "soundness_harness_test.go").read_text(encoding="utf-8")
    go = os.environ.get("GO_BIN", "go")

    work = pathlib.Path(tempfile.mkdtemp(prefix="abelian-soundness-"))
    dest = work / "pqringctx"
    shutil.copytree(source, dest)
    (dest / "soundness_harness_test.go").write_text(harness, encoding="utf-8")

    env = os.environ.copy()
    env.setdefault("GOFLAGS", "-mod=mod")
    try:
        proc = subprocess.run(
            [go, "test", "-run", "TestSoundnessHarness", "-v", "."],
            cwd=dest, env=env, capture_output=True, text=True, timeout=1800,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"harness could not run: {exc}", file=sys.stderr)
        return 2
    output = (proc.stdout or "") + (proc.stderr or "")
    print(output[-8000:])

    accepted = output.count("ACCEPTED ")
    if accepted:
        print(f"SOUNDNESS FAILURE: {accepted} tampered transaction(s) accepted",
              file=sys.stderr)
        return 1
    if proc.returncode != 0:
        print("HARNESS DID NOT RUN CLEANLY", file=sys.stderr)
        return 2
    print("SOUNDNESS OK: every tampered transfer transaction was rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
