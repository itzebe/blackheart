"""Verified tool registry.

Tracks the security toolchain with honest verification levels. A tool is only
reported as ``functionally_verified`` after a real invocation succeeded — the presence
of a binary on PATH is never treated as success.

Registry rows live in ``blackheart/data/tools.json``. Each row:

    {"name", "category", "installer", "version_cmd", "verify_cmd", "verify_expect",
     "pinned_version", "paid", "state", "version", "verified_at", "notes"}

``state`` is one of: installed | version_verified | functionally_verified | missing |
unsupported. The registry is a *record*; the ``scripts/install-tools.sh`` script
performs installation and this module performs verification.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from typing import Any

from .models import (
    TOOL_FUNCTIONALLY_VERIFIED,
    TOOL_INSTALLED,
    TOOL_MISSING,
    TOOL_UNSUPPORTED,
    TOOL_VERSION_VERIFIED,
)
from .util import read_json, utc_now, write_json

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
REGISTRY_PATH = os.path.join(DATA_DIR, "tools.json")


def load_registry(path: str | None = None) -> dict[str, Any]:
    return read_json(path or REGISTRY_PATH, default={"tools": []}) or {"tools": []}


def _run(cmd: str, timeout: int = 30) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            shlex.split(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return 127, "command not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out.strip()


def verify_tool(tool: dict[str, Any]) -> dict[str, Any]:
    """Verify a single tool: presence -> version -> functional behaviour."""
    name = tool["name"]
    binary = tool.get("binary", name)
    binary_path = shutil.which(binary)
    present = binary_path is not None

    result = {
        "name": name,
        "category": tool.get("category", ""),
        "paid": tool.get("paid", False),
        "pinned_version": tool.get("pinned_version", ""),
        "checked_at": utc_now(),
        "binary_path": binary_path or "",
        "state": TOOL_MISSING,
        "version": "",
        "version_cmd_output": "",
        "verify_cmd_output": "",
        "notes": tool.get("notes", ""),
    }
    if tool.get("paid", False):
        result["state"] = TOOL_UNSUPPORTED
        result["notes"] = (result["notes"] + " [paid: excluded by zero-cost rule]").strip()
        return result
    if not present:
        return result

    version_cmd = tool.get("version_cmd")
    if version_cmd:
        rc, out = _run(version_cmd)
        result["version_cmd_output"] = out[:400]
        if rc == 0:
            result["version"] = out.splitlines()[0] if out else ""
            result["state"] = TOOL_VERSION_VERIFIED
    else:
        result["state"] = TOOL_INSTALLED

    verify_cmd = tool.get("verify_cmd")
    if verify_cmd:
        rc, out = _run(verify_cmd, timeout=tool.get("verify_timeout", 60))
        result["verify_cmd_output"] = out[:600]
        expect = tool.get("verify_expect", "")
        if rc == 0 and (not expect or expect in out):
            result["state"] = TOOL_FUNCTIONALLY_VERIFIED
        else:
            result["notes"] = (result["notes"] + f" [functional verify failed rc={rc}]").strip()
    return result


def verify_all(registry: dict[str, Any] | None = None) -> dict[str, Any]:
    registry = registry or load_registry()
    rows = [verify_tool(t) for t in registry.get("tools", [])]
    summary: dict[str, int] = {}
    for r in rows:
        summary[r["state"]] = summary.get(r["state"], 0) + 1
    return {
        "verified_at": utc_now(),
        "tools": rows,
        "summary": summary,
        "required_missing": [
            r["name"]
            for r in rows
            if not r["notes"].endswith("optional]") and r["state"] == TOOL_MISSING
        ],
    }


def save_report(report: dict[str, Any], path: str) -> None:
    write_json(path, report)
