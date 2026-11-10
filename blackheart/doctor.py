"""Environment and readiness report."""

from __future__ import annotations

import platform
import shutil
import sys
from pathlib import Path

from . import __version__, paths, toolchain


def _git_sha() -> str:
    import subprocess
    try:
        out = subprocess.run(
            ["git", "-C", str(paths.home()), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() or "(no commits)"
    except Exception:
        return "(unavailable)"


def report() -> str:
    lines = [
        f"BLACKHEART {__version__}",
        f"root        : {paths.home()}",
        f"git         : {_git_sha()}",
        f"python      : {sys.version.split()[0]} ({sys.executable})",
        f"platform    : {platform.system()} {platform.release()} {platform.machine()}",
        f"libc        : {platform.libc_ver()[0] or 'n/a'}",
        "",
        "Layout:",
    ]
    for name in ("registry", "agents", "skills", "install", "selftest", "templates", "engagements"):
        p = paths.home() / name
        lines.append(f"  {'ok ' if p.exists() else 'MISSING'} {name}/")

    lines.append("")
    lines.append("Toolchain (deep):")
    results = toolchain.check_all(deep=True)
    lines.append(toolchain.render_table(results))
    counts = toolchain.summary(results)
    lines.append("")
    lines.append("Summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))

    functional = counts.get(toolchain.FUNCTIONALLY_VERIFIED, 0)
    lines.append("")
    if functional == 0:
        lines.append("WARNING: no tool is functionally verified. Run install/install.sh.")
    else:
        lines.append(f"{functional} tool(s) functionally verified.")

    # authorization registry presence
    prog_dir = paths.registry_dir() / "programs"
    programs = sorted(p.stem for p in prog_dir.glob("*.json")) if prog_dir.exists() else []
    lines.append("")
    lines.append("Authorization programs: " + (", ".join(programs) if programs else "(none recorded)"))
    return "\n".join(lines)
