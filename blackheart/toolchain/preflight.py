"""Bring a tree's toolchain up before the run needs it -- for every entry point.

``ensure_stack`` was called by the source pipeline and nowhere else, so the same
tree got its tools installed through ``blackheart pipeline --source`` and did not
through ``blackheart hunt --source``, ``blackheart bugfactory`` or any other
command that reads the same stack. A toolchain is a property of the *tree*, not
of the command that opened it, so the preflight lives here and one seam
(:func:`blackheart.cli._refuse_local_work`) calls it for every work command.

Three rules are load-bearing:

* **The detected stack decides the tools.** ``plan_provision`` maps the tree's
  languages onto the registry, so a Solidity tree never triggers a Rust install
  and a tree with no tool-using language costs one plan and nothing else.
* **Once per process per tree.** Planning is a full tree walk; a run that opens
  the same tree in three places must not plan it three times.
* **It never raises and never refuses.** A tool no recipe can provide is
  reported with its reason; the run continues and its own verdict names the gap.
  Installation is not execution, and a preflight failure is not a finding.

``BLACKHEART_AUTO_INSTALL=off`` disables the install -- the report says so -- for
a host that must not change and for the test suite.
"""

from __future__ import annotations

import os
from typing import Any, Optional

#: Reports already computed in this process, keyed by the resolved tree.
_PREPARED: dict[str, dict] = {}


def _empty_report(source: str, status: str, **extra: Any) -> dict:
    report = {
        "status": status,
        "source": source,
        "present": [],
        "installed": [],
        "unavailable": [],
        "languages": [],
        "compile": [],
        "plan_status": "UNKNOWN",
    }
    report.update(extra)
    return report


def prepare_source(source: str | os.PathLike, *, install: Optional[bool] = None) -> dict:
    """Make the tools the detected stack needs resolvable; report what happened.

    ``status`` is ``READY`` (every planned tool is present), ``MISSING`` (at
    least one could not be made resolvable, with the reason in
    ``unavailable``), ``DISABLED`` (auto-install off), ``NO_SOURCE`` (nothing to
    plan) or ``ERROR`` (the plan itself failed -- reported, never raised).
    """
    from .ensure import auto_install_enabled, ensure_stack

    path = str(source or "")
    if not path:
        return _empty_report("", "NO_SOURCE")
    key = os.path.abspath(path)
    if key in _PREPARED:
        return _PREPARED[key]

    enabled = auto_install_enabled() if install is None else bool(install)
    if not enabled:
        report = _empty_report(path, "DISABLED")
        _PREPARED[key] = report
        return report

    try:
        report = dict(ensure_stack(path))
        report.setdefault("source", path)
        report["status"] = "MISSING" if report.get("unavailable") else "READY"
    except Exception as exc:  # a plan that cannot read the tree is a report
        report = _empty_report(
            path, "ERROR", error=f"{type(exc).__name__}: {exc}",
        )
    _PREPARED[key] = report
    return report


def summary_line(report: dict) -> str:
    """One line for the operator, or ``""`` when there is nothing worth saying."""
    status = report.get("status", "")
    if status == "DISABLED":
        return ("toolchain: auto-install is off (BLACKHEART_AUTO_INSTALL=off), so "
                "the stack's tools are not provisioned")
    if status == "NO_SOURCE":
        return ""
    if status == "ERROR":
        return f"toolchain: the stack could not be planned ({report.get('error', '')})"
    languages = ", ".join(report.get("languages") or []) or "unknown stack"
    installed = report.get("installed") or []
    unavailable = report.get("unavailable") or []
    if unavailable:
        named = ", ".join(f"{row['tool']} ({row['reason']})" for row in unavailable[:4])
        more = f" (+{len(unavailable) - 4} more)" if len(unavailable) > 4 else ""
        return f"toolchain: not available for {languages}: {named}{more}"
    if installed:
        return f"toolchain: installed {', '.join(installed)} for {languages}"
    return ""


def reset_prepared() -> None:
    """Forget the per-process memo (a test, or a caller that changed the tree)."""
    _PREPARED.clear()


__all__ = ["prepare_source", "reset_prepared", "summary_line"]
