"""Install the toolchain a detected stack needs, through the repository's own installers.

:func:`blackheart.toolchain.provision.plan_provision` says which registered tools a
stack needs and which are absent. This module is the consented install step for
``ingest --install-tools``:

    detect the stack -> plan the tools -> install the missing ones through a
    pinned / official recipe -> re-plan -> report installed / failed / manual

It never invents a command. A tool maps to exactly one of:

* the repository's pinned engine installer (``engines bootstrap``, which installs
  the manifest's pinned versions), or
* an official package-manager command recorded in
  :data:`blackheart.toolchain.provision.PROVISION_SPECS` (``pip``/``cargo``/``go``/
  ``npm``), or
* the repository's own ``install.sh`` for an ``apt``/scanner tool -- only when the
  operator passes ``allow_repo_installer=True``, because that script runs remote
  installers and may need elevation.

A ``manual`` tool (no safe recipe) is reported with its official docs and never
run. A raw ``curl | bash`` is never used. The report is fail-closed: ``status`` is
``READY`` only when every binary-checkable tool is present after the attempt, so a
tool that did not land is never reported as installed.
"""

from __future__ import annotations

import subprocess
from typing import Callable, Optional

from .provision import ProvisionStep, plan_provision

#: The repository's pinned engine installer. It installs the manifest's pinned
#: versions into isolated venvs; it is the only recipe for the EVM engines.
ENGINES_BOOTSTRAP = "python3 -m blackheart engines bootstrap"
#: The repository's own scanner installer. It runs remote installers and may need
#: elevation, so it is never run without explicit consent.
REPO_INSTALLER = "./install.sh --core"

#: Kinds whose recorded command is an official package manager and safe to run.
_SAFE_KINDS = {"pip", "cargo", "go", "npm"}
#: Kinds the repository's pinned engine installer covers.
_ENGINE_KINDS = {"engines", "solc"}


def _installer_for(step: ProvisionStep, *,
                   allow_repo_installer: bool) -> tuple[Optional[str], str]:
    """The command that installs ``step``, or ``(None, why)`` when none is safe."""
    spec = step.spec
    if spec is None:
        return None, "no registered installer"
    if spec.kind in _SAFE_KINDS:
        return spec.command, ""
    if spec.kind in _ENGINE_KINDS:
        return ENGINES_BOOTSTRAP, ""
    if spec.kind in {"apt", "install.sh"}:
        if allow_repo_installer:
            return REPO_INSTALLER, ""
        return None, ("the repository installer (install.sh) is not run without "
                      "allow_repo_installer")
    return None, f"{spec.kind} has no safe installer; see {spec.docs}"


def provision(source: str, *, install: bool = False,
              runner: Optional[Callable[[str], int]] = None,
              resolver: Optional[Callable[[str], bool]] = None,
              allow_repo_installer: bool = False) -> dict:
    """Plan and (with ``install``) run the missing tools, then report what landed.

    ``runner`` and ``resolver`` are injectable so the plan is testable without a
    network. ``install`` is the explicit consent gate: without it this is a plan
    that names the exact commands.
    """
    plan = plan_provision(source, resolver=resolver)
    already = [step.tool for step in plan.steps if step.installed is True]
    manual = [step.to_dict() for step in plan.steps if step.installed is None]

    commands: list[dict] = []
    seen: set[str] = set()
    for step in plan.missing:
        command, why = _installer_for(step, allow_repo_installer=allow_repo_installer)
        if command is None:
            manual.append({**step.to_dict(), "reason": why})
            continue
        if command in seen:
            continue
        seen.add(command)
        commands.append({"tool": step.tool, "command": command})

    before_missing = {step.tool for step in plan.missing if step.tool}
    attempted = {entry["tool"] for entry in commands}
    ran: list[dict] = []
    if install:
        run = runner or _run_command
        for entry in commands:
            code = run(entry["command"])
            ran.append({**entry, "exit": code})
        plan = plan_provision(source, resolver=resolver)  # re-plan: did it land?

    present = {step.tool for step in plan.steps if step.installed is True}
    # Every tool that went from missing to present, not only the one that named
    # the command: ``engines bootstrap`` installs several at once.
    installed = sorted(before_missing & present)
    failed = [entry for entry in ran if entry["exit"] != 0]
    if install:
        failed_tools = {entry["tool"] for entry in failed}
        for tool in sorted(attempted - present - failed_tools):
            failed.append({"tool": tool, "command": "", "exit": None,
                           "reason": "still missing after the install"})
    remaining = [step.to_dict() for step in plan.steps if step.installed is False]

    if plan.status == "BLOCKED":
        status = "BLOCKED"
    elif remaining:
        status = "MISSING"
    else:
        status = "READY"
    return {
        "source": str(source),
        "status": status,
        "install": install,
        "languages": list(plan.languages),
        "already_present": already,
        "commands": commands,
        "ran": ran,
        "installed": installed,
        "failed": failed,
        "manual": manual,
        "remaining": remaining,
        "compile": list(plan.compile),
        "notes": list(plan.notes),
    }


def render(report: dict) -> str:
    """A one-block human summary of a provision report."""
    lines = [f"toolchain {report['status']}: {report['source']}"]
    if report["languages"]:
        lines.append(f"  languages: {', '.join(report['languages'])}")
    if report["already_present"]:
        lines.append(f"  present: {', '.join(report['already_present'])}")
    if report["install"]:
        if report["installed"]:
            lines.append(f"  installed: {', '.join(report['installed'])}")
        if report["failed"]:
            lines.append("  could not install: "
                         + ", ".join(str(entry["tool"]) for entry in report["failed"]))
    elif report["commands"]:
        lines.append("  would install: "
                     + ", ".join(str(entry["tool"]) for entry in report["commands"]))
    if report["manual"]:
        lines.append("  manual (not run): "
                     + ", ".join(str(entry["tool"] or entry["language"])
                                 for entry in report["manual"]))
    if report["remaining"]:
        lines.append("  still missing: "
                     + ", ".join(str(entry["tool"] or entry["language"])
                                 for entry in report["remaining"]))
    return "\n".join(lines)


def _run_command(command: str) -> int:
    try:
        return subprocess.run(command, shell=True, check=False,
                              capture_output=True).returncode
    except Exception:  # noqa: BLE001 -- a missing shell/tool is a non-zero exit
        return 127


__all__ = ["provision", "render", "ENGINES_BOOTSTRAP", "REPO_INSTALLER"]
