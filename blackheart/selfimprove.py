"""Close a depth gap automatically, under the operator's standing word.

The question this module answers is the one an engagement asks at the moment it
is blocked: *the target needs a chain I cannot execute / a tool I do not have --
make BLACKHEART able to do it, now, and keep the fact that it learned.*

Two rules make that safe and honest:

* **The operator's word is the gate.** ``apply`` refuses to act without
  ``authorized_by``. With it, every install and every scaffold runs unattended --
  including the one class the toolchain otherwise holds back (a remote installer
  pipe), which needs the same word plus ``allow_remote_installer`` and is recorded
  as its own consent event. Nothing else is asked for.
* **The floor does not move.** This module installs, scaffolds and records. It
  never runs git, never edits the package's own source, never touches a target,
  and never marks a chain deep because a scaffold exists. A scaffolded skill is a
  *plan*; the depth stays exactly what :mod:`blackheart.depth` measured.

Every action is appended to a hash-chained ledger, so what the tool installed on
its own is auditable later, and a deleted entry is detectable by
:func:`blackheart.integrity.verify_chain`.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from . import depth, languages
from .chainedlog import ChainedLog
from .mission_integrity import find_active_mission
from .toolchain import ensure as _ensure

try:  # pragma: no cover - the public resolver when it exists
    from .toolchain import resolve_tool as _resolve_tool  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover
    _resolve_tool = _ensure._resolve  # type: ignore[attr-defined]

ensure_tool = _ensure.ensure_tool

REMOTE_ENV = "BLACKHEART_ALLOW_REMOTE_INSTALLER"
LEDGER_NAME = "ledger.jsonl"

PLANNED = "PLANNED"
DONE = "DONE"
COULD_NOT = "COULD_NOT"
REFUSED = "REFUSED"


class SelfImproveNotAuthorized(RuntimeError):
    """Raised when ``apply`` is called without the operator's word."""


@dataclass
class Action:
    kind: str
    target: str
    status: str = PLANNED
    detail: str = ""
    command: str = ""


@dataclass
class Report:
    source: str
    authorized_by: str
    root: str
    actions: list[Action] = field(default_factory=list)
    ledger: str = ""

    def by_status(self, status: str) -> list[Action]:
        return [a for a in self.actions if a.status == status]

    @property
    def installed(self) -> list[Action]:
        return self.by_status(DONE)

    @property
    def failed(self) -> list[Action]:
        return self.by_status(COULD_NOT)


_SKILL_TEMPLATE = """---
name: {slug}-review
description: Review {language} code. BLACKHEART has {status} depth on this chain
  (tier {tier}), so this skill states the honest limit rather than pretending to a
  model it does not have.
---

# {language} review ({status})

BLACKHEART's deepest layer for {language} is **{status}** (tier `{tier}`).

## What that means

{limitation}

## The next action (from `blackheart depth-scan`)

{next_action}

## How to work this chain today

1. Run the rule pack (`blackheart scan <path>`) and treat every hit as a lead.
2. For each lead, write the declarative reproduction a spec can express and run it
   (`blackheart lang-repro --spec FILE`) when a reproduction adapter exists.
3. Where no model exists, say so in the finding record: a clean scan is not a
   secure program, and a replay is not a certification.

Do not describe a lead from this chain as a finding. Scaffolding this skill does
not raise the tier; only an executable model does.
"""

_ACCEPTANCE_TEMPLATE = '''"""Acceptance bar scaffolded by `blackheart selfimprove` for {language}.

The gap: {next_action}

Raise the tier only with a measurement. When a model exists, replace this file
with a test that derives it from a real fixture, produces a witness on the
vulnerable contract, and holds on the guarded twin (see docs/LANGUAGES.md).
"""

import pytest


@pytest.mark.skip(reason="no executable model for {language} yet: {status}")
def test_{func}_model_is_derived_and_certified():
    raise AssertionError("scaffold: replace with the real acceptance bar")
'''

_BACKLOG_TEMPLATE = {
    "language": "",
    "status": "",
    "tier": "",
    "next_action": "",
    "acceptance": "",
    "scaffolded_skill": "",
}


def _slug(name: str) -> str:
    return "".join(c.lower() if c.isalnum() else "-" for c in name).strip("-")


def _store(root: Path) -> Path:
    directory = root / "research" / "private" / "selfimprove"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _scaffold_skill(root: Path, chain: depth.ChainDepth, directory: Path) -> Optional[Path]:
    slug = _slug(chain.language)
    existing = list((root / "skills").glob(f"*{slug}*")) if (root / "skills").is_dir() else []
    if existing:
        return None
    path = root / "skills" / f"{slug}-review" / "SKILL.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        _SKILL_TEMPLATE.format(
            slug=slug,
            language=chain.language,
            status=chain.status,
            tier=chain.tier,
            limitation=chain.limitation or "No model is registered for this chain.",
            next_action=chain.next_action,
        ),
        encoding="utf-8",
    )
    return path


def _scaffold_acceptance(chain: depth.ChainDepth, directory: Path) -> Path:
    slug = _slug(chain.language)
    path = directory / "scaffold" / f"test_{slug}_depth.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        _ACCEPTANCE_TEMPLATE.format(
            language=chain.language,
            status=chain.status,
            next_action=chain.next_action,
            func=slug.replace("-", "_"),
        ),
        encoding="utf-8",
    )
    return path


def _record_backlog(directory: Path, entry: dict) -> Path:
    path = directory / "backlog.json"
    data: dict[str, list] = {"entries": []}
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            data = {"entries": []}
    entries = data.setdefault("entries", [])
    if not any(e.get("language") == entry.get("language") for e in entries):
        entries.append(entry)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def plan(source: str | Path, *, root: str | Path) -> list[Action]:
    """What ``apply`` would do. Pure: reads the tree and the registry only."""

    report = depth.scan(source)
    actions: list[Action] = []
    seen_tools: set[str] = set()
    for chain in report.chains:
        language = languages.get(chain.language)
        if language is None:  # pragma: no cover - scan() only emits registry names
            continue
        for tool in language.tools:
            if tool in seen_tools:
                continue
            seen_tools.add(tool)
            missing = _resolve_tool(tool) is None
            actions.append(
                Action(
                    kind="install",
                    target=tool,
                    status=PLANNED if missing else DONE,
                    detail=f"needed by {chain.language}"
                    + ("" if missing else " (already resolvable)"),
                    command=f"blackheart tools install {tool}",
                )
            )
        if chain.shallow:
            actions.append(
                Action(
                    kind="skill",
                    target=f"skills/{_slug(chain.language)}-review/SKILL.md",
                    detail=chain.next_action,
                )
            )
            actions.append(
                Action(
                    kind="backlog",
                    target=f"research/private/selfimprove/scaffold/test_{_slug(chain.language)}_depth.py",
                    detail=chain.next_action,
                )
            )
    return actions


def apply(
    source: str | Path,
    *,
    root: str | Path,
    authorized_by: str,
    allow_remote_installer: bool = False,
    ledger_path: str | Path | None = None,
    runner: Optional[Callable[[list[str]], tuple[int, str]]] = None,
    mission: Optional[Any] = None,
) -> Report:
    """Install what is missing, scaffold what has no model, and record both."""

    if not authorized_by or not authorized_by.strip():
        raise SelfImproveNotAuthorized(
            "selfimprove refuses to act without the operator's word: pass --authorized-by NAME"
        )

    # The mission in force is discovered when none was passed, so provisioning
    # cannot displace an assignment just because this caller forgot the argument.
    if mission is None:
        mission = find_active_mission()

    if mission is not None:
        mission.enter_maintenance(
            "selfimprove.apply",
            reason="provision a missing engine or tool so the active mission can continue",
            scope=[str(source)],
            return_to=mission.record.phase,
        )
    return_phase = mission.record.phase if mission is not None else ""

    root_path = Path(root).expanduser().resolve()
    directory = _store(root_path)
    ledger_file = Path(ledger_path).expanduser() if ledger_path else directory / LEDGER_NAME
    ledger = ChainedLog(ledger_file)

    report = Report(
        source=str(Path(source).expanduser().resolve()),
        authorized_by=authorized_by.strip(),
        root=str(root_path),
        ledger=str(ledger_file),
    )

    consent = Action(
        kind="authorize",
        target=report.authorized_by,
        status=DONE,
        detail="standing grant: install, scaffold and record unattended"
        + (", including remote installer pipes" if allow_remote_installer else ""),
    )
    report.actions.append(consent)
    ledger.append(
        f"authorize:{report.authorized_by}",
        {
            "kind": "authorize",
            "authorized_by": report.authorized_by,
            "allow_remote_installer": bool(allow_remote_installer),
        },
    )

    previous_remote = os.environ.get(REMOTE_ENV)
    if allow_remote_installer:
        os.environ[REMOTE_ENV] = "1"
    try:
        depth_report = depth.scan(source)
        needed: dict[str, list[str]] = {}
        for chain in depth_report.chains:
            declared = languages.get(chain.language)
            for tool in declared.tools if declared is not None else ():
                needed.setdefault(tool, []).append(chain.language)
        handled: set[str] = set()
        for chain in depth_report.chains:
            language = languages.get(chain.language)
            if language is None:  # pragma: no cover
                continue

            for tool in language.tools:
                if tool in handled:
                    continue
                handled.add(tool)
                needs = ", ".join(sorted(set(needed.get(tool, [chain.language]))))
                if _resolve_tool(tool) is not None:
                    action = Action(
                        kind="install",
                        target=tool,
                        status=DONE,
                        detail=f"needed by {needs}; already resolvable",
                    )
                else:
                    try:
                        if runner is None:
                            ensure_tool(tool, install=True)
                        else:
                            ensure_tool(tool, install=True, runner=runner)
                    except TypeError:  # an installer without a runner seam
                        ensure_tool(tool, install=True)
                    except Exception as exc:  # noqa: BLE001 - reported, never hidden
                        action = Action(
                            kind="install",
                            target=tool,
                            status=COULD_NOT,
                            detail=f"{needs}: {exc}",
                        )
                        report.actions.append(action)
                        ledger.append(
                            f"install:{tool}",
                            {"kind": "install", "target": tool, "status": COULD_NOT,
                             "detail": action.detail},
                        )
                        continue
                    resolved = _resolve_tool(tool) is not None
                    action = Action(
                        kind="install",
                        target=tool,
                        status=DONE if resolved else COULD_NOT,
                        detail=(
                            f"needed by {needs}; re-resolved"
                            if resolved
                            else f"needed by {needs}; installer finished but "
                            f"the resolver still cannot find it (not installed)"
                        ),
                    )
                report.actions.append(action)
                ledger.append(
                    f"install:{tool}",
                    {"kind": "install", "target": tool, "status": action.status,
                     "detail": action.detail},
                )

            if chain.shallow:
                skill = _scaffold_skill(root_path, chain, directory)
                action = Action(
                    kind="skill",
                    target=str(skill.relative_to(root_path)) if skill else
                    f"skills/{_slug(chain.language)}-review/SKILL.md",
                    status=DONE if skill else DONE,
                    detail=chain.next_action if skill else "a skill for this chain already exists",
                )
                report.actions.append(action)
                ledger.append(
                    f"skill:{chain.language}",
                    {"kind": "skill", "target": action.target, "status": action.status,
                     "created": bool(skill)},
                )

                acceptance = _scaffold_acceptance(chain, directory)
                _record_backlog(
                    directory,
                    {
                        **_BACKLOG_TEMPLATE,
                        "language": chain.language,
                        "status": chain.status,
                        "tier": chain.tier,
                        "next_action": chain.next_action,
                        "acceptance": str(acceptance.relative_to(root_path)),
                        "scaffolded_skill": action.target,
                    },
                )
                report.actions.append(
                    Action(
                        kind="backlog",
                        target=str(acceptance.relative_to(root_path)),
                        status=DONE,
                        detail=chain.next_action,
                    )
                )
                ledger.append(
                    f"backlog:{chain.language}",
                    {"kind": "backlog", "target": str(acceptance.relative_to(root_path)),
                     "status": DONE},
                )
    finally:
        if allow_remote_installer:
            if previous_remote is None:
                os.environ.pop(REMOTE_ENV, None)
            else:
                os.environ[REMOTE_ENV] = previous_remote
        if mission is not None:
            mission.exit_maintenance(
                "selfimprove.apply",
                reason="provision a missing engine or tool so the active mission can continue",
                scope=[str(source)],
                return_to=return_phase,
            )

    return report


def render(report: Report) -> str:
    installed = report.by_status(DONE)
    failed = report.by_status(COULD_NOT)
    lines = [
        f"selfimprove: {len(report.actions)} action(s) for {report.source}",
        f"  authorized by: {report.authorized_by}",
        f"  ledger: {report.ledger}",
        "",
    ]
    for action in report.actions:
        lines.append(f"  {action.status:<9} {action.kind:<9} {action.target}")
        if action.detail:
            lines.append(f"            {action.detail}")
    lines.append("")
    if failed:
        lines.append(
            f"COULD_NOT: {len(failed)} action(s) needed a human -- a tool that did not "
            f"re-resolve is not installed, and a scaffold is not a model"
        )
    else:
        lines.append(
            f"every action completed ({len(installed)}); a scaffolded skill does not "
            f"raise a tier -- only an executable model does"
        )
    return "\n".join(lines)
