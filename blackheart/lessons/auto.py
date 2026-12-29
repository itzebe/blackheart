"""Automatically ingest a tree: install its stack, derive its model, generate relations.

The learned corpus can name a mechanism the engine has never modelled. The honest
way to close that gap is not to write a synthetic ``Target`` from a sentence --
that would be a fake model. It is to use the real artifacts the repository already
has:

* **install** what the detected stack needs, through the same pinned / official
  recipes ``ingest --install-tools`` uses (the plan is fail-closed: a tool that did
  not land is reported, not assumed);
* **derive** the model from the tree's own source -- the language registry decides
  whether a model exists, and a language with no executable model says so;
* **generate** the state relations from that model's behaviour and resolve an
  oracle automatically (a guarded twin, a peer in the tree, or a registered model
  implementing the same operations), which is what ``blackheart unnamed`` does;
* optionally **promote** the ``UNNAMED`` relations to class records and
  failing-first scaffolds.

So a new bug type is *modelled* when the source yields a relation, *installed*
when a real engine reads the shape, and *BLIND* when neither is possible. None of
the three is presented as a finding.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from ..relations.unnamed import UnnamedReport, investigate
from ..toolchain.autoprovision import provision


@dataclass
class AutoReport:
    source: str
    status: str
    install: dict
    model: Optional[UnnamedReport] = None
    promoted: list[dict] | None = None
    detail: str = ""

    @property
    def model_derived(self) -> bool:
        return self.model is not None and self.model.generated > 0

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "status": self.status,
            "model_derived": self.model_derived,
            "install": self.install,
            "model": self.model.to_dict() if self.model is not None else None,
            "promoted": list(self.promoted or []),
            "detail": self.detail,
            "note": ("a derived relation is a lead about the target's model; "
                     "a promoted class is a plan until a vulnerable/guarded pair "
                     "is registered and proven"),
        }


def _status(report: UnnamedReport, install: dict) -> str:
    if not report.generated:
        return "BLIND"
    if report.declared or report.unnamed:
        return report.verdict
    if not report.model_complete or report.truncated:
        return "INCOMPLETE"
    return report.verdict


def auto_ingest(source: str, *, contract: str = "",
                depth: int = 3, budget: int = 20_000,
                promote_dir: str = "", install_tools: bool = True,
                allow_repo_installer: bool = False,
                runner: Optional[Callable[[str], int]] = None,
                resolver: Optional[Callable[[str], bool]] = None) -> AutoReport:
    """One command from a tree to an installed toolchain and a real relation model.

    ``install_tools=False`` still plans the toolchain (the command names what is
    missing); it never turns a plan into an install. ``runner``/``resolver`` are
    injectable so the orchestration is testable without a network or a shell.
    """
    install = provision(source, install=install_tools,
                        runner=runner, resolver=resolver,
                        allow_repo_installer=allow_repo_installer)
    report = investigate(path=source, contract=contract, depth=depth,
                         budget=budget, provision=True)
    status = _status(report, install)
    promoted: list[dict] = []
    if promote_dir and report.unnamed:
        from ..relations.promote import promote

        promoted = promote(report, promote_dir, target=report.target)
    detail = report.note
    if not report.generated:
        detail = ("; ".join(report.gaps) or
                  "no executable model could be derived from this tree")
    return AutoReport(source=source, status=status, install=install,
                      model=report, promoted=promoted, detail=detail)


def render(report: AutoReport) -> str:
    from ..relations.unnamed import render as render_unnamed
    from ..toolchain.autoprovision import render as render_provision

    lines = [f"auto-ingest: {report.source}",
             f"  status: {report.status}",
             render_provision(report.install)]
    if report.model is not None:
        lines.append(render_unnamed(report.model))
    if report.promoted:
        lines.append(f"  promoted {len(report.promoted)} class record(s): "
                     + ", ".join(record["id"] for record in report.promoted))
    elif report.model is not None and report.model.unnamed:
        lines.append("  next: re-run with --promote DIR to write the class records "
                     "and failing-first scaffolds")
    if report.detail:
        lines.append(f"  detail: {report.detail}")
    lines.append("  a derived relation is a lead, not a finding")
    return "\n".join(lines)


__all__ = ["AutoReport", "auto_ingest", "render"]
