"""Every entry point brings a tree's toolchain up before it reads the tree.

``ensure_stack`` was wired into the source pipeline and nowhere else, so the same
tree got its tools installed by ``blackheart pipeline --source`` and not by
``blackheart hunt --source`` or ``blackheart bugfactory``. The preflight is now
one module every work command calls, and these tests pin its four rules: the
detected stack decides the tools, it runs once per tree, an unavailable tool is
named rather than dropped, and a plan that fails is a report -- never an
exception, and never a refusal.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.toolchain import preflight as PF

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "solvency"


@pytest.fixture(autouse=True)
def _fresh_memo():
    PF.reset_prepared()
    yield
    PF.reset_prepared()


class _Ensurer:
    """A stand-in for ``ensure_tool``: the installer talks to the network."""

    def __init__(self, *, present=True, reason="no recipe for this host"):
        self.calls: list[str] = []
        self.present = present
        self.reason = reason

    def __call__(self, tool, **_kwargs):
        self.calls.append(tool)
        return {
            "tool": tool,
            "present": self.present,
            "installed": self.present,
            "reason": "" if self.present else self.reason,
        }


def _stub_installer(monkeypatch, ensurer):
    import blackheart.toolchain.ensure as ensure

    monkeypatch.setattr(ensure, "ensure_tool", ensurer)
    return ensurer


def _patch_plan(monkeypatch, missing=(("Foundry", ("forge", "anvil")),)):
    """A plan as the stack detector would produce it, with the named tools absent."""
    from types import SimpleNamespace

    import blackheart.toolchain.ensure as ensure

    steps = [
        SimpleNamespace(tool=label, installed=False, spec=SimpleNamespace(binaries=bins))
        for label, bins in missing
    ]
    plan = SimpleNamespace(
        languages=["Solidity"],
        compile=[{"language": "Solidity", "command": "forge build --json --ast"}],
        missing=steps,
        status="MISSING",
    )
    monkeypatch.setattr(ensure, "plan_provision", lambda _source: plan)
    return plan


def test_auto_install_off_is_reported_and_installs_nothing(monkeypatch):
    ensurer = _stub_installer(monkeypatch, _Ensurer())
    report = PF.prepare_source(FIXTURE, install=False)
    assert report["status"] == "DISABLED"
    assert ensurer.calls == []
    assert "BLACKHEART_AUTO_INSTALL=off" in PF.summary_line(report)


def test_the_detected_stack_decides_the_tools(monkeypatch):
    """The plan's *binaries* are installed, never its display labels."""
    _patch_plan(monkeypatch)
    ensurer = _stub_installer(monkeypatch, _Ensurer())
    report = PF.prepare_source(FIXTURE, install=True)
    assert ensurer.calls == ["forge", "anvil"], "a label installs a tool that exists"
    assert report["status"] == "READY"
    assert "Solidity" in report["languages"]
    assert report["compile"], "the compile command travels with the report"
    assert "installed forge, anvil for Solidity" in PF.summary_line(report)


def test_a_tree_already_provisioned_says_nothing(monkeypatch):
    """Nothing missing, nothing installed: a run stays quiet about the toolchain."""
    from types import SimpleNamespace

    import blackheart.toolchain.ensure as ensure

    monkeypatch.setattr(
        ensure, "plan_provision",
        lambda _source: SimpleNamespace(
            languages=["Solidity"], compile=[], missing=[], status="READY",
        ),
    )
    ensurer = _stub_installer(monkeypatch, _Ensurer())
    report = PF.prepare_source(FIXTURE, install=True)
    assert ensurer.calls == []
    assert report["status"] == "READY"
    assert PF.summary_line(report) == ""


def test_it_plans_a_tree_once_per_process(monkeypatch):
    ensurer = _stub_installer(monkeypatch, _Ensurer())
    first = PF.prepare_source(FIXTURE, install=True)
    calls = list(ensurer.calls)
    second = PF.prepare_source(FIXTURE, install=True)
    assert second is first, "the memo answers, not a second tree walk"
    assert ensurer.calls == calls


def test_a_plan_that_fails_is_a_report_never_an_exception(monkeypatch):
    import blackheart.toolchain.ensure as ensure

    def boom(_source):
        raise RuntimeError("the tree could not be read")

    monkeypatch.setattr(ensure, "plan_provision", boom)
    report = PF.prepare_source(FIXTURE, install=True)
    assert report["status"] == "ERROR"
    assert "RuntimeError" in report["error"]
    assert "could not be planned" in PF.summary_line(report)


def test_an_unavailable_tool_is_named_with_its_reason(monkeypatch):
    _patch_plan(monkeypatch, missing=(("Foundry", ("forge",)),))
    _stub_installer(monkeypatch, _Ensurer(present=False, reason="no pinned recipe"))
    report = PF.prepare_source(FIXTURE, install=True)
    assert report["status"] == "MISSING"
    line = PF.summary_line(report)
    assert "forge" in line and "no pinned recipe" in line
    assert "not available for Solidity" in line


def test_the_gate_provisions_the_stack_when_the_work_may_run_here(monkeypatch):
    """The one seam: the work is allowed here, so the tree's tools are ensured."""
    from types import SimpleNamespace

    import blackheart.cli as cli

    seen: list[str] = []
    monkeypatch.setattr(
        PF, "prepare_source", lambda source, **_kw: seen.append(str(source)) or {
            "status": "READY", "languages": ["Solidity"], "installed": [],
            "unavailable": [], "compile": [], "present": [], "source": str(source),
        },
    )
    monkeypatch.delenv("BLACKHEART_CLOUD_POLICY", raising=False)
    monkeypatch.setenv("BLACKHEART_CLOUD_POLICY", "off")
    args = SimpleNamespace(source=str(FIXTURE))
    assert cli._refuse_local_work("hunt", args) is None
    assert seen == [str(FIXTURE)]


def test_the_gate_provisions_nothing_when_it_refuses(tmp_path, monkeypatch):
    """Work that must run on the machine is not provisioned in this sandbox."""
    from types import SimpleNamespace

    import blackheart.cli as cli
    from blackheart.cloud import CREDENTIAL_ENV

    seen: list[str] = []
    monkeypatch.setattr(PF, "prepare_source", lambda source, **_kw: seen.append(source))
    monkeypatch.delenv("BLACKHEART_CLOUD_POLICY", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".blackheart-cloud.json").write_text('{"require": true}')
    monkeypatch.setenv(CREDENTIAL_ENV, "ibk_test_key")
    monkeypatch.delenv("BLACKHEART_ALLOW_LOCAL", raising=False)
    monkeypatch.setenv("BLACKHEART_START_BEFORE_WORK", "0")
    rc = cli._refuse_local_work("hunt", SimpleNamespace(source=str(FIXTURE)))
    assert rc == 2
    assert seen == []
