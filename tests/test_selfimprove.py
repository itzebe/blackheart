"""Acceptance bar: selfimprove acts on the operator's word and nothing else.

What is pinned here, because each is a way this could go wrong:

* no word, no action -- and no ledger entry pretending otherwise;
* a tool the installer claims to have installed but the resolver still cannot find
  is ``COULD_NOT``, never ``DONE`` (the repository's own rule);
* a scaffold is written for a shallow chain and **does not raise its tier**;
* the one consent-gated class (a remote installer pipe) is off unless granted, and
  is recorded as its own event;
* the module itself runs no external command -- installation is delegated to
  :mod:`blackheart.toolchain.ensure`, so this code cannot quietly grow a shell.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from blackheart import depth, selfimprove
from blackheart.chainedlog import ChainedLog


def _tree(root: Path, *, rust: bool = False, shallow: bool = True) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.sol").write_text("contract A {}\n", encoding="utf-8")
    if shallow:
        # Kotlin is a rule pack: still a shallow chain with no model.
        (root / "src" / "Legacy.kt").write_text("class Legacy\n", encoding="utf-8")
    if rust:
        (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
    return root


def _install_nothing(monkeypatch, *, resolves=()):
    """Pretend every tool is missing, and that installing only ``resolves`` works."""

    resolvable = set(resolves)
    seen: list[str] = []
    environ: list[str | None] = []

    def fake_resolve(tool: str):
        return f"/usr/bin/{tool}" if tool in resolvable else None

    def fake_ensure(tool: str, **kwargs):
        seen.append(tool)
        import os

        environ.append(os.environ.get("BLACKHEART_ALLOW_REMOTE_INSTALLER"))
        if tool in resolvable:
            return f"/usr/bin/{tool}"
        return None

    monkeypatch.setattr(selfimprove, "_resolve_tool", fake_resolve)
    monkeypatch.setattr(selfimprove, "ensure_tool", fake_ensure)
    return seen, environ


def test_apply_without_the_operators_word_is_refused(tmp_path: Path):
    tree = _tree(tmp_path / "tree")

    with pytest.raises(selfimprove.SelfImproveNotAuthorized):
        selfimprove.apply(tree, root=tmp_path / "blackheart", authorized_by="  ")

    assert not (tmp_path / "blackheart" / "research" / "private" / "selfimprove").exists()
    assert not (tmp_path / "blackheart" / "skills").exists()


def test_a_tool_that_does_not_re_resolve_is_could_not_not_done(tmp_path: Path, monkeypatch):
    tree = _tree(tmp_path / "tree", rust=True, shallow=False)
    rust_tools = list(selfimprove.languages.get("Rust/Substrate").tools)
    assert rust_tools, "the Rust registry entry must name at least one tool"
    _install_nothing(monkeypatch, resolves=rust_tools[:1])

    report = selfimprove.apply(
        tree, root=tmp_path / "bh", authorized_by="operator", ledger_path=tmp_path / "l.jsonl"
    )

    installs = [a for a in report.actions if a.kind == "install"]
    done = [a.target for a in installs if a.status == selfimprove.DONE]
    could_not = [a.target for a in installs if a.status == selfimprove.COULD_NOT]
    assert done == [rust_tools[0]]
    assert set(could_not) == set(rust_tools[1:])

    entries = ChainedLog(tmp_path / "l.jsonl").verify_integrity()
    assert entries is not None


def test_a_shallow_chain_gets_a_skill_and_an_acceptance_bar(tmp_path: Path, monkeypatch):
    tree = _tree(tmp_path / "tree")
    _install_nothing(monkeypatch)
    root = tmp_path / "bh"

    selfimprove.apply(tree, root=root, authorized_by="operator")

    skill = root / "skills" / "kotlin-review" / "SKILL.md"
    assert skill.is_file()
    text = skill.read_text(encoding="utf-8")
    assert "LEADS_ONLY" in text
    assert "Do not describe a lead from this chain as a finding" in text

    stub = root / "research" / "private" / "selfimprove" / "scaffold" / "test_kotlin_depth.py"
    assert stub.is_file()
    assert "no executable model for Kotlin" in stub.read_text(encoding="utf-8")

    backlog = (root / "research" / "private" / "selfimprove" / "backlog.json").read_text("utf-8")
    assert '"language": "Kotlin"' in backlog


def test_a_scaffold_never_raises_the_measured_tier(tmp_path: Path, monkeypatch):
    tree = _tree(tmp_path / "tree")
    _install_nothing(monkeypatch)

    before = depth.scan(tree)
    selfimprove.apply(tree, root=tmp_path / "bh", authorized_by="operator")
    after = depth.scan(tree)

    assert before.verdict == after.verdict == "SHALLOW"
    assert {c.language for c in before.gaps} == {c.language for c in after.gaps}


def test_the_ledger_records_the_authorization_and_verifies(tmp_path: Path, monkeypatch):
    tree = _tree(tmp_path / "tree")
    _install_nothing(monkeypatch)
    ledger = tmp_path / "ledger.jsonl"

    report = selfimprove.apply(tree, root=tmp_path / "bh", authorized_by="operator",
                               ledger_path=ledger)

    assert report.authorized_by == "operator"
    assert ledger.is_file()
    assert b"authorize" in ledger.read_bytes()
    assert ChainedLog(ledger).verify_integrity() is not None


def test_the_remote_installer_class_is_off_unless_granted(tmp_path: Path, monkeypatch):
    import os

    tree = _tree(tmp_path / "tree", rust=True, shallow=False)
    prior = os.environ.get(selfimprove.REMOTE_ENV)

    # Without the grant the module must not change the ambient value, whatever the
    # host or the suite already had configured.
    _seen, environ = _install_nothing(monkeypatch, resolves=())
    selfimprove.apply(tree, root=tmp_path / "a", authorized_by="operator",
                      ledger_path=tmp_path / "a.jsonl")
    assert set(environ) == {prior}
    assert os.environ.get(selfimprove.REMOTE_ENV) == prior

    seen, environ = _install_nothing(monkeypatch, resolves=())
    report = selfimprove.apply(tree, root=tmp_path / "b", authorized_by="operator",
                               ledger_path=tmp_path / "b.jsonl",
                               allow_remote_installer=True)
    assert set(environ) == {"1"}
    # and the grant is scoped to the run: the ambient value is restored afterwards
    assert os.environ.get(selfimprove.REMOTE_ENV) == prior
    consent = next(a for a in report.actions if a.kind == "authorize")
    assert "remote installer" in consent.detail


def test_selfimprove_runs_no_external_command_of_its_own(tmp_path: Path, monkeypatch):
    tree = _tree(tmp_path / "tree")
    _install_nothing(monkeypatch)

    def explode(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError("selfimprove must delegate every install, never shell out")

    monkeypatch.setattr(subprocess, "run", explode)
    monkeypatch.setattr(subprocess, "Popen", explode)
    monkeypatch.setattr(subprocess, "call", explode)

    report = selfimprove.apply(tree, root=tmp_path / "bh", authorized_by="operator")

    assert report.actions
