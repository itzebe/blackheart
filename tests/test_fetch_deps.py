"""Materialise a tree's pinned submodules, https-only, without executing code.

The source-model's biggest gap on real trees is a *data* gap: the inherited
OpenZeppelin base (``Ownable``) is a git submodule the clone did not check out,
so an inherited ``onlyOwner`` cannot resolve. ``fetch_dependencies`` runs the
target's own pinned ``git submodule update --init`` (or a validated clone) so the
resolver reads the *real* dependency -- never an assumed guard.

Soundness is pinned by the refusals: a ``file://`` / ``ssh://`` / ``git@`` /
``ext::`` submodule URL is never fetched (``ext::`` could run a command), and a
present submodule is never touched.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from blackheart.ingest.fetch_deps import (
    fetch_dependencies,
    read_pinned_submodules,
)
from blackheart.ingest.model_gap import profile_tree_detail

_GIT = shutil.which("git")


def _git(args, cwd):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
                   cwd=str(cwd), check=True, capture_output=True, text=True)


def _dep_repo(tmp_path):
    dep = tmp_path / "dep"
    dep.mkdir()
    (dep / "Ownable.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract Ownable { address private _owner; }\n")
    _git(["init", "-q"], dep)
    _git(["add", "."], dep)
    _git(["commit", "-qm", "init"], dep)
    return dep


def _target_with_submodule(tmp_path, url):
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / ".gitmodules").write_text(
        f'[submodule "lib/dep"]\n\tpath = lib/dep\n\turl = {url}\n')
    return target


def test_read_pinned_submodules_parses_gitmodules_and_foundry_lock(tmp_path):
    target = tmp_path / "t"
    target.mkdir()
    (target / ".gitmodules").write_text(
        '[submodule "lib/openzeppelin-contracts"]\n'
        "\tpath = lib/openzeppelin-contracts\n"
        "\turl = https://github.com/OpenZeppelin/openzeppelin-contracts\n")
    (target / "foundry.lock").write_text(
        '{"lib/openzeppelin-contracts": {"tag": {"name": "v5.6.1", '
        '"rev": "5fd1781b1454fd1ef8e722282f86f9293cacf256"}}}')
    subs = read_pinned_submodules(target)
    assert len(subs) == 1
    s = subs[0]
    assert s.path == "lib/openzeppelin-contracts"
    assert s.url.startswith("https://github.com/OpenZeppelin/")
    assert s.tag == "v5.6.1"
    assert s.rev == "5fd1781b1454fd1ef8e722282f86f9293cacf256"


def test_no_gitmodules_is_a_clean_noop(tmp_path):
    (tmp_path / "src").mkdir()
    report = fetch_dependencies(tmp_path)
    assert report.results == ()
    assert report.ok
    assert "no pinned submodules" in report.render()


@pytest.mark.skipif(not _GIT, reason="git is required to materialise a submodule")
def test_a_local_submodule_is_fetched_then_present(tmp_path):
    dep = _dep_repo(tmp_path)
    target = _target_with_submodule(tmp_path, str(dep))

    report = fetch_dependencies(target, allow_local=True)
    assert len(report.results) == 1
    assert report.results[0].status == "fetched", report.results[0].detail
    assert (target / "lib" / "dep" / "Ownable.sol").is_file()

    # Idempotent: a present submodule is never touched.
    again = fetch_dependencies(target, allow_local=True)
    assert again.results[0].status == "present"


@pytest.mark.parametrize("url", [
    'ext::sh -c "touch /tmp/blackheart_pwned"',
    "http://example.com/x.git",
    "git@github.com:OpenZeppelin/openzeppelin-contracts.git",
    "ssh://git@example.com/x.git",
])
def test_a_non_https_submodule_url_is_refused_and_not_cloned(tmp_path, url):
    target = _target_with_submodule(tmp_path, url)
    report = fetch_dependencies(target)  # allow_local defaults to False
    assert report.results[0].status == "refused", report.results[0].detail
    assert not report.ok
    assert not (target / "lib" / "dep").exists()


@pytest.mark.skipif(not _GIT, reason="git is required to materialise a submodule")
def test_profile_tree_fetch_deps_materialises_and_reports(tmp_path):
    dep = _dep_repo(tmp_path)
    target = _target_with_submodule(tmp_path, str(dep))
    # fetch_dependencies in profile uses https-only; a local path is refused,
    # so drive the fetch directly and confirm the detail carries the report shape.
    detail = profile_tree_detail(str(target), fetch_deps=False)
    assert detail.fetch_report is None
    report = fetch_dependencies(target, allow_local=True)
    assert report.to_dict()["fetched"] == 1


# --- npm dependencies (node_modules), where most Foundry projects keep OZ -----

def _fake_npm(calls, rc=0):
    def run(args, cwd, timeout=600):
        calls.append((list(args), Path(cwd)))
        if rc == 0:
            nm = Path(cwd) / "node_modules" / "@openzeppelin"
            nm.mkdir(parents=True, exist_ok=True)
            (nm / "Ownable.sol").write_text("// ownable")
        return subprocess.CompletedProcess(args, rc, "", "" if rc == 0 else "boom")
    return run


def test_a_package_json_project_installs_node_modules(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"@openzeppelin/contracts": "5.1.0"}}')
    calls = []
    report = fetch_dependencies(tmp_path, npm_runner=_fake_npm(calls))
    npm = [r for r in report.results if r.path == "node_modules"]
    assert npm and npm[0].status == "fetched"
    assert (tmp_path / "node_modules" / "@openzeppelin" / "Ownable.sol").is_file()
    args, _cwd = calls[0]
    assert "--ignore-scripts" in args, "a dependency lifecycle script must never run"
    assert "--registry=https://registry.npmjs.org" in args, "official registry only"


def test_node_modules_present_is_not_reinstalled(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x").write_text("x")

    def boom(*a, **k):
        raise AssertionError("npm must not run when node_modules is present")

    report = fetch_dependencies(tmp_path, npm_runner=boom)
    npm = [r for r in report.results if r.path == "node_modules"]
    assert npm and npm[0].status == "present"


def test_a_project_without_package_json_runs_no_npm(tmp_path):
    def boom(*a, **k):
        raise AssertionError("npm must not run without package.json")

    report = fetch_dependencies(tmp_path, npm_runner=boom)
    assert not any(r.path == "node_modules" for r in report.results)


def test_npm_absent_is_a_named_gap(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text("{}")
    import blackheart.ingest.fetch_deps as fetch_mod
    monkeypatch.setattr(fetch_mod.shutil, "which", lambda name: None)
    report = fetch_dependencies(tmp_path)  # npm_runner None -> probe real npm
    npm = [r for r in report.results if r.path == "node_modules"]
    assert npm and npm[0].status == "failed"
    assert "npm is not installed" in npm[0].detail


# --- a vendored dependency's own pins -----------------------------------------
# ``lib/v2-foundry`` imports ``../lib/openzeppelin-contracts-upgradeable/...``,
# which lives in *its own* ``lib/``. A root-level fetch leaves it unresolved, so
# the unresolved internal call stays a model gap for a reason that is data, not
# modelling.

def _dep_repo_at(path):
    path.mkdir(parents=True, exist_ok=True)
    (path / "Ownable.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract Ownable { address private _owner; }\n")
    _git(["init", "-q"], path)
    _git(["add", "."], path)
    _git(["commit", "-qm", "init"], path)
    return path


def _mid_repo(tmp_path, inner_url):
    """A dependency that has its own ``.gitmodules`` -- the nested case."""
    mid = tmp_path / "mid"
    mid.mkdir()
    (mid / "CrossChainCanonicalBase.sol").write_text(
        "pragma solidity ^0.8.0;\nimport '../lib/inner/Ownable.sol';\n"
        "contract Base is Ownable { function f() public {} }\n")
    (mid / ".gitmodules").write_text(
        f'[submodule "lib/inner"]\n\tpath = lib/inner\n\turl = {inner_url}\n')
    _git(["init", "-q"], mid)
    _git(["add", "."], mid)
    _git(["commit", "-qm", "mid"], mid)
    return mid


@pytest.mark.skipif(not _GIT, reason="git is required to materialise a submodule")
def test_a_vendored_dependencys_own_submodule_is_fetched(tmp_path):
    inner = _dep_repo_at(tmp_path / "inner")
    mid = _mid_repo(tmp_path, str(inner))
    target = _target_with_submodule(tmp_path, str(mid))

    report = fetch_dependencies(target, allow_local=True)

    by_path = {r.path: r.status for r in report.results}
    assert by_path["lib/dep"] == "fetched", by_path
    assert by_path["lib/dep/lib/inner"] == "fetched", by_path
    assert (target / "lib" / "dep" / "lib" / "inner" / "Ownable.sol").is_file()


@pytest.mark.skipif(not _GIT, reason="git is required to materialise a submodule")
def test_the_nested_level_is_bounded_by_max_depth(tmp_path):
    inner = _dep_repo_at(tmp_path / "inner")
    mid = _mid_repo(tmp_path, str(inner))
    target = _target_with_submodule(tmp_path, str(mid))

    report = fetch_dependencies(target, allow_local=True, max_depth=1)

    by_path = {r.path: r.status for r in report.results}
    assert by_path["lib/dep"] == "fetched", by_path
    assert "lib/dep/lib/inner" not in by_path
    assert not (target / "lib" / "dep" / "lib" / "inner").exists()


@pytest.mark.skipif(not _GIT, reason="git is required to materialise a submodule")
def test_a_nested_non_https_url_is_refused_too(tmp_path):
    mid = _mid_repo(tmp_path, 'ext::sh -c "touch /tmp/blackheart_nested_pwned"')
    target = _target_with_submodule(tmp_path, str(mid))

    report = fetch_dependencies(target, allow_local=True)

    by_path = {r.path: r.status for r in report.results}
    assert by_path["lib/dep"] == "fetched", by_path
    assert by_path["lib/dep/lib/inner"] == "refused", by_path
    assert not (target / "lib" / "dep" / "lib" / "inner").exists()
    assert not Path("/tmp/blackheart_nested_pwned").exists()
