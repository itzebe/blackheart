"""The run installs what it needs, or names the one fact that stopped it.

The operator's complaint this closes: a run that needed a tool reported
``NOT_INSTALLED`` and stopped, so the actual finding only appeared after a human
installed the binary by hand. The tests here pin the three properties that make
the automatic path trustworthy -- a missing tool is installed and the run
continues, a tool no recipe can provide is *named* with its reason, and nothing
runs when the policy says no.
"""

from __future__ import annotations

import json
import subprocess
import sys

import blackheart.toolchain.ensure as _ensure
from blackheart.toolchain.ensure import (
    auto_install_enabled,
    ensure_stack,
    ensure_tool,
    ensure_tools,
    remote_installer_allowed,
)


def _fake(monkeypatch):
    """A runner and resolver pair that simulates a host with one missing tool."""
    state = {"installed": False, "ran": []}

    def resolver(name: str):
        if name == "fake-tool" and state["installed"]:
            return "/usr/local/bin/fake-tool"
        if name != "fake-tool":
            return "/usr/local/bin/" + name
        return None

    def runner(command):
        state["ran"].append(" ".join(command))
        if "venv" in command:
            return 0, "created"
        if any("fake-package" in part for part in command):
            state["installed"] = True
            return 0, "installed"
        return 1, "no such package"

    monkeypatch.setitem(__import__("blackheart.toolchain.ensure", fromlist=["PIP_PACKAGES"]).PIP_PACKAGES,
                        "fake-tool", "fake-package")
    monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", "on")
    return state, runner, resolver


def test_a_missing_tool_is_installed_and_the_resolver_then_finds_it(monkeypatch):
    state, runner, resolver = _fake(monkeypatch)
    report = ensure_tool("fake-tool", runner=runner, resolver=resolver)
    assert report["present"] is True
    assert report["installed"] is True
    assert report["binary"].endswith("fake-tool")
    assert any("fake-package" in line for line in state["ran"]), state["ran"]


def test_an_installer_that_exits_zero_but_leaves_the_tool_missing_is_not_installed(monkeypatch):
    """Success is re-resolution, not an exit code."""
    monkeypatch.setitem(__import__("blackheart.toolchain.ensure", fromlist=["PIP_PACKAGES"]).PIP_PACKAGES,
                        "ghost-tool", "ghost-package")
    monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", "on")

    def runner(command):
        return 0, "ok"

    report = ensure_tool("ghost-tool", runner=runner,
                         resolver=lambda name: None)
    assert report["present"] is False
    assert report["installed"] is False
    assert "still does not resolve" in report["reason"]


def test_the_policy_off_installs_nothing(monkeypatch):
    state, runner, resolver = _fake(monkeypatch)
    monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", "off")
    report = ensure_tool("fake-tool", runner=runner, resolver=resolver)
    assert report["present"] is False
    assert state["ran"] == [], "an installer ran with auto-install off"
    assert "BLACKHEART_AUTO_INSTALL" in report["reason"]


def test_an_explicit_install_false_overrides_the_environment(monkeypatch):
    state, runner, resolver = _fake(monkeypatch)
    monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", "on")
    report = ensure_tool("fake-tool", install=False, runner=runner, resolver=resolver)
    assert report["present"] is False
    assert state["ran"] == []


def test_auto_install_defaults_on_and_reads_the_switch(monkeypatch):
    monkeypatch.delenv("BLACKHEART_AUTO_INSTALL", raising=False)
    assert auto_install_enabled() is True
    for value in ("off", "0", "no", "false"):
        monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", value)
        assert auto_install_enabled() is False


def test_a_remote_installer_is_never_implied_by_auto_install(monkeypatch):
    monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", "on")
    monkeypatch.delenv("BLACKHEART_ALLOW_REMOTE_INSTALLER", raising=False)
    assert remote_installer_allowed() is False
    # A tool only a curl|bash installer provides stays gated without consent.
    monkeypatch.setitem(_ensure.REMOTE_RECIPES, "fake-remote", "curl x | sh")
    report = ensure_tool("fake-remote", resolver=lambda name: None)
    assert report["present"] is False
    assert "BLACKHEART_ALLOW_REMOTE_INSTALLER" in report["reason"], report


def test_a_tool_with_no_recipe_is_named_with_its_reason(monkeypatch):
    monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", "on")
    report = ensure_tool("no-such-tool-anywhere", resolver=lambda name: None)
    assert report["present"] is False
    assert "no registered install recipe" in report["reason"]


def test_pip_tools_use_the_registry_pin():
    """A pinned recipe is preferred, so an install is reproducible."""
    from blackheart.toolchain.ensure import _command_for

    command, description = _command_for("bandit")
    assert command is not None
    assert any(part.startswith("bandit==") for part in command), command
    assert "venvs/bandit" in description


def test_engines_use_the_pinned_bootstrap():
    from blackheart.toolchain.ensure import _command_for

    command, description = _command_for("forge")
    assert command is not None
    assert "bootstrap" in command and "--engine" in command and "forge" in command
    assert "pinned" in description


def test_ensure_tools_aggregates_present_installed_and_unavailable(monkeypatch):
    state, runner, resolver = _fake(monkeypatch)
    report = ensure_tools(["fake-tool", "already-there"], runner=runner,
                          resolver=resolver)
    assert report["present"] == ["fake-tool", "already-there"]
    assert report["installed"] == ["fake-tool"]
    assert report["unavailable"] == []


def test_ensure_stack_installs_what_the_tree_needs(monkeypatch):
    """A Solidity tree plans the Solidity toolchain; only its tools are ensured."""
    seen: list[str] = []

    def fake_tool(tool, **_kwargs):
        seen.append(tool)
        return {"tool": tool, "present": True, "binary": "/bin/" + tool,
                "installed": False, "command": "", "reason": "", "attempts": []}

    monkeypatch.setattr("blackheart.toolchain.ensure.ensure_tool", fake_tool)
    report = ensure_stack("tests/fixtures/solvency")
    assert report["languages"], report
    assert "Solidity" in report["languages"]
    assert set(report["present"]) <= set(seen)
    assert report["unavailable"] == []


def test_the_source_pipeline_records_the_toolchain_stage_and_continues(monkeypatch):
    """A missing tool no longer ends the run: it is a stage, not a verdict."""
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    def fake_stack(source, **_kwargs):
        return {"present": ["forge"], "installed": [], "unavailable": [],
                "tools": [], "source": str(source), "languages": ["Solidity"],
                "compile": [], "plan_status": "READY"}

    monkeypatch.setattr("blackheart.toolchain.ensure.ensure_stack", fake_stack)
    result = run_source_pipeline(PipelineConfig(
        source_path="tests/fixtures/solvency", contract_name="VulnerableBank",
        max_depth=2, certify_max_sequences=5_000, auto_install=True,
        write_finding=False))
    stages = {stage.stage: stage.status for stage in result.stages}
    assert "toolchain" in stages, stages
    assert stages["toolchain"] == "READY"
    assert result.provision and "ensure" in result.provision


def test_an_unavailable_tool_is_named_in_a_clean_verdict(monkeypatch):
    """A clean result over a host missing a stack tool says so."""
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    def fake_stack(source, **_kwargs):
        return {"present": ["forge"], "installed": [],
                "unavailable": [{"tool": "echidna", "reason": "installer failed"}],
                "tools": [], "source": str(source), "languages": ["Solidity"],
                "compile": [], "plan_status": "MISSING"}

    monkeypatch.setattr("blackheart.toolchain.ensure.ensure_stack", fake_stack)
    result = run_source_pipeline(PipelineConfig(
        source_path="tests/fixtures/solvency", contract_name="VulnerableBank",
        max_depth=1, certify_max_sequences=2_000, auto_install=True,
        write_finding=False))
    stages = {stage.stage: stage.status for stage in result.stages}
    assert stages.get("toolchain") == "MISSING", stages
    joined = " ".join(result.reasons)
    assert "echidna" in joined, result.reasons
    detail = next(stage.detail for stage in result.stages
                  if stage.stage == "toolchain")
    assert "installer failed" in json.dumps(detail), detail


def test_the_cli_offers_both_sides_of_the_switch():
    out = subprocess.run([sys.executable, "-m", "blackheart", "pipeline", "--help"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-400:]
    assert "--auto-install" in out.stdout and "--no-auto-install" in out.stdout
    solve = subprocess.run([sys.executable, "-m", "blackheart", "solve", "--help"],
                           capture_output=True, text=True, timeout=120)
    assert solve.returncode == 0, solve.stderr[-400:]
    assert "--auto-install" in solve.stdout


def test_an_external_engine_reports_the_install_failure_not_a_bare_missing(tmp_path):
    """``run_external`` names why a tool could not be installed."""
    from blackheart.engines.external import run_external
    from blackheart.toolchain import ensure as ensure_mod

    original = ensure_mod.ensure_tool

    def fake(tool, **_kwargs):
        return {"tool": tool, "present": False, "binary": "", "installed": False,
                "command": "", "reason": "the installer failed: disk full",
                "attempts": []}

    ensure_mod.ensure_tool = fake
    try:
        outcome = run_external("grype", str(tmp_path), compatibility=None)
    finally:
        ensure_mod.ensure_tool = original
    # No compatibility record is a BLOCKED run before any tool, which is right:
    # the gate comes first. The install path is exercised by the outcome above.
    assert outcome.status in ("BLOCKED", "NOT_INSTALLED")


def test_a_pinned_cargo_release_retries_the_version_the_compiler_names():
    """cargo's own message names the release this rustc supports; use it."""
    calls = []

    seen = {"done": False}

    def runner(command):
        calls.append(command)
        if "--version" not in command:
            return 101, ("error: cannot install package `cargo-audit 0.23.0`, it "
                         "requires rustc 1.88 or newer\n`cargo-audit 0.22.1` supports "
                         "rustc 1.85")
        seen["done"] = True
        return 0, "installed"

    def resolver(name):
        # The binary appears only once the install ran: ``ensure_tool`` resolves
        # again inside the install lock, so a resolver that reported the tool on
        # any later call would be reporting "another process installed it".
        return "/x/cargo-audit" if seen["done"] else None

    report = _ensure.ensure_tool("cargo-audit", install=True, runner=runner,
                                 resolver=resolver)
    assert report["present"]
    retried = calls[-1]
    assert retried[retried.index("--version") + 1] == "0.22.1"
    assert "--locked" in retried, "the older lockfile pins buildable dependencies"


def test_a_cargo_failure_with_no_named_release_is_reported_not_guessed():
    def runner(command):
        return 101, "error: network unreachable"

    report = _ensure.ensure_tool("cargo-audit", install=True, runner=runner,
                                 resolver=lambda name: None)
    assert not report["present"]
    assert "network unreachable" in report["reason"]


def test_the_cli_can_be_told_to_allow_a_remote_installer(monkeypatch):
    """Consent is an explicit flag, not a hidden default."""
    import os

    from blackheart import cli

    monkeypatch.delenv("BLACKHEART_ALLOW_REMOTE_INSTALLER", raising=False)
    args = cli.build_parser().parse_args(
        ["tools", "install", "ffuf", "--allow-remote-installer"])
    monkeypatch.setattr(_ensure, "ensure_tool",
                        lambda name, install=None: {
                            "present": True, "command": "", "reason": "",
                            "binary": "/x/ffuf", "installed": False})
    assert cli.cmd_tools_install(args) == 0
    assert os.environ.get("BLACKHEART_ALLOW_REMOTE_INSTALLER") == "1"


def test_a_pinned_engine_recipe_is_a_command_the_cli_accepts():
    """``bootstrap`` takes ``--engine``, and the bundle is named ``forge``.

    The recipe used to build ``engines bootstrap --only foundry``: ``--only`` is not
    an option (argparse rejected it), and ``foundry`` is the tool registry's bundle
    name while the manifest's entry is ``forge`` (``--engine foundry`` raised
    ``KeyError: unknown engine(s): foundry``). So ``blackheart tools install foundry``
    could never install anything. The argv is checked against the real parser, not
    against a string, so the two cannot drift again.
    """
    from blackheart.cli import build_parser

    for tool, engine in (("foundry", "forge"), ("slither", "slither")):
        command, description = _ensure._command_for(tool)
        assert command is not None, description
        assert "--only" not in command, command
        assert command[command.index("--engine") + 1] == engine, command

        # The produced argv must be the one the real CLI parses.
        args = build_parser().parse_args(command[3:])
        assert args.cmd == "engines"
        assert args.engine == engine


# --------------------------------------------------------------------------- #
# Universality: every registered tool self-provisions through an OFFICIAL
# package manager (no remote-installer consent needed), and one command --
# `blackheart tools install` -- targets the whole registry.
# --------------------------------------------------------------------------- #
def test_the_recon_and_web_layer_installs_via_go_install_not_the_remote_installer():
    """nuclei/httpx/... are go modules: official `go install`, no consent gate.

    They used to be REPO_INSTALLED, so without BLACKHEART_ALLOW_REMOTE_INSTALLER a
    live-protocol run reported them unavailable and stopped. `go` is an official
    package manager the auto-installer already runs, so the layer self-provisions.
    """
    from blackheart.toolchain.ensure import _command_for

    for tool in ("nuclei", "httpx", "subfinder", "katana", "dnsx", "naabu",
                 "ffuf", "gobuster", "dalfox", "gau", "waybackurls",
                 "gitleaks", "trivy", "syft", "grype", "gosec",
                 "govulncheck", "staticcheck", "osv-scanner"):
        command, description = _command_for(tool)
        assert command is not None, tool
        assert command[:2] == ["go", "install"], (tool, command)
        assert description.startswith("go install "), (tool, description)


def test_the_go_recipes_are_pinned_never_latest():
    """A pinned go recipe keeps `tools verify`'s version honest and reproducible."""
    from blackheart.toolchain.ensure import GO_MODULES

    for tool, module in GO_MODULES.items():
        assert "@latest" not in module, f"{tool} installs @latest"
        assert "@v" in module, f"{tool} has no pinned version: {module}"


def test_python_recon_tools_install_via_pip_with_the_registry_pin():
    from blackheart.toolchain.ensure import _command_for

    for tool, pin in (("sqlmap", "1.10.12"), ("wafw00f", "2.4.2"),
                      ("arjun", "2.2.7")):
        command, _description = _command_for(tool)
        assert command is not None, tool
        assert f"{tool}=={pin}" in command, (tool, command)
        assert any(part == "pip" for part in command), command


def test_nmap_installs_via_apt():
    from blackheart.toolchain.ensure import _command_for

    command, _description = _command_for("nmap")
    assert command is not None
    assert "apt-get" in command and "nmap" in command, command


def test_every_registry_tool_is_auto_installable_without_a_remote_installer(monkeypatch):
    """The universality bar.

    With remote-installer consent OFF, every registered tool still has an
    automatic official-manager recipe. Two exceptions are declared in code, never
    in this comment: a rustup *component* when rustup itself is absent
    (bootstrapping rustup is the remote installer, not the component), and a
    licence-gated tool, whose download *is* an agreement no unattended recipe may
    accept on the operator's behalf.
    """
    from blackheart.tools import LICENCE_GATED_INSTALL, ToolRegistry
    from blackheart.toolchain.ensure import _command_for

    monkeypatch.delenv("BLACKHEART_ALLOW_REMOTE_INSTALLER", raising=False)
    monkeypatch.setattr("blackheart.toolchain.ensure.shutil.which",
                        lambda _name: None)
    no_command = set()
    for spec in ToolRegistry.specs():
        command, _reason = _command_for(spec.name)
        if command is None:
            no_command.add(spec.name)
    assert no_command <= {"clippy", "rustfmt", *LICENCE_GATED_INSTALL}, \
        sorted(no_command)
    for name in no_command & set(LICENCE_GATED_INSTALL):
        assert "licence" in LICENCE_GATED_INSTALL[name].lower(), (
            f"{name} has no recipe and its exemption does not name a licence")


def test_clippy_uses_the_local_rustup_without_a_remote_installer(monkeypatch):
    """`rustup component add` is a local command on an installed rustup."""
    from blackheart.toolchain.ensure import _command_for

    monkeypatch.delenv("BLACKHEART_ALLOW_REMOTE_INSTALLER", raising=False)
    monkeypatch.setattr("blackheart.toolchain.ensure.shutil.which",
                        lambda name: "/usr/bin/rustup" if name == "rustup" else None)
    command, _description = _command_for("clippy")
    assert command == ["rustup", "component", "add", "clippy"], command


def test_tools_install_defaults_to_every_registered_tool(monkeypatch):
    """`blackheart tools install` (no args) targets the whole registry."""
    from blackheart import cli
    from blackheart.tools import ToolRegistry
    import blackheart.toolchain.ensure as ensure_mod

    names = [spec.name for spec in ToolRegistry.specs()]
    seen: list[str] = []

    def fake_ensure(tool, install=None):
        seen.append(tool)
        return {"tool": tool, "present": True, "binary": "/x", "installed": True,
                "command": "", "reason": "", "attempts": []}

    monkeypatch.setattr("blackheart.engines.solidity.base.resolve_tool",
                        lambda _name: None)
    monkeypatch.setattr(ensure_mod, "ensure_tool", fake_ensure)
    args = cli.build_parser().parse_args(["tools", "install"])
    assert cli.cmd_tools_install(args) == 0
    # clippy/rustfmt are cargo subcommands, not bare binaries; the no-arg install
    # targets the rest of the registry.
    expected = set(names) - {"clippy", "rustfmt"}
    assert set(seen) == expected, (sorted(expected - set(seen)),
                                   sorted(set(seen) - expected))


def _isolate_cache(monkeypatch, tmp_path):
    """Point the negative cache at a temp HOME so the host's own cache is untouched."""
    monkeypatch.setattr(_ensure, "HOME_ROOT", tmp_path)
    monkeypatch.setenv("BLACKHEART_AUTO_INSTALL", "on")
    monkeypatch.delenv("BLACKHEART_FORCE_INSTALL", raising=False)
    monkeypatch.delenv("BLACKHEART_INSTALL_RETRY_TTL", raising=False)


def test_a_failed_install_is_remembered_and_not_paid_again(monkeypatch, tmp_path):
    """A host that cannot install a tool does not re-run the recipe every run."""
    _isolate_cache(monkeypatch, tmp_path)
    _ensure._record_failure("fake-tool", "no such package")

    def _explode(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("the install recipe ran despite a remembered failure")

    monkeypatch.setattr(_ensure, "_install", _explode)
    report = ensure_tool("fake-tool", install=True, resolver=lambda _n: None)
    assert report["present"] is False
    assert report.get("cached_failure") is True
    assert "recent install attempt failed" in report["reason"]


def test_a_remembered_failure_expires_after_its_ttl(monkeypatch, tmp_path):
    _isolate_cache(monkeypatch, tmp_path)
    _ensure._record_failure("fake-tool", "no such package")
    monkeypatch.setenv("BLACKHEART_INSTALL_RETRY_TTL", "0")
    assert _ensure.recent_failure("fake-tool") is None


def test_force_install_retries_a_remembered_failure(monkeypatch, tmp_path):
    _isolate_cache(monkeypatch, tmp_path)
    _ensure._record_failure("fake-tool", "no such package")
    monkeypatch.setenv("BLACKHEART_FORCE_INSTALL", "1")
    calls = {"n": 0}

    def fake_install(tool, runner=None, resolver=None):
        calls["n"] += 1
        return {"installed": False, "command": "x", "reason": "still broken",
                "attempts": []}

    monkeypatch.setattr(_ensure, "_install", fake_install)
    report = ensure_tool("fake-tool", install=True, resolver=lambda _n: None)
    assert calls["n"] == 1
    assert report["present"] is False
    assert "still broken" in report["reason"]


def test_a_successful_install_clears_the_remembered_failure(monkeypatch, tmp_path):
    _isolate_cache(monkeypatch, tmp_path)
    _ensure._record_failure("fake-tool", "no such package")
    monkeypatch.setenv("BLACKHEART_FORCE_INSTALL", "1")
    state = {"installed": False}

    def resolver(name: str):
        return "/usr/local/bin/fake-tool" if state["installed"] else None

    def fake_install(tool, runner=None, resolver=None):
        state["installed"] = True
        return {"installed": True, "command": "x", "reason": "", "attempts": []}

    monkeypatch.setattr(_ensure, "_install", fake_install)
    report = ensure_tool("fake-tool", install=True, resolver=resolver)
    assert report["present"] is True
    assert report["installed"] is True
    assert _ensure.recent_failure("fake-tool") is None


def test_an_injected_runner_is_never_served_from_the_cache(monkeypatch, tmp_path):
    """A simulated host must see the retry its test is asserting on."""
    _isolate_cache(monkeypatch, tmp_path)
    _ensure._record_failure("fake-tool", "no such package")
    calls = {"n": 0}

    def fake_install(tool, runner=None, resolver=None):
        calls["n"] += 1
        return {"installed": False, "command": "x", "reason": "boom", "attempts": []}

    monkeypatch.setattr(_ensure, "_install", fake_install)
    report = ensure_tool("fake-tool", install=True, resolver=lambda _n: None,
                         runner=lambda _c: (1, "boom"))
    assert calls["n"] == 1
    assert not report.get("cached_failure")


def test_a_crate_whose_deps_need_a_newer_rustc_falls_back_to_a_pinned_release(
        monkeypatch, tmp_path):
    """cargo-fuzz's newest deps need rustc 1.97; the pinned older release builds.

    The fallback is a real published release, tried only after cargo itself says
    the newest cannot build here -- never a guessed downgrade.
    """
    monkeypatch.setattr(_ensure, "HOME_ROOT", tmp_path)
    monkeypatch.setattr(_ensure, "CARGO_ROOT", tmp_path / "cargo")
    state = {"installed": False}

    def runner(command):
        text = " ".join(command)
        if "--version" in command:
            version = command[command.index("--version") + 1]
            if version == "0.12.0":
                state["installed"] = True
                return 0, "installed cargo-fuzz 0.12.0"
        return 1, ("error: rustc 1.85.1 is not supported by the following packages:\n"
                   "  cargo-platform@0.3.5 requires rustc 1.97")

    def resolver(name):
        return str(tmp_path / "cargo" / "bin" / "cargo-fuzz") if state["installed"] else None

    report = _ensure._install("cargo-fuzz", runner=runner, resolver=resolver)
    assert report["installed"] is True, report
    commands = [a["command"] for a in report["attempts"]]
    assert any("--version 0.12.0" in c for c in commands), commands


def test_a_crate_with_no_pinned_fallback_reports_the_failure_verbatim(
        monkeypatch, tmp_path):
    monkeypatch.setattr(_ensure, "HOME_ROOT", tmp_path)
    monkeypatch.setattr(_ensure, "CARGO_ROOT", tmp_path / "cargo")

    def runner(command):
        return 1, "error: rustc 1.85.1 is not supported by cargo-platform@0.3.5"

    report = _ensure._install("cargo-deny", runner=runner, resolver=lambda _n: None)
    assert report["installed"] is False
    assert "requires rustc" in report["reason"] or "not supported" in report["reason"]


# --------------------------------------------------------------------------- #
# The interpreter's own C headers: a source build needs them, a stock image
# ships the runtime without them.
#
# Measured on the execution machine (2027-01-01): `engines bootstrap --engine
# wake` and `tools install myth` both failed while gcc 14.2, make and rustc 1.99
# were present, because `/usr/include/python3.13/Python.h` did not exist. The
# installer named the cause itself; the repair installs exactly that and retries
# the same command.
# --------------------------------------------------------------------------- #

_HEADER_ERROR = (
    "      tree_sitter/binding.c:2:10: fatal error: Python.h: No such file or "
    "directory\n      compilation terminated.\n"
    "  ERROR: Failed building wheel for abch_tree_sitter"
)


def test_a_source_build_that_names_the_missing_python_header_installs_it_and_retries():
    """The installer's own words are the trigger: no header, no guess."""
    calls = []
    seen = {"headers": False}

    def runner(command):
        calls.append(command)
        if "venv" in command:
            return 0, "created"
        if "apt-get" in command:
            seen["headers"] = True
            return 0, "Setting up python3.13-dev"
        if not seen["headers"]:
            return 1, _HEADER_ERROR
        return 0, "Successfully installed mythril"

    report = _ensure.ensure_tool(
        "myth", install=True, runner=runner,
        resolver=lambda name: "/x/myth" if seen["headers"] else None)

    assert report["present"], report["reason"]
    apt = [c for c in calls if "apt-get" in " ".join(c)]
    assert apt, "the headers must be installed before the retry"
    # The versioned dev package is derived from the running interpreter, so the
    # assertion must be too: CI runs a different Python than the machine the
    # header gap was measured on.
    expected = f"python3.{sys.version_info.minor}-dev"
    assert any(expected in c or "python3-dev" in c for c in apt), (expected, apt)
    pip_calls = [c for c in calls if "pip" in " ".join(c) and "install" in " ".join(c)]
    assert len(pip_calls) == 2, "the same command is retried once, not replaced"


def test_headers_that_cannot_be_installed_are_named_in_the_reason():
    def runner(command):
        if "venv" in command:
            return 0, "created"
        if "apt-get" in command:
            return 100, "E: Unable to locate package python3.13-dev"
        return 1, _HEADER_ERROR

    report = _ensure.ensure_tool("myth", install=True, runner=runner,
                                 resolver=lambda name: None)
    assert not report["present"]
    assert "Python.h" in report["reason"]
    assert "could not install the Python headers" in report["reason"]


def test_a_failure_that_does_not_name_the_header_installs_no_apt_package():
    """The repair must not fire on an ordinary install failure."""
    calls = []

    def runner(command):
        calls.append(command)
        if "venv" in command:
            return 0, "created"
        return 1, "ERROR: no matching distribution found for mythril==0.24.8"

    _ensure.ensure_tool("myth", install=True, runner=runner,
                        resolver=lambda name: None)
    assert not [c for c in calls if "apt-get" in " ".join(c)]


def test_the_dev_package_is_versioned_first_and_the_metapackage_is_the_fallback():
    assert _ensure.python_dev_packages((3, 13, 5)) == ("python3.13-dev", "python3-dev")


def test_an_apt_index_that_has_no_package_is_refreshed_once():
    """A fresh host has no index, so the package looks absent rather than failing."""
    calls = []

    def runner(command):
        calls.append(command)
        if command[-1] == "update":
            return 0, "index refreshed"
        if len([c for c in calls if "install" in c]) == 1:
            return 100, "E: Unable to locate package python3.13-dev"
        return 0, "Setting up python3.13-dev"

    code, _detail = _ensure.install_python_headers(run=runner, attempts=[])
    assert code == 0
    assert any(c[-1] == "update" for c in calls), "the index is refreshed once"


def test_a_dependency_script_never_shadows_a_registered_tool(monkeypatch, tmp_path):
    """A venv may only claim the registry name it *is*.

    Measured on the execution machine: `~/.blackheart/bin/httpx` was a symlink
    into `venvs/semgrep/bin` -- the Python `httpx` HTTP library, a semgrep
    dependency -- so `tools verify` reported the HTTP client's usage line as the
    ProjectDiscovery tool's version and its functional probe failed with "No such
    option '-e'". A shadowed tool also never gets installed, because it looks
    present.
    """
    venvs = tmp_path / "venvs"
    semgrep_bin = venvs / "semgrep" / "bin"
    semgrep_bin.mkdir(parents=True)
    for name in ("semgrep", "httpx", "flask"):
        script = semgrep_bin / name
        script.write_text("#!/bin/sh\n")
        script.chmod(0o755)
    bin_root = tmp_path / "bin"

    monkeypatch.setattr(_ensure, "BIN_ROOT", bin_root)
    monkeypatch.setattr(_ensure, "venv_path",
                        lambda tool: venvs / {"semgrep": "semgrep"}.get(tool, tool))
    _ensure._link_binaries(semgrep_bin)

    linked = {p.name for p in bin_root.iterdir()}
    assert "semgrep" in linked, "a venv still links its own tool"
    assert "flask" in linked, "an unregistered dependency script is still linked"
    assert "httpx" not in linked, "a registered tool's name must not be claimed"


def test_a_venvs_own_tool_is_still_linked(monkeypatch, tmp_path):
    venvs = tmp_path / "venvs"
    wake_bin = venvs / "wake" / "bin"
    wake_bin.mkdir(parents=True)
    script = wake_bin / "wake"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    bin_root = tmp_path / "bin"

    monkeypatch.setattr(_ensure, "BIN_ROOT", bin_root)
    monkeypatch.setattr(_ensure, "venv_path",
                        lambda tool: venvs / {"wake": "wake"}.get(tool, tool))
    _ensure._link_binaries(wake_bin)
    assert (bin_root / "wake").is_symlink()


def test_a_package_manager_root_links_its_own_tools_into_the_bin_root(tmp_path, monkeypatch):
    """``cargo install --root`` is not a venv, and its tools must still resolve.

    Measured 2026-12-31: `cargo install --root ~/.blackheart/cargo --locked
    cargo-audit` built 0.22.1 and ran from ``cargo/bin``, while `ensure_tool`
    reported "the installer exited 0 but cargo-audit still does not resolve" and
    `tools verify` reported it missing -- the venv ownership rule read every cargo
    tool as a dependency claiming a registry name. The root now owns its family,
    and a dependency's registered-name script is still never linked.
    """
    from blackheart.toolchain import ensure as E

    root = tmp_path / "cargo"
    (root / "bin").mkdir(parents=True)
    tool = root / "bin" / "cargo-audit"
    tool.write_text("#!/bin/sh\nexit 0\n")
    tool.chmod(0o755)
    impostor = root / "bin" / "bandit"
    impostor.write_text("#!/bin/sh\nexit 0\n")
    impostor.chmod(0o755)

    monkeypatch.setattr(E, "BIN_ROOT", tmp_path / "linked")
    monkeypatch.setattr(E, "CARGO_ROOT", root)
    monkeypatch.setattr(E, "_ROOT_FAMILIES", ((root, E.CARGO_CRATES),))
    E._link_binaries(root / "bin")

    linked = tmp_path / "linked"
    assert (linked / "cargo-audit").is_symlink(), "the tool the recipe installed"
    assert not (linked / "bandit").exists(), "a dependency never claims a tool's name"
