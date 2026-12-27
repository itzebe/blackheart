"""Auto-provisioning is a plan first, and only then a consented install.

The boundary under test is the *decision* -- which registered tool maps to which
repository installer, what is reported as manual, and whether a tool that did not
land is ever reported as installed. The runner and resolver are injected, so no
network and no real install is touched here; ``tests/test_autoprovision.py`` is
the unit bar, and the CLI run on a fixture is the wiring bar.
"""

from __future__ import annotations

from blackheart.toolchain.autoprovision import (
    ENGINES_BOOTSTRAP,
    provision,
    render,
)

SOLIDITY = """
contract Vault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
}
"""


def _solidity_fixture(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "Vault.sol").write_text(SOLIDITY, encoding="utf-8")
    return root


def test_the_plan_names_the_installer_and_runs_nothing_without_consent(tmp_path):
    root = _solidity_fixture(tmp_path)
    report = provision(str(root), resolver=lambda binary: False)
    assert report["status"] == "MISSING"
    assert report["install"] is False
    commands = {entry["command"] for entry in report["commands"]}
    assert ENGINES_BOOTSTRAP in commands
    assert report["ran"] == []
    assert report["installed"] == []
    # Nothing was reported as installed merely because a command was planned.
    assert report["failed"] == []
    assert "would install" in render(report)


def test_a_consented_install_reports_only_what_actually_landed(tmp_path):
    root = _solidity_fixture(tmp_path)
    present: set[str] = set()
    calls: list[str] = []

    def runner(command: str) -> int:
        calls.append(command)
        if command == ENGINES_BOOTSTRAP:
            present.update({"forge", "cast", "anvil", "solc", "slither",
                            "echidna", "medusa", "halmos"})
        elif "semgrep" in command:
            present.add("semgrep")
        return 0

    report = provision(str(root), install=True, runner=runner,
                       resolver=lambda binary: binary in present)
    assert calls.count(ENGINES_BOOTSTRAP) == 1, calls
    assert report["status"] == "READY", report
    assert report["installed"], report
    assert report["failed"] == []
    assert report["remaining"] == []


def test_a_failed_install_is_never_reported_as_installed(tmp_path):
    root = _solidity_fixture(tmp_path)
    report = provision(str(root), install=True,
                       runner=lambda command: 1,
                       resolver=lambda binary: False)
    assert report["status"] == "MISSING"
    assert report["installed"] == []
    assert report["failed"], report
    assert report["remaining"]


def test_a_manual_tool_is_reported_and_never_run(tmp_path):
    root = tmp_path / "rust"
    root.mkdir()
    (root / "lib.rs").write_text(
        "pub fn transfer() {}\n", encoding="utf-8")
    calls: list[str] = []
    report = provision(str(root), install=True, runner=lambda command: calls.append(command) or 0,
                       resolver=lambda binary: False)
    manual_tools = {str(entry["tool"]).casefold() for entry in report["manual"]}
    # ``Cargo`` has no safe recipe: it is reported with its docs, never run.
    assert "cargo" in manual_tools, report["manual"]
    assert not any("rustup" in command for command in calls), calls
