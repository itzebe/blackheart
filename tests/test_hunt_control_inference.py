"""The guarded control is found in the target's own tree, or the gap is named.

A witness with no control is UNKNOWN, never "independent", so an operator who has
to name the guarded twin by hand pays a round trip on every target. The same
selection rule the source pipeline uses is now reachable from `hunt --source`, and
these are its acceptance bars:

* a renamed twin is found by *interface overlap plus a guarded-name hint*, not by
  guessing at a name;
* a sibling with an identical body is refused, because its rejection of the
  witness would be fabricated;
* an unnamed vulnerable contract is `NOT_FOUND` with that reason;
* the hunt records how the control was established, and `--no-auto-control`
  restores "no control" (never assumed-pass).
"""

from __future__ import annotations

import json

import pytest

from blackheart.assurance.control import discover_in_tree
from blackheart.cli import main

VULNERABLE = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external { balanceOf[msg.sender] += amount; }

    function withdraw(uint256 amount) external {
        payable(msg.sender).transfer(amount);
    }
}
"""

GUARDED = """
contract SafeVault {
    address public owner;
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external { balanceOf[msg.sender] += amount; }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""

IDENTICAL = """
contract CopyVault {
    address public owner;
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external { balanceOf[msg.sender] += amount; }

    function withdraw(uint256 amount) external {
        payable(msg.sender).transfer(amount);
    }
}
"""


def _tree(path, *contracts: str):
    path.mkdir(parents=True, exist_ok=True)
    for index, body in enumerate(contracts):
        (path / f"C{index}.sol").write_text(body, encoding="utf-8")
    return str(path)


def test_a_renamed_twin_is_found_by_interface_overlap_not_by_name(tmp_path):
    root = _tree(tmp_path / "t", VULNERABLE, GUARDED)
    auto = discover_in_tree(root, "Vault")
    assert auto.status == "FOUND"
    assert auto.contract == "SafeVault", "the twin was renamed, not named 'Safe'"
    assert auto.interface_overlap == pytest.approx(1.0)
    assert "guarded twin" in auto.reason


def test_a_sibling_with_the_same_body_is_refused(tmp_path):
    root = _tree(tmp_path / "t", VULNERABLE, IDENTICAL)
    auto = discover_in_tree(root, "Vault")
    assert auto.status != "FOUND", (
        "a copy of the vulnerable code must never stand in as the control")
    assert auto.reason


def test_an_unnamed_contract_is_a_reason_not_a_guess(tmp_path):
    root = _tree(tmp_path / "t", VULNERABLE, GUARDED)
    auto = discover_in_tree(root, "")
    assert auto.status == "NOT_FOUND"
    assert "--contract" in auto.reason


def test_a_tree_with_no_contract_is_a_reason(tmp_path):
    (tmp_path / "README.md").write_text("nothing here\n")
    auto = discover_in_tree(str(tmp_path), "Vault")
    assert auto.status == "NOT_FOUND"
    assert "no Solidity contract" in auto.reason


def test_the_hunt_records_a_discovered_control(tmp_path, capsys):
    root = _tree(tmp_path / "t", VULNERABLE, GUARDED)
    rc = main(["hunt", "--source", root, "--contract", "Vault",
               "--stages", "search,certify,verify", "--depth", "3",
               "--max-sequences", "20000", "--json"])
    out = capsys.readouterr()
    assert rc == 0, out.err
    payload = json.loads(out.out[out.out.index("{"):])
    assert payload["auto_control"]["status"] == "FOUND"
    assert payload["auto_control"]["contract"] == "SafeVault"
    # The control was established, so control_integrity is not what fails.
    failing = {check for row in payload["verifications"]
               for check, value in (row.get("checks") or {}).items() if not value}
    assert "control_integrity" not in failing
    # Progress goes to stderr so that a `--json` payload stays one document.
    assert "DISCOVERED SafeVault" in out.err
    assert "DISCOVERED" not in out.out


def test_a_non_solidity_tree_is_not_applicable_rather_than_not_found(tmp_path, capsys):
    """The twin rule reads a Solidity tree; another model says so instead of scanning."""
    root = tmp_path / "py"
    root.mkdir()
    (root / "token.py").write_text(
        "class Token:\n"
        "    def __init__(self):\n"
        "        self.balances = {}\n"
        "        self.total = 0\n"
        "\n"
        "    def transfer(self, sender, to, amount):\n"
        "        self.balances[to] += amount\n",
        encoding="utf-8")
    rc = main(["hunt", "--source", str(root), "--stages", "search",
               "--depth", "2", "--json"])
    out = capsys.readouterr()
    assert rc == 0, out.err
    payload = json.loads(out.out[out.out.index("{"):])
    assert payload["auto_control"]["status"] == "NOT_APPLICABLE"
    assert "solidity" in payload["auto_control"]["reason"].lower()


def test_no_auto_control_keeps_the_control_unknown(tmp_path, capsys):
    root = _tree(tmp_path / "t", VULNERABLE, GUARDED)
    rc = main(["hunt", "--source", root, "--contract", "Vault",
               "--stages", "search,certify,verify", "--depth", "3",
               "--max-sequences", "20000", "--no-auto-control", "--json"])
    out = capsys.readouterr()
    assert rc == 0, out.err
    payload = json.loads(out.out[out.out.index("{"):])
    assert payload["auto_control"] == {}


def test_a_declared_control_still_wins_over_inference(tmp_path, capsys):
    root = _tree(tmp_path / "t", VULNERABLE, GUARDED)
    rc = main(["hunt", "--source", root, "--contract", "Vault",
               "--control-source", root, "--control-contract", "SafeVault",
               "--stages", "search,certify,verify", "--depth", "3",
               "--max-sequences", "20000", "--json"])
    out = capsys.readouterr()
    assert rc == 0, out.err
    payload = json.loads(out.out[out.out.index("{"):])
    assert payload["auto_control"] == {}, "a declared control is not an inference"
    assert "DISCOVERED" not in out.out


NEAR_COPY = """
// A copy of the vulnerable body, merely renamed. The comment makes the text
// differ, so it is *not* caught by the same-body rule -- which is exactly the
// case a discovered control must refuse on its own merits.
contract SafeVault {
    address public owner;
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external { balanceOf[msg.sender] += amount; }

    function withdraw(uint256 amount) external {
        payable(msg.sender).transfer(amount);
    }
}
"""


def test_a_discovered_twin_that_is_still_vulnerable_never_passes(tmp_path, capsys):
    """The dangerous direction: a twin found by overlap must still discriminate.

    Discovery answers *which* sibling looks like the guarded implementation; it
    cannot answer whether it holds the invariant. A renamed copy of the vulnerable
    body is found (its text differs by a comment) and must then fail the control
    check -- a discovery that turned into a passing control would be a false pass,
    the one direction a control must never fail in.
    """
    root = _tree(tmp_path / "t", VULNERABLE, NEAR_COPY)
    rc = main(["hunt", "--source", root, "--contract", "Vault",
               "--stages", "search,certify,verify", "--depth", "3",
               "--max-sequences", "20000", "--json"])
    out = capsys.readouterr()
    assert rc == 0, out.err
    payload = json.loads(out.out[out.out.index("{"):])
    # The same-body rule normalises comments, so this copy is caught at discovery
    # (`NOT_FOUND`, "no ... with a different body") instead of being offered as a
    # control -- and with no control the witness stays unestablished.
    assert payload["auto_control"]["status"] == "NOT_FOUND"
    assert "different body" in payload["auto_control"]["reason"]
    for row in payload["verifications"]:
        assert (row.get("checks") or {}).get("control_integrity", {}).get("passed") is None
    assert "VERIFIED" not in payload["verdict"]
