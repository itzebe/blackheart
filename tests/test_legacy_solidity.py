"""Acceptance bar for the legacy front end.

Pre-0.8 Solidity is a different language in the places that matter to an
accounting bug: arithmetic wraps instead of reverting, a constructor is a
function named after its contract, ``throw``/``var``/``sha3``/``suicide`` are
spelled differently, SafeMath carries the check the compiler does not, and a
project pins its compiler in Truffle/Hardhat/Brownie manifests rather than a
Foundry config.

Each test here pins one of those behaviours: the vulnerable pre-0.8 contract
must produce a witness, its checked twin must not, and the resolution/ingest
path must select the compiler the project itself declares.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.deployed import PROXY_SLOTS, verify_contract
from blackheart.ingest import solc as solc_mod
from blackheart.ingest.ast_surface import surfaces_from_ast
from blackheart.ingest.ast_synth import _walk
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import _lower_legacy, synthesize

VULNERABLE = """
pragma solidity ^0.4.24;
contract OldToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function transfer(address to, uint256 amount) public {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}
"""

CHECKED = VULNERABLE.replace("^0.4.24", "^0.8.0")

SAFEMATH = """
pragma solidity ^0.4.24;
library SafeMath {
    function sub(uint256 a, uint256 b) internal returns (uint256) {
        require(b <= a);
        return a - b;
    }
    function add(uint256 a, uint256 b) internal returns (uint256) {
        uint256 c = a + b;
        require(c >= a);
        return c;
    }
}
contract OldToken {
    using SafeMath for uint256;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function transfer(address to, uint256 amount) public {
        balanceOf[msg.sender] = balanceOf[msg.sender].sub(amount);
        balanceOf[to] = balanceOf[to].add(amount);
    }
}
"""


def _token(src: str):
    return [c for c in scan_source(src, "OldToken.sol") if c.name == "OldToken"][0]


def _certify(src: str, depth: int = 2):
    target, report = synthesize(_token(src))
    return report, certify(target, CertifyConfig(max_depth=depth, price_findings=False))


# --------------------------------------------------------------------------- #
# Gap 1: pre-0.8 arithmetic wraps, 0.8+ checks, unchecked opts out
# --------------------------------------------------------------------------- #

def test_a_pre_08_underflow_is_a_witness():
    report, cert = _certify(VULNERABLE)
    assert report.wrap is True
    assert cert.broke, cert.verdict_line()
    ids = {violation["invariant_id"] for violation in cert.violations}
    assert "overflow:no-wrap" in ids
    assert any(inv_id.startswith("conservation:") for inv_id in ids)


def test_the_08_checked_twin_is_clean_to_the_same_depth():
    report, cert = _certify(CHECKED)
    assert report.wrap is False
    assert not cert.broke, cert.verdict_line()


def test_an_unchecked_block_on_08_wraps():
    src = CHECKED.replace(
        "balanceOf[msg.sender] -= amount;",
        "unchecked { balanceOf[msg.sender] -= amount; }",
    )
    report, cert = _certify(src)
    assert report.wrap is False
    assert cert.broke, cert.verdict_line()


def test_safemath_stays_checked_on_a_pre_08_target():
    report, cert = _certify(SAFEMATH)
    assert report.wrap is True
    assert not cert.broke, cert.verdict_line()


def test_an_explicit_solc_version_overrides_an_absent_pragma():
    src = VULNERABLE.replace("pragma solidity ^0.4.24;", "")
    _, report = synthesize(_token(src), solc_version="0.4.24")
    assert report.wrap is True
    assert "overflow:no-wrap" in report.invariants


# --------------------------------------------------------------------------- #
# Gap 2: range-aware compiler resolution and legacy manifests
# --------------------------------------------------------------------------- #

def _fake_solc(directory: Path, versions: list[str]) -> None:
    for version in versions:
        binary = directory / f"solc-{version}"
        binary.write_text("#!/bin/sh\n")
        binary.chmod(0o755)


def test_a_caret_pragma_selects_the_matching_installed_solc(monkeypatch, tmp_path):
    _fake_solc(tmp_path, ["0.4.24", "0.5.17", "0.8.28"])
    monkeypatch.setattr(solc_mod, "_solc_dirs", lambda: [tmp_path])
    selected = solc_mod._select_installed([solc_mod._parse_clauses("^0.4.24")])
    assert selected is not None
    assert Path(selected).name == "solc-0.4.24"


def test_a_range_selects_the_highest_satisfying_installed_version(monkeypatch, tmp_path):
    _fake_solc(tmp_path, ["0.4.24", "0.5.17", "0.6.12", "0.8.28"])
    monkeypatch.setattr(solc_mod, "_solc_dirs", lambda: [tmp_path])
    selected = solc_mod._select_installed(
        [solc_mod._parse_clauses(">=0.4.24 <0.6.0")])
    assert selected is not None
    assert Path(selected).name == "solc-0.5.17"


def test_a_pragma_with_two_alternatives_selects_either(monkeypatch, tmp_path):
    _fake_solc(tmp_path, ["0.4.24", "0.8.28"])
    monkeypatch.setattr(solc_mod, "_solc_dirs", lambda: [tmp_path])
    selected = solc_mod._select_installed(
        [solc_mod._parse_clauses("^0.4.24 || ^0.8.0")])
    assert selected is not None
    assert Path(selected).name in {"solc-0.4.24", "solc-0.8.28"}


def test_a_solc_select_layout_is_found(monkeypatch, tmp_path):
    nested = tmp_path / "0.4.24"
    nested.mkdir()
    binary = nested / "solc-0.4.24"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    monkeypatch.setattr(solc_mod, "_solc_dirs", lambda: [tmp_path])
    assert solc_mod._versioned_solc("0.4.24") == str(binary)


def test_a_legacy_manifest_pins_the_compiler(tmp_path):
    cases = [
        ("hardhat.config.js",
         "module.exports = { solidity: { version: '0.5.17', settings: {} } };",
         "0.5.17"),
        ("truffle-config.js",
         "module.exports = { compilers: { solc: { version: '0.4.24' } } };",
         "0.4.24"),
        ("brownie-config.yaml",
         "compiler:\n  solc:\n    version: 0.6.12\n",
         "0.6.12"),
        ("embark.json",
         '{"versions": {"solc": "0.4.24"}}',
         "0.4.24"),
        ("package.json",
         '{"devDependencies": {"solc": "0.8.28"}}',
         "0.8.28"),
    ]
    for index, (name, text, expected) in enumerate(cases):
        project = tmp_path / f"project-{index}"
        project.mkdir()
        (project / name).write_text(text)
        assert solc_mod.discover_declared_compiler(project) == expected, name


def test_a_legacy_constraint_with_no_installed_compiler_is_blocked(monkeypatch, tmp_path):
    _fake_solc(tmp_path, ["0.8.28"])
    monkeypatch.setattr(solc_mod, "_solc_dirs", lambda: [tmp_path])
    monkeypatch.setattr(solc_mod, "find_compiler", lambda: None)
    resolved, reason = solc_mod._resolve_pragma_compiler(
        {"T.sol": "pragma solidity ^0.4.24;\ncontract T {}"}, ["T.sol"])
    assert resolved is None
    assert "0.4.24" in reason
    assert "solc-select" in reason


def test_compile_uses_the_manifest_compiler(monkeypatch, tmp_path):
    binaries = tmp_path / "bin"
    binaries.mkdir()
    binary = binaries / "solc-0.4.24"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    monkeypatch.setattr(solc_mod, "_solc_dirs", lambda: [binaries])

    project = tmp_path / "project"
    project.mkdir()
    (project / "truffle-config.js").write_text(
        "module.exports = { compilers: { solc: { version: '0.4.24' } } };")

    calls: list[list[str]] = []
    payload = {"contracts": {"T.sol:OldToken": {"abi": "[]", "bin": "6000"}}}

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps(payload), stderr="")

    outcome = solc_mod.compile_sources(
        {"T.sol": "pragma solidity ^0.4.24;\ncontract OldToken {}"},
        project_root=project,
        entry_files=["T.sol"],
        runner=fake_run,
    )
    assert outcome.status == "OK", outcome.reason
    assert calls and calls[0][0] == str(binary)
    # solc 0.4 has no --base-path/--include-path and no storage-layout.
    assert "--base-path" not in calls[0]
    assert "--include-path" not in calls[0]
    assert "storage-layout" not in " ".join(calls[0])


# --------------------------------------------------------------------------- #
# Gap 3: 0.4 AST shapes and legacy syntax
# --------------------------------------------------------------------------- #

def test_a_04_ast_reads_constant_and_constructor():
    ast = {
        "nodeType": "SourceUnit",
        "nodes": [
            {"nodeType": "PragmaDirective", "name": "solidity",
             "value": "^0.4.24"},
            {"nodeType": "ContractDefinition", "name": "A",
             "contractKind": "contract", "src": "0:100:0", "nodes": [
                 {"nodeType": "FunctionDefinition", "name": "A",
                  "isConstructor": True, "src": "10:20:0",
                  "parameters": {"parameters": []},
                  "body": {"nodeType": "Block", "statements": []}},
                 {"nodeType": "FunctionDefinition", "name": "get",
                  "constant": True, "src": "40:30:0",
                  "parameters": {"parameters": []},
                  "returnParameters": {"parameters": []},
                  "body": {"nodeType": "Block", "statements": []}},
             ]},
        ],
    }
    surfaces = surfaces_from_ast(ast, {})
    assert surfaces[0].pragma == "^0.4.24"
    assert [(f.name, f.mutability) for f in surfaces[0].functions] == [("get", "view")]


def test_a_04_throw_and_var_are_modelled():
    src = """
pragma solidity ^0.4.24;
contract OldToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function OldToken() public { }
    function transfer(address to, uint256 amount) public {
        if (balanceOf[msg.sender] < amount) throw;
        var fee = 1;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}
"""
    report, _ = _certify(src)
    assert "transfer" in report.modelled_ops
    assert "OldToken" not in report.modelled_ops
    assert "var fee = 1" not in report.unmodelled_statements


def test_a_04_constructor_named_after_the_contract_is_not_an_entry():
    src = VULNERABLE.replace("function transfer", "function OldToken")
    report, _ = _certify(src)
    assert "OldToken" not in report.modelled_ops


def test_a_08_function_named_like_the_contract_is_an_entry():
    src = CHECKED.replace("function transfer", "function OldToken")
    report, _ = _certify(src)
    assert "OldToken" in report.modelled_ops


def test_legacy_syntax_is_lowered():
    assert _lower_legacy("throw;") == "revert()"
    assert "selfdestruct" in _lower_legacy("suicide(owner);")
    assert "keccak256" in _lower_legacy("sha3(x);")
    assert "block.timestamp" in _lower_legacy("now;")
    assert "gasleft()" in _lower_legacy("msg.gas;")
    assert "call{value: 1}" in _lower_legacy("a.call.value(1)();")


def test_the_ast_walk_handles_throw_and_unchecked():
    effects: list = []
    calls: list = []
    ordered: list = []
    unmodelled: list = []
    assert _walk({"nodeType": "ThrowStatement"}, None, True, False, [], [],
                 effects, calls, ordered, unmodelled, {}, "")
    assert effects[0].kind == "revert"

    effects, calls, ordered, unmodelled = [], [], [], []
    node = {"nodeType": "UncheckedBlock", "statements": [
        {"nodeType": "ExpressionStatement", "src": "0:6:0"}]}
    assert _walk(node, None, True, False, [], [], effects, calls, ordered,
                 unmodelled, {}, "x -= 1")
    assert effects[0].kind == "sub"
    assert effects[0].wrapping is True


# --------------------------------------------------------------------------- #
# Gap 4: legacy project intake and ZeppelinOS proxy slots
# --------------------------------------------------------------------------- #

def test_a_legacy_project_is_ingested_with_its_pragma(tmp_path):
    project = tmp_path / "legacy"
    (project / "contracts").mkdir(parents=True)
    (project / "truffle-config.js").write_text(
        "module.exports = { compilers: { solc: { version: '0.4.24' } } };")
    (project / "contracts" / "OldToken.sol").write_text(VULNERABLE)

    assert solc_mod.discover_declared_compiler(project) == "0.4.24"
    source = (project / "contracts" / "OldToken.sol").read_text()
    report, cert = _certify(source)
    assert report.wrap is True
    assert cert.broke, cert.verdict_line()


def test_zeppelinos_proxy_slots_are_detected():
    assert "zeppelinos_implementation" in PROXY_SLOTS
    assert "zeppelinos_admin" in PROXY_SLOTS
    implementation = "0x" + "11" * 20
    admin = "0x" + "22" * 20
    storage = {
        PROXY_SLOTS["zeppelinos_implementation"].lower():
            "0x" + "0" * 24 + implementation[2:],
        PROXY_SLOTS["zeppelinos_admin"].lower():
            "0x" + "0" * 24 + admin[2:],
    }

    class FakeClient:
        def call(self, method, params):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_blockNumber":
                return "0x10"
            if method == "eth_getCode":
                return "0x6000"
            if method == "eth_getStorageAt":
                return storage.get(params[1].lower(), "0x" + "0" * 64)
            return "0x0"

    out = verify_contract("0x" + "33" * 20, "http://unused", client=FakeClient())
    assert out.proxy
    assert out.proxy_kind == "zeppelinos_implementation"
    assert out.implementation.lower() == implementation.lower()
    assert out.admin.lower() == admin.lower()
