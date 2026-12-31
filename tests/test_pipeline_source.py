"""The source-only pipeline finds, prices and independently re-runs a witness."""

from __future__ import annotations

import time

import pytest

from blackheart.pipeline import PipelineConfig, run_source_pipeline

VULNERABLE = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}

contract VaultGuarded {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external {
        require(msg.sender == owner);
        owner = newOwner;
    }

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}
"""


def _write(tmp_path):
    path = tmp_path / "Vault.sol"
    path.write_text(VULNERABLE, encoding="utf-8")
    return path


def test_source_pipeline_supplies_the_hypothesis_and_reruns_it(tmp_path):
    path = _write(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id.startswith(("authorization:", "conservation:"))
    assert result.verification["disposition"] == "REPRODUCED"
    assert result.verification["checks"]["independent_reproduction"]["passed"] is True
    assert result.economic["tracked"] is True


def test_source_pipeline_can_be_conditioned_by_an_adversary_profile(tmp_path):
    # The same certifier the standalone `adversary search` uses is reachable from
    # the universal source pipeline, and the conditioning it applied is recorded.
    path = _write(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        profile="opportunist",
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.conditioning["profile"] == "opportunist"
    assert result.conditioning["actor_filter"] == ["attacker"]
    assert result.conditioning["max_depth"] == 3


def test_source_pipeline_uses_a_guarded_control_when_supplied(tmp_path):
    path = _write(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        control_source=str(path),
        control_contract="VaultGuarded",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.verification["checks"]["control_integrity"]["passed"] is True
    assert "control" not in " ".join(result.reasons).lower()


def test_source_pipeline_reports_a_bounded_negative_honestly(tmp_path):
    path = tmp_path / "Safe.sol"
    path.write_text(
        "contract Safe { uint256 public x; address public owner;"
        " constructor() { owner = msg.sender; }"
        " modifier onlyOwner() { require(msg.sender == owner); _; }"
        " function set(uint256 v) external onlyOwner { require(v < 10); x = v; } }",
        encoding="utf-8",
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Safe", max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "NO_VIOLATION", result.to_dict()
    assert "bound" in result.reasons[0]


def test_a_contract_with_no_invariant_is_incomplete_not_clean(tmp_path):
    """Nothing to falsify is not a clean result.

    A model that states no claim cannot report NO_VIOLATION: the search was
    vacuous, and a real bug in an unmodelled ledger would read as safety.
    """
    path = tmp_path / "Nothing.sol"
    path.write_text(
        "contract Nothing { uint256 public x; function set(uint256 v) external {"
        " require(v < 10); x = v; } }",
        encoding="utf-8",
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Nothing", max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "INCOMPLETE", result.to_dict()
    assert "nothing to falsify" in result.reasons[0]


def test_source_pipeline_writes_an_evidence_backed_strongly_supported_finding(tmp_path):
    path = _write(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        max_depth=3,
        write_finding=True,
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED"
    assert result.finding_id
    assert result.finding_status == "STRONGLY_SUPPORTED"
    assert (tmp_path / "findings").exists()


def test_source_pipeline_can_build_the_surface_from_a_supplied_ast(tmp_path):
    source = ("contract Vault {\n"
              "    address public owner;\n"
              "    function setOwner(address newOwner) external { owner = newOwner; }\n"
              "}\n")
    sol = tmp_path / "Vault.sol"
    sol.write_text(source, encoding="utf-8")

    def span(text):
        start = source.index(text)
        return f"{start}:{len(text)}:0"

    ast = {"nodeType": "SourceUnit", "nodes": [{
        "nodeType": "ContractDefinition", "name": "Vault",
        "contractKind": "contract",
        "src": span("contract Vault {\n    address public owner;\n    function setOwner(address newOwner) external { owner = newOwner; }\n}"),
        "baseContracts": [],
        "nodes": [
            {"nodeType": "VariableDeclaration", "name": "owner",
             "stateVariable": True, "src": span("address public owner;"),
             "typeDescriptions": {"typeString": "address"}},
            {"nodeType": "FunctionDefinition", "name": "setOwner",
             "kind": "function", "visibility": "external",
             "stateMutability": "nonpayable",
             "src": span("function setOwner(address newOwner) external { owner = newOwner; }"),
             "parameters": {"parameters": [{
                 "nodeType": "VariableDeclaration", "name": "newOwner",
                 "typeDescriptions": {"typeString": "address"}}]},
             "returnParameters": {"parameters": []},
             "modifiers": []},
        ],
    }]}
    ast_path = tmp_path / "Vault.ast.json"
    ast_path.write_text(__import__("json").dumps(ast), encoding="utf-8")

    result = run_source_pipeline(PipelineConfig(
        source_path=str(sol), contract_name="Vault", ast_path=str(ast_path),
        max_depth=1, write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.model["binding"]["surface_source"] == "ast"
    assert result.invariant_id == "authorization:owner"

    build_info = tmp_path / "build-info.json"
    build_info.write_text(__import__("json").dumps(
        {"output": {"sources": {"Vault.sol": {"ast": ast}}}}), encoding="utf-8")
    foundry = run_source_pipeline(PipelineConfig(
        source_path=str(sol), contract_name="Vault", ast_path=str(build_info),
        max_depth=1, write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert foundry.model["binding"]["surface_source"] == "ast"
    assert foundry.invariant_id == "authorization:owner"

    build_dir = tmp_path / "out" / "build-info"
    build_dir.mkdir(parents=True)
    (build_dir / "1.json").write_text(__import__("json").dumps(
        {"output": {"sources": {"Vault.sol": {"ast": ast}}}}), encoding="utf-8")
    directory = run_source_pipeline(PipelineConfig(
        source_path=str(sol), contract_name="Vault", ast_path=str(build_dir),
        max_depth=1, write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert directory.model["binding"]["surface_source"] == "ast"
    assert directory.invariant_id == "authorization:owner"


def test_compiler_ast_passes_the_explicit_compiler(tmp_path, monkeypatch):
    from blackheart.ingest import solc

    path = _write(tmp_path)
    seen = {}

    def fake(files, **kwargs):
        seen.update(kwargs)
        return solc.SourceCompile("NO_COMPILER", reason="test")

    monkeypatch.setattr(solc, "compile_sources", fake)
    run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Vault", compiler_ast=True,
        compiler="/opt/solc-0.8.16", max_depth=2, write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert seen["compiler"] == "/opt/solc-0.8.16"


def test_compiler_ast_passes_include_paths_and_remappings(tmp_path, monkeypatch):
    from blackheart.ingest import solc

    path = _write(tmp_path)
    seen = {}

    def fake(files, **kwargs):
        seen.update(kwargs)
        return solc.SourceCompile("NO_COMPILER", reason="test")

    monkeypatch.setattr(solc, "compile_sources", fake)
    run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Vault", compiler_ast=True,
        include_paths=("deps",), remappings=("@oz/=deps/",), max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    # An include path must be absolute: the compiler stages the tree into a
    # temp directory, where a relative path resolves against the wrong root.
    assert seen["include_paths"] == (str((tmp_path / "deps").resolve()),)
    assert seen["remappings"] == ("@oz/=deps/",)


def test_compiler_ast_falls_back_to_the_scanner_with_a_named_reason(tmp_path, monkeypatch):
    from blackheart.ingest import solc

    path = _write(tmp_path)
    monkeypatch.setattr(
        solc, "compile_sources",
        lambda files, **kwargs: solc.SourceCompile(
            "NO_COMPILER", reason="no compiler on PATH"),
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Vault", compiler_ast=True,
        max_depth=2, write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.model["binding"]["surface_source"] == "scanner"
    assert any("compiler AST unavailable" in reason for reason in result.model["reasons"])


def test_source_pipeline_adds_taint_leads_and_a_source_trace(tmp_path):
    path = _write(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
        dataflow=True,
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.dataflow["flows"]
    assert any(f["unprivileged"] for f in result.dataflow["unprivileged_flows"])
    assert result.source_trace
    assert result.source_trace[0]["function"]
    assert any(stage.stage == "dataflow" for stage in result.stages)


def test_source_pipeline_adds_manipulation_leads(tmp_path):
    path = _write(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Vault",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
        manipulation=True,
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.manipulation["leads"]
    assert result.manipulation["honesty"]
    assert any(stage.stage == "manipulation" for stage in result.stages)


PROTOCOL = """
contract A {
    uint256 public totalAssets;
    uint256 public totalSupply;
    mapping(address => uint256) public shares;
    function deposit(uint256 a) external { totalAssets += a; totalSupply += a; shares[msg.sender] += a; }
    function convertToShares(uint256 a) external view returns (uint256) { return a; }
}
contract B {
    function flashLoan(uint256 a) external { }
    function getReserves() external view returns (uint256, uint256) { return (1, 1); }
    function borrow(uint256 a) external { }
}
"""


def test_protocol_pipeline_adds_manipulation_targets(tmp_path):
    path = tmp_path / "Proto.sol"
    path.write_text(PROTOCOL, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="proto",
        protocol=True,
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
        manipulation=True,
    ))
    assert result.manipulation["mode"] == "protocol"
    assert len(result.manipulation["targets"]) >= 2
    assert result.manipulation["leads"] >= 1
    assert any(stage.stage == "manipulation" for stage in result.stages)


def test_source_pipeline_prefers_a_production_contract_over_a_harness(tmp_path):
    source = tmp_path / "src"
    tests = tmp_path / "test"
    source.mkdir()
    tests.mkdir()
    (source / "Vault.sol").write_text(
        "contract Vault { uint256 public x; function set(uint256 v) external { x = v; } }",
        encoding="utf-8",
    )
    (tests / "Harness.t.sol").write_text(
        "contract Harness { uint256 public x;"
        " function test_a() external { x = 1; }"
        " function test_b() external { x = 2; }"
        " function test_c() external { x = 3; }"
        " receive() external payable {} }",
        encoding="utf-8",
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), max_depth=2, write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.model["contract"] == "Vault", result.to_dict()


DAO = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    function deposit() external payable { balanceOf[msg.sender] += msg.value; }
    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
    }
    receive() external payable {}
}
"""


def test_the_pipeline_models_an_actor_callback_as_a_reentry(tmp_path):
    """A clean search over a model with no re-entry is not a clean target.

    The single-contract engine records ``msg.sender.call`` but cannot re-enter,
    so it reported this DAO-shaped bank as NO_VIOLATION. The pipeline now
    composes the contract with itself, which gives the callback a bounded
    re-entry, and the drain is found without ``--protocol``.
    """
    path = tmp_path / "Bank.sol"
    path.write_text(DAO, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Bank", max_depth=3,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert "ether:solvency" in result.invariant_id
    assert "re-entry" in " ".join(result.model.get("reasons") or []), result.model
    # A drain is impact, not a state manipulation: the ether the attacker walked
    # away with is priced, and the claims the bank cannot pay are written off.
    price = next(stage for stage in result.stages if stage.stage == "price")
    assert price.status == "PRICED", price.to_dict()
    assert result.economic["attacker_profit"] > 0
    assert result.economic["unbacked_liability"] > 0
    assert result.economic["victim_loss"] > 0


def test_the_default_run_screens_every_contract_not_just_the_best(tmp_path):
    """A clean result over the best contract must not hide a vulnerable sibling."""
    path = tmp_path / "V.sol"
    path.write_text(
        """
contract SafeVault {
    address public owner;
    function setOwner(address n) external { require(msg.sender == owner); owner = n; }
}
contract VulnerableVault {
    address public owner;
    function setOwner(address n) external { owner = n; }
}
""",
        encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), write_finding=False))
    assert result.status in {"REPRODUCED", "STRONGLY_SUPPORTED", "CONFIRMED"}, result.to_dict()
    assert result.invariant_id == "authorization:owner"
    assert result.target.endswith("VulnerableVault")
    assert any("sweep screened" in reason for reason in result.reasons), result.reasons


def test_the_portfolio_fallback_finds_a_witness_enumeration_cannot_reach():
    """A 4-step cross-contract drain truncates the exhaustive bound; the
    bounded portfolio must still find it, and the run must be REPRODUCED."""
    from pathlib import Path

    fixture = Path(__file__).parent / "fixtures" / "solvency"
    result = run_source_pipeline(PipelineConfig(
        source_path=str(fixture), contract_name="VulnerableBank",
        write_finding=False, max_depth=4))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id == "VulnerableBank:solvency:balanceOf-SolvencyToken"


def test_certificate_truncation_is_named_not_hidden():
    from blackheart.pipeline import PipelineConfig, _certificate_truncation

    class Cert:
        truncated_reason = "sequence budget 200000 reached at depth 4"
        complete_to_depth = 3
        complete_for_all_depths = False

    reason = _certificate_truncation(Cert(), PipelineConfig(max_depth=4))
    assert "truncated" in reason and "incomplete" in reason


def test_pipeline_never_calls_a_truncated_search_clean(monkeypatch, tmp_path):
    """A search that stopped at its budget is INCOMPLETE, never NO_VIOLATION."""
    import blackheart.pipeline as pipeline

    class Cert:
        violations = []
        broke = False
        truncated_reason = "sequence budget reached"
        complete_to_depth = 2
        complete_for_all_depths = False

    class Report:
        reason = ""

        def admissible(self, status):
            return True

        def to_dict(self):
            return {}

    monkeypatch.setattr(pipeline, "_portfolio_fallback", lambda *a, **k: None)
    monkeypatch.setattr(pipeline, "_belief_blocks_clean", lambda result: False)
    import importlib
    certify_module = importlib.import_module("blackheart.assurance.certify")
    monkeypatch.setattr(certify_module, "certify", lambda target, cfg: Cert())
    monkeypatch.setattr(pipeline.PipelineResult, "_completeness_report",
                        lambda self: Report())
    path = tmp_path / "V.sol"
    path.write_text(
        "contract V { uint256 public x; function set(uint256 v) external { x = v; } }",
        encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), write_finding=False))
    assert result.status == "INCOMPLETE", result.to_dict()
    assert any("truncated" in reason for reason in result.reasons), result.reasons



def test_a_named_contract_prefers_the_implementation_over_an_interface_stub(tmp_path):
    """An interface stub in another file must not shadow the real contract."""
    (tmp_path / "I.sol").write_text(
        "pragma solidity 0.8.20;"
        " contract Vault { function balanceOf(address) external view returns (uint); }",
        encoding="utf-8",
    )
    (tmp_path / "Vault.sol").write_text(
        "pragma solidity 0.8.20;"
        " contract Vault { uint256 public total;"
        " function deposit(uint256 x) external { total += x; } }",
        encoding="utf-8",
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), contract_name="Vault", max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.model["contract"] == "Vault"
    assert "deposit" in result.model["report"]["modelled_ops"], result.to_dict()


def test_a_mapping_key_is_not_an_actor_callback():
    from blackheart.pipeline import _is_actor_receiver

    assert _is_actor_receiver("msg.sender")
    assert _is_actor_receiver("tx.origin")
    assert _is_actor_receiver("payable(msg.sender)")
    assert not _is_actor_receiver("votingRegister[msg.sender]")
    assert not _is_actor_receiver("balances[msg.sender]")


def test_a_tree_with_no_model_is_explicitly_unmodelled(tmp_path):
    from blackheart.ingest.source_model import source_authority
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    (tmp_path / "App.sol").write_text("contract App {}")
    with source_authority():
        result = run_source_pipeline(
            PipelineConfig(source_path=str(tmp_path), write_finding=False))
    assert result.status == "UNMODELLED"
    assert "UNMODELLED" in result.verdict_line()


SEEDED_VULNERABLE = """
contract Bank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalBalances;
    function donate(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
    }
}
contract BankFixed {
    mapping(address => uint256) public balanceOf;
    uint256 public totalBalances;
    function donate(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        totalBalances -= amount;
    }
}
"""


def test_a_declared_invariant_and_seed_reach_the_guarded_control(tmp_path):
    # The Euler shape: an explicit conservation invariant over a seeded state,
    # with a patched twin as the control. Before the fix the control target was
    # built without the seed or the caller's invariant, so the invariant id was
    # absent, the control was "unestablished", and a correct fix could never be
    # reported clean.
    from blackheart.benchmark.corpus import Case, case_invariants

    path = tmp_path / "Bank.sol"
    path.write_text(SEEDED_VULNERABLE, encoding="utf-8")
    case = Case(
        id="seed", title="seed", klass="accounting", contract="Bank",
        source=str(path),
        invariant={"id": "bank-solvency", "balances": "balanceOf",
                   "supply": "totalBalances"},
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="Bank",
        max_depth=2,
        seed={"balanceOf": {"attacker": 100}, "totalBalances": 100},
        extra_invariants=case_invariants(case),
        control_source=str(path),
        control_contract="BankFixed",
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id == "Bank:bank-solvency"
    assert result.verification["checks"]["control_integrity"]["passed"] is True


# --------------------------------------------------------------------------- #
# Auto control discovery and the better-covering surface
# --------------------------------------------------------------------------- #

SOURCES = {
    "Bank.sol": """
pragma solidity ^0.8.20;
contract Token { mapping(address => uint256) public balanceOf;
  function transfer(address to, uint256 amount) external returns (bool) { return true; } }
contract VulnerableBank {
    Token public token;
    mapping(address => uint256) public balanceOf;
    function deposit(uint256 amount) external { token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount; }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        token.transfer(msg.sender, amount);
    }
}
contract SafeBank {
    Token public token;
    mapping(address => uint256) public balanceOf;
    function deposit(uint256 amount) external { token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount; }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }
}
""",
}


def test_auto_control_is_found_in_the_target_tree(tmp_path):
    from blackheart.assurance.control import find_guarded_twin
    from blackheart.ingest.solidity import scan_source

    for name, text in SOURCES.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    surfaces = [s for name, text in SOURCES.items() for s in scan_source(text, name)]
    auto = find_guarded_twin({s.name: s for s in surfaces}, "VulnerableBank")
    assert auto.status == "FOUND", auto.reason
    assert auto.contract == "SafeBank"
    assert auto.interface_overlap >= 0.6


def test_auto_control_refuses_a_twin_with_an_identical_body(tmp_path):
    from blackheart.assurance.control import find_guarded_twin
    from blackheart.ingest.solidity import scan_source

    same = SOURCES["Bank.sol"].replace("contract SafeBank {", "contract CopyBank {")
    same = same.replace("        balanceOf[msg.sender] -= amount;\n", "")
    surfaces = list(scan_source(same, "Bank.sol"))
    auto = find_guarded_twin({s.name: s for s in surfaces}, "VulnerableBank")
    # CopyBank is byte-identical in body to VulnerableBank, so it cannot prove a fix.
    assert auto.status == "NOT_FOUND", auto.reason
    assert any("identical body" in reason for _name, reason in auto.rejected)


def test_auto_control_is_not_found_without_a_twin():
    from blackheart.assurance.control import find_guarded_twin
    from blackheart.ingest.solidity import scan_source

    only = SOURCES["Bank.sol"].split("contract SafeBank")[0]
    surfaces = list(scan_source(only, "Bank.sol"))
    auto = find_guarded_twin({s.name: s for s in surfaces}, "VulnerableBank")
    assert auto.status == "NOT_FOUND"


def test_the_pipeline_records_the_discovered_control(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    for name, text in SOURCES.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), contract_name="VulnerableBank",
        max_depth=3, certify_max_sequences=200_000,
        in_scope=True, authorization_gate_passed=True, scope_reference="lab"))
    auto = (result.auto_control or {})
    assert auto.get("status") == "FOUND", auto
    assert auto.get("contract") == "SafeBank"


def test_auto_control_can_be_disabled(tmp_path):
    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    for name, text in SOURCES.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), contract_name="VulnerableBank",
        max_depth=3, certify_max_sequences=200_000, auto_control=False,
        in_scope=True, authorization_gate_passed=True, scope_reference="lab"))
    assert not (result.auto_control or {})


def _compiler_available() -> bool:
    from blackheart.ingest.compile import find_compiler

    return find_compiler() is not None


def test_the_compiler_ast_front_is_never_weaker_than_the_lexer():
    """Both fronts must certify the same witness on the same tree.

    The compiler front used to model ``withdraw`` as a no-op: a ``//`` comment
    above the payout made the statement parser drop the call, and the solvency
    witness became unreachable -- with the coverage ledger still reporting the
    model complete. A front end that loses an edge and calls itself complete is
    the worst shape a false clean can take.
    """
    import pytest

    if not _compiler_available():
        pytest.skip("no solc/forge on this host: the AST front cannot run")
    base = dict(source_path="tests/fixtures/solvency", contract_name="VulnerableBank",
                max_depth=4, certify_max_sequences=50_000, protocol=True,
                write_finding=False, write_report=False)
    lexer = run_source_pipeline(PipelineConfig(compiler_ast=False, **base)).to_dict()
    ast = run_source_pipeline(PipelineConfig(compiler_ast=True, **base)).to_dict()
    assert lexer["status"] == "REPRODUCED", lexer["reasons"]
    assert ast["status"] == "REPRODUCED", ast["reasons"]
    assert ast["invariant_id"] == lexer["invariant_id"]
    assert (ast.get("model") or {}).get("binding", {}).get("surface_source") == "ast"
    assert (lexer.get("model") or {}).get("binding", {}).get("surface_source") == "scanner"
    paths = {(ast.get("model") or {}).get("protocol", {}).get("contracts", {})
             .get(name, {}).get("path") for name in ("VulnerableBank", "SolvencyToken")}
    assert paths == {"Solvency.sol"}, paths


def test_a_composition_built_from_the_compiler_surface_says_so():
    """The composition must use the surface the run says it used.

    A protocol composition used to fall back to the lexical surfaces even when
    the compiler front had produced exact ones, while still reporting
    ``surface_source: ast`` from the single-contract frame -- so the label was
    true of a model that had not run. The selection is now explicit: the AST
    surfaces when the compiler produced them, the lexical ones otherwise, and
    the label names the choice.
    """
    from blackheart.pipeline import _composition_surfaces

    class Surface:
        path = "Solvency.sol"

    ast_surfaces = (Surface(),)
    files = {"Solvency.sol": "contract A { function f() public {} }"}

    chosen, label = _composition_surfaces(ast_surfaces, "ast", files)
    assert label == "ast"
    assert chosen is ast_surfaces

    chosen, label = _composition_surfaces(ast_surfaces, "scanner", files)
    assert label == "scanner"
    assert chosen is not ast_surfaces
    assert [c.name for c in chosen] == ["A"]


def test_the_protocol_path_names_the_witness_contract_before_asking_for_a_twin(
        tmp_path, monkeypatch):
    """A composed target has no configured name, so control discovery asked for
    a twin of ``""`` and reported ``NOT_FOUND: no recovered surface named ''``.
    The witness names the vulnerable contract; discovery must use it."""
    import blackheart.pipeline as pipeline

    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "Vault.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Vault {\n"
        "  mapping(address=>uint256) public balanceOf;\n"
        "  uint256 public totalSupply;\n"
        "  function deposit(uint256 a) external { balanceOf[msg.sender]+=a; totalSupply+=a; }\n"
        "  function withdraw(uint256 a) external { require(balanceOf[msg.sender]>=a); totalSupply-=a; }\n"
        "}\n", encoding="utf-8")

    seen: list[str] = []
    real = pipeline._discover_control

    def spy(config, files, contract_name, result):
        seen.append(contract_name)
        return real(config, files, contract_name, result)

    monkeypatch.setattr(pipeline, "_discover_control", spy)
    pipeline.run_source_pipeline(pipeline.PipelineConfig(
        source_path=str(tree), protocol=True, run_poc=False))
    assert seen, "control discovery never ran"
    assert all(name for name in seen), seen
    assert "Vault" in seen


def test_unresolved_composition_note_is_surfaced():
    """A partially-resolved composition must say so in the model line.

    The composition reports unresolved call receivers in ``notes``; before this
    was wired, the model line named only the surface reason, so an incomplete
    composition read as a fully-modelled one.
    """
    from types import SimpleNamespace

    from blackheart.pipeline import _unresolved_note

    unresolved = SimpleNamespace(
        notes=("10 call receiver(s) could not be resolved uniquely",))
    assert _unresolved_note(unresolved) == (
        "10 call receiver(s) could not be resolved uniquely")

    assert _unresolved_note(SimpleNamespace(notes=())) == ""
    assert _unresolved_note(SimpleNamespace(notes=("something else",))) == ""



def _surface(name, bodies, *, params=(), state_types=(), declaration_only=False):
    from blackheart.ingest.solidity import ContractSurface, FunctionSurface

    fns = tuple(
        FunctionSurface(contract=name, name=f"f{i}", signature=f"f{i}()",
                        visibility="external", mutability="nonpayable",
                        modifiers=(), params=tuple(params), body=body, line=1,
                        declaration_only=declaration_only)
        for i, body in enumerate(bodies))
    return ContractSurface(name=name, path=f"{name}.sol", kind="contract",
                           line=1, functions=fns,
                           state_types=tuple(state_types))


def test_an_ast_shaped_call_triggers_composition():
    """A call the AST synthesiser does not list is still a cross-contract edge.

    It keeps no ``external_calls`` and a receiver reached through a parameter is
    not a state variable, so the trigger used to miss both and the run modelled
    one contract alone.
    """
    from types import SimpleNamespace

    from blackheart.pipeline import _in_tree_call_reason

    escrow = _surface("Escrow", ["balance -= 1;"])
    iface = _surface("IEscrow", [""], declaration_only=True)

    cast = _surface("Factory", ["IEscrow(escrow).withdraw(1);"])
    assert "IEscrow" in _in_tree_call_reason(
        cast, SimpleNamespace(external_calls=()), (cast, escrow, iface))

    holder = _surface("Holder", ["token.pay(1);"],
                      state_types=(("token", "Escrow"),))
    assert "Escrow" in _in_tree_call_reason(
        holder, SimpleNamespace(external_calls=()), (holder, escrow))

    # A bare interface with no concrete sibling is not a composition target.
    token = _surface("IERC20", [""], declaration_only=True)
    caster = _surface("Caster", ["IERC20(t).transfer(a, b);"])
    assert _in_tree_call_reason(caster, SimpleNamespace(external_calls=()),
                                (caster, token)) == ""


def test_a_constants_module_is_merged_so_the_ast_model_can_resolve_it():
    """A file-scope constant is read by an importer that never declares it.

    The AST walk only visits units that produced a compiler artifact, so a
    constants-only module (Solarity's ``Globals.sol``) was invisible and the
    identifier audit marked ``stake``/``withdraw``/``claim`` unmodelled on a
    real tree. The lexer's declaration-only surface is merged in, and the
    operation that reads the constant is modelled.
    """
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize
    from blackheart.pipeline import _with_declaration_surfaces

    constants = "pragma solidity ^0.8.20;\nuint256 constant PRECISION = 1e18;\n"
    contract = (
        "pragma solidity ^0.8.20;\n"
        "contract Vault {\n"
        "    uint256 public total;\n"
        "    function bump(uint256 x) external {\n"
        "        total = total + (x * PRECISION) / PRECISION;\n"
        "    }\n"
        "}\n"
    )
    files = {"Globals.sol": constants, "Vault.sol": contract}
    vault = next(s for s in scan_source(contract, "Vault.sol") if s.name == "Vault")

    alone = synthesize(vault, registry={"Vault": vault})[1]
    assert "bump" in alone.unmodelled_ops

    merged = _with_declaration_surfaces((vault,), files)
    assert any(s.kind == "file" and s.file_constants for s in merged)
    report = synthesize(vault, registry={s.name: s for s in merged})[1]
    assert "bump" in report.modelled_ops


def test_surface_choice_prefers_the_model_that_covers_more_of_the_contract():
    """Neither raw count decides: the share of the contract inside the model does.

    They disagree about what a gap is: an AST that resolves an in-tree callee
    reports a statement gap where the lexer reports an external edge. A front
    that models more operations while leaving more reachable items unread is the
    less complete model, so ``modelled / (modelled + gaps)`` decides and an exact
    tie keeps the compiled surface.
    """
    from types import SimpleNamespace

    from blackheart.pipeline import _surface_preference

    def report(n):
        return SimpleNamespace(modelled_ops=tuple(f"op{i}" for i in range(n)))

    def cov(n):
        return SimpleNamespace(gaps=tuple({"status": "UNMODELLED"} for _ in range(n)))

    assert _surface_preference(report(5), cov(17), report(3), cov(12)) == "ast"
    assert _surface_preference(report(3), cov(9), report(3), cov(4)) == "lexer"
    assert _surface_preference(report(3), cov(4), report(3), cov(4)) == "ast"
    # Measured on the vendored Twyne Aave wrapper: the lexer modelled 48
    # operations with 11 gaps, the AST 43 with 3. Volume alone picked the
    # lexer, which left the wider blind spot in the model.
    assert _surface_preference(report(43), cov(3), report(48), cov(11)) == "ast"


def _stage(result, name):
    return next((s for s in result.stages if s.stage == name), None)


def test_a_proven_patch_is_rendered_into_the_poc_control(tmp_path):
    """One command: derive the control, render it, and let it reject the witness.

    Without a twin in the tree the PoC has no control, so the reproduction is
    unverified. ``--patch`` proves the witness is specific to a missing
    precondition; ``--derive-control`` turns that proof into the twin, so the
    chain closes in one command instead of a second, hand-supplied tree.
    """
    result = run_source_pipeline(PipelineConfig(
        source_path="tests/fixtures/solvency",
        contract_name="VulnerableBank",
        patch=True, derive_control=True, auto_control=False, run_poc=False,
        max_depth=4, certify_max_sequences=1_000_000,
        write_finding=False, evidence_root=str(tmp_path / "evidence")))

    assert result.patch and result.patch["status"] == "PROVEN", result.patch
    derived = _stage(result, "control-derived")
    assert derived is not None and derived.status == "RENDERED", derived
    assert derived.detail["contract"] == "VulnerableBank", derived.detail
    assert derived.detail["control_contract"] == "VulnerableBankControl", \
        derived.detail
    assert derived.detail["statement"].startswith("balanceOf[msg.sender] = 0"), \
        derived.detail
    control = _stage(result, "control")
    assert control is not None and control.status == "DERIVED", control
    assert "VulnerableBankControl" in control.summary, control.summary


def test_a_discovered_twin_is_preferred_to_a_derived_one(tmp_path):
    """A real second implementation is a stronger control than a patched copy."""
    result = run_source_pipeline(PipelineConfig(
        source_path="tests/fixtures/solvency",
        contract_name="VulnerableBank",
        patch=True, derive_control=True, auto_control=True, run_poc=False,
        max_depth=4, certify_max_sequences=1_000_000,
        write_finding=False, evidence_root=str(tmp_path / "evidence")))

    derived = _stage(result, "control-derived")
    assert derived is not None and derived.status == "SKIPPED", derived
    assert "SafeBank" in derived.summary, derived.summary
    control = _stage(result, "control")
    assert control is not None and "SafeBank" in control.summary, control.summary


def test_no_control_is_derived_when_the_patch_is_not_proven(tmp_path):
    """A patch nobody proved is not a control, so nothing is rendered."""
    path = tmp_path / "Guarded.sol"
    path.write_text(
        "contract OnlyGuarded {\n"
        "    mapping(address => uint256) public balanceOf;\n"
        "    uint256 public totalSupply;\n"
        "    function deposit(uint256 amount) external {\n"
        "        balanceOf[msg.sender] += amount;\n"
        "        totalSupply += amount;\n"
        "    }\n"
        "}\n", encoding="utf-8")
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="OnlyGuarded",
        patch=True, derive_control=True, auto_control=False, run_poc=False,
        max_depth=3, write_finding=False,
        evidence_root=str(tmp_path / "evidence")))

    assert _stage(result, "control-derived") is None, [s.stage for s in result.stages]


def test_a_tree_with_no_solidity_names_its_language_and_the_engine(tmp_path):
    """A JavaScript tree is not a Solidity target.

    Reporting "Scanned: solidity" over a tree that holds no Solidity describes a
    scan that never ran. The refusal must name the tree's own language and the
    command that models it, so the operator has a next action.
    """
    (tmp_path / "token.js").write_text(
        "export class Token {\n"
        "  constructor() {\n"
        "    this.balances = {};\n"
        "    this.total = 0;\n"
        "  }\n"
        "  transfer(from, to, amount) {\n"
        "    this.balances[to] += amount;\n"
        "  }\n"
        "}\n", encoding="utf-8")

    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), write_finding=False,
        evidence_root=str(tmp_path / "evidence")))

    assert result.status == "BLOCKED", result.to_dict()
    reason = "\n".join(result.reasons)
    assert "JavaScript/TypeScript" in reason, reason
    assert "hunt --source" in reason, reason
    assert "Scanned: solidity" not in reason, reason


def test_a_time_budgeted_run_still_gets_the_directed_fallback(monkeypatch):
    """A truncated search under a wall-clock budget keeps its one best strategy.

    The fallback used to be skipped outright whenever ``time_budget`` was set,
    so the canonical benchmark cases -- which all carry one -- never ran the
    directed beam at all. It now runs when time remains, and only that strategy,
    so the fallback stays inside the budget it is given.
    """
    from blackheart import pipeline as P

    seen = {}

    def fake_portfolio(target, cfg):
        seen["strategies"] = tuple(cfg.strategies)
        class R:
            violations = ()
        return R()

    monkeypatch.setattr("blackheart.assurance.run_portfolio", fake_portfolio)
    assert P._portfolio_fallback(object(), P.PipelineConfig(time_budget=60),
                                 {}, _truncated(), started=time.monotonic()) is None
    assert seen["strategies"] == ("directed",)
    seen.clear()
    assert P._portfolio_fallback(object(), P.PipelineConfig(time_budget=0),
                                 {}, _truncated(), started=None) is None
    assert set(seen["strategies"]) > {"directed"}


def _truncated():
    class C:
        truncated_reason = "sequence budget 10 reached at depth 4"
        complete_to_depth = 3
        sequences_tested = 10
        broke = False
    return C()


def test_a_compiled_entry_never_stands_in_for_the_whole_tree(tmp_path):
    """The sweep is decided over the scanned tree, never the narrowed compile.

    ``pipeline --source`` compiles by default, and the compile is narrowed to one
    entry file's import closure. Deciding which contracts to screen from that
    narrowed list let a two-contract tree report a clean result after modelling
    only the guarded twin: the vulnerable sibling was never screened. The
    fixture's twin differs in one method, so the pair also proves the sweep
    discriminates rather than firing on every tree.
    """
    from pathlib import Path

    fixture = Path(__file__).resolve().parent / "fixtures" / "timelock"
    tree = run_source_pipeline(PipelineConfig(
        source_path=str(fixture),
        compiler_ast=True,
        max_depth=4,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert tree.status != "NO_VIOLATION", tree.to_dict()
    assert tree.target == "ingest:TimelockBank", tree.to_dict()
    assert any("screened" in reason for reason in tree.reasons), tree.reasons

    twin = run_source_pipeline(PipelineConfig(
        source_path=str(fixture),
        contract_name="TimelockBankGuarded",
        compiler_ast=True,
        max_depth=4,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence-twin"),
    ))
    assert twin.status == "NO_VIOLATION", twin.to_dict()


def test_a_supplied_control_file_names_its_twin_by_interface(tmp_path):
    """A control file holding only the patched twin is still the control.

    The operator supplies the file, so its contract name is theirs to choose;
    identifying the twin by interface overlap (never by guessing) is what lets
    the witness replay on the patched body. Before the fix the twin's invariant
    id kept its own prefix, the control was reported as not declaring the
    violation, and an explicit control could never discriminate.
    """
    from pathlib import Path

    from blackheart.pipeline import PipelineConfig, run_source_pipeline

    fixture = Path(__file__).parent / "fixtures" / "solvency" / "Solvency.sol"
    text = fixture.read_text(encoding="utf-8")
    control = tmp_path / "Control.sol"
    # The patched twin alone, under its own name (SafeBank), with the token.
    token = text.split("contract VulnerableBank")[0]
    safe = "contract SafeBank" + text.split("contract SafeBank", 1)[1]
    control.write_text(token + safe, encoding="utf-8")

    result = run_source_pipeline(PipelineConfig(
        source_path=str(fixture),
        contract_name="VulnerableBank",
        max_depth=4,
        certify_max_sequences=60000,
        control_source=str(control),
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    checks = result.verification.get("checks") or {}
    assert checks.get("control_integrity", {}).get("passed") is True, result.to_dict()
    assert not any("does not declare" in r for r in result.reasons), result.reasons


def test_a_sweep_miss_composes_once_and_names_the_cross_contract_relation(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """A per-contract model cannot see a relation that spans two contracts.

    `tests/fixtures/factory_vault`'s break is the child the factory deploys: the
    child's owner is the factory, so an unprivileged call into the child pays out
    what the factory's ledger owes. A per-contract model of the *factory* can
    still express it when its creation binding is modelled (the lexer front
    does), so which path answers depends on the front a host can run -- asserting
    only the composed path made this test depend on that, and it failed wherever
    the sweep itself reproduced. The test now states both outcomes and forces the
    miss where the fallback is the thing under test.
    """
    from blackheart import pipeline as pipeline_module
    from blackheart.pipeline import PipelineConfig, PipelineResult, run_source_pipeline

    config = PipelineConfig(source_path="tests/fixtures/factory_vault",
                            max_depth=4, compiler_ast=True)
    composed = run_source_pipeline(config)
    assert composed.status == "REPRODUCED", (composed.status, composed.reasons[:2])
    swept = any("reproduced a witness in" in r for r in composed.reasons)
    named = any("composed model" in r for r in composed.reasons)
    assert swept or named, composed.reasons[:3]
    assert not (swept and named), "a sweep hit ends the run; it does not also compose"

    # The lever is a lever: with the fallback off the composed model is never
    # searched, whatever the sweep's own verdict was.
    sweep_only = run_source_pipeline(
        PipelineConfig(source_path="tests/fixtures/factory_vault", max_depth=4,
                       compiler_ast=True, compose_on_miss=False))
    assert not any("composed model" in r for r in sweep_only.reasons), \
        sweep_only.reasons[:3]

    # The fallback itself, deterministically: force every per-contract child to
    # miss and the composed model must then be searched and named.
    real = pipeline_module.run_source_pipeline

    def misses(config_: PipelineConfig) -> PipelineResult:
        if config_.contract_name:
            return PipelineResult(address=f"local:{config_.contract_name}",
                                  chain_id=0, status="NO_VIOLATION")
        return real(config_)

    monkeypatch.setattr(pipeline_module, "run_source_pipeline", misses)
    forced = misses(config)
    assert forced.status == "REPRODUCED", forced.reasons[:2]
    assert any("composed model" in r for r in forced.reasons), forced.reasons[:3]


GAPPED = """
contract GapExec {
    uint256 public x;
    function _walk() internal view returns (uint256) {
        if (x > 100) revert();
        assembly { sstore(0, 1) }
        return x + 1;
    }
    function _advance() internal returns (uint256) { x = _walk(); return x; }
    function act() external { _advance(); x += 1; }
}
"""


def _write_gapped(tmp_path):
    path = tmp_path / "GapExec.sol"
    path.write_text(GAPPED, encoding="utf-8")
    return path


def test_a_model_gap_is_handed_to_a_reader_and_the_run_continues(tmp_path):
    """A gap is not a stop: the run plans the reader, attempts it, and keeps its
    honest verdict. Without a bound record the attempt is BLOCKED, never clean."""
    path = _write_gapped(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="GapExec",
        max_depth=2,
        write_finding=False,
        auto_install=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status in {"INCOMPLETE", "UNMODELLED"}
    escalation = result.escalation
    assert escalation, result.to_dict()
    assert escalation["status"] in {"PLANNED", "BLOCKED"}
    constructs = {c["construct"] for c in escalation["constructs"]}
    assert "unresolved-internal-call" in constructs
    assert any(c["remedies"] for c in escalation["constructs"])


def test_auto_escalation_can_be_turned_off(tmp_path):
    path = _write_gapped(tmp_path)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name="GapExec",
        max_depth=2,
        write_finding=False,
        auto_install=False,
        auto_escalate=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.escalation == {}

def test_a_composition_reads_the_surface_the_model_chose():
    from blackheart.pipeline import _composition_surface_source
    assert _composition_surface_source([{"nodeType": "SourceUnit"}],
                                       {"source": "lexer"}) == "lexer"
    assert _composition_surface_source([{"nodeType": "SourceUnit"}],
                                       {"source": "ast"}) == "ast"
    assert _composition_surface_source(None, {"source": "scanner"}) == "scanner"


def test_a_composition_assumes_a_referenced_token_and_skips_vendored_code():
    """A canonical token the tree only references is composed; ``lib/`` is not.

    Without the assumption every ``transfer``/``transferFrom`` receiver resolves
    to nothing, so token movement is invisible; without the hygiene a vendored
    library such as OpenZeppelin's ``SafeERC20`` becomes a protocol target and its
    own private helpers read as unmodelled operations.
    """
    from blackheart.pipeline import _composition_surfaces

    files = {
        "src/Vault.sol": (
            "contract Vault { IERC20 private immutable t;"
            " constructor(address x) { t = IERC20(x); }"
            " function f(address a) external { t.transfer(a, 1); } }"),
        "lib/OZ/SafeERC20.sol": "contract SafeERC20 { function g() external {} }",
    }
    chosen, label = _composition_surfaces((), "scanner", files)
    names = {c.name for c in chosen}
    assert label == "scanner"
    assert "IERC20" in names, names
    assert "SafeERC20" not in names, names


def test_a_canonical_token_type_from_a_dependency_is_a_composition_reason():
    from blackheart.ingest.solidity import scan_source
    from blackheart.pipeline import _declared_token_reason

    contract = scan_source(
        "contract Vault { IERC20 private immutable t; }", "Vault.sol")[0]
    reason = _declared_token_reason(contract, ())
    assert "standard ERC20 assumed for IERC20" in reason, reason
