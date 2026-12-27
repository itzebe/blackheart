"""The source loop composes contracts, traces the owner, and renders a PoC."""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import replace

import pytest

from blackheart.engines.solidity.base import resolve_tool
from blackheart.models import AttackStep
from blackheart.pipeline import PipelineConfig, run_source_pipeline
from blackheart.pocgen import execute_source_poc, render_protocol_poc
from blackheart.toolchain.enforce import self_test_record

PUBLIC_VULNERABLE = """
contract Token {
    mapping(address => uint) public balance;
    uint public totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
contract Vault {
    mapping(address => uint) public shares;
    uint public totalShares;
    function deposit(uint amount) external {
        shares[msg.sender] += amount;
        totalShares += amount;
    }
}
"""

PUBLIC_CONTROL = """
contract Token {
    mapping(address => uint) public balance;
    uint public totalSupply;
    function mint(uint amount) external {
        balance[msg.sender] += amount;
        totalSupply += amount;
    }
}
contract Vault {
    mapping(address => uint) public shares;
    uint public totalShares;
    function deposit(uint amount) external {
        shares[msg.sender] += amount;
        totalShares += amount;
    }
}
"""

VULNERABLE = """
contract Token {
    mapping(address => uint) balance;
    uint totalSupply;
    function mint(uint amount) external { balance[msg.sender] += amount; }
}
contract Vault {
    mapping(address => uint) shares;
    uint totalShares;
    function deposit(uint amount) external {
        shares[msg.sender] += amount;
        totalShares += amount;
    }
}
"""

CONTROL = """
contract Token {
    mapping(address => uint) balance;
    uint totalSupply;
    function mint(uint amount) external {
        balance[msg.sender] += amount;
        totalSupply += amount;
    }
}
contract Vault {
    mapping(address => uint) shares;
    uint totalShares;
    function deposit(uint amount) external {
        shares[msg.sender] += amount;
        totalShares += amount;
    }
}
"""


def _write(tmp_path, name: str, source: str):
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return path


def test_protocol_pipeline_composes_and_traces_the_owning_contract(tmp_path):
    source = _write(tmp_path, "Protocol.sol", VULNERABLE)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(source), protocol=True, max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id.startswith("Token:conservation:")
    assert result.model["protocol"]["contracts"]
    assert result.model_coverage["complete"] is True
    assert result.source_trace
    assert all(frame["mapped"] for frame in result.source_trace)
    assert {frame["contract"] for frame in result.source_trace} == {"Token"}


def test_a_model_level_control_reproduces_but_is_not_an_independent_engine(tmp_path):
    """A fresh instance of the same model is a re-run, not a distinct engine.

    The guarded control discriminates and the witness reproduces, but no engine
    other than the declarative model re-ran it. ``INDEPENDENTLY_VERIFIED`` is
    reserved for a distinct engine (a passing Foundry PoC), so the honest
    ceiling here is ``REPRODUCED`` -- even with the asset declared in scope.
    """
    source = _write(tmp_path, "Protocol.sol", VULNERABLE)
    control = _write(tmp_path, "Control.sol", CONTROL)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(source), protocol=True,
        control_source=str(control), max_depth=2,
        in_scope=True, authorization_gate_passed=True,
        run_poc=False,
        write_finding=True,
        findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"),
        reports_root=str(tmp_path / "reports"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.verification["checks"]["control_integrity"]["passed"] is True
    assert result.verification["checks"]["independent_engine"]["passed"] is None
    assert result.verification["independence"] == "UNRECORDED"
    # A source-only protocol is a strong lead, not a live vulnerability: the
    # guarded control proves the model discriminates, not that a deployment exists.
    assert result.finding_status == "STRONGLY_SUPPORTED"
    assert not result.confirmed


def test_protocol_poc_deploys_each_called_contract_and_routes_the_step():
    from blackheart.ingest.solidity import scan_source

    surfaces = {c.name: c for c in scan_source(VULNERABLE, "Protocol.sol")}
    steps = [AttackStep(index=0, actor="attacker", action="Vault.deposit",
                        params={"amount": 1})]
    candidate = render_protocol_poc(
        {"Protocol.sol": VULNERABLE}, surfaces, steps,
        "Token:conservation:balance-totalSupply")
    assert candidate.rendered
    assert candidate.test_name == "test_protocol_witness"
    assert "Token token = new Token();" in candidate.solidity
    assert "Vault vault = new Vault();" in candidate.solidity
    assert "vault.deposit(1);" in candidate.solidity
    assert "token.balance(attacker)" in candidate.solidity


def test_a_certifier_step_naming_the_composition_resolves_its_contract():
    """The certifier names the composed target in every step; the action's own
    ``Contract.function`` prefix is the concrete contract to deploy."""
    from blackheart.ingest.solidity import scan_source

    surfaces = {c.name: c for c in scan_source(VULNERABLE, "Protocol.sol")}
    steps = [AttackStep(index=0, actor="attacker", action="Vault.deposit",
                        params={"amount": 1}, target_contract="protocol")]
    candidate = render_protocol_poc(
        {"Protocol.sol": VULNERABLE}, surfaces, steps,
        "Token:conservation:balance-totalSupply")
    assert candidate.rendered, candidate.to_dict()
    assert "vault.deposit(1);" in candidate.solidity


def test_an_explicit_protocol_control_runs_the_witness_against_it():
    from pathlib import Path

    from blackheart.ingest.solidity import scan_source

    text = (Path(__file__).parent / "fixtures" / "solvency" / "Solvency.sol").read_text(
        encoding="utf-8")
    surfaces = {c.name: c for c in scan_source(text, "Solvency.sol")}
    steps = [AttackStep(index=0, actor="attacker", action="VulnerableBank.deposit",
                        params={"amount": 1})]
    candidate = render_protocol_poc(
        {"Solvency.sol": text}, surfaces, steps,
        "VulnerableBank:solvency:balanceOf-SolvencyToken", control_name="SafeBank")
    assert candidate.rendered, candidate.to_dict()
    assert "test_control_rejects" in candidate.solidity
    assert "safeBank.deposit(1);" in candidate.solidity


def test_the_protocol_pipeline_is_reachable_from_the_cli(tmp_path):
    from blackheart.cli import main

    source = _write(tmp_path, "Protocol.sol", VULNERABLE)
    code = main([
        "pipeline", "--source", str(source), "--protocol",
        "--max-depth", "2", "--no-finding",
        "--evidence", str(tmp_path / "evidence"), "--json",
    ])
    assert code == 0


def test_a_protocol_poc_runs_under_the_gate():
    from blackheart.ingest.solidity import scan_source

    surfaces = {c.name: c for c in scan_source(VULNERABLE, "Protocol.sol")}
    steps = [AttackStep(index=0, actor="attacker", action="Vault.deposit",
                        params={"amount": 1})]
    candidate = render_protocol_poc(
        {"Protocol.sol": VULNERABLE}, surfaces, steps,
        "Token:conservation:balance-totalSupply")

    def runner(cmd, cwd, timeout):
        payload = {"test/Poc.t.sol:BlackheartProtocolTest": {
            "passed": ["test_protocol_witness()"],
        }}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")

    outcome = execute_source_poc(
        candidate, compatibility=self_test_record(),
        target_component="ingest:protocol", repository="blackheart",
        runner=runner,
    )
    assert outcome.status == "PASS"
    assert outcome.test_name == "test_protocol_witness"


@pytest.mark.skipif(resolve_tool("forge") is None, reason="forge is not installed")
def test_a_protocol_poc_can_be_the_distinct_engine_that_confirms(tmp_path):
    source = _write(tmp_path, "Protocol.sol", PUBLIC_VULNERABLE)
    control = _write(tmp_path, "Control.sol", PUBLIC_CONTROL)
    files = {source.name: source.read_text(encoding="utf-8")}
    digest = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    record = replace(
        self_test_record(), target_component="ingest:protocol",
        repository=f"local:{source.resolve()}", commit=digest)
    result = run_source_pipeline(PipelineConfig(
        source_path=str(source), protocol=True,
        control_source=str(control), max_depth=2,
        in_scope=True, authorization_gate_passed=True,
        compatibility=record, run_poc=True,
        require_independent_engine=True,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "VERIFIED", result.to_dict()
    assert result.poc["status"] == "PASS"
    assert result.verification["independence"] == "INDEPENDENT_ENGINE"
    assert result.verification["checks"]["independent_engine"]["passed"] is True


# A protocol composition used to take every recovered contract as a sub-state, so
# a tree with a thousand vendored contracts never reached its first sequence.
# The roots are ranked and capped, and what the cap leaves out is named.
def test_the_composition_roots_are_ranked_capped_and_named(tmp_path):
    from blackheart.control import load_source_tree
    from blackheart.ingest.solidity import scan_source
    from blackheart.pipeline import _MAX_PROTOCOL_COMPOSITION, _protocol_roots

    for index in range(_MAX_PROTOCOL_COMPOSITION + 2):
        _write(tmp_path, f"C{index}.sol", f"""
contract C{index} {{
    mapping(address => uint) public balance;
    function pay(uint amount) external {{ balance[msg.sender] += amount; }}
}}
""")
    surfaces = {}
    for path, text in load_source_tree(tmp_path).items():
        for surface in scan_source(text, path):
            surfaces[surface.name] = surface
    roots, omitted = _protocol_roots(surfaces)
    assert len(roots) == _MAX_PROTOCOL_COMPOSITION
    assert len(omitted) == 2
    assert set(roots).isdisjoint(omitted)
    assert set(roots) | set(omitted) == set(surfaces)


def test_a_capped_composition_is_incomplete_not_clean(tmp_path, monkeypatch):
    """A clean search over the composed contracts is not a clean tree."""
    import blackheart.pipeline as pipeline

    _write(tmp_path, "Protocol.sol", PUBLIC_CONTROL)
    monkeypatch.setattr(pipeline, "_protocol_roots",
                        lambda surfaces: (tuple(sorted(surfaces)), ("LeftOut",)))
    result = run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), protocol=True, protocol_infer_links=True))
    assert result.status == "INCOMPLETE"
    assert any("LeftOut" in reason for reason in result.reasons)
