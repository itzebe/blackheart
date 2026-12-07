"""A mission writes the pipeline's own result; it never upgrades it."""

from pathlib import Path

from blackheart.mission import run_mission
from blackheart.pipeline import PipelineConfig

VULNERABLE = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external { owner = newOwner; }
}
"""


def test_mission_writes_json_and_markdown_with_the_pipeline_verdict(tmp_path):
    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    out = tmp_path / "mission"
    artifacts = run_mission(PipelineConfig(
        source_path=str(source), contract_name="Vault", max_depth=3,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ), directory=out)
    assert artifacts.result.status in {"REPRODUCED", "VERIFIED"}
    payload = artifacts.to_dict()
    assert payload["result"]["status"] == artifacts.result.status
    assert Path(payload["artifacts"]["json"]).exists()
    assert Path(payload["artifacts"]["markdown"]).exists()
    markdown = Path(payload["artifacts"]["markdown"]).read_text(encoding="utf-8")
    assert "## Stages" in markdown
    assert "not a deployment claim" in markdown


POLICY = """Acme Labs
Rewards
Critical 50000
High 10000
Medium 2000
Low 500
In scope
- Vault
- Router
Out of scope
- Legacy vault
Proof of concept required
Every submission must include a working proof of concept.
"""

PROGRAM = {
    "program": "Acme",
    "policy_url": "https://acme.example/scope",
    "retrieved_at": "2026-01-01T00:00:00Z",
    "policy_revision": "rev-1",
    "policy_text": POLICY,
    "component": "Vault",
    "severity": "high",
    "reward_available": True,
    "policy_sections": ["In scope", "Rewards"],
    "duplicate_check": "searched, no strong match",
}

TRUTH = {
    "status": "SOURCE_VERIFIED", "address": "0x" + "1" * 40, "chain_id": 1,
    "source_status": "verified", "source_bound": True,
    "runtime_binding": {"status": "EXACT", "bound": True},
}


def _confirmed(address: str = "0x" + "1" * 40, deployment: dict | None = None):
    from blackheart.pipeline import PipelineResult

    return PipelineResult(
        address=address, chain_id=1, status="VERIFIED", target="Vault",
        invariant_id="conservation:balanceOf-totalSupply",
        finding_id="FB-1", finding_status="CONFIRMED",
        verification={"review_independence": "INDEPENDENT_MODEL", "reviewer": "ollama:qwen"},
        certificate={"witness": []}, deployment=deployment or {},
    )


def test_a_mission_with_a_policy_stops_at_a_potentially_payable_determination(tmp_path):
    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    artifacts = run_mission(PipelineConfig(
        source_path=str(source), contract_name="Vault", max_depth=3,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ), directory=tmp_path / "mission", program=PROGRAM)
    payable = artifacts.payable
    assert payable is not None
    assert payable.determination == "POTENTIALLY PAYABLE"
    assert payable.stops_here
    assert payable.duplicate_check == "searched, no strong match"
    payload = artifacts.to_dict()
    assert payload["payable"]["disposition"] == "B_POTENTIALLY_PAYABLE"
    markdown = Path(payload["artifacts"]["markdown"]).read_text(encoding="utf-8")
    assert "## Bounty determination" in markdown
    assert "Determination: **POTENTIALLY PAYABLE**" in markdown
    assert "does not render a submission package" in markdown


def test_a_mission_without_policy_text_is_unresolved(tmp_path):
    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    artifacts = run_mission(PipelineConfig(
        source_path=str(source), contract_name="Vault", max_depth=3,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ), directory=tmp_path / "mission", program={"program": "Acme"})
    assert artifacts.payable is not None
    assert artifacts.payable.determination == "UNRESOLVED"
    assert not artifacts.payable.stops_here
    assert any("no official policy text" in b for b in artifacts.payable.blockers)


def test_a_confirmed_witness_without_a_duplicate_check_is_not_submission_ready(tmp_path):
    from blackheart.mission import assess_payability

    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(
        _confirmed(deployment={"bound": True, "truth": TRUTH,
                               "address": "0x" + "1" * 40}),
        config, program=dict(PROGRAM, duplicate_check=""),
        evidence_root=str(tmp_path / "evidence"))
    assert out.disposition == "B_POTENTIALLY_PAYABLE"
    assert any("duplicate check not established" in b for b in out.blockers)


def test_a_confirmed_witness_without_a_deployment_is_not_submission_ready(tmp_path):
    from blackheart.mission import assess_payability

    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(_confirmed(), config, program=PROGRAM,
                            evidence_root=str(tmp_path / "evidence"))
    assert out.disposition == "B_POTENTIALLY_PAYABLE"
    assert any("deployment" in b for b in out.blockers)


def test_a_confirmed_bound_witness_stops_at_payable(tmp_path):
    from blackheart.mission import assess_payability

    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    result = _confirmed(deployment={"bound": True, "truth": TRUTH,
                                    "address": "0x" + "1" * 40})
    out = assess_payability(result, config, program=PROGRAM,
                            evidence_root=str(tmp_path / "evidence"))
    assert out.disposition == "A_SUBMISSION_READY"
    assert out.determination == "PAYABLE"


def test_cli_mission_with_a_policy_reports_the_determination(tmp_path, capsys):
    from blackheart.cli import main

    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    policy = tmp_path / "program.json"
    policy.write_text(__import__("json").dumps(PROGRAM), encoding="utf-8")
    rc = main(["mission", "--source", str(source), "--contract", "Vault",
               "--depth", "3", "--no-finding", "--policy", str(policy),
               "--evidence", str(tmp_path / "evidence"),
               "--out", str(tmp_path / "mission")])
    assert rc == 0
    assert "payable: POTENTIALLY PAYABLE" in capsys.readouterr().out
