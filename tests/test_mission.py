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


# --------------------------------------------------------------------------- #
# A deployment binding the operator made is used, and only when it is theirs
# --------------------------------------------------------------------------- #
BINDING = {
    "status": "BOUND", "bound": True, "component": "Vault",
    "address": "0x" + "1" * 40, "chain_id": 1,
    "repository": "acme/vault", "commit": "abc123",
    "truth": TRUTH, "source_files": ["Vault.sol"],
    "missing": [], "smoke_test": "passed",
}


def _assess(tmp_path, binding, program=None, result=None):
    from blackheart.mission import assess_payability

    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    return assess_payability(
        result or _confirmed(), config, program=program or PROGRAM,
        deployment=binding, evidence_root=str(tmp_path / "evidence"))


def test_a_supplied_bound_record_reaches_payable(tmp_path):
    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    out = _assess(tmp_path, BINDING)
    assert out.disposition == "A_SUBMISSION_READY", out.blockers
    assert out.determination == "PAYABLE"
    assert out.deployment is not None and out.deployment["status"] == "BOUND"


def test_a_binding_for_another_component_is_refused(tmp_path):
    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    out = _assess(tmp_path, dict(BINDING, component="Other"))
    assert out.disposition == "B_POTENTIALLY_PAYABLE"
    assert any("component 'Other'" in r for r in out.reasons)


def test_a_blocked_binding_is_unknown_not_disproven(tmp_path):
    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    out = _assess(tmp_path, {"status": "BLOCKED", "bound": False,
                             "reason": "no verified source", "missing": ["source_bound"]})
    assert out.disposition == "B_POTENTIALLY_PAYABLE"
    assert any("no verified source" in r for r in out.reasons)
    assert any("deployment not verified" in b for b in out.blockers)


def test_a_binding_for_another_source_tree_is_refused(tmp_path):
    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    out = _assess(tmp_path, dict(BINDING, source_files=["Other.sol"]))
    assert out.disposition == "B_POTENTIALLY_PAYABLE"
    assert any("not in this mission's tree" in r for r in out.reasons)


def test_the_programs_table_prices_the_severity_when_the_record_is_silent(tmp_path):
    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    silent = {k: v for k, v in PROGRAM.items()
              if k not in ("reward_available", "expected_payout")}
    out = _assess(tmp_path, BINDING, program=silent)
    assert out.disposition == "A_SUBMISSION_READY", out.blockers
    assert out.pricing is not None and out.pricing["reward_available"] is True


def test_cli_mission_uses_the_binding_it_is_given(tmp_path, capsys):
    import json as _json

    from blackheart.cli import main

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    policy = tmp_path / "program.json"
    policy.write_text(_json.dumps(PROGRAM), encoding="utf-8")
    binding = tmp_path / "binding.json"
    binding.write_text(_json.dumps(BINDING), encoding="utf-8")
    rc = main(["mission", "--source", str(tmp_path / "Vault.sol"),
               "--contract", "Vault", "--depth", "3", "--no-finding",
               "--policy", str(policy), "--deployment", str(binding),
               "--evidence", str(tmp_path / "evidence"),
               "--out", str(tmp_path / "mission")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "payable: POTENTIALLY PAYABLE" in out
    # The deployment question is settled; only reproduction remains open.
    assert "deployment not verified" not in out
    assert "deployment BOUND" in out
