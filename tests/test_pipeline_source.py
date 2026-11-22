"""The source-only pipeline finds, prices and independently re-runs a witness."""

from __future__ import annotations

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
    assert any("setOwner" in str(step) for step in result.certificate["minimal_sequence"])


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
        "contract Safe { uint256 public x; function set(uint256 v) external {"
        " require(v < 10); x = v; } }",
        encoding="utf-8",
    )
    result = run_source_pipeline(PipelineConfig(
        source_path=str(path), contract_name="Safe", max_depth=2,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "NO_VIOLATION"
    assert "bound" in result.reasons[0]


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
