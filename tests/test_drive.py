"""The self-directed driver: it plans the next step itself and says why."""

from __future__ import annotations

from blackheart.drive import DriveResult, drive
from blackheart.drive.planner import (
    P_CLAIM_FALSIFIED,
    P_FLOW_UNGUARDED,
    P_WITNESS,
    plan,
)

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

    function drain() external {
        require(msg.sender == owner);
        totalSupply = 0;
    }
}
"""

SAFE = ("contract Safe { uint256 public x; function set(uint256 v) external {"
        " require(v < 10); x = v; } }")


def test_plan_ranks_a_witness_above_a_claim_above_a_flow():
    actions = plan(
        witnesses=[{"component": "Pool", "invariant_id": "conservation:x",
                    "steps": [1, 2]}],
        claims=[{"status": "FALSIFIED", "subject": "Pool.withdraw",
                 "location": "a.sol:1", "counterexample": "x"}],
        flows=[{"function": "Pool.deposit", "sink": "balances", "guarded": False}],
    )
    kinds = [a.kind for a in actions]
    assert kinds[0] == "witness"
    assert actions[0].priority == P_WITNESS
    assert "claim" in kinds and "flow" in kinds
    # the bands are ordered, not a hidden weight
    witness = next(a for a in actions if a.kind == "witness")
    claim = next(a for a in actions if a.kind == "claim")
    flow = next(a for a in actions if a.kind == "flow")
    assert witness.priority > claim.priority > flow.priority
    assert claim.priority == P_CLAIM_FALSIFIED
    assert flow.priority == P_FLOW_UNGUARDED


def test_plan_is_deterministic_and_explains_every_action():
    signals = dict(
        witnesses=[{"component": "Pool", "invariant_id": "conservation:x", "steps": []}],
        claims=[{"status": "SURVIVED", "subject": "Pool.a", "location": "a.sol:2",
                 "blind_spot": "unbounded loop"}],
        functions=[{"target": "Pool.withdraw", "unguarded": True, "moves_value": True}],
    )
    first = plan(**signals)
    second = plan(**signals)
    assert [a.id for a in first] == [a.id for a in second]
    assert all(a.reason for a in first)


def test_drive_reproduces_a_witness_and_names_the_next_step(tmp_path):
    path = tmp_path / "Vault.sol"
    path.write_text(VULNERABLE, encoding="utf-8")
    result = drive(str(path), max_depth=3,
                   evidence_root=str(tmp_path / "evidence"))
    assert isinstance(result, DriveResult)
    assert result.status == "FOUND", result.as_dict()
    assert result.steps and result.steps[0].action.kind == "witness"
    assert result.steps[0].status == "FOUND"
    assert any("observe" in line for line in result.trace)
    assert any("certify" in line for line in result.trace)
    assert any("plan" in line for line in result.trace)
    # it decides the next thing itself, and says why
    assert result.next_action is not None
    assert result.next_action.reason


def test_drive_reports_a_bounded_negative_honestly(tmp_path):
    path = tmp_path / "Safe.sol"
    path.write_text(SAFE, encoding="utf-8")
    result = drive(str(path), max_depth=2,
                   evidence_root=str(tmp_path / "evidence"))
    assert result.status == "NO_VIOLATION", result.as_dict()
    assert any("bound" in line.lower() for line in result.trace)


def test_drive_marks_a_language_it_cannot_model_blind(tmp_path):
    path = tmp_path / "main.zig"
    path.write_text("pub fn main() void {}\n", encoding="utf-8")
    result = drive(str(path))
    joined = " ".join(result.trace)
    assert "BLIND" in joined or result.status in ("NO_SURFACE", "LEADS")


def test_drive_returns_a_concrete_next_action_without_prompting(tmp_path):
    path = tmp_path / "Vault.sol"
    path.write_text(VULNERABLE, encoding="utf-8")
    result = drive(str(path), budget=1, max_depth=3,
                   evidence_root=str(tmp_path / "evidence"))
    assert result.next_action is not None
    assert result.next_action.engine in ("poc", "examine", "trace", "compose", "probe")


def _run_vulnerable(tmp_path):
    src = tmp_path / "Vault.sol"
    src.write_text(VULNERABLE)
    return drive(str(src), budget=20, findings_root=str(tmp_path / "f"),
                 evidence_root=str(tmp_path / "e"))


def test_drive_certifies_a_lead_to_a_witness_not_a_lead_list(tmp_path):
    """The act phase runs the certifier: a claim becomes a witness, not a row."""
    result = _run_vulnerable(tmp_path)
    found = [s for s in result.steps if s.status == "FOUND"]
    assert found, "the driver must certify at least one lead to a witness"
    auth = [s for s in found if "authorization:owner" in s.detail]
    assert auth, "setOwner must be certified as an authorization witness"
    assert "setOwner" in auth[0].detail


def test_drive_certifies_a_flow(tmp_path):
    """A dataflow lead is certified, not left as a scanner row."""
    result = _run_vulnerable(tmp_path)
    flow_steps = [s for s in result.steps if s.action.kind == "flow"]
    assert flow_steps
    assert all(s.status != "BLOCKED" for s in flow_steps), \
        "a flow must be certified, not left as a scanner row"


def test_drive_does_not_attribute_a_witness_to_the_wrong_function(tmp_path):
    """deposit's authorization claim must not claim setOwner's witness."""
    result = _run_vulnerable(tmp_path)
    deposit_claim = next(
        s for s in result.steps
        if s.action.kind == "claim" and s.action.target.startswith("Vault.deposit"))
    assert deposit_claim.status == "UNRELATED"
    assert "setOwner" in deposit_claim.detail


def test_drive_blocks_a_lead_it_cannot_certify_with_a_reason(tmp_path):
    """A lead with no executable invariant is BLOCKED with why, never silently listed."""
    result = _run_vulnerable(tmp_path)
    primitive = [s for s in result.steps if s.action.kind == "primitive"]
    assert primitive, "the manipulation lead should be planned"
    assert primitive[0].status == "BLOCKED"
    assert "fork" in primitive[0].detail.lower()
