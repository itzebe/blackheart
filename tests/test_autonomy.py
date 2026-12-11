"""The mission runner: authorization, scope, budget, and honest verdicts."""

import json
import subprocess

from blackheart.autonomy import MissionSpec, TargetSpec, run_mission
from blackheart.models import ReviewIndependence
from blackheart.reviewer import ReviewOutcome
from blackheart.toolchain.enforce import self_test_record

CORPUS = "harnesses/historical-corpus"


def test_a_mission_spec_reads_its_policy_document(tmp_path):
    """An autonomy spec may name the policy document instead of a record."""
    policy = tmp_path / "policy.txt"
    policy.write_text("""Acme Labs
Rewards
Critical 50000
High 10000
Medium 2000
Low 500
In scope
- Vault
Proof of concept required
Every submission must include a working proof of concept.
""", encoding="utf-8")
    spec = MissionSpec.from_dict({"name": "acme", "budget": 3,
                                  "policy_url": str(policy),
                                  "program_name": "Acme",
                                  "severity": "high",
                                  "targets": [{"path": "src"}]})
    assert spec.program["policy_url"] == str(policy)
    assert spec.program["policy_revision"].startswith("sha256:")
    assert "- Vault" in spec.program["policy_text"]
    assert spec.program["program"] == "Acme"
    assert spec.program["severity"] == "high"

    explicit = MissionSpec.from_dict({"name": "x", "policy_url": str(policy),
                                      "program": {"program": "Kept"}})
    assert explicit.program == {"program": "Kept"}


def _spec(**kwargs) -> MissionSpec:
    authorization = kwargs.pop("authorization", {
        "program": "corpus", "authorized_by": "operator", "scope": [CORPUS]})
    targets = kwargs.pop("targets", [TargetSpec(path=CORPUS)])
    return MissionSpec(name="corpus-mission", authorization=authorization,
                       targets=targets, **kwargs)


def test_mission_refuses_without_authorization() -> None:
    calls: list[str] = []
    spec = _spec(authorization={})
    report = run_mission(spec, drive_fn=lambda *a, **k: calls.append(a[0]))
    assert report.verdict == "REFUSED"
    assert report.authorized is False
    assert calls == []


def test_mission_refuses_a_target_outside_the_scope() -> None:
    calls: list[str] = []
    spec = _spec(targets=[TargetSpec(path="tests/fixtures/token")])
    report = run_mission(spec, drive_fn=lambda *a, **k: calls.append(a[0]))
    assert report.verdict == "REFUSED"
    assert report.targets[0].status == "REFUSED"
    assert calls == []


def test_mission_budget_exhausted_runs_nothing() -> None:
    calls: list[str] = []
    spec = _spec(budget=0)
    report = run_mission(spec, drive_fn=lambda *a, **k: calls.append(a[0]))
    assert report.verdict == "BUDGET_EXHAUSTED"
    assert calls == []


def test_mission_runs_the_scope_and_reports_findings() -> None:
    report = run_mission(_spec(budget=10), compatibility=self_test_record())
    assert report.authorized is True
    assert report.verdict == "FOUND"
    assert report.targets[0].status == "FOUND"
    assert report.targets[0].contracts > 0
    assert len(report.findings) >= 1


def test_mission_findings_are_leads_not_confirmations() -> None:
    report = run_mission(_spec(budget=10), compatibility=self_test_record())
    assert report.verdict != "CONFIRMED"
    for entry in report.findings:
        assert "CONFIRMED" not in str(entry["finding"].get("status", ""))

POLICY = """Program: corpus
Scope: harnesses/historical-corpus
Severity: High - loss of funds
Required impact: theft of user funds
Reward: up to 50000 USD
Exclusions: known issues
"""


def _novel_corpus():
    from blackheart.program_intel.known import KnownIssue, KnownIssueCorpus

    return KnownIssueCorpus(program="corpus", issues=[KnownIssue(
        text="Clickjacking on the legacy admin panel is accepted risk.",
        category="clickjacking", assets=("LegacyAdmin",),
        source_url="https://example.invalid/known")])


def _program_spec(**kwargs) -> MissionSpec:
    program = {
        "program": "corpus",
        "authorized_by": "operator",
        "scope": [CORPUS],
        "policy_url": "https://example.invalid/policy",
        "policy_text": POLICY,
        "policy_revision": "rev-1",
        "retrieved_at": "2026-12-05T00:00:00Z",
    }
    return MissionSpec(name="corpus-mission", authorization={},
                       targets=[TargetSpec(path=CORPUS)], budget=10, program=program,
                       known_issues=_novel_corpus())


def test_mission_without_a_program_has_no_payable_assessment() -> None:
    report = run_mission(_spec(budget=10), compatibility=self_test_record())
    assert report.payable == []
    assert report.verdict == "FOUND"


def test_mission_determines_payability_from_the_program_policy() -> None:
    report = run_mission(_program_spec(), compatibility=self_test_record())
    assert report.authorized is True
    assert report.payable, "a FOUND witness must be assessed against the policy"
    entry = report.payable[0]
    assert entry["policy_verified"] is True
    assert entry["determination"] in ("POTENTIALLY PAYABLE", "NOT PAYABLE", "UNRESOLVED")
    assert entry["determination"] != "PAYABLE", "a model witness is not submission-ready"
    assert entry["blockers"], "the model-level gap must be named"


def test_a_mission_without_a_known_issue_corpus_is_unresolved() -> None:
    spec = _program_spec()
    spec.known_issues = None
    report = run_mission(spec, compatibility=self_test_record())
    assert report.payable, "a FOUND witness must be assessed against the policy"
    entry = report.payable[0]
    assert entry["determination"] == "UNRESOLVED"
    assert any("KNOWN-ISSUE CORPUS" in b for b in entry["blockers"])


VAULT = """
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


def _fake_runner(cmd, cwd, timeout):
    payload = {"test/Poc.t.sol:BlackheartCertificateTest": {
        "passed": ["test_certificate_witness()"]}}
    return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")


def _independent_review(prompt):
    return ReviewOutcome(status="INDEPENDENT",
                         independence=ReviewIndependence.INDEPENDENT_MODEL,
                         provider="ollama", model="ollama:qwen", text="ok", verified=True)


def _same_model_review(prompt):
    return ReviewOutcome(status="SAME_MODEL",
                         independence=ReviewIndependence.SAME_MODEL,
                         provider="", model="", text="ok")


def test_mission_confirms_reproduction_with_an_independent_review(tmp_path) -> None:
    target = tmp_path / "Vault.sol"
    target.write_text(VAULT, encoding="utf-8")
    policy = ("Program: vault\nScope: " + str(tmp_path) + "\n"
              "Severity: High - loss of funds\nRequired impact: theft of user funds\n"
              "Reward: up to 50000 USD\nExclusions: known issues\n")
    spec = MissionSpec(name="vault", authorization={},
                       targets=[TargetSpec(path=str(tmp_path))], budget=10,
                       program={"program": "vault", "authorized_by": "operator",
                                "scope": [str(tmp_path)],
                                "policy_url": "https://example.invalid/p",
                                "policy_text": policy, "policy_revision": "r1",
                                "retrieved_at": "2026-12-05T00:00:00Z"},
                       evidence_root=str(tmp_path / "evidence"),
                       known_issues=_novel_corpus(),
                       poc_runner=_fake_runner, review=_independent_review)
    report = run_mission(spec)
    assert report.verdict == "FOUND"
    assert report.targets[0].poc.get("status") == "PASS"
    entry = report.payable[0]
    # The independent review satisfies the reproduction gate; a source-level fixture
    # still has no verified deployment, so the gate is right to call it NOT PAYABLE.
    assert entry["determination"] == "NOT PAYABLE"
    assert entry["evidence_refs"], "the PoC outcome must be stored as evidence"
    assert not any("independent reviewer is required" in b for b in entry["blockers"])
    assert any("deployment" in b for b in entry["blockers"])


def test_mission_stays_potentially_payable_without_an_independent_review(tmp_path) -> None:
    target = tmp_path / "Vault.sol"
    target.write_text(VAULT, encoding="utf-8")
    policy = ("Program: vault\nScope: " + str(tmp_path) + "\n"
              "Severity: High - loss of funds\nRequired impact: theft of user funds\n"
              "Reward: up to 50000 USD\nExclusions: known issues\n")
    spec = MissionSpec(name="vault", authorization={},
                       targets=[TargetSpec(path=str(tmp_path))], budget=10,
                       program={"program": "vault", "authorized_by": "operator",
                                "scope": [str(tmp_path)],
                                "policy_url": "https://example.invalid/p",
                                "policy_text": policy, "policy_revision": "r1",
                                "retrieved_at": "2026-12-05T00:00:00Z"},
                       evidence_root=str(tmp_path / "evidence"),
                       known_issues=_novel_corpus(),
                       poc_runner=_fake_runner, review=_same_model_review)
    report = run_mission(spec)
    entry = report.payable[0]
    assert entry["determination"] == "POTENTIALLY PAYABLE"
    assert any("not CONFIRMED" in b for b in entry["blockers"])


def test_mission_consumes_a_bound_deployment_truth(tmp_path) -> None:
    from blackheart.ingest.deployment import DeploymentBinding
    target = tmp_path / "Vault.sol"
    target.write_text(VAULT, encoding="utf-8")
    policy = ("Program: vault\nScope: " + str(tmp_path) + "\n"
              "Severity: High - loss of funds\nRequired impact: theft of user funds\n"
              "Reward: up to 50000 USD\nExclusions: known issues\n")
    binding = DeploymentBinding(
        status="BOUND", address="0x" + "1" * 40, chain_id=1,
        truth={"status": "SOURCE_VERIFIED", "address": "0x" + "1" * 40,
               "chain_id": 1, "source_bound": True,
               "runtime_binding": {"status": "EXACT"}})
    spec = MissionSpec(name="vault", authorization={},
                       targets=[TargetSpec(path=str(tmp_path))], budget=10,
                       program={"program": "vault", "authorized_by": "operator",
                                "scope": [str(tmp_path)],
                                "policy_url": "https://example.invalid/p",
                                "policy_text": policy, "policy_revision": "r1",
                                "retrieved_at": "2026-12-05T00:00:00Z"},
                       evidence_root=str(tmp_path / "evidence"),
                       known_issues=_novel_corpus(),
                       poc_runner=_fake_runner, review=_independent_review,
                       deployment=binding)
    report = run_mission(spec)
    entry = report.payable[0]
    # The deployment gate is satisfied by the bound truth; severity is the remaining
    # honest blocker because the fixture's finding carries no program severity.
    assert not any("deployment" in b.lower() for b in entry["blockers"])
    assert any("severity" in b.lower() for b in entry["blockers"])
