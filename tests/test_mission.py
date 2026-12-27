"""A mission writes the pipeline's own result; it never upgrades it."""

import json
from pathlib import Path

import pytest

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


def test_a_run_with_no_witness_claims_no_reproduction(tmp_path):
    """A bounded negative has no reproduction to describe."""
    from blackheart.mission import _reproduction_status
    from blackheart.pipeline import PipelineResult

    empty = PipelineResult(address="local:Vault", chain_id=0, status="NO_VIOLATION")
    assert _reproduction_status(empty) == ""
    witnessed = PipelineResult(address="local:Vault", chain_id=0, status="INCOMPLETE")
    witnessed.invariant_id = "conservation:balanceOf-totalSupply"
    assert _reproduction_status(witnessed) == "MODEL"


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


def _novel_corpus():
    """A non-empty program corpus with no issue matching the Vault witness."""
    from blackheart.program_intel.known import KnownIssue, KnownIssueCorpus

    return KnownIssueCorpus(program="Acme", issues=[KnownIssue(
        text="Clickjacking on the legacy admin panel is accepted risk.",
        category="clickjacking", assets=("LegacyAdmin",),
        source_url="https://acme.example/known")])


def _known_corpus():
    """A program corpus that documents the Vault owner-authorization issue."""
    from blackheart.program_intel.known import KnownIssue, KnownIssueCorpus

    return KnownIssueCorpus(program="Acme", issues=[KnownIssue(
        text="Vault owner authorization setOwner is known.",
        category="authorization", assets=("Vault",),
        source_url="https://acme.example/known")])


def _possibly_corpus():
    """A corpus with the same component but a different invariant."""
    from blackheart.program_intel.known import KnownIssue, KnownIssueCorpus

    return KnownIssueCorpus(program="Acme", issues=[KnownIssue(
        text="Vault conservation balanceOf totalSupply mismatch is known.",
        category="conservation", assets=("Vault",),
        source_url="https://acme.example/known")])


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
    ), directory=tmp_path / "mission", program=PROGRAM,
        corpus=_novel_corpus())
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


def test_the_operator_severity_reaches_the_finding_and_the_report(tmp_path):
    """An assessment the operator made must appear in what they submit.

    ``mission --severity high`` records the impact class on the finding, so the
    rendered package states it instead of "unrated". The program's own table is
    still what decides whether that class is paid -- the recorded value is the
    operator's claim, and the gate prices from the policy.
    """
    from blackheart.pipeline import _make_record

    class _Model:
        contract = "ingest:VulnerableBank"
        report = None
        binding: dict = {}
        model_coverage: dict = {}

    class _Identity:
        name = "VulnerableBank"
        repository = "blackheart"
        commit = "abc123"

    config = PipelineConfig(source_path="x.sol", severity="high",
                            evidence_root="")
    record = _make_record(config, _Model(), [], "conservation:x",
                          {"witness": [], "trace": []}, {},
                          {"checks": {}}, [], _Identity())
    assert record.severity == "high"
    assert "operator-assessed impact class: high" in record.severity_justification
    assert record.component == "ingest:VulnerableBank"
    assert not record.title.endswith(" at ")

    empty = PipelineConfig(source_path="x.sol")
    assert empty.severity == ""
    assert empty.to_dict()["severity"] == ""
    stated = PipelineConfig(source_path="x.sol", severity="high")
    assert stated.to_dict()["severity"] == "high"


def test_the_passed_poc_travels_into_the_evidence_store(tmp_path):
    """A PASS is evidence only when the test that passed is stored with it.

    The rendered ``.t.sol`` and the files it imports are written as
    ``poc-source`` / ``poc-bundle`` evidence, so a reviewer can re-run the exact
    test instead of trusting an outcome string.
    """
    import json

    from blackheart.mission import _evidence_refs
    from blackheart.pipeline import PipelineResult

    result = PipelineResult(
        address="", chain_id=0, status="VERIFIED", target="Vault",
        invariant_id="conservation:balanceOf-totalSupply",
        certificate={"witness": []},
        poc={"status": "PASS", "solidity": "// SPDX-License-Identifier: MIT\ncontract T {}",
             "sources": {"Vault.sol": "contract Vault {}"},
             "run_command": "forge test --match-test test_x"},
    )
    refs = _evidence_refs(result, str(tmp_path / "evidence"))

    from blackheart.evidence import EvidenceStore

    store = EvidenceStore(str(tmp_path / "evidence"))
    kinds = {store.get(ref).kind for ref in refs}
    assert {"poc-source", "poc-bundle"}.issubset(kinds), kinds
    bundle_id = next(ref for ref in refs if store.get(ref).kind == "poc-bundle")
    bundle = json.loads(store.read(bundle_id))
    assert bundle["sources"] == {"Vault.sol": "contract Vault {}"}
    assert bundle["run_command"] == "forge test --match-test test_x"


def test_a_policy_read_from_its_own_source_cites_the_headings_it_parsed(tmp_path):
    """The policy is read, not retyped: its headings become the citation.

    ``--policy-url`` builds the program record from the document (text, retrieval
    time, content hash) and the sections come from the headings the normalizer
    actually read. So the Gate B citation names clauses the official text
    carries, and the record can be submission-ready without a human listing them.
    """
    from blackheart.mission import assess_payability, program_from_policy_source

    policy_path = tmp_path / "policy.txt"
    policy_path.write_text(POLICY, encoding="utf-8")
    program = program_from_policy_source(str(policy_path), program="Acme", severity="high")
    assert program["policy_text"] == POLICY
    assert program["retrieved_at"]
    assert program["policy_revision"].startswith("sha256:")
    assert not program.get("policy_sections")

    programme = dict(program, component="Vault", reward_available=True,
                     duplicate_check="searched, no strong match")
    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    confirmed = _confirmed(deployment={"bound": True, "truth": TRUTH,
                                       "address": "0x" + "1" * 40})
    result = assess_payability(confirmed, config, program=programme,
                               corpus=_novel_corpus(),
                               evidence_root=str(tmp_path / "evidence"),
                               severity="high")
    assert result.disposition == "A_SUBMISSION_READY", result.blockers
    assert result.determination == "PAYABLE", result.blockers
    # The citation came from the policy's own headings, not from the operator.
    assert "official policy section" in " ".join(result.reasons)


def test_the_mission_artifact_names_the_policy_it_was_priced_against(tmp_path):
    """A payout decision records the document it cites, not just the words.

    The artifact carries the policy URL, retrieval time and content hash plus the
    headings the gate cited, so a reader can re-fetch the exact policy and see
    which clauses decided the determination. An unreadable policy records that
    instead of an empty success.
    """
    from blackheart.mission import _policy_provenance

    block = _policy_provenance({
        "program": "Acme", "policy_url": "https://acme.example/scope",
        "retrieved_at": "2026-01-01T00:00:00Z", "policy_revision": "sha256:abc",
        "policy_text": POLICY})
    assert block["verified"] is True
    assert block["policy_url"] == "https://acme.example/scope"
    assert block["cited_sections"] == ["Rewards", "In scope", "Out of scope",
                                       "Proof of concept required"]
    assert len(block["policy_text_sha256"]) == 64

    empty = _policy_provenance({"program": "Acme", "retrieval_error": "no such file"})
    assert empty["verified"] is False
    assert empty["retrieval_error"] == "no such file"


def test_a_policy_that_cannot_be_read_is_blocked_not_guessed(tmp_path):
    """An unreadable policy leaves the record empty; the gate blocks it."""
    from blackheart.mission import assess_payability, program_from_policy_source

    program = program_from_policy_source(str(tmp_path / "missing.txt"), program="Acme")
    assert program["policy_text"] == ""
    assert "retrieval_error" in program

    result = assess_payability(_confirmed(), PipelineConfig(source_path="x.sol"),
                               program=program, corpus=_novel_corpus(), severity="high")
    assert result.determination == "UNRESOLVED"
    assert result.disposition == "F_NOT_ASSESSED"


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


def test_a_mission_with_a_policy_but_no_known_corpus_is_unresolved(tmp_path):
    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    artifacts = run_mission(PipelineConfig(
        source_path=str(source), contract_name="Vault", max_depth=3,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ), directory=tmp_path / "mission", program=PROGRAM)
    payable = artifacts.payable
    assert payable is not None
    assert payable.determination == "UNRESOLVED"
    assert payable.disposition == "F_NOT_ASSESSED"
    assert any("KNOWN-ISSUE CORPUS" in b for b in payable.blockers)
    assert payable.known_issues["verdict"] == "UNVERIFIED"


def test_a_mission_with_a_documented_known_issue_is_not_payable(tmp_path):
    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    artifacts = run_mission(PipelineConfig(
        source_path=str(source), contract_name="Vault", max_depth=3,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ), directory=tmp_path / "mission", program=PROGRAM, corpus=_known_corpus())
    payable = artifacts.payable
    assert payable is not None
    assert payable.determination == "NOT PAYABLE"
    assert payable.disposition == "C_VALID_NOT_PAYABLE"
    assert payable.known_issues["verdict"] == "KNOWN"


def test_a_mission_with_a_possibly_known_issue_is_unresolved(tmp_path):
    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    artifacts = run_mission(PipelineConfig(
        source_path=str(source), contract_name="Vault", max_depth=3,
        write_finding=False, evidence_root=str(tmp_path / "evidence"),
    ), directory=tmp_path / "mission", program=PROGRAM,
        corpus=_possibly_corpus())
    payable = artifacts.payable
    assert payable is not None
    assert payable.determination == "UNRESOLVED"
    assert payable.disposition == "F_NOT_ASSESSED"
    assert payable.known_issues["verdict"] == "POSSIBLY_KNOWN"


def test_a_confirmed_witness_without_a_duplicate_check_is_not_submission_ready(tmp_path):
    from blackheart.mission import assess_payability

    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(
        _confirmed(deployment={"bound": True, "truth": TRUTH,
                               "address": "0x" + "1" * 40}),
        config, program=dict(PROGRAM, duplicate_check=""),
        corpus=_novel_corpus(), evidence_root=str(tmp_path / "evidence"))
    assert out.disposition == "B_POTENTIALLY_PAYABLE"
    assert any("duplicate check not established" in b for b in out.blockers)


def test_a_confirmed_witness_without_a_deployment_is_not_submission_ready(tmp_path):
    from blackheart.mission import assess_payability

    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(_confirmed(), config, program=PROGRAM,
                            corpus=_novel_corpus(),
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
                            corpus=_novel_corpus(),
                            evidence_root=str(tmp_path / "evidence"))
    assert out.disposition == "A_SUBMISSION_READY"
    assert out.determination == "PAYABLE"


def test_cli_mission_with_a_policy_reports_the_determination(tmp_path, capsys):
    from blackheart.cli import main

    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    policy = tmp_path / "program.json"
    policy.write_text(__import__("json").dumps(PROGRAM), encoding="utf-8")
    corpus = tmp_path / "known.json"
    _novel_corpus().save(corpus)
    rc = main(["mission", "--source", str(source), "--contract", "Vault",
               "--depth", "3", "--no-finding", "--policy", str(policy),
               "--known-issues", str(corpus),
               "--evidence", str(tmp_path / "evidence"),
               "--out", str(tmp_path / "mission")])
    assert rc == 0
    assert "payable: POTENTIALLY PAYABLE" in capsys.readouterr().out


def test_cli_mission_reads_the_policy_from_a_document_and_writes_the_candidate(
        tmp_path, capsys):
    """The whole chain from a command line: policy document -> determination.

    ``--policy-url`` names a policy file (or URL); the operator does not retype
    the policy or list its sections. The run reaches POTENTIALLY PAYABLE on a
    source-only witness and writes ``candidate.json`` -- the record the gate
    judged -- so a submission package can render from it.
    """
    from blackheart.cli import main

    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    policy = tmp_path / "policy.txt"
    policy.write_text(POLICY, encoding="utf-8")
    corpus = tmp_path / "known.json"
    _novel_corpus().save(corpus)
    out = tmp_path / "mission"
    rc = main(["mission", "--source", str(source), "--contract", "Vault",
               "--depth", "3", "--no-finding",
               "--policy-url", str(policy), "--program", "Acme",
               "--known-issues", str(corpus), "--severity", "high",
               "--evidence", str(tmp_path / "evidence"),
               "--out", str(out)])
    printed = capsys.readouterr().out
    assert rc == 0, printed
    assert "payable: POTENTIALLY PAYABLE" in printed
    payload = json.loads((out / "mission.json").read_text(encoding="utf-8"))
    assert payload["program"]["verified"] is True
    assert payload["program"]["cited_sections"] == [
        "Rewards", "In scope", "Out of scope", "Proof of concept required"]
    assert Path(payload["candidate_path"]).exists()


def test_cli_mission_refuses_a_policy_without_a_known_issue_corpus(tmp_path, capsys):
    from blackheart.cli import main

    source = tmp_path / "Vault.sol"
    source.write_text(VULNERABLE, encoding="utf-8")
    policy = tmp_path / "program.json"
    policy.write_text(__import__("json").dumps(PROGRAM), encoding="utf-8")
    rc = main(["mission", "--source", str(source), "--contract", "Vault",
               "--depth", "3", "--no-finding", "--policy", str(policy),
               "--evidence", str(tmp_path / "evidence"),
               "--out", str(tmp_path / "mission")])
    assert rc == 2
    assert "known-issue corpus" in capsys.readouterr().err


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
        corpus=_novel_corpus(), deployment=binding,
        evidence_root=str(tmp_path / "evidence"))


def test_a_supplied_bound_record_reaches_payable(tmp_path):
    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    out = _assess(tmp_path, BINDING)
    assert out.disposition == "A_SUBMISSION_READY", out.blockers
    assert out.determination == "PAYABLE"
    assert out.deployment is not None and out.deployment["status"] == "BOUND"


REPO_POLICY = """Acme Labs
Rewards
Critical 50000
High 10000
Medium 2000
Low 500
In scope
The following repositories are in scope:
- https://github.com/Acme/Vault
- https://github.com/Acme/Router
Out of scope
- https://github.com/Acme/Frontend
Proof of concept required
Every submission must include a working proof of concept.
"""


def test_a_policy_scope_that_names_a_repository_covers_its_contracts(tmp_path):
    """A published scope is usually a repo URL, not a contract name.

    The gate must resolve ``github.com/Acme/Vault`` against the target's
    repository identity, or every real program is "scope not verified" and no
    real run can ever reach a payable determination.
    """
    from blackheart.mission import assess_payability

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(
        _confirmed(), config, program=dict(PROGRAM, policy_text=REPO_POLICY),
        corpus=_novel_corpus(), deployment=BINDING,
        evidence_root=str(tmp_path / "evidence"))
    assert out.record.asset_scope == "in_scope", out.blockers
    assert out.disposition == "A_SUBMISSION_READY", out.blockers


def test_a_repository_that_is_not_the_scoped_one_stays_out_of_scope(tmp_path):
    from blackheart.mission import assess_payability

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(
        _confirmed(), config, program=dict(PROGRAM, policy_text=REPO_POLICY),
        corpus=_novel_corpus(),
        deployment=dict(BINDING, repository="acme/elsewhere", component="Vault",
                        source_files=["Vault.sol"]),
        evidence_root=str(tmp_path / "evidence"))
    assert out.record.asset_scope in {"", "out_of_scope"}, out.blockers
    assert out.disposition != "A_SUBMISSION_READY"
    assert out.determination != "PAYABLE"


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
    corpus = tmp_path / "known.json"
    _novel_corpus().save(corpus)
    rc = main(["mission", "--source", str(tmp_path / "Vault.sol"),
               "--contract", "Vault", "--depth", "3", "--no-finding",
               "--policy", str(policy), "--known-issues", str(corpus),
               "--deployment", str(binding),
               "--evidence", str(tmp_path / "evidence"),
               "--out", str(tmp_path / "mission")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "payable: POTENTIALLY PAYABLE" in out
    # The deployment question is settled; only reproduction remains open.
    assert "deployment not verified" not in out
    assert "deployment BOUND" in out


def test_the_mission_cli_carries_the_patch_and_control_flags(tmp_path, capsys):
    """`mission --patch --derive-control` is the whole chain, not the pipeline's.

    The pipeline could derive a control from a proven patch, but the mission --
    the one command that also reviews and prices -- could not ask for it, so the
    reviewer kept rejecting a record whose control nobody rendered.
    """
    from blackheart.cli import main

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    rc = main(["mission", "--source", str(tmp_path / "Vault.sol"),
               "--contract", "Vault", "--depth", "3", "--no-finding",
               "--patch", "--derive-control", "--no-auto-control", "--no-poc",
               "--evidence", str(tmp_path / "evidence"),
               "--out", str(tmp_path / "mission")])
    assert rc in (0, 1)
    payload = json.loads((tmp_path / "mission" / "mission.json").read_text())
    stages = {s["stage"]: s for s in payload["stages"]}
    assert "patch" in stages, stages.keys()
    # The flags reached the config: the control was derived or the reason says
    # why it was not, never silently ignored.
    if stages["patch"]["status"] == "PROVEN":
        assert "control-derived" in stages, stages.keys()


# --------------------------------------------------------------------------- #
# The last mile: a bound deployment confirms a source record, a reviewer prices it
# --------------------------------------------------------------------------- #

def _record(tmp_path, *, status: str = "STRONGLY_SUPPORTED",
            reviewer: str = "deterministic-verifier", live: bool = False):
    from blackheart.findings import FindingRecord, FindingRepository

    repo = FindingRepository(tmp_path / "findings")
    record = FindingRecord(
        finding_id="FB-LAST-MILE", title="authorization:owner violated in Vault",
        target="Vault", component="ingest:Vault", status=status,
        evidence_ids=["ev-0000000000000001"],
        verification_result='{"checks": {}}', reviewer=reviewer,
        deployment_status="LIVE" if live else "SOURCE_ONLY",
        deployment_truth=dict(TRUTH) if live else {},
    )
    repo.save(record)
    return repo, record


def _result(*, finding_status: str = "STRONGLY_SUPPORTED"):
    from blackheart.pipeline import PipelineResult, PipelineStage

    return PipelineResult(
        address="", chain_id=0, status="VERIFIED", target="Vault",
        invariant_id="authorization:owner", finding_id="FB-LAST-MILE",
        finding_status=finding_status, verification={"checks": {}},
        certificate={"witness": []}, deployment={},
        stages=[PipelineStage(stage="finding", status="STRONGLY_SUPPORTED",
                              summary="FB-LAST-MILE recorded as STRONGLY_SUPPORTED")])


def _config(tmp_path):
    return PipelineConfig(
        source_path=str(tmp_path / "Vault.sol"), contract_name="Vault",
        max_depth=3, findings_root=str(tmp_path / "findings"),
        evidence_root=str(tmp_path / "evidence"))


def test_a_validated_deployment_confirms_a_source_record(tmp_path):
    from blackheart.mission import _bind_record_to_deployment

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    repo, _ = _record(tmp_path)
    result = _result()
    binding = {"bound": True, "component": "Vault", "source_files": ["Vault.sol"],
               "truth": dict(TRUTH)}
    notes = _bind_record_to_deployment(result, _config(tmp_path), binding, PROGRAM)
    assert notes == []
    saved = next(r for r in repo.all() if r.finding_id == "FB-LAST-MILE")
    assert saved.status == "CONFIRMED"
    assert saved.deployment_status == "LIVE"
    assert result.finding_status == "CONFIRMED"
    # The artifact reports one status, not two: the pipeline stage recorded
    # before the binding must not keep saying STRONGLY_SUPPORTED.
    stage = next(s for s in result.stages if s.stage == "finding")
    assert stage.status == "CONFIRMED"
    assert "STRONGLY_SUPPORTED" not in stage.summary


def test_an_unbound_deployment_never_confirms_the_record(tmp_path):
    from blackheart.mission import _bind_record_to_deployment

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    repo, _ = _record(tmp_path)
    result = _result()
    binding = {"bound": False, "status": "BLOCKED", "reason": "no verified source",
               "truth": {}}
    _bind_record_to_deployment(result, _config(tmp_path), binding, PROGRAM)
    saved = next(r for r in repo.all() if r.finding_id == "FB-LAST-MILE")
    assert saved.status == "STRONGLY_SUPPORTED"
    assert result.finding_status == "STRONGLY_SUPPORTED"


def test_a_truth_that_is_not_runtime_bound_never_confirms(tmp_path):
    from blackheart.mission import _bind_record_to_deployment

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    repo, _ = _record(tmp_path)
    result = _result()
    unbound = dict(TRUTH, source_bound=False)
    binding = {"bound": True, "component": "Vault", "source_files": ["Vault.sol"],
               "truth": unbound}
    notes = _bind_record_to_deployment(result, _config(tmp_path), binding, PROGRAM)
    assert notes
    saved = next(r for r in repo.all() if r.finding_id == "FB-LAST-MILE")
    assert saved.status == "STRONGLY_SUPPORTED"


def _outcome(status: str, text: str = "", independence: str = "INDEPENDENT_MODEL",
             reason: str = ""):
    from blackheart.models import ReviewIndependence
    from blackheart.reviewer import ReviewOutcome

    return ReviewOutcome(status, ReviewIndependence(independence), "gemini",
                         "gemini-3.6-flash", text, reason)


def test_a_confirming_independent_review_is_recorded_and_prices_the_finding(tmp_path):
    from blackheart.mission import _apply_review

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    repo, _ = _record(tmp_path, status="CONFIRMED", live=True)
    result = _result(finding_status="CONFIRMED")
    notes = _apply_review(result, _config(tmp_path),
                          lambda record, res: _outcome(
                              "INDEPENDENT", "**VERDICT: CONFIRM**\nreasoning"))
    assert notes == []
    saved = next(r for r in repo.all() if r.finding_id == "FB-LAST-MILE")
    assert saved.review_independence == "INDEPENDENT_MODEL"
    assert saved.reviewer == "gemini:gemini-3.6-flash"
    assert saved.evidence_ids[-1].startswith("ev-")
    assert result.verification["review_independence"] == "INDEPENDENT_MODEL"


def test_a_rejecting_review_never_upgrades_the_record(tmp_path):
    from blackheart.mission import _apply_review

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    repo, _ = _record(tmp_path, status="CONFIRMED")
    result = _result(finding_status="CONFIRMED")
    notes = _apply_review(result, _config(tmp_path),
                          lambda record, res: _outcome(
                              "INDEPENDENT", "VERDICT: REJECT\nno control"))
    assert notes and "REJECT" in notes[0]
    saved = next(r for r in repo.all() if r.finding_id == "FB-LAST-MILE")
    assert saved.review_independence == "UNRECORDED"
    assert saved.reviewer == "deterministic-verifier"
    assert "review_independence" not in result.verification


def test_a_rejecting_review_is_rendered_beside_the_record_it_refuses(tmp_path):
    """A rejection is evidence, not a footnote: its text is stored and shown.

    The record keeps the verification the pipeline established, so the reviewer's
    reasons are the only thing that stops the claim from being read as stronger
    than it is. Losing them made a rejected finding render exactly like an
    unreviewed one.
    """
    from blackheart.mission import _apply_review, render_markdown

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    _record(tmp_path, status="CONFIRMED", live=True)
    result = _result(finding_status="CONFIRMED")
    notes = _apply_review(result, _config(tmp_path),
                          lambda record, res: _outcome(
                              "INDEPENDENT",
                              "VERDICT: REJECT - the sequence mints its own collateral"))
    assert notes and "REJECT" in notes[0]
    attempt = result.verification["review_attempt"]
    assert attempt["verdict"] == "REJECT"
    assert attempt["evidence_id"].startswith("ev-")
    assert "mints its own collateral" in attempt["excerpt"]
    markdown = render_markdown(result)
    assert "## Independent review" in markdown
    assert "**REJECT**" in markdown
    assert attempt["evidence_id"] in markdown
    assert "PAYABLE stays blocked" in markdown


def test_an_unavailable_reviewer_is_named_not_substituted(tmp_path):
    from blackheart.mission import _apply_review

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    repo, _ = _record(tmp_path, status="CONFIRMED")
    result = _result(finding_status="CONFIRMED")
    notes = _apply_review(result, _config(tmp_path),
                          lambda record, res: _outcome(
                              "UNAVAILABLE", "", "SAME_MODEL",
                              "only the primary provider is configured"))
    assert notes and "UNAVAILABLE" in notes[0]
    saved = next(r for r in repo.all() if r.finding_id == "FB-LAST-MILE")
    assert saved.review_independence == "UNRECORDED"


ANNOTATED_POLICY = """Acme Labs
Rewards
Critical 50000
High 10000
In scope
- https://github.com/Acme/Vault — the Vault contracts
- Vault at 0x0000000000000000000000000000000000000001 (chain 1)
Out of scope
- https://github.com/Acme/Frontend (the dashboard)
Proof of concept required
Every submission must include a working proof of concept.
"""


def test_a_scope_line_that_annotates_the_asset_still_names_it(tmp_path):
    """Published scope lines carry prose after the link: "— the contracts",
    "(chain 1)". Taking the whole line as the asset made a named, in-scope
    contract read as out of scope -- a false NOT PAYABLE, which is as damaging
    as a false payable.
    """
    from blackheart.mission import assess_payability

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(
        _confirmed(), config,
        program=dict(PROGRAM, policy_text=ANNOTATED_POLICY),
        corpus=_novel_corpus(), deployment=BINDING,
        evidence_root=str(tmp_path / "evidence"))
    assert out.record.asset_scope == "in_scope", out.blockers


def test_an_annotated_scope_line_for_another_asset_is_not_a_match(tmp_path):
    from blackheart.mission import assess_payability

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=False,
                            evidence_root=str(tmp_path / "evidence"))
    out = assess_payability(
        _confirmed(), config,
        program=dict(PROGRAM, policy_text=ANNOTATED_POLICY.replace(
            "Acme/Vault", "Acme/Other").replace("Vault at", "Other at")),
        corpus=_novel_corpus(),
        deployment=dict(BINDING, repository="acme/elsewhere", component="Vault",
                        source_files=["Vault.sol"]),
        evidence_root=str(tmp_path / "evidence"))
    assert out.record.asset_scope in {"", "out_of_scope"}, out.blockers
    assert out.determination != "PAYABLE"


def test_the_review_material_carries_the_control_run_and_the_value_ledger():
    """The reviewer asked to be shown the control's own run, not a passed flag.

    A prompt that only says `control_integrity: passed=True` gives an honest
    reviewer nothing to check, and the real independent model answered REJECT on
    exactly that gap. The material must carry the guarded control's status and
    test, the value ledger, and say plainly when no control was executed.
    """
    from blackheart.mission import review_prompt

    class _Record:
        title = "VulnerableBank:solvency"
        invariants_to_restore = "solvency"
        attack_sequence = ["deposit 1", "withdraw 1"]
        observed_behavior = "claim not decremented"
        expected_behavior = "claim decremented"
        consequences = "attacker +1"
        execution_result = "MODELLED"
        finding_id = "FB-1"

        def effective_deployment_status(self):
            return "LIVE"

    class _Result:
        verification = {"checks": {"control_integrity": {"passed": True,
                                                        "detail": "secure control holds"}}}
        economic = {"attacker_profit": 2, "attacker_initial_capital": 0,
                    "attacker_final_capital": 2, "victim_loss": 0,
                    "protocol_loss": 0, "unbacked_liability": 1,
                    "value_created": 2, "repeatable": True, "max_extraction": 2,
                    "notes": ["attacker gain not matched"]}
        poc = {"status": "PASS", "detail": "assertion held", "test_name": "t_target"}
        poc_control = {"status": "FAIL", "detail": "assertion did not hold",
                       "test_name": "t_control"}

    text = review_prompt(_Record(), _Result())
    assert "GUARDED CONTROL RUN: FAIL" in text
    assert "t_control" in text
    assert "VALUE LEDGER" in text and "attacker profit 2" in text
    assert "FOUNDRY POC (target): PASS" in text

    class _NoControl(_Result):
        poc_control = {}

    assert "GUARDED CONTROL RUN: none" in review_prompt(_Record(), _NoControl())


def test_an_annotated_verdict_line_is_read_as_its_leading_token():
    """A reviewer writes its verdict and then explains it.

    The whole line was compared to "CONFIRM", so every annotated confirmation
    ('VERDICT: CONFIRM -- the guarded control rejects it') was read as no
    verdict and PAYABLE could never be reached from `mission --review`.
    """
    from blackheart.mission import _review_verdict

    assert _review_verdict(
        "VERDICT: CONFIRM - the guarded control rejects the same sequence") == "CONFIRM"
    assert _review_verdict("**VERDICT: CONFIRM**") == "CONFIRM"
    assert _review_verdict("VERDICT: REJECT -- no control run") == "REJECT"
    assert _review_verdict("VERDICT: UNCLEAR -- evidence missing") == "UNCLEAR"
    # An ambiguous word is not a confirmation.
    assert _review_verdict("VERDICT: CONFIRMATION PENDING") == ""
    assert _review_verdict("no verdict here") == ""


def test_a_real_source_witness_bound_and_reviewed_reaches_payable(tmp_path):
    """The bound model reproduces a REAL witness through the policy gate.

    Not a stubbed ``witness: []``: ``run_source_pipeline`` finds the witness, the
    bound deployment record is attached, an independent review confirms the
    evidence-gated record, and the gate returns PAYABLE -- the full BOUND->PAYABLE
    chain on the run's own witness. The reviewer is injected (it is the external
    model boundary); everything else -- the witness, the invariant, the bind -- is
    the run's real output.
    """
    from blackheart.mission import run_mission

    (tmp_path / "Vault.sol").write_text(VULNERABLE, encoding="utf-8")
    config = PipelineConfig(source_path=str(tmp_path / "Vault.sol"),
                            contract_name="Vault", write_finding=True,
                            findings_root=str(tmp_path / "findings"),
                            evidence_root=str(tmp_path / "evidence"))

    class _Outcome:
        status = "INDEPENDENT"
        text = "VERDICT: CONFIRM\nthe bound witness reproduces; the guard is absent"
        provider = "ollama"
        model = "qwen"
        independence = None
        reason = ""

        def to_dict(self):
            return {"status": self.status, "text": self.text}

    artifacts = run_mission(
        config, directory=str(tmp_path / "mission"), program=PROGRAM,
        corpus=_novel_corpus(), deployment=BINDING,
        review=lambda record, result: _Outcome())

    assert artifacts.result.finding_status == "CONFIRMED"
    # A source run's own verdict is REPRODUCED (a real model witness), not VERIFIED;
    # the gate must still treat the confirmed record as reproduced.
    assert artifacts.result.status == "REPRODUCED"
    assert artifacts.result.invariant_id
    assert artifacts.payable is not None
    assert artifacts.payable.determination == "PAYABLE", artifacts.payable.blockers
    assert artifacts.payable.disposition == "A_SUBMISSION_READY"


def test_out_that_names_a_file_is_refused_clearly(tmp_path):
    """``--out`` takes a directory; a file path must say so, not raise EEXIST."""
    blocker = tmp_path / "mission.json"
    blocker.write_text("{}", encoding="utf-8")
    config = PipelineConfig(source_path=str(tmp_path / "absent"))
    with pytest.raises(ValueError) as excinfo:
        run_mission(config, directory=str(blocker))
    assert "--out takes a directory" in str(excinfo.value)
    assert "mission.json" in str(excinfo.value)
