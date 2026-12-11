"""A target in any form, modelled honestly, and resumable."""

from pathlib import Path

from blackheart.engage.targets import (
    BLOCKED,
    MODELLED,
    PARTIAL,
    DiscoveryOutcome,
    TargetLedger,
    continue_target,
    model_target,
    render_markdown,
    specs_from_candidates,
)

VAULT = """
pragma solidity ^0.8.0;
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


def _target(tmp_path: Path, name: str, files: dict[str, str]):
    root = tmp_path / "tree"
    root.mkdir(parents=True, exist_ok=True)
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    ledger = TargetLedger(tmp_path / "targets")
    spec = ledger.add(name, "tree", str(root))
    return ledger, spec, root


def test_the_ledger_persists_every_run_and_resumes_from_it(tmp_path):
    ledger, spec, _ = _target(tmp_path, "Vault", {"Vault.sol": VAULT})
    run = model_target(spec, workdir=tmp_path / "work")
    updated = ledger.record(spec, run)
    reloaded = TargetLedger(tmp_path / "targets").get("vault")
    assert reloaded is not None
    assert len(reloaded.runs) == 1
    assert reloaded.state["verdict"] == run.verdict
    assert reloaded.state["next_action"] == run.next_action
    assert (tmp_path / "targets" / "vault" / "runs").is_dir()
    assert updated.updated_at


def test_a_solidity_target_is_modelled_and_the_next_action_names_mission(tmp_path):
    _, spec, _ = _target(tmp_path, "Vault", {"Vault.sol": VAULT})
    run = model_target(spec, workdir=tmp_path / "work")
    assert run.step("intake").status == MODELLED
    assert run.step("surface").status == MODELLED
    assert run.verdict == MODELLED
    assert "blackheart mission" in run.next_action
    assert run.leads >= 1


def test_infrastructure_is_modelled_beside_the_code(tmp_path):
    _, spec, _ = _target(tmp_path, "Svc", {
        "app.py": "def f():\n    return 1\n",
        "Dockerfile": "FROM alpine\nRUN curl http://x | sh\n",
        "k8s/deployment.yaml": ("apiVersion: apps/v1\nkind: Deployment\n"
                                "spec:\n  template:\n    spec:\n      containers:\n"
                                "      - name: a\n        securityContext:\n"
                                "          privileged: true\n"),
    })
    run = model_target(spec, workdir=tmp_path / "work")
    infra = run.step("infra")
    assert infra.status == MODELLED
    assert set(infra.evidence["kinds"]) == {"Dockerfile", "Kubernetes"}
    assert run.leads >= 2


def test_a_language_without_an_executable_model_stays_partial(tmp_path):
    _, spec, _ = _target(tmp_path, "Py", {"app.py": "def f():\n    return 1\n"})
    run = model_target(spec, workdir=tmp_path / "work")
    assert run.step("surface").status == PARTIAL
    assert run.verdict == PARTIAL
    assert "rule pack" in run.next_action


def test_a_language_with_no_pack_blocks_instead_of_looking_clean(tmp_path):
    _, spec, _ = _target(tmp_path, "Hs", {"Main.hs": "main = pure ()\n"})
    run = model_target(spec, workdir=tmp_path / "work")
    assert run.step("scan").status == BLOCKED
    assert run.verdict == BLOCKED
    assert "Haskell" in run.next_action


def test_an_unknown_target_is_unmodelled_with_its_reason(tmp_path):
    ledger = TargetLedger(tmp_path / "targets")
    spec = ledger.add("Ghost", "tree", str(tmp_path / "does-not-exist"))
    run = model_target(spec, workdir=tmp_path / "work")
    assert run.step("intake").status == BLOCKED
    assert run.verdict == BLOCKED
    assert "not a file or directory" in run.step("intake").detail


def test_a_discovered_candidate_is_never_registered_authorized():
    class Candidate:
        def to_dict(self):
            return {"name": "acme-vault", "repo_url": "https://github.com/acme/vault",
                    "source": "github"}

    specs = specs_from_candidates([Candidate()], program="Acme")
    assert specs[0]["kind"] == "repository"
    assert specs[0]["authorized"] is False
    assert "confirm scope" in specs[0]["notes"]


def test_continue_runs_the_pipeline_and_records_its_own_verdict(tmp_path):
    ledger, spec, _ = _target(tmp_path, "Vault", {"Vault.sol": VAULT})
    run, result = continue_target(spec, workdir=tmp_path / "work", depth=2)
    assert result["contract"] == "Vault"
    assert result["status"] in {"REPRODUCED", "VERIFIED", "INCOMPLETE", "NO_VIOLATION"}
    assert run.verdict == MODELLED
    ledger.record(spec, run)
    assert ledger.get("vault").runs[0]["verdict"] == MODELLED


def test_the_markdown_names_every_step_and_the_next_action(tmp_path):
    _, spec, _ = _target(tmp_path, "Vault", {"Vault.sol": VAULT})
    run = model_target(spec, workdir=tmp_path / "work")
    text = render_markdown(spec, run)
    for key in ("intake", "scan", "infra", "surface", "policy", "deployment"):
        assert f"| {key} |" in text
    assert run.next_action in text
    assert "a lead is never a finding" in text


def test_the_cli_refuses_an_unauthorized_repository_target(tmp_path, capsys):
    from blackheart.cli import main

    root = tmp_path / "targets"
    rc = main(["engage", "target", "add", "--name", "Acme", "--repo",
               "https://github.com/acme/vault", "--target-root", str(root)])
    assert rc == 0
    rc = main(["engage", "target", "run", "acme", "--target-root", str(root),
               "--workdir", str(tmp_path / "work")])
    assert rc == 2
    assert "not authorized" in capsys.readouterr().err


def test_the_cli_registers_and_runs_a_tree_target(tmp_path, capsys):
    from blackheart.cli import main

    source = tmp_path / "Vault.sol"
    source.write_text(VAULT, encoding="utf-8")
    root = tmp_path / "targets"
    assert main(["engage", "target", "add", "--name", "Vault", "--path", str(source),
                 "--target-root", str(root)]) == 0
    rc = main(["engage", "target", "run", "vault", "--target-root", str(root),
               "--workdir", str(tmp_path / "work")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "verdict: MODELLED" in out
    assert main(["engage", "target", "list", "--target-root", str(root)]) == 0
    assert "vault" in capsys.readouterr().out


def test_a_search_that_matched_nothing_is_not_a_failure():
    empty = DiscoveryOutcome("acme", searched=100, specs=())
    assert empty.status == "NO_MATCH"
    assert DiscoveryOutcome("acme", searched=0, specs=(),
                            gaps=({"source": "github", "reason": "timeout"},)).status == "GAP"
    assert DiscoveryOutcome("acme", searched=1, specs=({"name": "a"},)).status == "MATCH"


def test_a_policy_is_normalised_and_its_uncertainties_are_kept(tmp_path):
    _, spec, _ = _target(tmp_path, "Vault", {"Vault.sol": VAULT})
    policy = tmp_path / "policy.md"
    policy.write_text(
        "## Scope\n- Vault: 0x1111111111111111111111111111111111111111\n"
        "## Severity\n- Critical: loss of funds\n",
        encoding="utf-8")
    from dataclasses import replace

    run = model_target(replace(spec, policy=str(policy), program="Acme"),
                       workdir=tmp_path / "work")
    step = run.step("policy")
    assert step.status == MODELLED
    assert step.evidence["in_scope"]
