"""Recruiting a program: find it, decide from its own policy, read its scope.

The tests are offline: the policy reader, the cloner and the mission are injected
where a real one would touch the network. What is *not* mocked is the decision
logic, the corpus builder or the mission itself, because those are the parts that
must stay honest.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from blackheart.program_intel.preflight import Document
from blackheart.recruit import (
    PolicyFacts,
    ProgramCandidate,
    assess,
    automation_restriction,
    clone_read_only,
    load_candidates,
    load_file_candidates,
    load_registry_candidates,
    recruit_plan,
    recruit_run,
    tree_digest,
)
from blackheart.recruit.assess import POLICY_UNVERIFIED, no_program_statement

POLICY = """Acme Labs
Rewards
Critical 50000
High 10000
Medium 2000
In scope
- https://github.com/Acme/Vault
- https://github.com/Acme/Router
Out of scope
- https://github.com/Acme/Frontend
Proof of concept required
Every submission must include a working proof of concept.
"""


def _reader(text: str, *, error: str = "", sha: str = "a" * 64):
    def read(source: str, timeout: float = 25.0):
        return Document(source=source, sha256=sha if not error else "",
                        retrieved_at="2026-12-12T00:00:00+00:00",
                        chars=len(text), error=error), text
    return read


def _candidate(**overrides) -> ProgramCandidate:
    base = dict(
        slug="acme", name="Acme Labs", platform="immunefi",
        program_status="ACTIVE",
        policy_urls=("https://acme.example/security",),
        repos=("Acme/Vault",),
    )
    base.update(overrides)
    return ProgramCandidate(**base)


# --------------------------------------------------------------------------- #
# The automation restriction, read from the sentence it appears in
# --------------------------------------------------------------------------- #

def test_a_ban_on_automated_source_analysis_is_read_as_a_source_restriction():
    scope, evidence = automation_restriction(
        "Automated analysis of the source code is prohibited without prior approval.")
    assert scope == "SOURCE"
    assert "Automated analysis" in evidence


def test_a_ban_on_scanning_live_assets_is_read_as_a_testing_restriction():
    scope, evidence = automation_restriction(
        "Automated scanning of live production endpoints is prohibited.")
    assert scope == "LIVE"
    assert "live production endpoints" in evidence


def test_a_ban_on_mass_scanning_that_generates_traffic_is_a_testing_restriction():
    # Midas: targeted, controlled automated testing is permitted; the ban is on
    # activity that generates traffic against a running service, not on reading
    # a repository.
    scope, evidence = automation_restriction(
        "No Automated Mass Scanning: Do not perform automated mass scanning that "
        "generates excessive traffic or could be mistaken for an attack.")
    assert scope == "LIVE"
    assert "excessive traffic" in evidence


def test_an_ordinary_sentence_is_not_a_restriction():
    assert automation_restriction(
        "This program uses an automated market maker and rewards critical findings.") == ("", "")


def test_an_unclear_ban_is_not_read_as_permission():
    scope, _ = automation_restriction("Automated tools are prohibited.")
    assert scope == "UNSPECIFIED"


def test_a_payment_rule_about_scanner_output_is_not_a_ban_on_automation():
    # TPP's policy: this sentence says scanner output is unpaid, not forbidden.
    assert automation_restriction(
        "Notes without a demonstrated impact — missing headers, scanner output, "
        "best-practice comments — are welcome and are not paid.") == ("", "")


def test_a_ban_phrased_as_an_approval_requirement_still_blocks():
    scope, _ = automation_restriction(
        "Automated scanning without prior written consent is forbidden.")
    assert scope == "UNSPECIFIED"
    scope, _ = automation_restriction(
        "Do not run automated scanners against production without approval.")
    assert scope == "LIVE"


# --------------------------------------------------------------------------- #
# The decision
# --------------------------------------------------------------------------- #

def test_a_program_with_no_policy_document_is_blocked():
    decision = assess(_candidate(policy_urls=(), scope_urls=()), PolicyFacts())
    assert decision.status == "BLOCKED_POLICY"
    assert "no official policy document" in decision.reasons[0]


def test_an_unreadable_policy_is_blocked_not_assumed():
    facts = PolicyFacts(verified=False, errors=["https://acme.example: HTTP 404"])
    decision = assess(_candidate(), facts)
    assert decision.status == "BLOCKED_POLICY"
    assert POLICY_UNVERIFIED in decision.reasons
    assert any("HTTP 404" in reason for reason in decision.reasons)


def test_a_policy_that_forbids_automated_source_analysis_is_blocked():
    facts = PolicyFacts(verified=True, url="https://acme.example/security",
                        sha256="a" * 64, text=POLICY, scope=["Vault"],
                        automation="SOURCE",
                        automation_evidence="Automated analysis of the source is prohibited")
    decision = assess(_candidate(), facts)
    assert decision.status == "BLOCKED_AUTOMATION"
    assert decision.permission == "NONE"


def test_a_live_asset_restriction_still_allows_reading_the_source():
    facts = PolicyFacts(verified=True, url="https://acme.example/security",
                        sha256="a" * 64, text=POLICY, scope=["Vault"],
                        payouts={"High": "10000"},
                        automation="LIVE",
                        automation_evidence="Automated scanning of live assets is prohibited")
    decision = assess(_candidate(), facts)
    assert decision.status == "READY"
    assert decision.permission == "READ_ONLY_SOURCE_REVIEW"
    assert any("source review is unaffected" in reason for reason in decision.reasons)


def test_a_permitted_program_grants_active_testing():
    facts = PolicyFacts(verified=True, url="https://acme.example/security",
                        sha256="a" * 64, text=POLICY, scope=["Vault"],
                        payouts={"High": "10000"})
    decision = assess(_candidate(submission_permitted=True), facts)
    assert decision.status == "READY"
    assert decision.permission == "ACTIVE_TESTING"
    assert decision.mode == "active"
    assert decision.active_testing_permitted is True


def test_a_live_restriction_forces_read_only_even_when_permitted():
    facts = PolicyFacts(verified=True, url="https://acme.example/security",
                        sha256="a" * 64, text=POLICY, scope=["Vault"],
                        payouts={"High": "10000"},
                        automation="LIVE",
                        automation_evidence="Automated scanning of live assets is prohibited")
    decision = assess(_candidate(submission_permitted=True), facts)
    assert decision.status == "READY"
    assert decision.permission == "READ_ONLY_SOURCE_REVIEW"
    assert decision.mode == "source"


def test_a_contract_only_scope_has_no_source_to_read():
    decision = assess(
        _candidate(repos=(), contracts=({"address": "0x" + "1" * 40},)),
        PolicyFacts(verified=True, text=POLICY, payouts={"High": "10000"}))
    assert decision.status == "NO_SOURCE"
    assert decision.permission == "NONE"


def test_a_closed_program_is_not_worked():
    decision = assess(_candidate(program_status="CLOSED"),
                      PolicyFacts(verified=True, text=POLICY))
    assert decision.status == "BLOCKED_POLICY"
    assert any("CLOSED" in reason for reason in decision.reasons)


def test_a_ready_decision_records_its_policy_provenance_and_grants_read_only_when_not_permitted():
    decision = assess(_candidate(), PolicyFacts(
        verified=True, url="https://acme.example/security", sha256="b" * 64,
        retrieved_at="2026-12-12T00:00:00+00:00", text=POLICY,
        scope=["Vault", "Router"], payouts={"High": "10000"}))
    assert decision.status == "READY"
    assert decision.target == "Acme/Vault"
    assert decision.policy["sha256"] == "b" * 64
    assert decision.permission == "READ_ONLY_SOURCE_REVIEW"
    assert decision.active_testing_permitted is False
    assert "submission and active testing are not permitted" in " ".join(decision.reasons)


def test_an_unparseable_scope_section_is_named_not_read_as_assets():
    """A rendered policy page yields headings and dates; they are not scope.

    The registry's recorded scope is then the only scope, and the decision says
    so. Reading page furniture as assets would be the quietest possible way to
    work on something nobody named.
    """
    facts = PolicyFacts(verified=True, text=POLICY,
                        scope=["Added on", "11 February 2022", "Scope"],
                        payouts={"High": "10000"})
    decision = assess(_candidate(), facts)
    assert facts.scope_assets == []
    assert facts.scope_parse == "UNPARSED"
    assert decision.status == "READY"
    assert any("did not parse into assets" in reason for reason in decision.reasons)


def test_the_plan_reads_the_policy_rather_than_trusting_the_candidate():
    decision = recruit_plan(_candidate(), read=_reader(POLICY))
    assert decision.status == "READY"
    assert decision.policy["verified"] is True
    assert decision.policy["scope"]


# --------------------------------------------------------------------------- #
# Where candidates come from
# --------------------------------------------------------------------------- #

def test_registry_candidates_keep_scope_and_policy_documents_separate():
    candidates = load_registry_candidates()
    assert candidates
    with_scope = [c for c in candidates if c.scope_urls]
    assert with_scope, "the registry records scope pages separately"
    for candidate in with_scope:
        assert not set(candidate.policy_urls) & set(candidate.scope_urls)
        assert all(url.startswith("http") for url in candidate.documents)
    assert any(c.repos for c in candidates), "repositories are the workable scope"


def test_an_operator_file_is_read_and_deduplicated(tmp_path):
    path = tmp_path / "programs.json"
    path.write_text(json.dumps({"programs": [
        {"slug": "acme", "name": "Acme", "program_status": "ACTIVE",
         "policy_urls": ["https://acme.example/security"], "repos": ["Acme/Vault"]},
        {"slug": "acme", "name": "Acme again"},
        {"slug": "globex", "program_status": "ACTIVE"},
    ]}), encoding="utf-8")
    rows = load_file_candidates(path)
    assert [r.slug for r in rows] == ["acme", "acme", "globex"]
    merged = load_candidates(file=path)
    assert [c.slug for c in merged] == ["acme", "globex"]


# --------------------------------------------------------------------------- #
# Materialization: public HTTPS only, pinned and digested
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("repo", [
    "file:///etc", "ssh://git@github.com/Acme/Vault.git", "/etc", "../vault",
    "git@github.com:Acme/Vault.git",
])
def test_a_repository_that_is_not_public_https_is_refused(repo):
    def never(*args, **kwargs):  # pragma: no cover - must not be called
        raise AssertionError("git must not run for a refused repository")

    source = clone_read_only(repo, "/tmp/never-used", runner=never)
    assert not source.ok
    assert "repository" in source.error


def test_a_clone_is_pinned_to_the_commit_and_digested():
    head = "c" * 40

    def fake_git(args, cwd=None, timeout=600):
        if args[0] == "clone":
            dest = Path(args[-1])
            (dest / "src").mkdir(parents=True)
            (dest / "src" / "Vault.sol").write_text("contract Vault {}", encoding="utf-8")
            (dest / "README.md").write_text("# vault\n", encoding="utf-8")
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[0] == "rev-parse":
            return subprocess.CompletedProcess(args, 0, head + "\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        source = clone_read_only("Acme/Vault", Path(tmp) / "vault", runner=fake_git)
        assert source.ok, source.error
        assert source.commit == head
        assert source.files == 2
        assert source.digest == tree_digest(Path(tmp) / "vault")[0]
        assert source.command.startswith("git clone --depth 1")


def test_the_digest_is_stable_and_content_addressed(tmp_path):
    (tmp_path / "a.sol").write_text("contract A {}", encoding="utf-8")
    first = tree_digest(tmp_path)[0]
    (tmp_path / "b.sol").write_text("contract B {}", encoding="utf-8")
    second = tree_digest(tmp_path)[0]
    assert first != second
    (tmp_path / "b.sol").unlink()
    assert tree_digest(tmp_path)[0] == first


# --------------------------------------------------------------------------- #
# Work: plan, read the corpus, run the mission, stop at a determination
# --------------------------------------------------------------------------- #

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "solvency" / "Solvency.sol"


def _local_candidate(tmp_path, policy_path: Path) -> ProgramCandidate:
    return ProgramCandidate(
        slug="fixture", name="Fixture Program", platform="local",
        program_status="ACTIVE",
        policy_urls=(str(policy_path),),
        repos=("blackheart/fixture",),
    )


def test_a_recruited_run_reaches_a_determination_and_never_pays_a_source_only_witness(tmp_path):
    policy_path = tmp_path / "policy.txt"
    policy_path.write_text(
        POLICY.replace("https://github.com/Acme/Vault", "https://github.com/blackheart/fixture")
        .replace("https://github.com/Acme/Router", "https://github.com/blackheart/fixture")
        .replace("https://github.com/Acme/Frontend", "https://github.com/blackheart/other"),
        encoding="utf-8")
    candidate = _local_candidate(tmp_path, policy_path)

    from blackheart.recruit.materialize import MaterializedSource

    def fake_clone(repo, dest, **kwargs):
        return MaterializedSource(repo=repo, root=str(FIXTURE.parent), commit="d" * 40,
                                  digest="e" * 64, files=1)

    result = recruit_run(candidate, out_dir=tmp_path / "run", clone=fake_clone,
                         contract="VulnerableBank")
    assert result.decision.status == "READY", result.decision.reasons
    assert result.corpus["ready"] is True
    assert result.mission, result.notes
    assert result.mission["determination"] != "PAYABLE", result.mission
    assert result.mission["finding_status"] in {
        "CONFIRMED", "STRONGLY_SUPPORTED", "REPRODUCED", "LEADS_ONLY", ""}
    assert (tmp_path / "run" / "recruit.json").exists()
    assert (tmp_path / "run" / "RECRUIT.md").exists()
    payload = json.loads((tmp_path / "run" / "recruit.json").read_text())
    assert payload["decision"]["permission"] == "READ_ONLY_SOURCE_REVIEW"
    assert payload["source"]["commit"] == "d" * 40


def test_a_blocked_program_starts_no_work(tmp_path):
    candidate = _candidate(policy_urls=())
    result = recruit_run(candidate, out_dir=tmp_path / "run",
                         clone=lambda *a, **k: pytest.fail("clone must not run"),
                         mission_fn=lambda *a, **k: pytest.fail("mission must not run"))
    assert result.status == "BLOCKED_POLICY"
    assert not result.mission
    assert (tmp_path / "run" / "recruit.json").exists()


# --------------------------------------------------------------------------- #
# The CLI: one flag to list, one to decide, and an exit code that tells the truth
# --------------------------------------------------------------------------- #

def _programs_file(tmp_path) -> Path:
    policy = tmp_path / "policy.txt"
    policy.write_text(POLICY, encoding="utf-8")
    path = tmp_path / "programs.json"
    path.write_text(json.dumps({"programs": [
        {"slug": "acme", "name": "Acme", "program_status": "ACTIVE",
         "policy_urls": [str(policy)], "repos": ["Acme/Vault"]},
        {"slug": "nopolicy", "name": "No Policy", "program_status": "ACTIVE"},
    ]}), encoding="utf-8")
    return path


def test_the_cli_lists_programs_from_an_operator_file(tmp_path, capsys):
    from blackheart.cli import main

    path = _programs_file(tmp_path)
    assert main(["recruit", "list", "--file", str(path), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["slug"] for r in rows] == ["acme", "nopolicy"]
    assert rows[0]["repos"] == ["Acme/Vault"]


def test_the_cli_plans_a_program_and_exits_zero_when_it_is_workable(tmp_path, capsys):
    from blackheart.cli import main

    path = _programs_file(tmp_path)
    out = tmp_path / "plan"
    assert main(["recruit", "plan", "--file", str(path), "--slug", "acme",
                 "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "acme: READY (READ_ONLY_SOURCE_REVIEW)" in printed
    decision = json.loads((out / "decision.json").read_text())
    assert decision["ready"] is True
    assert decision["policy"]["verified"] is True


def test_the_cli_exits_two_when_the_policy_is_missing(tmp_path, capsys):
    from blackheart.cli import main

    path = _programs_file(tmp_path)
    assert main(["recruit", "plan", "--file", str(path), "--slug", "nopolicy"]) == 2
    assert "BLOCKED_POLICY" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# A policy that says there is nothing to work
# --------------------------------------------------------------------------- #

def test_a_policy_that_states_there_is_no_program_is_blocked():
    """Babylon's own policy says it has no bounty; the registry called it ACTIVE.

    A gate that reads the payout table but not the sentence "we don't have an
    official bug bounty program" sends an operator to clone a repository for a
    program that cannot pay.
    """
    facts = PolicyFacts(
        verified=True, url="https://acme.example/security", sha256="a" * 64,
        text=POLICY,
        no_program=True,
        no_program_evidence="though we don't have an official bug bounty program, "
                            "we generally offer rewards to security researchers",
        scope=["Acme/Vault"])
    decision = assess(_candidate(), facts)
    assert decision.status == "BLOCKED_POLICY"
    assert decision.permission == "NONE"
    assert any("no active program" in reason for reason in decision.reasons)


def test_a_policy_that_calls_its_code_legacy_is_blocked():
    """Zircuit's core policy: the published repositories are not in production."""
    facts = PolicyFacts(
        verified=True, url="https://acme.example/security", sha256="a" * 64,
        text=POLICY,
        no_program=True,
        no_program_evidence="this code is not used in production ... published for "
                            "legacy purposes only",
        scope=["Acme/Vault"])
    decision = assess(_candidate(), facts)
    assert decision.status == "BLOCKED_POLICY"
    assert any("not used in production" in reason for reason in decision.reasons)


def test_an_ordinary_policy_is_not_read_as_a_dead_program():
    text = ("Rewards: Critical up to $100,000. Scope: all smart contracts in "
            "the repository. Submit to security@acme.example.")
    assert no_program_statement(text) == (False, "")
