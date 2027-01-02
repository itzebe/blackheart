"""The grounding gate: a claim is resolved against an artifact, never believed.

Each test pins one resolution rule and one failure direction. The point of the
suite is the failures: a fabricated citation must be refused, and an unverified
claim must never be reported as grounded.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blackheart import doctrine
from blackheart.evidence import EvidenceStore
from blackheart.findings import FindingRecord, FindingRepository
from blackheart.grounding import (
    CONTRADICTED,
    GROUNDED,
    UNGROUNDED,
    UNVERIFIABLE,
    Claim,
    GroundTruth,
    GroundingReport,
    audit_claim,
    audit_claims,
    audit_text,
    claims_from_text,
    confirm_with_grounding,
    ground_record,
    ground_reference,
    parse_claims,
    require_grounded,
)
from blackheart.grounding.resolve import GroundingError
from blackheart.product import COMMAND_GROUPS, grouped_names

SOURCE = """contract Vault {
    mapping(address => uint256) balances;
    function withdraw(uint256 amount) external {
        payable(msg.sender).transfer(amount);
    }
}
"""


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(SOURCE, encoding="utf-8")
    return tmp_path


def _audit(tree: Path, *claims: Claim) -> GroundingReport:
    return audit_claims(claims, root=str(tree))


# --------------------------------------------------------------------------- #
# Files, lines, symbols and quotes
# --------------------------------------------------------------------------- #

def test_a_file_line_holding_the_symbol_is_grounded(tree):
    report = _audit(tree, Claim(kind="file_line", path="src/Vault.sol", line=3,
                                symbol="withdraw"))
    assert report.status == GROUNDED
    assert report.exit_code == 0
    assert report.results[0].resolved["symbol_lines"] == [3]


def test_a_missing_file_is_ungrounded_not_softened(tree):
    report = _audit(tree, Claim(kind="file_line", path="src/Ghost.sol", line=1))
    assert report.status == UNGROUNDED
    assert report.exit_code == 2
    assert "does not exist" in report.results[0].detail


def test_a_line_past_the_end_is_contradicted(tree):
    report = _audit(tree, Claim(kind="file_line", path="src/Vault.sol", line=99))
    assert report.status == CONTRADICTED
    assert "past the end" in report.results[0].detail


def test_a_symbol_at_another_line_is_contradicted_and_names_the_real_line(tree):
    report = _audit(tree, Claim(kind="file_line", path="src/Vault.sol", line=6,
                                symbol="balances"))
    assert report.status == CONTRADICTED
    assert "line 2" in report.results[0].detail


def test_a_symbol_absent_from_the_cited_file_is_ungrounded(tree):
    report = _audit(tree, Claim(kind="symbol", path="src/Vault.sol", symbol="drain"))
    assert report.status == UNGROUNDED
    assert "does not appear" in report.results[0].detail


def test_a_fabricated_quote_is_contradicted(tree):
    report = _audit(tree, Claim(kind="quote", path="src/Vault.sol",
                                quote="balances[msg.sender] = 0;"))
    assert report.status == CONTRADICTED
    assert "does not appear" in report.results[0].detail


def test_a_verbatim_quote_is_grounded_across_line_breaks(tree):
    report = _audit(tree, Claim(
        kind="quote", path="src/Vault.sol",
        quote="function withdraw(uint256 amount) external { payable(msg.sender)"))
    assert report.status == GROUNDED
    assert report.results[0].resolved["quote_line"] == 3


def test_a_path_that_escapes_the_root_is_refused(tree):
    report = _audit(tree, Claim(kind="file", path="../../etc/passwd"))
    assert report.status == UNGROUNDED
    assert "escapes" in report.results[0].detail or "absolute" in report.results[0].detail


def test_a_directory_is_not_a_file(tree):
    report = _audit(tree, Claim(kind="file", path="src"))
    assert report.status == CONTRADICTED
    assert "directory" in report.results[0].detail


# --------------------------------------------------------------------------- #
# Registries: commands, engines, categories, classes, tests
# --------------------------------------------------------------------------- #

def test_a_registered_command_and_subcommand_are_grounded(tree):
    report = _audit(tree, Claim(kind="command", name="benchmark", sub="fetch"),
                    Claim(kind="command", name="ground"),
                    Claim(kind="engine", name="semgrep"),
                    Claim(kind="category", name="callback-reentrancy"))
    assert report.status == GROUNDED
    assert {r.status for r in report.results} == {GROUNDED}


def test_an_invented_command_or_subcommand_is_ungrounded(tree):
    report = _audit(tree, Claim(kind="command", name="grounding"),
                    Claim(kind="command", name="benchmark", sub="teleport"))
    assert report.status == UNGROUNDED
    details = " ".join(r.detail for r in report.results)
    assert "not registered" in details


def test_an_unknown_engine_or_category_is_ungrounded(tree):
    report = _audit(tree, Claim(kind="engine", name="oracle-of-delphi"),
                    Claim(kind="category", name="vibes"))
    assert report.status == UNGROUNDED


def test_a_real_test_exists_and_a_ghost_one_does_not(tree):
    (tree / "tests").mkdir()
    (tree / "tests" / "test_sample.py").write_text(
        "def test_a_real_test():\n    assert True\n", encoding="utf-8")
    truth = GroundTruth(tree)
    assert audit_claim(Claim(kind="test", name="test_a_real_test"), truth).status == GROUNDED
    ghost = audit_claim(Claim(kind="test", name="test_a_ghost"), truth)
    assert ghost.status == UNGROUNDED


# --------------------------------------------------------------------------- #
# Status words: the overclaim rule
# --------------------------------------------------------------------------- #

def test_an_allowed_status_word_is_grounded(tree):
    report = _audit(tree, Claim(kind="verdict", name="NO_VIOLATION"))
    assert report.status == GROUNDED


def test_a_word_the_code_never_emits_is_ungrounded(tree):
    report = _audit(tree, Claim(kind="verdict", name="TOTALLY_PWNED"))
    assert report.status == UNGROUNDED


def test_safe_or_secure_is_contradicted_by_the_doctrine(tree):
    for word in ("SAFE", "SECURE", "VULNERABILITY_FREE"):
        report = _audit(tree, Claim(kind="verdict", name=word))
        assert report.status == CONTRADICTED, word
        assert "doctrine forbids" in report.results[0].detail


def test_clean_needs_a_named_producer(tree):
    bare = _audit(tree, Claim(kind="verdict", name="CLEAN"))
    assert bare.status == CONTRADICTED
    assert "name the command" in bare.results[0].detail

    produced = _audit(tree, Claim(kind="verdict", name="CLEAN", sub="differential-fuzz"))
    assert produced.status == GROUNDED

    invented = _audit(tree, Claim(kind="verdict", name="CLEAN", sub="my-vibes"))
    assert invented.status == UNGROUNDED


def test_a_prose_conclusion_that_asserts_safety_is_contradicted(tree):
    report = _audit(tree, Claim(kind="conclusion", text="the target is safe"))
    assert report.status == CONTRADICTED
    neutral = _audit(tree, Claim(kind="conclusion",
                                 text="the withdraw path pays before it debits"))
    assert neutral.status == "PARTIAL"
    assert neutral.results[0].status == UNVERIFIABLE


# --------------------------------------------------------------------------- #
# Numbers and URLs need their artifact
# --------------------------------------------------------------------------- #

def test_a_number_without_its_artifact_is_unverifiable(tree):
    report = _audit(tree, Claim(kind="metric", text="7543 passed"))
    assert report.status == "PARTIAL"
    assert report.results[0].status == UNVERIFIABLE


def test_a_number_that_disagrees_with_its_log_is_contradicted(tree):
    (tree / "suite.log").write_text("7541 passed, 2 failed\n", encoding="utf-8")
    wrong = _audit(tree, Claim(kind="metric", text="7543 passed", artifact="suite.log"))
    assert wrong.status == CONTRADICTED
    right = _audit(tree, Claim(kind="metric", text="7541 passed", artifact="suite.log"))
    assert right.status == GROUNDED


def test_a_url_is_grounded_only_by_a_stored_snapshot(tree):
    bare = _audit(tree, Claim(kind="url", name="https://example.test/policy"))
    assert bare.results[0].status == UNVERIFIABLE
    (tree / "policy.html").write_text("<p>https://example.test/policy</p>",
                                      encoding="utf-8")
    stored = _audit(tree, Claim(kind="url", name="https://example.test/policy",
                                artifact="policy.html"))
    assert stored.status == GROUNDED


# --------------------------------------------------------------------------- #
# Documents, parsing and the aggregate report
# --------------------------------------------------------------------------- #

def test_a_claims_document_must_carry_claims(tree):
    claims, errors = parse_claims({"not_claims": []})
    assert claims == [] and errors
    claims, errors = parse_claims({"claims": []})
    assert claims == [] and "empty" in errors[0]
    claims, errors = parse_claims({"claims": [{"kind": "file",
                                               "path": "src/Vault.sol"}]})
    assert errors == [] and claims[0].path == "src/Vault.sol"


def test_text_audit_extracts_citations_and_commands_only(tree):
    text = ("See `src/Vault.sol:3` and run `blackheart ground docs/GROUNDING.md`.\n"
            "It returned 42 findings at https://example.test:8443 and 10:30.\n")
    claims = claims_from_text(text)
    kinds = sorted({c.kind for c in claims})
    assert kinds == ["command", "file_line"]
    citation = [c for c in claims if c.kind == "file_line"][0]
    assert (citation.path, citation.line) == ("src/Vault.sol", 3)
    assert not any("example.test" in c.path for c in claims)


def test_a_document_with_no_reference_cannot_be_grounded(tree):
    report = audit_text("Everything is fine.\n", root=str(tree))
    assert report.status == "EMPTY"
    assert report.exit_code == 2
    assert report.document_errors


def test_a_document_with_a_real_reference_grounds(tree):
    report = audit_text("The withdraw guard is at `src/Vault.sol:3`.\n", root=str(tree))
    assert report.status == GROUNDED


def test_report_status_and_exit_codes_are_fail_closed(tree):
    grounded = _audit(tree, Claim(kind="file", path="src/Vault.sol"))
    assert (grounded.status, grounded.exit_code) == (GROUNDED, 0)
    partial = _audit(tree, Claim(kind="conclusion", text="a neutral statement"))
    assert (partial.status, partial.exit_code) == ("PARTIAL", 1)
    for claim in (Claim(kind="file", path="src/Ghost.sol"),
                  Claim(kind="quote", path="src/Vault.sol", quote="no such code")):
        bad = _audit(tree, claim)
        assert bad.exit_code == 2


def test_require_grounded_refuses_and_names_the_failure(tree):
    report = _audit(tree, Claim(kind="symbol", path="src/Vault.sol", symbol="drain"))
    with pytest.raises(GroundingError) as excinfo:
        require_grounded(report)
    assert "drain" in str(excinfo.value)
    require_grounded(_audit(tree, Claim(kind="file", path="src/Vault.sol")))


def test_an_unknown_claim_kind_is_ungrounded(tree):
    report = _audit(tree, Claim(kind="telepathy", name="x"))
    assert report.status == UNGROUNDED


def test_a_claim_missing_its_required_field_is_ungrounded(tree):
    report = _audit(tree, Claim(kind="symbol", path="src/Vault.sol"))
    assert report.status == UNGROUNDED
    assert "missing required" in report.results[0].detail


# --------------------------------------------------------------------------- #
# The model-author reference helper, used by the review paths
# --------------------------------------------------------------------------- #

def test_ground_reference_accepts_only_what_is_in_the_supplied_text():
    assert ground_reference(SOURCE, path="V.sol", symbol="withdraw", line=3)[0]
    assert ground_reference(SOURCE, path="V.sol", quote="payable(msg.sender)")[0]
    ok, reason = ground_reference(SOURCE, path="V.sol", symbol="drain")
    assert not ok and "does not appear" in reason
    ok, reason = ground_reference(SOURCE, path="V.sol", quote="balances[x] = 0")
    assert not ok and "verbatim" in reason
    ok, reason = ground_reference("", path="V.sol", symbol="withdraw")
    assert not ok and "no content" in reason


# --------------------------------------------------------------------------- #
# Finding records: a fabricated citation may not reach CONFIRMED
# --------------------------------------------------------------------------- #

def _record(tmp_path: Path, **overrides) -> tuple[FindingRepository, FindingRecord]:
    repo = FindingRepository(tmp_path / "findings")
    base = dict(
        finding_id="F-1", title="withdraw pays twice", target="Vault",
        root_cause_file="src/Vault.sol", root_cause_location="src/Vault.sol:3",
        vulnerable_implementation="payable(msg.sender).transfer(amount);",
        source_refs=["src/Vault.sol:3"], evidence_ids=["ev-unknown"],
    )
    base.update(overrides)
    record = FindingRecord(**base)
    repo.save(record)
    return repo, record


def test_a_record_citing_a_missing_file_is_ungrounded(tree):
    repo, record = _record(tree, root_cause_file="src/Ghost.sol")
    report = ground_record(record, root=str(tree), evidence_root=str(tree / "evidence"))
    assert report.status in (UNGROUNDED,)
    assert any("Ghost.sol" in r.detail for r in report.results)


def test_a_record_quoting_code_the_file_does_not_contain_is_contradicted(tree):
    repo, record = _record(tree, vulnerable_implementation="balances[msg.sender] = 0;")
    report = ground_record(record, root=str(tree), evidence_root=str(tree / "evidence"))
    assert report.status == CONTRADICTED


def test_a_record_citing_evidence_outside_the_store_is_ungrounded(tree):
    store = EvidenceStore(tree / "evidence")
    evidence = store.put_bytes(b"logs\n", kind="log", description="run")
    _, fabricated = _record(tree)
    report = ground_record(fabricated, root=str(tree), evidence_root=str(tree / "evidence"))
    assert report.status == UNGROUNDED
    _, real = _record(tree, evidence_ids=[evidence.evidence_id])
    report = ground_record(real, root=str(tree), evidence_root=str(tree / "evidence"))
    assert report.status == GROUNDED


def test_a_fully_grounded_record_can_be_confirmed_and_an_unsourced_one_cannot(tree):
    store = EvidenceStore(tree / "evidence")
    evidence = store.put_bytes(b"logs\n", kind="log", description="run")
    repo, record = _record(
        tree, evidence_ids=[evidence.evidence_id],
        verification_result="reproduced on the guarded twin",
        reviewer="independent-verifier",
        deployment_status="SOURCE_ONLY", source_only_authorized=True,
        source_only_policy="program policy section 4",
    )
    ok, reason = confirm_with_grounding(
        repo, record.finding_id, root=str(tree),
        evidence_root=str(tree / "evidence"),
        evidence_exists=lambda eid: store.get(eid) is not None)
    assert ok, reason
    assert repo.get(record.finding_id).is_confirmed()

    repo2, bare = _record(tree, root_cause_file="", root_cause_location="",
                          vulnerable_implementation="", source_refs=[],
                          evidence_ids=[evidence.evidence_id],
                          verification_result="reproduced",
                          reviewer="independent-verifier",
                          deployment_status="SOURCE_ONLY", source_only_authorized=True,
                          source_only_policy="program policy section 4")
    ok, reason = confirm_with_grounding(
        repo2, bare.finding_id, root=str(tree),
        evidence_root=str(tree / "evidence"),
        evidence_exists=lambda eid: store.get(eid) is not None)
    assert not ok and "grounding refused" in reason
    assert not repo2.get(bare.finding_id).is_confirmed()


# --------------------------------------------------------------------------- #
# The command, the doctrine and the guide
# --------------------------------------------------------------------------- #

def test_the_command_is_registered_and_guided(tree, capsys):
    from blackheart.cli import main

    assert "ground" in grouped_names()
    good = tree / "good.json"
    good.write_text(json.dumps({"claims": [
        {"kind": "file_line", "path": "src/Vault.sol", "line": 3, "symbol": "withdraw"},
    ]}), encoding="utf-8")
    assert main(["ground", str(good), "--root", str(tree)]) == 0
    out = capsys.readouterr().out
    assert "GROUNDING: GROUNDED" in out

    bad = tree / "bad.json"
    bad.write_text(json.dumps({"claims": [
        {"kind": "quote", "path": "src/Vault.sol", "quote": "invented code"},
    ]}), encoding="utf-8")
    assert main(["ground", str(bad), "--root", str(tree)]) == 2
    assert "CONTRADICTED" in capsys.readouterr().out


def test_the_cli_renders_json_and_refuses_an_unreadable_document(tree, capsys):
    from blackheart.cli import main

    claims = tree / "claims.json"
    claims.write_text(json.dumps([{"kind": "engine", "name": "semgrep"}]),
                      encoding="utf-8")
    assert main(["ground", str(claims), "--root", str(tree), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["counts"][GROUNDED] == 1
    broken = tree / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert main(["ground", str(broken), "--root", str(tree)]) == 2


def test_the_cli_audits_a_finding_record(tree, capsys):
    from blackheart.cli import main

    store = EvidenceStore(tree / "evidence")
    evidence = store.put_bytes(b"logs\n", kind="log", description="run")
    repo, record = _record(tree, evidence_ids=[evidence.evidence_id])
    assert main(["ground", "--record", record.finding_id,
                 "--root", str(tree), "--findings-root", str(tree / "findings"),
                 "--evidence-root", str(tree / "evidence")]) == 0
    assert "GROUNDING: GROUNDED" in capsys.readouterr().out

    _, fabricated = _record(tree, finding_id="F-2",
                            vulnerable_implementation="balances[msg.sender] = 0;",
                            evidence_ids=[evidence.evidence_id])
    assert main(["ground", "--record", fabricated.finding_id,
                 "--root", str(tree), "--findings-root", str(tree / "findings"),
                 "--evidence-root", str(tree / "evidence")]) == 2


def test_the_doctrine_carries_the_grounding_rule():
    assert "artifact" in doctrine.GROUNDING_DOCTRINE
    assert doctrine.doctrine_dict()["grounding_doctrine"] == doctrine.GROUNDING_DOCTRINE
    assert doctrine.doctrine_dict()["grounding_claim_kinds"]
    assert "ground every claim" in doctrine.doctrine_prompt_block().lower()
    assert "## A claim is grounded in an artifact" in doctrine.doctrine_document()


def test_every_grouped_command_exists_in_the_parser():
    truth = GroundTruth(".")
    choices = truth.command_choices()
    for name in grouped_names():
        assert name in choices, name
    for names in COMMAND_GROUPS.values():
        assert names


def test_the_repository_agent_docs_are_grounded(repo_root):
    """The docs an agent is told to trust must not cite what does not exist."""
    # `sound`, not `ok`: a citation the author declared `external:<path>` is
    # counted and printed, and failing on it would teach the operator to ignore
    # the gate. A false path or a wrong line still fails.
    for name in ("README.md", "AGENTS.md", "docs/GROUNDING.md"):
        text = (repo_root / name).read_text(encoding="utf-8")
        report = audit_text(text, root=str(repo_root))
        assert report.sound, (name, report.render())


def test_a_stated_but_unparseable_line_is_ungrounded_not_ignored(tree):
    claims, errors = parse_claims({"claims": [
        {"kind": "file_line", "path": "src/Vault.sol", "line": "three"}]})
    assert errors == []
    report = audit_claims(claims, root=str(tree))
    assert report.status == UNGROUNDED
    assert "not an integer" in report.results[0].detail


def test_a_malformed_entry_alongside_a_good_one_makes_the_document_ungrounded(tree):
    claims, errors = parse_claims({"claims": [
        {"kind": "file", "path": "src/Vault.sol"},
        "not a claim"]})
    report = audit_claims(claims, root=str(tree))
    report.document_errors.extend(errors)
    assert report.status == UNGROUNDED
    assert report.exit_code == 2


def test_an_option_choice_is_not_a_subcommand(tree):
    """`blackheart ingest path` is right: --language's choices are not subcommands."""
    claims = claims_from_text("`blackheart ingest path`")
    assert [(c.name, c.sub) for c in claims] == [("ingest", "path")]
    report = audit_claims(claims, root=str(tree))
    assert report.ok, report.render()


def test_a_prose_sentence_is_not_a_command_reference(tree):
    text = "`blackheart scoreboard` reads two ledgers,\n" \
           "blackheart scoreboard reads two real ledgers and reports the funnel\n"
    claims = claims_from_text(text)
    assert [(c.name, c.sub) for c in claims] == [("scoreboard", "")]
    assert audit_claims(claims, root=str(tree)).ok


def test_a_fenced_block_does_not_glue_one_invocation_into_the_next(tree):
    block = "```bash\nblackheart scoreboard\nblackheart scoreboard verify\n```\n"
    claims = claims_from_text(block)
    assert [(c.name, c.sub) for c in claims] == [
        ("scoreboard", ""), ("scoreboard", "verify")]
    assert audit_claims(claims, root=str(tree)).ok


def test_a_fenced_block_with_a_misquoted_subcommand_is_refused(tree):
    claims = claims_from_text("```bash\nblackheart benchmark teleport\n```\n")
    report = audit_claims(claims, root=str(tree))
    assert report.status == UNGROUNDED
    assert "not a registered subcommand" in report.results[0].detail


# -- how the repository writes a path -------------------------------------- #

def test_a_module_path_without_the_package_prefix_resolves(repo_root):
    """The docs write `ingest/synthesize.py`; the file is `blackheart/ingest/...`."""
    report = audit_text("The model lives in `ingest/synthesize.py`.", root=str(repo_root))
    assert report.ok, report.render()
    (claim,) = report.results
    assert claim.claim.kind == "file"
    assert claim.resolved["as_written"] == "ingest/synthesize.py"
    assert claim.resolved["path"] == "blackheart/ingest/synthesize.py"


def test_a_fixture_is_cited_by_its_own_relative_path(repo_root):
    report = audit_text("The fixture is `aede_js/vulnerable_token.js`.", root=str(repo_root))
    assert report.ok, report.render()
    assert report.results[0].resolved["path"] == "tests/fixtures/aede_js/vulnerable_token.js"


def test_a_readme_cites_its_own_files_relative_to_itself():
    """A harness README writes `test/Fork.t.sol`; that is inside the harness."""
    root = Path(__file__).resolve().parent.parent
    report = audit_text("The fork test is `test/Fork.t.sol`.",
                        root=str(root),
                        document="harnesses/adversarial/README.md")
    assert report.ok, report.render()
    assert report.results[0].resolved["path"] == "harnesses/adversarial/test/Fork.t.sol"


def test_a_document_relative_path_that_does_not_exist_is_still_ungrounded():
    root = Path(__file__).resolve().parent.parent
    report = audit_text("`test/NoSuchTest.t.sol` proves it.",
                        root=str(root),
                        document="harnesses/adversarial/README.md")
    assert not report.ok
    assert report.results[0].status == "UNGROUNDED"


def test_a_dot_directory_written_without_its_dot_resolves(repo_root):
    """The docs write `github/workflows/ci.yml`; the directory is `.github`."""
    report = audit_text("CI lives in `github/workflows/ci.yml`.", root=str(repo_root))
    assert report.ok, report.render()
    assert report.results[0].resolved["path"] == ".github/workflows/ci.yml"


def test_a_backticked_path_that_names_nothing_is_ungrounded(repo_root):
    """The hole this rule closes: a doc could cite a module that does not exist."""
    report = audit_text("The reader is in `ingest/no_such_reader.py`.", root=str(repo_root))
    assert report.status == UNGROUNDED, report.render()
    assert "does not exist" in report.results[0].detail


def test_the_external_marker_is_unverifiable_never_grounded(repo_root):
    """A target's own file cannot be checked here, and saying so is not a pass."""
    report = audit_text(
        "In the scanned node, `external:wire/msgblock.go:238` decodes the block.",
        root=str(repo_root))
    (claim,) = report.results
    assert claim.status == UNVERIFIABLE
    assert report.status == "PARTIAL"
    assert "external tree" in claim.detail


def test_a_git_ignored_store_path_is_unverifiable_with_its_reason(repo_root):
    report = audit_text("The diff is at `research/private/watch/diff.md`.",
                        root=str(repo_root))
    (claim,) = report.results
    assert claim.status == UNVERIFIABLE
    assert "git-ignored" in claim.detail


def test_a_fenced_block_is_quoted_data_not_a_citation(repo_root):
    """A tool's own output is recorded verbatim; editing it would falsify it."""
    text = ("The run printed:\n\n"
            "```\nslither reentrancy high contracts/Bank.sol:6\n```\n")
    report = audit_text(text, root=str(repo_root))
    assert report.status == "EMPTY", report.render()


def test_an_indented_fence_is_still_a_fence(repo_root):
    """A block nested in a numbered list is a fence too, not prose."""
    text = ("1. The normalised finding -\n"
            "   ```\n"
            "   flows: [['app.py:10', 'app.py:17']]\n"
            "   ```\n")
    report = audit_text(text, root=str(repo_root))
    assert report.status == "EMPTY", report.render()


def test_every_markdown_document_cites_only_what_exists(repo_root):
    """The whole corpus, not three files: no document may cite an absent path.

    ``UNVERIFIABLE`` is allowed and is the honest answer for a citation of an
    external tree or a local store; it is reported as ``PARTIAL`` and is never a
    pass. ``EMPTY`` is refused because a document with no reference cannot be
    grounded at all.
    """
    documents = sorted(repo_root.glob("*.md")) + sorted((repo_root / "docs").rglob("*.md"))
    assert len(documents) > 100
    failures: list[str] = []
    for path in documents:
        report = audit_text(path.read_text(encoding="utf-8", errors="replace"),
                            root=str(repo_root))
        if report.status in (UNGROUNDED, CONTRADICTED, "EMPTY"):
            failures.append(f"{path.relative_to(repo_root)}: {report.verdict_line()}")
            for result in report.failures():
                failures.append(f"    {result.status} {result.claim.kind} "
                                f"{result.claim.path or result.claim.name} :: {result.detail}")
    assert not failures, "\n".join(failures)


def test_the_instruction_surface_cites_only_what_exists(repo_root):
    """The skills, agents and harness READMEs are instructions: they must not lie.

    A prompt file often carries no citation at all, so ``EMPTY`` is counted and
    not failed here -- unlike a `docs/` document, whose whole job is to describe
    the repository. A citation that names a path which does not exist fails.
    """
    documents = (
        sorted((repo_root / "skills").rglob("*.md"))
        + sorted((repo_root / "agents").glob("*.md"))
        + sorted((repo_root / "harnesses").glob("*/README.md"))
        + sorted((repo_root / "report").rglob("*.md"))
    )
    assert len(documents) > 50
    failures: list[str] = []
    cited = 0
    for path in documents:
        document = str(path.relative_to(repo_root))
        report = audit_text(path.read_text(encoding="utf-8", errors="replace"),
                            root=str(repo_root), document=document)
        if report.results:
            cited += 1
        if report.status in (UNGROUNDED, CONTRADICTED):
            failures.append(f"{document}: {report.verdict_line()}")
            for result in report.failures():
                failures.append(f"    {result.status} {result.claim.kind} "
                                f"{result.claim.path or result.claim.name} :: {result.detail}")
    assert not failures, "\n".join(failures)
    assert cited > 30, f"only {cited} of {len(documents)} documents cited anything"


def test_a_declared_external_citation_is_counted_and_a_false_one_still_fails(tree):
    """The docs gate must not confuse "could not check" with "is not there"."""
    declared = audit_text("The claim is `external:src/Nowhere.sol:3` in that tree.\n",
                          root=str(tree))
    assert declared.sound, "an honest external citation is not a false claim"
    assert declared.counts[UNVERIFIABLE] == 1, "and it is still counted"
    assert not declared.ok, "it is not a full verification either"

    invented = audit_text("The claim is `src/Nowhere.sol:3` in that tree.\n",
                          root=str(tree))
    assert not invented.sound, "a path that should exist and does not is a failure"
    assert invented.counts[UNGROUNDED] == 1
