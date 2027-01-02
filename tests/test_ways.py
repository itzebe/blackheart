"""The universal discovery playbook: every way in, its verdict, and its limits."""

from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path

import pytest

from blackheart.cli import build_parser, main
from blackheart.ways import BY_KEY, TECHNIQUES, deep, discover, render, to_json, validate
from blackheart.ways.model import (
    APPLIED,
    BLIND,
    DELEGATED,
    INCOMPLETE,
    LEADS,
    NO_LEAD_IN_BOUND,
    NOT_APPLICABLE,
    SKIPPED,
    UNAVAILABLE,
)
from blackheart.ways.registry import DEEP_RUNNERS, RUNNERS
from blackheart.ways.model import Report, TechniqueRun, WayLead

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).parent.parent


def _choices() -> dict:
    for action in build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def _subcommands(parser) -> set[str]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return set(action.choices)
    for action in parser._actions:
        choices = getattr(action, "choices", None)
        if choices and not action.option_strings:
            return set(choices)
    return set()


def test_the_registry_validates():
    assert validate() == []


def test_every_delegated_command_is_a_registered_command():
    choices = _choices()
    delegated = [t for t in TECHNIQUES if t.executor == "delegated"]
    assert delegated
    for technique in delegated:
        parts = technique.command.split()
        assert parts[0] == "blackheart", technique.command
        assert parts[1] in choices, technique.command
        subs = _subcommands(choices[parts[1]])
        if subs:
            assert len(parts) > 2 and parts[2] in subs, technique.command


def test_no_remediation_is_part_of_the_playbook():
    banned = ("patch", "remediate", "repair", " hotfix", "fix(")
    for technique in TECHNIQUES:
        text = " ".join((technique.key, technique.name, technique.command)).lower()
        assert not any(word in text for word in banned), technique.key
    assert set(RUNNERS) <= {t.key for t in TECHNIQUES}
    assert set(DEEP_RUNNERS) <= {t.key for t in TECHNIQUES}


@pytest.mark.parametrize(
    "fixture,language",
    [
        ("solvency", "Solidity"),
        ("go_ledger", "Go"),
        ("aede_python", "Python"),
        ("aede_js", "JavaScript/TypeScript"),
        ("cairo_ledger", "Cairo"),
        ("rules", "Java"),
    ],
)
def test_every_language_gets_the_source_techniques(fixture, language):
    report = discover(str(FIXTURES / fixture))
    assert language in report.languages
    runs = report.by_technique()
    assert runs["rules"].status == APPLIED
    assert runs["chain-primitives"].status == APPLIED
    assert runs["clone-drift"].status == APPLIED


def test_a_solidity_tree_runs_the_solidity_ways_and_names_the_deep_ones():
    report = discover(str(FIXTURES / "solvency"))
    runs = report.by_technique()
    assert runs["siblings"].status == APPLIED
    assert runs["selector-clash"].status == APPLIED
    assert runs["model-search"].status == DELEGATED
    assert "blackheart pipeline" in runs["model-search"].reason
    assert runs["blindspot"].status == UNAVAILABLE
    assert runs["delta"].status in (DELEGATED, NOT_APPLICABLE)
    assert report.verdict == LEADS
    assert report.complete is True
    assert report.leads


def test_a_non_solidity_tree_marks_the_solidity_ways_not_applicable():
    report = discover(str(FIXTURES / "go_ledger"))
    runs = report.by_technique()
    assert runs["siblings"].status == NOT_APPLICABLE
    assert "Solidity" in runs["siblings"].reason


def test_an_empty_tree_is_blind_and_says_so(tmp_path):
    report = discover(str(tmp_path))
    assert report.verdict == BLIND
    assert report.complete is False
    assert all(run.status == NOT_APPLICABLE for run in report.runs)
    assert "no production source" in report.runs[0].reason


def test_a_closed_target_with_no_source_is_read_from_its_artifact(tmp_path):
    """A deployment bundle with no source is a target, not a blind tree."""
    import json
    import shutil

    artifact = FIXTURES / "closed_component" / "artifacts" / "OpenVault.sol" / "OpenVault.json"
    target = tmp_path / "out" / "OpenVault.sol"
    target.mkdir(parents=True)
    shutil.copy(artifact, target / "OpenVault.json")

    report = discover(str(tmp_path), deep=True, deep_budget_s=120)
    run = report.by_technique()["reverse"]
    assert run.status == APPLIED
    assert len(run.leads) == 1
    assert report.verdict == LEADS
    assert any("compiled runtime is the surface" in note for note in report.notes)

    named = discover(str(tmp_path))
    assert named.verdict == BLIND
    assert named.by_technique()["reverse"].status == DELEGATED
    assert any("--deep` is what runs" in note for note in named.notes)


def test_a_technique_that_raises_is_incomplete_not_clean(monkeypatch):
    def explode(root: str):
        raise RuntimeError("reader exploded")

    monkeypatch.setitem(RUNNERS, "rules", explode)
    report = discover(str(FIXTURES / "solvency"), techniques=(BY_KEY["rules"],))
    run = report.by_technique()["rules"]
    assert run.status == "ERROR"
    assert "reader exploded" in run.reason
    assert report.verdict == INCOMPLETE
    assert report.complete is False


def test_a_bounded_negative_is_not_a_clean_tree(tmp_path):
    (tmp_path / "plain.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    report = discover(str(tmp_path), only=("clone-drift",))
    assert report.verdict == NO_LEAD_IN_BOUND
    assert "NO_LEAD_IN_BOUND" in render(report)
    assert report.complete is True


def test_the_report_renders_and_serialises():
    report = discover(str(FIXTURES / "solvency"))
    text = render(report)
    assert "## Leads (questions, not findings)" in text
    assert report.digest[:16] in text
    data = json.loads(to_json(report))
    assert data["verdict"] == report.verdict
    assert data["lead_count"] == len(report.leads)
    assert data["runs"]


def test_the_digest_is_stable_and_tracks_the_leads():
    first = discover(str(FIXTURES / "solvency"))
    second = discover(str(FIXTURES / "solvency"))
    assert first.digest == second.digest
    other = discover(str(FIXTURES / "go_ledger"))
    assert other.digest != first.digest


def test_a_single_file_is_not_a_tree(tmp_path):
    path = tmp_path / "one.py"
    path.write_text("def f():\n    return 1\n", encoding="utf-8")
    report = discover(str(path))
    assert report.verdict == BLIND
    assert any("not a directory" in note for note in report.notes)


def test_the_cli_lists_every_technique(capsys):
    assert main(["ways", "--list"]) == 0
    out = capsys.readouterr().out
    for technique in TECHNIQUES:
        assert technique.key in out


def test_the_cli_exit_code_follows_the_verdict(tmp_path):
    assert main(["ways", str(FIXTURES / "solvency")]) == 0
    assert main(["ways", str(tmp_path)]) == 2


def test_without_deep_a_source_capable_technique_is_named_not_run():
    report = discover(FIXTURES / "proxy_trust", only=("formulate", "relations"))
    assert [run.status for run in report.runs] == [DELEGATED, DELEGATED]
    assert all("blackheart " in run.reason for run in report.runs)


def test_deep_runs_the_source_capable_techniques():
    keys = ("model-gaps", "formulate", "relations", "metamorphic")
    report = discover(FIXTURES / "proxy_trust", only=keys, deep=True,
                      deep_budget_s=120)
    statuses = {run.technique: run.status for run in report.runs}
    assert DELEGATED not in statuses.values()
    assert statuses["formulate"] == APPLIED
    assert statuses["model-gaps"] == APPLIED
    assert any(run.technique == "formulate" and run.leads for run in report.runs)


def test_a_deep_technique_the_budget_cannot_afford_is_skipped():
    report = discover(FIXTURES / "proxy_trust", only=("formulate", "relations"),
                      deep=True, deep_budget_s=-1)
    assert [run.status for run in report.runs] == [SKIPPED, SKIPPED]
    assert report.complete is False
    assert any("deep-budget" in note for note in report.notes)


def test_a_deep_runner_with_no_model_says_so():
    report = discover(FIXTURES / "rules", only=("metamorphic",), deep=True)
    run = report.runs[0]
    assert run.status == UNAVAILABLE
    assert "model" in run.reason


def test_the_deep_techniques_are_not_solidity_only():
    report = discover(FIXTURES / "aede_js", only=("formulate", "metamorphic"),
                      deep=True)
    assert [run.status for run in report.runs] == [APPLIED, APPLIED]
    assert any(run.technique == "formulate" and run.leads for run in report.runs)


def test_the_cli_takes_deep_and_contract():
    args = build_parser().parse_args(
        ["ways", "some/tree", "--deep", "--deep-budget", "5", "--contract", "Bank"]
    )
    assert args.deep is True
    assert args.deep_budget == 5
    assert args.contract == "Bank"


def test_the_cli_takes_since():
    args = build_parser().parse_args(["ways", "some/tree", "--since", "HEAD~3"])
    assert args.since == "HEAD~3"


def test_the_cli_takes_max_depth():
    args = build_parser().parse_args(["ways", "some/tree", "--max-depth", "4"])
    assert args.max_depth == 4
    assert build_parser().parse_args(["ways", "some/tree"]).max_depth == 2


def test_the_depth_knob_reaches_a_break_one_step_deeper():
    """The bound is real in both directions: depth 2 is a negative, depth 3 the
    witness. This is the one test that costs seconds, and it is the point."""
    shallow = discover(FIXTURES / "solvency", only=("model-search",), deep=True,
                       deep_budget_s=180, depth=2)
    assert shallow.runs[0].status == APPLIED
    assert shallow.runs[0].leads == ()
    assert "0 with a witness" in shallow.runs[0].reason

    deep = discover(FIXTURES / "solvency", only=("model-search",), deep=True,
                    deep_budget_s=180, depth=3)
    run = deep.runs[0]
    assert len(run.leads) == 1
    lead = run.leads[0]
    assert "VulnerableBank:solvency:balanceOf-SolvencyToken" in lead.title
    assert lead.evidence.endswith("attacker:VulnerableBank.withdraw")
    assert lead.category == "asset-theft"
    assert lead.severity == "critical"


# --- the certifier -----------------------------------------------------------


def test_the_certifier_finds_the_unguarded_writer_in_one_step():
    report = discover(FIXTURES / "proxy_trust", only=("model-search",),
                      deep=True, deep_budget_s=120)
    run = report.runs[0]
    assert run.status == APPLIED
    assert len(run.leads) == 1
    lead = run.leads[0]
    assert "UnguardedProxy:authorization:implementation" in lead.title
    assert lead.evidence == "attacker:UnguardedProxy.upgrade"
    assert lead.category == "access-control"
    assert "state-dedup" in run.reason


def test_the_certifier_keeps_one_lead_per_invariant():
    report = discover(FIXTURES / "roles", only=("model-search",), deep=True,
                      deep_budget_s=120)
    titles = [lead.title for lead in report.runs[0].leads]
    assert len(titles) == len(set(titles)) == 2
    assert all("grantRole" in lead.evidence for lead in report.runs[0].leads)


def test_the_certifier_with_no_model_is_unavailable_not_clean():
    report = discover(FIXTURES / "rules", only=("model-search",), deep=True)
    assert report.runs[0].status == UNAVAILABLE
    assert "model" in report.runs[0].reason


# --- the manipulation model --------------------------------------------------


def test_the_manipulation_model_prices_a_declared_venue():
    report = discover(REPO / "harnesses" / "erc4626" / "src",
                      only=("manipulation",), deep=True, deep_budget_s=120)
    run = report.runs[0]
    assert run.status == APPLIED
    assert run.leads
    assert run.leads[0].category == "accounting-manipulation"
    assert "erc4626" in run.leads[0].title
    assert "venue(s) modelled" in run.reason


def test_the_manipulation_model_on_a_tree_with_no_venue_is_not_applicable():
    report = discover(FIXTURES / "proxy_trust", only=("manipulation",),
                      deep=True, deep_budget_s=120)
    assert report.runs[0].status == NOT_APPLICABLE
    assert "no venue class matched" in report.runs[0].reason


def test_the_manipulation_model_does_not_read_a_build_directory_as_source():
    """A Foundry ``out/Foo.sol`` is a directory; the walker must not open it."""
    from blackheart.manipulation.model import contracts_from_source

    names = {surface.name for surface in contracts_from_source(FIXTURES / "closed_component")}
    assert names == {"Guard"}


# --- bytecode ----------------------------------------------------------------


def test_the_bytecode_technique_reads_a_closed_component():
    report = discover(FIXTURES / "closed_component", only=("reverse",),
                      deep=True, deep_budget_s=120)
    run = report.runs[0]
    assert run.status == APPLIED
    assert len(run.leads) == 1
    lead = run.leads[0]
    assert lead.title.startswith("unguarded-state-write")
    assert "OpenVault" in lead.location
    assert "2 closed component(s)" in run.reason


def test_a_bytecode_technique_with_no_artifact_names_the_remedy():
    report = discover(FIXTURES / "proxy_trust", only=("reverse",), deep=True)
    run = report.runs[0]
    assert run.status == UNAVAILABLE
    assert "compiled bytecode" in run.reason
    assert "deployments/" in run.reason
    # The runner's own reason names the directories and the command that reads
    # one runtime directly, for a caller that invokes it outside the playbook.
    direct = deep.reverse_ways(str(FIXTURES / "proxy_trust"))
    assert direct.status == UNAVAILABLE
    assert "no compiled runtime artifact" in direct.note
    assert "blackheart reverse --code" in direct.note


def test_an_artifact_whose_source_is_in_the_tree_is_not_reread_as_bytecode():
    """The model reads a declared contract; its bytecode would restate it."""
    report = discover(FIXTURES / "solc_input", only=("reverse",), deep=True)
    run = report.runs[0]
    assert run.status == NOT_APPLICABLE
    assert "the model reads them" in run.reason


# --- the delta ---------------------------------------------------------------


def test_the_delta_without_a_ref_says_what_it_needs():
    report = discover(FIXTURES / "proxy_trust", only=("delta",), deep=True)
    run = report.runs[0]
    assert run.status == NOT_APPLICABLE
    assert "--since" in run.reason


def test_the_delta_attributes_leads_to_the_changed_surface(tmp_path):
    import shutil
    import subprocess

    def _git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
            cwd=str(tmp_path), text=True,
        ).strip()

    for name in ("UnguardedProxy.sol", "GuardedProxy.sol"):
        shutil.copy(FIXTURES / "proxy_trust" / name, tmp_path / name)
    _git("init", "-q")
    _git("add", "-A")
    _git("commit", "-q", "-m", "one")
    touched = tmp_path / "UnguardedProxy.sol"
    touched.write_text(touched.read_text() + "\n// touched\n")

    report = discover(tmp_path, only=("rules", "chain-primitives", "delta"),
                      deep=True, deep_budget_s=120, since="HEAD")
    statuses = {run.technique: run.status for run in report.runs}
    assert statuses["delta"] == APPLIED
    assert "1 file(s)" in next(r.reason for r in report.runs if r.technique == "delta")
    on_delta = [lead for lead in report.leads if lead.delta]
    off_delta = [lead for lead in report.leads if not lead.delta]
    assert on_delta and off_delta
    assert all("UnguardedProxy.sol" in lead.location for lead in on_delta)
    assert any("sit on the changed surface" in note for note in report.notes)
    assert any(lead.to_dict()["delta"] is True for lead in report.leads)


# --- the budget is enforced inside a technique -------------------------------


def test_the_deep_budget_is_enforced_inside_a_technique(monkeypatch):
    import time

    from blackheart.ways import run as ways_run

    def _sleeps(root, contract="", *, seconds=0.0, since="", depth=2):
        time.sleep(5)
        raise AssertionError("the budget should have interrupted this")

    monkeypatch.setitem(ways_run.DEEP_RUNNERS, "model-gaps", _sleeps)
    report = discover(FIXTURES / "proxy_trust", only=("model-gaps",),
                      deep=True, deep_budget_s=0.2)
    run = report.runs[0]
    assert run.status == SKIPPED
    assert "expired inside this technique" in run.reason
    assert report.complete is False


def test_a_skipped_technique_is_retried_with_the_leftover_budget(monkeypatch):
    """The budget is a ceiling the run should use, not one it leaves idle."""
    import time as _time

    from blackheart.ways import run as ways_run
    from blackheart.ways.deep import AdapterResult

    def _fast(root, contract="", *, seconds=0.0, since="", depth=2):
        _time.sleep(0.05)
        return AdapterResult((), f"fast ({seconds:.1f}s)")

    def _slow(root, contract="", *, seconds=0.0, since="", depth=2):
        _time.sleep(1.5)
        return AdapterResult((), f"slow ran inside {seconds:.1f}s")

    for key, runner in (("model-gaps", _fast), ("relations", _slow),
                        ("metamorphic", _fast), ("manipulation", _fast)):
        monkeypatch.setitem(ways_run.DEEP_RUNNERS, key, runner)
    report = discover(FIXTURES / "proxy_trust",
                      only=("model-gaps", "relations", "metamorphic", "manipulation"),
                      deep=True, deep_budget_s=4.0)
    run = report.by_technique()["relations"]
    assert run.status == APPLIED
    assert "retried with the deep budget the other techniques left" in run.reason
    assert report.complete is True


def test_a_retry_that_still_does_not_fit_stays_skipped_and_says_so(monkeypatch):
    import time as _time

    from blackheart.ways import run as ways_run
    from blackheart.ways.deep import AdapterResult

    def _fast(root, contract="", *, seconds=0.0, since="", depth=2):
        return AdapterResult((), "fast")

    def _never(root, contract="", *, seconds=0.0, since="", depth=2):
        _time.sleep(30)
        return AdapterResult((), "unreachable")

    for key, runner in (("model-gaps", _fast), ("relations", _never),
                        ("metamorphic", _fast)):
        monkeypatch.setitem(ways_run.DEEP_RUNNERS, key, runner)
    report = discover(FIXTURES / "proxy_trust",
                      only=("model-gaps", "relations", "metamorphic"),
                      deep=True, deep_budget_s=6.0)
    run = report.by_technique()["relations"]
    assert run.status == SKIPPED
    assert "retried with the leftover budget and still needs more" in run.reason
    assert report.complete is False


def test_an_empty_tree_that_holds_a_symlink_says_so(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "Vault.sol").write_text("contract Vault { uint256 x; }\n")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "linked").symlink_to(outside, target_is_directory=True)
    report = discover(tree)
    assert report.verdict == BLIND
    assert any("symlinked directory" in note for note in report.notes)
    assert not any("symlinked" in note for note in discover(FIXTURES / "solvency").notes)


BLIND_SOURCE = """pragma solidity ^0.8.0;
contract A {
    mapping(uint256 => uint256) public d;
    function ok(uint256 x) external { d[x] = 1; }
    function g(uint256 v) external { assembly { sstore(0, v) } }
}
"""

# store 1 at slot 0 / store 0 at slot 0: the same program, one behaviour apart
TARGET_CODE = bytes.fromhex("600160005500")
CONTROL_CODE = bytes.fromhex("600060005500")


def _blind_tree(tmp_path):
    (tmp_path / "A.sol").write_text(BLIND_SOURCE, encoding="utf-8")
    return tmp_path


def test_the_blindspot_differential_runs_when_the_two_programs_are_supplied(tmp_path):
    tree = _blind_tree(tmp_path)
    report = discover(tree, only=("blindspot",), deep=True,
                      target_code=TARGET_CODE, control_code=CONTROL_CODE)
    run = report.by_technique()["blindspot"]
    assert run.status == APPLIED
    assert "DIVERGENCE" in run.reason
    assert len(run.leads) == 1                      # one lead per blind function
    assert "A.g" in run.leads[0].title


def test_without_the_two_programs_blindspot_names_the_remedy(tmp_path):
    tree = _blind_tree(tmp_path)
    report = discover(tree, only=("blindspot",), deep=True)
    run = report.by_technique()["blindspot"]
    assert run.status == UNAVAILABLE
    assert "--target-code" in run.reason
    assert "--target-code" in render(report)        # the operator sees it


def test_identical_programs_are_a_bounded_negative_not_a_clean_result(tmp_path):
    tree = _blind_tree(tmp_path)
    report = discover(tree, only=("blindspot",), deep=True,
                      target_code=TARGET_CODE, control_code=TARGET_CODE)
    run = report.by_technique()["blindspot"]
    assert run.status == APPLIED and not run.leads
    assert "not a clean result" in run.reason


def test_two_techniques_flagging_one_line_are_one_site():
    lead = WayLead(technique="rules", title="shape", category="access-control",
                   location="Vault.sol:12", evidence="e", question="q")
    second = dataclasses.replace(lead, technique="siblings")
    report = Report(root=".", runs=(
        TechniqueRun("rules", APPLIED, "", (lead,)),
        TechniqueRun("siblings", APPLIED, "", (second,)),
    ), verdict=LEADS, complete=True)
    assert len(report.leads) == 2 and report.sites == 1
    assert "1 distinct site)" in render(report)


def test_the_cli_refuses_a_runtime_program_it_cannot_read(tmp_path, capsys):
    tree = _blind_tree(tmp_path)
    code = main(["ways", str(tree), "--deep", "--only", "blindspot",
                 "--target-code", "not-hex", "--control-code", "6000"])
    assert code == 2
    assert "could not read bytecode" in capsys.readouterr().err


def test_the_cli_runs_the_blindspot_differential(tmp_path, capsys):
    tree = _blind_tree(tmp_path)
    code = main(["ways", str(tree), "--deep", "--only", "blindspot",
                 "--target-code", TARGET_CODE.hex(),
                 "--control-code", CONTROL_CODE.hex()])
    assert code == 0
    assert "DIVERGENCE" in capsys.readouterr().out


def test_the_lead_count_and_statuses_are_reported_per_technique():
    report = discover(FIXTURES / "proxy_trust",
                      only=("model-search", "reverse", "delta"), deep=True,
                      deep_budget_s=120)
    payload = json.loads(to_json(report))
    statuses = {run["technique"]: run["status"] for run in payload["runs"]}
    assert statuses == {"model-search": APPLIED, "reverse": UNAVAILABLE,
                        "delta": NOT_APPLICABLE}
    for run in payload["runs"]:
        for lead in run["leads"]:
            assert lead["delta"] is False


requires_compiler = pytest.mark.skipif(
    __import__("blackheart.ingest.compile", fromlist=["find_compiler"]).find_compiler()
    is None,
    reason="no Solidity compiler on this host; CI runs the compiled path",
)


@requires_compiler
def test_a_compiled_control_runs_the_blindspot_differential():
    """The layer compiles the target and the twin, so the operator need not.

    This closes the limit that the technique "cannot compile them": with
    ``--control-source`` the target tree and the patched twin are compiled under
    the same self-test authority every deep technique runs behind, and the
    missing cap behind an unmodelled function is a real divergence.
    """
    tree = FIXTURES / "blindspot_compiled"
    report = discover(tree, only=("blindspot",), deep=True,
                      control_source=str(tree / "guarded"))
    run = report.by_technique()["blindspot"]
    assert run.status == APPLIED
    assert len(run.leads) == 1                      # one lead per blind function
    assert "Vault.setFee" in run.leads[0].title
    assert "DIVERGENCE" in run.reason
    assert "compiled" in run.reason


@requires_compiler
def test_two_compiled_controls_that_both_expose_the_function_are_ambiguous():
    tree = FIXTURES / "blindspot_compiled"
    report = discover(tree, only=("blindspot",), deep=True,
                      control_source=str(tree / "ambiguous"))
    run = report.by_technique()["blindspot"]
    assert run.leads == ()                          # never a guess
    assert run.status == UNAVAILABLE
    assert "2 control contracts" in run.reason


@requires_compiler
def test_a_control_that_does_not_expose_the_function_is_named():
    tree = FIXTURES / "blindspot_compiled"
    report = discover(tree, only=("blindspot",), deep=True,
                      control_source=str(tree / "no_match"))
    run = report.by_technique()["blindspot"]
    assert run.leads == ()
    assert "no compiled control exposes setFee" in run.reason


@requires_compiler
def test_the_cli_compiles_the_control_rather_than_asking_for_bytecode(tmp_path, capsys):
    tree = FIXTURES / "blindspot_compiled"
    code = main(["ways", str(tree), "--deep", "--only", "blindspot",
                 "--control-source", str(tree / "guarded")])
    assert code == 0
    assert "DIVERGENCE" in capsys.readouterr().out


def test_the_backlog_reader_does_not_apply_to_a_tree_it_cannot_read():
    """`model-gaps` reads Solidity and Vyper, and must say so.

    On a Rust/Anchor tree it profiled nothing and `ways` recorded it as
    APPLIED with zero gaps -- "modelled 0/0 function(s)" beside a model-search
    witness. A technique that read nothing is not a technique that found
    nothing: the run has to name the reason.
    """
    report = discover(FIXTURES / "go_ledger", only=("model-gaps",), deep=True,
                      deep_budget_s=60)
    run = report.by_technique()["model-gaps"]
    assert run.status == NOT_APPLICABLE
    assert "Solidity" in run.reason and "Vyper" in run.reason
    assert not run.leads
