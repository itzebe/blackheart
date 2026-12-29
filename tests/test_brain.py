"""Acceptance bar for the brain: observe, decide, learn, invent.

The load-bearing claims are: a belief holds only what an engine observed; a
decision is priced with its sample size; an engine that cannot act is refused and
never invoked; the ledger makes the next run smarter; a tampered ledger is
detected; a positive outcome carries what it still needs; and invention proposes
a class without ever registering a model.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blackheart.brain import Belief, BeliefUnavailable, STATUSES, invent, think
from blackheart.brain.ledger import Outcome, OutcomeLedger
from blackheart.invariants.registry import TARGET_SPECS

FIXTURES = Path(__file__).parent / "fixtures"


def test_a_belief_holds_only_what_an_engine_observed() -> None:
    belief = Belief.observe(str(FIXTURES / "roles"))
    assert belief.operations >= 2
    assert belief.invariants, "the model derived invariants"
    assert belief.language == "solidity"
    assert belief.complete is True
    assert belief.signature and len(belief.signature) == 16
    # The signature is structural: two observations of the same tree agree.
    assert Belief.observe(str(FIXTURES / "roles")).signature == belief.signature


def test_a_tree_with_no_model_has_no_belief(tmp_path: Path) -> None:
    empty = tmp_path / "prose_only"
    empty.mkdir()
    (empty / "README.md").write_text("no code here\n", encoding="utf-8")
    with pytest.raises(BeliefUnavailable):
        Belief.observe(str(empty))


def test_a_model_with_no_invariant_is_exhausted_never_clean(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "registry_plain"),
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "EXHAUSTED"
    assert result.status in STATUSES
    assert result.outcomes == [], "no engine can falsify a property that does not exist"
    assert "invent" in result.next_action["command"]


def test_the_deliberation_prices_a_decision_with_its_sample_size(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=2,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    first = result.decisions[0]
    assert first.option == "certify", "the bounded-exhaustive engine leads on a fresh ledger"
    assert "expected value" in first.reason and "(n=0)" in first.reason
    # The price is re-derivable from the record, never trusted.
    assert first.ev == pytest.approx(first.posterior * first.stake - first.cost)


def test_a_witness_is_the_engines_word_and_says_what_it_still_needs(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=2,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "WITNESS"
    assert result.witness_option == "certify"
    assert result.outcomes[0]["verdict"] == "CERTIFIED"
    assert result.residual["kind"] == "NO_DEPLOYMENT", "a model witness is not live"
    assert "--poc" in result.next_action["command"]


def test_a_miss_is_a_bound_never_a_clean_target(tmp_path: Path) -> None:
    result = think(str(FIXTURES / "roles"), budget=1, depth=1,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"),
                   allow=("relations",))
    assert result.status in ("NO_WITNESS", "BUDGET")
    assert result.status not in ("CLEAN", "SAFE", "SECURE")
    assert result.residual and result.residual.get("kind")


def test_an_engine_that_cannot_act_is_refused_and_never_invoked(tmp_path: Path) -> None:
    # One operation: a multi-step engine has nothing to chain.
    result = think(str(FIXTURES / "registry_plain"), budget=3,
                   ledger=OutcomeLedger(tmp_path / "l.jsonl"),
                   allow=("plan", "metamorphic"))
    assert result.outcomes == [], "a refused engine must not be invoked"
    reasons = " ".join(d.reason for d in result.decisions)
    assert "refused" in reasons or result.status == "EXHAUSTED"


def test_the_ledger_makes_the_next_run_smarter(tmp_path: Path) -> None:
    ledger = OutcomeLedger(tmp_path / "l.jsonl")
    shape = Belief.observe(str(FIXTURES / "roles")).signature
    for _ in range(3):
        ledger.record(Outcome(shape, "relations", True, "LEAD"))
    posterior, n = ledger.posterior(shape, "relations", 0.30)
    assert n == 3 and posterior > 0.7, "three wins outrank the declared prior"
    result = think(str(FIXTURES / "roles"), budget=2, depth=2, ledger=ledger,
                   allow=("certify", "relations"))
    assert result.decisions[0].option == "relations", (
        "an engine that has paid on this shape is chosen first")
    assert result.decisions[0].n == 3


def test_a_tampered_ledger_is_detected(tmp_path: Path) -> None:
    ledger = OutcomeLedger(tmp_path / "l.jsonl")
    ledger.record(Outcome("shape", "certify", False, "NO_VIOLATION"))
    assert ledger.verify().get("ok") is True
    lines = (tmp_path / "l.jsonl").read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[0])
    row["content"]["found"] = True
    lines[0] = json.dumps(row)
    (tmp_path / "l.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert ledger.verify().get("ok") is False, "an edited outcome is not believed"


def test_invention_proposes_a_class_and_never_registers_it(tmp_path: Path) -> None:
    report = invent(str(FIXTURES / "brain" / "invent_target"), out=str(tmp_path / "scaffold"))
    (proposal,) = report.proposals
    assert proposal.construct == "inline-assembly" and proposal.count == 3
    assert proposal.blinds == ("*",), "an unreadable construct blinds every class"
    scaffold = Path(proposal.scaffold)
    assert scaffold.exists()
    text = scaffold.read_text(encoding="utf-8")
    assert "pytest.mark.skip" in text, "a proposal is a plan, not a model"
    assert "inline-assembly" not in TARGET_SPECS, "invention never registers a model"
    assert "not a claim that the target is safe" in invent(
        str(FIXTURES / "solvency")).note


def test_without_an_authority_the_brain_is_blocked_not_unrestricted(tmp_path: Path) -> None:
    from blackheart.toolchain.enforce import no_authority

    with no_authority():
        result = think(str(FIXTURES / "roles"), budget=1, depth=2,
                       ledger=OutcomeLedger(tmp_path / "l.jsonl"))
    assert result.status == "BLOCKED"
    assert result.outcomes == []
    assert "--compatibility" in result.next_action["command"]


def test_no_status_is_a_clean_target() -> None:
    assert "CLEAN" not in STATUSES and "SAFE" not in STATUSES
    assert set(STATUSES) == {"WITNESS", "CANDIDATE", "LEAD", "NO_WITNESS",
                             "BUDGET", "EXHAUSTED", "BLOCKED"}


def test_the_cli_runs_the_deliberation_and_reports_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from blackheart.cli import main

    ledger = str(tmp_path / "cli.jsonl")
    code = main(["brain", "think", "--source", str(FIXTURES / "roles"),
                 "--budget", "1", "--depth", "2", "--ledger", ledger])
    out = capsys.readouterr().out
    assert code == 0
    assert "status: WITNESS" in out and "decisions:" in out
    # `status` reads the same ledger the run just wrote, so it is not empty.
    assert main(["brain", "status", "--ledger", ledger, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["runs"] == 1 and summary["options"]["certify"]["found"] == 1
