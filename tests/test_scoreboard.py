"""The honest scoreboard: real ledgers, zero denominators rendered as em dash."""

import json

from blackheart.bounty import BountyLedger, Evaluation, Outcome
from blackheart.cli import main
from blackheart.scoreboard import Scoreboard, render_scoreboard


def test_empty_ledgers_are_honest(tmp_path):
    funnel = Scoreboard(tmp_path / "score").funnel(
        bounty_dir=str(tmp_path / "bounty"))
    assert funnel["candidate_total"] == 0
    assert funnel["submitted"] == 0
    assert funnel["paid_amount"] == 0.0
    assert all(rate is None for rate in funnel["rates"].values())
    assert any("no external outcomes" in note for note in funnel["notes"])
    text = render_scoreboard(funnel)
    assert "no evaluations recorded" in text
    assert "—" in text
    assert "0.0%" not in text


def test_record_and_funnel(tmp_path):
    board = Scoreboard(tmp_path / "score")
    board.record("F1", "Acme", "SUBMITTED")
    board.record("F1", "Acme", "ACCEPTED")
    board.record("F1", "Acme", "PAID", amount=2000)
    funnel = board.funnel(bounty_dir=str(tmp_path / "bounty"))
    assert (funnel["submitted"], funnel["accepted"], funnel["paid"]) == (1, 1, 1)
    assert funnel["paid_amount"] == 2000.0
    assert funnel["rates"]["accepted_per_submitted"] == 1.0
    assert funnel["rates"]["submitted_per_payable"] is None


def test_a_zero_denominator_is_none_not_zero(tmp_path):
    board = Scoreboard(tmp_path / "score")
    board.record("F1", "Acme", "SUBMITTED")
    funnel = board.funnel(bounty_dir=str(tmp_path / "bounty"))
    assert funnel["rates"]["accepted_per_submitted"] == 0.0  # 0 of 1 is a real 0
    assert funnel["rates"]["paid_per_accepted"] is None     # 0 of 0 is not 0%
    assert "—" in render_scoreboard(funnel)


def test_unknown_event_is_refused(tmp_path):
    board = Scoreboard(tmp_path / "score")
    try:
        board.record("F1", "Acme", "MADE_UP")
    except ValueError as exc:
        assert "unknown outcome event" in str(exc)
    else:
        raise AssertionError("an unknown event must be refused")


def test_candidate_counts_come_from_the_bounty_ledger(tmp_path):
    ledger = BountyLedger(tmp_path / "bounty")
    ledger.record(Evaluation(finding_id="F1", program="Acme",
                             outcome=Outcome.VALID_AND_PAYABLE))
    ledger.record(Evaluation(finding_id="F2", program="Acme",
                             outcome=Outcome.VALID_BUT_NOT_PAYABLE))
    funnel = Scoreboard(tmp_path / "score").funnel(
        bounty_dir=str(tmp_path / "bounty"))
    assert funnel["candidate_total"] == 2
    assert funnel["payable"] == 1
    assert funnel["candidates"][Outcome.VALID_BUT_NOT_PAYABLE] == 1


def test_latest_evaluation_wins(tmp_path):
    ledger = BountyLedger(tmp_path / "bounty")
    ledger.record(Evaluation(finding_id="F1", program="Acme",
                             outcome=Outcome.VALID_BUT_NOT_PAYABLE,
                             policy_sha256="a" * 64,
                             evaluated_at="2026-01-01T00:00:00+00:00"))
    ledger.record(Evaluation(finding_id="F1", program="Acme",
                             outcome=Outcome.VALID_AND_PAYABLE,
                             policy_sha256="b" * 64,
                             evaluated_at="2026-02-01T00:00:00+00:00"))
    funnel = Scoreboard(tmp_path / "score").funnel(
        bounty_dir=str(tmp_path / "bounty"))
    assert funnel["candidate_total"] == 1
    assert funnel["candidates"][Outcome.VALID_AND_PAYABLE] == 1


def test_verify_detects_a_hand_edit(tmp_path):
    board = Scoreboard(tmp_path / "score")
    board.record("F1", "Acme", "SUBMITTED")
    assert board.verify()["ok"] is True
    path = board.path
    path.write_text(path.read_text().replace('"SUBMITTED"', '"PAID"'))
    assert board.verify()["ok"] is False


def test_cli_show_and_record(tmp_path, capsys):
    root = str(tmp_path / "score")
    assert main(["scoreboard", "--root", root, "--bounty", str(tmp_path / "b"),
                 "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["candidate_total"] == 0

    assert main(["scoreboard", "--root", root, "record", "--finding", "F1",
                 "--program", "Acme", "--event", "SUBMITTED"]) == 0
    capsys.readouterr()

    assert main(["scoreboard", "--root", root, "--bounty", str(tmp_path / "b"),
                 "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["submitted"] == 1

    assert main(["scoreboard", "--root", root, "verify"]) == 0


def test_a_submission_rejected_by_the_gate_is_not_counted(tmp_path):
    from blackheart.bounty.gate import Disposition, GateOutcome

    board = Scoreboard(tmp_path / "score")
    rejected = GateOutcome(
        candidate_id="F1", disposition=Disposition.POTENTIALLY_PAYABLE,
        blockers=["duplicate check not established: no duplicate check recorded"])
    try:
        board.record("F1", "Acme", "SUBMITTED", gate_outcome=rejected)
    except ValueError as exc:
        assert "not A_SUBMISSION_READY" in str(exc)
        assert "duplicate check" in str(exc)
    else:
        raise AssertionError("an unready candidate must not count as submitted")
    assert board.funnel()["submitted"] == 0


def test_a_submission_cleared_by_the_gate_records_its_disposition(tmp_path):
    from blackheart.bounty.gate import Disposition, GateOutcome

    board = Scoreboard(tmp_path / "score")
    ready = GateOutcome(candidate_id="F1", disposition=Disposition.SUBMISSION_READY)
    event = board.record("F1", "Acme", "SUBMITTED", gate_outcome=ready)
    assert "A_SUBMISSION_READY" in event.note
    assert board.funnel()["submitted"] == 1
