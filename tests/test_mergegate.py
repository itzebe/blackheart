"""The unattended chain: open the pull request, merge a green one, rescue a red main.

The gate is the thing standing between a mistake and ``main``, so it is tested
the way the restriction is written: every refusal has a case, every merge has a
case, and the shell calls are driven by a recorded transcript rather than a live
repository.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from blackheart import mergegate
from blackheart.mergegate import (
    ESCALATE,
    MERGE,
    NOOP,
    OPEN,
    REFUSE,
    REVERT,
    RERUN,
    WAIT,
    Completed,
    Gh,
    Git,
    PullRequest,
    Run,
)


def pr(**overrides) -> PullRequest:
    base = dict(
        number=42,
        url="https://github.com/o/r/pull/42",
        state="OPEN",
        draft=False,
        head_sha="a" * 40,
        head_ref="feature/x",
        cross_repository=False,
        labels=(),
        base_ref="main",
        title="a change",
    )
    base.update(overrides)
    return PullRequest(**base)


def run(**overrides) -> Run:
    base = dict(
        database_id=7,
        event="pull_request",
        status="completed",
        conclusion="success",
        head_sha="a" * 40,
        head_branch="feature/x",
    )
    base.update(overrides)
    return Run(**base)


class Transcript:
    """A fake runner: records every argv and answers by substring match."""

    def __init__(self, responses=()):
        self.responses = list(responses)
        self.calls: list[list[str]] = []

    def __call__(self, command):
        self.calls.append(list(command))
        joined = " ".join(command)
        for needle, payload in self.responses:
            if needle in joined:
                return payload() if callable(payload) else payload
        return Completed(0, "", "")

    def called(self, needle: str) -> bool:
        return any(needle in " ".join(call) for call in self.calls)


# ---------------------------------------------------------------------------
# merge: the gate
# ---------------------------------------------------------------------------


def test_a_green_head_on_a_same_repository_branch_merges():
    decision = mergegate.merge_decision(pr(), run())
    assert decision.action == MERGE


@pytest.mark.parametrize(
    "case, expected_action, needle",
    [
        ("fork", REFUSE, "fork"),
        ("draft", WAIT, "draft"),
        ("veto", WAIT, "vetoed"),
        ("red", REFUSE, "concluded failure"),
        ("no_run", WAIT, "no ci run"),
        ("running", WAIT, "in_progress"),
        ("wrong_head", WAIT, "not this head"),
        ("merged", NOOP, "already merged"),
    ],
)
def test_the_gate_refuses_or_waits_for_everything_that_is_not_a_green_head(
    case, expected_action, needle
):
    if case == "fork":
        decision = mergegate.merge_decision(pr(cross_repository=True), run())
    elif case == "draft":
        decision = mergegate.merge_decision(pr(draft=True), run())
    elif case == "veto":
        decision = mergegate.merge_decision(pr(labels=("no-automerge",)), run())
    elif case == "red":
        decision = mergegate.merge_decision(pr(), run(conclusion="failure"))
    elif case == "no_run":
        decision = mergegate.merge_decision(pr(), None)
    elif case == "running":
        decision = mergegate.merge_decision(pr(), run(status="in_progress", conclusion=None))
    elif case == "wrong_head":
        decision = mergegate.merge_decision(pr(), run(head_sha="b" * 40))
    else:
        decision = mergegate.merge_decision(pr(state="MERGED"), run())
    assert decision.action == expected_action
    assert needle in decision.reason


def test_a_change_that_carries_a_finding_is_never_merged_unattended():
    decision = mergegate.merge_decision(
        pr(), run(), changed_paths=["blackheart/cli.py", "research/private/x/FINDING.md"]
    )
    assert decision.action == REFUSE
    assert "research/private/x/FINDING.md" in decision.reason


@pytest.mark.parametrize(
    "path",
    [
        "MISSION.md",
        "findings/abc.json",
        "evidence/e1.txt",
        "reports/r.md",
        "cand.submission.json",
        "x.finding.json",
    ],
)
def test_the_artifact_pattern_names_each_forbidden_shape(path):
    assert mergegate.artifacts_in([path]) == (path,)


def test_an_ordinary_source_change_is_not_an_artifact():
    assert mergegate.artifacts_in(["blackheart/mergegate.py", "docs/MERGE_GATE.md", "tests/test_x.py"]) == ()


def test_an_unreadable_pull_request_is_refused_rather_than_guessed():
    assert mergegate.merge_decision(None, run()).action == REFUSE


# ---------------------------------------------------------------------------
# open: a pushed branch gets its pull request
# ---------------------------------------------------------------------------


def test_a_branch_without_a_pull_request_gets_one():
    assert mergegate.open_pr_decision(branch="feature/x", existing=None, message="a change").action == OPEN


@pytest.mark.parametrize(
    "case",
    ["main", "dependabot", "existing", "no_pr_marker"],
)
def test_opening_is_skipped_when_the_branch_is_not_a_change(case):
    if case == "main":
        decision = mergegate.open_pr_decision(branch="main", existing=None, message="x")
    elif case == "dependabot":
        decision = mergegate.open_pr_decision(branch="dependabot/pip/x", existing=None, message="x")
    elif case == "existing":
        decision = mergegate.open_pr_decision(branch="feature/x", existing=pr(), message="x")
    else:
        decision = mergegate.open_pr_decision(
            branch="feature/x", existing=None, message="wip [no-pr]"
        )
    assert decision.action == NOOP


def test_a_branch_with_no_commit_message_is_refused_not_titled_with_nothing():
    assert mergegate.open_pr_decision(branch="feature/x", existing=None, message="  ").action == REFUSE


# ---------------------------------------------------------------------------
# rescue: a red main repairs itself, or escalates
# ---------------------------------------------------------------------------


def test_a_failure_is_re_run_before_anything_is_reverted():
    decision = mergegate.rescue_decision(
        head_sha="a" * 40, main_sha="a" * 40, head_conclusion="failure",
        parent_conclusion="success",
    )
    assert decision.action == RERUN


def test_a_flake_is_not_a_breakage():
    decision = mergegate.rescue_decision(
        head_sha="a" * 40, main_sha="a" * 40, head_conclusion="failure",
        parent_conclusion="success", rerun_conclusion="success",
    )
    assert decision.action == NOOP
    assert "flake" in decision.reason


def test_a_commit_whose_parent_was_red_is_escalated_not_reverted():
    decision = mergegate.rescue_decision(
        head_sha="a" * 40, main_sha="a" * 40, head_conclusion="failure",
        parent_conclusion="failure", rerun_conclusion="failure",
    )
    assert decision.action == ESCALATE
    assert "already red" in decision.reason


def test_a_head_that_main_has_moved_past_is_not_reverted():
    decision = mergegate.rescue_decision(
        head_sha="a" * 40, main_sha="b" * 40, head_conclusion="failure",
        parent_conclusion="success", rerun_conclusion="failure",
    )
    assert decision.action == NOOP


def test_a_second_rescue_for_the_same_head_escalates_instead_of_looping():
    decision = mergegate.rescue_decision(
        head_sha="a" * 40, main_sha="a" * 40, head_conclusion="failure",
        parent_conclusion="success", rerun_conclusion="failure", rescue_exists=True,
    )
    assert decision.action == ESCALATE
    assert "revert the revert" in decision.reason


def test_an_attributable_failure_is_reverted():
    decision = mergegate.rescue_decision(
        head_sha="a" * 40, main_sha="a" * 40, head_conclusion="failure",
        parent_conclusion="success", rerun_conclusion="failure",
    )
    assert decision.action == REVERT


def test_the_rescue_branch_is_named_after_the_commit_it_reverts():
    assert mergegate.revert_branch_name("abcdef1234567") == "rescue/revert-abcdef1"


def _run_list(sha: str, conclusion: str, run_id: int) -> tuple[str, Completed]:
    return (
        "run list --repo o/r --workflow ci --commit " + sha,
        Completed(0, json.dumps([{"databaseId": run_id, "event": "push",
                                  "status": "completed", "conclusion": conclusion,
                                  "headSha": sha}])),
    )


def _commit(sha: str, parent: str) -> tuple[str, Completed]:
    return (
        "commits/" + sha,
        Completed(0, json.dumps({"parents": [{"sha": parent}],
                                 "commit": {"message": "a change at " + sha[:7]}})),
    )


def test_the_rescue_reverts_the_commit_that_broke_main_not_the_head():
    """`main` keeps moving, so the head is usually not the commit that broke it.

    Reverting the head would revert a change that did nothing and leave the
    breakage in place: a revert that looks like a repair and is not one.
    """
    head, culprit, good = "e" * 40, "f" * 40, "g" * 40
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": head}}))),
        _commit(head, culprit), _commit(culprit, good),
        _run_list(head, "failure", 9), _run_list(culprit, "failure", 8),
        _run_list(good, "success", 7),
        ("git/ref/heads/rescue/", Completed(1, "", "not found")),
        ("run view", _rerun_views("failure")),
        ("run rerun 9", Completed(0, "rerun")),
        ("pr create", Completed(0, "https://github.com/o/r/pull/45")),
    ])
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", transcript, sleep=lambda _s: None), git=Git(".", git), wait_minutes=1)
    assert decision.action == REVERT
    assert "fffffff" in decision.reason
    # Cut from the head, so the branch carries only the culprit's revert.
    assert git.called("checkout -B rescue/revert-fffffff " + head)
    assert git.called("revert --no-edit " + culprit)
    assert not git.called("revert --no-edit " + head)


def test_attribution_skips_a_commit_that_has_no_run():
    head, skipped, culprit, good = "e" * 40, "f" * 40, "g" * 40, "h" * 40
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": head}}))),
        _commit(head, skipped), _commit(skipped, culprit), _commit(culprit, good),
        _run_list(head, "failure", 9),
        _run_list(culprit, "failure", 8), _run_list(good, "success", 7),
        ("git/ref/heads/rescue/", Completed(1, "", "not found")),
        ("run view", _rerun_views("failure")),
        ("run rerun 9", Completed(0, "rerun")),
        ("pr create", Completed(0, "https://github.com/o/r/pull/46")),
    ])
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", transcript, sleep=lambda _s: None), git=Git(".", git), wait_minutes=1)
    assert decision.action == REVERT
    assert git.called("revert --no-edit " + culprit)


def test_attribution_walks_past_a_merge_that_has_no_run_at_all():
    """A merge made before the gate started dispatching has no run; that is not green.

    Measured on this repository: the probe commit's parent was a merge with no
    `ci` run at all, so a rule that required the parent's run to be green found
    no boundary and escalated on a breakage it could attribute perfectly well.
    """
    head, no_run, culprit, good = "e" * 40, "f" * 40, "g" * 40, "h" * 40
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": head}}))),
        _commit(head, no_run), _commit(no_run, culprit), _commit(culprit, good),
        _run_list(head, "failure", 9), _run_list(culprit, "failure", 8),
        _run_list(good, "success", 7),
        ("git/ref/heads/rescue/", Completed(1, "", "not found")),
        ("run view", _rerun_views("failure")),
        ("run rerun 9", Completed(0, "rerun")),
        ("pr create", Completed(0, "https://github.com/o/r/pull/47")),
    ])
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", transcript, sleep=lambda _s: None), git=Git(".", git), wait_minutes=1)
    assert decision.action == REVERT
    assert git.called("revert --no-edit " + culprit)
    assert not git.called("revert --no-edit " + head)


def test_a_history_that_is_red_all_the_way_back_escalates():
    """No green-to-red boundary means no attribution, and a machine may not guess."""
    shas = ["e" * 40, "f" * 40, "g" * 40, "h" * 40, "i" * 40, "j" * 40, "k" * 40, "l" * 40, "m" * 40]
    responses = [
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": shas[0]}}))),
        ("git/ref/heads/rescue/", Completed(1, "", "not found")),
        ("run view", _rerun_views("failure")),
        ("run rerun 9", Completed(0, "rerun")),
    ]
    for index, sha in enumerate(shas):
        responses.append(_commit(sha, shas[index + 1] if index + 1 < len(shas) else "n" * 40))
        responses.append(_run_list(sha, "failure", 20 - index))
    responses.append(_run_list("n" * 40, "failure", 1))
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", Transcript(responses), sleep=lambda _s: None), git=Git(".", git),
        wait_minutes=1)
    assert decision.action == ESCALATE
    assert "green-to-red boundary" in decision.reason
    assert not git.called("revert")


def test_a_run_that_is_already_a_re_run_is_never_re_run_again():
    """The rescue re-runs once, and that re-run's completion fires the rescue again.

    Measured on this repository: a red main produced six rescue runs in six
    minutes, each re-running the failed run, because a re-run's completion is a
    new `workflow_run`. The attempt count is what stops it -- without it the
    machine spends its day re-running its own re-runs.
    """
    head, culprit, good = "a" * 40, "b" * 40, "e" * 40
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": head}}))),
        ("git/ref/heads/rescue/", Completed(1, "", "not found")),
        ("run view", Completed(0, json.dumps({
            "databaseId": 9, "event": "push", "status": "completed",
            "conclusion": "failure", "headSha": head, "attempt": 2}))),
        ("pr create", Completed(0, "https://github.com/o/r/pull/49")),
        _commit(head, culprit),
        _commit(culprit, good),
        _run_list(head, "failure", 30),
        _run_list(culprit, "failure", 29),
        _run_list(good, "success", 5),
    ])
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", transcript, sleep=lambda _s: None), git=Git(".", git),
        run_id=9, wait_minutes=1)
    assert decision.action == REVERT
    assert git.called("revert --no-edit " + culprit)
    assert not transcript.called("run rerun"), "a re-run must not be re-run"


def test_a_failure_on_another_branch_is_not_main_s_failure():
    """A red pull request runs the rescue; the gate must not act on it."""
    main_sha, pr_sha = "c" * 40, "9" * 40
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": main_sha}}))),
        _commit(main_sha, "d" * 40),
        ("run view", Completed(0, json.dumps({"databaseId": 9, "event": "pull_request",
                                              "status": "completed", "conclusion": "failure",
                                              "headSha": pr_sha}))),
    ])
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", transcript, sleep=lambda _s: None), git=Git(".", git), run_id=9)
    assert decision.action == NOOP
    assert "not on the history" in decision.reason
    assert not git.called("revert")


def test_attribution_reaches_a_green_run_further_back_than_the_first_window():
    """Measured: the green boundary sat nine commits back and a shallow walk escalated.

    `main` is red because of a commit near its head, but every change merged by
    the gate since has no run of its own, so the nearest recorded green is well
    behind them. A window of eight commits escalated on a breakage it could
    attribute; the window is generous for that reason.
    """
    shas = [f"{index:040x}" for index in range(1, 13)]
    head, culprit, good = shas[0], shas[8], shas[9]
    responses = [
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": head}}))),
        ("git/ref/heads/rescue/", Completed(1, "", "not found")),
        ("run view", _rerun_views("failure")),
        ("run rerun 9", Completed(0, "rerun")),
        ("pr create", Completed(0, "https://github.com/o/r/pull/48")),
    ]
    for index, sha in enumerate(shas):
        responses.append(_commit(sha, shas[index + 1] if index + 1 < len(shas) else "f" * 40))
    for index, sha in enumerate(shas[:9]):
        responses.append(_run_list(sha, "failure", 30 - index))
    responses.append(_run_list(good, "success", 5))
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", Transcript(responses), sleep=lambda _s: None), git=Git(".", git),
        wait_minutes=1)
    assert decision.action == REVERT
    assert git.called("revert --no-edit " + culprit)


def test_a_culprit_that_is_an_ancestor_is_reverted_rather_than_waved_through():
    decision = mergegate.rescue_decision(
        head_sha="f" * 40, main_sha="e" * 40, head_conclusion="failure",
        parent_conclusion="success", rerun_conclusion="failure", culprit_is_ancestor=True,
    )
    assert decision.action == REVERT
    # Without the flag the same shape is still "main has moved": no revert.
    plain = mergegate.rescue_decision(
        head_sha="f" * 40, main_sha="e" * 40, head_conclusion="failure",
        parent_conclusion="success", rerun_conclusion="failure",
    )
    assert plain.action == NOOP


# ---------------------------------------------------------------------------
# The operations, driven by a recorded transcript
# ---------------------------------------------------------------------------


def _gh_payload(**overrides) -> dict:
    base = {
        "number": 42, "url": "https://github.com/o/r/pull/42", "state": "OPEN",
        "isDraft": False, "headRefOid": "a" * 40, "headRefName": "feature/x",
        "isCrossRepository": False, "labels": [], "baseRefName": "main", "title": "a change",
    }
    base.update(overrides)
    return base


def test_decide_and_merge_names_the_head_it_verified():
    view = json.dumps(_gh_payload())
    runs = json.dumps([{"databaseId": 7, "event": "pull_request", "status": "completed",
                        "conclusion": "success", "headSha": "a" * 40}])
    transcript = Transcript([
        ("pr view 42", Completed(0, view)),
        ("run list", Completed(0, runs)),
        ("pr diff 42", Completed(0, "blackheart/x.py\n")),
        ("pr merge 42", Completed(0, "merged")),
    ])
    decision = mergegate.decide_and_merge(Gh("o/r", transcript), number=42)
    assert decision.action == MERGE
    merge_call = [c for c in transcript.calls if "pr merge 42" in " ".join(c)][0]
    assert "--match-head-commit" in merge_call
    assert "a" * 40 in merge_call
    assert "--squash" in merge_call


def test_a_fork_is_refused_before_the_run_is_even_read():
    transcript = Transcript([("pr view 42", Completed(0, json.dumps(_gh_payload(isCrossRepository=True))))])
    decision = mergegate.decide_and_merge(Gh("o/r", transcript), number=42)
    assert decision.action == REFUSE
    assert not transcript.called("pr merge")


def test_a_red_run_is_refused_and_nothing_is_merged():
    view = json.dumps(_gh_payload())
    runs = json.dumps([{"databaseId": 7, "event": "pull_request", "status": "completed",
                        "conclusion": "failure", "headSha": "a" * 40}])
    transcript = Transcript([
        ("pr view 42", Completed(0, view)),
        ("run list", Completed(0, runs)),
        ("pr diff 42", Completed(0, "blackheart/x.py\n")),
    ])
    decision = mergegate.decide_and_merge(Gh("o/r", transcript), number=42)
    assert decision.action == REFUSE
    assert not transcript.called("pr merge")


def test_opening_a_pull_request_starts_the_run_that_will_gate_it():
    transcript = Transcript([
        ("git/ref/heads/feature/x", Completed(0, json.dumps({"object": {"sha": "b" * 40}}))),
        ("commits/" + "b" * 40, Completed(0, json.dumps({"commit": {"message": "add a thing\n\nbody"}}))),
        ("pr list", Completed(0, "[]")),
        ("pr create", Completed(0, "https://github.com/o/r/pull/43")),
        ("run list", Completed(0, "[]")),
    ])
    decision = mergegate.open_pull_request_for(Gh("o/r", transcript), branch="feature/x")
    assert decision.action == OPEN
    assert transcript.called("pr create")
    assert transcript.called("workflow run ci")


def test_an_existing_pull_request_is_not_opened_twice():
    transcript = Transcript([
        ("git/ref/heads/feature/x", Completed(0, json.dumps({"object": {"sha": "b" * 40}}))),
        ("commits/" + "b" * 40, Completed(0, json.dumps({"commit": {"message": "x"}}))),
        ("pr list", Completed(0, json.dumps([{"number": 42}]))),
        ("pr view 42", Completed(0, json.dumps(_gh_payload(headRefOid="b" * 40)))),
    ])
    decision = mergegate.open_pull_request_for(Gh("o/r", transcript), branch="feature/x")
    assert decision.action == NOOP
    assert not transcript.called("pr create")


def _rerun_views(conclusion: str):
    """`gh run view` after a rerun: still running, then the new conclusion."""
    script = [
        json.dumps({"databaseId": 9, "event": "push", "status": "in_progress",
                    "conclusion": "", "headSha": "c" * 40}),
        json.dumps({"databaseId": 9, "event": "push", "status": "completed",
                    "conclusion": conclusion, "headSha": "c" * 40}),
    ]

    def answer():
        return Completed(0, script.pop(0) if len(script) > 1 else script[0])

    return answer


def _rescue_ref():
    """The rescue branch does not exist when the gate looks, and does after the push."""
    calls = {"n": 0}

    def answer():
        calls["n"] += 1
        # Asked once before the revert (the decision) and once after the push.
        if calls["n"] <= 1:
            return Completed(1, "", "not found")
        return Completed(0, json.dumps({"object": {"sha": "f" * 40}}))

    return answer


def test_the_rescue_reruns_then_reverts_and_opens_its_own_pull_request():
    sha = "c" * 40
    parent = "d" * 40
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": sha}}))),
        ("commits/" + sha, Completed(0, json.dumps({"parents": [{"sha": parent}],
                                                    "commit": {"message": "broke lint"}}))),
        ("run list --repo o/r --workflow ci --commit " + parent,
         Completed(0, json.dumps([{"databaseId": 8, "event": "push", "status": "completed",
                                   "conclusion": "success", "headSha": parent}]))),
        ("run list --repo o/r --workflow ci --commit " + sha,
         Completed(0, json.dumps([{"databaseId": 9, "event": "push", "status": "completed",
                                   "conclusion": "failure", "headSha": sha}]))),
        ("git/ref/heads/rescue/", _rescue_ref()),
        ("run view", _rerun_views("failure")),
        ("run rerun 9", Completed(0, "rerun")),
        ("pr create", Completed(0, "https://github.com/o/r/pull/44")),
    ])
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", transcript, sleep=lambda _s: None), git=Git(".", git), wait_minutes=1)
    assert decision.action == REVERT
    assert transcript.called("run rerun 9")
    assert git.called("checkout -B rescue/revert-")
    assert git.called("revert --no-edit " + sha)
    assert git.called("push origin rescue/revert-")
    assert transcript.called("pr create")
    assert transcript.called("workflow run ci")


def test_the_rerun_wait_does_not_read_the_conclusion_it_replaced():
    """`gh run rerun` reports the old conclusion for a while; that is not the answer."""
    script = [
        Completed(0, json.dumps({"databaseId": 9, "event": "push", "status": "completed",
                                 "conclusion": "failure", "headSha": "c" * 40})),
        Completed(0, json.dumps({"databaseId": 9, "event": "push", "status": "in_progress",
                                 "conclusion": "", "headSha": "c" * 40})),
        Completed(0, json.dumps({"databaseId": 9, "event": "push", "status": "completed",
                                 "conclusion": "success", "headSha": "c" * 40})),
    ]
    transcript = Transcript([("run view", lambda: script.pop(0) if script else script[-1])])
    gh = Gh("o/r", transcript, sleep=lambda _s: None)
    result = gh.wait_for_rerun(9, minutes=1, poll_seconds=0, grace_seconds=2)
    assert result is not None
    assert result.conclusion == "success"
    assert len([c for c in transcript.calls if "run view" in " ".join(c)]) == 3


def test_a_rescue_that_cannot_attribute_the_breakage_does_not_revert():
    sha = "c" * 40
    parent = "d" * 40
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": sha}}))),
        ("commits/" + sha, Completed(0, json.dumps({"parents": [{"sha": parent}],
                                                    "commit": {"message": "broke lint"}}))),
        ("run list --repo o/r --workflow ci --commit " + parent,
         Completed(0, json.dumps([{"databaseId": 8, "event": "push", "status": "completed",
                                   "conclusion": "failure", "headSha": parent}]))),
        ("run list --repo o/r --workflow ci --commit " + sha,
         Completed(0, json.dumps([{"databaseId": 9, "event": "push", "status": "completed",
                                   "conclusion": "failure", "headSha": sha}]))),
        ("git/ref/heads/rescue/", Completed(1, "", "not found")),
        ("run view", _rerun_views("failure")),
        ("run rerun 9", Completed(0, "rerun")),
    ])
    git = Transcript()
    decision = mergegate.rescue_main(
        Gh("o/r", transcript, sleep=lambda _s: None), git=Git(".", git), wait_minutes=1)
    assert decision.action == ESCALATE
    assert not git.called("revert")


def test_a_run_that_finishes_after_its_pull_request_merged_is_not_a_failure():
    """Two runs for one head (the pull request's and a dispatched one) is normal."""
    transcript = Transcript([
        ("pr list", Completed(0, "[]")),
        ("commits/" + "a" * 40 + "/pulls",
         Completed(0, json.dumps([{"number": 42, "state": "closed", "html_url": "u",
                                   "head": {"sha": "a" * 40, "ref": "feature/x"}}]))),
        ("pr view 42", Completed(0, json.dumps(_gh_payload(state="MERGED")))),
    ])
    decision = mergegate.decide_and_merge(Gh("o/r", transcript), head_sha="a" * 40)
    assert decision.action == NOOP
    assert "merged" in decision.reason
    assert not transcript.called("pr merge")


def test_a_second_push_to_a_branch_with_a_pull_request_does_not_open_another():
    transcript = Transcript([
        ("git/ref/heads/feature/x", Completed(0, json.dumps({"object": {"sha": "b" * 40}}))),
        ("commits/" + "b" * 40, Completed(0, json.dumps({"commit": {"message": "x"}}))),
        ("pr list", Completed(0, json.dumps([{"number": 42}]))),
        ("pr view 42", Completed(0, json.dumps(_gh_payload(headRefOid="b" * 40)))),
    ])
    decision = mergegate.open_pull_request_for(Gh("o/r", transcript), branch="feature/x")
    assert decision.action == NOOP
    assert "already has pull request #42" in decision.reason
    assert not transcript.called("pr create")


def test_status_is_read_only():
    transcript = Transcript([
        ("repo view", Completed(0, json.dumps({"defaultBranchRef": {"name": "main"}}))),
        ("git/ref/heads/main", Completed(0, json.dumps({"object": {"sha": "e" * 40}}))),
        ("run list", Completed(0, "[]")),
    ])
    snapshot = mergegate.status(Gh("o/r", transcript))
    assert snapshot["main_sha"] == "e" * 40
    assert snapshot["veto_label"] == "no-automerge"
    assert not any("pr merge" in " ".join(c) for c in transcript.calls)


def test_the_sweep_recovers_a_recent_green_pull_request_and_skips_an_old_one():
    """A dropped `workflow_run` event must not strand a green pull request.

    Measured on this repository: a green pull request sat unmerged for over an
    hour because the only gate run for its completion answered "ci is in
    progress" and no second event ever arrived. The sweep re-asks every recent
    pull request, and deliberately leaves an old one alone: re-asking a
    month-old green pull request would merge a dependency bump nobody watched.
    """
    recent = dict(_gh_payload(), createdAt=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    old = dict(_gh_payload(), number=41, createdAt="2026-01-01T00:00:00Z")
    runs = json.dumps([{"databaseId": 7, "event": "pull_request", "status": "completed",
                        "conclusion": "success", "headSha": "a" * 40}])
    transcript = Transcript([
        ("pr list", Completed(0, json.dumps([{"number": 42}, {"number": 41}]))),
        ("pr view 42", Completed(0, json.dumps(recent))),
        ("pr view 41", Completed(0, json.dumps(old))),
        ("run list", Completed(0, runs)),
        ("pr diff 42", Completed(0, "blackheart/x.py\n")),
        ("pr merge 42", Completed(0, "merged")),
    ])
    decisions = dict(mergegate.sweep(Gh("o/r", transcript), dispatch_ci=False))
    assert decisions[42].merged_here
    assert decisions[41].action == NOOP
    assert "older than" in decisions[41].reason
    assert not [c for c in transcript.calls if "pr merge 41" in " ".join(c)]


def test_the_sweep_merges_no_more_than_its_cap_in_one_run():
    recent = dict(_gh_payload(), createdAt=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    runs = json.dumps([{"databaseId": 7, "event": "pull_request", "status": "completed",
                        "conclusion": "success", "headSha": "a" * 40}])
    transcript = Transcript([
        ("pr list", Completed(0, json.dumps([{"number": 42}, {"number": 43}]))),
        ("pr view 42", Completed(0, json.dumps(recent))),
        ("pr view 43", Completed(0, json.dumps(dict(recent, number=43)))),
        ("run list", Completed(0, runs)),
        ("pr diff", Completed(0, "blackheart/x.py\n")),
        ("pr merge 42", Completed(0, "merged")),
    ])
    decisions = dict(mergegate.sweep(Gh("o/r", transcript), max_merges=1, dispatch_ci=False))
    assert decisions[42].merged_here
    assert not decisions[43].merged_here
    assert not [c for c in transcript.calls if "pr merge 43" in " ".join(c)]


# ---------------------------------------------------------------------------
# The second push: a branch that already has its pull request
# ---------------------------------------------------------------------------


def _second_push(runs="[]", dispatch=Completed(0, "", "")):
    """A push to a branch whose pull request is already open."""
    return Transcript([
        ("git/ref/heads/feature/x", Completed(0, json.dumps({"object": {"sha": "b" * 40}}))),
        ("commits/" + "b" * 40, Completed(0, json.dumps({"commit": {"message": "a second push"}}))),
        ("pr list", Completed(0, json.dumps([{"number": 42}]))),
        ("pr view 42", Completed(0, json.dumps(_gh_payload(headRefOid="b" * 40)))),
        ("run list", Completed(0, runs)),
        ("workflow run ci", dispatch),
    ])


def test_a_second_push_starts_the_run_that_will_gate_its_new_head():
    """Measured: two pull requests sat pending until `gh workflow run ci` was typed.

    A push made with the repository's token raises no `pull_request` event, so a
    branch that already had its pull request got no run for its new head. The
    dispatch must therefore happen for the push, not only for the opening.
    """
    transcript = _second_push()
    decision = mergegate.open_pull_request_for(Gh("o/r", transcript), branch="feature/x")
    assert decision.action == NOOP
    assert not transcript.called("pr create")
    assert transcript.called("workflow run ci")
    assert "started ci for the new head" in decision.reason


def test_a_head_that_already_has_a_run_is_not_dispatched_again():
    """Re-running `auto-pr` must not spend the CI twice on one commit."""
    runs = json.dumps([{"databaseId": 7, "event": "push", "status": "in_progress",
                        "conclusion": None, "headSha": "b" * 40}])
    transcript = _second_push(runs=runs)
    decision = mergegate.open_pull_request_for(Gh("o/r", transcript), branch="feature/x")
    assert decision.action == NOOP
    assert not transcript.called("workflow run ci")


def test_a_dispatch_that_fails_is_a_refusal_not_a_note():
    """A run that never started is a head that will never be gated."""
    transcript = _second_push(dispatch=Completed(1, "", "gh: workflow not found"))
    decision = mergegate.open_pull_request_for(Gh("o/r", transcript), branch="feature/x")
    assert decision.action == REFUSE
    assert "starting ci for the new head failed" in decision.reason
    assert "workflow not found" in decision.reason


# ---------------------------------------------------------------------------
# The reason reaches the person who has to act on it
# ---------------------------------------------------------------------------


def test_the_gate_tells_a_draft_pull_request_why_it_is_waiting():
    """The answer used to live only in the workflow log."""
    comment = Completed(0, "https://github.com/o/r/pull/42#issuecomment-1")
    transcript = Transcript([
        ("pr view 42 --repo o/r --json comments", Completed(0, "[]")),
        ("pr view 42", Completed(0, json.dumps(_gh_payload(isDraft=True)))),
        ("run list", Completed(0, json.dumps([{"databaseId": 7, "event": "pull_request",
                                               "status": "completed", "conclusion": "success",
                                               "headSha": "a" * 40}]))),
        ("pr comment", comment),
    ])
    decision = mergegate.decide_and_merge(Gh("o/r", transcript), number=42)
    assert decision.action == WAIT
    assert transcript.called("pr comment")
    body = [c for c in transcript.calls if "pr comment" in " ".join(c)][0]
    assert "draft" in " ".join(body)
    assert not transcript.called("pr merge")


def test_the_gate_does_not_repeat_its_comment_on_every_sweep():
    """The sweep runs every ten minutes; a comment storm is its own defect."""
    already = json.dumps([{"body": mergegate.DECISION_MARKER + "\n**mergegate: WAIT** -- earlier"}])
    transcript = Transcript([
        ("pr view 42 --repo o/r --json comments", Completed(0, already)),
        ("pr view 42", Completed(0, json.dumps(_gh_payload(isDraft=True)))),
        ("run list", Completed(0, json.dumps([{"databaseId": 7, "event": "pull_request",
                                               "status": "completed", "conclusion": "success",
                                               "headSha": "a" * 40}]))),
    ])
    decision = mergegate.decide_and_merge(Gh("o/r", transcript), number=42)
    assert decision.action == WAIT
    assert not transcript.called("pr comment")


# ---------------------------------------------------------------------------
# The workflow itself: a gate must not be able to hide the gates behind it
# ---------------------------------------------------------------------------

SUMMARY_STEP = "Gate summary (every gate, pass or fail)"


def _ci_test_job():
    import yaml  # a dev dependency; `ci` installs `.[dev]`

    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load(
        (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    return workflow["jobs"]["test"]["steps"]


def test_a_red_gate_no_longer_ends_the_job():
    """Every gate after the install runs even when an earlier one failed.

    Measured: nine merges landed while `ci` stopped at ruff, so mypy, the suite,
    differential, grounding, coverage and doctor never executed, and six real test
    failures sat unseen behind a lint error. A gate that hides the gates behind it
    is the defect this pins.
    """
    steps = _ci_test_job()
    install = next(step for step in steps if step.get("name") == "Install")
    assert install.get("id") == "install"

    gates = [
        step for step in steps
        if "run" in step and step.get("name") not in ("Install", SUMMARY_STEP)
    ]
    assert len(gates) >= 12, f"expected every gate to be listed, found {len(gates)}"
    for step in gates:
        condition = str(step.get("if", ""))
        assert "!cancelled()" in condition, f"{step['name']} still stops the job on a red gate"
        assert "steps.install.outcome == 'success'" in condition, (
            f"{step['name']} must skip when the install itself failed, not run without deps"
        )
    assert steps[-1].get("name") == SUMMARY_STEP, "the summary must be the last step"


def test_the_gate_summary_names_every_gate():
    """One screen says which gates ran and which failed."""
    steps = _ci_test_job()
    script = str(steps[-1]["run"])
    listed = {
        step["id"] for step in steps
        if "run" in step and step.get("id") and step["id"] != "install"
    }
    for step_id in listed:
        assert f'("{step_id}"' in script, f"the summary does not name the {step_id} gate"
