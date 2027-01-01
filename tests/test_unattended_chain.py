"""The unattended chain, and the two decisions it refuses to make for you.

A bare checkout reaches a merged pull request with no human step: the repository
installs its own pinned toolchain, the compatibility gate refuses a target it
cannot verify, and `ci` on the pull request's own head is the merge gate. Two
decisions stay human by construction -- a finding's confirmation and a
submission package -- and the gate refuses to touch either.

The conditions live in `blackheart/mergegate.py`, not in YAML, so they are
asserted here by calling them; the workflows are asserted only for the thing a
workflow can still get wrong, which is to stop calling the gate.
"""

from __future__ import annotations

from pathlib import Path

from blackheart import mergegate

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def _workflow(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _pr(**overrides) -> mergegate.PullRequest:
    base = dict(
        number=1, url="u", state="OPEN", draft=False, head_sha="a" * 40,
        head_ref="feature/x", cross_repository=False, labels=(), base_ref="main",
        title="t",
    )
    base.update(overrides)
    return mergegate.PullRequest(**base)


def _run(**overrides) -> mergegate.Run:
    base = dict(
        database_id=1, event="pull_request", status="completed",
        conclusion="success", head_sha="a" * 40,
    )
    base.update(overrides)
    return mergegate.Run(**base)


def test_the_merge_is_gated_by_a_run_and_not_by_a_decision():
    # Green is a fact about the run on this head, and nothing else merges.
    assert mergegate.merge_decision(_pr(), _run()).action == mergegate.MERGE
    assert mergegate.merge_decision(_pr(), _run(conclusion="failure")).action == mergegate.REFUSE
    assert mergegate.merge_decision(_pr(), _run(status="in_progress")).action == mergegate.WAIT
    # `gh pr merge --auto` is *not* the gate: GitHub only waits for *required*
    # checks, and a repository with none configured merges the moment auto-merge
    # is armed -- which is how #428 merged mid-run.
    gate = (ROOT / "blackheart/mergegate.py").read_text(encoding="utf-8")
    assert "--auto" not in gate
    for name in ("auto-merge.yml", "auto-pr.yml", "rescue-main.yml"):
        assert "mergegate" in _workflow(name), name


def test_the_gate_needs_no_label_and_refuses_a_fork():
    """The gate is the repository, not a tick someone has to remember.

    A head branch in this repository already requires push access, so a label
    added a human step without adding a check. A fork never had that access.
    """
    assert mergegate.merge_decision(_pr(cross_repository=True), _run()).action == mergegate.REFUSE
    assert mergegate.merge_decision(_pr(draft=True), _run()).action == mergegate.WAIT
    assert mergegate.merge_decision(
        _pr(labels=("no-automerge",)), _run()
    ).action == mergegate.WAIT
    assert mergegate.VETO_LABEL == "no-automerge"
    # The head ci verified is the head that is merged.
    assert "--match-head-commit" in (ROOT / "blackheart/mergegate.py").read_text(encoding="utf-8")


def test_a_duplicate_trigger_does_not_paint_a_merged_change_red():
    """Two events for one pull request must not produce a red run on a success."""
    workflow = _workflow("auto-merge.yml")
    assert "concurrency:" in workflow
    assert "cancel-in-progress: false" in workflow
    # An already-merged pull request is a no-op, before or after the merge call.
    assert mergegate.merge_decision(_pr(state="MERGED"), _run()).action == mergegate.NOOP
    assert mergegate.merge_decision(_pr(state="CLOSED"), _run()).action == mergegate.NOOP


def test_the_gate_refuses_a_finding_or_a_submission_package():
    for forbidden in (
        "research/private/x/FINDING.md",
        "MISSION.md",
        "candidate.submission.json",
        "x.finding.json",
        "evidence/e1.txt",
        "findings/a.json",
    ):
        decision = mergegate.merge_decision(_pr(), _run(), changed_paths=[forbidden])
        assert decision.action == mergegate.REFUSE, forbidden
    assert mergegate.merge_decision(
        _pr(), _run(), changed_paths=["blackheart/mergegate.py"]
    ).action == mergegate.MERGE


def test_the_chain_installs_what_it_needs_and_fails_closed():
    text = _workflow("ci.yml")
    # The toolchain is installed by the repository's own installer and verified
    # at zero missing; the compatibility gate refuses an unverified run.
    assert "./install.sh" in text
    assert "engines doctor" in text
    assert "compatibility gate BLOCKED" in text


def test_a_merge_starts_the_run_that_verifies_the_merged_result():
    """The gate's own merge raises no `push` event, so it starts the run itself.

    Measured on #597: merged at 07:03, and no `ci` run exists for the merge
    commit at all -- the merged result was never verified on the default branch.
    """
    workflow = _workflow("auto-merge.yml")
    assert "gh workflow run ci" in workflow
    assert '"merged": true' in workflow
    assert "actions: write" in workflow
    # Only the run that actually merged starts it: two events for one pull
    # request must not start two verification runs on main.
    assert mergegate.merge_decision(_pr(), _run()).merged_here is False
    gate = (ROOT / "blackheart/mergegate.py").read_text(encoding="utf-8")
    assert "merged_here=True" in gate


def test_the_gate_fails_closed_when_its_own_module_is_not_on_main_yet():
    """A pull request that introduces the gate cannot be gated by it.

    The workflows check out the default branch, so the module is the one that
    landed there. Before it lands, the gate must say so and refuse -- never
    merge, and never fail with an argparse dump that reads like a bug.
    """
    for name in ("auto-merge.yml", "auto-pr.yml", "rescue-main.yml"):
        text = _workflow(name)
        assert "import blackheart.mergegate" in text, name
        assert "merge it by hand" in text, name
