"""The unattended chain, and the two decisions it refuses to make for you.

A bare checkout reaches a merged pull request with no human step: the repository
installs its own pinned toolchain, the compatibility gate refuses a target it
cannot verify, and CI is the merge gate. Two decisions stay human by
construction -- a finding's confirmation and a submission package -- and the
auto-merge workflow refuses to touch either.
"""

from __future__ import annotations

from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _workflow(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def test_auto_merge_is_gated_by_checks_not_by_a_decision():
    text = _workflow("auto-merge.yml")
    # The merge is automatic: no label is required, and the workflow waits for the
    # `ci` workflow on this head before merging. `gh pr merge --auto` is *not*
    # enough: GitHub only waits for *required* checks, and a repository with none
    # configured merges the moment auto-merge is armed -- which is how #428 merged
    # mid-run.
    assert "--workflow ci" in text
    assert "gh pr merge --squash" in text
    assert "gh pr merge --auto" not in text
    assert "pull_request" in text
    assert "contains(github.event.pull_request.labels.*.name, 'automerge')" not in text


def test_auto_merge_needs_no_label_and_refuses_a_fork():
    """The gate is the repository, not a tick someone has to remember.

    A head branch in this repository already requires push access, so a label
    added a human step without adding a check. A fork never had that access, and
    a labelled fork used to be mergeable -- `no-automerge` is the veto that
    remains, and the merge names the head ci verified.
    """
    text = _workflow("auto-merge.yml")
    assert "head.repo.full_name == github.repository" in text
    assert "!contains(github.event.pull_request.labels.*.name, 'no-automerge')" in text
    assert "--match-head-commit" in text
    # A commit pushed after ci ran is not merged by this run.
    assert '--json headRefOid --jq .headRefOid' in text
    assert 'if [ "$now" != "$head" ]' in text
    # The wait covers a real run: 63-95 minutes measured, so 90 was too short.
    assert "seq 1 180" in text


def test_the_merge_gate_is_idempotent_under_a_duplicate_trigger():
    """One pull request, one merge -- and no red run on a merge that succeeded.

    Opening a PR and labelling it fire two ``pull_request`` events, so two runs
    waited for the same ``ci`` and then raced to merge. The loser exited 1 with
    "Merge already in progress", which reports a failure for a change that did
    merge. The gate is now serialised per pull request and treats an already
    merged state -- before or after the merge call -- as success.
    """
    text = _workflow("auto-merge.yml")
    assert "concurrency:" in text
    assert "group: auto-merge-${{ github.event.pull_request.number }}" in text
    assert "cancel-in-progress: false" in text
    assert '--json state --jq .state' in text
    assert '"$state" = "MERGED"' in text
    # The merge call is guarded: a failure is re-checked, not reported blindly.
    assert "if gh pr merge --squash" in text


def test_auto_merge_refuses_a_finding_or_a_submission_package():
    text = _workflow("auto-merge.yml")
    for forbidden in ("research/private/", "MISSION\\.md", "submission",
                      "\\.finding\\.json"):
        assert forbidden in text, forbidden
    assert "exit 1" in text


def test_the_chain_installs_what_it_needs_and_fails_closed():
    text = _workflow("ci.yml")
    # The toolchain is installed by the repository's own installer and verified
    # at zero missing; the compatibility gate refuses an unverified run.
    assert "./install.sh" in text
    assert "engines doctor" in text
    assert "compatibility gate BLOCKED" in text
