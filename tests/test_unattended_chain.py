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
    # The label opts a change in, and the workflow waits for the `ci` workflow on
    # this head before merging. `gh pr merge --auto` is *not* enough: GitHub only
    # waits for *required* checks, and a repository with none configured merges
    # the moment auto-merge is armed -- which is how #428 merged mid-run.
    assert "automerge" in text
    assert "--workflow ci" in text
    assert "gh pr merge --squash" in text
    assert "gh pr merge --auto" not in text
    assert "pull_request" in text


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
