"""Tests for the GitHub Actions supply-chain analyzer (blackheart/gha.py).

The regression these guard is the OSS-001 class: a `workflow_run` continuation
that checks out a repository/ref taken from a downloaded artifact without
binding it to `github.repository`. The analyzer must flag that data flow, and
must NOT flag the hardened variants (trusted-repo guard, base-repo checkout).
"""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

from blackheart import gha  # noqa: E402 -- needs yaml, which may be skipped

VULN = """\
name: Chained E2E
on:
  workflow_run:
    workflows: ['Trigger E2E']
    types: ['completed']
jobs:
  fetch:
    runs-on: ubuntu-latest
    outputs:
      repository: ${{ steps.ctx.outputs.REPO }}
      sha: ${{ steps.ctx.outputs.SHA }}
    steps:
      - uses: actions/download-artifact@v5
        with:
          name: repo_name
          run-id: ${{ github.event.workflow_run.id }}
      - id: ctx
        env:
          REPO: ${{ needs.fetch.outputs.repo_name || github.repository }}
          SHA: ${{ github.event.workflow_run.head_sha }}
        run: echo "REPO=$REPO" >> "$GITHUB_OUTPUT"
  test:
    needs: fetch
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          repository: ${{ needs.fetch.outputs.repository }}
          ref: ${{ needs.fetch.outputs.sha }}
      - run: npm ci
"""

GUARDED = VULN.replace(
    "  test:\n",
    "  test:\n    if: github.event.workflow_run.head_repository.full_name == github.repository\n",
)

BASE_CHECKOUT = VULN.replace(
    "          repository: ${{ needs.fetch.outputs.repository }}",
    "          repository: ${{ github.repository }}",
)


def _analyze(tmp_path: Path, text: str) -> list[gha.Candidate]:
    p = tmp_path / "wf.yml"
    p.write_text(text)
    return gha.analyze_file(p)


def test_flags_workflow_run_artifact_checkout(tmp_path):
    cands = _analyze(tmp_path, VULN)
    assert cands, "the artifact-driven checkout must be flagged"
    assert all(c.rule_id == gha.RULE_WORKFLOW_RUN_ARTIFACT_CHECKOUT for c in cands)
    assert all(c.severity == "high" for c in cands)
    # one candidate per affected job, not per with-key
    assert len(cands) == 1 and cands[0].job == "test"


def test_trusted_repo_guard_suppresses(tmp_path):
    assert _analyze(tmp_path, GUARDED) == []


def test_base_repo_checkout_suppresses(tmp_path):
    assert _analyze(tmp_path, BASE_CHECKOUT) == []


def test_no_workflow_run_trigger_not_flagged(tmp_path):
    text = VULN.replace("  workflow_run:\n    workflows: ['Trigger E2E']\n    types: ['completed']\n", "  pull_request:\n")
    assert _analyze(tmp_path, text) == []


def test_no_artifact_download_not_flagged(tmp_path):
    text = VULN.replace("      - uses: actions/download-artifact@v5\n        with:\n          name: repo_name\n          run-id: ${{ github.event.workflow_run.id }}\n", "")
    assert _analyze(tmp_path, text) == []


def test_candidate_carries_precondition_and_remediation(tmp_path):
    (c,) = _analyze(tmp_path, VULN)
    assert c.precondition and c.remediation
    assert "head_repository" in c.remediation
    assert any("repository:" in e for e in c.evidence)


def test_analyze_tree_walks_a_corpus_of_repositories(tmp_path):
    for repo in ("repo-a", "repo-b"):
        d = tmp_path / repo / ".github" / "workflows"
        d.mkdir(parents=True)
        (d / "ci.yml").write_text(VULN)
    files = {c.file for c in gha.analyze_tree(tmp_path)}
    assert len(files) == 2


def test_render_and_json(tmp_path):
    cands = _analyze(tmp_path, VULN)
    assert "GH-WORKFLOW-RUN-ARTIFACT-CHECKOUT" in gha.render(cands)
    assert gha.to_json(cands).startswith("[")
    assert "no reachable" in gha.render([])


# --- Rule 2: pull_request_target untrusted checkout ---------------------------

PRT_VULN = """\
name: pwn request
on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          repository: ${{ github.event.pull_request.head.repo.full_name }}
      - run: npm ci && npm test
"""


def test_flags_pull_request_target_untrusted_checkout(tmp_path):
    (c,) = _analyze(tmp_path, PRT_VULN)
    assert c.rule_id == gha.RULE_PR_TARGET_UNTRUSTED_CHECKOUT
    assert c.severity == "high"
    assert c.source and c.trust_transition and c.impact


def test_pr_target_without_privilege_not_flagged(tmp_path):
    text = PRT_VULN.replace("permissions:\n  contents: write\n", "")
    assert _analyze(tmp_path, text) == []


def test_pr_target_checkout_of_base_repo_not_flagged(tmp_path):
    text = PRT_VULN.replace(
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "          repository: ${{ github.event.pull_request.head.repo.full_name }}\n",
        "          ref: ${{ github.sha }}\n")
    assert _analyze(tmp_path, text) == []


# --- Rule 3: untrusted script injection ---------------------------------------

INJECT_VULN = """\
name: triage
on:
  issue_comment:
    types: [created]
permissions:
  contents: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.comment.body }}" >> out.txt
"""


def test_flags_untrusted_script_injection(tmp_path):
    (c,) = _analyze(tmp_path, INJECT_VULN)
    assert c.rule_id == gha.RULE_UNTRUSTED_SCRIPT_INJECTION
    assert "github.event.comment.body" in c.message


def test_script_injection_via_env_not_flagged(tmp_path):
    text = INJECT_VULN.replace(
        '      - run: echo "${{ github.event.comment.body }}" >> out.txt\n',
        "      - env:\n          BODY: ${{ github.event.comment.body }}\n"
        '        run: echo "$BODY" >> out.txt\n')
    assert _analyze(tmp_path, text) == []


def test_trusted_trigger_not_flagged_for_injection(tmp_path):
    text = INJECT_VULN.replace("  issue_comment:\n    types: [created]\n", "  push:\n")
    assert _analyze(tmp_path, text) == []


# --- Rule 4: unauthenticated comment drives a privileged action ---------------

# The shape of bazelbuild/bazel-central-registry's skip_check.yml and
# handle_comment.yml: any account may comment '@bot <command>' on any PR, and the
# job hands a PAT to the command handler. The comment-prefix test is not an actor
# check, so the workflow is unguarded.
COMMENT_BOT = """\
name: skip_check
on:
  issue_comment:
    types: [created, edited]
permissions:
  contents: read
jobs:
  comment_bot:
    if: startsWith(github.event.comment.body, '@bazel-io skip_check ')
    runs-on: ubuntu-latest
    permissions:
      issues: write
    steps:
      - uses: step-security/harden-runner@a0aec960f8e7f7f2a0335a089fb53d28a4bedeab
      - uses: bazelbuild/continuous-integration/actions/bcr-pr-reviewer@7afbb2fc86b7d22df3372009919f467086cce73d
        with:
          token: ${{ secrets.BCR_PR_REVIEW_HELPER_TOKEN }}
          action-type: skip_check
"""

COMMENT_BOT_GUARDED = COMMENT_BOT.replace(
    "    if: startsWith(github.event.comment.body, '@bazel-io skip_check ')\n",
    "    if: |\n"
    "      startsWith(github.event.comment.body, '@bazel-io skip_check ') &&\n"
    "      contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), "
    "github.event.comment.author_association)\n",
)

# A state-changing command with a write-scoped token is the same class without
# an action in between.
COMMENT_GH_CLI = """\
name: close duplicate
on:
  issue_comment:
    types: [created]
permissions:
  pull-requests: write
jobs:
  close:
    runs-on: ubuntu-latest
    steps:
      - env:
          GH_TOKEN: ${{ github.token }}
        run: gh pr close "${{ github.event.issue.number }}"
"""


def test_flags_unauthenticated_comment_action(tmp_path):
    (c,) = _analyze(tmp_path, COMMENT_BOT)
    assert c.rule_id == gha.RULE_UNAUTHENTICATED_COMMENT_ACTION
    assert c.severity == "high"
    assert "BCR_PR_REVIEW_HELPER_TOKEN" in c.message
    assert c.source and c.trust_transition and c.impact
    assert any("credential:" in e for e in c.evidence)


def test_author_association_guard_suppresses(tmp_path):
    """The guarded twin: the sibling gemini-review workflow carries this check."""
    assert _analyze(tmp_path, COMMENT_BOT_GUARDED) == []


def test_step_level_actor_guard_suppresses(tmp_path):
    guarded = COMMENT_BOT.replace(
        "      - uses: bazelbuild/continuous-integration",
        "      - if: github.event.comment.author_association == 'OWNER'\n"
        "        uses: bazelbuild/continuous-integration",
    )
    assert _analyze(tmp_path, guarded) == []


def test_flags_state_changing_command_with_write_token(tmp_path):
    (c,) = _analyze(tmp_path, COMMENT_GH_CLI)
    assert c.rule_id == gha.RULE_UNAUTHENTICATED_COMMENT_ACTION
    assert c.severity == "medium"
    assert "gh pr close" in c.consumer or "state-changing command" in c.consumer


def test_command_without_write_permission_not_flagged(tmp_path):
    text = COMMENT_GH_CLI.replace("permissions:\n  pull-requests: write\n", "permissions:\n  contents: read\n")
    assert _analyze(tmp_path, text) == []


def test_read_only_comment_bot_not_flagged(tmp_path):
    """A comment prefix test plus an echo is not a privileged write."""
    text = COMMENT_BOT.replace(
        "      - uses: bazelbuild/continuous-integration/actions/bcr-pr-reviewer@7afbb2fc86b7d22df3372009919f467086cce73d\n"
        "        with:\n"
        "          token: ${{ secrets.BCR_PR_REVIEW_HELPER_TOKEN }}\n"
        "          action-type: skip_check\n",
        "      - run: echo \"thanks\"\n")
    assert _analyze(tmp_path, text) == []


def test_workflow_token_to_an_action_is_medium(tmp_path):
    """`secrets.GITHUB_TOKEN` is the workflow token, not a custom PAT."""
    text = COMMENT_BOT.replace("${{ secrets.BCR_PR_REVIEW_HELPER_TOKEN }}",
                               "${{ secrets.GITHUB_TOKEN }}")
    (c,) = _analyze(tmp_path, text)
    assert c.severity == "medium"


GUARD_ACTION_BOT = """\
name: benchmark
on:
  issue_comment:
    types: [created]
permissions: read-all
jobs:
  benchmark-compare:
    runs-on: ubuntu-latest
    if: github.event.issue.pull_request && startsWith(github.event.comment.body, '/benchmark ')
    steps:
      - uses: TheModdingInquisition/actions-team-membership@057d91bb80f2976a1bc6dfab5b4ae1da9aebbd89
        with:
          team: team
          organization: angular
          token: ${{ secrets.MEMBERSHIP_TOKEN }}
          exit: true
      - uses: peter-evans/create-or-update-comment@e8674b075228eee787fea43ef493e45ece1004c9
        with:
          comment-id: ${{ github.event.comment.id }}
          token: ${{ secrets.RESULTS_TOKEN }}
          reactions: rocket
"""

NEEDS_GATED_BOT = """\
name: review
on:
  issue_comment:
    types: [created]
permissions:
  contents: read
jobs:
  authorize:
    runs-on: ubuntu-latest
    if: contains(fromJSON('["OWNER", "MEMBER"]'), github.event.comment.author_association)
    outputs:
      authorized: ${{ steps.check.outputs.ok }}
    steps:
      - id: check
        run: echo "ok=true" >> "$GITHUB_OUTPUT"
  review:
    needs: authorize
    if: needs.authorize.outputs.authorized == 'true'
    runs-on: ubuntu-latest
    steps:
      - uses: bazelbuild/continuous-integration/actions/bcr-pr-reviewer@7afbb2fc86b7d22df3372009919f467086cce73d
        with:
          token: ${{ secrets.REVIEW_TOKEN }}
          action-type: handle_comment
"""

SWEEP_BOT = """\
name: close inactive issues
on:
  issue_comment:
    types: [created]
  schedule:
    - cron: "5 0 * * *"
permissions:
  issues: write
jobs:
  noResponse:
    runs-on: ubuntu-latest
    steps:
      - uses: lee-dohm/no-response@9bb0a4b5e6a45046f00353d5de7d90fb8bd773bb
        with:
          token: ${{ github.token }}
          daysUntilClose: 14
"""


def test_guard_action_before_the_credential_suppresses(tmp_path):
    """A team-membership action with exit:true gates the steps after it."""
    assert _analyze(tmp_path, GUARD_ACTION_BOT) == []


def test_needs_gated_authorization_suppresses(tmp_path):
    """A job whose dependency authorizes the actor is gated by it."""
    assert _analyze(tmp_path, NEEDS_GATED_BOT) == []


def test_comment_only_nudging_a_sweep_is_not_a_command(tmp_path):
    assert _analyze(tmp_path, SWEEP_BOT) == []


def test_comment_rule_needs_a_comment_trigger(tmp_path):
    text = COMMENT_BOT.replace("  issue_comment:\n    types: [created, edited]\n", "  pull_request:\n")
    assert _analyze(tmp_path, text) == []


def test_comment_rule_ignores_protected_environment(tmp_path):
    text = COMMENT_BOT.replace(
        "    runs-on: ubuntu-latest\n",
        "    runs-on: ubuntu-latest\n    environment: production\n")
    assert _analyze(tmp_path, text) == []


def test_the_two_real_bcr_workflows_are_flagged():
    """The finding this rule was written for must be reproducible from the clone."""
    root = Path("/workspace/targets/bcr/.github/workflows")
    if not root.is_dir():
        pytest.skip("the read-only BCR clone is not present")
    cands = [c for c in gha.analyze_tree(root.parent.parent)
             if c.rule_id == gha.RULE_UNAUTHENTICATED_COMMENT_ACTION]
    assert {Path(c.file).name for c in cands} == {"skip_check.yml", "handle_comment.yml"}
    assert all(c.severity == "high" for c in cands)
    # The sibling workflow that does check author_association must stay quiet.
    assert gha.analyze_file(root / "gemini_review.yml") == []


def test_real_oss001_workflow_is_detected():
    """The actual OSS-001 finding must be reproducible by this analyzer."""
    ev = Path(__file__).resolve().parent.parent / "research/private/findings/OSS-001/evidence"
    if not ev.is_dir():
        pytest.skip("private OSS-001 evidence not present (gitignored)")
    cands = gha.analyze_file(ev / "chained_e2e.yml")
    assert cands, "the pinned vulnerable workflow must be flagged"
    assert {c.job for c in cands} == {"e2e_linux", "e2e_mac", "e2e_windows", "evals"}
    assert gha.analyze_file(ev / "trigger_e2e.yml") == []
