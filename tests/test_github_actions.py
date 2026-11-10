"""Regression tests for the GitHub Actions supply-chain analyzer.

Each fixture is a small workflow written to a temporary directory; the analyzer is
run against the real file, and the real rule functions execute. Nothing is mocked.
"""

from __future__ import annotations

from pathlib import Path

from blackheart import github_actions as gh


def _write(tmp_path: Path, name: str, body: str) -> Path:
    d = tmp_path / ".github" / "workflows"
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_text(body)
    return p


def _rules(cands) -> set[str]:
    return {c.rule_id for c in cands}


# --- script injection -------------------------------------------------------

def test_issue_comment_title_in_run_is_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
name: t
on: issue_comment
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Hi ${{ github.event.issue.title }}"
""")
    cands = gh.analyze_file(p)
    assert "GH-SCRIPT-INJECTION" in _rules(cands)


def test_head_ref_in_run_is_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on: pull_request
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.head_ref }}
""")
    assert "GH-SCRIPT-INJECTION" in _rules(gh.analyze_file(p))


def test_commit_sha_is_not_flagged_as_injection(tmp_path):
    """A commit SHA cannot carry shell metacharacters; must not be a false positive."""
    p = _write(tmp_path, "x.yml", """
on: pull_request
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.pull_request.base.sha }} ${{ github.event.pull_request.head.sha }}
""")
    assert "GH-SCRIPT-INJECTION" not in _rules(gh.analyze_file(p))


def test_issue_number_is_not_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on: issue_comment
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr view ${{ github.event.issue.number }}
""")
    assert "GH-SCRIPT-INJECTION" not in _rules(gh.analyze_file(p))


def test_if_line_after_run_is_not_flagged(tmp_path):
    """An `if:` key on the line after `run:` is not a shell sink (real false positive)."""
    p = _write(tmp_path, "x.yml", """
on: pull_request
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - name: build
        run: make
        if: ${{ steps.check.outputs.match == 'true' }}
""")
    assert "GH-SCRIPT-INJECTION" not in _rules(gh.analyze_file(p))


def test_injection_inside_block_scalar_is_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on: issue_comment
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "title: ${{ github.event.issue.title }}"
          echo done
""")
    assert "GH-SCRIPT-INJECTION" in _rules(gh.analyze_file(p))


# --- pull_request_target ----------------------------------------------------

def test_pr_target_with_head_sha_checkout_is_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on:
  pull_request_target:
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abc
        with:
          ref: ${{ github.event.pull_request.head.sha }}
""")
    assert "GH-PR-TARGET-UNTRUSTED-CHECKOUT" in _rules(gh.analyze_file(p))


def test_pr_target_checkout_of_default_branch_is_not_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on:
  pull_request_target:
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abc
        with:
          ref: ${{ github.event.repository.default_branch }}
""")
    assert "GH-PR-TARGET-UNTRUSTED-CHECKOUT" not in _rules(gh.analyze_file(p))


# --- workflow_run -----------------------------------------------------------

def test_workflow_run_head_sha_is_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abc
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
""")
    assert "GH-WORKFLOW-RUN-PRIVILEGE" in _rules(gh.analyze_file(p))


def test_workflow_run_without_head_ref_is_not_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abc
""")
    assert "GH-WORKFLOW-RUN-PRIVILEGE" not in _rules(gh.analyze_file(p))


# --- write-all --------------------------------------------------------------

def test_write_all_is_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on: push
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
""")
    assert "GH-WRITE-ALL-PERMISSIONS" in _rules(gh.analyze_file(p))


# --- unpinned actions -------------------------------------------------------

def test_unpinned_action_is_flagged(tmp_path):
    p = _write(tmp_path, "x.yml", """
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
""")
    assert "GH-UNPINNED-ACTION" in _rules(gh.analyze_file(p))


def test_sha_pinned_action_is_not_flagged(tmp_path):
    sha = "0" * 40
    p = _write(tmp_path, "x.yml", f"""
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{sha}
""")
    assert "GH-UNPINNED-ACTION" not in _rules(gh.analyze_file(p))


# --- every candidate is honest ---------------------------------------------

def test_every_candidate_states_precondition_and_false_positive_note(tmp_path):
    p = _write(tmp_path, "x.yml", """
on: issue_comment
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo ${{ github.event.issue.title }}
""")
    cands = gh.analyze_file(p)
    assert cands
    for c in cands:
        assert c.precondition and c.why_reachable and c.false_positive_note and c.remediation
        assert c.severity in ("informational", "low", "medium", "high", "critical")
        assert c.confidence in ("low", "medium", "high")


def test_analyze_tree_finds_nested_workflows(tmp_path):
    _write(tmp_path, "a.yml", "on: push\njobs: {a: {runs-on: ubuntu-latest, steps: [{uses: actions/checkout@v4}]}}\n")
    _write(tmp_path, "b.yaml", "on: push\njobs: {a: {runs-on: ubuntu-latest, steps: [{uses: actions/setup-node@v4}]}}\n")
    cands = gh.analyze_tree(tmp_path)
    assert len({c.file for c in cands}) == 2


def test_analyze_tree_scans_a_corpus_of_repositories(tmp_path):
    """A directory of *repositories* (each with its own .github/workflows) is walked."""
    for repo, action in (("repo-a", "actions/checkout@v4"), ("repo-b", "actions/setup-node@v4")):
        d = tmp_path / repo / ".github" / "workflows"
        d.mkdir(parents=True)
        (d / "ci.yml").write_text(
            f"on: push\njobs: {{a: {{runs-on: ubuntu-latest, steps: [{{uses: {action}}}]}}}}\n"
        )
    files = {c.file for c in gh.analyze_tree(tmp_path)}
    assert len(files) == 2
    assert all("repo-" in f for f in files)


def test_clean_workflow_produces_no_candidates(tmp_path):
    sha = "a" * 40
    p = _write(tmp_path, "x.yml", f"""
on: push
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{sha}
      - run: echo hello
""")
    assert gh.analyze_file(p) == []
