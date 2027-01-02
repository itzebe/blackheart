"""The unattended chain: open the pull request, verify it, merge it, rescue a red main.

Three things had to be true before a change could land without a human, and only
the middle one existed:

``open``
    A pushed branch becomes a pull request on its own. A branch with no pull
    request is work nobody reviews; the workflow used to depend on an operator
    (or an agent) remembering to open one.

``merge``
    A pull request merges itself when ``ci`` on *its own head* concluded
    successfully. The gate is the run, never an opinion about the change: a fork
    is refused, a draft waits, ``no-automerge`` is the operator's veto, and a
    change that carries a finding or a submission package is never merged --
    those decisions stay human because the evidence and bounty gates exist so
    that they are not automatic. The merge names the head it verified, so a
    commit pushed after ``ci`` finished is not merged by the run that checked the
    older head.

``rescue``
    A red ``main`` repairs itself. The workflow that merged the change is the
    one that has to answer for it: when ``ci`` fails on ``main``, the failing
    head is re-run once (a flake is not a breakage), and if it fails again the
    commit is *reverted* rather than patched. A machine may restore the last
    known-good state; it may not invent a fix to a defect it does not
    understand. The revert travels as its own pull request, so it passes the
    same gate as any other change.

The decision logic lives here, not in YAML, because a shell script cannot be
unit-tested and this repository does not ship gates it cannot test. Every
function that decides returns a :class:`Decision` whose ``action`` is one word
and whose ``reason`` is a sentence an operator can act on; the ``Gh`` class is
the only thing that touches the network, and it takes an injected runner so the
tests drive it with a recorded transcript instead of a live repository.

Fail-closed rules, in the order they are applied:

* an unreadable pull request, run or commit is a refusal, never a pass;
* a fork is refused (its author never had push access to this repository);
* an artifact-bearing change is refused (evidence and bounty decisions are
  human);
* no ``ci`` run for the head is a *wait*, never a merge;
* a red ``ci`` is a refusal;
* a rescue with no attributable parent, or one that already ran for this head,
  escalates instead of reverting -- a revert loop is worse than a red main.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional, Sequence

# The one veto an operator keeps. A label that *grants* merging was removed
# because it added a human step without adding a check; a label that *stops* it
# is the operator's word, and the operator's word is the mission.
VETO_LABEL = "no-automerge"
CI_WORKFLOW = "ci"
DEFAULT_BRANCH = "main"
# A comment carrying this marker is the gate's own; a second sweep must not add another.
DECISION_MARKER = "<!-- blackheart-mergegate:decision -->"

# How far back the rescue looks for the commit that broke the default branch.
# A run concludes long after it started, so several changes can land behind the
# one that reddened it; the window is generous because a shallow one escalates
# on a breakage the walk could have attributed.
MAX_ATTRIBUTION_DEPTH = 20

# A change that carries one of these is never merged unattended: the evidence
# gate and the bounty gate exist so that those calls are made by a person.
FORBIDDEN_PATH = re.compile(
    r"(^|/)(research/private/|findings/|evidence/|reports/)"
    r"|MISSION\.md$"
    r"|submission[^/]*\.(json|md|pdf)$"
    r"|\.finding\.json$"
)

# Actions a decision can carry. ``WAIT`` is not a failure: an event will arrive.
MERGE = "MERGE"
WAIT = "WAIT"
REFUSE = "REFUSE"
NOOP = "NOOP"
OPEN = "OPEN"
RERUN = "RERUN"
REVERT = "REVERT"
ESCALATE = "ESCALATE"


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str
    # True only when *this* run executed the merge: a merge performed with
    # GITHUB_TOKEN raises no push event, so the merged result would never be
    # verified unless this run starts that run itself.
    merged_here: bool = False

    @property
    def is_failure(self) -> bool:
        return self.action in (REFUSE, ESCALATE)


@dataclass(frozen=True)
class PullRequest:
    number: int
    url: str
    state: str
    draft: bool
    head_sha: str
    head_ref: str
    cross_repository: bool
    labels: tuple[str, ...] = ()
    base_ref: str = DEFAULT_BRANCH
    title: str = ""
    created_at: str = ""

    @classmethod
    def from_gh(cls, payload: dict) -> "PullRequest":
        return cls(
            number=int(payload["number"]),
            url=payload.get("url", ""),
            state=str(payload.get("state", "")).upper(),
            draft=bool(payload.get("isDraft")),
            head_sha=str(payload.get("headRefOid", "")),
            head_ref=str(payload.get("headRefName", "")),
            cross_repository=bool(payload.get("isCrossRepository")),
            labels=tuple(sorted(str(label["name"]) for label in payload.get("labels") or [])),
            base_ref=str(payload.get("baseRefName", DEFAULT_BRANCH)),
            title=str(payload.get("title", "")),
            created_at=str(payload.get("createdAt", "")),
        )


@dataclass(frozen=True)
class Run:
    database_id: int
    event: str
    status: str
    conclusion: Optional[str]
    head_sha: str
    head_branch: str = ""
    # 1 for the original run, 2 after one re-run. The rescue re-runs a failure
    # once, and that re-run's completion fires the rescue again -- so the
    # attempt is what stops it re-running its own re-run in a loop.
    attempt: int = 1

    @classmethod
    def from_gh(cls, payload: dict) -> "Run":
        return cls(
            database_id=int(payload.get("databaseId") or payload.get("id") or 0),
            event=str(payload.get("event", "")),
            status=str(payload.get("status", "")),
            conclusion=payload.get("conclusion"),
            head_sha=str(payload.get("headSha") or payload.get("head_sha") or ""),
            head_branch=str(payload.get("headBranch") or payload.get("head_branch") or ""),
            attempt=int(payload.get("attempt") or 1),
        )


# ---------------------------------------------------------------------------
# Pure decisions
# ---------------------------------------------------------------------------


def artifacts_in(paths: Sequence[str]) -> tuple[str, ...]:
    """The changed paths that make a change ineligible for an unattended merge."""
    return tuple(sorted(p for p in paths if p and FORBIDDEN_PATH.search(p)))


def merge_decision(
    pr: Optional[PullRequest],
    run: Optional[Run],
    *,
    changed_paths: Sequence[str] = (),
    veto_label: str = VETO_LABEL,
) -> Decision:
    """Decide whether this pull request merges now, waits, or is refused.

    The order matters: an unreadable pull request is refused before anything
    about its checks is considered, and a fork is refused before its run is
    read, because a fork's green run proves a tree this repository does not own.
    """
    if pr is None:
        return Decision(REFUSE, "the pull request could not be read")
    if pr.state in ("MERGED", "CLOSED"):
        return Decision(NOOP, f"the pull request is already {pr.state.lower()}")
    if pr.state != "OPEN":
        return Decision(REFUSE, f"the pull request state is {pr.state or 'unknown'}")
    if pr.cross_repository:
        return Decision(
            REFUSE,
            "the head is a fork: its author never had push access to this "
            "repository, so its green run is not evidence about this tree",
        )
    if pr.draft:
        return Decision(WAIT, "the pull request is a draft; mark it ready and it merges itself")
    if veto_label in pr.labels:
        return Decision(WAIT, f"the operator vetoed this change with the {veto_label!r} label")
    artifacts = artifacts_in(changed_paths)
    if artifacts:
        return Decision(
            REFUSE,
            "the change carries finding, evidence or submission artifacts, which "
            "are never merged unattended: " + ", ".join(artifacts[:5]),
        )
    if run is None:
        return Decision(WAIT, "no ci run exists for this head yet")
    if run.head_sha and pr.head_sha and run.head_sha != pr.head_sha:
        return Decision(
            WAIT,
            f"the newest ci run is for {run.head_sha[:8]}, not this head "
            f"{pr.head_sha[:8]}; the run that matters is still to come",
        )
    if run.status != "completed":
        return Decision(WAIT, f"ci on this head is {run.status or 'queued'}")
    if run.conclusion != "success":
        return Decision(REFUSE, f"ci on this head concluded {run.conclusion or 'unknown'}")
    return Decision(MERGE, f"ci on {pr.head_sha[:8]} concluded success")


def open_pr_decision(
    *,
    branch: str,
    existing: Optional[PullRequest],
    message: str,
    base: str = DEFAULT_BRANCH,
) -> Decision:
    """Decide whether a pushed branch should get a pull request of its own."""
    if not branch:
        return Decision(NOOP, "no branch was named")
    if branch == base:
        return Decision(NOOP, f"{base} is the base branch, not a change")
    if branch.startswith("dependabot/"):
        return Decision(NOOP, "dependabot opens its own pull request")
    if existing is not None:
        return Decision(NOOP, f"the branch already has pull request #{existing.number}")
    if "[no-pr]" in message:
        return Decision(NOOP, "the commit message asks for no pull request")
    if not message.strip():
        return Decision(REFUSE, "the head commit has no message to title the pull request with")
    return Decision(OPEN, f"{branch} has no pull request")


def rescue_decision(
    *,
    head_sha: str,
    main_sha: str,
    head_conclusion: Optional[str],
    parent_conclusion: Optional[str],
    rerun_conclusion: Optional[str] = None,
    rescue_exists: bool = False,
    rerun_allowed: bool = True,
    culprit_is_ancestor: bool = False,
) -> Decision:
    """Decide whether a red ``main`` is repaired by reverting its head commit.

    The commit is only reverted when the breakage is attributable to it: its
    parent must have been green, the failure must survive one re-run, and no
    rescue may already exist for this head. Anything else escalates to a person,
    because a machine that keeps reverting is a machine that can walk main back
    through a week of work.
    """
    if not head_sha or not main_sha:
        return Decision(REFUSE, "the failing head or the current main head is unknown")
    if head_sha != main_sha and not culprit_is_ancestor:
        return Decision(
            NOOP,
            f"main has moved to {main_sha[:8]}; the failing commit {head_sha[:8]} no "
            "longer owns the verdict",
        )
    if head_conclusion != "failure":
        return Decision(NOOP, f"ci on main concluded {head_conclusion or 'unknown'}, not a failure")
    if rescue_exists:
        return Decision(
            ESCALATE,
            f"a rescue already exists for {head_sha[:8]}; a second revert would "
            "revert the revert, so a person decides what happens next",
        )
    if rerun_allowed and rerun_conclusion is None:
        return Decision(RERUN, "re-running the failed jobs once before blaming the commit")
    if rerun_conclusion == "success":
        return Decision(NOOP, "the re-run passed: the failure was a flake, main is green")
    if parent_conclusion != "success":
        return Decision(
            ESCALATE,
            f"the parent commit's ci concluded {parent_conclusion or 'unknown'}, so "
            "main was already red: reverting one commit would not restore green",
        )
    return Decision(
        REVERT,
        f"ci failed twice on {head_sha[:8]} and its parent was green: reverting "
        "the commit restores the last known-good state",
    )


def on_history(gh: "Gh", sha: str, head: str, *, depth: int = MAX_ATTRIBUTION_DEPTH) -> bool:
    """Whether ``sha`` is the head of the default branch or one of its ancestors."""
    walker: Optional[str] = head
    for _ in range(depth):
        if walker is None:
            return False
        if walker == sha:
            return True
        walker = gh.commit_parent(walker)
    return False


def attribute_failure(
    gh: "Gh", sha: str, *, depth: int = MAX_ATTRIBUTION_DEPTH
) -> "tuple[Optional[str], Optional[Run], Optional[str]]":
    """The newest commit on the branch whose own ci failed while its parent's was green.

    ``main`` keeps moving while a red run is still finishing, so the commit that
    owns the verdict is usually not the head. Reverting the head would then
    revert a change that did nothing, and leave the breakage in place -- the
    revert looks like a repair and is not one. The boundary between a green run
    and a red one is the only attribution a machine may act on.
    """
    red: list[str] = []
    saw_green = False
    walker: Optional[str] = sha
    for _ in range(depth):
        if walker is None:
            break
        run = gh.newest_run(walker)
        if run is not None and run.conclusion == "success":
            saw_green = True
            break
        if run is not None and run.conclusion == "failure":
            red.append(walker)
        walker = gh.commit_parent(walker)
    if not saw_green or not red:
        # Nothing green in the window: there is no boundary to attribute to.
        return None, None, None
    # The oldest failing commit in the contiguous red stretch: the newest change
    # after the last known-green commit. A commit in between with *no* run (a
    # merge that predates the gate's own dispatch) is not evidence of green, so
    # it is walked past rather than treated as a boundary.
    culprit = red[-1]
    return culprit, gh.newest_run(culprit), "success"


def revert_branch_name(head_sha: str) -> str:
    return f"rescue/revert-{head_sha[:7]}"


def revert_title(pr_title: str, head_sha: str) -> str:
    subject = pr_title.strip() or "the commit that reddened main"
    return f"rescue: revert {subject} ({head_sha[:7]})"


# ---------------------------------------------------------------------------
# The only thing that touches the network
# ---------------------------------------------------------------------------

Runner = Callable[[Sequence[str]], "Completed"]


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def _subprocess_runner(command: Sequence[str]) -> Completed:
    result = subprocess.run(  # noqa: S603 - argv only, never a shell
        list(command), capture_output=True, text=True, check=False
    )
    return Completed(result.returncode, result.stdout, result.stderr)


class Gh:
    """The GitHub surface the gate needs, in one place, over an injected runner."""

    def __init__(self, repo: str, runner: Runner = _subprocess_runner, *, sleep=time.sleep):
        self.repo = repo
        self._run = runner
        self._sleep = sleep

    # -- primitives ---------------------------------------------------------
    def call(self, *args: str) -> Completed:
        return self._run(["gh", *args])

    def json(self, *args: str) -> Optional[dict]:
        result = self.call(*args)
        if not result.ok:
            return None
        try:
            return json.loads(result.stdout or "null")
        except json.JSONDecodeError:
            return None

    def json_list(self, *args: str) -> list[dict]:
        payload = self.json(*args)
        return payload if isinstance(payload, list) else []

    # -- reads --------------------------------------------------------------
    def pull_request(self, number: int) -> Optional[PullRequest]:
        fields = ("number,url,state,isDraft,headRefOid,headRefName,isCrossRepository,labels,"
                  "baseRefName,title,createdAt")
        payload = self.json("pr", "view", str(number), "--repo", self.repo, "--json", fields)
        return PullRequest.from_gh(payload) if payload else None

    def open_pull_request_numbers(self, limit: int = 50) -> list[int]:
        return [
            int(row["number"])
            for row in self.json_list(
                "pr", "list", "--repo", self.repo, "--state", "open",
                "--limit", str(limit), "--json", "number",
            )
        ]

    def pull_request_by_branch(self, branch: str) -> Optional[PullRequest]:
        """The open pull request whose head is ``branch``, if there is one."""
        for candidate in self.json_list(
            "pr", "list", "--repo", self.repo, "--head", branch, "--state", "open",
            "--limit", "1", "--json", "number",
        ):
            return self.pull_request(int(candidate["number"]))
        return None

    def pull_request_for_commit(self, sha: str) -> Optional[PullRequest]:
        """The pull request a commit belongs to, in any state (merged included)."""
        payload = self.json("api", f"repos/{self.repo}/commits/{sha}/pulls")
        if not isinstance(payload, list) or not payload:
            return None
        first = payload[0]
        number = first.get("number")
        if number is None:
            return None
        pr = self.pull_request(int(number))
        if pr is not None:
            return pr
        return PullRequest(
            number=int(number),
            url=str(first.get("html_url", "")),
            state=str(first.get("state", "")).upper(),
            draft=bool(first.get("draft")),
            head_sha=str((first.get("head") or {}).get("sha", "")),
            head_ref=str((first.get("head") or {}).get("ref", "")),
            cross_repository=bool((first.get("head") or {}).get("repo") or False) is False,
        )

    def pull_request_for_head(self, head_sha: str) -> Optional[PullRequest]:
        for candidate in self.json_list(
            "pr", "list", "--repo", self.repo, "--state", "open", "--limit", "50",
            "--json", "number",
        ):
            pr = self.pull_request(int(candidate["number"]))
            if pr is not None and pr.head_sha == head_sha:
                return pr
        return None

    def changed_paths(self, number: int) -> tuple[str, ...]:
        result = self.call("pr", "diff", str(number), "--repo", self.repo, "--name-only")
        if not result.ok:
            return ()
        return tuple(line.strip() for line in result.stdout.splitlines() if line.strip())

    def runs_for(self, sha: str) -> list[Run]:
        payload = self.json_list(
            "run", "list", "--repo", self.repo, "--workflow", CI_WORKFLOW,
            "--commit", sha, "--limit", "20",
            "--json", "databaseId,event,status,conclusion,headSha,attempt",
        )
        return [Run.from_gh(entry) for entry in payload]

    def newest_run(self, sha: str, *, prefer_event: Optional[str] = None) -> Optional[Run]:
        runs = self.runs_for(sha)
        if not runs:
            return None
        if prefer_event is not None:
            preferred = [r for r in runs if r.event == prefer_event]
            if preferred:
                return preferred[0]
        return runs[0]

    def commit_parent(self, sha: str) -> Optional[str]:
        payload = self.json("api", f"repos/{self.repo}/commits/{sha}")
        if not payload:
            return None
        parents = payload.get("parents") or []
        return str(parents[0]["sha"]) if parents else None

    def default_branch(self) -> str:
        payload = self.json("repo", "view", self.repo, "--json", "defaultBranchRef")
        if payload and payload.get("defaultBranchRef"):
            return str(payload["defaultBranchRef"]["name"])
        return DEFAULT_BRANCH

    def head_sha(self, branch: str) -> Optional[str]:
        payload = self.json("api", f"repos/{self.repo}/git/ref/heads/{branch}")
        if payload and payload.get("object"):
            return str(payload["object"]["sha"])
        return None

    def branch_exists(self, branch: str) -> bool:
        return self.head_sha(branch) is not None

    def commit_message(self, sha: str) -> str:
        payload = self.json("api", f"repos/{self.repo}/commits/{sha}")
        return str((payload or {}).get("commit", {}).get("message", ""))

    # -- writes -------------------------------------------------------------
    def comment(self, number: int, body: str) -> Completed:
        return self.call("pr", "comment", str(number), "--repo", self.repo, "--body", body)

    def comments(self, number: int) -> list[str]:
        """The pull request's own comment bodies, oldest first."""
        return [
            str(item.get("body") or "")
            for item in self.json_list(
                "pr", "view", str(number), "--repo", self.repo, "--json", "comments",
                "--jq", ".comments",
            )
        ]

    def merge(self, number: int, head_sha: str) -> Completed:
        return self.call(
            "pr", "merge", str(number), "--repo", self.repo,
            "--squash", "--match-head-commit", head_sha,
        )

    def open_pull_request(self, *, head: str, base: str, title: str, body: str) -> Completed:
        return self.call(
            "pr", "create", "--repo", self.repo, "--base", base, "--head", head,
            "--title", title, "--body", body,
        )

    def dispatch_ci(self, ref: str) -> Completed:
        return self.call("workflow", "run", CI_WORKFLOW, "--repo", self.repo, "--ref", ref)

    def rerun_failed(self, run_id: int) -> Completed:
        return self.call("run", "rerun", str(run_id), "--repo", self.repo, "--failed")

    def run_state(self, run_id: int) -> Optional[Run]:
        payload = self.json(
            "run", "view", str(run_id), "--repo", self.repo,
            "--json", "databaseId,event,status,conclusion,headSha,headBranch,attempt",
        )
        return Run.from_gh(payload) if payload else None

    def wait_for_rerun(
        self, run_id: int, *, minutes: int, poll_seconds: int = 30, grace_seconds: int = 180
    ) -> Optional[Run]:
        """Wait for a *re-run* to finish without reading the run it replaced.

        Right after ``gh run rerun`` the API still reports the old conclusion for
        a while, so a naive wait returns immediately with the failure that
        triggered the rescue -- and the flake check never happens. A completion
        is only believed once the run has been seen running again, or after the
        grace period, whichever comes first.
        """
        start = time.monotonic()
        seen_running = False
        while time.monotonic() - start < minutes * 60:
            run = self.run_state(run_id)
            if run is not None:
                if run.status != "completed":
                    seen_running = True
                elif seen_running or time.monotonic() - start > grace_seconds:
                    return run
            self._sleep(poll_seconds)
        return None

    def wait_for_run(self, run_id: int, *, minutes: int, poll_seconds: int = 60) -> Optional[Run]:
        deadline = time.monotonic() + minutes * 60
        while time.monotonic() < deadline:
            run = self.run_state(run_id)
            if run is not None and run.status == "completed":
                return run
            self._sleep(poll_seconds)
        return None


# ---------------------------------------------------------------------------
# The three operations the workflows call
# ---------------------------------------------------------------------------


class Git:
    """The local checkout the rescue needs, over an injected runner."""

    def __init__(self, root: str = ".", runner: Runner = _subprocess_runner):
        self.root = root
        self._run = runner

    def call(self, *args: str) -> Completed:
        return self._run(["git", "-C", self.root, *args])

    def checkout_branch_at(self, branch: str, sha: str) -> Completed:
        return self.call("checkout", "-B", branch, sha)

    def revert(self, sha: str) -> Completed:
        return self.call("revert", "--no-edit", sha)

    def push(self, branch: str) -> Completed:
        return self.call("push", "origin", f"{branch}:{branch}")


def surface_decision(gh: Gh, pr: PullRequest, decision: Decision) -> bool:
    """Tell the pull request why the gate is not merging it -- once, where a person looks.

    The reason used to live only in the workflow log, so an instruction only a
    person can act on ("the pull request is a draft; mark it ready") was invisible
    in the place that person looks. Measured on this repository: a green pull
    request waited while the answer sat in a log nobody had opened.

    One comment per pull request, never one per sweep: the sweep runs every ten
    minutes, and a comment storm is its own defect.
    """
    if decision.action not in (WAIT, REFUSE):
        return False
    for body in gh.comments(pr.number):
        if DECISION_MARKER in body:
            return False
    gh.comment(pr.number, f"{DECISION_MARKER}\n**mergegate: {decision.action}** -- {decision.reason}")
    return True


def decide_and_merge(
    gh: Gh,
    *,
    number: Optional[int] = None,
    head_sha: Optional[str] = None,
    wait_minutes: int = 0,
    apply: bool = True,
) -> Decision:
    """Read the pull request and its run, then merge it if the gate allows."""
    pr = gh.pull_request(number) if number is not None else None
    if pr is None and head_sha:
        pr = gh.pull_request_for_head(head_sha)
        if pr is None:
            # A run can finish *after* its pull request was merged (two runs for
            # one head: the pull request's own and a dispatched one). That is not
            # a failure to merge; there is simply nothing left to merge.
            closed = gh.pull_request_for_commit(head_sha)
            if closed is not None and closed.state in ("MERGED", "CLOSED"):
                return Decision(NOOP, f"the pull request for this head is already {closed.state.lower()}")
    if pr is None:
        return Decision(REFUSE, "no pull request matches this head")

    run = gh.newest_run(pr.head_sha)
    if run is not None and run.status != "completed" and wait_minutes > 0:
        waited = gh.wait_for_run(run.database_id, minutes=wait_minutes)
        if waited is not None:
            run = waited

    decision = merge_decision(pr, run, changed_paths=gh.changed_paths(pr.number))
    if decision.action != MERGE:
        if apply:
            surface_decision(gh, pr, decision)
        return decision
    if not apply:
        return decision

    merged = gh.merge(pr.number, pr.head_sha)
    if merged.ok:
        return Decision(MERGE, f"merged #{pr.number} at {pr.head_sha[:8]}", merged_here=True)

    # A concurrent run may have merged the same head between the decision and
    # the merge; that is success, not a failure.
    after = gh.pull_request(pr.number)
    if after is not None and after.state == "MERGED":
        return Decision(MERGE, f"#{pr.number} was merged by another run")
    if after is not None and after.head_sha != pr.head_sha:
        return Decision(
            WAIT,
            f"the head moved to {after.head_sha[:8]} after ci ran on {pr.head_sha[:8]}; "
            "the new head runs its own ci and its own merge",
        )
    return Decision(REFUSE, "the merge command failed: " + (merged.stderr.strip() or "no output"))


def _older_than(pr: PullRequest, hours: float) -> bool:
    """Whether the pull request was created longer ago than ``hours``."""
    if not pr.created_at:
        return True  # an unknown age is not "recent"
    try:
        created = datetime.fromisoformat(pr.created_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    return (datetime.now(timezone.utc) - created).total_seconds() > hours * 3600


def sweep(
    gh: Gh, *, limit: int = 30, max_merges: int = 5, dispatch_ci: bool = True,
    max_age_hours: Optional[float] = 6.0, apply: bool = True,
) -> list[tuple[int, Decision]]:
    """Ask every open pull request the gate's question, and merge the green ones.

    A `workflow_run` event can be dropped (GitHub does that under load), and a
    pull request whose completion was dropped waits forever -- measured on this
    repository: a green pull request sat unmerged for over an hour because the
    gate's run for its completion answered "ci is in progress" and no second
    event ever arrived. The sweep is the recovery: it re-asks every open pull
    request, so the chain does not depend on every event arriving.

    Only recent pull requests are swept: a dropped event is a problem of the last
    few hours, and re-asking a month-old green pull request would merge a
    dependency bump nobody is watching. An older one is reported, never merged.
    """
    out: list[tuple[int, Decision]] = []
    merges = 0
    for number in gh.open_pull_request_numbers(limit=limit):
        pr = gh.pull_request(number)
        if pr is None:
            continue
        if max_age_hours is not None and _older_than(pr, max_age_hours):
            out.append((number, Decision(
                NOOP, f"older than {max_age_hours}h; the sweep only recovers recent events")))
            continue
        decision = decide_and_merge(gh, number=number, apply=apply and merges < max_merges)
        if decision.merged_here:
            merges += 1
            if dispatch_ci:
                gh.dispatch_ci(gh.default_branch())
        out.append((number, decision))
    return out


def open_pull_request_for(
    gh: Gh, *, branch: str, base: Optional[str] = None, dispatch_ci: bool = True,
    apply: bool = True,
) -> Decision:
    """Give a pushed branch its pull request, and start the run that will gate it."""
    base = base or gh.default_branch()
    head_sha = gh.head_sha(branch)
    if head_sha is None:
        return Decision(REFUSE, f"the branch {branch!r} does not exist on the remote")
    message = gh.commit_message(head_sha)
    # Keyed by branch, not by commit: a second push to a branch that already has
    # a pull request must not try to open a second one for the same branch.
    existing = gh.pull_request_by_branch(branch)
    decision = open_pr_decision(branch=branch, existing=existing, message=message, base=base)
    if decision.action != OPEN:
        return _gate_the_new_head(
            gh, branch=branch, head_sha=head_sha, existing=existing,
            decision=decision, dispatch_ci=dispatch_ci, apply=apply,
        )
    if not apply:
        return decision

    title = message.splitlines()[0].strip() if message.strip() else branch
    body = "\n".join(message.splitlines()[1:]).strip()
    body = (
        (body + "\n\n" if body else "")
        + "Opened automatically for a pushed branch. It merges itself when `ci` on "
        "its own head concludes successfully; add `no-automerge` to hold it, or "
        "`[no-pr]` to a commit message to keep a branch out of the queue."
    )
    created = gh.open_pull_request(head=branch, base=base, title=title, body=body)
    if not created.ok:
        return Decision(REFUSE, "opening the pull request failed: " + created.stderr.strip())

    # A pull request opened with GITHUB_TOKEN does not start a workflow (GitHub
    # suppresses the events it raises), so the run the gate waits for is started
    # here by name. Without this the pull request would wait for a run that never
    # exists, which is a silent stop, not a gate.
    if dispatch_ci and gh.newest_run(head_sha) is None:
        gh.dispatch_ci(branch)
    return Decision(OPEN, f"opened a pull request for {branch} at {head_sha[:8]}")


def _gate_the_new_head(
    gh: Gh, *, branch: str, head_sha: str, existing: Optional[PullRequest],
    decision: Decision, dispatch_ci: bool, apply: bool,
) -> Decision:
    """Start the run for a new head on a branch that already has its pull request.

    A push made with the repository's own token raises no ``pull_request`` event
    (GitHub suppresses the events its token causes), so the second and later
    pushes to a branch waited for a run that would never exist. Measured on this
    repository: two pull requests sat "pending forever" until
    ``gh workflow run ci --ref BRANCH`` was typed by hand -- a silent stop, not a
    gate, and exactly the human step this workflow exists to remove.

    The dispatch is keyed to the head commit, so a head that already has a run is
    left alone and re-running `auto-pr` cannot spend the CI twice on one commit.
    An existing pull request is the only case that needs a run: a branch kept out
    of the queue by ``[no-pr]`` costs nothing here.
    """
    if not (dispatch_ci and apply and existing is not None):
        return decision
    if gh.newest_run(head_sha) is not None:
        return decision
    started = gh.dispatch_ci(branch)
    if not started.ok:
        # The head will not be gated, so this is a refusal and not a note: a gate
        # that cannot run must never read as a gate that passed.
        return Decision(
            REFUSE,
            f"{decision.reason}; starting ci for the new head failed: "
            f"{started.stderr.strip() or 'no output'}",
        )
    return Decision(
        decision.action,
        f"{decision.reason}; started ci for the new head {head_sha[:8]} by name",
    )


def rescue_main(
    gh: Gh,
    *,
    git: Optional[Git] = None,
    run_id: Optional[int] = None,
    rerun_allowed: bool = True,
    wait_minutes: int = 90,
    apply: bool = True,
) -> Decision:
    """Repair a red ``main``: re-run once, then revert the commit that broke it."""
    base = gh.default_branch()
    main_sha = gh.head_sha(base)
    if main_sha is None:
        return Decision(REFUSE, f"the head of {base} could not be read")

    run = gh.run_state(run_id) if run_id is not None else gh.newest_run(main_sha)
    if run is None:
        return Decision(REFUSE, "no ci run was found for the head of main")
    if run.conclusion != "failure":
        return Decision(NOOP, f"ci on main concluded {run.conclusion or 'unknown'}, not a failure")
    failing_sha = run.head_sha or main_sha
    if not on_history(gh, failing_sha, main_sha):
        return Decision(
            NOOP, f"the failing run {failing_sha[:8]} is not on the history of {base}"
        )
    # One re-run per failure, and never a re-run of a re-run: a re-run's
    # completion is itself a `workflow_run`, so re-running from there makes the
    # rescue retrigger itself -- measured, six rescues in six minutes.
    verdict = run
    if rerun_allowed and run.attempt <= 1:
        if not apply:
            return Decision(RERUN, "re-running the failed jobs once before blaming the commit")
        rerun = gh.rerun_failed(run.database_id)
        if not rerun.ok:
            return Decision(ESCALATE, "the failed jobs could not be re-run: " + rerun.stderr.strip())
        again = gh.wait_for_rerun(run.database_id, minutes=wait_minutes)
        if again is None:
            return Decision(WAIT, f"the re-run did not finish within {wait_minutes} minutes")
        if again.conclusion == "success":
            return Decision(NOOP, "the re-run passed: the failure was a flake, main is green")
        if again.conclusion != "failure":
            return Decision(
                WAIT,
                f"a re-run of the failing jobs concluded {again.conclusion or 'unknown'}; "
                "waiting for a verdict",
            )
        verdict = again

    culprit, culprit_run, parent_conclusion = attribute_failure(
        gh, gh.head_sha(base) or main_sha
    )
    if culprit is None or culprit_run is None:
        return Decision(
            ESCALATE,
            f"no commit on {base} is a green-to-red boundary: the history is red back "
            f"past {MAX_ATTRIBUTION_DEPTH} commits, so reverting one would not restore green",
        )
    branch = revert_branch_name(culprit)
    decision = rescue_decision(
        head_sha=culprit,
        main_sha=gh.head_sha(base) or main_sha,
        head_conclusion=culprit_run.conclusion,
        parent_conclusion=parent_conclusion,
        rerun_conclusion=verdict.conclusion,
        rescue_exists=gh.branch_exists(branch),
        culprit_is_ancestor=culprit != (gh.head_sha(base) or main_sha),
    )
    if decision.action != REVERT:
        return decision

    return _revert(
        gh, git=git or Git(), base=base, bad_sha=culprit, from_sha=gh.head_sha(base) or main_sha,
        branch=branch, failure_url=run_url(gh, run),
    )


def run_url(gh: Gh, run: Run) -> str:
    return f"https://github.com/{gh.repo}/actions/runs/{run.database_id}"


def _revert(
    gh: Gh, *, git: Git, base: str, bad_sha: str, branch: str, failure_url: str,
    from_sha: Optional[str] = None,
) -> Decision:
    """Revert the commit on its own branch, push it, and open its pull request.

    The branch is cut from the head, not from the commit being reverted: the
    culprit may be several commits back, and a branch cut at it would carry a
    diff that reverts every commit after it as well.
    """
    checked_out = git.checkout_branch_at(branch, from_sha or bad_sha)
    if not checked_out.ok:
        return Decision(ESCALATE, "the rescue branch could not be checked out: " + checked_out.stderr.strip())
    reverted = git.revert(bad_sha)
    if not reverted.ok:
        return Decision(ESCALATE, "the revert did not apply: " + reverted.stderr.strip())
    pushed = git.push(branch)
    if not pushed.ok:
        return Decision(ESCALATE, "the rescue branch could not be pushed: " + pushed.stderr.strip())

    message = gh.commit_message(bad_sha)
    subject = message.splitlines()[0].strip() if message.strip() else ""
    created = gh.open_pull_request(
        head=branch, base=base, title=revert_title(subject, bad_sha),
        body=rescue_body(base=base, bad_sha=bad_sha, run_url=failure_url),
    )
    if not created.ok:
        return Decision(ESCALATE, "the rescue pull request could not be opened: " + created.stderr.strip())
    # The push came from GITHUB_TOKEN, so no pull_request event started a run:
    # start the run the gate waits for, by name.
    head = gh.head_sha(branch)
    if head and gh.newest_run(head) is None:
        gh.dispatch_ci(branch)
    return Decision(REVERT, f"reverted {bad_sha[:8]} on {branch}; its pull request merges itself when green")


def rescue_body(*, base: str, bad_sha: str, run_url: str) -> str:
    return (
        f"`ci` failed twice on `{base}` at `{bad_sha[:8]}` ({run_url}) while the "
        "parent commit's `ci` was green, so the commit is reverted rather than "
        "patched: a machine may restore the last known-good state, it may not "
        "invent a fix to a defect it does not understand.\n\n"
        "This pull request passes the same gate as any other change -- it merges "
        "itself once `ci` on its own head is green. Re-land the original change "
        "with the failure fixed, and delete this branch once it has merged.\n\n"
        "Opened automatically by `blackheart mergegate rescue`."
    )


def status(gh: Gh) -> dict:
    """A read-only snapshot an operator can paste into an issue."""
    base = gh.default_branch()
    main_sha = gh.head_sha(base)
    run = gh.newest_run(main_sha) if main_sha else None
    return {
        "repository": gh.repo,
        "default_branch": base,
        "main_sha": main_sha,
        "main_ci": None if run is None else {
            "status": run.status, "conclusion": run.conclusion, "event": run.event,
        },
        "veto_label": VETO_LABEL,
        "ci_workflow": CI_WORKFLOW,
    }
