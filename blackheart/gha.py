"""GitHub Actions supply-chain analysis.

A focused detector suite for *reachable* GitHub Actions attack chains — the
classes where untrusted input crosses a trust boundary and ends in code
execution, a secret read, or a write-privileged operation. It is deliberately
not a linter: it does not report isolated suspicious patterns (unpinned actions,
``write-all``, ``pull_request_target`` on its own). Those are leads, and on
hardened repositories they are almost always mitigated; reporting them buries
the one reachable flow that matters.

Rules
-----
GH-WORKFLOW-RUN-ARTIFACT-CHECKOUT
    A ``workflow_run`` continuation checks out a repository/ref taken from a
    downloaded artifact without binding it to ``github.repository``. The
    continuation runs with the base repo's token and secrets, so fork-controlled
    code reaches them. (The class behind finding OSS-001.)

GH-PR-TARGET-UNTRUSTED-CHECKOUT
    A ``pull_request_target`` (or ``workflow_run``) workflow checks out the
    *pull request's* ref/repository and then executes it, with secrets or write
    permissions in scope. The classic "pwn request".

GH-UNTRUSTED-SCRIPT-INJECTION
    An untrusted expression (issue/PR title, comment body, head ref, ...) is
    interpolated directly into a ``run:`` script, allowing shell injection in a
    privileged context.

GH-UNAUTHENTICATED-COMMENT-ACTION
    A comment event (``issue_comment``, ``pull_request_review_comment``,
    ``discussion_comment``) — which any GitHub account can create on a public
    repository, including on someone else's pull request — drives a job that
    holds a credential (a ``secrets.*`` PAT, or a write-scoped token) and hands
    it to an action, or runs a state-changing command with it, while no
    ``author_association`` / actor allow-list constrains who commented. The
    reachable outcome is an unprivileged actor writing repository state (labels,
    comments, PR lifecycle) with the bot's privileges.

Each candidate records the full data flow so a triager can dismiss it honestly:
source of untrusted data, where it is stored, the trust transition, the consumer,
the execution context, the privileges available, the attacker's required actions,
existing mitigations, and the demonstrated impact.

PyYAML is required to parse workflow structure and is declared as the optional
``gha`` extra. Without it the analyzer reports UNSUPPORTED rather than guessing.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

try:  # optional dependency; the core package stays stdlib-only
    import yaml
except ImportError:  # pragma: no cover - exercised via monkeypatch in tests
    yaml = None


RULE_WORKFLOW_RUN_ARTIFACT_CHECKOUT = "GH-WORKFLOW-RUN-ARTIFACT-CHECKOUT"
RULE_PR_TARGET_UNTRUSTED_CHECKOUT = "GH-PR-TARGET-UNTRUSTED-CHECKOUT"
RULE_UNTRUSTED_SCRIPT_INJECTION = "GH-UNTRUSTED-SCRIPT-INJECTION"
RULE_UNAUTHENTICATED_COMMENT_ACTION = "GH-UNAUTHENTICATED-COMMENT-ACTION"

_ALL_RULES = (
    RULE_WORKFLOW_RUN_ARTIFACT_CHECKOUT,
    RULE_PR_TARGET_UNTRUSTED_CHECKOUT,
    RULE_UNTRUSTED_SCRIPT_INJECTION,
    RULE_UNAUTHENTICATED_COMMENT_ACTION,
)

_TRUSTED_REPO_GUARD = re.compile(
    r"(?:head_repo(?:sitory)?\.full_name|head\.repo\.full_name)\s*==\s*github\.repository"
)
_ARTIFACT_EXPR = re.compile(r"needs\.[A-Za-z0-9_-]+\.outputs\.[A-Za-z0-9_-]+")

# Expressions whose value an outside party can influence.
_UNTRUSTED_EXPRS = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.head_commit.author.name",
    "github.event.head_commit.author.email",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.head_ref",
)
# NOTE: `head.repo.full_name` / `head_repository.full_name` are deliberately NOT
# listed. A repository full name is constrained to `owner/repo` characters and
# cannot carry shell metacharacters, so interpolating it is not an injection.
# Listing it produced a false positive on protocolbuffers/protobuf's
# forked_pr_workflow_check.yml (which compares that field inside a `run:`).

_UNTRUSTED_TRIGGERS = {
    "pull_request",
    "pull_request_target",
    "issues",
    "issue_comment",
    "pull_request_review",
    "pull_request_review_comment",
    "discussion",
    "discussion_comment",
    "workflow_run",
}

_EXEC_STEP = re.compile(r"\b(npm|yarn|pnpm|pip|make|gradle|mvn|go|python|node|bash|sh)\b|\./")
_WRITE_PERM = re.compile(
    r"(contents|packages|actions|checks|deployments|id-token|security-events|statuses|"
    r"pull-requests|issues|attestations):\s*write|write-all"
)

# Comment events any account can create on a public repository. `issue_comment`
# also fires for comments on plain issues, which the rule cannot distinguish from
# a pull request comment without reading the action body.
_COMMENT_TRIGGERS = {
    "issue_comment",
    "pull_request_review_comment",
    "discussion_comment",
}

# Something that constrains *who* triggered the run. `github.actor` alone is a
# guard only when it appears in a condition, which is the only place we look.
_ACTOR_GUARD = re.compile(
    r"author_association|github\.actor\b|\bsender\.login\b|"
    r"\bcomment\.user\.login\b|\bissue\.user\.login\b|\breview\.user\.login\b|"
    r"needs\.[A-Za-z0-9_-]+\.outputs\.(?:authoriz|authoris|allowed|permitted)"
)

# An action whose whole purpose is to authenticate the actor (and, with
# `exit: true`, stop the job otherwise). Angular's benchmark-compare workflow
# opens with one; the credential-bearing steps after it are unreachable for a
# non-member.
_GUARD_ACTION = re.compile(
    r"team[-_]membership|author[-_]association|check[-_]permission|"
    r"collaborator|membership|permission[-_]check",
    re.IGNORECASE,
)

# A command that writes repository state. Read-only commands (`gh pr view`,
# `curl` GET) are excluded on purpose: the class is a write, not a read.
_STATE_CHANGE_RUN = re.compile(
    r"\bgh\s+(pr|issue|api|release|workflow|label|repo)\b"
    r"|\bhub\s+(pull-request|issue|api)\b"
    r"|\bgit\s+push\b"
    r"|\bcurl\b[^\n]*(?:-X\s*(?:POST|PUT|PATCH|DELETE)|--data|--upload-file|-F\s)",
    re.IGNORECASE,
)
# Inputs that hand a credential to an action. The value must be a token
# expression; a static string is a different (unrelated) problem.
_TOKEN_INPUT = re.compile(r"^(token|github[-_]?token|gh[-_]?token|pat|access[-_]?token)$", re.IGNORECASE)
_TOKEN_VALUE = re.compile(r"secrets\.([A-Za-z0-9_]+)|github\.token|secrets\.GITHUB_TOKEN")


@dataclass
class Candidate:
    rule_id: str
    file: str
    job: str
    severity: str
    confidence: str
    message: str
    precondition: str
    remediation: str
    evidence: list[str] = field(default_factory=list)
    # data-flow metadata (mission section 5)
    source: str = ""
    storage: str = ""
    trust_transition: str = ""
    consumer: str = ""
    execution_context: str = ""
    privileges: str = ""
    attacker_actions: str = ""
    mitigations: str = ""
    impact: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _on_map(doc: dict) -> dict:
    o = doc.get("on") or doc.get(True)
    if isinstance(o, str):
        return {o: {}}
    if isinstance(o, list):
        return {k: {} for k in o}
    return o if isinstance(o, dict) else {}


def _jobs(doc: dict) -> dict:
    jobs = doc.get("jobs")
    return jobs if isinstance(jobs, dict) else {}


def _steps(job: dict) -> list:
    steps = job.get("steps")
    return steps if isinstance(steps, list) else []


def _has_trusted_repo_guard(text: str) -> bool:
    return bool(_TRUSTED_REPO_GUARD.search(text))


def _workflow_has_write_perms(text: str, doc: dict) -> bool:
    if _WRITE_PERM.search(text):
        return True
    for job in _jobs(doc).values():
        if isinstance(job, dict) and _WRITE_PERM.search(_permission_text(job.get("permissions"))):
            return True
    return False


def _permission_text(permissions: Any) -> str:
    """Render a `permissions:` block as `key: value` text.

    YAML parses `permissions: {contents: write}` into a dict, whose `str()` is
    `{'contents': 'write'}` and does not match `_WRITE_PERM`. Normalising here
    keeps the scope checks from silently seeing zero permissions.
    """
    if isinstance(permissions, dict):
        return ", ".join(f"{k}: {v}" for k, v in permissions.items())
    return str(permissions or "")


def _uses_secrets(text: str) -> bool:
    return "secrets." in text


# --------------------------------------------------------------------------- #
# Rule 1: workflow_run artifact-driven checkout
# --------------------------------------------------------------------------- #
def _artifact_sourced_checkout(doc: dict) -> list[tuple[str, list[str]]]:
    """Return (job, evidence) for checkouts that select the *repository* from an artifact.

    Keying on `repository` (not `ref`) is deliberate: a checkout that pins
    `repository: github.repository` but takes only the `ref` from an artifact
    cannot reach another repository's code, so it is not this class. The `ref`
    value is still reported as context.
    """
    out: list[tuple[str, list[str]]] = []
    for jname, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        for s in _steps(job):
            if not isinstance(s, dict) or "actions/checkout" not in str(s.get("uses", "")):
                continue
            with_ = s.get("with") or {}
            if not isinstance(with_, dict):
                continue
            repo = str(with_.get("repository", ""))
            if "${{" not in repo or "github.repository" in repo or not _ARTIFACT_EXPR.search(repo):
                continue
            details = [f"repository: {repo.strip()}"]
            ref = str(with_.get("ref", ""))
            if ref:
                details.append(f"ref: {ref.strip()}")
            out.append((jname, details))
    return out


def _rule_workflow_run_artifact_checkout(doc, text, path) -> list[Candidate]:
    if "workflow_run" not in _on_map(doc):
        return []
    if _has_trusted_repo_guard(text):
        return []
    steps_all = [s for j in _jobs(doc).values() if isinstance(j, dict) for s in _steps(j)]
    if not any("download-artifact" in str(s.get("uses", "")) for s in steps_all if isinstance(s, dict)):
        return []
    by_job: dict[str, list[str]] = {}
    for jname, details in _artifact_sourced_checkout(doc):
        by_job.setdefault(jname, []).extend(details)
    out = []
    for jname, details in sorted(by_job.items()):
        out.append(Candidate(
            rule_id=RULE_WORKFLOW_RUN_ARTIFACT_CHECKOUT, file=path, job=jname,
            severity="high", confidence="high",
            message=("workflow_run job checks out a repository/ref taken from a downloaded "
                     "artifact without binding it to github.repository"),
            precondition=("a workflow_run source workflow must run for untrusted input (e.g. "
                          "pull_request) and place attacker-influenced data in the artifact"),
            remediation=("add `if: github.event.workflow_run.head_repository.full_name == "
                         "github.repository` and check out github.repository, not the artifact value"),
            evidence=details + ["downloads an artifact",
                                "no head_repository==github.repository guard"],
            source="artifact produced by the triggering (unprivileged) run",
            storage="actions artifact (repo_name / head_sha)",
            trust_transition="unprivileged trigger run -> privileged workflow_run run",
            consumer="actions/checkout repository/ref, then npm ci / build / test",
            execution_context="base repository, workflow_run",
            privileges="workflow-level permissions + any secrets.* in scope for the job",
            attacker_actions="open a pull request from a fork (returning contributor; no approval)",
            mitigations="none present (no head_repository==github.repository guard)",
            impact="fork-controlled code executes with the base repo's secrets in scope",
        ))
    return out


# --------------------------------------------------------------------------- #
# Rule 2: pull_request_target / workflow_run untrusted checkout
# --------------------------------------------------------------------------- #
def _rule_pr_target_untrusted_checkout(doc, text, path) -> list[Candidate]:
    on = _on_map(doc)
    if "pull_request_target" not in on and "workflow_run" not in on:
        return []
    privileged = _workflow_has_write_perms(text, doc) or _uses_secrets(text)
    if not privileged:
        return []
    out = []
    for jname, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        # A job bound to a protected `environment` requires deployment approval
        # before it runs, which is the documented mitigation for this class.
        if job.get("environment"):
            continue
        untrusted_checkout = False
        co_evidence: list[str] = []
        exec_after = False
        for s in _steps(job):
            if not isinstance(s, dict):
                continue
            uses = str(s.get("uses", ""))
            if "actions/checkout" in uses:
                with_ = s.get("with") or {}
                ref = str(with_.get("ref", ""))
                repo = str(with_.get("repository", ""))
                if ("pull_request.head" in ref or "pull_request.head" in repo
                        or "workflow_run.head" in ref or "github.head_ref" in ref):
                    untrusted_checkout = True
                    if ref:
                        co_evidence.append(f"checkout ref: {ref.strip()}")
                    if repo:
                        co_evidence.append(f"checkout repository: {repo.strip()}")
            elif untrusted_checkout and isinstance(s.get("run"), str) and _EXEC_STEP.search(s["run"]):
                exec_after = True
        if untrusted_checkout and exec_after:
            out.append(Candidate(
                rule_id=RULE_PR_TARGET_UNTRUSTED_CHECKOUT, file=path, job=jname,
                severity="high", confidence="high",
                message=("privileged pull_request_target/workflow_run job checks out the pull "
                         "request's code and then executes it"),
                precondition="an external contributor opens/updates a pull request",
                remediation=("do not check out or execute PR-controlled code in a privileged "
                             "context; run untrusted code in a `pull_request` workflow and pass "
                             "only validated data forward"),
                evidence=co_evidence + ["executes a command step after the untrusted checkout"],
                source="pull request head repository/ref (attacker-controlled)",
                storage="checked-out working tree",
                trust_transition="untrusted PR code -> privileged job (secrets/write perms)",
                consumer="run: shell step",
                execution_context="base repository, pull_request_target/workflow_run",
                privileges="job/flow permissions + secrets in scope",
                attacker_actions="open a pull request from a fork",
                mitigations="none detected in the checkout/execute path",
                impact="arbitrary code execution with the base repo's secrets and token",
            ))
    return out


# --------------------------------------------------------------------------- #
# Rule 3: untrusted expression interpolated into a run: script
# --------------------------------------------------------------------------- #
def _rule_untrusted_script_injection(doc, text, path) -> list[Candidate]:
    on = _on_map(doc)
    if not (set(on) & _UNTRUSTED_TRIGGERS):
        return []
    privileged = _workflow_has_write_perms(text, doc) or _uses_secrets(text)
    out = []
    for jname, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        for s in _steps(job):
            if not isinstance(s, dict):
                continue
            run = s.get("run")
            if not isinstance(run, str):
                continue
            hits = [e for e in _UNTRUSTED_EXPRS if f"${{{{ {e}" in run or f"${{{{{e}" in run]
            if hits:
                out.append(Candidate(
                    rule_id=RULE_UNTRUSTED_SCRIPT_INJECTION, file=path, job=jname,
                    severity="high" if privileged else "medium",
                    confidence="high",
                    message=("untrusted expression interpolated directly into a run: script "
                             f"({', '.join(sorted(set(hits)))})"),
                    precondition="the untrusted event field is populated by an external actor",
                    remediation=("pass the value through an `env:` variable and reference "
                                 "`\"$VAR\"` in the script; never interpolate untrusted data with "
                                 "`${{ }}` inside `run:`"),
                    evidence=[f"${{{{ {h} }}}} in run:" for h in sorted(set(hits))],
                    source=f"event field(s): {', '.join(sorted(set(hits)))}",
                    storage="shell command string",
                    trust_transition="untrusted event data -> shell interpreter",
                    consumer="run: shell step",
                    execution_context="base repository",
                    privileges="job/flow permissions + secrets in scope" if privileged else "read-only",
                    attacker_actions="set the untrusted field (issue/PR title, comment, head ref)",
                    mitigations="none (direct interpolation)",
                    impact="shell injection -> command execution in the workflow context",
                ))
    return out


# --------------------------------------------------------------------------- #
# Rule 4: an unauthenticated comment drives a privileged action
# --------------------------------------------------------------------------- #
def _step_credential(step: dict) -> tuple[str, str] | None:
    """Return (expression, secret name) for a credential handed to an action.

    Only `token:`-shaped inputs count. A workflow that passes a token to
    `actions/checkout` is included: the credential is persisted into the clone
    by default, so every later step can use it.
    """
    for container in (step.get("with"), step.get("env")):
        if not isinstance(container, dict):
            continue
        for key, value in container.items():
            if not _TOKEN_INPUT.match(str(key)):
                continue
            text = str(value)
            match = _TOKEN_VALUE.search(text)
            if match:
                name = match.group(1) or "github.token"
                # `secrets.GITHUB_TOKEN` is the workflow token, not a custom PAT.
                if name == "GITHUB_TOKEN":
                    name = "github.token"
                return text.strip(), name
    return None


def _acting_step(job: dict) -> tuple[str, dict, str, str] | None:
    """The first step that writes state: an action given a credential, or a
    state-changing command.

    A step guarded by an actor check is skipped, and a job that opens with an
    actor-authenticating action (``exit: true``) never reaches the steps after
    it for an unauthorized caller, so the whole job is treated as guarded.
    """
    for step in _steps(job):
        if not isinstance(step, dict):
            continue
        if _ACTOR_GUARD.search(str(step.get("if", ""))):
            continue
        uses = str(step.get("uses", ""))
        if uses and _GUARD_ACTION.search(uses):
            return None
        if uses:
            credential = _step_credential(step)
            if credential:
                return "action", step, credential[0], credential[1]
            continue
        run = step.get("run")
        if isinstance(run, str) and _STATE_CHANGE_RUN.search(run):
            return "command", step, "", ""
    return None


def _job_is_guarded(jobs: dict, name: str, seen: frozenset[str] = frozenset()) -> bool:
    """A job is guarded if it (or a job it `needs`) constrains the actor."""
    if name in seen:
        return False
    job = jobs.get(name)
    if not isinstance(job, dict):
        return False
    if _ACTOR_GUARD.search(str(job.get("if", ""))):
        return True
    needs = job.get("needs")
    if isinstance(needs, str):
        needs = [needs]
    if isinstance(needs, list):
        return any(_job_is_guarded(jobs, str(n), seen | {name}) for n in needs)
    return False


def _comment_command(job: dict, step: dict) -> bool:
    """True when the job treats the comment text as a command.

    A sweep bot that also listens for comments (a stale-issue closer) gains
    nothing from the commenter, so it is not this class; a bot that parses the
    body into an action is.
    """
    for text in (job.get("if"), step.get("with"), step.get("env")):
        if "comment.body" in str(text or ""):
            return True
    return False


def _rule_unauthenticated_comment_action(doc, text, path) -> list[Candidate]:
    on = _on_map(doc)
    triggers = sorted(set(on) & _COMMENT_TRIGGERS)
    if not triggers:
        return []
    out = []
    for jname, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        # A protected environment requires deployment approval before the job
        # runs, which is the documented mitigation for a comment-driven job.
        if job.get("environment"):
            continue
        if _job_is_guarded(_jobs(doc), jname):
            continue
        acting = _acting_step(job)
        if acting is None:
            continue
        kind, step, expression, secret = acting
        # For an action, the comment must be its input: a comment that merely
        # nudges a scheduled sweep gains the commenter nothing. A `run:` command
        # is state-changing on its face, so it needs no such signal.
        if kind == "action" and not _comment_command(job, step):
            continue
        job_perms = job.get("permissions")
        permissions = _permission_text(job_perms if job_perms is not None else doc.get("permissions"))
        has_write = bool(_WRITE_PERM.search(permissions))
        if kind == "action":
            custom = secret != "github.token"
            severity = "high" if custom else "medium"
            consumer = f"uses: {str(step.get('uses', '')).strip()}"
            privileges = (f"{expression} ({secret})" if custom
                          else "the workflow token handed to an action")
            message = (f"unauthenticated comment event hands {secret} to "
                       f"{str(step.get('uses', '')).strip()}")
        else:
            # A state-changing command only matters when the token can perform it.
            if not has_write:
                continue
            severity = "medium"
            consumer = "run: state-changing command"
            privileges = "write-scoped workflow token"
            message = "unauthenticated comment event runs a state-changing command with a write-scoped token"
        evidence = [f"trigger: {', '.join(triggers)}", consumer]
        if expression:
            evidence.append(f"credential: {expression}")
        if permissions.strip():
            evidence.append(f"permissions: {permissions.strip()}")
        out.append(Candidate(
            rule_id=RULE_UNAUTHENTICATED_COMMENT_ACTION, file=path, job=jname,
            severity=severity, confidence="high",
            message=message,
            precondition=("any GitHub account comments on a public pull request "
                          "(including another author's)"),
            remediation=("constrain the job with an author_association allow-list "
                         "(OWNER/MEMBER/COLLABORATOR) as gemini_review-style workflows do, "
                         "or re-check the commenter inside the action before acting"),
            evidence=evidence,
            source="github.event.comment (created by any account)",
            storage="event payload",
            trust_transition="unauthenticated commenter -> bot credential",
            consumer=consumer,
            execution_context="base repository, comment event",
            privileges=privileges,
            attacker_actions="comment on an existing pull request (e.g. '@bot <command>')",
            mitigations=(
                "none detected in the workflow: no author_association/actor guard on the "
                "job or the acting step; the action body is not read here, so an actor "
                "check inside it (as bazelbuild's release-helper performs) would mitigate"
                if kind == "action" else
                "none detected: no author_association/actor guard on the job or the acting step"),
            impact="the commenter drives privileged repository writes with the bot's credential",
        ))
    return out


_RULES = (
    _rule_workflow_run_artifact_checkout,
    _rule_pr_target_untrusted_checkout,
    _rule_untrusted_script_injection,
    _rule_unauthenticated_comment_action,
)


def analyze_document(doc: dict, text: str, path: str = "<memory>") -> list[Candidate]:
    """Analyze one parsed workflow. `text` is the raw file (for guard detection)."""
    if not isinstance(doc, dict):
        return []
    out: list[Candidate] = []
    for rule in _RULES:
        out.extend(rule(doc, text, path))
    return out


def analyze_file(path: Path) -> list[Candidate]:
    if yaml is None:
        raise RuntimeError("PyYAML is required for workflow analysis (pip install pyyaml)")
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    return analyze_document(doc, text, path=str(path))


def _workflow_dirs(root: Path) -> list[Path]:
    direct = [root / ".github" / "workflows", root / ".github" / "actions"]
    dirs = [d for d in direct if d.is_dir()]
    if not dirs:
        dirs = [p for g in root.rglob(".github") if g.is_dir()
                for p in (g / "workflows", g / "actions") if p.is_dir()]
    return dirs


def analyze_tree(root: Path) -> list[Candidate]:
    """Analyze one repository or a corpus of repositories under `root`."""
    if yaml is None:
        raise RuntimeError("PyYAML is required for workflow analysis (pip install pyyaml)")
    out: list[Candidate] = []
    seen: set[Path] = set()
    for d in _workflow_dirs(root):
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix in (".yml", ".yaml") and p not in seen:
                seen.add(p)
                out.extend(analyze_file(p))
    return out


def render(cands: list[Candidate]) -> str:
    if not cands:
        return "no reachable GitHub Actions attack chains found"
    lines = []
    for c in sorted(cands, key=lambda c: (c.rule_id, c.file, c.job)):
        lines.append(f"[{c.severity.upper()}] {c.rule_id}  {c.file} :: {c.job}")
        lines.append(f"    {c.message}")
        lines.append(f"    precondition: {c.precondition}")
        lines.append(f"    fix: {c.remediation}")
    return "\n".join(lines)


def to_json(cands: list[Candidate]) -> str:
    return json.dumps([c.to_dict() for c in cands], indent=2)
