"""GitHub Actions supply-chain analysis for OSS VRP engagements.

The Google OSS VRP rewards *supply-chain compromises*: a way for an outside actor to
reach code or artifacts distributed to users without a maintainer approving a pull
request. The most common concrete instance is a GitHub Actions workflow whose
configuration lets an untrusted actor influence what executes on a privileged runner
(script injection via ``${{ }}`` interpolation, ``pull_request_target`` with a
checkout of untrusted code, ``workflow_run`` privilege inheritance, untrusted input
in ``run:``, cache poisoning, etc.).

This module analyses workflow files **statically and locally**. It does not execute
anything, does not contact GitHub, and does not touch a target. Given a workflow, it
reports *candidate* findings — patterns that are known to enable injection — and for
each one states the concrete precondition under which it is exploitable and the reason
it might be a false positive. The output is a lead, not a proof: every candidate still
has to pass the finding gates in :mod:`blackheart.findings`.

The analysis is deliberately conservative about claims. A pattern is reported with the
evidence that produced it (file, line, snippet) so a human or a second agent can check
it, and severity is capped at a level the *static* evidence can support.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

try:  # PyYAML is optional; the regex fallbacks run without it.
    import yaml
except Exception:  # pragma: no cover - exercised only when PyYAML is absent
    yaml = None


# --- findings ---------------------------------------------------------------

@dataclass
class Candidate:
    rule_id: str
    title: str
    severity: str            # informational | low | medium | high | critical
    file: str
    line: int
    snippet: str
    precondition: str
    why_reachable: str
    false_positive_note: str
    remediation: str
    confidence: str = "medium"   # low | medium | high

    def to_dict(self) -> dict:
        return asdict(self)


# --- workflow parsing -------------------------------------------------------

def _iter_workflow_files(root: Path):
    """Yield workflow files under `root`.

    `root` may be a single repository (`.github/workflows` sits directly under it)
    or a directory that *contains* repositories (as when a corpus of clones is
    scanned at once); in the latter case every nested `.github/workflows` and
    `.github/actions` is walked. Composite-action files are included because they
    are executed by workflows.
    """
    direct = [root / ".github" / "workflows", root / ".github" / "actions"]
    dirs = [d for d in direct if d.is_dir()]
    if not dirs:
        dirs = [p for p in root.rglob(".github")
                if p.is_dir() for p in (p / "workflows", p / "actions") if p.is_dir()]
    seen: set[Path] = set()
    for d in dirs:
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix in (".yml", ".yaml") and p not in seen:
                seen.add(p)
                yield p


def _load(text: str):
    if yaml is None:
        return None
    try:
        return yaml.safe_load(text)
    except Exception:
        return None


# Free-text fields an outside actor can set to an arbitrary string (including shell
# metacharacters). Hashes, numbers, enums, and repo/owner names are NOT in this list:
# a commit SHA, an issue number, or `owner/repo` cannot carry `;`, `$()`, or a newline.
_DANGEROUS_FIELDS = (
    r"issue\.title|issue\.body|"
    r"pull_request\.title|pull_request\.body|pull_request\.head\.ref|"
    r"pull_request\.head\.label|pull_request\.head\.repo\.name|"
    r"pull_request\.head\.repo\.description|pull_request\.head\.repo\.homepage|"
    r"pull_request\.milestone\.title|pull_request\.milestone\.description|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.title|"
    r"discussion\.body|discussion_comment\.body|"
    r"workflow_run\.head_branch|workflow_run\.head_commit\.message|"
    r"workflow_run\.display_title|workflow_run\.name|"
    r"head_commit\.message|head_commit\.author\.name|head_commit\.author\.email|"
    r"commits\[\d+\]\.message|commits\[\d+\]\.author\.name|"
    r"release\.name|release\.body|release\.tag_name|"
    r"pages\[\d+\]\.page_name|pages\[\d+\]\.title|"
    r"client_payload\.[A-Za-z0-9_]+|"
    r"inputs\.[A-Za-z0-9_]+"
)
_UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*("
    r"github\.head_ref"
    r"|github\.event\.(?:" + _DANGEROUS_FIELDS + r")"
    r"|steps\.[^}]*\.outputs[^}]*"
    r"|needs\.[^}]*\.outputs[^}]*"
    r")\s*\}\}"
)

_RUN_KEY = re.compile(r"^\s*(?:-\s*)?run:\s*(.*)$")


def _yaml_lines(text: str) -> list[str]:
    return text.splitlines()


# --- rules ------------------------------------------------------------------

_RUN_KEY_RE = re.compile(r"^(\s*)(?:-\s*)?run:(.*)$")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _scan_script_injection(path: Path, text: str) -> list[Candidate]:
    """`run:` steps that interpolate untrusted context directly into the shell.

    Only the scalar of a ``run:`` key is a shell sink. A ``run:`` key with an inline
    scalar is checked on its own line; a block scalar (``run: |`` or a bare ``run:``)
    is checked on the following lines that are more indented than the key, which is
    exactly the YAML block-scalar rule. Mapping keys such as ``if:``/``env:``/``with:``
    that merely follow a ``run:`` line are not sinks.
    """
    out: list[Candidate] = []
    lines = _yaml_lines(text)
    i = 0
    while i < len(lines):
        m = _RUN_KEY_RE.match(lines[i])
        if not m:
            i += 1
            continue
        key_indent = len(m.group(1))
        rest = m.group(2).strip()
        if rest and rest not in ("|", ">", "|-", ">-", "|+", ">+"):
            sinks = [(i + 1, lines[i])]           # inline scalar
        else:
            sinks = []                              # block scalar: gather indented lines
            j = i + 1
            while j < len(lines):
                if lines[j].strip() == "" or _indent(lines[j]) > key_indent:
                    sinks.append((j + 1, lines[j]))
                    j += 1
                else:
                    break
        for lineno, line in sinks:
            em = _UNTRUSTED_EXPR.search(line)
            if not em:
                continue
            out.append(Candidate(
                rule_id="GH-SCRIPT-INJECTION",
                title="Untrusted context interpolated into a `run:` shell step",
                severity="high",
                file=str(path), line=lineno, snippet=line.strip()[:200],
                precondition=(
                    "A workflow trigger that an outside actor can cause (issues, "
                    "issue_comment, pull_request_target, workflow_run, discussion) where "
                    "the interpolated field is attacker-controlled (title, body, ref, "
                    "label, branch name, comment)."
                ),
                why_reachable=(
                    f"`{em.group(0)}` is expanded by GitHub before the shell sees the "
                    "line, so shell metacharacters in the field become commands on the "
                    "runner."
                ),
                false_positive_note=(
                    "Not exploitable if the trigger is only workflow_dispatch / schedule, "
                    "or if the field is a number/enum the attacker cannot control, or if "
                    "the value is passed through `env:` and referenced quoted."
                ),
                remediation=(
                    "Pass the value through `env:` and reference the quoted variable "
                    "(`\"$TITLE\"`), or use an action input instead of shell interpolation."
                ),
                confidence="medium",
            ))
        i += 1
    return out


def _triggers(text: str):
    data = _load(text)
    if not isinstance(data, dict):
        return None
    return data.get("on") or data.get(True)  # `on` may parse as True under YAML 1.1


def _has_trigger(triggers, name: str) -> bool:
    if isinstance(triggers, str):
        return triggers == name
    if isinstance(triggers, list):
        return name in triggers
    if isinstance(triggers, dict):
        return name in triggers
    return False


def _scan_pull_request_target(path: Path, text: str) -> list[Candidate]:
    """pull_request_target combined with a checkout of the PR head (classic pattern)."""
    triggers = _triggers(text)
    if not _has_trigger(triggers, "pull_request_target"):
        return []

    text_lines = _yaml_lines(text)
    out: list[Candidate] = []
    for i, line in enumerate(text_lines, 1):
        if "actions/checkout" in line:
            # look ahead ~6 lines for a ref pointing at the PR head
            window = "\n".join(text_lines[i - 1:i + 6])
            if "github.event.pull_request.head" in window or "github.head_ref" in window:
                out.append(Candidate(
                    rule_id="GH-PR-TARGET-UNTRUSTED-CHECKOUT",
                    title="`pull_request_target` checks out untrusted PR head code",
                    severity="high",
                    file=str(path), line=i, snippet=line.strip()[:200],
                    precondition=(
                        "Any external user can open a PR. The workflow runs in the base "
                        "repo's context (with secrets and a write token) but checks out the "
                        "PR author's code, which then executes under that privilege."
                    ),
                    why_reachable=(
                        "`pull_request_target` grants the base-repository GITHUB_TOKEN and "
                        "secrets; checking out `github.event.pull_request.head.sha` runs "
                        "attacker-authored code with them."
                    ),
                    false_positive_note=(
                        "Safe if the checked-out code is never executed, or if the job "
                        "requests no secrets/write permissions and the token is read-only, "
                        "or if a maintainer must approve the run first."
                    ),
                    remediation=(
                        "Use `pull_request` for untrusted code, or keep "
                        "`pull_request_target` but never check out or execute PR head code; "
                        "set `permissions: contents: read`."
                    ),
                    confidence="medium",
                ))
    return out


def _scan_workflow_run_privilege(path: Path, text: str) -> list[Candidate]:
    """`workflow_run` that then checks out/executes the triggering run's code.

    A workflow triggered by `workflow_run` runs with the base repo's token and secrets,
    and `github.event.workflow_run.head_branch` / `head_sha` can point at an
    attacker-controlled branch when the triggering workflow ran on a fork.
    """
    triggers = _triggers(text)
    if not _has_trigger(triggers, "workflow_run"):
        return []
    text_lines = _yaml_lines(text)
    out: list[Candidate] = []
    for i, line in enumerate(text_lines, 1):
        low = line.lower()
        looks_like_exec = (
            "actions/checkout" in low
            or re.search(r"\b(npm|yarn|pnpm|pip|make|go|node|python|bazel|gradle)\b", low)
            or "workflow_run.head" in low
        )
        if not looks_like_exec:
            continue
        window = "\n".join(text_lines[max(0, i - 6):i + 6])
        if "workflow_run.head_branch" in window or "workflow_run.head_sha" in window \
                or "workflow_run.head_repository" in window:
            out.append(Candidate(
                rule_id="GH-WORKFLOW-RUN-PRIVILEGE",
                title="`workflow_run` consumes the triggering run's head branch/sha",
                severity="high",
                file=str(path), line=i, snippet=line.strip()[:200],
                precondition=(
                    "The triggering workflow can be run from a fork/branch an outside "
                    "actor controls, and this workflow checks out or executes that "
                    "revision under the base repository's token/secrets."
                ),
                why_reachable=(
                    "`workflow_run` executes in the base-repo context with secrets, and "
                    "`github.event.workflow_run.head_branch`/`head_sha` are attacker-set "
                    "when the upstream run came from a fork."
                ),
                false_positive_note=(
                    "Not exploitable if the job only reads metadata, pins the checkout to "
                    "a trusted ref, requests no secrets, or gates on "
                    "`workflow_run.head_repository.full_name == github.repository`."
                ),
                remediation=(
                    "Gate on the triggering repo being the base repo, pin checkouts to "
                    "trusted refs, and request no secrets/write permissions."
                ),
                confidence="medium",
            ))
    return out


def _scan_write_all(path: Path, text: str) -> list[Candidate]:
    out: list[Candidate] = []
    for i, line in enumerate(_yaml_lines(text), 1):
        if re.search(r"permissions:\s*write-all", line):
            out.append(Candidate(
                rule_id="GH-WRITE-ALL-PERMISSIONS",
                title="Workflow requests `permissions: write-all`",
                severity="medium",
                file=str(path), line=i, snippet=line.strip()[:200],
                precondition=(
                    "Any step that can be influenced by an outside actor then has write "
                    "access to the repository, packages, and more."
                ),
                why_reachable=(
                    "`write-all` grants the GITHUB_TOKEN write scope across all resources, "
                    "maximising the blast radius of any other flaw in the workflow."
                ),
                false_positive_note=(
                    "A workflow with no untrusted trigger and no third-party step is only a "
                    "hardening concern."
                ),
                remediation="Grant the minimum scopes needed (e.g. `contents: read`).",
                confidence="low",
            ))
    return out


def _scan_unpinned_actions(path: Path, text: str) -> list[Candidate]:
    """Actions referenced by a mutable tag rather than a commit SHA."""
    out: list[Candidate] = []
    for i, line in enumerate(_yaml_lines(text), 1):
        m = re.search(r"uses:\s*([^\s#]+)", line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        if "@" not in ref:
            continue
        _, _, pin = ref.rpartition("@")
        if re.fullmatch(r"[0-9a-fA-F]{40}", pin):
            continue  # pinned to a commit SHA
        out.append(Candidate(
            rule_id="GH-UNPINNED-ACTION",
            title="Action referenced by a mutable ref, not a commit SHA",
            severity="low",
            file=str(path), line=i, snippet=line.strip()[:200],
            precondition=(
                "The action's tag/branch is mutable. If the action's publisher (or an "
                "account that compromises it) moves the tag, the workflow runs new code."
            ),
            why_reachable=(
                f"`{ref}` resolves to a moving target (`{pin}`), so the executed code is "
                "not fixed at review time."
            ),
            false_positive_note=(
                "GitHub-owned first-party actions on major tags are widely treated as "
                "acceptable; this is usually a hardening issue, not a compromise by itself."
            ),
            remediation="Pin every `uses:` to a full commit SHA (e.g. via Dependabot).",
            confidence="low",
        ))
    return out


_RULES = [
    _scan_script_injection,
    _scan_pull_request_target,
    _scan_workflow_run_privilege,
    _scan_write_all,
    _scan_unpinned_actions,
]


def analyze_file(path: Path) -> list[Candidate]:
    text = path.read_text(encoding="utf-8", errors="replace")
    out: list[Candidate] = []
    for rule in _RULES:
        out.extend(rule(path, text))
    return out


def analyze_tree(root: Path) -> list[Candidate]:
    out: list[Candidate] = []
    for p in _iter_workflow_files(root):
        out.extend(analyze_file(p))
    return out


def render(cands: list[Candidate]) -> str:
    if not cands:
        return "no candidate supply-chain issues found"
    lines = []
    for c in cands:
        lines.append(f"[{c.severity.upper():<6}] {c.rule_id}  {c.file}:{c.line}")
        lines.append(f"    {c.title}")
        lines.append(f"    snippet : {c.snippet}")
        lines.append(f"    precond : {c.precondition}")
        lines.append(f"    why     : {c.why_reachable}")
        lines.append(f"    caution : {c.false_positive_note}")
        lines.append(f"    fix     : {c.remediation}")
        lines.append(f"    conf    : {c.confidence}")
        lines.append("")
    return "\n".join(lines)


def to_json(cands: list[Candidate]) -> str:
    import json
    return json.dumps([c.to_dict() for c in cands], indent=2)
