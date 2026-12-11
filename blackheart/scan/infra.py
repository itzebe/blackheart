"""Infrastructure rule packs: the codebase's deployment surface, not just its code.

A protocol is not only its Solidity. The container that runs it, the Kubernetes
manifest that schedules it, the Terraform that exposes it and the CI workflow
that holds its deploy key are part of the attack surface, and a scanner that
opens only ``.sol`` files reports "0 leads" about a tree whose Docker socket is
mounted into a public-facing container.

The kinds are recognised from the path (and, for a manifest with no telling
name, from its first ``apiVersion:``/``kind:`` pair), so a ``deploy/*.yaml`` is
opened while an unrelated fixture is not. Every rule maps to a category in
``objectives._OBJECTIVE_CATALOG`` and every rule has a guarded twin in
``tests/test_scan_infra.py``.

A flag is a lead, never a finding.
"""

from __future__ import annotations

import re
from pathlib import Path

from .model import ScanRule

DOCKERFILE = "Dockerfile"
COMPOSE = "Docker Compose"
KUBERNETES = "Kubernetes"
TERRAFORM = "Terraform"
NGINX = "Nginx"
GITHUB_ACTIONS = "GitHub Actions"
SYSTEMD = "Systemd"

INFRA_LANGUAGES: tuple[str, ...] = (
    DOCKERFILE, COMPOSE, KUBERNETES, TERRAFORM, NGINX, GITHUB_ACTIONS, SYSTEMD,
)

_COMPOSE_NAMES = frozenset({
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
})
_K8S_DIRS = frozenset({
    "k8s", "kubernetes", "manifests", "helm", "deploy", "deployment", "charts",
    "templates",
})
_K8S_NAMES = (
    "deployment", "statefulset", "daemonset", "cronjob", "job", "ingress",
    "service", "configmap", "secret", "role", "rolebinding", "clusterrole",
    "clusterrolebinding", "networkpolicy", "poddisruptionbudget",
)
_API_VERSION = re.compile(r"(?m)^\s*apiVersion\s*:")
_KIND = re.compile(r"(?m)^\s*kind\s*:")


def _head(path: Path, limit: int = 4096) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def infra_language(path: str | Path, *, text: str = "") -> str | None:
    """The infrastructure kind of a file, or ``None`` when it is not one.

    ``text`` (the first few kilobytes) is only consulted for a YAML manifest
    whose path carries no hint; a manifest is recognised by its own
    ``apiVersion``/``kind`` pair rather than by its filename.
    """
    path = Path(path)
    name = path.name
    lowered = name.casefold()
    suffix = path.suffix.casefold()
    parts = {part.casefold() for part in path.parts}

    if lowered == "dockerfile" or lowered.startswith("dockerfile.") or lowered.endswith(".dockerfile"):
        return DOCKERFILE
    if lowered in _COMPOSE_NAMES or lowered.startswith("docker-compose"):
        return COMPOSE
    if ".github" in parts and "workflows" in parts and suffix in (".yml", ".yaml"):
        return GITHUB_ACTIONS
    if suffix in (".tf", ".tfvars", ".hcl"):
        return TERRAFORM
    if lowered == "nginx.conf" or lowered.endswith(".nginx") or (
        suffix == ".conf" and "nginx" in parts
    ):
        return NGINX
    if suffix == ".service" or (suffix == ".timer" and "systemd" in parts):
        return SYSTEMD
    if suffix in (".yml", ".yaml"):
        if not text:
            text = _head(path)
        stem = path.stem.casefold()
        if any(stem == hint or stem.startswith(hint + "-") or stem.startswith(hint + "_")
               for hint in _K8S_NAMES):
            return KUBERNETES
        if _API_VERSION.search(text) and _KIND.search(text):
            return KUBERNETES
    return None


def _r(name: str, category: str, severity: str, languages: tuple[str, ...],
       pattern: str, guard: str = "", guard_lines: int = 0,
       rationale: str = "", question: str = "") -> ScanRule:
    return ScanRule(name=name, category=category, severity=severity,
                    languages=languages, pattern=pattern, guard=guard,
                    guard_lines=guard_lines, rationale=rationale,
                    question=question)


_DOCKERFILE: tuple[ScanRule, ...] = (
    _r("dockerfile-remote-add", "privilege-escalation", "medium", (DOCKERFILE,),
       r"(?mi)^\s*ADD\s+https?://\S+",
       rationale="ADD of a remote URL bakes content the build never verifies into "
                 "the image; a moved or compromised URL is arbitrary code in production.",
       question="Can an attacker influence the content fetched at build time?"),
    _r("dockerfile-curl-pipe-shell", "privilege-escalation", "high", (DOCKERFILE,),
       r"(?m)\b(?:curl|wget)\b[^\n|;]*\|\s*(?:ba|z|k)?sh\b",
       rationale="piping a download into a shell executes whatever the server sends, "
                 "with no checksum and no pin.",
       question="Can the download be substituted, and does anything verify it?"),
)

_COMPOSE: tuple[ScanRule, ...] = (
    _r("compose-privileged", "privilege-escalation", "high", (COMPOSE,),
       r"(?m)^\s*privileged:\s*true\b",
       rationale="A privileged container has the host's devices and capabilities; "
                 "escaping it is a configuration step, not an exploit.",
       question="Does this service need host-level privilege, and who can reach it?"),
    _r("compose-docker-socket", "privilege-escalation", "high", (COMPOSE,),
       r"/var/run/docker\.sock",
       rationale="Mounting the Docker socket into a container grants control of the "
                 "host's daemon: any code in it can start a privileged container.",
       question="Can any code in this container reach the socket?"),
)

_KUBERNETES: tuple[ScanRule, ...] = (
    _r("k8s-privileged", "privilege-escalation", "high", (KUBERNETES,),
       r"(?m)^\s*privileged:\s*true\b",
       rationale="A privileged pod can reach host devices; a workload compromise "
                 "becomes a node compromise.",
       question="Does this workload need privileged mode, and what runs in it?"),
    _r("k8s-hostpath", "privilege-escalation", "high", (KUBERNETES,),
       r"(?m)^\s*hostPath:\s*\S",
       rationale="A hostPath mount exposes the node's filesystem to the pod; a "
                 "writable one is a node escape.",
       question="Is the mounted host path writable, and by whom?"),
    _r("k8s-run-as-root", "privilege-escalation", "medium", (KUBERNETES,),
       r"(?m)^\s*runAsUser:\s*0\s*$",
       rationale="Running as UID 0 removes the container boundary's main defence "
                 "against a filesystem or capability mistake.",
       question="Can this workload run as a non-root user?"),
    _r("k8s-allow-privilege-escalation", "privilege-escalation", "medium", (KUBERNETES,),
       r"(?m)^\s*allowPrivilegeEscalation:\s*true\b",
       rationale="Allowing setuid/file-capability escalation inside the container "
                 "lets a process gain privileges the image did not intend.",
       question="Does this container need to gain privileges after start?"),
    _r("k8s-cluster-admin", "access-control", "high", (KUBERNETES,),
       r"(?m)cluster-admin\b",
       rationale="Binding a workload or user to cluster-admin gives the whole "
                 "cluster; a compromise of that identity is a full takeover.",
       question="Who holds this binding, and does the workload need cluster scope?"),
)

_TERRAFORM: tuple[ScanRule, ...] = (
    _r("tf-public-ingress", "access-control", "high", (TERRAFORM,),
       r"(?m)cidr_blocks\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"",
       rationale="Ingress open to the internet on a security group exposes every "
                 "port it names to the whole world.",
       question="Is this port meant to be public, and is anything authenticating it?"),
    _r("tf-public-acl", "info-disclosure", "high", (TERRAFORM,),
       r"(?m)\bacl\s*=\s*\"public-read(?:-write)?\"",
       rationale="A public bucket ACL publishes the object store; every object in "
                 "it is readable (or writable) by anyone.",
       question="Does this bucket hold anything that must stay private?"),
    _r("tf-hardcoded-credential", "info-disclosure", "medium", (TERRAFORM,),
       r"(?mi)^\s*(?:password|secret_key|access_key|api_key|token)\s*=\s*"
       r"\"(?!\s*[\"$])[^\"]{8,}\"",
       rationale="A credential committed to Terraform is in the state file and in "
                 "every clone; rotating it is the only remedy.",
       question="Is this credential live, and where else has it been copied?"),
)

_NGINX: tuple[ScanRule, ...] = (
    _r("nginx-plaintext-proxy", "info-disclosure", "medium", (NGINX,),
       r"(?m)\bproxy_pass\s+http://",
       rationale="Proxying to a plaintext upstream sends the request and its "
                 "credentials across the network in the clear.",
       question="Is the upstream on a trusted network, and what travels through it?"),
)

_GITHUB_ACTIONS: tuple[ScanRule, ...] = (
    _r("gha-unpinned-action", "privilege-escalation", "medium", (GITHUB_ACTIONS,),
       r"(?m)^\s*uses:\s*[^\s#]+@(?![0-9a-fA-F]{40}\b)[^\s#]+",
       rationale="An action referenced by tag or branch runs whatever that ref "
                 "points to today; a moved tag runs attacker code with the "
                 "workflow's token and secrets.",
       question="Is this action pinned to a commit, and what can it reach?"),
    _r("gha-pull-request-target", "privilege-escalation", "high", (GITHUB_ACTIONS,),
       r"(?m)^\s*pull_request_target\b",
       rationale="pull_request_target runs with the base repository's token and "
                 "secrets; checking out the PR head and running it hands that "
                 "access to the contributor.",
       question="Does this workflow check out or execute the pull request's code?"),
)

_SYSTEMD: tuple[ScanRule, ...] = (
    _r("systemd-shell-exec", "privilege-escalation", "medium", (SYSTEMD,),
       r"(?m)^\s*ExecStart\s*=\s*/bin/(?:ba|z)?sh\s+-c\b",
       rationale="A shell in ExecStart expands whatever the unit's environment or "
                 "arguments contain; a writable or attacker-influenced value is "
                 "command injection as the service user.",
       question="Can any part of this command line be influenced by an attacker?"),
)

INFRA_RULES: dict[str, tuple[ScanRule, ...]] = {
    DOCKERFILE: _DOCKERFILE,
    COMPOSE: _COMPOSE,
    KUBERNETES: _KUBERNETES,
    TERRAFORM: _TERRAFORM,
    NGINX: _NGINX,
    GITHUB_ACTIONS: _GITHUB_ACTIONS,
    SYSTEMD: _SYSTEMD,
}
